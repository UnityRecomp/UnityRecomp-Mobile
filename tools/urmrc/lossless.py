"""V20.2 lossless game bundle (urm.bat textures --lossless).

One pass from the Windows bundle to the final Android bundle. Large textures use ASTC 4x4 (see HYBRID); the rest:
  DXT1 / DXT5 / BC7 -> RGBA32   every mip at its true size, exactly the texels the PC GPU decodes
  BC6H              -> RGBAHalf  all decoded half bits
Texture2D and Cubemap are both handled. Path IDs, names, sizes, mip counts, colour space and sampler settings are
kept. A streamed texture stays streamed: its texels are appended to the same .resS and the old range, which nothing
else uses, is zeroed. The converted Android shaders replace the D3D11 ones and the files are retargeted as in
game_apk.retargeted_bundle. The result is written block by block: it does not fit twice in RAM."""
from __future__ import annotations
import json, math, pickle, shutil, struct, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import ROOT
from . import textures as T

sys.path.insert(0, str(ROOT / "deps/python"))
sys.path.insert(0, str(ROOT / "vendor"))
RGBA32 = 4
ASTC_4x4, ASTC_HDR_4x4 = 48, 66
# A fully uncompressed set needs 4 GB of GPU memory; with the tutorial loaded Android's low memory killer ended the game
# at 7.4 GB (POCO X7 Pro, 12 GB). Hybrid: up to 256x256 stays lossless, larger ones use ASTC
# 4x4 (the 8 bits per texel of BC7) unless the measured PSNR is below MIN_PSNR.
HYBRID = True
MAX_LOSSLESS_TEXELS = 256 * 256  # V21: was 1024x1024; the medium ones must reach MIN_PSNR_MEDIUM
MIN_PSNR = 36.0
MIN_PSNR_MEDIUM = 42.0  # up to 1024x1024 (icons, UI, cosmetics): visually lossless or left uncompressed
WORK = ROOT / "work/textures/lossless"
REPORT = ROOT / "reports/among-us-3d/textures/lossless_report.json"
BLOCK = 0x20000


def to_rgba32(fmt, data, w, h, mips, images):
    import numpy as np
    levels = T._levels(w, h, mips, T.SRC_BLOCK[fmt])
    per = sum(s for _, _, s in levels)
    if len(data) != per * images:
        raise ValueError(f"texture data {len(data)} != expected {per * images}")
    out, p = [], 0
    for _ in range(images):
        for i, (pw, ph, size) in enumerate(levels):
            px = np.frombuffer(T._decode(fmt, bytes(data[p:p + size]), pw, ph), np.uint8).reshape(ph, pw, 4)
            p += size
            out.append(px[:max(1, h >> i), :max(1, w >> i)][:, :, [2, 1, 0, 3]].tobytes())
    return out


def _astc(levels, dims, fmt_hdr, srgb, tag):
    """ASTC 4x4 of every level with astcenc -thorough. Returns (bytes, mip 0 PSNR in dB or None for HDR)."""
    import subprocess
    import numpy as np
    import texture2ddecoder as t2d
    from .texture_hdr_evaluation import _write_ktx
    exe = ROOT / "deps/hosttools/astcenc/bin/astcenc-avx2.exe"
    out, psnr = bytearray(), None
    for n, (px, (w, h)) in enumerate(zip(levels, dims)):
        src = WORK / f"{tag}-{n}{'.ktx' if fmt_hdr else '.tga'}"
        enc = src.with_suffix(".astc")
        if fmt_hdr:
            _write_ktx(src, np.frombuffer(px, "<f2").reshape(h, w, 4))
        else:  # 32-bit top-left TGA: rows in texture data order
            bgra = np.frombuffer(px, np.uint8).reshape(h, w, 4)[:, :, [2, 1, 0, 3]].tobytes()
            src.write_bytes(struct.pack("<BBBHHBHHHHBB", 0, 0, 2, 0, 0, 0, 0, 0, w, h, 32, 0x28) + bgra)
        subprocess.run([str(exe), "-ch" if fmt_hdr else "-cs" if srgb else "-cl", str(src), str(enc), "4x4",
                        "-thorough", "-silent", "-j", "4"], check=True)
        data = enc.read_bytes()
        if data[:4] != bytes((0x13, 0xAB, 0xA1, 0x5C)) or len(data) - 16 != -(-w // 4) * -(-h // 4) * 16:
            raise ValueError(f"unexpected astcenc output for {tag}")
        if n == 0 and not fmt_hdr:
            psnr = T._psnr(bgra, t2d.decode_astc(data[16:], w, h, 4, 4), True)
        out += data[16:]
        src.unlink(); enc.unlink()
    return bytes(out), psnr


def build(dst: Path, gfx="vulkan", log=print):
    import UnityPy, lz4.block
    from unity_data import target_offset
    from .game_apk import patch_graphics_api, ANDROID_TARGET
    from .shader_android import resolve_key, WORK as SHWORK
    t0 = time.time()
    WORK.mkdir(parents=True, exist_ok=True)
    dst.parent.mkdir(parents=True, exist_ok=True)
    trees = pickle.load(open(SHWORK / "trees" / "all.pkl", "rb"))
    env = UnityPy.load(str(T.DATA))
    files = env.file.files
    res = {n: bytearray(f.view if hasattr(f, "view") else f.bytes) for n, f in files.items() if type(f).__name__.startswith("EndianBinaryReader")}
    extra = {n: (WORK / (n.replace("/", "_") + ".extra")).open("w+b") for n in res}
    rep = {"textures": [], "shaders_applied": 0, "shaders_left": []}
    users, dead = [], []
    for obj in env.objects:
        k = obj.type.name
        if k == "Shader":
            key = resolve_key((obj.assets_file.name, obj.path_id), trees)
            tree = trees.get(key)
            if tree is None:
                rep["shaders_left"].append(list(key)); continue
            cur = obj.read_typetree()
            if cur["m_ParsedForm"]["m_Name"] != tree["m_ParsedForm"]["m_Name"]:
                raise ValueError(f"shader name mismatch at {key}")
            tree = dict(tree)
            blob = tree["compressedBlob"]
            tree["compressedBlob"] = list(blob) if isinstance(cur["compressedBlob"], list) else bytes(blob)
            obj.save_typetree(tree)
            rep["shaders_applied"] += 1
            continue
        if k not in ("Texture2D", "Cubemap", "Mesh", "Texture2DArray", "Texture3D"):
            continue
        tree = obj.read_typetree()
        sd = tree.get("m_StreamData") or {}
        node = sd.get("path", "").rsplit("/", 1)[-1]
        rng = (node, sd.get("offset", 0), sd.get("size", 0)) if node else None
        fmt = tree.get("m_TextureFormat")
        if k not in ("Texture2D", "Cubemap") or fmt not in T.SRC_BLOCK:
            if rng:
                users.append(rng)
            continue
        src = memoryview(res[node])[rng[1]:rng[1] + rng[2]] if rng else tree["image data"]
        w, h, mips = tree["m_Width"], tree["m_Height"], tree["m_MipCount"]
        # a Cubemap (Texture2D subclass) stores six faces in m_ImageCount
        images = tree.get("m_ImageCount", 1)
        if fmt == T.BC6H:
            _, data, _ = T._convert_hdr(bytes(src), w, h, mips, images)
            new_fmt, bpp = T.RGBA_HALF, 8
            data = bytes(data)
            levels, q = [], 0
            for _ in range(images):
                for m in range(mips):
                    n = max(1, w >> m) * max(1, h >> m) * 8
                    levels.append(data[q:q + n]); q += n
        else:
            new_fmt, bpp = RGBA32, 4
            levels = to_rgba32(fmt, src, w, h, mips, images)
            data = b"".join(levels)
        dims = [(max(1, w >> m), max(1, h >> m)) for _ in range(images) for m in range(mips)]
        if len(data) != sum(a * b * bpp for a, b in dims):
            raise ValueError(f"{tree['m_Name']}: unexpected decoded size {len(data)}")
        psnr = None
        if HYBRID and w * h > MAX_LOSSLESS_TEXELS:
            hdr = new_fmt == T.RGBA_HALF
            enc, psnr = _astc(levels, dims, hdr, tree["m_ColorSpace"] == 1, f"{obj.assets_file.name}-{obj.path_id}")
            if hdr or psnr >= (MIN_PSNR if w * h > 1024 * 1024 else MIN_PSNR_MEDIUM):
                new_fmt, data = (ASTC_HDR_4x4 if hdr else ASTC_4x4), enc
        tree["m_TextureFormat"] = new_fmt
        tree["m_CompleteImageSize"] = len(data) // images
        if rng:
            f = extra[node]
            f.write(bytes(-f.tell() % 16))
            off = ((len(res[node]) + 15) & ~15) + f.tell()
            f.write(data)
            tree["m_StreamData"] = {**sd, "offset": off, "size": len(data)}
            dead.append(rng)
        else:
            tree["image data"] = bytes(data)
        if isinstance(src, memoryview):
            src.release()
        obj.save_typetree(tree)
        rep["textures"].append({"name": tree["m_Name"], "type": k, "path_id": obj.path_id, "from": fmt, "to": new_fmt,
                                "size": [w, h], "mips": mips, "images": images, "bytes": len(data),
                                "astc_mip0_psnr_db": psnr and round(psnr, 2)})
    for node, off, size in dead:
        if not any(n == node and o < off + size and off < o + s for n, o, s in users):
            res[node][off:off + size] = bytes(size)
    log(f"[lossless] {len(rep['textures'])} textures, {sum(t['bytes'] for t in rep['textures'])/1e6:.0f} MB, "
        f"{rep['shaders_applied']} shaders, {time.time()-t0:.0f} s")

    def node_chunks(name):
        if name in res:
            b = res.pop(name)
            yield bytes(b)
            yield bytes(-len(b) % 16)
            f = extra[name]; f.seek(0)
            while c := f.read(16 << 20):
                yield c
            f.close()
            return
        part = bytearray(files[name].save())
        t = target_offset(bytes(part))
        if t:
            struct.pack_into("<i" if t[2] == 0 else ">i", part, t[3], ANDROID_TARGET)
        if name == "globalgamemanagers":
            part = patch_graphics_api(gfx)(bytes(part))
        yield bytes(part)

    def comp(chunk):
        c = lz4.block.compress(chunk, mode="high_compression", compression=9, store_size=False)
        return (len(chunk), len(c), 2, c) if len(c) < len(chunk) else (len(chunk), len(chunk), 0, chunk)

    nodes, blocks = [], []
    payload = WORK / "payload.tmp"
    with payload.open("wb") as pf, ThreadPoolExecutor(8) as pool:
        buf, pos = bytearray(), 0

        def flush(final=False):
            n = len(buf) if final else len(buf) // BLOCK * BLOCK
            for u, c, fl, d in pool.map(comp, [bytes(buf[i:min(i + BLOCK, n)]) for i in range(0, n, BLOCK)]):
                blocks.append((u, c, fl)); pf.write(d)
            del buf[:n]
        for name in list(files):
            pad = -pos % 16
            buf += bytes(pad); pos += pad
            start = pos
            for c in node_chunks(name):
                pos += len(c)
                for i in range(0, len(c), 32 << 20):
                    buf += c[i:i + (32 << 20)]
                    if len(buf) >= 16 << 20:
                        flush()
            nodes.append((start, pos - start, getattr(files[name], "flags", 0), name))
            log(f"  {name}: {pos-start:,}")
        flush(True)
    info = bytearray(16) + struct.pack(">i", len(blocks))
    for b in blocks:
        info += struct.pack(">IIH", *b)
    info += struct.pack(">i", len(nodes))
    for off, size, fl, name in nodes:
        info += struct.pack(">qqI", off, size, fl) + name.encode() + b"\0"
    with open(T.DATA, "rb") as f:
        raw = f.read(128)
    e1 = raw.index(b"\0", 12); e2 = raw.index(b"\0", e1 + 1)
    fmt = struct.unpack_from(">I", raw, 8)[0]
    flags = struct.unpack_from(">qIII", raw, e2 + 1)[3]
    head = raw[:e2 + 1]
    nf = (flags & ~0x3F & ~0x80) | 0x40
    hlen = len(head) + 20
    if fmt >= 7:
        hlen = (hlen + 15) & ~15
    start = hlen + len(info)
    if nf & 0x200:
        start = (start + 15) & ~15
    total = start + payload.stat().st_size
    top = bytearray(head + struct.pack(">qIII", total, len(info), len(info), nf))
    top += bytes(hlen - len(top)) + info
    top += bytes(start - len(top))
    tmp = dst.with_suffix(".tmp")
    with tmp.open("wb") as o, payload.open("rb") as p:
        o.write(top); shutil.copyfileobj(p, o, 16 << 20)
    payload.unlink()
    for n in extra:
        (WORK / (n.replace("/", "_") + ".extra")).unlink(missing_ok=True)
    tmp.replace(dst)
    rep["bundle_bytes"], rep["seconds"] = total, round(time.time() - t0)
    REPORT.write_text(json.dumps(rep, indent=1), encoding="utf-8")
    log(f"[lossless] {dst}: {total:,} bytes, {rep['seconds']} s")
    return dst
