"""Texture conversion for Android (urm.bat textures).

The Windows build stores 311 Texture2D objects in desktop block formats: DXT1 (117), DXT5 (180), BC7 (10) and
BC6H (4, HDR lightmaps). Android GLES3/Vulkan guarantees ETC2/EAC; BC formats are optional on mobile GPUs.
Conversion (every mip level, block-padded dimensions kept, channel order verified):
  DXT1 (RGB)        -> ETC2_RGB      (45)
  DXT5 (RGBA)       -> ETC2_RGBA8    (47)
  BC7  (RGBA)       -> ETC2_RGBA8    (47)
  BC6H (HDR, half)  -> RGBAHalf       (17), preserving all decoded RGB half bits
ETC2 levels are compared with the decoded original (PSNR per texture). HDR levels report their linear RGB range.
The Steam copy is read-only; the converted bundle is written to work/textures/data.unity3d. Texture objects keep
their path IDs, names, dimensions, mip counts, color space, wrap/filter settings, so material references are
unchanged.
"""
from __future__ import annotations
import json
import math
import subprocess
import sys
import time
from functools import lru_cache
from pathlib import Path

from . import ROOT

sys.path.insert(0, str(ROOT / "deps/python"))

DATA = ROOT / "work/among-us-3d/steam-copy/AmongUs3D_Data/data.unity3d"
WORK = ROOT / "work/textures"
OUT = WORK / "data.unity3d"
REPORT = ROOT / "reports/among-us-3d/textures"

DXT1, DXT5, BC6H, BC7 = 10, 12, 24, 25
ETC2_RGB, ETC2_RGBA8 = 45, 47
RGBA_HALF = 17
SRC_BLOCK = {DXT1: 8, DXT5: 16, BC6H: 16, BC7: 16}
DST = {DXT1: (ETC2_RGB, 8), DXT5: (ETC2_RGBA8, 16), BC7: (ETC2_RGBA8, 16)}


def _levels(w, h, mips, block_bytes):
    out = []
    for i in range(mips):
        lw, lh = max(1, w >> i), max(1, h >> i)
        bw, bh = (lw + 3) // 4, (lh + 3) // 4
        out.append((bw * 4, bh * 4, bw * bh * block_bytes))
    return out


def _decode(fmt, data, w, h):
    import texture2ddecoder as t2d
    return {DXT1: t2d.decode_bc1, DXT5: t2d.decode_bc3, BC7: t2d.decode_bc7}[fmt](data, w, h)  # BGRA


def _bgra_to_rgba(b: bytes) -> bytes:
    a = bytearray(b)
    a[0::4], a[2::4] = b[2::4], b[0::4]
    return bytes(a)


def _psnr(x: bytes, y: bytes, alpha: bool) -> float:
    import numpy as np
    a = np.frombuffer(x, np.uint8).reshape(-1, 4).astype(np.int32)
    b = np.frombuffer(y, np.uint8).reshape(-1, 4).astype(np.int32)
    ch = slice(0, 4) if alpha else slice(0, 3)
    mse = float(((a[:, ch] - b[:, ch]) ** 2).mean())
    return 99.0 if mse == 0 else 10 * math.log10(255 * 255 / mse)


@lru_cache(maxsize=1)
def _bc6h_decoder():
    import ctypes
    source = Path(__file__).with_name("bc6h_decode.c")
    include = ROOT / "deps/src/bcdec"
    header = include / "bcdec.h"
    if not header.is_file():
        raise FileNotFoundError(f"missing BC6H decoder dependency: {header}")
    compiler = ROOT / "deps/hosttools/ziglang/zig.exe"
    library = WORK / "bc6h_decode.dll"
    WORK.mkdir(parents=True, exist_ok=True)
    if not library.exists() or library.stat().st_mtime_ns < max(
            source.stat().st_mtime_ns, header.stat().st_mtime_ns):
        subprocess.run([str(compiler), "cc", "-shared", "-O2", "-I", str(include),
                        str(source), "-o", str(library)], check=True)
    decode = ctypes.CDLL(str(library)).decode_bc6h_rgba_half
    decode.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint]
    decode.restype = None
    return decode


def _convert_hdr(data, w, h, mips, images):
    import ctypes
    import numpy as np
    levels = _levels(w, h, mips, SRC_BLOCK[BC6H])
    expected = images * sum(size for _, _, size in levels)
    if len(data) != expected:
        raise ValueError(f"BC6H data has {len(data)} bytes, expected {expected}")
    decode = _bc6h_decoder()
    out = bytearray()
    lo, hi = math.inf, -math.inf
    offset = 0
    for _ in range(images):
        for mip, (_, _, size) in enumerate(levels):
            width, height = max(1, w >> mip), max(1, h >> mip)
            pixels = np.empty((height, width, 4), dtype="<f2")
            source = data[offset:offset + size]
            decode(source, ctypes.c_void_p(pixels.ctypes.data), width, height)
            offset += size
            rgb = pixels[:, :, :3]
            lo = min(lo, float(rgb.min()))
            hi = max(hi, float(rgb.max()))
            out.extend(memoryview(pixels).cast("B"))
    return RGBA_HALF, out, {"min_linear_rgb": lo, "max_linear_rgb": hi}


def convert_texture(fmt, data: bytes, w, h, mips, images=1):
    """Returns (new_format, new_bytes, min_psnr)."""
    import etcpak
    import texture2ddecoder as t2d
    dst_fmt, dst_block = DST[fmt]
    src_lv = _levels(w, h, mips, SRC_BLOCK[fmt])
    per_image = sum(s for _, _, s in src_lv)
    if len(data) < per_image * images:
        raise ValueError(f"texture data {len(data)} < expected {per_image * images}")
    out = bytearray()
    worst = 99.0
    mip0 = None
    for img in range(images):
        p = img * per_image
        for lw, lh, size in src_lv:
            bgra = _decode(fmt, data[p:p + size], lw, lh)
            p += size
            rgba = _bgra_to_rgba(bgra)
            if dst_fmt == ETC2_RGB:
                enc = etcpak.compress_etc2_rgb(rgba, lw, lh)
                back = t2d.decode_etc2(enc, lw, lh)
            else:
                enc = etcpak.compress_etc2_rgba(rgba, lw, lh)
                back = t2d.decode_etc2a8(enc, lw, lh)
            if len(enc) != (lw // 4) * (lh // 4) * dst_block:
                raise ValueError("unexpected encoded size")
            q = _psnr(bgra, back, dst_fmt == ETC2_RGBA8)
            worst = min(worst, q)
            if mip0 is None:
                mip0 = q
            out += enc
    return dst_fmt, bytes(out), (worst, mip0)


def run(log=print, limit=None):
    import UnityPy
    WORK.mkdir(parents=True, exist_ok=True)
    REPORT.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    env = UnityPy.load(str(DATA))
    rep = {"converted": [], "not_converted": [], "totals": {}}
    n = 0
    for obj in env.objects:
        if obj.type.name != "Texture2D":
            continue
        tree = obj.read_typetree()
        fmt = tree["m_TextureFormat"]
        if fmt not in SRC_BLOCK:
            continue
        name = tree["m_Name"]
        if limit is not None and n >= limit:
            continue
        tex = obj.read()
        raw = bytes(tex.get_image_data() if hasattr(tex, "get_image_data") else tex.image_data)
        dims = tree["m_Width"], tree["m_Height"], tree["m_MipCount"], tree.get("m_ImageCount", 1)
        if fmt == BC6H:
            if tree["m_ColorSpace"] != 0:
                raise ValueError(f"{name}: expected linear BC6H")
            new_fmt, data, metrics = _convert_hdr(raw, *dims)
            data = bytes(data)
        else:
            new_fmt, data, psnr = convert_texture(fmt, raw, *dims)
            metrics = {"min_psnr_db": round(psnr[0], 2), "mip0_psnr_db": round(psnr[1], 2)}
        tree["m_TextureFormat"] = new_fmt
        tree["image data"] = data
        tree["m_CompleteImageSize"] = len(data) // max(1, tree.get("m_ImageCount", 1))
        tree["m_StreamData"] = {"offset": 0, "size": 0, "path": ""}
        obj.save_typetree(tree)
        rep["converted"].append({"name": name, "path_id": obj.path_id, "from": fmt, "to": new_fmt,
                                 "size": [tree["m_Width"], tree["m_Height"]], "mips": tree["m_MipCount"],
                                 "bytes": len(data), **metrics})
        n += 1
    rep["totals"] = {"converted": len(rep["converted"]), "not_converted": len(rep["not_converted"]),
                     "hdr": sum(c["to"] == RGBA_HALF for c in rep["converted"]),
                     "min_psnr_db": min((c["min_psnr_db"] for c in rep["converted"] if "min_psnr_db" in c), default=None),
                     "min_mip0_psnr_db": min((c["mip0_psnr_db"] for c in rep["converted"] if "mip0_psnr_db" in c), default=None),
                     "seconds": None}
    if limit is None:
        OUT.write_bytes(env.file.save(packer="none"))
        rep["output"] = str(OUT)
    rep["totals"]["seconds"] = round(time.time() - t0, 1)
    (REPORT / "textures_report.json").write_text(json.dumps(rep, indent=1), encoding="utf-8")
    log(json.dumps(rep["totals"], indent=1))
    return rep
