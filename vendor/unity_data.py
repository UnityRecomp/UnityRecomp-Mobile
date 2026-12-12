"""Unity data conversion for the Windows player (works on copies only).

  unpack  BUNDLE OUT_DIR     extracts a UnityFS bundle (data.unity3d) into loose files
  target  FILE... --to N     rewrites the build target of serialized files (19 = StandaloneWindows64)
  info    FILE...            prints version, build target and object count of serialized files

usage: python -I unity_data.py unpack data.unity3d OUT
       python -I unity_data.py target OUT/* --to 19
"""
import argparse, lzma, os, struct, sys
from pathlib import Path, PurePosixPath
import re
import shutil
from tempfile import NamedTemporaryFile


# ---- LZ4 block format (pure Python, no dependency) ---------------------------

def lz4_block_decompress(src, size):
    dst = bytearray()
    i, n = 0, len(src)
    while i < n:
        token = src[i]
        i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                b = src[i]
                i += 1
                lit += b
                if b != 255:
                    break
        if i + lit > n or len(dst) + lit > size:
            raise ValueError("LZ4 literal exceeds block")
        dst += src[i:i + lit]
        i += lit
        if i >= n:
            break
        if i + 2 > n:
            raise ValueError("Truncated LZ4 offset")
        off = src[i] | (src[i + 1] << 8)
        if not 0 < off <= len(dst):
            raise ValueError("Invalid LZ4 match offset")
        i += 2
        ml = token & 15
        if ml == 15:
            while True:
                b = src[i]
                i += 1
                ml += b
                if b != 255:
                    break
        ml += 4
        if len(dst) + ml > size:
            raise ValueError("LZ4 match exceeds block")
        start = len(dst) - off
        if off >= ml:
            dst += dst[start:start + ml]
        else:
            for k in range(ml):
                dst.append(dst[start + k])
    if len(dst) != size:
        raise ValueError("LZ4: got %d bytes, expected %d" % (len(dst), size))
    return bytes(dst)


def decompress(data, kind, size):
    if kind == 0:
        if len(data) != size:
            raise ValueError("Uncompressed block size mismatch")
        return data
    if kind == 1:
        props, dict_size = data[0], struct.unpack_from("<I", data, 1)[0]
        lc, rem = props % 9, props // 9
        lp, pb = rem % 5, rem // 5
        dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
                                                               "lc": lc, "lp": lp, "pb": pb}])
        result = dec.decompress(data[5:], size + 1)
        if len(result) != size:
            raise ValueError("LZMA block size mismatch")
        return result
    if kind in (2, 3):
        return lz4_block_decompress(data, size)
    raise ValueError("compression %d" % kind)


# ---- UnityFS -------------------------------------------------------------------

def cstr(buf, p):
    e = buf.index(b"\0", p)
    return buf[p:e].decode(), e + 1


def parse_bundle(d):
    """Returns (fmt, player_ver, engine_ver, flags, nodes, stream) of a UnityFS bundle."""
    sig, p = cstr(d, 0)
    if sig != "UnityFS":
        raise SystemExit("not a UnityFS bundle: " + sig)
    fmt = struct.unpack_from(">I", d, p)[0]
    p += 4
    player_ver, p = cstr(d, p)
    engine_ver, p = cstr(d, p)
    total, csize, usize, flags = struct.unpack_from(">qIII", d, p)
    p += 20
    if fmt >= 7:
        p = (p + 15) & ~15
    if total != len(d) or not 0 < csize <= total - p:
        raise ValueError("UnityFS header size mismatch")
    if flags & 0x80:
        info_raw = d[len(d) - csize:]
        data_start = p
    else:
        info_raw = d[p:p + csize]
        data_start = p + csize
    if flags & 0x200:
        data_start = (data_start + 15) & ~15
    data_end = len(d) - csize if flags & 0x80 else len(d)
    info = decompress(info_raw, flags & 0x3F, usize)
    q = 16
    nblocks = struct.unpack_from(">i", info, q)[0]
    q += 4
    if not 0 <= nblocks <= (len(info) - q) // 10:
        raise ValueError("UnityFS block directory is out of bounds")
    blocks = []
    for _ in range(nblocks):
        u, c, f = struct.unpack_from(">IIH", info, q)
        q += 10
        blocks.append((u, c, f))
    nnodes = struct.unpack_from(">i", info, q)[0]
    q += 4
    if not 0 <= nnodes <= (len(info) - q) // 21:
        raise ValueError("UnityFS node directory is out of bounds")
    nodes = []
    names = set()
    stream_size = sum(u for u, _, _ in blocks)
    for _ in range(nnodes):
        off, size, f = struct.unpack_from(">qqI", info, q)
        q += 20
        name, q = cstr(info, q)
        path = PurePosixPath(name.replace("\\", "/"))
        if (path.is_absolute() or not path.parts or ".." in path.parts or
                any(re.search(r'[<>:"|?*\x00-\x1f]', part) or part.endswith((" ", ".")) or
                    re.fullmatch(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]",
                                 part.partition(".")[0].rstrip().upper()) for part in path.parts)):
            raise ValueError("Unsafe UnityFS node name")
        normalized = path.as_posix().casefold()
        if normalized in names or not 0 <= off <= off + size <= stream_size:
            raise ValueError("Invalid or duplicate UnityFS node")
        names.add(normalized)
        nodes.append((off, size, f, name))
    stream = bytearray()
    p = data_start
    for u, c, f in blocks:
        if p + c > data_end:
            raise ValueError("UnityFS block crosses the packed data boundary")
        stream += decompress(d[p:p + c], f & 0x3F, u)
        p += c
    return fmt, player_ver, engine_ver, flags, nodes, stream, nblocks


def unpack(bundle, out):
    fmt, _, engine_ver, _, nodes, stream, nblocks = parse_bundle(Path(bundle).read_bytes())
    print("UnityFS v%d, engine %s, %d blocks, %d files" % (fmt, engine_ver, nblocks, len(nodes)))
    root = Path(out).resolve()
    root.mkdir(parents=True, exist_ok=True)
    for off, size, f, name in nodes:
        target = root / name.replace("\\", "/")
        if not target.resolve().is_relative_to(root):
            raise ValueError("UnityFS node escapes the output directory")
        target.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(dir=target.parent, delete=False) as temporary:
            staged = Path(temporary.name)
            try:
                temporary.write(memoryview(stream)[off:off + size])
                temporary.close()
                os.replace(staged, target)
            finally:
                temporary.close()
                staged.unlink(missing_ok=True)
        print("  %-40s %10d" % (name, size))
    return [n[3] for n in nodes]


def retarget_bundle(src, dst, to, block=0x20000, patches=None, lz4=False, lz4hc=False):
    """Copies a UnityFS bundle with the build target of its serialized files
    rewritten to `to`; the copy is written uncompressed (same files, same
    order, same offsets). Returns the number of retargeted files."""
    fmt, player_ver, engine_ver, flags, nodes, stream, _ = parse_bundle(Path(src).read_bytes())
    changed = 0
    for off, size, f, name in nodes:
        part = bytes(stream[off:off + size])
        t = target_offset(part)
        if not t:
            continue
        _, _, endian, toff = t
        fm = "<i" if endian == 0 else ">i"
        if struct.unpack_from(fm, part, toff)[0] != to:
            struct.pack_into(fm, stream, off + toff, to)
            changed += 1
    # same-size content patches of named serialized files: {node name: fn(bytes) -> bytes}
    for off, size, f, name in nodes:
        if patches and name in patches:
            new = patches[name](bytes(stream[off:off + size]))
            if len(new) != size:
                raise ValueError("patch changed the size of " + name)
            if new != bytes(stream[off:off + size]):
                stream[off:off + size] = new
                changed += 1
    if not changed:
        if os.path.abspath(src) != os.path.abspath(dst):
            with open(src, "rb") as a, open(dst, "wb") as b:
                b.write(a.read())
        return 0
    blocks = []
    payload = []
    for i in range(0, len(stream), block):
        chunk = bytes(stream[i:i + block])
        if lz4 or lz4hc:
            import lz4.block
            if lz4hc:
                comp = lz4.block.compress(chunk, mode="high_compression", compression=4, store_size=False)
            else:
                comp = lz4.block.compress(chunk, store_size=False)
            if len(comp) < len(chunk):
                blocks.append((len(chunk), len(comp), 2)); payload.append(comp); continue
        blocks.append((len(chunk), len(chunk), 0)); payload.append(chunk)
    stream = b"".join(payload)
    info = bytearray(16) + struct.pack(">i", len(blocks))
    for u, c, f in blocks:
        info += struct.pack(">IIH", u, c, f)
    info += struct.pack(">i", len(nodes))
    for off, size, f, name in nodes:
        info += struct.pack(">qqI", off, size, f) + name.encode() + b"\0"
    head = b"UnityFS\0" + struct.pack(">I", fmt) + player_ver.encode() + b"\0" + engine_ver.encode() + b"\0"
    new_flags = (flags & ~0x3F & ~0x80) | 0x40  # uncompressed, directory right after the header
    hlen = len(head) + 20
    if fmt >= 7:
        hlen = (hlen + 15) & ~15
    data_start = hlen + len(info)
    if new_flags & 0x200:
        data_start = (data_start + 15) & ~15
    total = data_start + len(stream)
    out = bytearray(head + struct.pack(">qIII", total, len(info), len(info), new_flags))
    out += bytes(hlen - len(out)) + info
    out += bytes(data_start - len(out)) + stream
    with open(dst, "wb") as w:
        w.write(out)
    return changed


# ---- serialized files ------------------------------------------------------------

def serialized_header(d, file_length=None):
    """Returns (version, endian, meta_start) or None when d is not a serialized file."""
    if len(d) < 20:
        return None
    actual_length = len(d) if file_length is None else file_length
    meta_size, file_size, version, data_off = struct.unpack_from(">IIII", d, 0)
    if version < 9 or version > 30:
        return None
    endian = d[16]
    p = 20
    if endian not in (0, 1):
        return None
    if version >= 22:
        if len(d) < 48:
            return None
        meta_size, file_size, data_off = struct.unpack_from(">IQQ", d, 20)
        p = 48
    limit = p + meta_size
    if file_size != actual_length or not p + 5 <= limit <= data_off <= file_size:
        return None
    return version, endian, p, limit


def target_offset(d, file_length=None):
    h = serialized_header(d, file_length)
    if not h:
        return None
    version, endian, p, limit = h
    ver_end = d.find(b"\0", p, min(limit, p + 128))
    if ver_end < p or ver_end + 5 > min(limit, len(d)):
        return None
    try:
        unity_version = d[p:ver_end].decode("ascii")
    except UnicodeDecodeError:
        return None
    if not re.fullmatch(r"\d+\.\d+\.\d+[^\s]*", unity_version):
        return None
    return unity_version, version, endian, ver_end + 1


def info(paths):
    for path in paths:
        if os.path.isdir(path):
            continue
        with open(path, "rb") as asset:
            d = asset.read(180)
            t = target_offset(d, os.fstat(asset.fileno()).st_size)
        if not t:
            print("%-50s (not a serialized file)" % os.path.basename(path))
            continue
        uv, version, endian, off = t
        fmt = "<i" if endian == 0 else ">i"
        print("%-50s format %d, %s, build target %d" % (os.path.basename(path), version, uv,
                                                        struct.unpack_from(fmt, d, off)[0]))


def retarget(paths, to):
    for path in paths:
        if os.path.isdir(path):
            continue
        with open(path, "r+b") as asset:
            header = asset.read(180)
            t = target_offset(header, os.fstat(asset.fileno()).st_size)
            if not t:
                continue
            _, _, endian, off = t
            fmt = "<i" if endian == 0 else ">i"
            old = struct.unpack_from(fmt, header, off)[0]
            if old == to:
                continue
            asset.seek(off)
            asset.write(struct.pack(fmt, to))
            print("%-50s build target %d -> %d" % (os.path.basename(path), old, to))


def join_splits(parts, destination, *, replace_existing=False):
    """Stream a complete split group into the destination. Sources stay untouched."""
    destination = Path(destination).resolve()
    indexed = {}
    source_base = None
    for path in map(Path, parts):
        path = path.resolve(strict=True)
        match = re.fullmatch(r"(.+)\.split(\d+)", path.name)
        if not match:
            raise ValueError(f"Invalid split part: {path}")
        base = path.with_name(match[1])
        index = int(match[2])
        if (source_base is not None and source_base != base) or index in indexed or path == destination:
            raise ValueError("Mixed, duplicate or aliased split parts")
        source_base = base
        indexed[index] = path
    if not indexed or sorted(indexed) != list(range(len(indexed))):
        raise ValueError("Split parts must form a contiguous sequence starting at .split0")
    if destination.exists() and not replace_existing:
        raise FileExistsError(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=destination.parent, delete=False) as tmp:
        name = Path(tmp.name)
        try:
            for index in range(len(indexed)):
                with indexed[index].open("rb") as part:
                    shutil.copyfileobj(part, tmp, 1 << 20)
            tmp.close()
            if replace_existing:
                os.replace(name, destination)
            else:
                # Publish without overwriting a destination created during the copy.
                os.link(name, destination)
        finally:
            tmp.close()
            name.unlink(missing_ok=True)
    return destination


def bundle_crc(path):
    """Unity's AssetBundle CRC: CRC32 of the uncompressed bundle data."""
    import zlib
    return zlib.crc32(bytes(parse_bundle(open(path, "rb").read())[5]))


def addressables_catalog(src, dst, bundles):
    """Copies an Addressables JSON catalog (catalog.json) for converted bundles.

    `bundles` maps a bundle file name to (original path, converted path). The
    catalog keeps each bundle's integrity CRC in its AssetBundleRequestOptions;
    for every converted bundle the original is first checked against the
    developer's CRC (a mismatch aborts: the input is not what the game
    shipped), then the copy gets the CRC and size of the converted file, so
    the player keeps verifying every bundle it loads. A CRC of 0 (check
    disabled by the developer) stays 0. Everything else is kept byte for byte.
    Returns the number of updated entries."""
    import base64, json, re
    cat = json.load(open(src, encoding="utf-8"))
    ids = cat["m_InternalIds"]
    ex = bytearray(base64.b64decode(cat["m_ExtraDataString"]))
    en = bytearray(base64.b64decode(cat["m_EntryDataString"]))
    n = struct.unpack_from("<i", en, 0)[0]
    stride = (len(en) - 4) // (4 * n) if n else 7
    if stride != 7 or 4 + n * 28 != len(en):
        raise SystemExit("catálogo Addressables em formato desconhecido (%s)" % src)
    edits = {}  # object offset -> (json offset, old json bytes, new json bytes)
    for e in range(n):
        iid, _, _, _, data, _, _ = struct.unpack_from("<7i", en, 4 + 28 * e)
        name = ids[iid].replace("\\", "/").rsplit("/", 1)[-1] if 0 <= iid < len(ids) else ""
        if data < 0 or name not in bundles or data in edits:
            continue
        p = data + 1
        p += 1 + ex[p]                     # assembly name (byte length + bytes)
        tlen = ex[p]
        tname = bytes(ex[p + 1:p + 1 + tlen]).decode("utf-8", "replace")
        p += 1 + tlen
        if not tname.endswith("AssetBundleRequestOptions"):
            continue
        jlen = struct.unpack_from("<i", ex, p)[0]
        old = bytes(ex[p + 4:p + 4 + jlen])
        text = old.decode("utf-16-le")
        crc = int(re.search(r'"m_Crc":(\d+)', text).group(1))
        orig, conv = bundles[name]
        if crc and bundle_crc(orig) != crc:
            raise SystemExit("%s: o bundle original não confere com o CRC do catálogo (%08x); nada convertido" % (name, crc))
        new_crc = bundle_crc(conv) if crc else 0
        text = re.sub(r'"m_Crc":\d+', '"m_Crc":%d' % new_crc, text, count=1)
        text = re.sub(r'"m_BundleSize":\d+', '"m_BundleSize":%d' % os.path.getsize(conv), text, count=1)
        edits[data] = (p + 4, old, text.encode("utf-16-le"))
    if not edits:
        if os.path.abspath(src) != os.path.abspath(dst):
            open(dst, "wb").write(open(src, "rb").read())
        return 0
    out, shifts, last = bytearray(), [], 0
    for obj in sorted(edits):
        jo, old, new = edits[obj]
        out += ex[last:jo - 4] + struct.pack("<i", len(new)) + new
        last = jo + len(old)
        shifts.append((obj, len(new) - len(old)))
    out += ex[last:]
    for e in range(n):
        off = 4 + 28 * e + 16
        d = struct.unpack_from("<i", en, off)[0]
        if d >= 0:
            struct.pack_into("<i", en, off, d + sum(s for o, s in shifts if o < d))
    cat["m_ExtraDataString"] = base64.b64encode(bytes(out)).decode()
    cat["m_EntryDataString"] = base64.b64encode(bytes(en)).decode()
    raw = open(src, encoding="utf-8").read()
    for k in ("m_ExtraDataString", "m_EntryDataString"):  # replace in place: keep the rest of the file as is
        raw = re.sub(r'("%s":")[^"]*(")' % k, lambda m, v=cat[k]: m.group(1) + v + m.group(2), raw, count=1)
    open(dst, "w", encoding="utf-8").write(raw)
    return len(edits)


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("unpack")
    u.add_argument("bundle")
    u.add_argument("out")
    t = sub.add_parser("target")
    t.add_argument("files", nargs="+")
    t.add_argument("--to", type=int, default=19)
    i = sub.add_parser("info")
    i.add_argument("files", nargs="+")
    join = sub.add_parser("join")
    join.add_argument("output")
    join.add_argument("parts", nargs="+")
    bundle = sub.add_parser("target-bundle")
    bundle.add_argument("input")
    bundle.add_argument("output")
    bundle.add_argument("--to", type=int, default=19)
    a = ap.parse_args()
    if a.cmd == "unpack":
        unpack(a.bundle, a.out)
    elif a.cmd == "target":
        retarget(a.files, a.to)
    elif a.cmd == "join":
        print(join_splits(a.parts, a.output))
    elif a.cmd == "target-bundle":
        if Path(a.input).resolve() == Path(a.output).resolve():
            ap.error("target-bundle requires a separate output file")
        print(f"{retarget_bundle(a.input, a.output, a.to)} serialized nodes retargeted")
    else:
        info(a.files)


if __name__ == "__main__":
    main()
