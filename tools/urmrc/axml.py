"""Minimal binary AndroidManifest.xml (AXML) editor: adds <uses-permission android:name="..."/> elements.

The template APK comes from the official Unity player build; its manifest only declares INTERNET. The game's own
code on Android needs more (Unity's Application.internetReachability -> ACCESS_NETWORK_STATE, voice -> RECORD_AUDIO).
The existing INTERNET <uses-permission> element is cloned: new names are appended to the string pool (after the
resource-map range, so attribute name ids are untouched) and the cloned start/end element chunks are inserted right
after the original one. Values are checked by re-reading the result (aapt2 dump in game_apk)."""
from __future__ import annotations
import struct

RES_STRING_POOL, RES_XML_START_ELEMENT, RES_XML_END_ELEMENT = 0x0001, 0x0102, 0x0103
UTF8_FLAG = 1 << 8


def _pool(data, off):
    typ, hsz, size = struct.unpack_from("<HHI", data, off)
    assert typ == RES_STRING_POOL
    count, styles, flags, sstart, ystart = struct.unpack_from("<IIIII", data, off + 8)
    return dict(off=off, hsz=hsz, size=size, count=count, styles=styles, flags=flags, sstart=sstart, ystart=ystart)


def _read_strings(data, p):
    offs = struct.unpack_from(f"<{p['count']}I", data, p["off"] + p["hsz"])
    base = p["off"] + p["sstart"]
    out = []
    for o in offs:
        q = base + o
        if p["flags"] & UTF8_FLAG:
            n = data[q]; q += 2 if n & 0x80 else 1           # utf16 length
            n = data[q]; q += 1
            if n & 0x80: n = ((n & 0x7F) << 8) | data[q]; q += 1
            out.append(data[q:q + n].decode("utf-8"))
        else:
            n = struct.unpack_from("<H", data, q)[0]; q += 2
            if n & 0x8000: n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, q)[0]; q += 2
            out.append(data[q:q + 2 * n].decode("utf-16-le"))
    return out


def _encode(s, utf8):
    if utf8:
        b = s.encode("utf-8")
        assert len(s) < 0x80 and len(b) < 0x80
        return bytes([len(s), len(b)]) + b + b"\0"
    return struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\0\0"


def add_permissions(data: bytes, perms) -> bytes:
    data = bytearray(data)
    p = _pool(data, 8)
    assert p["styles"] == 0, "styled string pools are not supported"
    strings = _read_strings(data, p)
    new = [x for x in perms if x not in strings]
    # walk the XML chunks to find the INTERNET uses-permission element (start + end chunk)
    off = 8 + p["size"]
    chunks = []
    while off < len(data):
        typ, hsz, size = struct.unpack_from("<HHI", data, off)
        chunks.append((off, typ, size))
        off += size
    tmpl = None
    for i, (o, typ, size) in enumerate(chunks):
        if typ != RES_XML_START_ELEMENT:
            continue
        name_idx = struct.unpack_from("<I", data, o + 16 + 4)[0]
        if strings[name_idx] != "uses-permission":
            continue
        attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, o + 16 + 8)
        a0 = o + 16 + attr_start
        for k in range(attr_count):
            a = a0 + k * attr_size
            raw = struct.unpack_from("<I", data, a + 8)[0]
            if raw != 0xFFFFFFFF and strings[raw] == "android.permission.INTERNET":
                end = chunks[i + 1]
                assert end[1] == RES_XML_END_ELEMENT
                tmpl = (o, size, end[0], end[2], a - o)
        if tmpl:
            break
    assert tmpl, "INTERNET <uses-permission> not found"
    present = set()
    for (o, typ, size) in chunks:
        if typ == RES_XML_START_ELEMENT and strings[struct.unpack_from("<I", data, o + 20)[0]] == "uses-permission":
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, o + 24)
            for k in range(attr_count):
                raw = struct.unpack_from("<I", data, o + 16 + attr_start + k * attr_size + 8)[0]
                if raw != 0xFFFFFFFF: present.add(strings[raw])
    todo = [x for x in perms if x not in present]
    if not todo:
        return bytes(data)
    # 1. string pool: append the new strings
    utf8 = bool(p["flags"] & UTF8_FLAG)
    offs = list(struct.unpack_from(f"<{p['count']}I", data, p["off"] + p["hsz"]))
    sdata_start = p["off"] + p["sstart"]
    sdata = bytes(data[sdata_start:p["off"] + p["size"]])
    # strip pool padding to recompute the end of the last string
    last_end = 0
    for o2 in offs:
        q = o2
        if utf8:
            n = sdata[q]; q += 2 if n & 0x80 else 1
            n = sdata[q]; q += 1
            if n & 0x80: n = ((n & 0x7F) << 8) | sdata[q]; q += 1
            q += n + 1
        else:
            n = struct.unpack_from("<H", sdata, q)[0]; q += 2
            if n & 0x8000: n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", sdata, q)[0]; q += 2
            q += 2 * n + 2
        last_end = max(last_end, q)
    sdata = bytearray(sdata[:last_end])
    idx = {}
    for s in todo:
        if s in strings:
            idx[s] = strings.index(s); continue
        offs.append(len(sdata)); idx[s] = len(offs) - 1
        sdata += _encode(s, utf8)
    while len(sdata) % 4: sdata += b"\0"
    count = len(offs)
    hdr = bytearray(data[p["off"]:p["off"] + p["hsz"]])
    sstart = p["hsz"] + 4 * count
    size = sstart + len(sdata)
    struct.pack_into("<HHI", hdr, 0, RES_STRING_POOL, p["hsz"], size)
    struct.pack_into("<IIIII", hdr, 8, count, 0, p["flags"], sstart, 0)
    pool = bytes(hdr) + struct.pack(f"<{count}I", *offs) + bytes(sdata)
    # 2. cloned elements after the INTERNET one
    so, ssize, eo, esize, attr_rel = tmpl
    start_chunk, end_chunk = bytes(data[so:so + ssize]), bytes(data[eo:eo + esize])
    clones = b""
    for s in todo:
        c = bytearray(start_chunk)
        struct.pack_into("<I", c, attr_rel + 8, idx[s])        # rawValue
        struct.pack_into("<I", c, attr_rel + 16, idx[s])       # typedValue.data (TYPE_STRING)
        clones += bytes(c) + end_chunk
    insert_at = eo + esize
    body = bytes(data[8 + p["size"]:insert_at]) + clones + bytes(data[insert_at:])
    out = bytearray(data[:8]) + pool + body
    struct.pack_into("<I", out, 4, len(out))
    return bytes(out)


RES_XML_RESOURCE_MAP, TYPE_INT_DEC, TYPE_INT_BOOLEAN = 0x0180, 0x10, 0x12


def set_application_bool(data: bytes, name: str, res_id: int, value: bool) -> bytes:
    return _set_application(data, name, res_id, TYPE_INT_BOOLEAN, 0xFFFFFFFF if value else 0)


def set_application_int(data: bytes, name: str, res_id: int, value: int) -> bytes:
    return _set_application(data, name, res_id, TYPE_INT_DEC, value)


def _set_application(data: bytes, name: str, res_id: int, kind: int, value: int) -> bytes:
    """Adds the attribute android:<name> (framework resource id res_id) to <application>.

    The name goes at the end of the string pool and the resource map is padded with zeros up to it, so no existing
    index moves; attributes stay sorted by resource id, which the platform's parser relies on."""
    p = _pool(data, 8)
    assert p["styles"] == 0, "styled string pools are not supported"
    strings = _read_strings(data, p)
    assert name not in strings, f"{name} is already in the manifest"
    utf8 = bool(p["flags"] & UTF8_FLAG)
    sdata = b""
    offs = []
    for s in strings + [name]:
        offs.append(len(sdata))
        sdata += _encode(s, utf8)
    sdata += b"\0" * (-len(sdata) % 4)
    sstart = p["hsz"] + 4 * len(offs)
    pool = (struct.pack("<HHI", RES_STRING_POOL, p["hsz"], sstart + len(sdata))
            + struct.pack("<IIIII", len(offs), 0, p["flags"], sstart, 0)
            + bytes(data[p["off"] + 28:p["off"] + p["hsz"]]) + struct.pack(f"<{len(offs)}I", *offs) + sdata)
    ns = strings.index("http://schemas.android.com/apk/res/android")
    name_idx, ids, done, body = len(strings), [], False, b""
    off = 8 + p["size"]
    while off < len(data):
        typ, hsz, size = struct.unpack_from("<HHI", data, off)
        chunk = bytes(data[off:off + size])
        off += size
        if typ == RES_XML_RESOURCE_MAP:
            ids = list(struct.unpack_from(f"<{(size - hsz) // 4}I", chunk, hsz))
            ids += [0] * (name_idx - len(ids)) + [res_id]
            chunk = struct.pack("<HHI", typ, hsz, hsz + 4 * len(ids)) + struct.pack(f"<{len(ids)}I", *ids)
        elif typ == RES_XML_START_ELEMENT and strings[struct.unpack_from("<I", chunk, 20)[0]] == "application":
            assert ids and not done
            attr_start, attr_size, count = struct.unpack_from("<HHH", chunk, 24)
            assert attr_size == 20 and struct.unpack_from("<HHH", chunk, 30) == (0, 0, 0)     # no id/class/style index
            a0 = 16 + attr_start
            attrs = [chunk[a0 + 20 * k:a0 + 20 * (k + 1)] for k in range(count)]
            key = lambda a: ids[struct.unpack_from("<I", a, 4)[0]] or 0xFFFFFFFF
            attrs.append(struct.pack("<IIIHBBI", ns, name_idx, 0xFFFFFFFF, 8, 0, kind, value))
            attrs.sort(key=key)
            chunk = bytearray(chunk[:a0] + b"".join(attrs) + chunk[a0 + 20 * count:])
            struct.pack_into("<I", chunk, 4, len(chunk))
            struct.pack_into("<H", chunk, 28, count + 1)
            chunk, done = bytes(chunk), True
        body += chunk
    assert done, "<application> not found"
    out = bytearray(data[:8]) + pool + body
    struct.pack_into("<I", out, 4, len(out))
    return bytes(out)
