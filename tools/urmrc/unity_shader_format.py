"""Unity 2022.3 (serialization version 202012090) shader blob records: parameter blocks and program records.

Layouts were derived from the game's D3D11 blobs and from the official editor output for D3D11, GLES3 and
Vulkan (work/shaders/reference, work/shaders/corpus). parse_* and write_* are exact inverses; round_trip()
checks that on every block of a blob, so an unknown record shape fails loudly instead of being guessed.

Parameter block:
    u32 version, u32 cb_count, cb_count x CB, u32 record_count, record_count x record
    CB:      str name, u32 size, u32 n, n x {str name, u32 type, rows, cols, is_matrix, array, offset},
             u32 struct_count, struct_count x {str name, u32 offset, array, size, n, n x member as above}
    record:  str name, u32 kind, kind-specific u32 fields (see RECORD_FIELDS)
    The first CB is the implicit nameless block of loose parameters.
Program record:
    u32 version, u32 gpu_program_type, 4 x u32 statistics, u32 keyword_count, keyword_count x str,
    u32 code_size, code (padded to 4), tail (vertex input description; kept as raw words)
"""
from __future__ import annotations

import struct

VERSION = 202012090

# kind -> field names after the kind word
RECORD_FIELDS = {
    0: ("index", "sampler", "dim_ms"),   # texture: dim_ms = TextureDimension << 1 | multisampled
    1: ("index", "flags"),               # constant buffer binding
    2: ("index", "flags"),               # (structured) buffer binding
    4: ("bind", "state"),                # inline sampler: register (Vulkan: stage|set|binding), state flags
}


class Reader:
    def __init__(self, data: bytes, pos: int = 0):
        self.data, self.pos = data, pos

    def u32(self):
        value, = struct.unpack_from("<I", self.data, self.pos)
        self.pos += 4
        return value

    def str(self):
        size = self.u32()
        if size > len(self.data) - self.pos:
            raise ValueError(f"string length {size} at {self.pos - 4} exceeds the block")
        text = self.data[self.pos:self.pos + size].decode("ascii")
        self.pos += (size + 3) & ~3
        return text


def _u32(*values):
    return struct.pack(f"<{len(values)}I", *(v & 0xFFFFFFFF for v in values))


def _str(text: str):
    data = text.encode("ascii")
    return _u32(len(data)) + data + bytes(-len(data) % 4)


def parse_params(data: bytes) -> dict:
    r = Reader(data)
    if r.u32() != VERSION:
        raise ValueError("unsupported parameter block version")
    cbs = []
    for _ in range(r.u32()):
        cb = {"name": r.str(), "size": r.u32(), "params": []}
        for _ in range(r.u32()):
            cb["params"].append({"name": r.str(), "type": r.u32(), "rows": r.u32(), "cols": r.u32(),
                                 "matrix": r.u32(), "array": r.u32(), "offset": r.u32()})
        cb["structs"] = []
        for _ in range(r.u32()):
            st = {"name": r.str(), "offset": r.u32(), "array": r.u32(), "size": r.u32(), "members": []}
            for _ in range(r.u32()):
                st["members"].append({"name": r.str(), "type": r.u32(), "rows": r.u32(), "cols": r.u32(),
                                      "matrix": r.u32(), "array": r.u32(), "offset": r.u32()})
            cb["structs"].append(st)
        cbs.append(cb)
    records = []
    for _ in range(r.u32()):
        name = r.str()
        kind = r.u32()
        if kind not in RECORD_FIELDS:
            raise ValueError(f"unknown parameter record kind {kind} ({name})")
        records.append({"name": name, "kind": kind, **{f: r.u32() for f in RECORD_FIELDS[kind]}})
    if r.pos != len(data):
        raise ValueError(f"{len(data) - r.pos} trailing bytes in parameter block")
    return {"cbs": cbs, "records": records}


def write_params(block: dict) -> bytes:
    out = bytearray(_u32(VERSION, len(block["cbs"])))
    for cb in block["cbs"]:
        out += _str(cb["name"]) + _u32(cb["size"], len(cb["params"]))
        for p in cb["params"]:
            out += _str(p["name"]) + _u32(p["type"], p["rows"], p["cols"], p["matrix"], p["array"], p["offset"])
        structs = cb.get("structs", [])
        out += _u32(len(structs))
        for st in structs:
            out += _str(st["name"]) + _u32(st["offset"], st["array"], st["size"], len(st["members"]))
            for p in st["members"]:
                out += _str(p["name"]) + _u32(p["type"], p["rows"], p["cols"], p["matrix"], p["array"], p["offset"])
    out += _u32(len(block["records"]))
    for rec in block["records"]:
        out += _str(rec["name"]) + _u32(rec["kind"], *(rec[f] for f in RECORD_FIELDS[rec["kind"]]))
    return bytes(out)


def parse_program(data: bytes) -> dict:
    r = Reader(data)
    if r.u32() != VERSION:
        raise ValueError("unsupported program record version")
    prog = {"gpu_type": r.u32(), "stats": [r.u32() for _ in range(4)]}
    prog["keywords"] = [r.str() for _ in range(r.u32())]
    size = r.u32()
    prog["code"] = data[r.pos:r.pos + size]
    if len(prog["code"]) != size:
        raise ValueError("truncated program code")
    end = (r.pos + size + 3) & ~3
    if any(data[r.pos + size:end]):
        raise ValueError("non-zero program code padding")
    tail = data[end:]
    if len(tail) % 4:
        raise ValueError("unaligned program tail")
    prog["tail"] = list(struct.unpack(f"<{len(tail) // 4}I", tail))
    return prog


def write_program(prog: dict) -> bytes:
    out = bytearray(_u32(VERSION, prog["gpu_type"], *prog["stats"], len(prog["keywords"])))
    for kw in prog["keywords"]:
        out += _str(kw)
    out += _u32(len(prog["code"])) + prog["code"]
    out += bytes(-len(out) % 4)
    return bytes(out + _u32(*prog["tail"]))


def vertex_inputs(tail):
    """Program tail: u32 channel_mask, u32 n, n x (shader channel, vertex component), then the rest."""
    mask, count = tail[0], tail[1]
    pairs = [(tail[2 + 2 * i], tail[3 + 2 * i]) for i in range(count)]
    return mask, pairs, tail[2 + 2 * count:]


# ----------------------------------------------------------------------------------------------- blobs
def blob_entries(blob: bytes):
    count, = struct.unpack_from("<I", blob)
    entries = []
    for i in range(count):
        start, size, segment = struct.unpack_from("<III", blob, 4 + 12 * i)
        if segment or start + size > len(blob):
            raise ValueError(f"unsupported shader blob entry {i}")
        entries.append(blob[start:start + size])
    return entries


def write_blob(entries) -> bytes:
    header = 4 + 12 * len(entries)
    out = bytearray(_u32(len(entries)))
    pos = header
    for e in entries:
        out += _u32(pos, len(e), 0)
        pos += len(e)
    for e in entries:
        out += e
    return bytes(out)
