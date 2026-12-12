"""Rebuild the D3D11 reflection (RDEF chunk) that Unity strips from player DXBC.

The game's DXBC containers carry only ISGN/OSGN/SHDR|SHEX (+SFI0). Unity keeps the reflection it needs in
its own serialized parameters: the pass's m_CommonParameters plus one parameter block per variant
(unity_shader_format.parse_params). stage_resources() merges both into one description; build_rdef()
writes it as a D3D11 RDEF chunk (constant buffers with variables and types, resource bindings), and
with_rdef() inserts it into the container. HLSLcc then names every uniform, block, texture and sampler
exactly as the HLSL source did.
"""
from __future__ import annotations

import struct

# D3D_SHADER_VARIABLE_CLASS / TYPE
SVC_SCALAR, SVC_VECTOR, SVC_MATRIX_COLUMNS, SVC_STRUCT = 0, 1, 3, 5
SVT_BOOL, SVT_INT, SVT_FLOAT, SVT_UINT = 1, 2, 3, 19
# Unity ShaderParamType -> D3D variable type
UNITY_TYPE = {0: SVT_FLOAT, 1: SVT_INT, 2: SVT_UINT}
# D3D_SHADER_INPUT_TYPE
SIT_CBUFFER, SIT_TEXTURE, SIT_SAMPLER, SIT_STRUCTURED = 0, 2, 3, 5
# Unity TextureDimension -> D3D_SRV_DIMENSION
SRV_DIM = {2: 4, 3: 8, 4: 9, 5: 5, 6: 10}
SRV_DIM_MS = {2: 6, 5: 7}
PROGRAM_TARGET = {0: 0xFFFF, 1: 0xFFFE, 2: 0x4753, 3: 0x4853, 4: 0x4453, 5: 0x4353}


def _var(name, type_, rows, cols, matrix, array, offset):
    return {"name": name, "type": type_, "rows": rows, "cols": cols, "matrix": matrix, "array": array,
            "offset": offset}


def stage_resources(common: dict, block: dict | None, names: dict) -> dict:
    """common: m_CommonParameters (type tree); block: parse_params() of the variant block or None."""
    cbs, bindings, textures, buffers, samplers = {}, {}, {}, {}, []

    def cb_entry(name, size):
        cb = cbs.setdefault(name, {"size": size, "vars": {}, "structs": {}})
        cb["size"] = max(cb["size"], size)
        return cb

    for cb in common["m_ConstantBuffers"]:
        entry = cb_entry(names[cb["m_NameIndex"]], cb["m_Size"])
        for p in cb["m_VectorParams"]:
            n = names[p["m_NameIndex"]]
            entry["vars"][n] = _var(n, p["m_Type"], 1, p["m_Dim"], 0, p["m_ArraySize"], p["m_Index"])
        for p in cb["m_MatrixParams"]:
            n = names[p["m_NameIndex"]]
            entry["vars"][n] = _var(n, p["m_Type"], p["m_RowCount"], p.get("m_ColumnCount", 4), 1,
                                    p["m_ArraySize"], p["m_Index"])
        for s in cb.get("m_StructParams", []):
            raise ValueError("common struct parameters are not supported yet")
    for b in common["m_ConstantBufferBindings"]:
        bindings[names[b["m_NameIndex"]]] = b["m_Index"]
    for t in common["m_TextureParams"]:
        textures[names[t["m_NameIndex"]]] = {"index": t["m_Index"], "sampler": t["m_SamplerIndex"],
                                             "dim": t["m_Dim"], "ms": int(t["m_MultiSampled"])}
    for b in common["m_BufferParams"]:
        buffers[names[b["m_NameIndex"]]] = {"index": b["m_Index"], "flags": b.get("m_ArraySize", 0)}
    for s in common["m_Samplers"]:
        samplers.append({"state": s["sampler"], "bind": s["bindPoint"]})   # SamplerParameter {sampler, bindPoint}
    if common.get("m_VectorParams") or common.get("m_MatrixParams") or common.get("m_UAVParams"):
        raise ValueError("loose D3D11 parameters or UAVs are not supported yet")

    if block is not None:
        for i, cb in enumerate(block["cbs"]):
            if i == 0:
                if cb["name"] or cb["size"] or cb["params"] or cb.get("structs"):
                    raise ValueError("unexpected loose parameters in a D3D11 block")
                continue
            entry = cb_entry(cb["name"], cb["size"])
            for p in cb["params"]:
                entry["vars"][p["name"]] = dict(p)
            for s in cb.get("structs", []):
                entry["structs"][s["name"]] = s
        for rec in block["records"]:
            if rec["kind"] == 0:
                textures[rec["name"]] = {"index": rec["index"], "sampler": rec["sampler"],
                                         "dim": rec["dim_ms"] >> 1, "ms": rec["dim_ms"] & 1}
            elif rec["kind"] == 1:
                bindings[rec["name"]] = rec["index"]
            elif rec["kind"] == 2:
                buffers[rec["name"]] = {"index": rec["index"], "flags": rec["flags"]}
            elif rec["kind"] == 4:
                samplers.append({"state": rec["state"], "bind": rec["bind"]})
    return {"cbs": cbs, "bindings": bindings, "textures": textures, "buffers": buffers, "samplers": samplers}


PAD_PREFIX = "urm_unnamed_"
INLINE_SAMPLER_PREFIX = "urm_inline_sampler_"   # + <register>_<state hex>


def fill_gaps(cb: dict, name: str) -> list:
    """Placeholder variables for the cbuffer lanes the metadata does not describe.

    Unity records only the members it can set (no float3x3, for example), but the DXBC may still read the
    rest of the buffer. On D3D11 those lanes are never written by the engine; placeholders keep the same
    meaning: they are declared so the translator can resolve the access, and they are never listed in the
    Android parameter block, so the engine never writes them either."""
    covered = set()
    for v in list(cb["vars"].values()) + [s | {"rows": 1, "cols": 4, "matrix": 0} for s in cb["structs"].values()]:
        if "members" in v:
            covered.update(range(v["offset"] // 4, (v["offset"] + v["size"] * max(1, v["array"])) // 4))
            continue
        for e in range(max(1, v["array"])):
            regs = v["cols"] if v["matrix"] else 1
            lanes = v["rows"] if v["matrix"] else v["cols"]
            base = v["offset"] // 4 + 4 * e * regs
            for r in range(regs):
                covered.update(range(base + 4 * r, base + 4 * r + lanes))
    tag = "".join(c if c.isalnum() else "_" for c in name)
    pads = []
    # D3D11 rounds a cbuffer to whole registers; the lanes after the last described member of the final
    # register are that rounding, not data (the editor's GLES3/Vulkan blocks end at the member: 40, not 48).
    last = max(covered, default=-1)
    limit = 4 * ((cb["size"] + 15) // 16)
    if last >= 0 and last // 4 == (limit - 1) // 4:
        limit = last + 1
    for reg in range((cb["size"] + 15) // 16):
        lane = 0
        while lane < 4 and 4 * reg + lane < limit:
            if 4 * reg + lane in covered:
                lane += 1
                continue
            end = lane
            while end < 4 and 4 * reg + end not in covered and 4 * reg + end < limit:
                end += 1
            pads.append(_var(f"{PAD_PREFIX}{tag}_{reg}_{lane}", 0, 1, end - lane, 0, 0, 16 * reg + 4 * lane))
            lane = end
    return pads


def _var_size(v):
    """Bytes covered by a D3D11 cbuffer variable (column-major matrices: one register per column)."""
    regs_per_elem, last = (v["cols"], 16 * (v["cols"] - 1) + 4 * v["rows"]) if v["matrix"] else (1, 4 * v["cols"])
    elems = max(1, v["array"])
    return 16 * regs_per_elem * (elems - 1) + last


class _Writer:
    def __init__(self):
        self.data = bytearray()
        self.strings = {}

    def tell(self):
        return len(self.data)

    def u32(self, *values):
        self.data += struct.pack(f"<{len(values)}I", *(v & 0xFFFFFFFF for v in values))

    def u16(self, *values):
        self.data += struct.pack(f"<{len(values)}H", *values)

    def patch(self, pos, value):
        struct.pack_into("<I", self.data, pos, value)


def build_rdef(res: dict, major: int, minor: int, program: int) -> bytes:
    """RDEF chunk payload for shader model major.minor (SM5 variable records carry four extra words)."""
    w = _Writer()
    cbs = []
    for n, cb in res["cbs"].items():
        if n in res["bindings"]:
            cb = dict(cb, vars=dict(cb["vars"]))
            for pad in fill_gaps(cb, n):
                cb["vars"][pad["name"]] = pad
            cbs.append((n, cb))
    binds = []
    # Samplers: one per distinct sampler slot used by a texture, plus inline samplers.
    sampler_slots = {}
    for name, t in sorted(res["textures"].items(), key=lambda kv: kv[1]["index"]):
        if t["sampler"] != 0xFFFFFFFF and t["sampler"] not in sampler_slots:
            sampler_slots[t["sampler"]] = "sampler" + name
    for s in res["samplers"]:
        sampler_slots.setdefault(s["bind"], f"{INLINE_SAMPLER_PREFIX}{s['bind']}_{s['state']:x}")
    for slot, name in sorted(sampler_slots.items()):
        binds.append((name, SIT_SAMPLER, 0, 0, 0, slot, 1, 0))
    for name, t in sorted(res["textures"].items(), key=lambda kv: kv[1]["index"]):
        dim = (SRV_DIM_MS if t["ms"] else SRV_DIM).get(t["dim"])
        if dim is None:
            raise ValueError(f"unsupported texture dimension {t['dim']} for {name}")
        binds.append((name, SIT_TEXTURE, 5, dim, 0xFFFFFFFF if not t["ms"] else 0, t["index"], 1, 0xC))
    for name, b in sorted(res["buffers"].items(), key=lambda kv: kv[1]["index"]):
        binds.append((name, SIT_STRUCTURED, 6, 1, 0, b["index"], 1, 0))
    for name, cb in cbs:
        binds.append((name, SIT_CBUFFER, 0, 0, 0, res["bindings"][name], 1, 0))

    w.u32(len(cbs), 0, len(binds), 0, (PROGRAM_TARGET[program] << 16) | (major << 8) | minor, 0x100, 0)
    if major >= 5:
        w.data += b"RD11"
        w.u32(60, 24, 32, 40, 36, 12, 0)
    name_fixups = []  # (position, string)

    bind_pos = w.tell()
    w.patch(12, bind_pos)
    for name, kind, ret, dim, samples, slot, count, flags in binds:
        name_fixups.append((w.tell(), name))
        w.u32(0, kind, ret, dim, samples, slot, count, flags)

    cb_pos = w.tell()
    w.patch(4, cb_pos)
    var_fixups = []
    for name, cb in cbs:
        name_fixups.append((w.tell(), name))
        var_fixups.append((w.tell() + 8, cb))
        w.u32(0, len(cb["vars"]) + len(cb["structs"]), 0, (cb["size"] + 15) & ~15, 0, 0)
    for pos, cb in var_fixups:
        w.patch(pos, w.tell())
        type_fixups = []
        for v in sorted(cb["vars"].values(), key=lambda v: v["offset"]):
            name_fixups.append((w.tell(), v["name"]))
            type_fixups.append((w.tell() + 16, v))
            w.u32(0, v["offset"], _var_size(v), 2, 0, 0)
            if major >= 5:
                w.u32(0xFFFFFFFF, 0, 0xFFFFFFFF, 0)
        for s in sorted(cb["structs"].values(), key=lambda s: s["offset"]):
            name_fixups.append((w.tell(), s["name"]))
            type_fixups.append((w.tell() + 16, s))
            w.u32(0, s["offset"], s["size"] * max(1, s["array"]), 2, 0, 0)
            if major >= 5:
                w.u32(0xFFFFFFFF, 0, 0xFFFFFFFF, 0)
        for tpos, v in type_fixups:
            w.patch(tpos, _write_type(w, v, name_fixups))
    for pos, text in name_fixups:
        w.patch(pos, w.tell())
        w.data += text.encode("ascii") + b"\0"
    w.patch(24, w.tell())
    w.data += b"UnityRecomp-Mobile RDEF reconstruction\0"
    w.data += bytes(-len(w.data) % 4)
    return bytes(w.data)


def _write_type(w, v, name_fixups):
    if "members" in v:  # struct array
        members = []
        for m in sorted(v["members"], key=lambda m: m["offset"]):
            members.append((m, _write_type(w, m, name_fixups)))
        member_pos = w.tell()
        for m, tpos in members:
            name_fixups.append((w.tell(), m["name"]))
            w.u32(0, tpos, m["offset"])
        pos = w.tell()
        w.u16(SVC_STRUCT, 0, 1, sum(1 for _ in members), max(1, v["array"]) if v["array"] else 0, len(members))
        w.u32(member_pos)
        return pos
    pos = w.tell()
    vtype = UNITY_TYPE.get(v["type"])
    if vtype is None:
        raise ValueError(f"unsupported Unity parameter type {v['type']} ({v['name']})")
    if v["matrix"]:
        klass = SVC_MATRIX_COLUMNS
    elif v["rows"] == 1 and v["cols"] == 1:
        klass = SVC_SCALAR
    else:
        klass = SVC_VECTOR
    w.u16(klass, vtype, v["rows"], v["cols"], v["array"], 0)
    w.u32(0)
    return pos


def with_rdef(dxbc: bytes, rdef: bytes) -> bytes:
    """Insert (or replace) the RDEF chunk; the checksum is not used by the translator and is zeroed."""
    count, = struct.unpack_from("<I", dxbc, 28)
    offsets = struct.unpack_from(f"<{count}I", dxbc, 32)
    chunks = []
    for off in offsets:
        fourcc = dxbc[off:off + 4]
        size, = struct.unpack_from("<I", dxbc, off + 4)
        if fourcc != b"RDEF":
            chunks.append(dxbc[off:off + 8 + size])
    chunks.insert(0, b"RDEF" + struct.pack("<I", len(rdef)) + rdef)
    header = 32 + 4 * len(chunks)
    out = bytearray(b"DXBC" + bytes(16) + struct.pack("<III", 1, 0, len(chunks)))
    pos = header
    for c in chunks:
        out += struct.pack("<I", pos)
        pos += len(c)
    for c in chunks:
        out += c
    struct.pack_into("<I", out, 24, len(out))
    return bytes(out)


def shader_version(dxbc: bytes):
    count, = struct.unpack_from("<I", dxbc, 28)
    for off in struct.unpack_from(f"<{count}I", dxbc, 32):
        if dxbc[off:off + 4] in (b"SHDR", b"SHEX"):
            token, = struct.unpack_from("<I", dxbc, off + 8)
            return token >> 16, (token >> 4) & 0xF, token & 0xF
    raise ValueError("DXBC without shader code")
