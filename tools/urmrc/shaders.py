"""Graphics recompilation pipeline for the game's shaders (D3D11 DXBC -> Android).

Stages (urm.bat shaders <stage>):
  extract   read the 265 Shader objects (UnityPy, 2022.3 type trees) from a read-only copy of data.unity3d,
            decompress each platform blob, cut out every DXBC container (validated by its own header: magic,
            total size, chunk table) and write an inventory: shader -> passes -> stages -> DXBC programs,
            shader model, chunks, sizes. Nothing in the Steam copy is modified.
  reference          build stand-alone Windows and Android reference bundles
  translate          survey DXBC -> SPIR-V -> GLSL ES
  rebuild-reference  link a translated shader pair to Unity's GLES3 reference bindings
  render-reference   compare the reference and one Steam shader pass in a Unity Android sample
  encode-vulkan      check the SMOL-V codec against the official Vulkan programs and new SPIR-V
"""
from __future__ import annotations
import collections
import copy
import hashlib
import json
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

from . import ROOT

sys.path.insert(0, str(ROOT / "deps/python"))

DATA = ROOT / "work/among-us-3d/steam-copy/AmongUs3D_Data"
WORK = ROOT / "work/shaders"
REPORT = ROOT / "reports/among-us-3d/shaders"
PLATFORM = {4: "d3d11", 9: "gles3", 18: "vulkan", 14: "metal", 15: "glcore"}
DXBC_PROGRAM = {0: "pixel", 1: "vertex", 2: "geometry", 3: "hull", 4: "domain", 5: "compute"}


def _lz4(src: bytes, size: int) -> bytes:
    sys.path.insert(0, str(ROOT / "vendor"))
    from unity_data import lz4_block_decompress
    return bytes(lz4_block_decompress(src, size))


def dxbc_containers(blob: bytes):
    """Yield (offset, bytes, info) for every well-formed DXBC container in blob."""
    i = blob.find(b"DXBC")
    while i >= 0:
        ok = False
        if i + 32 <= len(blob):
            total, nchunks = struct.unpack_from("<II", blob, i + 24)
            if 32 <= total <= len(blob) - i and 0 < nchunks < 64 and 32 + 4 * nchunks <= total:
                offs = struct.unpack_from(f"<{nchunks}I", blob, i + 32)
                if all(32 + 4 * nchunks <= o < total for o in offs):
                    chunks = {}
                    for o in offs:
                        fourcc = blob[i + o:i + o + 4].decode("latin-1")
                        size = struct.unpack_from("<I", blob, i + o + 4)[0]
                        chunks[fourcc] = size
                    info = {"chunks": chunks}
                    for code in ("SHEX", "SHDR"):
                        if code in chunks:
                            o = offs[list(chunks).index(code)]
                            ver = struct.unpack_from("<I", blob, i + o + 8)[0]
                            info["stage"] = DXBC_PROGRAM.get(ver >> 16, f"type{ver >> 16}")
                            info["model"] = f"{(ver >> 4) & 0xF}_{ver & 0xF}"
                    yield i, blob[i:i + total], info
                    ok = True
                    i = blob.find(b"DXBC", i + total)
                    continue
        if not ok:
            i = blob.find(b"DXBC", i + 4)


def extract(log=print):
    import UnityPy
    WORK.mkdir(parents=True, exist_ok=True)
    REPORT.mkdir(parents=True, exist_ok=True)
    env = UnityPy.load(str(DATA / "data.unity3d"))
    shaders = [o for o in env.objects if o.type.name == "Shader"]
    inv = {"shaders": [], "totals": collections.Counter(), "models": collections.Counter(),
           "stages": collections.Counter(), "platform_sets": collections.Counter()}
    dxdir = WORK / "dxbc"
    dxdir.mkdir(exist_ok=True)
    seen = set()
    for obj in shaders:
        t = obj.read_typetree()
        ps = t["m_ParsedForm"]
        name = ps["m_Name"]
        passes = sum(len(ss["m_Passes"]) for ss in ps["m_SubShaders"])
        plats = [PLATFORM.get(p, str(p)) for p in t["platforms"]]
        inv["platform_sets"][",".join(plats)] += 1
        entry = {"name": name, "path_id": obj.path_id, "subshaders": len(ps["m_SubShaders"]), "passes": passes,
                 "platforms": plats, "keywords": len(ps.get("m_KeywordNames", []) or []), "programs": 0,
                 "unique_programs": 0, "blob_bytes": 0}
        for pi, plat in enumerate(t["platforms"]):
            for part, (off, clen, dlen) in enumerate(zip(t["offsets"][pi], t["compressedLengths"][pi],
                                                         t["decompressedLengths"][pi])):
                comp = bytes(t["compressedBlob"][off:off + clen])
                blob = _lz4(comp, dlen) if clen != dlen else comp
                entry["blob_bytes"] += len(blob)
                for _, dx, info in dxbc_containers(blob):
                    entry["programs"] += 1
                    inv["totals"]["programs"] += 1
                    inv["models"][info.get("model", "?")] += 1
                    inv["stages"][info.get("stage", "?")] += 1
                    h = hashlib.sha1(dx).hexdigest()[:16]
                    if h not in seen:
                        seen.add(h)
                        entry["unique_programs"] += 1
                        (dxdir / f"{h}.dxbc").write_bytes(dx)
        inv["totals"]["shaders"] += 1
        inv["totals"]["passes"] += passes
        inv["shaders"].append(entry)
    inv["totals"]["unique_programs"] = len(seen)
    out = {k: (dict(v) if isinstance(v, collections.Counter) else v) for k, v in inv.items()}
    (REPORT / "shaders_inventory.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    log(json.dumps({k: out[k] for k in ("totals", "models", "stages", "platform_sets")}, indent=1))
    return out


# ---------------------------------------------------------------------------- reference shaders (step 2-3)
REF_SAMPLE = ROOT / "samples/unity-shaderref"
REF_PROJECT = WORK / "refproject"
REF_OUT = WORK / "reference"


def reference(log=print):
    """Build the reference shader with the official Unity 2022.3.62f2 editor for Windows (D3D11) and Android
    (GLES3 + Vulkan) as AssetBundles (type trees included)."""
    import os
    import shutil
    import subprocess
    sys.path.insert(0, str(ROOT / "tools"))
    from infra import EDITOR, SDK, NDK, JDK
    for folder in ("Assets", "Packages", "ProjectSettings"):
        shutil.copytree(REF_SAMPLE / folder, REF_PROJECT / folder, dirs_exist_ok=True)
    REF_OUT.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, URM_OUT=str(REF_OUT), JAVA_HOME=str(JDK), ANDROID_SDK_ROOT=str(SDK),
               ANDROID_NDK_HOME=str(NDK))
    for target, method in (("Win64", "BuildShaderRef.Windows"), ("Android", "BuildShaderRef.Android")):
        logf = REF_OUT / f"editor_{target}.log"
        r = subprocess.run([str(EDITOR / "Unity.exe"), "-batchmode", "-nographics", "-quit", "-projectPath",
                            str(REF_PROJECT), "-buildTarget", target, "-executeMethod", method, "-logFile", str(logf)],
                           env=env, timeout=1800)
        log(f"[shaders] reference build {target}: exit {r.returncode} (log {logf})")
        if r.returncode:
            raise RuntimeError(f"reference build {target} failed, see {logf}")
    return compare_reference(log)


def _shader_summary(path):
    import UnityPy
    env = UnityPy.load(str(path))
    out = []
    for o in env.objects:
        if o.type.name != "Shader":
            continue
        t = o.read_typetree()
        ps = t["m_ParsedForm"]
        p = ps["m_SubShaders"][0]["m_Passes"][0]
        progs = {}
        for stage in ("progVertex", "progFragment"):
            sp = p[stage]
            subs = [x for group in sp["m_PlayerSubPrograms"] for x in group]
            progs[stage] = {"player_subprograms": len(subs),
                            "subprogram_fields": sorted(subs[0].keys()) if subs else [],
                            "gpu_program_types": sorted({x.get("m_GpuProgramType") for x in subs}),
                            "blob_indices": [x.get("m_BlobIndex") for x in subs],
                            "parameter_blob_indices": sp.get("m_ParameterBlobIndices"),
                            "common_parameters": {k: len(v) if isinstance(v, list) else v
                                                  for k, v in (sp.get("m_CommonParameters") or {}).items()}}
        blobs = []
        for pi, plat in enumerate(t["platforms"]):
            for off, clen, dlen in zip(t["offsets"][pi], t["compressedLengths"][pi], t["decompressedLengths"][pi]):
                comp = bytes(t["compressedBlob"][off:off + clen])
                blob = _lz4(comp, dlen) if clen != dlen else comp
                blobs.append({"platform": PLATFORM.get(plat, plat), "bytes": len(blob),
                              "dxbc": sum(1 for _ in dxbc_containers(blob)),
                              "spirv": blob.count(b"\x03\x02\x23\x07"), "glsl": blob.count(b"#version")})
        out.append({"name": ps["m_Name"], "platforms": [PLATFORM.get(x, x) for x in t["platforms"]],
                    "stageCounts": t.get("stageCounts"), "pass_fields": sorted(p.keys()), "programs": progs,
                    "blobs": blobs})
    return out


def compare_reference(log=print):
    rep = {}
    for plat in ("win64", "android"):
        f = REF_OUT / plat / "refshader"
        rep[plat] = _shader_summary(f) if f.exists() else None
    REPORT.mkdir(parents=True, exist_ok=True)
    (REPORT / "reference_compare.json").write_text(json.dumps(rep, indent=1, default=str), encoding="utf-8")
    log(json.dumps(rep, indent=1, default=str)[:6000])
    return rep


# ---------------------------------------------------------------------------- SPIR-V legalisation for GLSL ES
# dxbc-spirv always emits the PhysicalStorageBuffer64 addressing model and the Vulkan memory model. GLSL ES
# (SPIRV-Cross --es) cannot express either. When a module declares no PhysicalStorageBuffer pointer type, the
# module is rewritten to Logical/GLSL450 and the Vulkan-memory-model operands are removed; otherwise it is refused.
OP_CAPABILITY, OP_EXTENSION, OP_MEMORY_MODEL, OP_TYPE_POINTER = 17, 10, 14, 32
OP_DECORATE, DEC_COMPONENT = 71, 31
OP_LOAD, OP_STORE, OP_COPY_MEMORY = 61, 62, 63
CAP_VULKAN_MM, CAP_PSB = 5345, 5347
SC_PSB = 5349
MA_MAKE_AVAILABLE, MA_MAKE_VISIBLE, MA_NONPRIVATE = 0x8, 0x10, 0x20


def legalize_spirv_for_gles(words):
    """words: list[int]. Returns (new_words, problem or None)."""
    out = list(words[:5])
    i = 5
    n = len(words)
    while i < n:
        wc, op = words[i] >> 16, words[i] & 0xFFFF
        if wc == 0 or i + wc > n:
            return None, "malformed SPIR-V"
        ins = list(words[i:i + wc])
        i += wc
        if op == OP_TYPE_POINTER and ins[2] == SC_PSB:
            return None, "uses PhysicalStorageBuffer pointers (buffer device address)"
        if op == OP_CAPABILITY and ins[1] in (CAP_VULKAN_MM, CAP_PSB):
            continue
        if op == OP_DECORATE and ins[2:] == [DEC_COMPONENT, 0]:
            # Component 0 is the implicit starting lane in ESSL.
            continue
        if op == OP_EXTENSION:
            name = b"".join(w.to_bytes(4, "little") for w in ins[1:]).split(b"\0")[0]
            if name in (b"SPV_KHR_vulkan_memory_model", b"SPV_KHR_physical_storage_buffer"):
                continue
        if op == OP_MEMORY_MODEL:
            ins = [ins[0], 0, 1]  # Logical, GLSL450
        elif op in (OP_LOAD, OP_STORE, OP_COPY_MEMORY):
            first = {OP_LOAD: 4, OP_STORE: 3, OP_COPY_MEMORY: 3}[op]
            if len(ins) > first:
                mask = ins[first]
                ops = ins[first + 1:]
                # operands after the mask: Aligned literal (0x2), MakePointerAvailable scope, MakePointerVisible scope
                keep = []
                k = 0
                if mask & 0x2:
                    keep.append(ops[k]); k += 1
                if mask & MA_MAKE_AVAILABLE:
                    k += 1
                if mask & MA_MAKE_VISIBLE:
                    k += 1
                mask &= ~(MA_MAKE_AVAILABLE | MA_MAKE_VISIBLE | MA_NONPRIVATE)
                rest = ops[k:]  # OpCopyMemory may carry a second memory-operand set: keep only if plain
                ins = ins[:first] + ([mask] + keep if mask or keep else []) + (rest if op == OP_COPY_MEMORY else [])
                ins[0] = (len(ins) << 16) | op
        out.extend(ins)
    return out, None


def _prepare_gles(spv: Path, target: Path):
    from .shader_gles import lower_instructions
    data = spv.read_bytes()
    words, problem = legalize_spirv_for_gles(struct.unpack(f"<{len(data) // 4}I", data))
    if problem:
        raise ValueError(problem)
    words, demote = lower_instructions(words)
    target.write_bytes(struct.pack(f"<{len(words)}I", *words))
    return demote


def _finish_gles(glsl, demote):
    if not demote:
        return glsl
    from .shader_gles import DEMOTED
    if DEMOTED not in glsl or not glsl.rstrip().endswith("}"):
        raise ValueError("cannot locate deferred fragment discard in GLSL")
    discard = f"if ({DEMOTED}) discard;"
    glsl = re.sub(r"\breturn\s*;", f"{{ {discard} return; }}", glsl)
    return glsl.rstrip()[:-1] + f"    {discard}\n}}\n"


def spirv_to_gles(spv: Path, glsl_out: Path, tool: Path):
    tmp = glsl_out.with_suffix(".legal.spv")
    try:
        demote = _prepare_gles(spv, tmp)
        extra = []
        version = "300"
        for _ in range(3):
            r = subprocess.run([str(tool), str(tmp), "--version", version, "--es", *extra],
                               capture_output=True, text=True)
            if r.returncode == 0:
                glsl_out.write_text(_finish_gles(r.stdout, demote), encoding="utf-8")
                return None
            problem = (r.stdout + r.stderr).strip()
            if "Buffer block cannot be expressed" in problem and not extra:
                extra = ["--glsl-emit-ubo-as-plain-uniforms"]
            elif version == "300" and any(s in problem for s in
                                           ("At least ESSL 3.10", "derivative_control", "textureSamples")):
                version = "320"
            else:
                break
        return problem[:300]
    except ValueError as err:
        return str(err)


# ---------------------------------------------------------------------------- step 4: DXBC -> SPIR-V -> GLSL ES survey
TOOLS = ROOT / "deps/src"
DXBC_COMPILER = TOOLS / "build-dxbc-spirv/tools/dxbc_compiler.exe"
SPIRV_CROSS = TOOLS / "build-spirv-cross/spirv-cross.exe"


def _platform_blob(tree, platform):
    row = tree["platforms"].index(platform)
    (offset,), (compressed,), (raw,) = (
        tree[k][row] for k in ("offsets", "compressedLengths", "decompressedLengths"))
    data = bytes(tree["compressedBlob"][offset:offset + compressed])
    return row, _lz4(data, raw) if raw != compressed else data


def _blob_entry(blob, index):
    count, = struct.unpack_from("<I", blob)
    if not 0 <= index < count:
        raise ValueError(f"invalid shader blob index {index}")
    start, size, segment = struct.unpack_from("<III", blob, 4 + 12 * index)
    if segment or start < 4 + 12 * count or start + size > len(blob):
        raise ValueError(f"invalid single-segment shader blob entry {index}")
    return start, size


def _desktop_variant_parameters(common, variant, names):
    """Merge the 2022.3 loose D3D11 cbuffer records with common pass metadata."""
    if len(variant) < 28 or struct.unpack_from("<I", variant)[0] != 202012090:
        raise ValueError("unsupported D3D11 parameter header")
    result = copy.deepcopy(common)
    ids = {name: index for index, name in names.items()}
    buffers = {cb["m_NameIndex"]: cb for cb in result["m_ConstantBuffers"]}
    bindings = {b["m_NameIndex"]: b for b in result["m_ConstantBufferBindings"]}
    pos = 24

    def uint():
        nonlocal pos
        value, = struct.unpack_from("<I", variant, pos)
        pos += 4
        return value

    def name_id():
        nonlocal pos
        size = uint()
        if not size or size > len(variant) - pos:
            raise ValueError(f"invalid D3D11 parameter name length {size} at {pos - 4}/{len(variant)}")
        name = variant[pos:pos + size].decode("ascii")
        pos += (size + 3) & ~3
        if name not in ids:
            index = max(names, default=-1) + 1
            ids[name] = index
            names[index] = name
        return ids[name]

    # The D3D11 block count includes the implicit loose parameter block.
    count, = struct.unpack_from("<I", variant, 4)
    for _ in range(max(0, count - 1)):
        name = name_id()
        size, params = uint(), uint()
        cb = buffers.setdefault(name, {"m_NameIndex": name, "m_Size": size, "m_MatrixParams": [],
                                       "m_VectorParams": [], "m_StructParams": []})
        for _ in range(params):
            member = name_id()
            kind, rows, columns, is_matrix, array, offset = (uint() for _ in range(6))
            entry = {"m_NameIndex": member, "m_Type": kind, "m_Index": offset, "m_ArraySize": array}
            if is_matrix == 1 and columns == 4:
                cb["m_MatrixParams"].append(entry | {"m_RowCount": rows})
            elif is_matrix == 0 and rows == 1 and columns in (1, 2, 3, 4):
                cb["m_VectorParams"].append(entry | {"m_Dim": columns})
            else:
                raise ValueError("unsupported D3D11 variant member")
        if uint() != 0:
            raise ValueError("D3D11 nested struct parameters are unsupported")
    for _ in range(uint()):
        name = name_id()
        bindings[name] = {"m_NameIndex": name, "m_ArraySize": uint(), "m_Index": uint()}
        if uint() != 0:
            raise ValueError("unsupported D3D11 cbuffer binding flags")
    if any(variant[pos:]):
        raise ValueError("unsupported D3D11 variant resource records")
    result["m_ConstantBuffers"] = list(buffers.values())
    result["m_ConstantBufferBindings"] = list(bindings.values())
    return result


def _gles_reference_program(dxbc, work, stage, parameters, names):
    """Lower the reference's float uniforms, matrices and combined 2D sampler."""
    dx = work / f"{stage}.dxbc"
    spv = dx.with_suffix(".spv")
    dx.write_bytes(dxbc)
    subprocess.run([str(DXBC_COMPILER), str(dx), "--spv", str(spv)], check=True)
    demote = _prepare_gles(spv, spv)
    command = [str(SPIRV_CROSS), str(spv)]
    reflection = json.loads(subprocess.check_output(command + ["--reflect"], text=True))
    flags = ["--es", "--version", "300", "--glsl-emit-ubo-as-plain-uniforms"]
    for direction in ("inputs", "outputs"):
        for entry in reflection.get(direction, []):
            semantic = entry["name"].upper()
            match = re.fullmatch(r"(POSITION|TEXCOORD|COLOR|NORMAL|TANGENT|BLENDWEIGHT|BLENDINDICES|SV_TARGET)(\d*)", semantic)
            if not match:
                raise ValueError(f"unsupported reference semantic {semantic}")
            base, index = match.groups()
            if direction == "inputs" and stage == "vertex":
                name = f"in_{base}{index or 0}"
            elif direction == "outputs" and stage == "pixel":
                name = f"SV_Target{index or 0}"
            else:
                name = f"vs_{base}{index or 0}"
            flag = "in" if direction == "inputs" else "out"
            flags += ["--rename-interface-variable", flag, str(entry["location"]), name]
    glsl = _finish_gles(subprocess.check_output(command + flags, text=True), demote)
    # Unity uses the in_* names to bind vertex channels. A DXBC register index
    # need not be the GL attribute location the player chooses.
    if stage == "vertex":
        glsl = re.sub(r"layout\(location = \d+\) (?=in )", "", glsl)
    else:
        glsl = glsl.replace("precision mediump float;", "precision highp float;")

    buffers = {cb["m_NameIndex"]: cb for cb in parameters["m_ConstantBuffers"]}
    bindings = {b["m_Index"]: buffers[b["m_NameIndex"]] for b in parameters["m_ConstantBufferBindings"]}
    uniforms = {}
    for ubo in reflection.get("ubos", []):
        binding = ubo["binding"]
        cb = bindings[binding]
        member_names = {}
        for p in cb["m_VectorParams"]:
            width = p["m_Dim"]
            if p["m_Type"] != 0 or p["m_ArraySize"] or width not in (1, 2, 3, 4):
                raise ValueError("unsupported reference vector uniform")
            name = names[p["m_NameIndex"]]
            gl_type = "float" if width == 1 else f"vec{width}"
            uniforms[name] = f"uniform highp {gl_type} {name};"
            for part in range(width):
                member_names[p["m_Index"] + 4 * part] = (name, width, part)
        for p in cb["m_MatrixParams"]:
            if (p["m_Type"], p["m_ArraySize"], p["m_RowCount"]) != (0, 0, 4):
                raise ValueError("unsupported reference matrix uniform")
            name = "hlslcc_mtx4x4" + names[p["m_NameIndex"]]
            uniforms[name] = f"uniform highp vec4 {name}[4];"
            for col in range(4):
                for row in range(4):
                    member_names[p["m_Index"] + col * 16 + row * 4] = (f"{name}[{col}]", 4, row)
        block = reflection["types"][ubo["type"]]
        glsl, count = re.subn(
            rf"struct {re.escape(block['name'])}\s*{{[^}}]*}};\s*uniform {re.escape(block['name'])} cb{binding};\s*",
            "", glsl)
        if count != 1:
            raise ValueError(f"unexpected GLSL declaration for cb{binding}")
        members = {m["name"]: m for m in block["members"]}

        def replace_member(match):
            member = members[match[1]]
            width = {"float": 1, "vec2": 2, "vec3": 3, "vec4": 4}[member["type"]]
            swizzle = match[2][1:] if match[2] else "xyzw"[:width]
            lanes = [member_names[member["offset"] + 4 * "xyzw".index(c)] for c in swizzle]
            name, dim, _ = lanes[0]
            if all((n, d) == (name, dim) for n, d, _ in lanes):
                components = "".join("xyzw"[lane] for _, _, lane in lanes)
                return name if components == "xyzw"[:dim] else name + "." + components
            args = [n if d == 1 else f"{n}.{ 'xyzw'[lane]}" for n, d, lane in lanes]
            return f"vec{len(args)}({', '.join(args)})"

        glsl = re.sub(rf"\bcb{binding}\.(\w+)(\.[xyzw]+)?", replace_member, glsl)
    for tex in parameters["m_TextureParams"]:
        name = names[tex["m_NameIndex"]]
        combined = f"SPIRV_Cross_Combinedt{tex['m_Index']}s{tex['m_SamplerIndex']}"
        glsl, count = re.subn(rf"\b{combined}\b", name, glsl)
        if count == 0:
            raise ValueError(f"cannot locate combined sampler for {name}")
    if "SPIRV_Cross_Combined" in glsl:
        raise ValueError("unmapped combined sampler")
    # ESSL defaults must precede declarations. Place uniforms immediately before main.
    return glsl.replace("void main()", "\n".join(uniforms.values()) + "\n\nvoid main()", 1)


def _pack_gles_sample(code, work, desktop_shader=None):
    """Use the reference Unity program envelope and compatible GLES bindings."""
    import lz4.block
    import UnityPy

    android = UnityPy.load(str(REF_OUT / "android/refshader"))
    obj, = (o for o in android.objects if o.type.name == "Shader")
    tree = obj.read_typetree()
    row, blob = _platform_blob(tree, 9)
    if struct.unpack_from("<I", blob)[0] != 2:
        raise ValueError("expected two reference blob entries")
    start, size = _blob_entry(blob, 1)
    length, = struct.unpack_from("<I", blob, start + 28)
    if start + size != len(blob) or not blob[start + 32:].startswith(b"#ifdef VERTEX\n"):
        raise ValueError("unexpected GLES reference program layout")
    tail = blob[(start + 32 + length + 3) & ~3:]
    params_start, params_size = _blob_entry(blob, 0)
    params = blob[params_start:params_start + params_size]
    if desktop_shader is not None:
        from .shader_parameters import loose_parameter_block, vertex_channels
        if len(tail) != 8 or tail[4:] != bytes(4):
            raise ValueError("unsupported reference vertex channel table")
        params = loose_parameter_block(code)
        tail = struct.pack("<II", vertex_channels(code), 0)
    program = bytearray(blob[start:start + 28] + struct.pack("<I", len(code)) + code)
    program += bytes(-len(program) % 4) + tail
    new = struct.pack("<7I", 2, 28, len(params), 0, 28 + len(params), len(program), 0) + params + program
    packed = lz4.block.compress(bytes(new), store_size=False)
    tree["offsets"][row] = [len(tree["compressedBlob"])]
    tree["compressedLengths"][row] = [len(packed)]
    tree["decompressedLengths"][row] = [len(new)]
    tree["compressedBlob"] += list(packed)
    if desktop_shader is not None:
        # The game probe carries only the selected GLES3 variant.
        tree["platforms"] = [9]
        tree["stageCounts"] = [1]
        tree["offsets"], tree["compressedLengths"], tree["decompressedLengths"] = [[0]], [[len(packed)]], [[len(new)]]
        tree["compressedBlob"] = list(packed)
        parsed = tree["m_ParsedForm"]
        original = desktop_shader["m_ParsedForm"]
        parsed["m_Name"] = original["m_Name"]
        parsed["m_PropInfo"] = original["m_PropInfo"]
        p = parsed["m_SubShaders"][0]["m_Passes"][0]
        p["m_State"] = original["m_SubShaders"][0]["m_Passes"][0]["m_State"]
        for flags in p["progVertex"]["m_PlayerSubPrograms"]:
            flags[:] = [v for v in flags if v["m_GpuProgramType"] == 4]
        for indices in p["progVertex"]["m_ParameterBlobIndices"]:
            if indices:
                indices[:] = [0]
    obj.save_typetree(tree)
    bundle = work / "refshader"
    bundle.write_bytes(android.file.save(packer="none"))
    return bundle


def _translate_sample(desktop_shader, work, variant_parameters=False):
    work.mkdir(parents=True, exist_ok=True)
    _, blob = _platform_blob(desktop_shader, 4)
    shader_pass = desktop_shader["m_ParsedForm"]["m_SubShaders"][0]["m_Passes"][0]
    names = {index: name for name, index in shader_pass["m_NameIndices"]}
    sources = []
    for marker, stage, key in (("VERTEX", "vertex", "progVertex"), ("FRAGMENT", "pixel", "progFragment")):
        program = shader_pass[key]
        slot, = (i for i, v in enumerate(program["m_PlayerSubPrograms"]) if v)
        variant, = (i for i, v in enumerate(program["m_PlayerSubPrograms"][slot]) if not v["m_KeywordIndices"])
        start, size = _blob_entry(blob, program["m_PlayerSubPrograms"][slot][variant]["m_BlobIndex"])
        dx, = (dx for _, dx, info in dxbc_containers(blob[start:start + size]) if info["stage"] == stage)
        params = program["m_CommonParameters"]
        if variant_parameters:
            start, size = _blob_entry(blob, program["m_ParameterBlobIndices"][slot][variant])
            params = _desktop_variant_parameters(params, blob[start:start + size], names)
        glsl = _gles_reference_program(dx, work, stage, params, names)
        (work / f"{stage}.glsl").write_text(glsl, encoding="utf-8")
        sources.append(f"#ifdef {marker}\n{glsl}\n#endif\n")
    return "".join(sources).encode("ascii")


def rebuild_reference(log=print):
    """Replace only the GLES3 program in the Android reference bundle."""
    import UnityPy
    desktop = UnityPy.load(str(REF_OUT / "win64/refshader"))
    shader, = (o.read_typetree() for o in desktop.objects if o.type.name == "Shader")
    work = REF_OUT / "gles-rebuilt"
    bundle = _pack_gles_sample(_translate_sample(shader, work), work)
    log(f"[shaders] rebuilt GLES3 reference bundle: {bundle}")
    return bundle


GAME_PROBES = {
    "game": ("resources.assets", 855, "Unlit/Texture"),
    "fade": ("globalgamemanagers.assets", 24, "Airlock/UnlitFade"),
    "ui": ("resources.assets", 866, "Airlock/UI/OpaqueInFront"),
}


def rebuild_game_samples(log=print):
    """Translate selected base passes from the actual Steam bundle."""
    import UnityPy
    env = UnityPy.load(str(DATA / "data.unity3d"))
    bundles = {}
    for label, (file, path_id, name) in GAME_PROBES.items():
        shader = env.file.files[file].objects[path_id].read_typetree()
        if shader["m_ParsedForm"]["m_Name"] != name:
            raise ValueError(f"Steam {name} shader changed")
        work = REF_OUT / f"gles-{label}"
        bundle = _pack_gles_sample(_translate_sample(shader, work, variant_parameters=True), work, shader)
        log(f"[shaders] rebuilt Steam {name} base pass: {bundle}")
        bundles[label] = bundle
    return bundles

def build_render_reference(log=print, backend="gles3"):
    import os
    import shutil
    from infra import EDITOR, SDK, NDK, JDK

    if backend == "vulkan":
        from .shader_vulkan import rebuild
        rebuilt = rebuild(log)
    else:
        rebuilt = rebuild_reference(log)
    project = REF_PROJECT
    shutil.copytree(REF_SAMPLE / "Assets", project / "Assets", dirs_exist_ok=True)
    streaming = project / "Assets/StreamingAssets"
    streaming.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REF_OUT / "android/refshader", streaming / "official")
    shutil.copy2(rebuilt, streaming / "rebuilt")
    if backend == "gles3":
        for name, bundle in rebuild_game_samples(log).items():
            shutil.copy2(bundle, streaming / name)
    else:
        for name in GAME_PROBES:
            (streaming / name).unlink(missing_ok=True)
    destination = REF_OUT if backend == "gles3" else REF_OUT / backend
    destination.mkdir(exist_ok=True)
    apk = destination / "shader-render-probe.apk"
    editor_log = destination / "editor_render.log"
    env = dict(os.environ, URM_SHADER_APK=str(apk), URM_SHADER_BACKEND=backend, JAVA_HOME=str(JDK), ANDROID_HOME=str(SDK),
               ANDROID_SDK_ROOT=str(SDK), ANDROID_NDK_HOME=str(NDK))
    subprocess.run([str(EDITOR / "Unity.exe"), "-batchmode", "-nographics", "-quit", "-projectPath", str(project),
                    "-buildTarget", "Android", "-executeMethod", "BuildShaderRef.AndroidRenderProbe",
                    "-logFile", str(editor_log)], env=env, timeout=1800, check=True)
    return apk


def validate_render_reference(apk, log=print, backend="gles3"):
    from .difftest import adb, ADB

    package = "dev.unityrecomp.mobile.shaderref"
    destination = REF_OUT if backend == "gles3" else REF_OUT / backend
    tests = [("URM_SHADER_RESULT", "reference", ("official", "rebuilt"), 5)]
    if backend == "gles3":
        tests += [("URM_GAME_SHADER_RESULT", "steam_unlit_texture", ("official-white", "game"), 5),
                  ("URM_FADE_SHADER_RESULT", "steam_fade", ("fade",), 2),
                  ("URM_UI_SHADER_RESULT", "steam_ui", ("ui",), 5),
                  ("URM_UI_FILL_RESULT", "steam_ui_fill", ("ui-fill",), 2)]
    expected_gpu = "Vulkan" if backend == "vulkan" else "OpenGL ES 3"
    adb("get-state")
    install = adb("install", "-r", str(apk), check=False)
    (destination / "install_render.txt").write_text(install.stdout + install.stderr, encoding="utf-8")
    if install.returncode:
        raise RuntimeError(f"could not install {apk}: {install.stdout} {install.stderr}")
    adb("shell", "am", "force-stop", package)
    adb("shell", "am", "start", "-n", package + "/com.unity3d.player.UnityPlayerActivity")
    deadline = time.monotonic() + 45
    pid = ""
    matches = {}
    logs = ""
    while time.monotonic() < deadline:
        pid = pid or adb("shell", "pidof", package, check=False).stdout.strip()
        if pid:
            logs = adb("logcat", "-d", "--pid", pid, "-v", "threadtime").stdout
            matches = {m[1]: m for m in re.finditer(
                r"(URM_[A-Z_]*RESULT) pixels=(\d+) colors=(\d+) changed=(\d+) "
                r"max_delta=(\d+) rgba_half=(\w+) astc4x4=(\w+) gpu=(.+)", logs)}
            if len(matches) == len(tests):
                break
        time.sleep(2)
    if not logs:
        logs = adb("logcat", "-d", "-v", "threadtime").stdout
    (destination / "launch_render_logcat.txt").write_text(logs, encoding="utf-8")
    result = {}
    pngs = []
    for marker, label, variants, min_colors in tests:
        match = matches.get(marker)
        if not match:
            result[label] = {"pass": False, "error": f"{marker} absent from launch_render_logcat.txt"}
            continue
        pixels, colors, changed, delta = map(int, match.groups()[1:5])
        result[label] = {"pixels": pixels, "reference_colors": colors, "pixels_changed": changed,
                         "max_channel_delta": delta, "rgba_half": match[6] == "True", "astc_4x4": match[7] == "True",
                         "gpu": match[8], "pass": colors >= min_colors and delta <= 1 and expected_gpu in match[8]}
        pngs.extend(variants)
    report_name = "reference_render.json" if backend == "gles3" else "vulkan_reference_render.json"
    (REPORT / report_name).write_text(json.dumps(result, indent=1), encoding="utf-8")
    log(json.dumps(result, indent=1))
    for variant in pngs:
        remote = f"cache/{variant}.png"
        data = subprocess.check_output([str(ADB), "exec-out", "run-as", package, "cat", remote])
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError(f"missing PNG from render probe at {remote}")
        (destination / f"{variant}.png").write_bytes(data)
    if pngs:
        screenshot = subprocess.check_output([str(ADB), "exec-out", "screencap", "-p"])
        if screenshot.startswith(b"\x89PNG\r\n\x1a\n"):
            (destination / "device-screen.png").write_bytes(screenshot)
    if not all(r["pass"] for r in result.values()):
        raise RuntimeError("rebuilt reference render differs from the official Unity shader")
    return result


def _build_smolv_codec():
    work = REF_OUT / "vulkan-codec"
    work.mkdir(parents=True, exist_ok=True)
    tool = work / "smolv_codec.exe"
    adapter = Path(__file__).with_name("smolv_codec.cpp")
    sources = ROOT / "deps/src/smol-v"
    upstream = [sources / "smolv.cpp", sources / "smolv.h"]
    if not tool.exists() or tool.stat().st_mtime_ns < max(p.stat().st_mtime_ns for p in [adapter, *upstream]):
        compiler = ROOT / "deps/hosttools/ziglang/zig.exe"
        subprocess.run([str(compiler), "c++", "-std=c++17", "-O2", "-I", str(sources),
                        str(adapter), str(upstream[0]), "-o", str(tool)], check=True)
    return tool


def encode_vulkan_reference(log=print):
    """Verify SMOL-V on the official Vulkan stages and the DXBC translations."""
    import tempfile

    tool = _build_smolv_codec()
    work = tool.parent
    results = {}
    with tempfile.TemporaryDirectory(dir=work) as temp:
        unpacked = Path(temp) / "decoded.spv"
        android = (REF_OUT / "blob_vulkan.bin").read_bytes()
        offset, size = struct.unpack_from("<II", android, 16)
        payload = android[offset + 32:offset + size]
        if struct.unpack_from("<I", payload)[0] != 0x02000060:
            raise ValueError("unexpected reference Vulkan stage table")
        for i, stage in enumerate(("vertex", "pixel")):
            start, length = struct.unpack_from("<II", payload, 4 + i * 8)
            code = payload[start:start + length]
            if len(code) != length or not code.startswith(b"LOMS"):
                raise ValueError(f"invalid Unity reference {stage} record")
            native = work / f"unity-{stage}.smolv"
            native.write_bytes(code)
            decoded = native.with_suffix(".spv")
            subprocess.run([str(tool), "decode", str(native), str(decoded)], check=True)
            results[f"unity-{stage}"] = {"original_bytes": length, "spirv_bytes": decoded.stat().st_size}

        for stage in ("pixel", "vertex"):
            dx = REF_OUT / "gles-rebuilt" / f"{stage}.dxbc"
            translated = work / f"dxbc-{stage}.spv"
            subprocess.run([str(DXBC_COMPILER), str(dx), "--spv", str(translated)], check=True)
        for spv in sorted(work.glob("*.spv")):
            output = spv.with_name(spv.stem + "-reencoded.smolv")
            subprocess.run([str(tool), "encode", str(spv), str(output)], check=True)
            subprocess.run([str(tool), "decode", str(output), str(unpacked)], check=True)
            if spv.read_bytes() != unpacked.read_bytes():
                raise ValueError(f"SMOL-V round trip changed {spv.name}")
            results.setdefault(spv.stem, {"spirv_bytes": spv.stat().st_size})
            results[spv.stem].update(smolv_bytes=output.stat().st_size, round_trip=True)
    (REPORT / "vulkan_codec.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    log(json.dumps(results, indent=1))
    return results


def translate(log=print, limit=None):
    """Every unique DXBC program -> SPIR-V (dxbc-spirv) -> legalised -> GLSL ES 3.00 (SPIRV-Cross).
    Records each incompatibility. This is a translation survey: nothing here counts as a converted shader;
    conversion requires Unity GLES3 metadata reconstruction and an on-device render."""
    import subprocess
    progs = sorted((WORK / "dxbc").glob("*.dxbc"))[:limit]
    spv_dir, gl_dir = WORK / "spv", WORK / "glsl"
    spv_dir.mkdir(exist_ok=True)
    gl_dir.mkdir(exist_ok=True)
    rep = {"programs": len(progs), "spirv_ok": 0, "spirv_fail": {}, "gles_ok": 0, "gles_problems": collections.Counter(),
           "examples": {}}
    for p in progs:
        spv = spv_dir / (p.stem + ".spv")
        if not spv.exists():
            r = subprocess.run([str(DXBC_COMPILER), str(p), "--spv", str(spv)], capture_output=True, text=True)
            if r.returncode:
                rep["spirv_fail"][p.stem] = (r.stdout + r.stderr).strip()[:200]
                continue
        rep["spirv_ok"] += 1
        prob = spirv_to_gles(spv, gl_dir / (p.stem + ".glsl"), SPIRV_CROSS)
        if prob:
            key = prob.replace("SPIRV-Cross threw an exception: ", "")[:100]
            rep["gles_problems"][key] += 1
            rep["examples"].setdefault(key, p.stem)
        else:
            rep["gles_ok"] += 1
    rep["gles_problems"] = dict(rep["gles_problems"].most_common())
    REPORT.mkdir(parents=True, exist_ok=True)
    (REPORT / "shaders_translation.json").write_text(json.dumps(rep, indent=1), encoding="utf-8")
    log(json.dumps({k: rep[k] for k in ("programs", "spirv_ok", "gles_ok", "gles_problems")}, indent=1))
    return rep


def run(stage="all", log=print):
    if stage in ("extract", "all"):
        extract(log)
    if stage in ("reference", "all"):
        reference(log)
    if stage in ("translate", "all"):
        translate(log)
    if stage == "rebuild-reference":
        rebuild_reference(log)
    if stage == "render-reference":
        validate_render_reference(build_render_reference(log), log)
    if stage == "render-vulkan":
        validate_render_reference(build_render_reference(log, "vulkan"), log, "vulkan")
    if stage in ("scan-scenes", "scan-all-scenes"):
        from .scene_shaders import scan
        scan(log, all_scenes=stage == "scan-all-scenes")
    if stage in ("android-startup", "android-all"):
        from . import shader_android as A
        if stage == "android-startup":
            A.batch(A.startup_selection()[0], "startup", log=log)
        else:
            A.batch(A.all_selection(), "all", log=log)
    if stage in ("apply", "apply-astc-hdr"):
        from . import shader_android as A
        A.apply_to_bundle("all", log=log, astc_hdr=stage == "apply-astc-hdr")
    if stage == "probe-startup":
        from . import shader_android as A, shader_probe as P
        import pickle
        selection, keywords = A.startup_selection()
        trees = A.WORK / "trees" / "startup.pkl"     # written by `shaders android-startup`
        converted = pickle.loads(trees.read_bytes()) if trees.exists() else None
        P.run("startup", selection, keywords, log=log, converted=converted)
    if stage in ("probe-gameplay", "probe-lighting", "probe-coverage", "probe-character", "probe-divergences", "probe-special", "probe-materials", "probe-divergences-trig", "probe-characters"):
        from . import shader_validation
        probes = {"probe-gameplay": shader_validation.gameplay, "probe-lighting": shader_validation.lighting, "probe-coverage": shader_validation.coverage,
                  "probe-character": shader_validation.character, "probe-divergences": shader_validation.divergences,
                  "probe-special": shader_validation.special, "probe-materials": shader_validation.materials, "probe-divergences-trig": shader_validation.divergences_trig, "probe-characters": shader_validation.characters}
        probes[stage](log)
    if stage == "probe-numeric":
        from . import shader_numeric
        shader_numeric.run(log=log)
    if stage == "encode-vulkan":
        rebuild_reference(log)
        encode_vulkan_reference(log)
