"""Generic reconstruction of Unity Android shaders (GLES3 + Vulkan) from the game's D3D11 shaders.

For every pass and every D3D11 keyword variant:
  1. the DXBC programs are taken from the player blob (unity_shader_format),
  2. the reflection Unity stripped is rebuilt from its own parameters (shader_rdef) and inserted as RDEF,
  3. Unity's translator, HLSLcc, produces GLSL ES 3.00 and Vulkan GLSL (fragment first, then vertex, sharing
     one dependency object so varyings and bindings agree, as in the editor),
  4. Vulkan GLSL -> SPIR-V (glslc) -> spirv-val -> SMOL-V,
  5. Unity's Android records are written: one combined program per keyword set (GPU program types 4 and 25),
     its parameter block (std140 offsets of the generated declarations), vertex input table, and the
     variant tables of the three Android tiers.

The editor's own D3D11/GLES3/Vulkan output for the reference corpus (shader_corpus) is the oracle for the
layouts. A variant that cannot be translated is recorded with the reason; nothing is silently replaced.
Generating a program is not a validation: rendering is checked on the device (shader_probe).
"""
from __future__ import annotations

import concurrent.futures as futures
import copy
import hashlib
import json
import os
import re
import struct
import subprocess
from pathlib import Path

from . import ROOT
from . import shader_rdef as R
from . import unity_shader_format as F
from .shaders import dxbc_containers

WORK = ROOT / "work/shaders/android"
HLSLCC_SRC = ROOT / "deps/src/HLSLcc"
DRIVER_DIR = ROOT / "work/shaders/hlslcc-build"
DRIVER = DRIVER_DIR / "urm_hlslcc.exe"
NDK_TOOLS = ROOT / "deps/android-ndk-r23b/shader-tools/windows-x86_64"
ZIG = ROOT / "deps/hosttools/ziglang/zig.exe"

GLES3, VULKAN = 9, 18
GPU_GLES3, GPU_VULKAN = 4, 25
D3D11_GROUP = 3                      # D3D11 players keep every variant in the last tier group
# Variant table layout: SRP projects (the game uses URP) keep every variant in group 3, like D3D11;
# the built-in pipeline serializes three tier groups instead.

# HLSLcc flags (include/hlslcc.h)
F_UBO, F_GLOBALS_NEVER_UBO, F_NO_GLOBALS_STRUCT = 0x1, 0x8, 0x800
F_WRAP_UBO, F_REMOVE_UNUSED_GLOBALS, F_TRANSLATE_MATRICES = 0x8000, 0x10000, 0x20000
F_VULKAN_BINDINGS, F_FORCE_EXPLICIT_LOCATIONS, F_MOBILE = 0x40000, 0x8000000, 0x40000000
# FORCE_EXPLICIT_LOCATIONS: the editor's GLES3 programs carry UNITY_LOCATION(n)/UNITY_BINDING(n) qualifiers.
GLES_FLAGS = (F_UBO | F_GLOBALS_NEVER_UBO | F_NO_GLOBALS_STRUCT | F_WRAP_UBO | F_REMOVE_UNUSED_GLOBALS |
              F_TRANSLATE_MATRICES | F_FORCE_EXPLICIT_LOCATIONS | F_MOBILE)
VULKAN_FLAGS = F_UBO | F_NO_GLOBALS_STRUCT | F_REMOVE_UNUSED_GLOBALS | F_TRANSLATE_MATRICES | F_VULKAN_BINDINGS | F_MOBILE

# Unity ShaderChannel for vertex inputs (in_<SEMANTIC><index>)
CHANNEL = {"POSITION0": 0, "NORMAL0": 1, "TANGENT0": 2, "COLOR0": 3,
           **{f"TEXCOORD{i}": 4 + i for i in range(8)}, "BLENDWEIGHTS0": 12, "BLENDWEIGHT0": 12,
           "BLENDINDICES0": 13}
VULKAN_ATTRIB0 = 13                  # vertex component of generic attribute location 0
VULKAN_STAGE = {"vertex": 0x04, "fragment": 0x08}
# Per-draw built-ins that the GLES device binds itself (absent from the official $Globals blocks).
# HLSLcc SHADER_VARIABLE_TYPE -> Unity parameter type per backend
INT_TYPES = {2, 19}                  # SVT_INT, SVT_UINT
BOOL_TYPE = 1


class Incompatible(Exception):
    """A variant that cannot be expressed on the Android backend; the reason is recorded."""


class Excluded(Incompatible):
    """A variant the backend cannot run and the player never selects on it (e.g. single-pass instanced VR on GLES3).
    Recorded separately from real incompatibilities; it is still absent from the Android shader."""


# ---------------------------------------------------------------------------------------------- tools
def ensure_driver():
    sources = sorted((HLSLCC_SRC / "src").glob("*.cpp")) + [Path(__file__).with_name("hlslcc_driver.cpp")]
    c_sources = sorted((HLSLCC_SRC / "src/cbstring").glob("*.c"))
    newest = max(p.stat().st_mtime_ns for p in sources + c_sources)
    if DRIVER.exists() and DRIVER.stat().st_mtime_ns >= newest:
        return DRIVER
    DRIVER_DIR.mkdir(parents=True, exist_ok=True)
    inc = [f"-I{HLSLCC_SRC}", f"-I{HLSLCC_SRC / 'include'}", f"-I{HLSLCC_SRC / 'src'}",
           f"-I{HLSLCC_SRC / 'src/cbstring'}", f"-I{HLSLCC_SRC / 'src/internal_includes'}"]
    jobs = [[str(ZIG), "c++", "-std=c++14", "-O2", "-w", "-c", *inc, str(s), "-o", str(DRIVER_DIR / (s.name + ".o"))]
            for s in sources]
    jobs += [[str(ZIG), "cc", "-O2", "-w", "-c", *inc, str(s), "-o", str(DRIVER_DIR / (s.name + ".o"))]
             for s in c_sources]
    with futures.ThreadPoolExecutor(8) as pool:
        for r in pool.map(lambda c: subprocess.run(c, capture_output=True, text=True), jobs):
            if r.returncode:
                raise RuntimeError(r.stderr[-2000:])
    subprocess.run([str(ZIG), "c++", *map(str, sorted(DRIVER_DIR.glob("*.o"))), "-o", str(DRIVER)], check=True)
    return DRIVER


def run_hlslcc(lang, flags, dxbcs, prefix: Path):
    """dxbcs: list of containers (with RDEF). Returns [(glsl, reflection json)] in the same order."""
    paths = []
    for i, d in enumerate(dxbcs):
        p = prefix.with_name(f"{prefix.name}.in{i}.dxbc")
        p.write_bytes(d)
        paths.append(str(p))
    r = subprocess.run([str(DRIVER), lang, f"{flags:x}", str(prefix), *paths], capture_output=True, text=True)
    if r.returncode:
        raise Incompatible(f"HLSLcc {lang}: " + (r.stderr.strip()[-400:] or f"exit {r.returncode}"))
    out = []
    for i in range(len(dxbcs)):
        out.append((Path(f"{prefix}.{i}.glsl").read_text(encoding="utf-8"),
                    json.loads(Path(f"{prefix}.{i}.json").read_text(encoding="utf-8"))))
    return out


# ------------------------------------------------------------------------------------- D3D11 variants
def stage_variants(tree, blob_entries, shader_pass, key):
    """[(keyword indices, requirements, dxbc with RDEF, resources)] for one D3D11 stage, in serialized order."""
    prog = shader_pass[key]
    groups = [g for g in prog["m_PlayerSubPrograms"] if g]
    if not groups:
        return []
    if len(groups) != 1 or not prog["m_PlayerSubPrograms"][D3D11_GROUP]:
        raise Incompatible(f"{key}: unexpected D3D11 tier grouping")
    names = {index: name for name, index in shader_pass["m_NameIndices"]}
    out = []
    for j, sub in enumerate(prog["m_PlayerSubPrograms"][D3D11_GROUP]):
        record = F.parse_program(blob_entries[sub["m_BlobIndex"]])
        containers = [d for _, d, _ in dxbc_containers(record["code"])]
        if len(containers) != 1:
            raise Incompatible(f"{key}: {len(containers)} DXBC containers in one program")
        block_index = prog["m_ParameterBlobIndices"][D3D11_GROUP][j] if prog["m_ParameterBlobIndices"] else None
        block = F.parse_params(blob_entries[block_index]) if block_index is not None else None
        res = R.stage_resources(prog["m_CommonParameters"], block, names)
        out.append({"keywords": list(sub["m_KeywordIndices"]), "requirements": sub["m_ShaderRequirements"],
                    "container": containers[0], "resources": res})
    return out


FRAGMENT_BLOCK_SUFFIX = "_urm_fs"
FACTOR_COMMON = True       # move members shared by every program of a pass into m_CommonParameters
# Only a cbuffer declared by every program of the pass may be factored: the player resolves the
# common members against each program, and a program without the cbuffer makes the whole
# shader unsupported (measured on Mali GLES3 and Vulkan with Unlit/Texture).
COMMON_REQUIRES_ALL = True


def _union(variants):
    """{name: layout or None}: the union of one stage's layouts of each named cbuffer over its variants;
    None when the variants disagree (built-in UnityPerCamera differs between variants of Sprites/Default)."""
    union = {}
    for variant in variants:
        for name, cb in variant["resources"]["cbs"].items():
            if name == "$Globals" or (name in union and union[name] is None):
                continue
            entry = union.setdefault(name, {"size": 0, "vars": {}, "structs": {}})
            entry["size"] = max(entry["size"], cb["size"])
            for key in ("vars", "structs"):
                for n, v in cb[key].items():
                    if entry[key].setdefault(n, v) != v:
                        union[name] = None
                        break
                if union[name] is None:
                    break
    return union


def _compatible(a, b):
    """True when the two stage layouts of one cbuffer agree (no member at a different place or overlapping)."""
    for n in a["structs"].keys() & b["structs"].keys():
        if a["structs"][n] != b["structs"][n]:
            return False
    merged = dict(a["vars"])
    for n, v in b["vars"].items():
        if merged.setdefault(n, v) != v:
            return False
    spans = sorted((v["offset"], v["offset"] + R._var_size(v)) for v in merged.values())
    return all(x[1] <= y[0] for x, y in zip(spans, spans[1:]))


def pass_blocks(vertex, fragment):
    """Layouts of the named constant buffers for a pass: {stage: {name: (glsl block name, layout)}}.

    D3D11 records per stage only the members it reads, but a named cbuffer has one declaration in the
    source: the editor's GLES3/Vulkan programs declare the same complete block in both stages (URP
    UnityPerMaterial: size 40 in the vertex and fragment programs), so compatible stage layouts are merged.
    D3D11 binds constant buffers per stage, and a name can carry different layouts in the two stages
    (built-in UnityPerCamera: 144 bytes in the vertex program, 128 in the fragment program); a GLSL block
    name is program-wide, so the fragment block is then given its own name. The engine resolves the
    parameters of a block by member name. $Globals is per stage and stays apart."""
    stage = {"vertex": _union(vertex), "fragment": _union(fragment)}
    out = {"vertex": {}, "fragment": {}}
    for name in stage["vertex"].keys() | stage["fragment"].keys():
        v, f = stage["vertex"].get(name), stage["fragment"].get(name)
        if v and f and _compatible(v, f):
            merged = {"size": max(v["size"], f["size"]), "vars": {**v["vars"], **f["vars"]},
                      "structs": {**v["structs"], **f["structs"]}}
            out["vertex"][name] = out["fragment"][name] = (name, merged)
            continue
        # Each variant keeps its own layout where its stage disagrees (layout None); in a program the two
        # stages then use distinct block names.
        if name in stage["vertex"]:
            out["vertex"][name] = (name, v)
        if name in stage["fragment"]:
            out["fragment"][name] = (name + FRAGMENT_BLOCK_SUFFIX if name in stage["vertex"] else name, f)
    return out


def attach_rdef(variant, blocks):
    """Builds the variant's RDEF with the pass-wide layout of its named cbuffers."""
    res = variant["resources"]
    cbs, bindings, known = {}, {}, {}
    for name, cb in res["cbs"].items():
        glsl_name, layout = blocks.get(name, (name, cb))
        cbs[glsl_name] = layout or cb
        known[glsl_name] = set(cb["vars"])
    for name, slot in res["bindings"].items():
        bindings[blocks.get(name, (name,))[0]] = slot
    program, major, minor = R.shader_version(variant["container"])
    variant["dxbc"] = R.with_rdef(variant["container"],
                                  R.build_rdef(dict(res, cbs=cbs, bindings=bindings), major, minor, program))
    variant["known"] = known


def known_members(vertex, fragment):
    """Members of each cbuffer the D3D11 metadata describes for this variant (both stages)."""
    out = {}
    for stage in (vertex, fragment):
        for name, members in stage["known"].items():
            out.setdefault(name, set()).update(members)
    return out


def combine_variants(vertex, fragment):
    """Android keeps one program per keyword set: every vertex variant with each compatible fragment
    variant (they agree on the keywords both stages know), in D3D11 order. Matches the editor's output."""
    vu = {k for v in vertex for k in v["keywords"]}
    fu = {k for f in fragment for k in f["keywords"]}
    seen, out = set(), []
    for v in vertex:
        for f in fragment:
            if set(v["keywords"]) & fu == set(f["keywords"]) & vu:
                keys = tuple(sorted(set(v["keywords"]) | set(f["keywords"])))
                if keys not in seen:
                    seen.add(keys)
                    out.append((list(keys), v, f))
    return out


# ------------------------------------------------------------------------------------- layout helpers
def _align_size(c, loose=False):
    if c.get("struct"):
        return 16, _struct_size(c) * max(1, c["array"])
    if c["matrix"]:
        return 16, 16 * c["cols"] * max(1, c["array"])
    n = c["cols"]
    if c["array"]:
        # Uniform blocks: std140 array stride 16. Loose GLES uniforms (glUniform*v): tightly packed elements.
        return 16, (4 * n if loose else 16) * c["array"]
    return (4 if n == 1 else 8 if n == 2 else 16), 4 * n


def std140(consts, loose=False):
    """[(const, offset)], end offset of a uniform block (or of the loose GLES uniforms with loose=True)
    declared in this order. Verified against the editor's GLES3/Vulkan parameter blocks (shader_corpus)."""
    offset, out = 0, []
    for c in consts:
        align, size = _align_size(c, loose)
        offset = (offset + align - 1) & ~(align - 1)
        out.append((c, offset))
        offset += size
    return out, offset


def _struct_size(c):
    """std140 size of one element of a struct array: members laid out in order, rounded up to 16 bytes."""
    _, end = std140(c["members"])
    return (end + 15) & ~15


def _struct_param(c, offset, backend):
    layout, _ = std140(c["members"])
    return {"name": c["name"], "offset": offset, "array": c["array"], "size": _struct_size(c),
            "members": [_param(m, off, backend) for m, off in layout if _listed(m)]}


def _extent(c, loose=False):
    return _align_size(c, loose)[1]


def group_constants(calls):
    """Reflection call stream -> {cb name: [const]} in declaration order, plus cb bindings.

    Instancing arrays arrive as their members ("PropsArray[]._Color") followed by the struct itself
    (type 0, array = element count); they become {"struct": True, "name", "array", "members"} entries."""
    blocks, bindings, current, pending = {}, {}, None, {}
    for c in calls:
        if c["k"] == "cb":
            current = blocks.setdefault(c["name"], [])
        elif c["k"] == "const":
            if current is None:
                raise Incompatible("constant outside a constant buffer")
            if "[]." in c["name"]:
                owner, member = c["name"].split("[].", 1)
                if "." in member or "[" in member:
                    raise Incompatible(f"nested struct constant {c['name']}")
                pending.setdefault(owner, []).append(dict(c, name=member))
            elif c["type"] == 0:
                members = pending.pop(c["name"], None)
                if not members:
                    raise Incompatible(f"struct constant {c['name']} without members")
                current.append({"struct": True, "name": c["name"], "array": c["array"], "members": members})
            else:
                current.append(c)
        elif c["k"] == "cbbind":
            bindings[c["name"]] = c["bind"]
        elif c["k"] == "diag" and c["error"]:
            raise Incompatible(c["text"])
    if pending:
        raise Incompatible(f"struct members without their struct: {sorted(pending)}")
    return blocks, bindings


def _listed(c):
    if c.get("struct"):
        return False      # serialized in the block's struct list (_struct_param)
    if c["name"].startswith(R.PAD_PREFIX):
        return False
    if c["matrix"] and (c["rows"], c["cols"]) != (4, 4):
        return False  # Unity serializes only 4x4 matrix parameters (the editor omits float3x3 too)
    return True


def _param(c, offset, backend):
    if c["type"] in INT_TYPES:
        ptype = 5 if backend == GLES3 else 1
    elif c["type"] == BOOL_TYPE:
        raise Incompatible(f"bool constant {c['name']}")
    else:
        ptype = 0
    return {"name": c["name"], "type": ptype, "rows": c["rows"], "cols": c["cols"], "matrix": int(c["matrix"]),
            "array": c["array"], "offset": offset}


def _texture_dim(name, stages):
    plain = name[len("hlslcc_zcmp"):] if name.startswith("hlslcc_zcmp") else name
    for st in stages:
        t = st["resources"]["textures"].get(plain)
        if t:
            return (t["dim"] << 1) | t["ms"]
    raise Incompatible(f"texture {name} not described by the D3D11 parameters")


def vertex_table(vertex_reflection, vulkan_glsl=None):
    """channel mask and (channel, vertex component) pairs."""
    inputs = [c for c in vertex_reflection["calls"] if c["k"] == "input"]
    mask, pairs = 0, []
    for c in inputs:
        semantic = c["name"].removeprefix("in_")
        if semantic not in CHANNEL:
            raise Incompatible(f"vertex input {c['name']} has no Unity channel")
        mask |= 1 << CHANNEL[semantic]
    if vulkan_glsl is not None:
        for loc, name in re.findall(r"layout\(location = (\d+)\) in [^;]*\b(in_\w+);", vulkan_glsl):
            pairs.append((CHANNEL[name[3:]], VULKAN_ATTRIB0 + int(loc)))
    return mask, pairs


# ------------------------------------------------------------------------------------------- GLES3

SHADOW_DECL = re.compile(r"\b(samplerCubeShadow|sampler2DArrayShadow)\s+(\w+)\s*;")


def _call_args(text, start):
    """Top-level arguments of the call whose '(' is at text[start]; returns (args, end index after ')')."""
    depth, args, cur = 0, [], start + 1
    for i in range(start, len(text)):
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                args.append(text[cur:i])
                return args, i + 1
        elif c == "," and depth == 1:
            args.append(text[cur:i])
            cur = i + 1
    raise Incompatible("unbalanced call in GLSL")


def shadow_lod(glsl):
    """SampleCmpLevelZero on cube / 2D-array shadow maps: HLSLcc emits textureLod(samplerCubeShadow, P, 0.0),
    which neither ESSL 3.00 nor GLSL 4.40 define (GL_EXT_texture_shadow_lod is absent from the Mali GLES driver
    and from the NDK glslc). textureGrad with zero derivatives exists for both types and selects the base level
    with the magnification filter, exactly as an explicit LOD 0 does. Any other LOD is refused."""
    kinds = dict((n, t) for t, n in SHADOW_DECL.findall(glsl))
    out, pos = [], 0
    for m in re.finditer(r"\btextureLod\(", glsl):
        if m.start() < pos:
            continue
        args, end = _call_args(glsl, m.end() - 1)
        first = args[0].strip()
        kind = next((t for t in ("samplerCubeShadow", "sampler2DArrayShadow") if first.startswith(t + "(")),
                    kinds.get(first))
        if kind is None:
            continue
        if len(args) != 3 or args[2].strip() not in ("0.0", "0"):
            raise Incompatible(f"textureLod on {kind} with LOD {args[-1].strip()}")
        zero = "vec3(0.0)" if kind == "samplerCubeShadow" else "vec2(0.0)"
        out.append(glsl[pos:m.start()] + f"textureGrad({args[0]},{args[1]}, {zero}, {zero})")
        pos = end
    return "".join(out) + glsl[pos:]

# D3D11 reference trigonometry (V12, tools/urmrc/shader_numeric.py). D3D11 leaves sin/cos precision outside
# [-100pi, 100pi] undefined; the reference GPU (NVIDIA, D3D11) evaluates sin(x) = sin(2pi * frac(RZ(x * fl(1/2pi))))
# (model error <= 3.3e-7 over 65,536 measured arguments up to 23,040), the Mali reduces differently (error up to
# 6.5e-4). ShaderGraph hash noise frac(sin(x) * 43758.5453) amplifies that into a different noise field. With
# URM_D3D_TRIG=1 the converter replaces sin/cos by that model: the RZ product is computed exactly in integers
# (12-bit partial products, valid in ESSL 3.00 and GLSL 4.50 without fma), the sine of the turn fraction by a
# degree-13/14 Taylor polynomial on a quarter period. Opt-in: it reproduces one vendor's D3D11 behaviour.
D3D_TRIG_ENV = "URM_D3D_TRIG"
D3D_TRIG_HELPERS = """
// UnityRecomp-Mobile: D3D11 reference sin/cos model (shader_android.py, D3D_TRIG_HELPERS)
highp float urm_turns(highp float x) {
    highp uint bx = floatBitsToUint(x);
    highp uint ex = (bx >> 23u) & 255u;
    if (ex == 0u || ex == 255u) return fract(x * 0.159154937);
    highp uint mx = (bx & 8388607u) | 8388608u;
    highp uint a1 = mx >> 12u, a0 = mx & 4095u;
    highp uint mid = a1 * 2435u + a0 * 2607u;
    highp uint lo = a0 * 2435u + ((mid & 4095u) << 12u);
    highp uint hi = a1 * 2607u + (mid >> 12u) + (lo >> 24u);
    highp uint m = hi;
    int e = int(ex) - 176 + 24;
    if (hi < 8388608u) { m = (hi << 1u) | ((lo >> 23u) & 1u); e -= 1; }
    highp float t = float(m) * uintBitsToFloat(uint(clamp(e + 127, 1, 254)) << 23u);
    return fract((bx >> 31u) != 0u ? -t : t);
}
highp float urm_turn_sin(highp float f, int shift) {
    highp float q4 = f * 4.0;
    highp float q = floor(q4);
    highp float r = q4 - q;
    highp float r2 = r * r;
    highp float s = r * (1.5707963 + r2 * (-0.64596410 + r2 * (0.079692626 + r2 * (-0.0046817541 + r2 * (0.00016044118 + r2 * (-3.5988432e-06 + r2 * 5.6921729e-08))))));
    highp float c = 1.0 + r2 * (-1.2337006 + r2 * (0.25366951 + r2 * (-0.020863481 + r2 * (0.00091926027 + r2 * (-2.5202042e-05 + r2 * (4.7108748e-07 + r2 * -6.3866031e-09))))));
    int quadrant = (int(q) + shift) & 3;
    return quadrant == 0 ? s : quadrant == 1 ? c : quadrant == 2 ? -s : -c;
}
highp float urm_sin(highp float x) { return urm_turn_sin(urm_turns(x), 0); }
highp vec2 urm_sin(highp vec2 x) { return vec2(urm_sin(x.x), urm_sin(x.y)); }
highp vec3 urm_sin(highp vec3 x) { return vec3(urm_sin(x.x), urm_sin(x.y), urm_sin(x.z)); }
highp vec4 urm_sin(highp vec4 x) { return vec4(urm_sin(x.x), urm_sin(x.y), urm_sin(x.z), urm_sin(x.w)); }
highp float urm_cos(highp float x) { return urm_turn_sin(urm_turns(x), 1); }
highp vec2 urm_cos(highp vec2 x) { return vec2(urm_cos(x.x), urm_cos(x.y)); }
highp vec3 urm_cos(highp vec3 x) { return vec3(urm_cos(x.x), urm_cos(x.y), urm_cos(x.z)); }
highp vec4 urm_cos(highp vec4 x) { return vec4(urm_cos(x.x), urm_cos(x.y), urm_cos(x.z), urm_cos(x.w)); }
"""
TRIG_CALL = re.compile(r"\b(sin|cos)\(")


def d3d_trig(glsl):
    """Applies D3D_TRIG_HELPERS when URM_D3D_TRIG=1 (see above); otherwise returns the HLSLcc output unchanged."""
    if os.environ.get(D3D_TRIG_ENV) != "1" or not TRIG_CALL.search(glsl):
        return glsl
    lines = glsl.split("\n")
    at = next(i for i, line in enumerate(lines)
              if line.strip() and not line.lstrip().startswith(("#", "precision")))
    body = TRIG_CALL.sub(lambda m: f"urm_{m[1]}(", "\n".join(lines[at:]))
    return "\n".join(lines[:at]) + "\n" + D3D_TRIG_HELPERS + body


# D3D11 interpolates a varying from plane equations (a + (b - a) * i + (c - a) * j): an infinite vertex output reaches
# the pixel shader as NaN, and saturate(NaN) is 0. The Mali keeps it infinite (saturate gives 1). Airlock/UI/InteractButton
# relies on it: distance / _RangeUntilFade with the saved 0 means "never fades"; on the Mali every pixel was discarded.
INFINITE_VARYING = re.compile(r"\b(vs_\w+\.[xyzw]) = [\w.]+ / [^;]*?\b_RangeUntilFade;")
INFINITE_HELPER = """
// UnityRecomp-Mobile: value saturated after interpolation; non-finite is NaN on D3D11, saturate(NaN) = 0
highp float urm_interpolated(highp float x) { return (floatBitsToUint(x) & 2139095040u) == 2139095040u ? 0.0 : x; }
"""


def d3d_infinite_varying(vertex, fragment):
    """Returns the fragment stage with the D3D11 result for the varyings matched by INFINITE_VARYING."""
    for varying in sorted(set(INFINITE_VARYING.findall(vertex))):
        use = re.compile(r"(\bu_xlat\w+(?:\.\w+)?) = " + re.escape(varying) + r";(?=(?:\s*#\w[^\n]*\n)*\s*\1 = (?:min\(max|clamp)\(\1, 0\.0|\s*\n\s*\1 = (?:min\(max|clamp)\(\1, 0\.0)")
        fragment, n = use.subn(lambda m: f"{m[1]} = urm_interpolated({varying});", fragment)
        clamps, m = re.subn(r"\bclamp\(" + re.escape(varying) + r", 0\.0, 1\.0\)", f"clamp(urm_interpolated({varying}), 0.0, 1.0)", fragment)
        fragment = clamps
        if not n + m:
            if varying in fragment.split("void main")[-1]:
                raise Incompatible(f"{varying}: infinite varying not saturated as expected")
            continue
        lines = fragment.split("\n")
        at = next(i for i, line in enumerate(lines) if line.strip() and not line.lstrip().startswith(("#", "precision")))
        if "urm_interpolated(highp" not in fragment:
            fragment = "\n".join(lines[:at]) + "\n" + INFINITE_HELPER + "\n".join(lines[at:])
    return fragment


GLSL_EXTENSION = re.compile(r"^\s*#extension\s+(\w+)\s*:\s*require", re.M)
# Desktop OpenGL extensions HLSLcc emits for ES targets; they are absent from the Khronos ES registry and
# the Mali driver rejects them ("P0003: Extension not supported"). gl_Layer written by the vertex stage
# only appears in STEREO_INSTANCING_ON variants (single-pass instanced VR), which a non-XR player never enables.
GLES_DESKTOP_EXTENSIONS = {"GL_AMD_vertex_shader_layer"}


def gles_program(keywords, kw_names, vertex, fragment, work: Path):
    known = known_members(vertex, fragment)
    (ps, ps_ref), (vs, vs_ref) = run_hlslcc("es300", GLES_FLAGS, [fragment["dxbc"], vertex["dxbc"]], work / "gles")
    ps, vs = d3d_trig(shadow_lod(ps)), d3d_trig(shadow_lod(vs))
    ps = d3d_infinite_varying(vs, ps)
    stage_blocks = {}
    for stage, ref in (("fragment", ps_ref), ("vertex", vs_ref)):
        stage_blocks[stage] = group_constants(ref["calls"])
    cbs, params, sizes, records = [{"name": "", "size": 0, "params": [], "structs": []}], {}, {}, []
    ubos = {}
    for stage in ("fragment", "vertex"):
        blocks, bindings = stage_blocks[stage]
        for name, consts in blocks.items():
            if name == "$Globals":
                # Loose GLES uniforms: each stage is laid out on its own (tight arrays); the fragment stage is
                # listed first and a vertex parameter whose offset is already taken is dropped. The block size is
                # the first listed stage's end offset. Verified on 56/56 editor GLES3 programs (shader_corpus).
                layout, size = std140(consts, loose=True)
                sizes.setdefault("$Globals", size)
                taken = {q["offset"] for q in params.values()}
                for c, off in layout:
                    if _listed(c) and c["name"] not in params and off not in taken:
                        params[c["name"]] = _param(c, off, GLES3)
                continue
            layout, size = std140(consts)
            if name in ubos:
                if ubos[name]["size"] != size:
                    raise Incompatible(f"uniform block {name} differs between stages")
                continue
            ubos[name] = {"name": name, "size": size,
                          "structs": [_struct_param(c, off, GLES3) for c, off in layout if c.get("struct")],
                          "params": [_param(c, off, GLES3) for c, off in layout
                                     if _listed(c) and c["name"] in known.get(name, ())]}
        for name, bind in bindings.items():
            if name not in ubos:
                raise Incompatible(f"binding for unknown block {name}")
    if params:
        cbs.append({"name": "$Globals", "size": sizes["$Globals"], "params": list(params.values()), "structs": []})
    cbs.extend(ubos.values())
    seen = set()
    for stage, ref in (("fragment", ps_ref), ("vertex", vs_ref)):
        for c in ref["calls"]:
            if c["k"] == "tex" and c["name"] not in seen:
                seen.add(c["name"])
                records.append({"name": c["name"], "kind": 0, "index": c["bind"], "sampler": c["sampler"],
                                "dim_ms": _texture_dim(c["name"], (fragment, vertex))})
            elif c["k"] == "buf":
                # ES 3.0 has no storage buffers; the editor omits these variants from GLES3 too
                # (corpus: URP Particles/Unlit has PROCEDURAL_INSTANCING_ON on Vulkan only).
                raise Excluded(f"GLES3 has no storage buffer for {c['name']} (variant omitted, as the editor does)")
    if params:
        records.append({"name": "$Globals", "kind": 1, "index": 0, "flags": 0})
    for stage in ("fragment", "vertex"):
        for name, bind in stage_blocks[stage][1].items():
            if name not in seen:
                seen.add(name)
                records.append({"name": name, "kind": 1, "index": bind, "flags": 0})
    for stage, text in (("vertex", vs), ("fragment", ps)):
        for ext in GLSL_EXTENSION.findall(text):
            if ext in GLES_DESKTOP_EXTENSIONS or ext.startswith("GL_ARB_"):
                raise Excluded(f"GLES3 {stage} requires desktop-only {ext}")
    mask, _ = vertex_table(vs_ref)
    code = f"#ifdef VERTEX\n{vs}\n#endif\n#ifdef FRAGMENT\n{ps}\n#endif\n".encode("ascii")
    program = {"gpu_type": GPU_GLES3, "stats": [0, 0, 0, 0], "keywords": [kw_names[k] for k in keywords],
               "code": code, "tail": [mask, 0]}
    return F.write_program(program), F.write_params({"cbs": cbs, "records": records})


# ------------------------------------------------------------------------------------------ Vulkan
def _flip_y(glsl):
    """Unity's Vulkan vertex programs negate clip-space Y after the D3D-convention position."""
    glsl, count = re.subn(r"\bvoid main\(\)", "void urm_vertex_main()", glsl)
    if count != 1:
        raise Incompatible("cannot locate vertex main")
    return glsl + "\nvoid main()\n{\n    urm_vertex_main();\n    gl_Position.y = -gl_Position.y;\n}\n"


def _spirv(glsl, stage, work: Path):
    src = work / f"vk.{stage}.glsl"
    spv = work / f"vk.{stage}.spv"
    src.write_text(glsl, encoding="ascii")
    r = subprocess.run([str(NDK_TOOLS / "glslc.exe"), f"-fshader-stage={'vert' if stage == 'vertex' else 'frag'}",
                        "--target-env=vulkan1.0", "-O", str(src), "-o", str(spv)], capture_output=True, text=True)
    if r.returncode:
        raise Incompatible("glslc: " + r.stderr.strip()[-400:])
    r = subprocess.run([str(NDK_TOOLS / "spirv-val.exe"), "--target-env", "vulkan1.0", str(spv)],
                       capture_output=True, text=True)
    if r.returncode:
        raise Incompatible("spirv-val: " + (r.stdout + r.stderr).strip()[-400:])
    return spv


def _smolv(spv: Path, codec):
    out = spv.with_suffix(".smolv")
    subprocess.run([str(codec), "encode", str(spv), str(out)], check=True, capture_output=True)
    return out.read_bytes()


def vulkan_payload(vertex_smolv, fragment_smolv, vertex_spv, fragment_spv):
    """Unity Vulkan program: header (stage offsets/sizes, per-stage hashes) then fragment and vertex SMOL-V."""
    head = bytearray(0xB0)
    frag_off = 0xB0
    vert_off = frag_off + len(fragment_smolv)
    struct.pack_into("<5I", head, 0, 0x02000060, vert_off, len(vertex_smolv), frag_off, len(fragment_smolv))
    struct.pack_into("<I", head, 76, 1)
    head[80:96] = hashlib.md5(vertex_spv).digest()
    head[96:112] = hashlib.md5(fragment_spv).digest()
    return bytes(head) + fragment_smolv + vertex_smolv


GLSL_SCALAR = {"float": (3, 1), "vec2": (3, 2), "vec3": (3, 3), "vec4": (3, 4),
               "int": (2, 1), "ivec2": (2, 2), "ivec3": (2, 3), "ivec4": (2, 4),
               "uint": (19, 1), "uvec2": (19, 2), "uvec3": (19, 3), "uvec4": (19, 4)}
BLOCK_DECL = re.compile(r"layout\(set = (\d+), binding = (\d+)(?:, std140)?\) uniform (\w+) \{\n(.*?)\n\};", re.S)
TEX_DECL = re.compile(r"layout\(set = (\d+), binding = (\d+)\) uniform (\w+)\s+([iu]?)texture(\w+) (\w+);")
SMP_DECL = re.compile(r"layout\(set = (\d+), binding = (\d+)\) uniform (\w+)\s+(sampler|samplerShadow) (\w+);")
BUF_DECL = re.compile(r"layout\(set = (\d+), binding = (\d+), std430\) (readonly )?buffer (\w+) \{")
OTHER_RESOURCE = re.compile(r"^\s*layout\([^)]*\)\s*(?:\w+\s+)*(?:buffer|image\w*|[iu]?image\w*)\b", re.M)
SAMPLER_CONSTRUCT = re.compile(r"\b([iu]?sampler\w+)\((\w+), (\w+)\)")
# GLSL built-ins that ignore the sampler state (HLSLcc pairs them with any declared sampler on Vulkan).
SAMPLER_AGNOSTIC = {"texelFetch", "texelFetchOffset", "textureSize", "textureQueryLevels", "textureSamples"}
INLINE_SAMPLER = re.compile(r"(?:sampler)?" + re.escape(R.INLINE_SAMPLER_PREFIX) + r"(\d+)_([0-9a-f]+)$")  # HLSLcc Vulkan prefixes "sampler"


def _glsl_members(body, where, structs=None, constants=None):
    consts = []
    for line in body.splitlines():
        m = re.fullmatch(r"\s*(?:(?:highp|mediump|lowp) )?(\w+) (\w+)(?:\[(\w+)\])?;", line)
        if not m:
            raise Incompatible(f"{where}: unsupported member declaration {line.strip()[:80]}")
        typ, member, count = m.group(1), m.group(2), m.group(3) or "0"
        count = int(count) if count.isdigit() else (constants or {}).get(count)
        if count is None:
            raise Incompatible(f"{where}: array size {m.group(3)} unknown")
        if structs is not None and typ in structs:
            consts.append({"struct": True, "name": member, "array": count, "members": structs[typ]})
            continue
        mat = re.fullmatch(r"hlslcc_mtx(\d)x(\d)(\w+)", member)
        if mat:
            rows, cols = int(mat.group(1)), int(mat.group(2))
            n = count or cols
            consts.append({"name": mat.group(3), "type": 3, "rows": rows, "cols": cols, "matrix": 1,
                           "array": n // cols if n > cols else 0})
        elif typ in GLSL_SCALAR:
            t, cols = GLSL_SCALAR[typ]
            consts.append({"name": member, "type": t, "rows": 1, "cols": cols, "matrix": 0, "array": count})
        else:
            raise Incompatible(f"{where}: member type {typ} not supported")
    return consts


def glsl_blocks(glsl):
    """{name: (set, binding, [const])} of the uniform blocks HLSLcc declared (Vulkan GLSL carries no reflection).
    Instancing arrays use specialization constants for their length; the declared default is the length."""
    constants = {n: int(v) for n, v in re.findall(r"layout\(constant_id = \d+\) const int (\w+) = (\d+);", glsl)}
    structs = {n: _glsl_members(body, f"struct {n}") for n, body in
               re.findall(r"^struct (\w+) \{\n(.*?)\n\};", glsl, re.S | re.M)}
    out = {}
    for s, b, name, body in BLOCK_DECL.findall(glsl):
        out[name] = (int(s), int(b), _glsl_members(body, f"block {name}", structs, constants))
    return out


def vulkan_resources(stages):
    """Reassigns set-0 resources the way the editor serializes them and returns (glsl per stage, records).

    stages: {"fragment": glsl, "vertex": glsl}. When every texture is sampled only with its own sampler
    (sampler<Texture>), textures become combined image samplers (sampler field 0xFFFFFFFF). Otherwise the
    program keeps separate images and samplers: textures first, then samplers; a texture's own sampler is
    recorded in its texture record and inline samplers become kind-4 records (editor corpus, Features KW_B)."""
    textures, samplers, mask, buffers = {}, {}, {}, {}
    uses = {}
    for stage, glsl in stages.items():
        # Read-only structured buffers keep the set/binding HLSLcc assigns and become kind-2 records with
        # flags 1 (editor corpus: URP Particles/Unlit PROCEDURAL_INSTANCING_ON, set 0 binding 2; the game's
        # 22 D3D11 buffer records also carry flags 1). Writable buffers and images have no oracle yet.
        for s, b, readonly, name in BUF_DECL.findall(glsl):
            if not readonly:
                raise Incompatible(f"writable storage buffer {name} on Vulkan is not supported yet")
            if buffers.setdefault(name, (int(s), int(b))) != (int(s), int(b)):
                raise Incompatible(f"storage buffer {name} has two bindings")
            mask[name] = mask.get(name, 0) | VULKAN_STAGE[stage]
        if OTHER_RESOURCE.search(BUF_DECL.sub("", glsl)):
            raise Incompatible("storage images on Vulkan are not supported yet")
        for s, b, prec, sign, dim, name in TEX_DECL.findall(glsl):
            textures.setdefault(name, (int(b), prec, sign, dim))
            mask[name] = mask.get(name, 0) | VULKAN_STAGE[stage]
        for s, b, prec, kind, name in SMP_DECL.findall(glsl):
            samplers.setdefault(name, (int(b), prec, kind))
            mask[name] = mask.get(name, 0) | VULKAN_STAGE[stage]
        for m in SAMPLER_CONSTRUCT.finditer(glsl):
            before = re.search(r"(\w+)\(\s*$", glsl[max(0, m.start() - 48):m.start()])
            if before and before.group(1) in SAMPLER_AGNOSTIC:
                continue
            uses.setdefault(m.group(2), set()).add((m.group(3), m.group(1).endswith("Shadow")))
    combined = all(all(smp == "sampler" + tex for smp, _ in pairs) and len({sh for _, sh in pairs}) == 1
                   for tex, pairs in uses.items())
    order = sorted(textures, key=lambda n: textures[n][0])
    binding = {name: i for i, name in enumerate(order)}
    records = []
    if combined:
        out = {}
        for stage, glsl in stages.items():
            glsl = SMP_DECL.sub("", glsl)
            glsl = SAMPLER_CONSTRUCT.sub(lambda m: m.group(2), glsl)

            def decl(m):
                name = m.group(6)
                shadow = "Shadow" if any(sh for _, sh in uses.get(name, ())) else ""
                return (f"layout(set = 0, binding = {binding[name]}) uniform {m.group(3)} "
                        f"{m.group(4)}sampler{m.group(5)}{shadow} {name};")
            out[stage] = TEX_DECL.sub(decl, glsl)
        for name in order:
            records.append((name, 0, (mask[name] << 24) | binding[name], 0xFFFFFFFF))
        return out, records + _buffer_records(buffers, mask, binding)
    for name in sorted(samplers, key=lambda n: samplers[n][0]):
        binding[name] = len(binding)
    out = {}
    for stage, glsl in stages.items():
        glsl = TEX_DECL.sub(lambda m: f"layout(set = 0, binding = {binding[m.group(6)]}) uniform {m.group(3)} "
                                      f"{m.group(4)}texture{m.group(5)} {m.group(6)};", glsl)
        out[stage] = SMP_DECL.sub(lambda m: f"layout(set = 0, binding = {binding[m.group(5)]}) uniform {m.group(3)} "
                                            f"{m.group(4)} {m.group(5)};", glsl)
    owned = set()
    for name in order:
        own = "sampler" + name
        sampler = (mask[own] << 24) | binding[own] if own in samplers else 0xFFFFFFFF
        owned.add(own)
        records.append((name, 0, (mask[name] << 24) | binding[name], sampler))
    for name in samplers:
        if name in owned:
            continue
        m = INLINE_SAMPLER.match(name)
        if not m:
            raise Incompatible(f"Vulkan sampler {name} belongs to no texture of the program")
        records.append(("", 4, (mask[name] << 24) | binding[name], int(m.group(2), 16)))
    return out, records + _buffer_records(buffers, mask, binding)


def _buffer_records(buffers, mask, binding):
    used = set(binding.values())
    out = []
    for name, (s, b) in sorted(buffers.items(), key=lambda kv: kv[1]):
        if s == 0 and b in used:
            raise Incompatible(f"storage buffer {name} binding {b} collides with a set-0 texture/sampler")
        out.append((name, 2, (mask[name] << 24) | (s << 16) | b, 1))
    return out


def vulkan_program(keywords, kw_names, vertex, fragment, work: Path, codec):
    known = known_members(vertex, fragment)
    (ps, _), (vs, vs_ref) = run_hlslcc("vulkan", VULKAN_FLAGS, [fragment["dxbc"], vertex["dxbc"]], work / "vk")
    glsl, resources = vulkan_resources({"fragment": ps, "vertex": _flip_y(vs)})
    glsl = {stage: d3d_trig(shadow_lod(code)) for stage, code in glsl.items()}
    glsl["fragment"] = d3d_infinite_varying(glsl["vertex"], glsl["fragment"])
    spv = {stage: _spirv(code, stage, work) for stage, code in glsl.items()}
    cbs, records, ubos = [{"name": "", "size": 0, "params": [], "structs": []}], [], {}
    for name, kind, index, extra in resources:
        if kind == 0:
            records.append({"name": name, "kind": 0, "index": index, "sampler": extra,
                            "dim_ms": _texture_dim(name, (fragment, vertex))})
    for stage in ("fragment", "vertex"):
        for name, (s, b, consts) in glsl_blocks(glsl[stage]).items():
            layout, size = std140(consts)
            if name in ubos:
                if ubos[name]["size"] != size or ubos[name]["binding"] != (s, b):
                    raise Incompatible(f"uniform block {name} differs between stages")
                ubos[name]["mask"] |= VULKAN_STAGE[stage]
                continue
            loose = LOOSE_BLOCKS.match(name)
            ubos[name] = {"size": size, "binding": (s, b), "mask": VULKAN_STAGE[stage],
                          "structs": [_struct_param(c, off, VULKAN) for c, off in layout if c.get("struct")],
                          "params": [_param(c, off, VULKAN) for c, off in layout
                                     if _listed(c) and (loose or c["name"] in known.get(name, ()))]}
    # Specialization constants (instancing array length): serialized in the nameless block with
    # offset = stage mask << 24 | constant_id, type int (editor corpus, URP Lit/Unlit INSTANCING_ON).
    spec = {}
    for stage in ("fragment", "vertex"):
        for cid, name in re.findall(r"layout\(constant_id = (\d+)\) const int (\w+) =", glsl[stage]):
            mask, prev = spec.get(name, (0, int(cid)))
            if prev != int(cid):
                raise Incompatible(f"specialization constant {name} has two ids")
            spec[name] = (mask | VULKAN_STAGE[stage], int(cid))
    for name, (mask, cid) in spec.items():
        cbs[0]["params"].append({"name": name, "type": 1, "rows": 1, "cols": 1, "matrix": 0, "array": 0,
                                 "offset": (mask << 24) | cid})
    for name, ubo in ubos.items():
        s, b = ubo["binding"]
        cbs.append({"name": name, "size": ubo["size"], "params": ubo["params"], "structs": ubo["structs"]})
        records.append({"name": name, "kind": 1, "index": (ubo["mask"] << 24) | (s << 16) | b, "flags": 0})
    for name, kind, index, extra in resources:
        if kind == 2:
            records.append({"name": name, "kind": 2, "index": index, "flags": extra})
    for name, kind, index, extra in resources:
        if kind == 4:
            records.append({"name": "", "kind": 4, "bind": index, "state": extra})
    smolv = {k: _smolv(v, codec) for k, v in spv.items()}
    payload = vulkan_payload(smolv["vertex"], smolv["fragment"], spv["vertex"].read_bytes(),
                             spv["fragment"].read_bytes())
    mask, pairs = vertex_table(vs_ref, glsl["vertex"])
    tail = [mask, len(pairs)] + [w for p in pairs for w in p]
    program = {"gpu_type": GPU_VULKAN, "stats": [0, 0, 0, 0], "keywords": [kw_names[k] for k in keywords],
               "code": payload, "tail": tail}
    return F.write_program(program), F.write_params({"cbs": cbs, "records": records})


# ------------------------------------------------------------------------------------------ passes
def _platform_blob(tree, platform):
    import lz4.block
    row = tree["platforms"].index(platform)
    (offset,), (compressed,), (raw,) = (tree[k][row] for k in ("offsets", "compressedLengths", "decompressedLengths"))
    data = bytes(tree["compressedBlob"][offset:offset + compressed])
    return data if raw == compressed else lz4.block.decompress(data, uncompressed_size=raw)


LOOSE_BLOCKS = re.compile(r"^(\$Globals|VGlobals|PGlobals)")


def factor_common(blocks):
    """Moves the uniform-block members shared by every program of a pass into m_CommonParameters, as the
    editor does for Android (corpus: URP Unlit/Lit keep UnityPerMaterial/UnityPerDraw members there with
    m_IsPartialCB; the per-variant blocks keep the block with its size and only the remaining members).
    Loose globals ($Globals, VGlobals, PGlobals) stay per program. Mutates blocks; returns
    (common constant buffers, m_NameIndices)."""
    shared, sizes = {}, {}
    for block in blocks:
        for cb in block["cbs"]:
            if not cb["name"] or LOOSE_BLOCKS.match(cb["name"]):
                continue
            items = {(q["name"], q["type"], q["rows"], q["cols"], q["matrix"], q["array"], q["offset"])
                     for q in cb["params"]}
            shared[cb["name"]] = items if cb["name"] not in shared else shared[cb["name"]] & items
            sizes.setdefault(cb["name"], set()).add(cb["size"])
    present = {n: sum(1 for b in blocks if any(cb["name"] == n for cb in b["cbs"])) for n in shared}
    shared = {n: items for n, items in shared.items() if items and len(sizes[n]) == 1
              and (not COMMON_REQUIRES_ALL or present[n] == len(blocks))}
    if not shared:
        return [], []
    names = list(shared) + sorted({i[0] for items in shared.values() for i in items})
    index = {n: i for i, n in enumerate(names)}
    common = []
    for name, items in shared.items():
        vectors, matrices = [], []
        for pname, ptype, rows, cols, matrix, array, offset in sorted(items, key=lambda i: i[6]):
            if matrix:
                if (rows, cols) != (4, 4):
                    continue
                matrices.append({"m_NameIndex": index[pname], "m_Index": offset, "m_ArraySize": array,
                                 "m_Type": ptype, "m_RowCount": rows})
            else:
                vectors.append({"m_NameIndex": index[pname], "m_Index": offset, "m_ArraySize": array,
                                "m_Type": ptype, "m_Dim": cols})
        common.append({"m_NameIndex": index[name], "m_MatrixParams": matrices, "m_VectorParams": vectors,
                       "m_StructParams": [], "m_Size": next(iter(sizes[name])), "m_IsPartialCB": True})
    for block in blocks:
        for cb in block["cbs"]:
            items = shared.get(cb["name"])
            if items:
                cb["params"] = [q for q in cb["params"] if (q["name"], q["type"], q["rows"], q["cols"], q["matrix"],
                                                            q["array"], q["offset"]) not in items]
    return common, sorted((n, i) for n, i in index.items())


DCL_UAV = {0x9C: "typed", 0x9D: "raw", 0x9E: "structured"}   # dcl_uav_* (D3D11 SM5 opcode tokens)


def uav_kinds(dxbc: bytes):
    """UAV declarations in a DXBC container's SHEX/SHDR program (RWTexture/RWBuffer in a graphics stage)."""
    count = struct.unpack_from("<I", dxbc, 28)[0]
    for off in struct.unpack_from(f"<{count}I", dxbc, 32):
        if dxbc[off:off + 4] in (b"SHEX", b"SHDR"):
            size = struct.unpack_from("<I", dxbc, off + 4)[0] // 4
            words = struct.unpack_from(f"<{size}I", dxbc, off + 8)
            found, i = set(), 2
            while i < len(words):
                op = words[i] & 0x7FF
                length = (words[i] >> 24) & 0x7F
                if op == 0x35:                      # customdata: length in the next word
                    length = words[i + 1]
                if op in DCL_UAV:
                    found.add(DCL_UAV[op])
                i += max(length, 1)
            return found
    return set()


def _variant_job(args):
    keywords, kw_names, vertex, fragment, work, codec, backends = args
    work.mkdir(parents=True, exist_ok=True)
    out = {}
    uavs = uav_kinds(vertex["dxbc"]) | uav_kinds(fragment["dxbc"])
    if uavs:
        # The reconstructed RDEF does not describe UAVs (HLSLcc crashes without it) and ES 3.0 has no images.
        return {b: f"UAV ({', '.join(sorted(uavs))}) in a graphics stage is not supported yet" for b in backends}
    for backend in backends:
        try:
            if backend == GLES3:
                out[backend] = gles_program(keywords, kw_names, vertex, fragment, work)
            else:
                out[backend] = vulkan_program(keywords, kw_names, vertex, fragment, work, codec)
        except Excluded as err:
            out[backend] = Excluded(str(err))
        except Incompatible as err:
            out[backend] = str(err)
    return out


def convert_shader(tree, label, backends=(GLES3, VULKAN), pool=None, log=print):
    """Returns (android tree, report). tree: the D3D11 Shader type tree (compressedBlob as bytes or list)."""
    from .shaders import _build_smolv_codec
    ensure_driver()
    codec = _build_smolv_codec()
    entries = F.blob_entries(_platform_blob(tree, 4))
    parsed = tree["m_ParsedForm"]
    kw_names = parsed["m_KeywordNames"]
    new = copy.deepcopy({k: v for k, v in tree.items() if k != "compressedBlob"})
    blobs = {b: {} for b in backends}       # entry bytes -> index
    report = {"name": parsed["m_Name"], "passes": []}
    safe = re.sub(r"[^\w.-]+", "_", label)
    for si, sub in enumerate(new["m_ParsedForm"]["m_SubShaders"]):
        for pi, shader_pass in enumerate(sub["m_Passes"]):
            prep = {"subshader": si, "pass": pi, "name": shader_pass["m_Name"], "variants": 0,
                    "translated": {str(b): 0 for b in backends}, "failures": {}, "excluded": {}}
            report["passes"].append(prep)
            stages = {k: shader_pass[k] for k in ("progVertex", "progFragment", "progGeometry", "progHull", "progDomain")}
            entries_by_backend = {b: [] for b in backends}
            indices_by_backend = {b: [] for b in backends}
            try:
                if any(g for k in ("progGeometry", "progHull", "progDomain") for g in stages[k]["m_PlayerSubPrograms"]):
                    raise Incompatible("geometry/tessellation stages are not supported by the Android backends")
                vertex = stage_variants(tree, entries, shader_pass, "progVertex")
                fragment = stage_variants(tree, entries, shader_pass, "progFragment")
                blocks = pass_blocks(vertex, fragment)
                for variant in vertex:
                    attach_rdef(variant, blocks["vertex"])
                for variant in fragment:
                    attach_rdef(variant, blocks["fragment"])
                if not vertex and not fragment:
                    combined = []
                elif not vertex or not fragment:
                    raise Incompatible("pass without both vertex and fragment programs")
                else:
                    combined = combine_variants(vertex, fragment)
            except Incompatible as err:
                prep["failures"][str(err)] = "pass"
                combined = []
            prep["variants"] = len(combined)
            jobs = [(kw, kw_names, v, f, WORK / "variants" / safe / f"{si}_{pi}_{n}", codec, backends)
                    for n, (kw, v, f) in enumerate(combined)]
            results = list(pool.map(_variant_job, jobs)) if pool else [_variant_job(j) for j in jobs]
            done = []
            for (kw, v, f), res in zip(combined, results):
                for b in backends:
                    if isinstance(res[b], Excluded):
                        prep["excluded"].setdefault(str(res[b])[:160], []).append([kw_names[k] for k in kw] if kw else [])
                        continue
                    if isinstance(res[b], str):
                        prep["failures"].setdefault(res[b][:160], []).append([kw_names[k] for k in kw] if kw else [])
                        continue
                    prep["translated"][str(b)] += 1
                    done.append((kw, v, f, b, res[b][0], F.parse_params(res[b][1])))
            common, name_indices = factor_common([blk for *_, blk in done]) if FACTOR_COMMON else ([], [])
            for kw, v, f, b, program, block in done:
                table = blobs[b]
                pidx = table.setdefault(F.write_params(block), len(table))
                gidx = table.setdefault(program, len(table))
                entries_by_backend[b].append({"m_BlobIndex": gidx, "m_KeywordIndices": kw,
                                              "m_ShaderRequirements": v["requirements"] | f["requirements"],
                                              "m_GpuProgramType": GPU_GLES3 if b == GLES3 else GPU_VULKAN})
                indices_by_backend[b].append(pidx)
            subs = [e for b in backends for e in entries_by_backend[b]]
            params = [i for b in backends for i in indices_by_backend[b]]
            for key, prog in stages.items():
                prog["m_CommonParameters"] = {k: [] for k in prog["m_CommonParameters"]}
                if key == "progVertex":
                    prog["m_CommonParameters"]["m_ConstantBuffers"] = common
                if key == "progVertex" and subs:
                    prog["m_PlayerSubPrograms"] = [[], [], [], list(subs)]
                    prog["m_ParameterBlobIndices"] = [[], [], [], list(params)]
                else:
                    prog["m_PlayerSubPrograms"] = []
                    prog["m_ParameterBlobIndices"] = []
            shader_pass["m_NameIndices"] = name_indices
            shader_pass["m_Platforms"] = list(backends)
            digest = hashlib.md5(json.dumps(prep, sort_keys=True).encode()).digest()
            shader_pass["m_EditorDataHash"] = [{f"bytes[{i}]": digest[i] ^ b for i in range(16)} for b in backends]
    import lz4.block
    compressed, offsets, clens, dlens = bytearray(), [], [], []
    for b in backends:
        raw = F.write_blob(list(blobs[b].keys()))
        packed = lz4.block.compress(raw, store_size=False)
        offsets.append([len(compressed)])
        clens.append([len(packed)])
        dlens.append([len(raw)])
        compressed += packed
    new.update(platforms=list(backends), offsets=offsets, compressedLengths=clens, decompressedLengths=dlens,
               stageCounts=[1] * len(backends), compressedBlob=bytes(compressed))
    return new, report


# ------------------------------------------------------------------------------------------- batches
REPORT = ROOT / "reports/among-us-3d/shaders"


def startup_selection():
    """Shaders the Boot and Title scenes reference directly (reports/among-us-3d/shaders/startup_scene_shaders.json),
    with the material keyword sets they use."""
    data = json.loads((REPORT / "startup_scene_shaders.json").read_text(encoding="utf-8"))
    selection, keywords = [], {}
    for scene in data:
        for s in scene["shaders"]:
            key = (s["file"], s["path_id"])
            if key not in keywords:
                selection.append(key)
                keywords[key] = []
            for k in s["keywords"]:
                if k["material_keywords"] not in keywords[key]:
                    keywords[key].append(k["material_keywords"])
    return selection, keywords


def resolve_key(key, trees):
    """Scene references name built-in resources by file ('unity_builtin_extra'); the extracted trees key
    them by bundle path ('Resources/unity_builtin_extra')."""
    key = tuple(key)
    if key not in trees and ("Resources/" + key[0], key[1]) in trees:
        return ("Resources/" + key[0], key[1])
    return key


def all_selection():
    """Every Shader object extracted from the game (work/shaders/trees/shaders.pkl), in a stable order."""
    import pickle
    with open(ROOT / "work/shaders/trees/shaders.pkl", "rb") as f:
        return sorted(pickle.load(f))


def batch(selection, name, trees=None, workers=None, log=print):
    """Converts the selected game shaders (list of (file, path_id)); writes the Android trees to
    work/shaders/android/trees/<name>.pkl and the reports android_<name>_*.json. Returns the summary."""
    import pickle
    if trees is None:
        with open(ROOT / "work/shaders/trees/shaders.pkl", "rb") as f:
            trees = pickle.load(f)
    converted, shaders = {}, []
    totals = {"shaders": 0, "shaders_complete": 0, "shaders_partial": 0, "shaders_failed": 0, "passes": 0,
              "passes_rebuilt": 0, "variants": 0, "programs_gles3": 0, "programs_vulkan": 0}
    with futures.ProcessPoolExecutor(workers or max(1, (os.cpu_count() or 4) - 2)) as pool:
        for key in selection:
            key = resolve_key(key, trees)
            if key not in trees:
                shaders.append({"file": key[0], "path_id": key[1], "name": None, "status": "failed",
                                "error": "shader object not found in the extracted game data"})
                totals["shaders"] += 1
                totals["shaders_failed"] += 1
                continue
            tree = trees[key]
            label = re.sub(r"[^\w.-]+", "_", f"{key[0]}_{key[1]}")
            entry = {"file": key[0], "path_id": key[1], "name": tree["m_ParsedForm"]["m_Name"]}
            try:
                new, report = convert_shader(tree, label, pool=pool, log=log)
            except Incompatible as err:
                entry.update(status="failed", error=str(err))
                totals["shaders_failed"] += 1
                shaders.append(entry)
                totals["shaders"] += 1
                continue
            converted[key] = new
            passes = report["passes"]
            total = sum(p["variants"] for p in passes)
            gles = sum(p["translated"].get(str(GLES3), 0) for p in passes)
            vk = sum(p["translated"].get(str(VULKAN), 0) for p in passes)
            rebuilt = sum(1 for p in passes if p["variants"] and not p["failures"])
            failures, excluded = {}, {}
            for p in passes:
                for reason, kws in p["failures"].items():
                    failures.setdefault(reason, 0)
                    failures[reason] += len(kws) if isinstance(kws, list) else 1
                for reason, kws in p.get("excluded", {}).items():
                    excluded[reason] = excluded.get(reason, 0) + len(kws)
            ex_gles = sum(n for r, n in excluded.items() if r.startswith("GLES3"))
            if not passes:
                status = "empty"     # no SubShader in the build (e.g. stripped URP deferred): nothing to convert
            else:
                status = "complete" if total and gles + ex_gles == total and vk == total and not failures else (
                    "partial" if gles or vk else "failed")
            entry.update(status=status, passes=len(passes), passes_rebuilt=rebuilt, variants=total,
                         programs_gles3=gles, programs_vulkan=vk, excluded_gles3=ex_gles, failures=failures,
                         excluded=excluded, detail=passes)
            totals["shaders"] += 1
            totals[f"shaders_{status}"] = totals.get(f"shaders_{status}", 0) + 1
            totals["passes"] += len(passes)
            totals["passes_rebuilt"] += rebuilt
            totals["variants"] += total
            totals["programs_gles3"] += gles
            totals["programs_vulkan"] += vk
            totals["excluded_gles3"] = totals.get("excluded_gles3", 0) + ex_gles
            shaders.append(entry)
            log(f"[shaders] {entry['name']}: {status} gles3 {gles}/{total} (+{ex_gles} excluded) vulkan {vk}/{total}")
    out = WORK / "trees"
    out.mkdir(parents=True, exist_ok=True)
    with open(out / f"{name}.pkl", "wb") as f:
        pickle.dump(converted, f)
    REPORT.mkdir(parents=True, exist_ok=True)
    reasons, exclusions = {}, {}
    for s in shaders:
        for reason, n in s.get("excluded", {}).items():
            r = exclusions.setdefault(reason, {"variants": 0, "shaders": []})
            r["variants"] += n
            r["shaders"].append(s["name"])
        for reason, n in s.get("failures", {}).items():
            r = reasons.setdefault(reason, {"variants": 0, "shaders": []})
            r["variants"] += n
            r["shaders"].append(s["name"])
        if s["status"] == "failed" and "error" in s:
            reasons.setdefault(s["error"], {"variants": 0, "shaders": []})["shaders"].append(s["name"])
    files = {
        "programs": [{k: s.get(k) for k in ("name", "file", "path_id", "variants", "programs_gles3", "programs_vulkan",
                                            "excluded_gles3")}
                     for s in shaders],
        "passes": [{"name": s["name"], "passes": [{k: p[k] for k in ("subshader", "pass", "name", "variants", "translated")}
                                                  for p in s.get("detail", [])]} for s in shaders],
        "variants": [{"name": s["name"], "variants": s.get("variants", 0), "status": s["status"]} for s in shaders],
        "incompatible": {"reasons": reasons, "excluded": exclusions,
                         "shaders": [{k: s.get(k) for k in ("name", "file", "path_id", "status", "error", "failures")}
                                     for s in shaders if s["status"] not in ("complete", "empty")]},
    }
    for kind, data in files.items():
        (REPORT / f"android_{name}_{kind}.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
    (REPORT / f"android_{name}_summary.json").write_text(json.dumps(totals, indent=1), encoding="utf-8")
    log(f"[shaders] {name}: " + json.dumps(totals))
    return totals


def bundle_resource_hashes(bundle):
    import hashlib

    resources = {}
    for name, reader in bundle.files.items():
        if not name.endswith((".resS", ".resource")):
            continue
        original = reader.Position
        reader.Position = 0
        digest = hashlib.sha256()
        while reader.Position < reader.Length:
            digest.update(reader.read_bytes(min(8 * 1024 * 1024, reader.Length - reader.Position)))
        reader.Position = original
        resources[name] = digest.hexdigest()
    return resources


def apply_to_bundle(name="all", log=print, astc_hdr=False):
    """Writes work/shaders/data.unity3d: the game bundle (with the ETC2/RGBAHalf textures of urm.bat textures when
    present) whose Shader objects are replaced by the converted Android trees of work/shaders/android/trees/<name>.pkl.
    The bundle carries its own unity_builtin_extra; its shaders are keyed Resources/unity_builtin_extra in the trees.
    The Steam copy is never written. Returns the report written to android_<name>_applied.json."""
    import pickle
    import hashlib
    import UnityPy
    with open(WORK / "trees" / f"{name}.pkl", "rb") as f:
        converted = pickle.load(f)
    variant = "-astchdr" if astc_hdr else ""
    src = ROOT / f"work/textures/data{variant}.unity3d"
    if not src.exists():
        if astc_hdr:
            raise FileNotFoundError("run urm.bat textures --astc-hdr first")
        src = ROOT / "work/among-us-3d/steam-copy/AmongUs3D_Data/data.unity3d"
    env = UnityPy.load(str(src))
    resource_hashes = bundle_resource_hashes(env.file) if astc_hdr else {}
    applied, skipped = [], []
    shader_hashes, texture_hashes = {}, {}
    for obj in env.objects:
        object_key = (obj.assets_file.name, obj.path_id)
        if astc_hdr and obj.type.name.startswith("Texture"):
            texture_hashes[object_key] = hashlib.sha256(obj.get_raw_data()).hexdigest()
        if obj.type.name != "Shader":
            continue
        key = resolve_key((obj.assets_file.name, obj.path_id), converted)
        tree = converted.get(key)
        if tree is None:
            skipped.append({"file": key[0], "path_id": key[1], "reason": "not converted"})
            continue
        current = obj.read_typetree()
        if current["m_ParsedForm"]["m_Name"] != tree["m_ParsedForm"]["m_Name"]:
            raise ValueError(f"{key}: bundle shader {current['m_ParsedForm']['m_Name']} != {tree['m_ParsedForm']['m_Name']}")
        tree = dict(tree)
        blob = tree["compressedBlob"]
        tree["compressedBlob"] = list(blob) if isinstance(current["compressedBlob"], list) else bytes(blob)
        replacement = obj.save_typetree(tree)
        if astc_hdr:
            shader_hashes[object_key] = hashlib.sha256(replacement).hexdigest()
        applied.append({"file": key[0], "path_id": key[1], "name": tree["m_ParsedForm"]["m_Name"]})
    out = ROOT / f"work/shaders/data{variant}.unity3d"
    staged = out.with_suffix(".tmp")
    staged.write_bytes(env.file.save(packer="lz4" if astc_hdr else "none"))
    del obj, env
    report = {"source": str(src), "output": str(out), "applied": len(applied), "skipped": skipped,
              "not_in_bundle": sorted(f"{k[0]}:{k[1]}" for k in converted
                                      if (k[0], k[1]) not in {(a["file"], a["path_id"]) for a in applied})}
    if astc_hdr:
        if skipped or report["not_in_bundle"]:
            raise ValueError("ASTC HDR input does not contain the same Shader objects as the Android batch")
        expected = {**texture_hashes, **shader_hashes}
        with staged.open("rb") as stream:
            reopened = UnityPy.load(stream)
            if bundle_resource_hashes(reopened.file) != resource_hashes:
                raise ValueError("ASTC HDR streamed resource verification failed")
            for obj in reopened.objects:
                key = (obj.assets_file.name, obj.path_id)
                if key in expected and hashlib.sha256(obj.get_raw_data()).hexdigest() != expected.pop(key):
                    raise ValueError(f"ASTC HDR bundle verification failed for {key}")
        if expected:
            raise ValueError(f"objects missing after bundle save: {sorted(expected)}")
        report["verified"] = {"textures": len(texture_hashes), "shaders": len(shader_hashes),
                              "streamed_resources": len(resource_hashes)}
    staged.replace(out)
    (REPORT / f"android_{name}_applied{variant}.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    log(f"[shaders] applied {len(applied)} Android shaders to {out}; {len(skipped)} left as D3D11")
    return report
