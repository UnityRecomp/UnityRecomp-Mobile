"""Rebind translated reference GLSL to the Unity Vulkan program interface."""
import re
import struct
import subprocess

from .shaders import ROOT, REF_OUT, _blob_entry, _build_smolv_codec, _platform_blob, rebuild_reference


def _reference_code(glsl, stage):
    if stage == "vertex":
        locations = {"in_POSITION0": 0, "in_TEXCOORD0": 1, "vs_TEXCOORD0": 0}
        bindings = ("hlslcc_mtx4x4unity_ObjectToWorld[4]", "hlslcc_mtx4x4unity_MatrixVP[4]", "_MainTex_ST")
        binding = 1
        # The official Vulkan program negates clip Y.
        glsl = glsl.rstrip()
        if not glsl.endswith("}"):
            raise ValueError("unexpected end of reference vertex function")
        glsl = glsl[:-1] + "    gl_Position.y = -gl_Position.y;\n}\n"
    else:
        locations = {"vs_TEXCOORD0": 0}
        bindings = ("_Color",)
        binding = 0
        glsl = glsl.replace("uniform highp sampler2D _MainTex;",
                            "layout(set = 0, binding = 0) uniform highp sampler2D _MainTex;")
    for name, location in locations.items():
        glsl, count = re.subn(rf"^(in|out) ([^;]+\b{re.escape(name)};)$",
                              rf"layout(location = {location}) \1 \2", glsl, flags=re.M)
        if count != 1:
            raise ValueError(f"could not bind Vulkan reference interface {name}")
    for member in bindings:
        declaration = f"uniform highp vec4 {member};"
        if declaration not in glsl:
            raise ValueError(f"missing Vulkan reference member {member}")
        glsl = glsl.replace(declaration, "")
    members = "\n".join(f"    vec4 {member};" for member in bindings)
    block = f"layout(std140, set = 1, binding = {binding}) uniform UnityRef {{\n{members}\n}};"
    return glsl.replace("#version 300 es", f"#version 450\n{block}", 1)


def rebuild(log=print):
    """Translate the DXBC reference and replace its Vulkan stage records."""
    import lz4.block
    import UnityPy

    rebuild_reference(log)
    codec = _build_smolv_codec()
    work = REF_OUT / "vulkan-rebuilt"
    work.mkdir(parents=True, exist_ok=True)
    ndk = ROOT / "deps/android-ndk-r23b/shader-tools/windows-x86_64"
    codes = {}
    for stage, ext in (("vertex", "vert"), ("pixel", "frag")):
        source = work / f"program.{ext}"
        source.write_text(_reference_code((REF_OUT / "gles-rebuilt" / f"{stage}.glsl").read_text(),
                                          stage), encoding="ascii")
        spv = work / f"{stage}.spv"
        compressed = spv.with_suffix(".smolv")
        subprocess.run([str(ndk / "glslc.exe"), "--target-env=vulkan1.0", "-O", str(source), "-o", str(spv)], check=True)
        subprocess.run([str(ndk / "spirv-val.exe"), "--target-env", "vulkan1.0", str(spv)], check=True)
        subprocess.run([str(codec), "encode", str(spv), str(compressed)], check=True)
        codes[stage] = compressed.read_bytes()

    android = UnityPy.load(str(REF_OUT / "android/refshader"))
    obj, = (o for o in android.objects if o.type.name == "Shader")
    tree = obj.read_typetree()
    row, blob = _platform_blob(tree, 18)
    start, size = _blob_entry(blob, 1)
    length, = struct.unpack_from("<I", blob, start + 28)
    code_start = start + 32
    original = blob[code_start:code_start + length]
    magic, vert_offset, vert_size, frag_offset, frag_size = struct.unpack_from("<5I", original)
    if (magic != 0x02000060 or original[vert_offset:vert_offset + 4] != b"LOMS" or
            original[frag_offset:frag_offset + 4] != b"LOMS" or start + size != len(blob) or
            frag_offset + frag_size != vert_offset or vert_offset + vert_size != length):
        raise ValueError("unexpected Unity Vulkan reference stage layout")
    new_payload = bytearray(original[:frag_offset])
    new_payload.extend(codes["pixel"])
    struct.pack_into("<4I", new_payload, 4, len(new_payload), len(codes["vertex"]), frag_offset, len(codes["pixel"]))
    new_payload.extend(codes["vertex"])
    tail = blob[(code_start + length + 3) & ~3:]
    new = bytearray(blob[:start + 28] + struct.pack("<I", len(new_payload)) + new_payload)
    new += bytes(-len(new) % 4) + tail
    struct.pack_into("<I", new, 20, len(new) - start)
    packed = lz4.block.compress(bytes(new), store_size=False)
    tree["offsets"][row] = [len(tree["compressedBlob"])]
    tree["compressedLengths"][row] = [len(packed)]
    tree["decompressedLengths"][row] = [len(new)]
    tree["compressedBlob"] += list(packed)
    obj.save_typetree(tree)
    bundle = work / "refshader"
    bundle.write_bytes(android.file.save(packer="none"))
    log(f"[shaders] rebuilt Vulkan reference bundle: {bundle}")
    return bundle
