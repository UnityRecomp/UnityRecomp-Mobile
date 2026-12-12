"""Unity 2022.3 GLES loose attributes and parameter block serialization."""
import re
import struct


def _u32(*values):
    return struct.pack(f"<{len(values)}I", *values)


def _name(name):
    data = name.encode("ascii")
    return _u32(len(data)) + data + bytes(-len(data) % 4)


def loose_parameter_block(code):
    """Serialize the float, matrix and sampler2D subset exposed by the GLES translator."""
    sources = code.decode("ascii")
    records = {}
    samplers = set()
    for kind, name, suffix in re.findall(r"^uniform highp (\w+) (\w+)(\[4\])?;", sources, re.M):
        if kind == "sampler2D" and not suffix:
            samplers.add(name)
            continue
        if suffix:
            if kind != "vec4" or not name.startswith("hlslcc_mtx4x4"):
                raise ValueError(f"unsupported GLES uniform array {name}")
            name = name.removeprefix("hlslcc_mtx4x4")
            if name == "unity_ObjectToWorld":
                continue  # The player binds this built-in independently of the loose uniforms.
            shape = (4, 4, 1)
        else:
            width = {"float": 1, "vec2": 2, "vec3": 3, "vec4": 4}.get(kind)
            if not width:
                raise ValueError(f"unsupported GLES uniform type {kind}")
            shape = (1, width, 0)
        if records.setdefault(name, shape) != shape:
            raise ValueError(f"GLES uniform shape conflicts across stages: {name}")
    if len(samplers) > 1:
        raise ValueError("multiple loose GLES samplers require binding reconstruction")
    # Preserve the known global slots. Additional scalar/vector/matrix uniforms
    # occupy distinct aligned storage slots where the player can bind by name.
    reserved = {"_Color": 0, "unity_MatrixVP": 64, "_MainTex_ST": 128}
    offset = 144
    uniforms = bytearray()
    for name, (rows, columns, matrix) in sorted(records.items()):
        index = reserved.get(name)
        if index is None:
            index = offset
            offset += 16 * rows
        uniforms.extend(_name(name) + _u32(0, rows, columns, matrix, 0, index))
    result = _u32(202012090, 2, 0, 0, 0, 0)
    result += _name("$Globals") + _u32(16, len(records)) + uniforms + _u32(0)
    for name in sorted(samplers):
        result += _u32(2) + _name(name) + _u32(0, 0, 0)
    return result + _u32(4) + _name("$Globals") + _u32(1, 0, 0)


def vertex_channels(code):
    vertex = code.decode("ascii").split("#ifdef FRAGMENT", 1)[0]
    channels = {"POSITION0": 0, "NORMAL0": 1, "TANGENT0": 2, "COLOR0": 3,
                **{f"TEXCOORD{i}": 4 + i for i in range(8)}, "BLENDWEIGHT0": 12, "BLENDINDICES0": 13}
    names = re.findall(r"^in (?:highp |mediump )?\w+ in_(\w+);", vertex, re.M)
    if not names or not set(names) <= channels.keys():
        raise ValueError(f"unknown vertex channels: {names}")
    return sum(1 << channels[n] for n in set(names))
