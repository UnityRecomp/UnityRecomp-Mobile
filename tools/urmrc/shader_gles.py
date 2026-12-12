"""Lower stage operations whose D3D11 meanings can be represented in GLES."""

OP_NAME = 5
OP_EXTENSION = 10
OP_ENTRY_POINT = 15
OP_EXECUTION_MODE = 16
OP_CAPABILITY = 17
OP_TYPE_BOOL = 20
OP_TYPE_POINTER = 32
OP_CONSTANT_TRUE = 41
OP_CONSTANT_FALSE = 42
OP_FUNCTION = 54
OP_FUNCTION_CALL = 57
OP_VARIABLE = 59
OP_LOAD = 61
OP_STORE = 62
OP_DECORATE = 71
OP_COPY_OBJECT = 83
OP_IMAGE_WRITE = 99
OP_I_SUB = 130
OP_DEMOTE = 5380
OP_IS_HELPER = 5381
DEC_BUILT_IN = 11
BUILTIN_INSTANCE_ID = 6
BUILTIN_HELPER_INVOCATION = 23
BUILTIN_INSTANCE_INDEX = 43
BUILTIN_BASE_VERTEX = 4424
BUILTIN_BASE_INSTANCE = 4425
BUILTIN_DRAW_INDEX = 4426
CAP_DRAW_PARAMETERS = 4427
CAP_DEMOTE = 5379
SC_PRIVATE = 6
DEMOTED = "urm_fragment_demoted"


def _inst(op, *args):
    return [(len(args) + 1) << 16 | op, *args]


def _string(words):
    return b"".join(n.to_bytes(4, "little") for n in words).split(b"\0")[0]


def _words(value):
    value = value.encode("ascii") + b"\0"
    return [int.from_bytes(value[i:i + 4], "little") for i in range(0, len(value), 4)]


def _entry_interfaces(ins):
    return next(i + 1 for i in range(3, len(ins)) if 0 in ins[i].to_bytes(4, "little"))


def _instance_index(instructions, builtins):
    """Replace the DXBC translator's InstanceIndex - BaseInstance with GLES InstanceID."""
    base = builtins[BUILTIN_BASE_INSTANCE]
    index = builtins.get(BUILTIN_INSTANCE_INDEX)
    loads = {i[2]: i[3] for i in instructions if i[0] & 0xffff == OP_LOAD
             and i[3] in (base, index) and len(i) == 4}
    subtractions = {i[2] for i in instructions if i[0] & 0xffff == OP_I_SUB
                    and loads.get(i[3]) == index and index is not None and loads.get(i[4]) == base}
    uses = set()
    for ins in instructions:
        op = ins[0] & 0xffff
        if op == OP_I_SUB and ins[2] in subtractions:
            uses.update(ins[3:5])
        elif op not in (OP_NAME, OP_DECORATE, OP_LOAD, OP_VARIABLE, OP_ENTRY_POINT):
            if loads.keys() & set(ins[1:]):
                return instructions
    if not uses or uses != loads.keys():
        return instructions
    drop_draw_params = not {BUILTIN_BASE_VERTEX, BUILTIN_DRAW_INDEX} & builtins.keys()
    out = []
    for ins in instructions:
        op = ins[0] & 0xffff
        if ((op in (OP_NAME, OP_DECORATE) and ins[1] == base) or
                (op == OP_VARIABLE and ins[2] == base) or
                (op == OP_LOAD and ins[2] in loads and ins[3] == base)):
            continue
        if op == OP_DECORATE and ins[1:] == [index, DEC_BUILT_IN, BUILTIN_INSTANCE_INDEX]:
            ins = _inst(OP_DECORATE, index, DEC_BUILT_IN, BUILTIN_INSTANCE_ID)
        if op == OP_I_SUB and ins[2] in subtractions:
            ins = _inst(OP_COPY_OBJECT, ins[1], ins[2], ins[3])
        if op == OP_ENTRY_POINT:
            first = _entry_interfaces(ins)
            ins = _inst(OP_ENTRY_POINT, *ins[1:first], *(v for v in ins[first:] if v != base))
        if drop_draw_params and op == OP_CAPABILITY and ins[1] == CAP_DRAW_PARAMETERS:
            continue
        if drop_draw_params and op == OP_EXTENSION and _string(ins[1:]) == b"SPV_KHR_shader_draw_parameters":
            continue
        out.append(ins)
    return out


def _defer_demote(header, instructions, builtins):
    """Keep texture derivatives live and discard demoted fragments at the final exit."""
    ops = [i[0] & 0xffff for i in instructions]
    if (OP_DEMOTE not in ops or ops.count(OP_FUNCTION) != 1 or
            {OP_IMAGE_WRITE, OP_FUNCTION_CALL, OP_IS_HELPER} & set(ops) or
            BUILTIN_HELPER_INVOCATION in builtins):
        return instructions, False
    for op, ins in zip(ops, instructions):
        if ((op == OP_ENTRY_POINT and ins[1] != 4) or
                (op == OP_EXECUTION_MODE and ins[2] == 9) or  # EarlyFragmentTests
                (op == OP_TYPE_POINTER and ins[2] not in (0, 1, 2, 3, 6, 7)) or
                (op == OP_DECORATE and ins[2] == 3) or  # legacy BufferBlock
                (op == OP_CAPABILITY and ins[1] not in (1, 50, 51, 52, 4465, 4467, CAP_DEMOTE))):
            return instructions, False
    # Keep a private Boolean with an initial value. SPIRV-Cross retains the named store.
    boolean = next((i[1] for i in instructions if i[0] & 0xffff == OP_TYPE_BOOL), None)
    pointer, yes, no, flag = range(header[3], header[3] + 4)
    header[3] += 4
    extra = []
    if boolean is None:
        boolean = header[3]
        header[3] += 1
        extra.append(_inst(OP_TYPE_BOOL, boolean))
    extra += [_inst(OP_TYPE_POINTER, pointer, SC_PRIVATE, boolean),
              _inst(OP_CONSTANT_TRUE, boolean, yes), _inst(OP_CONSTANT_FALSE, boolean, no),
              _inst(OP_VARIABLE, pointer, flag, SC_PRIVATE, no)]
    out = []
    named = declared = False
    for op, ins in zip(ops, instructions):
        if op == OP_CAPABILITY and ins[1] == CAP_DEMOTE:
            continue
        if op == OP_EXTENSION and _string(ins[1:]) == b"SPV_EXT_demote_to_helper_invocation":
            continue
        if not named and (op == OP_DECORATE or 19 <= op <= 39):
            out.append(_inst(OP_NAME, flag, *_words(DEMOTED)))
            named = True
        if op == OP_FUNCTION and not declared:
            out.extend(extra)
            declared = True
        if op == OP_ENTRY_POINT and header[1] >= 0x10400:
            ins = _inst(OP_ENTRY_POINT, *ins[1:], flag)
        if op == OP_DEMOTE:
            ins = _inst(OP_STORE, flag, yes)
        out.append(ins)
    return out, True


def lower_instructions(words):
    header, instructions = words[:5], []
    i = 5
    while i < len(words):
        size = words[i] >> 16
        instructions.append(words[i:i + size])
        i += size
    builtins = {ins[3]: ins[1] for ins in instructions
                if ins[0] & 0xffff == OP_DECORATE and ins[2] == DEC_BUILT_IN}
    if BUILTIN_BASE_INSTANCE in builtins:
        instructions = _instance_index(instructions, builtins)
    instructions, demoted = _defer_demote(header, instructions, builtins)
    for ins in instructions:
        header.extend(ins)
    return header, demoted
