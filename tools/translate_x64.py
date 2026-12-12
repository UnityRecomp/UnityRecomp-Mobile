"""Strict x86-64 PE leaf-function translation to portable, statically compiled C++."""
from dataclasses import dataclass
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deps/python"))
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

class Unsupported(ValueError):
    pass

CONDITIONS = {
    "e": "s.zf", "z": "s.zf", "ne": "!s.zf", "nz": "!s.zf",
    "b": "s.cf", "c": "s.cf", "ae": "!s.cf", "nc": "!s.cf",
    "be": "(s.cf || s.zf)", "a": "(!s.cf && !s.zf)",
    "l": "(s.sf != s.of)", "ge": "(s.sf == s.of)",
    "le": "(s.zf || s.sf != s.of)", "g": "(!s.zf && s.sf == s.of)",
    "s": "s.sf", "ns": "!s.sf", "o": "s.of", "no": "!s.of",
    "p": "s.pf", "np": "!s.pf",
}
REG = {}
for i, names in enumerate((
    ("rax","eax","ax","al"), ("rcx","ecx","cx","cl"), ("rdx","edx","dx","dl"),
    ("rbx","ebx","bx","bl"), ("rsp","esp","sp","spl"), ("rbp","ebp","bp","bpl"),
    ("rsi","esi","si","sil"), ("rdi","edi","di","dil"),
    *((f"r{i}", f"r{i}d", f"r{i}w", f"r{i}b") for i in range(8,16))
)):
    REG.update({name: (i, bits, 0) for name, bits in zip(names,(64,32,16,8))})
REG.update({name: (i,8,8) for i,name in enumerate(("ah","ch","dh","bh"))})

def register(ins, value):
    name = ins.reg_name(value)
    if name not in REG:
        raise Unsupported(f"registrador {name}")
    return REG[name]

def literal(value):
    return f"{value & ((1 << 64)-1):#x}ULL"

def width(op):
    bits = op.size * 8
    if bits not in (8,16,32,64):
        raise Unsupported(f"operando de {bits} bits")
    return bits

def address(ins, op, stack_only):
    m = op.mem
    if m.segment or not m.base or ins.reg_name(m.base) == "rip":
        raise Unsupported("endereçamento absoluto, RIP ou segmento")
    base, bits, shift = register(ins, m.base)
    if bits != 64 or (stack_only and (base not in (4,5) or m.index)):
        raise Unsupported("acesso fora de RSP/RBP, ou endereço com largura diferente de 64")
    addr = f"s.read({base},64) + {literal(m.disp)}"
    if m.index:
        index, bits, shift = register(ins, m.index)
        if bits != 64:
            raise Unsupported("índice com largura diferente de 64")
        addr += f" + s.read({index},64) * {m.scale}"
    return addr

def read(ins, op):
    if op.type == X86_OP_IMM:
        return literal(op.imm)
    if op.type == X86_OP_REG:
        return "s.read({},{},{})".format(*register(ins,op.reg))
    if op.type == X86_OP_MEM:
        return f"s.load_stack({address(ins, op, True)}, {width(op)})"
    raise Unsupported("origem desconhecida")

def put(ins, op, value):
    if op.type == X86_OP_REG:
        fields = ",".join(map(str, register(ins,op.reg)))
        return f"s.write({fields}, {value});"
    if op.type == X86_OP_MEM:
        addr = address(ins, op, True)
        # Evaluate the original address and value without mutating the base register.
        return f"s.store_stack({addr}, {width(op)}, {value});"
    raise Unsupported("destino desconhecido")

def jump_target(ins):
    if len(ins.operands) != 1 or ins.operands[0].type != X86_OP_IMM:
        raise Unsupported("salto indireto")
    return ins.operands[0].imm

def xmm(ins, op):
    if op.type == X86_OP_REG:
        name = ins.reg_name(op.reg)
        if re.fullmatch("xmm(?:[0-9]|1[0-5])", name):
            return int(name[3:])
    return None

def lift_sse(ins):
    m = ins.mnemonic
    dest, src = ins.operands
    x, y = xmm(ins, dest), xmm(ins, src)
    if m in ("movd","movq"):
        if x is not None and y is None and src.type == X86_OP_REG:
            return f"s.write_xmm({x}, {read(ins,src)}, 0);"
        if y is not None and x is None and dest.type == X86_OP_REG:
            return put(ins,dest,f"s.xmm_lane({y},0)")
    elif x is not None and y is not None:
        if m in ("movdqa","movdqu"):
            return f"s.write_xmm({x}, s.xmm_lane({y},0), s.xmm_lane({y},1));"
        op = {"pxor":"^","pand":"&","por":"|"}[m]
        if x == y and m == "pxor":
            return f"s.write_xmm({x},0,0);"
        return (f"s.write_xmm({x}, s.xmm_lane({x},0) {op} s.xmm_lane({y},0), "
                f"s.xmm_lane({x},1) {op} s.xmm_lane({y},1));")
    raise Unsupported("forma SSE2 n?o implementada")

def flags(condition):
    return "s.require_flags(" + ("true" if "s.cf" in condition else "false") + "); "

def lift(ins):
    m, ops = ins.mnemonic, ins.operands
    if m in ("movd","movq","pxor","pand","por","movdqa","movdqu") and len(ops) == 2:
        return lift_sse(ins)
    if m in ("nop","endbr64") and not ops:
        return ""
    if m == "ret" and not ops:
        return "return s.read(0,64);"
    if m == "jmp":
        return f"goto i_{jump_target(ins):x};"
    if m.startswith("j") and m[1:] in CONDITIONS:
        condition = CONDITIONS[m[1:]]
        return flags(condition) + f"if ({condition}) goto i_{jump_target(ins):x};"
    if m.startswith("set") and m[3:] in CONDITIONS and len(ops) == 1:
        condition = CONDITIONS[m[3:]]
        return flags(condition) + put(ins, ops[0], condition)
    if m.startswith("cmov") and m[4:] in CONDITIONS and len(ops) == 2:
        return (flags(CONDITIONS[m[4:]]) + "{ const auto value = " + read(ins, ops[1]) +
                f"; if ({CONDITIONS[m[4:]]}) " + put(ins, ops[0], "value") + " }")
    if len(ops) == 1 and m in ("inc","dec","neg","not"):
        a = read(ins, ops[0])
        bits = width(ops[0])
        value = {"inc": f"s.inc({a},{bits},false)", "dec": f"s.inc({a},{bits},true)",
                 "neg": f"s.sub(0,{a},{bits})", "not": f"~({a})"}[m]
        return put(ins, ops[0], value)
    if len(ops) != 2:
        raise Unsupported("forma de instrução não implementada")
    dest, source = ops
    a = read(ins, dest)
    bits = width(dest)
    if m == "lea":
        if source.type != X86_OP_MEM:
            raise Unsupported("LEA sem endereço")
        return put(ins, dest, address(ins, source, False))
    b = read(ins, source)
    if m in ("mov","movabs","movzx"):
        return put(ins, dest, b)
    if m in ("movsx","movsxd"):
        return put(ins, dest, f"urm::signed_extend({b},{width(source)})")
    if m in ("add","sub","cmp"):
        expr = f"s.{'add' if m == 'add' else 'sub'}({a},{b},{bits})"
        return f"{expr};" if m == "cmp" else put(ins, dest, expr)
    if m in ("and","or","xor","test"):
        if (m == "xor" and dest.type == source.type == X86_OP_REG and dest.reg == source.reg):
            return put(ins, dest, f"s.logic(0,{bits})")
        operator = {"and":"&","or":"|","xor":"^","test":"&"}[m]
        expr = f"s.logic(({a}) {operator} ({b}),{bits})"
        return f"{expr};" if m == "test" else put(ins, dest, expr)
    raise Unsupported("opcode ainda não implementado")

@dataclass
class Instruction:
    offset: int
    comment: str
    cpp: str
    edges: tuple[int,...]

def translate_function(pe, start, end):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    decoded, occupied = {}, {}
    pending = [start]
    while pending:
        rva = pending.pop()
        if rva in decoded:
            continue
        if not start <= rva < end or rva in occupied:
            raise Unsupported(f"destino de fluxo inválido: RVA {rva:#x}")
        ins = next(decoder.disasm(pe.get_data(rva,min(15,end-rva)), rva, count=1), None)
        if ins is None or any(i in occupied for i in range(rva,rva + ins.size)):
            raise Unsupported(f"instrução inválida ou sobreposta: RVA {rva:#x}")
        try:
            cpp = lift(ins)
        except Unsupported as error:
            raise Unsupported(f"RVA {rva:#x}, {ins.mnemonic} {ins.op_str}: {error}") from error
        for i in range(rva,rva+ins.size):
            occupied[i] = rva
        next_rva = rva + ins.size
        if ins.mnemonic == "ret":
            edges = ()
        elif ins.mnemonic == "jmp":
            edges = (jump_target(ins),)
        elif ins.mnemonic.startswith("j"):
            edges = (next_rva, jump_target(ins))
        else:
            edges = (next_rva,)
        decoded[rva] = Instruction(rva, f"{ins.mnemonic} {ins.op_str}", cpp, edges)
        pending.extend(reversed(edges))
    return [decoded[k] for k in sorted(decoded)]

def emit(pe_path, exports, output):
    with pefile.PE(str(pe_path)) as pe:
        if pe.FILE_HEADER.Machine != 0x8664:
            raise Unsupported("o arquivo não contém PE Windows x64")
        symbols = getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", ())
        names = {s.name.decode("ascii", errors="replace"): s.address for s in symbols if s.name and not s.forwarder}
        boundaries = sorted({s.address for s in symbols if not s.forwarder} |
                            {f.struct.BeginAddress for f in getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", ())})
        unwinds = {f.struct.BeginAddress:f.struct.EndAddress for f in getattr(pe,"DIRECTORY_ENTRY_EXCEPTION", ())}
        parts = ['#include "x64_state.hpp"', '']
        summary = {}
        for name in exports:
            if not re.fullmatch("[A-Za-z_][A-Za-z0-9_]*",name) or name not in names:
                raise Unsupported(f"export local ausente ou inválido: {name}")
            start = names[name]
            section = pe.get_section_by_rva(start)
            if section is None or not section.Characteristics & 0x20000000:
                raise Unsupported(f"export não aponta para código executável: {name}")
            end = min([section.VirtualAddress + section.SizeOfRawData, start + 65536] +
                      [v for v in boundaries if v > start] + [unwinds.get(start, start + 65536)])
            body = translate_function(pe,start,end)
            parts += [f'extern "C" urm::U urm_{name}(urm::U a, urm::U b, urm::U c, urm::U d) {{',
                      '    urm::X64 s(a,b,c,d);']
            for ins in body:
                parts += [f'i_{ins.offset:x}: {{ // {ins.comment}', f'    {ins.cpp}', '}']
            parts += ['}', '']
            targets = {t for i in body for t in i.edges[1:]}
            targets.update(i.edges[0] for i in body if i.comment.startswith("jmp "))
            summary[name] = {"entry_rva": start, "instructions": len(body), "branch_targets": sorted(targets),
                             "edges": {f"{i.offset:#x}": [f"{t:#x}" for t in i.edges] for i in body}}
    output = Path(output)
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text("\n".join(parts),encoding="utf-8")
    return summary
