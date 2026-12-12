"""x86-64 -> C++ lifter (identity memory model, Win64 guest ABI preserved).

Each guest function becomes `void F_<rva>(urm::Ctx* __restrict c)`.
- Registers live in the context; flags are function-local booleans computed
  only where live (backward liveness over the CFG). Compare/test producers are
  fused with their conditional consumers when the path between them is linear.
- CALL pushes the guest return address and invokes the callee; RET pops.
- Indirect transfers go through urm::call (dispatch table / bridges).
- Anything not modelled becomes urm::unsupported(...) at that instruction:
  translation continues, execution stops loudly only if that path is reached.
"""
from __future__ import annotations
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

from .decode import Function, JCC

CF, PF, ZF, SF, OF = 1, 2, 4, 8, 16
ALL = CF | PF | ZF | SF | OF
T = {8: "u8", 16: "u16", 32: "u32", 64: "u64"}
S = {8: "i8", 16: "i16", 32: "i32", 64: "i64"}

GPR = {}
for _i, _names in enumerate((
        ("rax", "eax", "ax", "al"), ("rcx", "ecx", "cx", "cl"), ("rdx", "edx", "dx", "dl"),
        ("rbx", "ebx", "bx", "bl"), ("rsp", "esp", "sp", "spl"), ("rbp", "ebp", "bp", "bpl"),
        ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"),
        *((f"r{k}", f"r{k}d", f"r{k}w", f"r{k}b") for k in range(8, 16)))):
    for _n, _b in zip(_names, (64, 32, 16, 8)):
        GPR[_n] = (_i, _b, False)
for _i, _n in enumerate(("ah", "ch", "dh", "bh")):
    GPR[_n] = (_i, 8, True)

COND_FLAGS = {"o": OF, "no": OF, "b": CF, "ae": CF, "e": ZF, "ne": ZF, "be": CF | ZF, "a": CF | ZF,
              "s": SF, "ns": SF, "p": PF, "np": PF, "l": SF | OF, "ge": SF | OF, "le": ZF | SF | OF, "g": ZF | SF | OF}
COND_EXPR = {"o": "of", "no": "!of", "b": "cf", "ae": "!cf", "e": "zf", "ne": "!zf", "be": "(cf||zf)",
             "a": "(!cf&&!zf)", "s": "sf", "ns": "!sf", "p": "pf", "np": "!pf", "l": "(sf!=of)",
             "ge": "(sf==of)", "le": "(zf||sf!=of)", "g": "(!zf&&sf==of)"}
ALIAS_CC = {"c": "b", "nae": "b", "nb": "ae", "nc": "ae", "z": "e", "nz": "ne", "na": "be", "nbe": "a",
            "pe": "p", "po": "np", "nge": "l", "nl": "ge", "ng": "le", "nle": "g"}


class Unsupported(Exception):
    pass


def cc_of(m, prefix):
    cc = m[len(prefix):]
    cc = ALIAS_CC.get(cc, cc)
    return cc if cc in COND_FLAGS else None


def lit(v, bits=64):
    v &= (1 << bits) - 1
    return f"{v:#x}ULL" if bits == 64 else f"{v:#x}u"


def strip_prefix(m):
    for p in ("lock ", "rep ", "repe ", "repne ", "bnd ", "notrack ", "repz ", "repnz "):
        if m.startswith(p):
            return p.strip(), m[len(p):]
    return "", m


# --------------------------------------------------------------------------------------
# flag effects: (use, def, conditional)
def flag_effect(ins):
    pfx, m = strip_prefix(ins.mnemonic)
    ops = ins.operands
    if m in ("add", "sub", "cmp", "neg", "xadd", "cmpxchg", "and", "or", "xor", "test", "popcnt"):
        return 0, ALL, False
    if m in ("adc", "sbb"):
        return CF, ALL, False
    if m in ("inc", "dec"):
        return 0, PF | ZF | SF | OF, False
    if m in ("shl", "sal", "shr", "sar", "shld", "shrd", "rol", "ror", "rcl", "rcr"):
        d = ALL if m not in ("rol", "ror", "rcl", "rcr") else CF | OF
        u = CF if m in ("rcl", "rcr") else 0
        cnt = ops[-1]
        if cnt.type == X86_OP_IMM:
            mask = 0x3F if ops[0].size == 8 else 0x1F
            if cnt.imm & mask == 0:
                return 0, 0, False
            return u, d, False
        return u | d, d, True
    if m in ("bt", "bts", "btr", "btc"):
        return 0, CF, False
    if m in ("bsf", "bsr"):
        return 0, ZF, False
    if m in ("tzcnt", "lzcnt"):
        return 0, CF | ZF, False
    if m in ("mul", "imul"):
        return 0, CF | OF, False
    if m in ("ucomiss", "ucomisd", "comiss", "comisd", "ptest"):
        return 0, ALL, False
    if m in ("cmpsb", "cmpsw", "cmpsd", "cmpsq", "scasb", "scasw", "scasd", "scasq") and not _has_xmm(ins):
        return (ALL if pfx in ("repe", "repne", "repz", "repnz", "rep") else 0), ALL, pfx != ""
    if m == "sahf":
        return 0, CF | PF | ZF | SF, False
    if m in ("lahf", "pushfq", "pushf"):
        return CF | PF | ZF | SF | (OF if m != "lahf" else 0), 0, False
    if m in ("popfq", "popf"):
        return 0, ALL, False
    if m in ("clc", "stc"):
        return 0, CF, False
    if m == "cmc":
        return CF, CF, False
    if m in ("cmpxchg16b", "cmpxchg8b"):
        return 0, ZF, False
    if m == "call":
        return 0, ALL, False  # flags are dead across calls (ABI)
    for p in ("j", "set", "cmov"):
        if m.startswith(p):
            cc = cc_of(m, p)
            if cc:
                return COND_FLAGS[cc], 0, False
    if m in ("div", "idiv"):
        return 0, 0, False
    return 0, 0, False


def _has_xmm(ins):
    return any(o.type == X86_OP_REG and ins.reg_name(o.reg).startswith(("xmm", "ymm")) for o in ins.operands)


FUSABLE_PRODUCERS = {"cmp": "cmp", "sub": "cmp", "test": "logic", "and": "logic", "or": "logic", "xor": "logic",
                     "add": "add"}
FUSABLE_CC = {"cmp": {"e", "ne", "b", "ae", "be", "a", "l", "ge", "le", "g", "s", "ns"},
              "logic": {"e", "ne", "s", "ns", "l", "ge", "le", "g", "b", "ae", "be", "a", "o", "no"},
              "add": {"e", "ne", "s", "ns", "b", "ae"}}


def fused_cond(kind, w, cc):
    t, s = T[w], S[w]
    A, Bv = f"({t})fa", f"({t})fb"
    if kind == "cmp":
        return {"e": f"{A}=={Bv}", "ne": f"{A}!={Bv}", "b": f"{A}<{Bv}", "ae": f"{A}>={Bv}",
                "be": f"{A}<={Bv}", "a": f"{A}>{Bv}", "l": f"({s}){A}<({s}){Bv}", "ge": f"({s}){A}>=({s}){Bv}",
                "le": f"({s}){A}<=({s}){Bv}", "g": f"({s}){A}>({s}){Bv}",
                "s": f"({s})({t})({A}-{Bv})<0", "ns": f"({s})({t})({A}-{Bv})>=0"}[cc]
    if kind == "logic":
        return {"e": f"{A}==0", "ne": f"{A}!=0", "s": f"({s}){A}<0", "ns": f"({s}){A}>=0", "l": f"({s}){A}<0",
                "ge": f"({s}){A}>=0", "le": f"({s}){A}<=0", "g": f"({s}){A}>0", "b": "false", "ae": "true",
                "be": f"{A}==0", "a": f"{A}!=0", "o": "false", "no": "true"}[cc]
    r = f"({t})({A}+{Bv})"
    return {"e": f"{r}==0", "ne": f"{r}!=0", "s": f"({s}){r}<0", "ns": f"({s}){r}>=0",
            "b": f"{r}<{A}", "ae": f"{r}>={A}"}[cc]


# --------------------------------------------------------------------------------------
class FnLifter:
    def __init__(self, ctx, fn: Function):
        self.ctx = ctx          # TranslationContext (names, imports, comments)
        self.fn = fn
        self.lines = []
        self.uses_flags = False
        self.uses_fusion = False
        self.unsupported = []

    # ---- operands -----------------------------------------------------------------
    def gpr(self, ins, reg):
        name = ins.reg_name(reg)
        if name not in GPR:
            raise Unsupported(f"register {name}")
        return GPR[name]

    def xmm(self, ins, op):
        if op.type != X86_OP_REG:
            return None
        n = ins.reg_name(op.reg)
        if n.startswith("xmm"):
            return int(n[3:])
        return None

    def ea(self, ins, op):
        m = op.mem
        parts = []
        if m.base:
            bn = ins.reg_name(m.base)
            if bn == "rip":
                if m.index:
                    raise Unsupported("RIP with index")
                rva = (ins.address + ins.size + m.disp) & 0xFFFFFFFFFFFFFFFF
                if rva >= 1 << 32:
                    raise Unsupported("RIP target outside image")
                return f"(B+{rva:#x}ULL)"
            slot = self.gpr(ins, m.base)[0]
            parts.append(f"R({slot})")
        if m.index:
            slot = self.gpr(ins, m.index)[0]
            parts.append(f"R({slot})" + (f"*{m.scale}" if m.scale != 1 else ""))
        expr = "+".join(parts) if parts else "0"
        if m.disp > 0:
            expr += f"+{m.disp:#x}"
        elif m.disp < 0:
            expr += f"-{-m.disp:#x}"
        if m.segment:
            seg = ins.reg_name(m.segment)
            if seg == "gs":
                expr = f"c->gs+({expr})"
            elif seg == "fs":
                expr = f"c->fs+({expr})"
            elif seg not in ("ds", "ss", "es", "cs"):
                raise Unsupported(f"segment {seg}")
        if getattr(ins, "addr_size", 8) == 4:
            expr = f"(U)(u32)({expr})"
        return f"(U)({expr})"

    def rd(self, ins, op, bits=None):
        """Read operand as unsigned value of its width (or `bits`)."""
        if op.type == X86_OP_IMM:
            return lit(op.imm, bits or op.size * 8)
        if op.type == X86_OP_REG:
            slot, b, high = self.gpr(ins, op.reg)
            if high:
                return f"(u8)(R({slot})>>8)"
            return f"R({slot})" if b == 64 else f"({T[b]})R({slot})"
        if op.type == X86_OP_MEM:
            w = op.size * 8
            if w not in T:
                raise Unsupported(f"{w}-bit memory operand")
            return f"ld{w}(ea)"
        raise Unsupported("operand")

    def wr(self, ins, op, value):
        if op.type == X86_OP_REG:
            slot, b, high = self.gpr(ins, op.reg)
            if high:
                return f"w8h(R({slot}),{value});"
            if b == 64:
                return f"R({slot})=(u64)({value});"
            return {32: "w32", 16: "w16", 8: "w8"}[b] + f"(R({slot}),{value});"
        if op.type == X86_OP_MEM:
            w = op.size * 8
            return f"st{w}(ea,({T[w]})({value}));"
        raise Unsupported("destination")

    def wreg(self, slot, bits, value):
        if bits == 64:
            return f"R({slot})=(u64)({value});"
        return {32: "w32", 16: "w16", 8: "w8"}[bits] + f"(R({slot}),{value});"

    def width(self, op):
        w = op.size * 8
        if w not in T:
            raise Unsupported(f"width {w}")
        return w

    # ---- flags emission ---------------------------------------------------------------
    def flags_arith(self, need, w, kind, a="a", b="b", r="r", cin="cin"):
        s = S[w]
        out = []
        if need & CF:
            out.append({"add": f"cf={r}<{a};", "sub": f"cf={a}<{b};",
                        "adc": f"cf=({r}<{a})||({cin}&&{r}=={a});", "sbb": f"cf=({a}<{b})||({cin}&&{a}=={b});",
                        "neg": f"cf={a}!=0;", "logic": "cf=false;"}[kind])
        if need & OF:
            out.append({"add": f"of=({s})((~({a}^{b}))&({a}^{r}))<0;", "adc": f"of=({s})((~({a}^{b}))&({a}^{r}))<0;",
                        "sub": f"of=({s})(({a}^{b})&({a}^{r}))<0;", "sbb": f"of=({s})(({a}^{b})&({a}^{r}))<0;",
                        "neg": f"of=({s}){a}==({s})({T[w]})(({T[w]})1<<{w - 1});", "logic": "of=false;"}[kind])
        out += self.flags_szp(need, w, r)
        return out

    def flags_szp(self, need, w, r="r"):
        out = []
        if need & ZF:
            out.append(f"zf={r}==0;")
        if need & SF:
            out.append(f"sf=({S[w]}){r}<0;")
        if need & PF:
            out.append(f"pf=urm::parity({r});")
        if need:
            self.uses_flags = True
        return out

    def cond(self, ins, cc):
        f = self.fusion_src.get(ins.address)
        if f is not None and cc in FUSABLE_CC[f[0]]:
            return "(" + fused_cond(f[0], f[1], cc) + ")"
        self.uses_flags = True
        return COND_EXPR[cc]

    # ---- control flow helpers ------------------------------------------------------------
    def label(self, rva):
        return f"L_{rva:x}"

    def goto_or_tail(self, t):
        if t in self.fn.insns:
            return f"goto {self.label(t)};"
        return self.ctx.tail(t)

    # ---- main -----------------------------------------------------------------------
    def lift(self):
        fn = self.fn
        order = sorted(fn.insns)
        preds = {}
        for a in order:
            for s in fn.succ.get(a, []):
                preds.setdefault(s, set()).add(a)
        effects = {a: flag_effect(fn.insns[a]) for a in order}
        resume_set = set(fn.resume)
        # fusion: producer -> consumers along a linear single-predecessor path
        self.fusion_src = {}
        fuse_save = {}
        for a in order:
            ins = fn.insns[a]
            pfx, m = strip_prefix(ins.mnemonic)
            kind = FUSABLE_PRODUCERS.get(m)
            if not kind or pfx or len(ins.operands) != 2 or _has_xmm(ins):
                continue
            w = ins.operands[0].size * 8
            cur, nxt = a, a + ins.size
            consumers = []
            while nxt in fn.insns and (nxt not in fn.leaders or (preds.get(nxt) == {cur} and nxt not in resume_set)) \
                    and nxt in fn.succ.get(cur, []):
                ci = fn.insns[nxt]
                u, d, _ = effects[nxt]
                cm = strip_prefix(ci.mnemonic)[1]
                cc = None
                for p in ("j", "set", "cmov"):
                    if cm.startswith(p) and cm not in ("jmp", "jrcxz", "jecxz"):
                        cc = cc_of(cm, p)
                        break
                if cc and cc in FUSABLE_CC[kind]:
                    consumers.append(nxt)
                if d or ci.mnemonic in ("call", "ret") or cm in ("jmp",):
                    break
                cur, nxt = nxt, nxt + ci.size
            if consumers:
                fuse_save[a] = (kind, w)
                for cns in consumers:
                    self.fusion_src[cns] = (kind, w)
        # liveness (fused consumers do not use flags)
        use = {}
        dfn = {}
        for a in order:
            u, d, cond = effects[a]
            if a in self.fusion_src:
                u = 0
            use[a], dfn[a] = u, (0 if cond else d)
        live_out = {a: 0 for a in order}
        live_in = {a: use[a] for a in order}
        changed = True
        rev = order[::-1]
        while changed:
            changed = False
            for a in rev:
                lo = 0
                for s in fn.succ.get(a, []):
                    lo |= live_in.get(s, 0)
                li = use[a] | (lo & ~dfn[a])
                if lo != live_out[a] or li != live_in[a]:
                    live_out[a], live_in[a] = lo, li
                    changed = True
        # Flags really consumed after a CALL (non-ABI code). A count-in-CL shift "uses" the flags only to keep them
        # when the count is 0; when such shifts are all that lies between a CALL and the next real definition, the
        # kept value is the callee's (volatile, undefined under Win64), and MSVC emits that sequence routinely. So a
        # second liveness pass counts only real reads: conditional (preserving) definers use nothing but CF of
        # RCL/RCR, which they genuinely read.
        real_use = {}
        for a in order:
            u, d, cond = effects[a]
            if a in self.fusion_src:
                u = 0
            elif cond:
                u = u & ~d
            real_use[a] = u
        real_out = {a: 0 for a in order}
        real_in = dict(real_use)
        changed = True
        while changed:
            changed = False
            for a in rev:
                lo = 0
                for s in fn.succ.get(a, []):
                    lo |= real_in.get(s, 0)
                li = real_use[a] | (lo & ~dfn[a])
                if lo != real_out[a] or li != real_in[a]:
                    real_out[a], real_in[a] = lo, li
                    changed = True
        body = []
        fallout = fn.__dict__.get("fallout", {})
        for a in order:
            ins = fn.insns[a]
            if a in fn.leaders:
                body.append(f"{self.label(a)}:;")
            need = live_out[a] & effects[a][1]
            try:
                stmts = self.lift_ins(ins, need, fuse_save.get(a))
            except Unsupported as e:
                text = f"{ins.mnemonic} {ins.op_str}: {e}".replace("\\", "/").replace('"', "'")
                self.unsupported.append((a, ins.mnemonic, str(e)))
                stmts = [f'urm::unsupported(c,{a:#x},"{text}");']
            if self.ctx.comments:
                body.append(f"/*{a:x}: {ins.mnemonic} {ins.op_str}*/ " + " ".join(stmts))
            else:
                body.append(" ".join(stmts))
            if a in fallout:
                body.append(self.ctx.tail(fallout[a]))
            if fn.insns[a].mnemonic == "call" and real_out[a]:
                # Win64 declares flags volatile across calls; MSVC never consumes callee flags.
                self.unsupported.append((a, "call", "flags consumed after CALL (non-ABI)"))
                body.append(f'urm::unsupported(c,{a:#x},"flags consumed after CALL (non-ABI code)");')
        head = [f"void F_{fn.entry:x}(urm::Ctx* __restrict c) {{"]
        decls = []
        if self.uses_flags or self.fusion_src:
            decls.append("bool cf=false,pf=false,zf=false,sf=false,of=false; (void)cf;(void)pf;(void)zf;(void)sf;(void)of;")
        if fuse_save:
            decls.append("U fa=0,fb=0; (void)fa;(void)fb;")
        if not fn.resume:
            return "\n".join(head + decls + body + ["}"])
        # EH continuation points: RtlUnwindEx resumes this frame by throwing urm::GuestResume (host C++
        # exception) with the target context; the innermost frame that owns the address and lies above the
        # target RSP catches it, restores the registers and re-enters at the continuation label.
        rp = sorted(set(fn.resume))
        owns = " ".join(f"case {t:#x}:" for t in rp)
        entry_switch = ("switch(urm_resume){case 0: break; " +
                        " ".join(f"case {t:#x}: goto {self.label(t)};" for t in rp) +
                        ' default: urm::fatal(c,urm_resume,"bad EH resume point");}')
        wrap = (head + ["const U urm_entry_sp=c->r[4]; U urm_resume=0;", "for(;;){ try {"] + decls + [entry_switch]
                + body + ["} catch (urm::GuestResume& urm_g) {",
                          "if(urm_g.base!=B) throw;",
                          f"switch(urm_g.rva){{{owns} break; default: throw;}}",
                          "if(urm_g.r[4]>=urm_entry_sp) throw;",
                          "urm::apply_resume(c,urm_g); urm_resume=urm_g.rva; continue; }",
                          "return; }", "}"])
        return "\n".join(wrap)

    # ---- instruction semantics ----------------------------------------------------------
    def lift_ins(self, ins, need, fuse):
        pfx, m = strip_prefix(ins.mnemonic)
        ops = ins.operands
        a = ins.address
        nxt = a + ins.size
        mem_ops = [o for o in ops if o.type == X86_OP_MEM]
        pre = []
        if mem_ops and m not in ("lea", "nop") and (m not in STRING_OPS or _has_xmm(ins)) and not m.startswith("prefetch"):
            if len(mem_ops) > 1:
                raise Unsupported("two memory operands")
            pre = [f"U ea={self.ea(ins, mem_ops[0])};"]
        out = self.semantics(ins, pfx, m, ops, need, fuse, nxt)
        if pre:
            return ["{"] + pre + out + ["}"]
        return out

    def semantics(self, ins, pfx, m, ops, need, fuse, nxt):
        a = ins.address
        n = len(ops)
        if m in ("nop", "endbr64", "pause") or m.startswith("prefetch"):
            return []
        if m in ("lfence", "sfence", "mfence"):
            return ["urm::fence();"]
        # ---------------- SSE / SSE2 / SSE4 --------------------------------------------
        if any(o.type == X86_OP_REG and ins.reg_name(o.reg).startswith(("xmm", "ymm", "mm")) for o in ops) \
                or m in SSE_MEM_ONLY or m.startswith(("cvt", "vcvt")):
            return self.sse(ins, m, ops, need)
        # ---------------- data movement -------------------------------------------------
        if m in ("mov", "movabs") and n == 2:
            if any(o.type == X86_OP_REG and ins.reg_name(o.reg) in SEGS for o in ops):
                raise Unsupported("segment register move")
            if ops[1].type == X86_OP_IMM and self.ctx.reloc_in(ins):
                img = self.ctx.img
                off = (ops[1].imm & 0xFFFFFFFFFFFFFFFF) - img.image_base
                if not (0 <= off < img.size_of_image) or self.width(ops[0]) != 64:
                    raise Unsupported("relocated immediate outside image")
                return [self.wr(ins, ops[0], f"B+{off:#x}ULL")]
            return [self.wr(ins, ops[0], self.rd(ins, ops[1], self.width(ops[0])))]
        if m == "movzx":
            return [self.wr(ins, ops[0], self.rd(ins, ops[1]))]
        if m in ("movsx", "movsxd"):
            w0, w1 = self.width(ops[0]), self.width(ops[1])
            return [self.wr(ins, ops[0], f"({T[w0]})({S[w0]})({S[w1]}){self.rd(ins, ops[1])}")]
        if m == "lea":
            w = self.width(ops[0])
            return [self.wr(ins, ops[0], f"({T[w]}){self.ea(ins, ops[1])}")]
        if m == "push":
            if ops[0].type == X86_OP_IMM:
                v = lit(ops[0].imm, 64)
            else:
                if self.width(ops[0]) != 64:
                    raise Unsupported("16-bit push")
                v = self.rd(ins, ops[0])
            return [f"{{U v={v}; urm::push(c,v);}}"]
        if m == "pop":
            if self.width(ops[0]) != 64:
                raise Unsupported("16-bit pop")
            if ops[0].type == X86_OP_REG and self.gpr(ins, ops[0].reg)[0] == 4:
                return ["R(4)=ld64(R(4));"]
            if ops[0].type == X86_OP_MEM:
                # x86 computes the address after incrementing RSP
                return ["{U v=urm::pop(c);", f"U ea2={self.ea(ins, ops[0])}; st64(ea2,v);}}"]
            return [f"{{U v=urm::pop(c); {self.wr(ins, ops[0], 'v')}}}"]
        if m == "leave":
            return ["R(4)=R(5); R(5)=urm::pop(c);"]
        if m == "xchg":
            w = self.width(ops[0])
            if ops[0].type == X86_OP_MEM or ops[1].type == X86_OP_MEM:
                mo, ro = (ops[0], ops[1]) if ops[0].type == X86_OP_MEM else (ops[1], ops[0])
                return [f"{{{T[w]} v={self.rd(ins, ro)}; {T[w]} old=urm::atomic_rmw<{T[w]}>(ea,[&]({T[w]}){{return v;}});",
                        self.wr(ins, ro, "old") + "}"]
            return [f"{{{T[w]} t0={self.rd(ins, ops[0])}; {T[w]} t1={self.rd(ins, ops[1])};",
                    self.wr(ins, ops[0], "t1"), self.wr(ins, ops[1], "t0") + "}"]
        if m == "cdqe":
            return ["R(0)=(u64)(i64)(i32)R(0);"]
        if m == "cwde":
            return ["w32(R(0),(u32)(i32)(i16)R(0));"]
        if m == "cbw":
            return ["w16(R(0),(u16)(i16)(i8)R(0));"]
        if m == "cqo":
            return ["R(2)=(u64)((i64)R(0)>>63);"]
        if m == "cdq":
            return ["w32(R(2),(u32)((i32)R(0)>>31));"]
        if m == "cwd":
            return ["w16(R(2),(u16)((i16)R(0)>>15));"]
        if m == "bswap":
            w = self.width(ops[0])
            f = "urm::bswap64" if w == 64 else "urm::bswap32"
            return [self.wr(ins, ops[0], f"{f}({self.rd(ins, ops[0])})")]
        for p in ("cmov", "set"):
            if m.startswith(p):
                cc = cc_of(m, p)
                if cc:
                    c = self.cond(ins, cc)
                    if p == "set":
                        return [self.wr(ins, ops[0], f"({c})?1:0")]
                    w = self.width(ops[0])
                    # 32-bit CMOV zero-extends the destination even when the condition is false
                    return [f"{{{T[w]} v={self.rd(ins, ops[1])}; {T[w]} o={self.rd(ins, ops[0])};",
                            self.wr(ins, ops[0], f"({c})?v:o") + "}"]
        # ---------------- arithmetic & logic --------------------------------------------
        if m in ("add", "sub", "cmp", "and", "or", "xor", "test", "adc", "sbb") and n == 2:
            return self.alu(ins, pfx, m, ops, need, fuse)
        if m in ("inc", "dec", "neg", "not") and n == 1:
            return self.unary(ins, pfx, m, ops, need)
        if m in ("imul", "mul"):
            return self.mul(ins, m, ops, need)
        if m in ("div", "idiv"):
            return self.div(ins, m, ops)
        if m == "xadd":
            w = self.width(ops[0])
            t = T[w]
            if ops[0].type == X86_OP_MEM:
                body = [f"{t} b={self.rd(ins, ops[1])}; {t} a=urm::atomic_rmw<{t}>(ea,[&]({t} o){{return ({t})(o+b);}}); {t} r=({t})(a+b);"]
                body.append(self.wr(ins, ops[1], "a"))
            else:
                body = [f"{t} a={self.rd(ins, ops[0])}; {t} b={self.rd(ins, ops[1])}; {t} r=({t})(a+b);",
                        self.wr(ins, ops[1], "a"), self.wr(ins, ops[0], "r")]
            return ["{"] + body + self.flags_arith(need, w, "add") + ["}"]
        if m == "cmpxchg":
            w = self.width(ops[0])
            t = T[w]
            acc = self.rd(ins, _FakeReg(0, w), w) if False else (f"({t})R(0)" if w != 64 else "R(0)")
            if ops[0].type == X86_OP_MEM:
                body = [f"{t} a={acc}; {t} b={self.rd(ins, ops[1])}; {t} r0=urm::atomic_cas<{t}>(ea,a,b);",
                        f"bool eq=r0==a; if(!eq) {{{self.wreg(0, w, 'r0')}}}"]
            else:
                body = [f"{t} a={acc}; {t} b={self.rd(ins, ops[1])}; {t} r0={self.rd(ins, ops[0])}; bool eq=r0==a;",
                        f"if(eq) {{{self.wr(ins, ops[0], 'b')}}} else {{{self.wreg(0, w, 'r0')}}}"]
            fl = []
            if need:
                fl = [f"{{{t} x=a; {t} y=r0; {t} r=({t})(x-y);"] + self.flags_arith(need, w, "sub", "x", "y", "r") + ["}"]
            return ["{"] + body + fl + ["}"]
        if m == "cmpxchg16b":
            return ["{u64 lo=R(0),hi=R(2); bool z=urm::cmpxchg16b(ea,lo,hi,R(3),R(1)); if(!z){R(0)=lo;R(2)=hi;}"
                    + (" zf=z;" if need & ZF else "") + "}"] + (self._flagsused() if need else [])
        # ---------------- shifts / rotates ------------------------------------------------
        if m in ("shl", "sal", "shr", "sar", "rol", "ror"):
            return self.shift(ins, m, ops, need)
        if m in ("shld", "shrd"):
            return self.shiftd(ins, m, ops, need)
        if m in ("rcl", "rcr"):
            return self.rotc(ins, m, ops, need)
        # ---------------- bit operations ------------------------------------------------
        if m in ("bt", "bts", "btr", "btc"):
            return self.bittest(ins, pfx, m, ops, need)
        if m in ("bsf", "bsr", "tzcnt", "lzcnt", "popcnt"):
            return self.bitscan(ins, m, ops, need)
        # ---------------- flags ---------------------------------------------------------
        if m == "clc":
            return ["cf=false;"] + self._flagsused()
        if m == "stc":
            return ["cf=true;"] + self._flagsused()
        if m == "cmc":
            return ["cf=!cf;"] + self._flagsused()
        if m == "cld":
            return ["c->df=0;"]
        if m == "std":
            return ["c->df=1;"]
        if m == "sahf":
            return ["{u8 h=(u8)(R(0)>>8); cf=h&1; pf=(h>>2)&1; zf=(h>>6)&1; sf=(h>>7)&1;}"] + self._flagsused()
        if m == "lahf":
            return ["w8h(R(0),(u8)((cf?1:0)|2|(pf?4:0)|(zf?64:0)|(sf?128:0)));"] + self._flagsused()
        if m in ("pushfq", "pushf"):
            return ["urm::push(c,(U)((cf?1:0)|2|(pf?4:0)|(zf?64:0)|(sf?128:0)|(c->df?1024:0)|(of?2048:0)|0x200));"] + self._flagsused()
        if m in ("popfq", "popf"):
            return ["{U f=urm::pop(c); cf=f&1; pf=(f>>2)&1; zf=(f>>6)&1; sf=(f>>7)&1; c->df=(f>>10)&1; of=(f>>11)&1;}"] + self._flagsused()
        # ---------------- control flow ----------------------------------------------------
        if m in JCC:
            t = ops[0].imm
            if m in ("jrcxz", "jecxz"):
                c = "R(1)==0" if m == "jrcxz" else "(u32)R(1)==0"
            elif m.startswith("loop"):
                extra = {"loop": "", "loope": "&&zf", "loopne": "&&!zf"}[m]
                if extra:
                    self.uses_flags = True
                return [f"if(--R(1)!=0{extra}) {{{self.goto_or_tail(t)}}}"]
            else:
                c = self.cond(ins, cc_of(m, "j"))
            return [f"if({c}) {{{self.goto_or_tail(t)}}}"]
        if m == "jmp":
            op = ops[0]
            if op.type == X86_OP_IMM:
                return [self.goto_or_tail(op.imm)]
            slot = self._iat(ins, op)
            if slot is not None:
                return [f"{self.ctx.import_fn(slot)}(c); return;"]
            tgt = self.rd(ins, op, 64)
            tbl = self.fn.jumptables.get(ins.address)
            if tbl:
                cases = " ".join(f"case {t:#x}: goto {self.label(t)};" for t in tbl)
                return [f"{{U t={tgt}; switch(t-B) {{ {cases} default: urm::bad_jump(c,{a:#x},t); }}}}"]
            return [f"{{U t={tgt}; urm::call(c,t); return;}}"]
        if m == "call":
            op = ops[0]
            ret = f"urm::push(c,B+{nxt:#x}ULL);"
            if op.type == X86_OP_IMM:
                return [ret + " " + self.ctx.call(op.imm)]
            slot = self._iat(ins, op)
            if slot is not None:
                return [ret + f" {self.ctx.import_fn(slot)}(c);"]
            return [f"{{U t={self.rd(ins, op, 64)}; {ret} urm::call(c,t);}}"]
        if m == "ret":
            k = ops[0].imm if ops else 0
            return [f"R(4)+={8 + k}; return;"]
        if m == "int3":
            return [f'urm::fatal(c,{a:#x},"int3 (breakpoint or unreachable after noreturn call)");']
        if m == "ud2":
            return [f'urm::fatal(c,{a:#x},"ud2");']
        if m == "int" and ops and ops[0].imm == 0x29:
            return [f'urm::fatal(c,{a:#x},"__fastfail");']
        if m == "hlt":
            return [f'urm::fatal(c,{a:#x},"hlt");']
        # ---------------- string ops ---------------------------------------------------
        if m in STRING_OPS:
            return self.string(ins, pfx, m, need)
        # ---------------- system ----------------------------------------------------------
        if m == "cpuid":
            return ["urm::cpuid(c);"]
        if m == "rdtsc":
            return ["{U t=urm::rdtsc(); R(0)=(u32)t; R(2)=t>>32;}"]
        if m == "xgetbv":
            return ["R(0)=0; R(2)=0;"]
        # x87 control word only (setjmp/longjmp, fesetenv): state is kept in Ctx::fpcw.
        # x87 arithmetic is not modelled and stays unsupported (fails loudly).
        if m == "fnstcw":
            return ["st16(ea,(u16)c->fpcw);"]
        if m == "fldcw":
            return ["c->fpcw=ld16(ea);"]
        raise Unsupported("opcode")

    def _flagsused(self):
        self.uses_flags = True
        return []

    def _iat(self, ins, op):
        if op.type == X86_OP_MEM:
            mm = op.mem
            if mm.base and ins.reg_name(mm.base) == "rip" and not mm.index:
                slot = ins.address + ins.size + mm.disp
                if slot in self.ctx.img.iat:
                    return slot
        return None

    # ---------------------------------------------------------------------------------------
    def alu(self, ins, pfx, m, ops, need, fuse):
        d, s = ops
        w = self.width(d)
        t = T[w]
        a_ = self.rd(ins, d)
        b_ = self.rd(ins, s, w)
        if s.type == X86_OP_IMM:
            b_ = lit(s.imm, w)
        zero_idiom = m in ("xor", "sub") and d.type == s.type == X86_OP_REG and d.reg == s.reg
        expr = {"add": f"({t})(a+b)", "sub": f"({t})(a-b)", "cmp": f"({t})(a-b)", "and": f"({t})(a&b)",
                "or": f"({t})(a|b)", "xor": f"({t})(a^b)", "test": f"({t})(a&b)",
                "adc": f"({t})(a+b+(cin?1:0))", "sbb": f"({t})(a-b-(cin?1:0))"}[m]
        kind = {"add": "add", "sub": "sub", "cmp": "sub", "and": "logic", "or": "logic", "xor": "logic",
                "test": "logic", "adc": "adc", "sbb": "sbb"}[m]
        body = []
        if zero_idiom:
            body = [f"{t} a=0,b=0; {t} r=0; (void)a;(void)b;"]
        else:
            body = [f"{t} a={a_}; {t} b={b_};"]
            if m in ("adc", "sbb"):
                self.uses_flags = True
                body.append("bool cin=cf;")
            body.append(f"{t} r={expr};")
        atomic = pfx == "lock" and d.type == X86_OP_MEM
        if atomic:
            if m == "or" and s.type == X86_OP_IMM and s.imm == 0 and not need and not fuse:
                return ["urm::fence();"]
            op = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^"}.get(m)
            if op is None:
                raise Unsupported("locked adc/sbb")
            body = [f"{t} b={b_}; {t} a=urm::atomic_rmw<{t}>(ea,[&]({t} o){{return ({t})(o{op}b);}}); {t} r=({t})(a{op}b);"]
        elif m not in ("cmp", "test"):
            body.append(self.wr(ins, d, "r"))
        body += self.flags_arith(need, w, kind)
        if fuse:
            fk = fuse[0]
            if fk == "logic":
                body.append("fa=r;")
            else:
                body.append("fa=a; fb=b;")
            self.uses_fusion = True
        body.append("(void)r;")
        return ["{"] + body + ["}"]

    def unary(self, ins, pfx, m, ops, need):
        d = ops[0]
        w = self.width(d)
        t = T[w]
        atomic = pfx == "lock" and d.type == X86_OP_MEM
        expr = {"inc": f"({t})(a+1)", "dec": f"({t})(a-1)", "neg": f"({t})(0-a)", "not": f"({t})(~a)"}[m]
        if atomic:
            op = {"inc": "o+1", "dec": "o-1", "neg": "0-o", "not": "~o"}[m]
            body = [f"{t} a=urm::atomic_rmw<{t}>(ea,[&]({t} o){{return ({t})({op});}}); {t} r={expr};"]
        else:
            body = [f"{t} a={self.rd(ins, d)}; {t} r={expr};", self.wr(ins, d, "r")]
        if m == "inc":
            body += self.flags_arith(need & ~CF, w, "add", "a", f"({t})1", "r")
        elif m == "dec":
            body += self.flags_arith(need & ~CF, w, "sub", "a", f"({t})1", "r")
        elif m == "neg":
            body += self.flags_arith(need, w, "neg")
        body.append("(void)r;")
        return ["{"] + body + ["}"]

    def mul(self, ins, m, ops, need):
        n = len(ops)
        if m == "imul" and n >= 2:
            d = ops[0]
            w = self.width(d)
            src_a = self.rd(ins, ops[1] if n == 3 else d)
            src_b = lit(ops[2].imm, w) if n == 3 else self.rd(ins, ops[1])
            if n == 2 and ops[1].type == X86_OP_IMM:
                src_b = lit(ops[1].imm, w)
            s = S[w]
            if w == 64:
                body = [f"i64 a=(i64){src_a}; i64 b=(i64){src_b}; u64 r=(u64)a*(u64)b;"]
                ov = "urm::mulhs(a,b)!=((i64)r>>63)"
            else:
                body = [f"i64 a=({s}){src_a}; i64 b=({s}){src_b}; i64 full=a*b; {T[w]} r=({T[w]})full;"]
                ov = f"full!=(i64)({s})r"
            body.append(self.wr(ins, d, "r"))
            if need & (CF | OF):
                body.append(f"cf=of={ov};")
                self.uses_flags = True
            return ["{"] + body + ["}"]
        # one-operand forms: RDX:RAX = RAX * src
        src = ops[0]
        w = self.width(src)
        signed = m == "imul"
        v = self.rd(ins, src)
        if w == 64:
            if signed:
                body = [f"i64 a=(i64)R(0); i64 b=(i64){v}; U lo=(u64)a*(u64)b; U hi=(u64)urm::mulhs(a,b);",
                        "R(0)=lo; R(2)=hi;"]
                ov = "(i64)hi!=((i64)lo>>63)"
            else:
                body = [f"u64 a=R(0); u64 b={v}; U lo=a*b; U hi=urm::mulhu(a,b); R(0)=lo; R(2)=hi;"]
                ov = "hi!=0"
        elif w == 8:
            if signed:
                body = [f"i16 p=(i16)((i16)(i8)R(0)*(i16)(i8){v}); w16(R(0),(u16)p);"]
                ov = "p!=(i16)(i8)p"
            else:
                body = [f"u16 p=(u16)((u8)R(0)*(u16)(u8){v}); w16(R(0),p);"]
                ov = "(p>>8)!=0"
        else:
            s, t = S[w], T[w]
            if signed:
                body = [f"i64 p=(i64)({s})R(0)*(i64)({s}){v};",
                        self.wreg(0, w, f"({t})p"), self.wreg(2, w, f"({t})((u64)p>>{w})")]
                ov = f"p!=(i64)({s})p"
            else:
                body = [f"u64 p=(u64)({t})R(0)*(u64)({t}){v};",
                        self.wreg(0, w, f"({t})p"), self.wreg(2, w, f"({t})(p>>{w})")]
                ov = f"(p>>{w})!=0"
        if need & (CF | OF):
            body.append(f"cf=of={ov};")
            self.uses_flags = True
        return ["{"] + body + ["}"]

    def div(self, ins, m, ops):
        src = ops[0]
        w = self.width(src)
        v = self.rd(ins, src)
        a = ins.address
        de = f'urm::fatal(c,{a:#x},"#DE divide error");'
        if w == 64:
            if m == "div":
                return [f"{{u64 q,r; if(!urm::divu128(R(2),R(0),{v},q,r)) {{{de}}} R(0)=q; R(2)=r;}}"]
            return [f"{{u64 q,r; if(!urm::divs128(R(2),R(0),(i64){v},q,r)) {{{de}}} R(0)=q; R(2)=r;}}"]
        if w == 8:
            if m == "div":
                return [f"{{u16 n=(u16)R(0); u8 d={v}; if(!d||n/d>255) {{{de}}} w8(R(0),n/d); w8h(R(0),n%d);}}"]
            return [f"{{i16 n=(i16)R(0); i16 d=(i8){v}; if(!d) {{{de}}} i16 q=n/d; if(q>127||q<-128) {{{de}}} w8(R(0),(u8)q); w8h(R(0),(u8)(n%d));}}"]
        t, s = T[w], S[w]
        if m == "div":
            return [f"{{u64 n=((u64)({t})R(2)<<{w})|({t})R(0); u64 d=({t}){v}; if(!d||n/d>{lit((1 << w) - 1)}) {{{de}}}",
                    self.wreg(0, w, f"({t})(n/d)"), self.wreg(2, w, f"({t})(n%d)") + "}"]
        return [f"{{i64 n=(i64)(((u64)({t})R(2)<<{w})|({t})R(0)); i64 d=({s}){v}; if(!d) {{{de}}} i64 q=n/d;",
                f"if(q!=(i64)({s})q) {{{de}}}", self.wreg(0, w, f"({t})q"), self.wreg(2, w, f"({t})(n%d)") + "}"]

    def shift(self, ins, m, ops, need):
        d = ops[0]
        w = self.width(d)
        t, s = T[w], S[w]
        cmask = 0x3F if w == 64 else 0x1F
        if len(ops) == 1:
            cnt, const = "1", 1
        elif ops[1].type == X86_OP_IMM:
            const = ops[1].imm & cmask
            cnt = str(const)
        else:
            const = None
            cnt = f"((u32)R(1)&{cmask})"
        if const == 0:
            return []
        m = "shl" if m == "sal" else m
        if m in ("rol", "ror"):
            rot = f"(n%{w})"
            if m == "rol":
                expr = f"({t})((a<<{rot})|(a>>(({w}-{rot})%{w})))"
            else:
                expr = f"({t})((a>>{rot})|(a<<(({w}-{rot})%{w})))"
            fl = []
            if need & CF:
                fl.append("cf=r&1;" if m == "rol" else f"cf=(r>>{w - 1})&1;")
            if need & OF:
                fl.append(f"of=((r>>{w - 1})&1)!=(r&1);" if m == "rol" else f"of=((r>>{w - 1})^(r>>{w - 2}))&1;")
            if need:
                self.uses_flags = True
            core = [f"{t} r={expr};", self.wr(ins, d, "r")] + fl
        else:
            if m == "shl":
                expr = f"({t})((u64)a<<n)" if w < 64 else "(u64)(a<<n)"
                cf = f"cf=n<={w}?((a>>({w}-n))&1):0;" if w < 64 else "cf=(a>>(64-n))&1;"
                of = f"of=((r>>{w - 1})&1)!=(cf?1:0);"
            elif m == "shr":
                expr = f"({t})(a>>n)" if w == 64 else f"({t})((u64)a>>n)"
                cf = f"cf=n<={w}?((a>>(n-1))&1):0;" if w < 64 else "cf=(a>>(n-1))&1;"
                of = f"of=(a>>{w - 1})&1;"
            else:  # sar
                expr = f"({t})(({s})a>>(n>{w - 1}?{w - 1}:n))"
                cf = f"cf=(({s})a>>(n-1>{w - 1}?{w - 1}:n-1))&1;"
                of = "of=false;"
            fl = []
            if need & (CF | OF):
                fl.append(cf)
            if need & OF:
                fl.append(of)
            fl += self.flags_szp(need, w)
            if need:
                self.uses_flags = True
            core = [f"{t} r={expr};", self.wr(ins, d, "r")] + fl
        body = [f"{t} a={self.rd(ins, d)}; unsigned n={cnt};"]
        if const is None:
            return ["{"] + body + ["if(n){"] + core + ["}}"]
        return ["{"] + body + core + ["}"]

    def shiftd(self, ins, m, ops, need):
        d, src, cntop = ops
        w = self.width(d)
        if w == 16:
            raise Unsupported("16-bit shld/shrd")
        t = T[w]
        cmask = 0x3F if w == 64 else 0x1F
        cnt = str(cntop.imm & cmask) if cntop.type == X86_OP_IMM else f"((u32)R(1)&{cmask})"
        if m == "shld":
            expr = f"({t})((a<<n)|(b>>({w}-n)))"
            cf = f"cf=(a>>({w}-n))&1;"
        else:
            expr = f"({t})((a>>n)|(b<<({w}-n)))"
            cf = "cf=(a>>(n-1))&1;"
        fl = ([cf] if need & CF else []) + ([f"of=((r^a)>>{w - 1})&1;"] if need & OF else []) + self.flags_szp(need, w)
        if need:
            self.uses_flags = True
        return ["{", f"{t} a={self.rd(ins, d)}; {t} b={self.rd(ins, src)}; unsigned n={cnt};", "if(n){",
                f"{t} r={expr};", self.wr(ins, d, "r")] + fl + ["}}"]

    def rotc(self, ins, m, ops, need):
        d = ops[0]
        w = self.width(d)
        t = T[w]
        if len(ops) == 1 or (ops[1].type == X86_OP_IMM and ops[1].imm == 1):
            self.uses_flags = True
            if m == "rcl":
                return ["{", f"{t} a={self.rd(ins, d)}; bool nc=(a>>{w - 1})&1; {t} r=({t})((a<<1)|(cf?1:0));",
                        self.wr(ins, d, "r"), f"of=((r>>{w - 1})&1)!=nc; cf=nc;", "}"]
            return ["{", f"{t} a={self.rd(ins, d)}; bool nc=a&1; {t} r=({t})((a>>1)|((({t})(cf?1:0))<<{w - 1}));",
                    self.wr(ins, d, "r"), f"of=((r>>{w - 1})^(r>>{w - 2}))&1; cf=nc;", "}"]
        raise Unsupported("multi-bit rcl/rcr")

    def bittest(self, ins, pfx, m, ops, need):
        d, s = ops
        w = self.width(d)
        t = T[w]
        lg = {16: 4, 32: 5, 64: 6}[w]
        self.uses_flags = True
        op = {"bt": None, "bts": "o|m", "btr": "o&~m", "btc": "o^m"}[m]
        if d.type == X86_OP_MEM and s.type == X86_OP_REG:
            off = f"({S[w]}){self.rd(ins, s)}"
            pre = f"i64 off={off}; U ea2=ea+(U)((off>>{lg})*{w // 8}); unsigned bit=(unsigned)(off&{w - 1}); {t} m=({t})(({t})1<<bit);"
            if op is None:
                return ["{", pre, f"cf=(ld{w}(ea2)&m)!=0;", "}"]
            if pfx == "lock":
                return ["{", pre, f"{t} o=urm::atomic_rmw<{t}>(ea2,[&]({t} o){{return ({t})({op});}}); cf=(o&m)!=0;", "}"]
            return ["{", pre, f"{t} o=ld{w}(ea2); cf=(o&m)!=0; st{w}(ea2,({t})({op}));", "}"]
        bit = f"({lit(s.imm & (w - 1), 32)})" if s.type == X86_OP_IMM else f"((unsigned){self.rd(ins, s)}&{w - 1})"
        pre = f"{t} m=({t})(({t})1<<{bit});"
        if op is None:
            return ["{", pre, f"cf=({self.rd(ins, d)}&m)!=0;", "}"]
        if pfx == "lock" and d.type == X86_OP_MEM:
            return ["{", pre, f"{t} o=urm::atomic_rmw<{t}>(ea,[&]({t} o){{return ({t})({op});}}); cf=(o&m)!=0;", "}"]
        return ["{", pre, f"{t} o={self.rd(ins, d)}; cf=(o&m)!=0;", self.wr(ins, d, f"({t})({op})"), "}"]

    def bitscan(self, ins, m, ops, need):
        d, s = ops
        w = self.width(d)
        t = T[w]
        v = f"{t} v={self.rd(ins, s)};"
        if need:
            self.uses_flags = True
        if m == "bsf":
            return ["{", v, f"if(v){{{self.wr(ins, d, 'urm::ctz64(v)')}}}", "zf=v==0;" if need & ZF else "", "}"]
        if m == "bsr":
            return ["{", v, f"if(v){{{self.wr(ins, d, '63-urm::clz64(v)')}}}", "zf=v==0;" if need & ZF else "", "}"]
        if m == "tzcnt":
            return ["{", v, f"{t} r=v?({t})urm::ctz64(v):({t}){w};", self.wr(ins, d, "r"),
                    ("cf=v==0;" if need & CF else "") + ("zf=r==0;" if need & ZF else ""), "}"]
        if m == "lzcnt":
            return ["{", v, f"{t} r=v?({t})(urm::clz64(v)-{64 - w}):({t}){w};", self.wr(ins, d, "r"),
                    ("cf=v==0;" if need & CF else "") + ("zf=r==0;" if need & ZF else ""), "}"]
        return ["{", v, f"{t} r=({t})urm::popc64(v);", self.wr(ins, d, "r"),
                "zf=v==0; cf=of=sf=pf=false;" if need else "", "}"]

    def string(self, ins, pfx, m, need):
        base, sz = m[:-1], m[-1]
        t = {"b": "u8", "w": "u16", "d": "u32", "q": "u64"}[sz]
        if base in ("movs", "stos"):
            if pfx in ("rep",):
                return [f"urm::rep_{base}<{t}>(c);"]
            if pfx:
                raise Unsupported("string prefix")
            return [f"urm::{base}<{t}>(c);"]
        if base == "lods" and not pfx:
            return [f"urm::lods<{t}>(c);"]
        if base in ("cmps", "scas"):
            bits = {"u8": 8, "u16": 16, "u32": 32, "u64": 64}[t]
            self.uses_flags = True
            step = f"U st=c->df?(U)0-sizeof({t}):sizeof({t});"
            if base == "cmps":
                one = f"{t} a=ld{bits}(R(6)); {t} b=ld{bits}(R(7)); R(6)+=st; R(7)+=st;"
            else:
                one = f"{t} a=({t})R(0); {t} b=ld{bits}(R(7)); R(7)+=st;"
            fl = " ".join(self.flags_arith(ALL, bits, "sub"))
            core = f"{one} {t} r=({t})(a-b); {fl}"
            if not pfx:
                return ["{", step, core, "}"]
            stop = "!zf" if pfx in ("repe", "repz", "rep") else "zf"
            return ["{", step, f"while(R(1)){{ {core} --R(1); if({stop}) break; }}", "}"]
        raise Unsupported("string op")

    # ---------------------------------------------------------------------------------------
    def sse(self, ins, m, ops, need):
        if m.startswith("v"):
            raise Unsupported("VEX/AVX (CPUID reports no AVX)")
        if any(o.type == X86_OP_REG and ins.reg_name(o.reg).startswith("mm") for o in ops):
            raise Unsupported("MMX")
        x = [self.xmm(ins, o) for o in ops]

        def src(i, size=None):
            o = ops[i]
            if o.type == X86_OP_REG and x[i] is not None:
                return f"X({x[i]})"
            if o.type == X86_OP_MEM:
                sz = size or o.size
                return {4: "urm::ldv32(ea)", 8: "urm::ldv64(ea)", 16: "urm::ldv(ea)"}[sz]
            raise Unsupported("SSE operand")
        n = len(ops)
        d0 = x[0] if n else None
        # moves ------------------------------------------------------------------------
        if m in ("movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "lddqu", "movntdq", "movntps", "movntpd"):
            if ops[0].type == X86_OP_MEM:
                return [f"urm::stv(ea,X({x[1]}));"]
            return [f"X({d0})={src(1)};"]
        if m in ("movss", "movsd"):
            lane = "d[0]" if m == "movss" else "q[0]"
            st = "urm::stv32" if m == "movss" else "urm::stv64"
            if ops[0].type == X86_OP_MEM:
                return [f"{st}(ea,X({x[1]}));"]
            if ops[1].type == X86_OP_MEM:
                return [f"X({d0})={src(1)};"]
            return [f"X({d0}).{lane}=X({x[1]}).{lane};"]
        if m in ("movd", "movq"):
            w = 32 if m == "movd" else 64
            if d0 is not None and x[1] is not None:
                return [f"{{u64 v=X({x[1]}).q[0]; X({d0}).q[0]=v; X({d0}).q[1]=0;}}"]
            if d0 is not None:
                v = self.rd(ins, ops[1], w)
                return [f"{{u64 v={v}; X({d0}).q[0]={'(u32)v' if w == 32 else 'v'}; X({d0}).q[1]=0;}}"]
            v = f"X({x[1]}).d[0]" if w == 32 else f"X({x[1]}).q[0]"
            return [self.wr(ins, ops[0], v)]
        if m in ("movhps", "movhpd", "movlps", "movlpd"):
            hi = m in ("movhps", "movhpd")
            lane = "q[1]" if hi else "q[0]"
            if ops[0].type == X86_OP_MEM:
                return [f"st64(ea,X({x[1]}).{lane});"]
            return [f"X({d0}).{lane}=ld64(ea);"]
        if m == "movhlps":
            return [f"X({d0}).q[0]=X({x[1]}).q[1];"]
        if m == "movlhps":
            return [f"X({d0}).q[1]=X({x[1]}).q[0];"]
        if m == "movnti":
            return [self.wr(ins, ops[0], self.rd(ins, ops[1]))]
        if m in ("movmskps", "movmskpd", "pmovmskb"):
            return [self.wr(ins, ops[0], f"urm::{m}(X({x[1]}))")]
        # scalar arithmetic -----------------------------------------------------------------
        scal = {"addss": "fadd", "subss": "fsub", "mulss": "fmul", "divss": "fdiv", "addsd": "fadd", "subsd": "fsub",
                "mulsd": "fmul", "divsd": "fdiv"}
        if m in scal:
            lane = "f[0]" if m.endswith("ss") else "dd[0]"
            return [f"X({d0}).{lane}=urm::{scal[m]}(X({d0}).{lane},{src(1)}.{lane});"]
        if m in ("minss", "maxss", "minsd", "maxsd"):
            lane = "f[0]" if m.endswith("ss") else "dd[0]"
            op = "<" if m.startswith("min") else ">"
            return [f"{{auto a=X({d0}).{lane}; auto b={src(1)}.{lane}; X({d0}).{lane}=a{op}b?a:b;}}"]
        if m in ("sqrtss", "sqrtsd"):
            lane = "f[0]" if m == "sqrtss" else "dd[0]"
            return [f"X({d0}).{lane}=urm::fsqrt({src(1)}.{lane});"]
        if m in ("rcpss", "rsqrtss", "rcpps", "rsqrtps"):
            # Hardware approximations: the architecture allows any result with |rel err| <= 1.5*2^-12 and the bits already
            # differ between Intel and AMD, so no program can depend on them. The exact value is within the contract.
            # GameAssembly has none; Opus (pulse search of the encoder) and WebRTC (echo and noise processing) do.
            lanes = 1 if m.endswith("ss") else 4
            v = "1.0f/a.f[i]" if m.startswith("rcp") else "1.0f/urm::fsqrt(a.f[i])"
            return [f"{{V128 a={src(1, 4) if lanes == 1 else src(1)}; for(int i=0;i<{lanes};++i) X({d0}).f[i]={v};}}"]
        if m in ("ucomiss", "comiss", "ucomisd", "comisd"):
            lane = "f[0]" if m.endswith("ss") else "dd[0]"
            out = [f"{{auto a=X({d0}).{lane}; auto b={src(1)}.{lane}; bool un=(a!=a)||(b!=b);"]
            if need & ZF:
                out.append("zf=un||a==b;")
            if need & PF:
                out.append("pf=un;")
            if need & CF:
                out.append("cf=un||a<b;")
            if need & (OF | SF):
                out.append("of=sf=false;")
            self.uses_flags = True
            return out + ["}"]
        # conversions -------------------------------------------------------------------------
        if m in ("cvtsi2ss", "cvtsi2sd"):
            w = self.width(ops[1])
            ty = "float" if m.endswith("ss") else "double"
            lane = "f[0]" if m.endswith("ss") else "dd[0]"
            return [f"X({d0}).{lane}=({ty})({S[w]}){self.rd(ins, ops[1])};"]
        if m in ("cvttss2si", "cvttsd2si", "cvtss2si", "cvtsd2si"):
            w = self.width(ops[0])
            lane = "f[0]" if "ss2" in m else "dd[0]"
            f = ("urm::cvtt_i" if m.startswith("cvtt") else "urm::cvtr_i") + ("64" if w == 64 else "32")
            return [self.wr(ins, ops[0], f"({T[w]}){f}((double){src(1)}.{lane})")]
        if m == "cvtss2sd":
            return [f"X({d0}).dd[0]=(double){src(1)}.f[0];"]
        if m == "cvtsd2ss":
            return [f"X({d0}).f[0]=(float){src(1)}.dd[0];"]
        unary = {"sqrtps", "sqrtpd", "cvtdq2ps", "cvttps2dq", "cvtps2dq", "cvtdq2pd", "cvtps2pd",
                 "cvtpd2ps", "cvttpd2dq", "cvtpd2dq", "pmovzxdq", "pmovsxdq", "pmovzxbw", "pmovzxwd", "pmovzxbd",
                 "pabsd", "pabsw", "pabsb", "movsldup", "movshdup", "movddup"}
        if m in unary:
            size = 8 if m in ("cvtdq2pd", "cvtps2pd", "pmovzxdq", "pmovsxdq", "pmovzxbw", "movddup") else \
                (4 if m in ("pmovzxwd",) else None)
            return [f"X({d0})=urm::{m}({src(1, size)});"]
        binary = {"addps", "subps", "mulps", "divps", "minps", "maxps", "addpd", "subpd", "mulpd", "divpd", "minpd",
                  "maxpd", "andps", "orps", "xorps", "andnps", "andpd", "orpd", "xorpd", "andnpd", "pand", "por",
                  "pxor", "pandn", "paddb", "paddw", "paddd", "paddq", "psubb", "psubw", "psubd", "psubq", "pmullw",
                  "pmulld", "pmulhw", "pmulhuw", "pmuludq", "pmaddwd", "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpeqq",
                  "pcmpgtb", "pcmpgtw", "pcmpgtd", "pcmpgtq", "pminub", "pmaxub", "pminsw", "pmaxsw", "pminud",
                  "pmaxud", "pminsd", "pmaxsd", "pavgb", "pavgw", "paddusb", "psubusb", "paddusw", "psubusw",
                  "psadbw", "unpcklps", "unpckhps", "unpcklpd", "unpckhpd", "punpcklbw", "punpckhbw", "punpcklwd",
                  "punpckhwd", "punpckldq", "punpckhdq", "punpcklqdq", "punpckhqdq", "packsswb", "packuswb",
                  "packssdw", "packusdw", "pshufb", "haddps", "haddpd", "hsubps", "hsubpd", "addsubps", "addsubpd",
                  "pmaddubsw"}
        alias = {"andpd": "andps", "orpd": "orps", "xorpd": "xorps", "andnpd": "andnps", "pand": "andps",
                 "por": "orps", "pxor": "xorps"}
        if m in binary:
            if m in ("xorps", "xorpd", "pxor", "psubd", "psubq", "pcmpeqd") and x[1] == d0 and x[1] is not None:
                if m == "pcmpeqd":
                    return [f"X({d0}).q[0]=X({d0}).q[1]=~0ULL;"]
                return [f"X({d0}).q[0]=X({d0}).q[1]=0;"]
            return [f"X({d0})=urm::{alias.get(m, m)}(X({d0}),{src(1)});"]
        imm3 = {"shufps", "shufpd", "palignr", "blendps", "blendpd", "dpps", "roundss", "roundsd"}
        if m in imm3:
            k = ops[2].imm & 0xFF
            if m in ("roundss",):
                return [f"X({d0})=urm::roundss(X({d0}),{src(1, 4)},{k});"]
            if m in ("roundsd",):
                return [f"X({d0})=urm::roundsd(X({d0}),{src(1, 8)},{k});"]
            return [f"X({d0})=urm::{m}(X({d0}),{src(1)},{k});"]
        if m in ("roundps", "roundpd", "pshufd", "pshuflw", "pshufhw"):
            return [f"X({d0})=urm::{m}({src(1)},{ops[2].imm & 0xFF});"]
        if m in ("blendvps", "blendvpd", "pblendvb"):
            return [f"X({d0})=urm::{m}(X({d0}),{src(1)},X(0));"]
        if m == "insertps":
            return [f"X({d0})=urm::insertps(X({d0}),{src(1, 4)},{ops[2].imm & 0xFF},{'true' if ops[1].type == X86_OP_MEM else 'false'});"]
        if m.startswith("cmp") and m[-2:] in ("ss", "sd", "ps", "pd"):
            base = m[-2:]
            preds = {"eq": 0, "lt": 1, "le": 2, "unord": 3, "neq": 4, "nlt": 5, "nle": 6, "ord": 7}
            mid = m[3:-2]
            if mid == "" and n == 3:
                p = ops[2].imm & 7
            elif mid in preds:
                p = preds[mid]
            else:
                raise Unsupported("cmp predicate")
            size = {"ss": 4, "sd": 8}.get(base)
            return [f"X({d0})=urm::cmp{base}(X({d0}),{src(1, size)},{p});"]
        if m in ("psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad"):
            cnt = f"{ops[1].imm & 0xFF}" if ops[1].type == X86_OP_IMM else f"{src(1)}.q[0]"
            return [f"X({d0})=urm::{m}(X({d0}),{cnt});"]
        if m in ("pslldq", "psrldq"):
            return [f"X({d0})=urm::{m}(X({d0}),{ops[1].imm & 0xFF});"]
        if m in ("pextrw", "pextrb", "pextrd", "pextrq", "extractps"):
            lane = {"pextrw": ("w", 7), "pextrb": ("b", 15), "pextrd": ("d", 3), "pextrq": ("q", 1), "extractps": ("d", 3)}[m]
            v = f"X({x[1]}).{lane[0]}[{ops[2].imm & lane[1]}]"
            if ops[0].type == X86_OP_REG:
                w = self.width(ops[0])
                return [self.wreg(self.gpr(ins, ops[0].reg)[0], 32 if w < 64 else 64, v)]
            return [self.wr(ins, ops[0], v)]
        if m in ("pinsrw", "pinsrb", "pinsrd", "pinsrq"):
            lane = {"pinsrw": ("w", 7, "u16", 16), "pinsrb": ("b", 15, "u8", 8), "pinsrd": ("d", 3, "u32", 32),
                    "pinsrq": ("q", 1, "u64", 64)}[m]
            v = self.rd(ins, ops[1], lane[3]) if ops[1].type == X86_OP_MEM else f"({lane[2]})R({self.gpr(ins, ops[1].reg)[0]})"
            if ops[1].type == X86_OP_MEM:
                v = f"({lane[2]})ld{lane[3]}(ea)"
            return [f"X({d0}).{lane[0]}[{ops[2].imm & lane[1]}]={v};"]
        if m == "ptest":
            self.uses_flags = True
            return [f"{{V128 a=X({d0}); V128 b={src(1)}; zf=((a.q[0]&b.q[0])|(a.q[1]&b.q[1]))==0; "
                    f"cf=((~a.q[0]&b.q[0])|(~a.q[1]&b.q[1]))==0; of=sf=pf=false;}}"]
        if m == "ldmxcsr":
            return ["c->mxcsr=ld32(ea);"]
        if m == "stmxcsr":
            return ["st32(ea,c->mxcsr);"]
        raise Unsupported("SSE opcode")


SEGS = {"cs", "ds", "es", "fs", "gs", "ss"}
SSE_MEM_ONLY = {"ldmxcsr", "stmxcsr", "movnti"}
STRING_OPS = {f"{b}{s}" for b in ("movs", "stos", "lods", "cmps", "scas") for s in "bwdq"}


class _FakeReg:
    def __init__(self, slot, bits):
        self.slot, self.bits = slot, bits


class TranslationContext:
    """Names and cross-function references for one translation run."""

    def __init__(self, img, translated: set[int], comments=True):
        self.img = img
        self.translated = translated
        self.comments = comments
        self.referenced = set()       # direct targets used (for declarations)
        self.imports_used = set()

    def reloc_in(self, ins):
        from bisect import bisect_left
        r = self.img.relocs
        i = bisect_left(r, ins.address)
        return i < len(r) and r[i] < ins.address + ins.size

    def fname(self, rva):
        return f"F_{rva:x}"

    def call(self, rva):
        if rva in self.translated:
            self.referenced.add(rva)
            return f"{self.fname(rva)}(c);"
        return f"urm::call(c,B+{rva:#x}ULL);"  # dispatcher: translated elsewhere or fails loudly

    def tail(self, rva):
        return self.call(rva) + " return;"

    def import_fn(self, slot):
        self.imports_used.add(slot)
        dll, sym = self.img.iat[slot]
        return import_cname(dll, sym)


def import_cname(dll, sym):
    import re
    d = re.sub(r"\W", "_", dll.split(".")[0].upper())
    s = re.sub(r"\W", "_", sym)
    if len(s) > 80:
        import hashlib
        s = s[:60] + "_" + hashlib.sha1(sym.encode()).hexdigest()[:10]
    return f"IMP_{d}_{s}"


def lift_function(ctx: TranslationContext, fn: Function):
    fl = FnLifter(ctx, fn)
    code = fl.lift()
    return code, fl.unsupported
