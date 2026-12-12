"""Recursive-traversal decoding of one guest function into a CFG.

A function is identified by its entry RVA. Its region is the union of the
.pdata ranges of the primary entry and its chained fragments (MSVC hot/cold
splitting); leaf functions without unwind data are bounded by the next known
function start. Control transfers that leave the region are classified as
tail calls (target is a known entry), import tail calls, or foreign jumps.
"""
from __future__ import annotations
from bisect import bisect_right
from dataclasses import dataclass, field

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

TERMINATORS = {"ret", "jmp", "int3", "ud2", "hlt", "retf", "iretq", "iretd", "bnd jmp", "notrack jmp", "bnd ret"}
JCC = {"jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
       "jrcxz", "jecxz", "loop", "loope", "loopne"}


@dataclass
class Function:
    entry: int
    insns: dict = field(default_factory=dict)          # rva -> CsInsn
    succ: dict = field(default_factory=dict)           # rva -> list of intra-function successor RVAs
    leaders: set = field(default_factory=set)
    calls: set = field(default_factory=set)            # direct call targets
    tails: set = field(default_factory=set)            # jmp/jcc targets outside region (known entries)
    jumptables: dict = field(default_factory=dict)     # jmp rva -> sorted target RVAs
    dyn_jumps: set = field(default_factory=set)        # unresolved indirect jmp RVAs
    import_refs: set = field(default_factory=set)      # IAT slots referenced
    problems: list = field(default_factory=list)
    resume: list = field(default_factory=list)         # EH continuation addresses (re-entry points)

    @property
    def size(self):
        return sum(i.size for i in self.insns.values())


class Decoder:
    def __init__(self, img, entries: set[int]):
        self.img = img
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.entries = entries
        self.resume = {}  # function entry -> EH continuation addresses (set by the analysis)
        by_begin = {f.begin: f for f in img.pdata}
        self.pdata_by_begin = by_begin
        from .pe import primary_of
        self.fragments = {}
        for f in img.pdata:
            p = primary_of(by_begin, f)
            self.fragments.setdefault(p, []).append((f.begin, f.end))
        self.pd_begins = sorted(by_begin)
        self.pd_ends = [by_begin[b].end for b in self.pd_begins]
        self.pd_owner = {}
        for p, frs in self.fragments.items():
            for b, _ in frs:
                self.pd_owner[b] = p
        self.sorted_entries = sorted(entries | set(by_begin))
        self.code_end = {}
        for s in img.sections:
            if s.executable:
                self.code_end[s.rva] = s.rva + s.raw_size

    # -- region membership -----------------------------------------------------
    def pdata_owner(self, rva):
        i = bisect_right(self.pd_begins, rva) - 1
        if i >= 0 and rva < self.pd_ends[i]:
            return self.pd_owner.get(self.pd_begins[i], self.pd_begins[i])
        return None

    def region(self, entry):
        frs = self.fragments.get(entry)
        if frs:
            return sorted(frs)
        owner = self.pdata_owner(entry)
        if owner is not None and owner != entry:
            return None  # entry in the middle of another function
        i = bisect_right(self.sorted_entries, entry)
        nxt = self.sorted_entries[i] if i < len(self.sorted_entries) else entry + 0x10000
        sec = self.img.section_of(entry)
        if sec is None or not sec.executable:
            return None
        return [(entry, min(nxt, sec.rva + sec.raw_size, entry + 0x10000))]

    # -- main ------------------------------------------------------------------
    def decode(self, entry) -> Function:
        fn = Function(entry)
        reg = self.region(entry)
        if reg is None:
            fn.problems.append("entry is not a function start")
            return fn
        inside = lambda a: any(b <= a < e for b, e in reg)
        img = self.img.image
        work = [entry]
        fn.leaders.add(entry)
        # EH continuation addresses inside this function (referenced by its catch funclets): extra roots
        for t in sorted(self.resume.get(entry, ())):
            if inside(t):
                work.append(t)
                fn.leaders.add(t)
                fn.resume.append(t)
        while work:
            a = work.pop()
            if a in fn.insns:
                continue
            prev = None
            while True:
                if a in fn.insns:
                    if prev is not None:
                        fn.leaders.add(a)
                    break
                if not inside(a):
                    # fallthrough leaves region
                    if prev is not None:
                        fn.succ[prev] = [x for x in fn.succ.get(prev, []) if x != a]
                        if a in self.entries or a in self.pdata_by_begin:
                            fn.tails.add(a)
                            fn.succ.setdefault(prev, [])
                            self._mark_fallout(fn, prev, a)
                        else:
                            fn.problems.append(f"fallthrough out of region at {a:#x}")
                            self._mark_fallout(fn, prev, a)
                    break
                ins = next(self.md.disasm(bytes(img[a:a + 16]), a, count=1), None)
                if ins is None:
                    fn.problems.append(f"undecodable at {a:#x}")
                    if prev is not None:
                        self._mark_fallout(fn, prev, a)
                    break
                fn.insns[a] = ins
                nxt = a + ins.size
                m = ins.mnemonic
                succ = []
                if m in JCC:
                    t = self._imm_target(ins)
                    succ.append(nxt)
                    if t is not None and inside(t):
                        succ.append(t)
                        fn.leaders.add(t)
                        work.append(t)
                    elif t is not None:
                        self._outside(fn, t)
                    fn.leaders.add(nxt)
                    fn.succ[a] = succ
                    prev, a = a, nxt
                    continue
                if m in ("jmp", "bnd jmp", "notrack jmp"):
                    t = self._imm_target(ins)
                    if t is not None:
                        if inside(t):
                            succ.append(t)
                            fn.leaders.add(t)
                            work.append(t)
                        else:
                            self._outside(fn, t)
                    else:
                        slot = self._iat_slot(ins)
                        if slot is not None:
                            fn.import_refs.add(slot)
                        else:
                            tbl = self._jumptable(fn, ins, inside)
                            if tbl:
                                fn.jumptables[a] = tbl
                                for t in tbl:
                                    succ.append(t)
                                    fn.leaders.add(t)
                                    work.append(t)
                            else:
                                fn.dyn_jumps.add(a)
                    fn.succ[a] = succ
                    break
                if m in TERMINATORS:
                    fn.succ[a] = []
                    break
                if m == "call":
                    t = self._imm_target(ins)
                    if t is not None:
                        fn.calls.add(t)
                    else:
                        slot = self._iat_slot(ins)
                        if slot is not None:
                            fn.import_refs.add(slot)
                fn.succ[a] = [nxt]
                prev, a = a, nxt
        return fn

    def _mark_fallout(self, fn, prev, target):
        fn.__dict__.setdefault("fallout", {})[prev] = target

    def _imm_target(self, ins):
        ops = ins.operands
        if len(ops) == 1 and ops[0].type == X86_OP_IMM:
            return ops[0].imm & 0xFFFFFFFFFFFFFFFF
        return None

    def _iat_slot(self, ins):
        ops = ins.operands
        if len(ops) == 1 and ops[0].type == X86_OP_MEM:
            m = ops[0].mem
            if m.base and ins.reg_name(m.base) == "rip" and not m.index:
                slot = ins.address + ins.size + m.disp
                if slot in self.img.iat:
                    return slot
        return None

    def _outside(self, fn, t):
        if t in self.entries or t in self.pdata_by_begin:
            fn.tails.add(t)
        else:
            fn.problems.append(f"jump into non-entry {t:#x}")
            fn.tails.add(t)

    # -- MSVC jump tables -----------------------------------------------------------
    def _jumptable(self, fn, jmp, inside):
        """Resolve `jmp reg` fed by `mov r32,[base+idx*4+TABLE]; add r,base` with base = __ImageBase."""
        ops = jmp.operands
        if len(ops) != 1 or ops[0].type != X86_OP_REG:
            return None
        target_reg = _r64(jmp.reg_name(ops[0].reg))
        # walk back linearly through decoded instructions (same straight-line run)
        seq = []
        a = jmp.address
        addrs = sorted(fn.insns)
        idx = addrs.index(a)
        for k in range(idx - 1, max(-1, idx - 24), -1):
            seq.append(fn.insns[addrs[k]])
        base_reg = None
        table = None
        idx_reg = None
        pair = None
        load_at = 0
        for load_at, ins in enumerate(seq):
            m, o = ins.mnemonic, ins.operands
            if pair is None and m == "add" and len(o) == 2 and o[0].type == X86_OP_REG and o[1].type == X86_OP_REG                     and _r64(ins.reg_name(o[0].reg)) == target_reg:
                # `add target, other`: either operand may be the table entry, the other __ImageBase
                pair = {target_reg, _r64(ins.reg_name(o[1].reg))}
                continue
            if pair and m in ("mov", "movsxd") and len(o) == 2 and o[0].type == X86_OP_REG                     and _r64(ins.reg_name(o[0].reg)) in pair and o[1].type == X86_OP_MEM and o[1].size == 4:
                entry = _r64(ins.reg_name(o[0].reg))
                mm = o[1].mem
                # the base is usually the other register of the add (__ImageBase); MSVC also reuses the entry
                # register itself as the base (`mov r8d,[r8+rdx*4+T]` with r8 = __ImageBase, then the other one
                # is reloaded with __ImageBase before the add)
                if mm.base and _r64(ins.reg_name(mm.base)) in pair and mm.index and mm.scale == 4:
                    table = mm.disp
                    idx_reg = _r64(ins.reg_name(mm.index))
                    base_reg = _r64(ins.reg_name(mm.base))
                break
        if table == 0 and base_reg is not None:
            rel = self._reltable(fn, seq, base_reg, idx_reg, inside)
            if rel is not None:
                return rel
        if table is None or not (0 < table < self.img.size_of_image):
            return None
        # confirm base_reg = __ImageBase somewhere in the function (lea r,[rip-x] -> rva 0)
        ok = False
        for ins in fn.insns.values():
            if ins.mnemonic == "lea" and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG \
                    and _r64(ins.reg_name(ins.operands[0].reg)) == base_reg:
                mm = ins.operands[1].mem
                if mm.base and ins.reg_name(mm.base) == "rip" and ins.address + ins.size + mm.disp == 0:
                    ok = True
                    break
        if not ok:
            return None
        bound = self._bound(seq[load_at + 1:], idx_reg)
        if bound is None:
            # the compared register may be the one the index was copied from (`cmp esi,1Eh; ja ...;
            # movsxd rax,esi; mov eax,[r8+rax*4+T]`): follow the copies in the same straight-line run
            for src, at in self._index_sources(seq[load_at + 1:], idx_reg):
                bound = self._bound(seq[load_at + 1 + at:], src)
                if bound is not None:
                    break
        if bound is None:
            cands = self._bound_any(fn, idx_reg)
            if cands:
                # hoisted bounds check: several compares of the index may exist; the table is valid for at
                # least the smallest bound and ends at the first entry outside the function
                targets = []
                for k in range(max(2048, max(cands))):  # none of those compares is known to be the bound
                    t = self.img.u32(table + 4 * k) if table + 4 * k + 4 <= self.img.size_of_image else None
                    if t is None or not inside(t):
                        break
                    targets.append(t)
                if len(targets) >= min(cands):
                    return sorted(set(targets))
                # otherwise fall through to the generic scan below (previous behaviour)
        targets = []
        limit = bound if bound else 2048
        for k in range(limit):
            p = table + 4 * k
            if p + 4 > self.img.size_of_image:
                break
            t = self.img.u32(p)
            if not inside(t):
                if bound:
                    return None
                break
            targets.append(t)
        return sorted(set(targets)) if targets else None

    @staticmethod
    def _index_sources(seq, idx_reg):
        """registers the index was copied from, nearest first: walking back, the latest write to the current
        register must be a plain copy (mov/movsxd/movzx reg,reg); any other write (a load, arithmetic) ends it.
        Each comes with the position in seq just before its copy: between the copy and the table load the source may
        already hold something else (`cmp edx,8; mov eax,edx; lea rdx,__ImageBase`), so its bound is looked for from there"""
        cur, out = idx_reg, []
        for at, ins in enumerate(seq):
            if _self_copy(ins):
                continue
            o = ins.operands
            if not o or o[0].type != X86_OP_REG or _r64(ins.reg_name(o[0].reg)) != cur                     or ins.mnemonic in ("cmp", "test", "bt", "push"):
                continue
            if ins.mnemonic in ("mov", "movsxd", "movzx") and len(o) == 2 and o[1].type == X86_OP_REG:
                cur = _r64(ins.reg_name(o[1].reg))
                if cur in [r for r, _ in out] or cur == idx_reg:
                    break
                out.append((cur, at + 1))
                continue
            break
        return out

    def _reltable(self, fn, seq, base_reg, idx_reg, inside):
        """clang-style table-relative jump table: `lea T,[rip+X]; movsxd e,[T+i*4]; add e,T; jmp e`
        (entries are signed offsets from the table itself). Needs a `cmp i,imm` bound on the index or on the
        register it was copied from (`mov eax, r8d`) in the same straight-line run."""
        T = None
        for ins in seq:
            o = ins.operands
            if ins.mnemonic == "lea" and len(o) == 2 and o[0].type == X86_OP_REG                     and _r64(ins.reg_name(o[0].reg)) == base_reg and o[1].type == X86_OP_MEM:
                mm = o[1].mem
                if mm.base and ins.reg_name(mm.base) == "rip" and not mm.index:
                    T = ins.address + ins.size + mm.disp
                break
        # every table this function addresses (`lea r,[rip+X]`): (register, address)
        leas = {(_r64(i.reg_name(i.operands[0].reg)), i.address + i.size + i.operands[1].mem.disp)
                for i in fn.insns.values() if i.mnemonic == "lea" and len(i.operands) == 2
                and i.operands[1].type == X86_OP_MEM and i.operands[1].mem.base
                and i.reg_name(i.operands[1].mem.base) == "rip" and not i.operands[1].mem.index}
        if T is None:  # table address set up in an earlier block: usable only if unambiguous
            own = {t for r, t in leas if r == base_reg}
            if len(own) == 1:
                T = own.pop()
        if T is None or not (0 < T < self.img.size_of_image):
            return None
        # bound: compares between the table load and its definition, on the index or the register it was copied from
        k = next((i for i, ins in enumerate(seq) if ins.mnemonic in ("mov", "movsxd") and len(ins.operands) == 2
                  and ins.operands[1].type == X86_OP_MEM and ins.operands[1].mem.index), None)
        before = seq[k + 1:] if k is not None else seq
        bound = self._bound(before, idx_reg)
        if bound is None:
            for n, at in self._index_sources(before, idx_reg):
                bound = self._bound(before[at:], n)
                if bound:
                    break
        if not bound or bound > 4096:
            # no usable compare (index computed from setcc/lea, an enum, or its register reused for the table): clang
            # puts these tables right after the code, so entries are negative offsets to an address inside this
            # function. Read them until that stops holding or the next table this function addresses begins.
            end = min([t for _, t in leas if t > T] + [T + 4 * 1024])
            # `lea i,[a+b*2]` over two setcc results: a 4-way table
            d = next((i for i in before if i.operands and i.operands[0].type == X86_OP_REG
                      and _r64(i.reg_name(i.operands[0].reg)) == idx_reg and i.mnemonic not in ("cmp", "test")), None)
            if d is not None and d.mnemonic == "lea" and d.operands[1].mem.scale == 2 and d.operands[1].mem.index                     and not d.operands[1].mem.disp and sum(i.mnemonic.startswith("set") for i in before[:12]):
                end = min(end, T + 16)
            targets = []
            for p in range(T, min(end, self.img.size_of_image) - 3, 4):
                v = self.img.u32(p)
                t = (T + v - (1 << 32)) if v & 0x80000000 else T
                if t >= T or not inside(t):
                    break
                targets.append(t)
            return sorted(set(targets)) if len(targets) >= 2 else None
        targets = []
        for k in range(bound):
            p = T + 4 * k
            if p + 4 > self.img.size_of_image:
                return None
            v = self.img.u32(p)
            t = (T + (v - (1 << 32) if v & 0x80000000 else v)) & 0xFFFFFFFF
            if not inside(t):
                return None
            targets.append(t)
        return sorted(set(targets))

    def _bound_any(self, fn, idx_reg):
        """`cmp idx, imm` + unsigned conditional branch anywhere in the function (bounds check hoisted
        into an earlier block, e.g. CRT memset: `cmp r8,10h; jbe small_path` ... `jmp [table+r8*4]`)."""
        addrs = sorted(fn.insns)
        best = None
        for i, a in enumerate(addrs[:-1]):
            ins = fn.insns[a]
            o = ins.operands
            if ins.mnemonic == "cmp" and len(o) == 2 and o[0].type == X86_OP_REG and o[1].type == X86_OP_IMM                     and _r64(ins.reg_name(o[0].reg)) == idx_reg:
                nxt = fn.insns[addrs[i + 1]].mnemonic
                b = {"ja": o[1].imm + 1, "jbe": o[1].imm + 1, "jae": o[1].imm, "jb": o[1].imm}.get(nxt)
                if b is not None and 0 < b <= 4096:
                    best = (best or []) + [b]
        return best

    def _bound(self, seq, idx_reg):
        # Look for `cmp idx, imm ; ja default` before the table load; also handle
        # byte-index two-level tables (movzx idx, byte [base+j+IDX]). `seq` runs backwards from just before
        # the table load: a compare is the bound only if the index is not redefined in between.
        for ins in seq:
            if _self_copy(ins):
                continue
            if ins.mnemonic == "cmp" and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG \
                    and ins.operands[1].type == X86_OP_IMM and _r64(ins.reg_name(ins.operands[0].reg)) == idx_reg:
                return ins.operands[1].imm + 1
            if ins.mnemonic == "movzx" and ins.operands[0].type == X86_OP_REG \
                    and _r64(ins.reg_name(ins.operands[0].reg)) == idx_reg and ins.operands[1].type == X86_OP_MEM:
                return None  # two-level: scan entries until invalid
            o = ins.operands
            if o and o[0].type == X86_OP_REG and _r64(ins.reg_name(o[0].reg)) == idx_reg                     and ins.mnemonic not in ("cmp", "test", "bt", "push"):
                return None  # the index is (re)defined here: earlier compares concern another value
        return None


_ALIASES = {}
for _i, _names in enumerate((
        ("rax", "eax", "ax", "al", "ah"), ("rcx", "ecx", "cx", "cl", "ch"), ("rdx", "edx", "dx", "dl", "dh"),
        ("rbx", "ebx", "bx", "bl", "bh"), ("rsp", "esp", "sp", "spl"), ("rbp", "ebp", "bp", "bpl"),
        ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"),
        *((f"r{k}", f"r{k}d", f"r{k}w", f"r{k}b") for k in range(8, 16)))):
    for _n in _names:
        _ALIASES[_n] = _names[0]


def _self_copy(ins):
    """`mov ecx, ecx`: zero-extends the index into the 64-bit register; its (already bounded) value is the same"""
    o = ins.operands
    return (ins.mnemonic == "mov" and len(o) == 2 and o[0].type == X86_OP_REG and o[1].type == X86_OP_REG
            and o[0].reg == o[1].reg and o[0].size == 4)


def _r64(name):
    return _ALIASES.get(name, name)
