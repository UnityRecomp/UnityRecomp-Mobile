"""Local method map and annotated disassembly of GameAssembly (names from global-metadata.dat), for debugging.

  python -m urmrc.il2cpp_map find <regex>          methods whose full name matches
  python -m urmrc.il2cpp_map dis <rva|regex>       annotated disassembly (calls, string literals, types)
  python -m urmrc.il2cpp_map callers <rva>         methods with a direct call/jmp to rva
  python -m urmrc.il2cpp_map uses <regex>          methods that load a string literal matching regex
The cache stays in work/il2cpp-map (game data: never redistribute)."""
import bisect, pickle, re, struct, sys
from pathlib import Path
import capstone, pefile

ROOT = Path(__file__).resolve().parents[2]
GAME = ROOT / "work/among-us-3d/steam-copy"
CACHE = ROOT / "work/il2cpp-map/map.pickle"


class Meta:
    def __init__(self, b):
        self.b = b
        magic, self.ver = struct.unpack_from("<II", b)
        assert magic == 0xFAB11BAF and self.ver in (29, 31), self.ver
        h = struct.unpack_from("<64I", b, 8)
        sec = lambda i: (h[2 * i], h[2 * i + 1])
        (self.lit, n), (self.litdata, _), (self.strs, _) = sec(0), sec(1), sec(2)
        self.nlit = n // 8
        (self.meth, n), msz = sec(5), 36 if self.ver == 31 else 32
        self.msz, self.nmeth = msz, n // msz
        (self.typ, n) = sec(19); self.ntyp = n // 88
        (self.img, n) = sec(20); self.nimg = n // 40

    def s(self, i):
        o = self.strs + i
        return self.b[o:self.b.index(b"\0", o)].decode("utf8", "replace")

    def literal(self, i):
        n, o = struct.unpack_from("<II", self.b, self.lit + 8 * i)
        return self.b[self.litdata + o:self.litdata + o + n].decode("utf8", "replace")


def build():
    meta = Meta((next(GAME.glob("*_Data")) / "il2cpp_data/Metadata/global-metadata.dat").read_bytes())
    pe = pefile.PE(str(GAME / "GameAssembly.dll"), fast_load=True)
    mem, base = pe.get_memory_mapped_image(), pe.OPTIONAL_HEADER.ImageBase
    names, types, method_names = {}, [], [""] * meta.nmeth
    for t in range(meta.ntyp):
        w = struct.unpack_from("<16I", meta.b, meta.typ + 88 * t)
        ns, nm = meta.s(w[1]), meta.s(w[0])
        types.append((f"{ns}.{nm}" if ns else nm, w[9], struct.unpack_from("<H", meta.b, meta.typ + 88 * t + 64)[0]))
    for im in range(meta.nimg):
        w = struct.unpack_from("<10I", meta.b, meta.img + 40 * im)
        name = meta.s(w[0])
        enc, mp = name.encode() + b"\0", None
        at = -1
        while mp is None and (at := mem.find(enc, at + 1)) >= 0:
            needle = struct.pack("<Q", base + at)
            q = -1
            while (q := mem.find(needle, q + 1)) >= 0:
                cnt, ptr = struct.unpack_from("<QQ", mem, q + 8)
                if cnt < 400000 and base < ptr < base + len(mem):
                    mp = (cnt, ptr - base); break
        if not mp:
            print("no code module for", name, file=sys.stderr); continue
        for t in range(w[2], w[2] + w[3]):
            tn, ms, mc = types[t]
            for k in range(ms, ms + mc) if ms != 0xFFFFFFFF else ():
                o = meta.meth + meta.msz * k
                tok = struct.unpack_from("<I", meta.b, o + meta.msz - 12)[0]
                full = f"{tn}::{meta.s(struct.unpack_from('<I', meta.b, o)[0])}"
                method_names[k] = full
                rid = (tok & 0xFFFFFF) - 1
                if rid < mp[0]:
                    p = struct.unpack_from("<Q", mem, mp[1] + 8 * rid)[0]
                    if p: names.setdefault(p - base, []).append(full)
    d = dict(names=names, types=[t[0] for t in types], methods=method_names, lits=[meta.literal(i) for i in range(meta.nlit)])
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    CACHE.write_bytes(pickle.dumps(d))
    return d


def load():
    return pickle.loads(CACHE.read_bytes()) if CACHE.exists() else build()


class Img:
    def __init__(self):
        self.d = load()
        self.pe = pefile.PE(str(GAME / "GameAssembly.dll"), fast_load=True)
        self.mem, self.base = self.pe.get_memory_mapped_image(), self.pe.OPTIONAL_HEADER.ImageBase
        pd = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        self.fn = sorted(struct.unpack_from("<II", self.mem, pd.VirtualAddress + 12 * i) for i in range(pd.Size // 12))
        self.starts = [a for a, _ in self.fn]

    def name(self, rva):
        return ",".join(self.d["names"].get(rva, [])[:2])

    def end(self, rva):
        i = bisect.bisect_right(self.starts, rva) - 1
        return self.fn[i][1] if i >= 0 and self.fn[i][0] <= rva < self.fn[i][1] else rva + 0x200

    def slot(self, rva):
        """Text of an il2cpp metadata-usage global (string literal, type, method) at rva."""
        if not 0 < rva < len(self.mem) - 8: return ""
        v = struct.unpack_from("<Q", self.mem, rva)[0]
        if v >> 32 or not v & 1: return ""
        kind, idx = v >> 29, (v >> 1) & 0x0FFFFFFF
        if kind == 5 and idx < len(self.d["lits"]): return repr(self.d["lits"][idx][:160])
        if kind == 3 and idx < len(self.d["methods"]): return "method " + self.d["methods"][idx]
        return f"usage{kind}:{idx}" if kind in (1, 2, 4, 6) else ""

    def dis(self, rva):
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = True
        yield f"== {rva:x} {self.name(rva)}"
        for i in md.disasm(bytes(self.mem[rva:self.end(rva)]), rva):
            note = ""
            if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x"): note = self.name(int(i.op_str, 16))
            m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", i.op_str)
            if m:
                a = i.address + i.size + (1 if m[1] == "+" else -1) * int(m[2], 16)
                note = f"{a:x} {self.slot(a)}"
            yield f"{i.address:x} {i.mnemonic} {i.op_str}" + (f"   ; {note}" if note else "")

    def owner(self, rva):
        i = bisect.bisect_right(self.starts, rva) - 1
        return self.starts[i] if i >= 0 else rva

    def rel_refs(self, target, ops=(0xE8, 0xE9)):
        import numpy as np
        t = next(s for s in self.pe.sections if s.Name.startswith(b".text") or s.Name.startswith(b"il2cpp"))
        out = []
        for s in self.pe.sections:
            if not s.Characteristics & 0x20000000: continue
            a, n = s.VirtualAddress, min(s.Misc_VirtualSize, len(self.mem) - s.VirtualAddress)
            buf = np.frombuffer(self.mem, np.uint8, n, a)
            for k in range(4):
                w = np.frombuffer(self.mem, "<i4", (n - k) // 4, a + k)
                pos = a + k + 4 * np.arange(len(w))
                hit = pos[(pos + 4 + w) == target]
                out += [int(x) for x in hit]
        return sorted(x for x in out if ops is None or self.mem[x - 1] in ops)


def main():
    cmd, arg = sys.argv[1], sys.argv[2]
    im = Img()
    if cmd == "find":
        for r, n in sorted(im.d["names"].items()):
            for x in n:
                if re.search(arg, x): print(f"{r:x} {x}")
    elif cmd == "dis":
        rvas = [int(arg, 16)] if re.fullmatch(r"[0-9a-f]+", arg) else [r for r, n in im.d["names"].items() if any(re.search(arg, x) for x in n)][:6]
        for r in rvas: print(*im.dis(r), sep="\n")
    elif cmd == "callers":
        for x in im.rel_refs(int(arg, 16)): print(f"{x - 1:x} in {im.owner(x):x} {im.name(im.owner(x))}")
    elif cmd == "uses":
        want = {i for i, s in enumerate(im.d["lits"]) if re.search(arg, s)}
        import numpy as np
        for k in range(0, 8, 8):
            q = np.frombuffer(im.mem, "<u8", len(im.mem) // 8)
            for p in np.nonzero(((q >> np.uint64(29)) == 5) & ((q & np.uint64(1)) == 1))[0]:
                if (int(q[p]) >> 1) & 0x0FFFFFFF in want:
                    for x in im.rel_refs(8 * int(p), None):
                        o = im.owner(x); print(f"{x:x} in {o:x} {im.name(o)} {im.slot(8 * int(p))}")


if __name__ == "__main__":
    main()
