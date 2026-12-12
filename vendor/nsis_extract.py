"""Extracts files from an NSIS installer (the format of Unity's installers)
without running it. Pure Python: lzma / zlib / bz2 from the standard library.

usage: python -I nsis_extract.py INSTALLER.exe OUT_DIR [--list] [--only SUBSTR ...]

Paths are reconstructed from the installer script (SetOutPath + File
entries): $INSTDIR becomes OUT_DIR, other variables become their names.
"""
import argparse, bz2, lzma, os, struct, sys, zlib

EW_CREATEDIR, EW_EXTRACTFILE = 11, 20
VAR_NAMES = {20: "CMDLINE", 21: "", 22: "OUTDIR", 23: "EXEDIR", 24: "LANGUAGE",
             25: "TEMP", 26: "PLUGINSDIR", 27: "EXEPATH", 28: "EXEFILE",
             29: "HWNDPARENT", 30: "_CLICK", 31: "_OUTDIR"}


def find_first_header(d):
    for off in range(0, len(d) - 28, 512):
        flags, sig = struct.unpack_from("<II", d, off)
        if sig == 0xDEADBEEF and d[off + 8:off + 20] == b"NullsoftInst":
            hl, al = struct.unpack_from("<II", d, off + 20)
            return off, hl, al
    raise SystemExit("not an NSIS installer")


def decompress(blob, method):
    if method == "lzma":
        props = blob[0]
        lc, rem = props % 9, props // 9
        lp, pb = rem % 5, rem // 5
        dict_size = struct.unpack_from("<I", blob, 1)[0]
        dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{
            "id": lzma.FILTER_LZMA1, "dict_size": max(dict_size, 4096),
            "lc": lc, "lp": lp, "pb": pb}])
        try:
            return dec.decompress(blob[5:])
        except lzma.LZMAError:
            # streams without an end marker: liblzma reports the truncation
            # only after producing everything it could
            raise
    if method == "zlib":
        return zlib.decompressobj(-15).decompress(blob)
    if method == "bzip2":
        return bz2.decompress(b"BZh9" + blob)
    return blob


def detect_method(b):
    if b[0] == 0x5D and b[1] == 0 and b[2] == 0:
        return "lzma"
    if b[0] == 0x31 and b[1] < 14:
        return "bzip2"
    return "zlib"


class Installer:
    def __init__(self, path):
        self.d = open(path, "rb").read()
        off, self.hdr_len, _ = find_first_header(self.d)
        # Classic NSIS: the header block follows the 28-byte first header.
        # The "big installer" variant used by Unity 2022+ widens the total
        # length to 64 bits and pads: the block starts 8 bytes later.
        p = off + 28
        for cand in (off + 28, off + 36, off + 32):
            s = struct.unpack_from("<I", self.d, cand)[0]
            if s & 0x80000000 and self.d[cand + 4] in (0x5D, 0x31) or (self.d[cand + 4] == 0x5D and self.d[cand + 5] == 0):
                p = cand
                break
        size = struct.unpack_from("<I", self.d, p)[0]
        if size & 0x80000000 == 0 and self.d[p] == 0x5D:
            raise SystemExit("solid installers are not supported by this extractor")
        compressed = bool(size & 0x80000000)
        size &= 0x7FFFFFFF
        blob = self.d[p + 4:p + 4 + size]
        self.method = detect_method(blob) if compressed else "none"
        self.header = decompress(blob, self.method)[:self.hdr_len] if compressed else blob
        self.data_start = p + 4 + size
        h = self.header
        self.blocks = [struct.unpack_from("<II", h, 4 + 8 * i) for i in range(8)]
        strings_off = self.blocks[3][0]
        self.strings = h[strings_off:self.blocks[4][0]]
        # Unicode builds store UTF-16LE strings: every other byte is mostly 0
        sample = self.strings[2:400]
        self.unicode = sample[1::2].count(0) > len(sample) // 3

    def string(self, idx):
        out = []
        if self.unicode:
            s = self.strings
            i = idx * 2
            while i + 1 < len(s):
                c = struct.unpack_from("<H", s, i)[0]
                i += 2
                if c == 0:
                    break
                # NSIS 3 Unicode: 0xE000 SKIP, 0xE001 VAR, 0xE002 SHELL, 0xE003 LANG
                # newer builds use 1..4 like the ANSI ones
                code = {0xE000: 4, 0xE001: 3, 0xE002: 2, 0xE003: 1, 4: 4, 3: 3, 2: 2, 1: 1}.get(c)
                if code:
                    c = code
                    v = struct.unpack_from("<H", s, i)[0]
                    i += 2
                    if c == 3:
                        n = v & 0x7FFF
                        out.append("\x00VAR%d\x00" % n)
                    elif c == 2:
                        out.append("\x00SHELL%d\x00" % (v & 0xFF))
                    elif c == 4:
                        out.append(chr(v))
                    else:
                        out.append("\x00LANG%d\x00" % (v & 0x7FFF))
                else:
                    out.append(chr(c))
            return "".join(out)
        s = self.strings
        i = idx
        nsis3 = True
        while i < len(s):
            c = s[i]
            i += 1
            if c == 0:
                break
            if (nsis3 and c in (1, 2, 3, 4)) or (not nsis3 and c >= 252):
                b0, b1 = s[i], s[i + 1]
                i += 2
                n = ((b1 & 0x7F) << 7) | (b0 & 0x7F)
                kind = c if nsis3 else {252: 4, 253: 3, 254: 2, 255: 1}[c]
                if kind == 3:
                    out.append("\x00VAR%d\x00" % n)
                elif kind == 2:
                    out.append("\x00SHELL%d\x00" % b0)
                elif kind == 4:
                    out.append(chr(b0))
                else:
                    out.append("\x00LANG%d\x00" % n)
            else:
                out.append(chr(c))
        return "".join(out)

    def entries(self):
        off, num = self.blocks[2]
        # 7 ints in classic NSIS; 9 in the big-installer variant (Unity 2022+),
        # whose file data offsets are 64-bit
        self.entry_ints = (self.blocks[3][0] - off) // num // 4 if num else 7
        fmt = "<%dI" % self.entry_ints
        for k in range(num):
            yield struct.unpack_from(fmt, self.header, off + 4 * self.entry_ints * k)

    def resolve_path(self, s, outdir):
        parts = s.split("\x00")
        res = []
        for i, p in enumerate(parts):
            if i % 2 == 0:
                res.append(p)
            elif p.startswith("VAR"):
                n = int(p[3:])
                if n == 22:
                    res.append(outdir)
                elif n in (21, 31) or n not in VAR_NAMES:
                    res.append("")  # install dir, or a user variable holding one
                else:
                    res.append("$" + VAR_NAMES.get(n, p))
            else:
                res.append("$" + p)
        return "".join(res)

    def files(self):
        outdir = ""
        for e in self.entries():
            which = e[0]
            if which == EW_CREATEDIR and e[2]:
                outdir = self.resolve_path(self.string(e[1]), outdir)
            elif which == EW_EXTRACTFILE:
                name = self.resolve_path(self.string(e[2]), outdir)
                if not os.path.isabs(name) and not name.startswith("\\"):
                    name = outdir + "\\" + name if outdir and not name.startswith(outdir) else name
                yield name, (e[3] | (e[4] << 32)) if self.entry_ints >= 9 else e[3]

    def data(self, offset):
        p = self.data_start + offset
        size = struct.unpack_from("<I", self.d, p)[0]
        compressed = bool(size & 0x80000000)
        size &= 0x7FFFFFFF
        blob = self.d[p + 4:p + 4 + size]
        return decompress(blob, self.method) if compressed else blob


def safe_join(root, rel):
    rel = rel.replace("\\", "/").lstrip("/")
    parts = [x for x in rel.split("/") if x not in ("", ".")]
    if any(x == ".." for x in parts) or any(":" in x for x in parts):
        raise ValueError("unsafe path: " + rel)
    return os.path.join(root, *parts)


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    ap = argparse.ArgumentParser()
    ap.add_argument("installer")
    ap.add_argument("out")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--only", nargs="*", default=[], help="extract paths containing any of these substrings")
    a = ap.parse_args()
    inst = Installer(a.installer)
    print("method=%s unicode=%s entries=%d" % (inst.method, inst.unicode, inst.blocks[2][1]))
    seen = {}
    n = total = 0
    for name, off in inst.files():
        if a.only and not any(s.lower() in name.lower() for s in a.only):
            continue
        if a.list:
            print(name)
            continue
        if name in seen:
            continue
        seen[name] = off
        target = safe_join(a.out, name)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        blob = inst.data(off)
        with open(target, "wb") as f:
            f.write(blob)
        n += 1
        total += len(blob)
    if not a.list:
        print("extracted %d files, %.1f MB" % (n, total / 1e6))


if __name__ == "__main__":
    main()
