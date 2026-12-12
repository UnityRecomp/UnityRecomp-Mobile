"""PE32+ (AMD64) image model used by every stage of the recompiler.

Parses only what the recompiler needs, directly from bytes (fast for an 82 MB
GameAssembly.dll): sections, base relocations, imports/IAT, exports, .pdata
with unwind info (including chained fragments and language handlers) and TLS.
"""
from __future__ import annotations
from array import array
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
import hashlib
import struct

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000
UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, UNW_FLAG_CHAININFO = 1, 2, 4


@dataclass
class Section:
    name: str
    rva: int
    vsize: int
    raw_ptr: int
    raw_size: int
    flags: int

    @property
    def end(self):
        return self.rva + max(self.vsize, self.raw_size)

    @property
    def executable(self):
        return bool(self.flags & IMAGE_SCN_MEM_EXECUTE)

    @property
    def writable(self):
        return bool(self.flags & IMAGE_SCN_MEM_WRITE)


@dataclass
class RuntimeFunction:
    begin: int
    end: int
    unwind: int
    flags: int = 0
    prolog: int = 0
    frame_reg: int = 0
    frame_off: int = 0
    codes: bytes = b""
    handler: int = 0          # language handler RVA (EHANDLER/UHANDLER)
    handler_data: int = 0     # RVA of handler-specific data
    chained_to: int = 0       # begin RVA of the primary function for chained fragments


@dataclass
class PEImage:
    path: Path
    image_base: int
    size_of_image: int
    entry: int
    sections: list[Section]
    image: bytearray                 # memory-mapped image (SizeOfImage bytes)
    relocs: array                    # sorted DIR64 relocation RVAs
    iat: dict[int, tuple[str, str]]  # IAT slot RVA -> (dll, symbol)
    exports: dict[str, int]          # name -> RVA (non-forwarded)
    pdata: list[RuntimeFunction]
    tls: dict = field(default_factory=dict)
    sha256: str = ""

    # ---- queries -------------------------------------------------------
    def section_of(self, rva: int) -> Section | None:
        for s in self.sections:
            if s.rva <= rva < s.end:
                return s
        return None

    def is_code(self, rva: int) -> bool:
        s = self.section_of(rva)
        return s is not None and s.executable and rva < s.rva + s.raw_size

    def u8(self, rva):
        return self.image[rva]

    def u32(self, rva):
        return struct.unpack_from("<I", self.image, rva)[0]

    def i32(self, rva):
        return struct.unpack_from("<i", self.image, rva)[0]

    def u64(self, rva):
        return struct.unpack_from("<Q", self.image, rva)[0]

    def ptr_rva(self, rva):
        """Value of a relocated 64-bit pointer slot, as RVA (or None)."""
        v = self.u64(rva) - self.image_base
        return v if 0 <= v < self.size_of_image else None

    def has_reloc(self, rva: int) -> bool:
        i = bisect_right(self.relocs, rva) - 1
        return i >= 0 and self.relocs[i] == rva

    def cstring(self, rva, limit=512):
        end = self.image.find(b"\0", rva, rva + limit)
        return bytes(self.image[rva:end if end >= 0 else rva + limit])

    def pdata_index(self) -> tuple[list[int], list[RuntimeFunction]]:
        ordered = sorted(self.pdata, key=lambda f: f.begin)
        return [f.begin for f in ordered], ordered


def _cstr(buf, off):
    end = buf.index(b"\0", off)
    return buf[off:end].decode("ascii", "replace")


def load(path: str | Path, want_hash: bool = True) -> PEImage:
    path = Path(path)
    raw = path.read_bytes()
    if raw[:2] != b"MZ":
        raise ValueError(f"{path}: not a PE file")
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if raw[pe_off:pe_off + 4] != b"PE\0\0":
        raise ValueError(f"{path}: bad PE signature")
    machine, nsec, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
    if machine != 0x8664:
        raise ValueError(f"{path}: machine {machine:#x} is not AMD64")
    opt = pe_off + 24
    if struct.unpack_from("<H", raw, opt)[0] != 0x20B:
        raise ValueError(f"{path}: not PE32+")
    entry = struct.unpack_from("<I", raw, opt + 16)[0]
    image_base = struct.unpack_from("<Q", raw, opt + 24)[0]
    size_of_image, size_of_headers = struct.unpack_from("<II", raw, opt + 56)
    ndirs = struct.unpack_from("<I", raw, opt + 108)[0]
    dirs = [struct.unpack_from("<II", raw, opt + 112 + 8 * i) for i in range(min(ndirs, 16))]
    sections = []
    so = opt + opt_size
    for i in range(nsec):
        name, vsize, rva, raw_size, raw_ptr = struct.unpack_from("<8sIIII", raw, so + 40 * i)
        flags = struct.unpack_from("<I", raw, so + 40 * i + 36)[0]
        sections.append(Section(name.rstrip(b"\0").decode("ascii", "replace"), rva, vsize, raw_ptr, raw_size, flags))
    image = bytearray(size_of_image)
    image[:size_of_headers] = raw[:size_of_headers]
    for s in sections:
        n = min(s.raw_size, s.vsize if s.vsize else s.raw_size)
        image[s.rva:s.rva + n] = raw[s.raw_ptr:s.raw_ptr + n]

    def d(i):
        return dirs[i] if i < len(dirs) else (0, 0)

    # Exports
    exports = {}
    erva, esz = d(0)
    if erva:
        (_, _, _, _, _, _, nfun, nnames, afun, anames, aords) = struct.unpack_from("<IIHHIIIIIII", image, erva)
        funcs = struct.unpack_from(f"<{nfun}I", image, afun)
        for k in range(nnames):
            nrva = struct.unpack_from("<I", image, anames + 4 * k)[0]
            ordi = struct.unpack_from("<H", image, aords + 2 * k)[0]
            frva = funcs[ordi]
            if erva <= frva < erva + esz:
                continue  # forwarder
            exports[_cstr(image, nrva)] = frva
    # Imports
    iat = {}
    irva, _ = d(1)
    if irva:
        k = 0
        while True:
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", image, irva + 20 * k)
            if not (oft or name_rva or ft):
                break
            dll = _cstr(image, name_rva)
            src = oft or ft
            j = 0
            while True:
                thunk = struct.unpack_from("<Q", image, src + 8 * j)[0]
                if not thunk:
                    break
                sym = f"#{thunk & 0xFFFF}" if thunk >> 63 else _cstr(image, (thunk & 0x7FFFFFFF) + 2)
                iat[ft + 8 * j] = (dll, sym)
                j += 1
            k += 1
    # Base relocations
    relocs = array("I")
    rrva, rsz = d(5)
    p = rrva
    while p < rrva + rsz:
        page, block = struct.unpack_from("<II", image, p)
        if block < 8:
            break
        for (e,) in struct.iter_unpack("<H", image[p + 8:p + block]):
            t, off = e >> 12, e & 0xFFF
            if t == 10:
                relocs.append(page + off)
            elif t != 0:
                raise ValueError(f"unsupported relocation type {t} at {page + off:#x}")
        p += block
    relocs = array("I", sorted(relocs))
    # Exception directory (.pdata)
    pdata = []
    xrva, xsz = d(3)
    for k in range(xsz // 12):
        b, e, u = struct.unpack_from("<III", image, xrva + 12 * k)
        if not b:
            continue
        rf = RuntimeFunction(b, e, u)
        _parse_unwind(image, rf)
        pdata.append(rf)
    # TLS
    tls = {}
    trva, _ = d(9)
    if trva:
        start, end, index, callbacks, zero_fill, ch = struct.unpack_from("<QQQQII", image, trva)
        cbs = []
        if callbacks:
            q = callbacks - image_base
            while True:
                v = struct.unpack_from("<Q", image, q)[0]
                if not v:
                    break
                cbs.append(v - image_base)
                q += 8
        tls = {"start": start - image_base, "end": end - image_base, "index": index - image_base,
               "callbacks": cbs, "zero_fill": zero_fill, "characteristics": ch}
    sha = hashlib.sha256(raw).hexdigest() if want_hash else ""
    return PEImage(path, image_base, size_of_image, entry, sections, image, relocs, iat, exports, pdata, tls, sha)


def _parse_unwind(image, rf: RuntimeFunction):
    u = rf.unwind
    if u & 1:  # some linkers point to a chained RUNTIME_FUNCTION directly (odd RVA)
        b, e, uu = struct.unpack_from("<III", image, u & ~1)
        rf.chained_to = b
        return
    vf, prolog, count, fr = struct.unpack_from("<BBBB", image, u)
    rf.flags = vf >> 3
    rf.prolog = prolog
    rf.frame_reg = fr & 15
    rf.frame_off = (fr >> 4) * 16
    rf.codes = bytes(image[u + 4:u + 4 + 2 * count])
    tail = u + 4 + 2 * ((count + 1) & ~1)
    if rf.flags & UNW_FLAG_CHAININFO:
        b, e, uu = struct.unpack_from("<III", image, tail)
        rf.chained_to = b
    elif rf.flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER):
        rf.handler = struct.unpack_from("<I", image, tail)[0]
        rf.handler_data = tail + 4


def primary_of(pdata_by_begin: dict[int, RuntimeFunction], rf: RuntimeFunction) -> int:
    """Follow chained unwind info to the primary function's begin RVA."""
    seen = set()
    while rf.chained_to and rf.chained_to not in seen:
        seen.add(rf.chained_to)
        nxt = pdata_by_begin.get(rf.chained_to)
        if nxt is None:
            return rf.chained_to
        rf = nxt
    return rf.begin
