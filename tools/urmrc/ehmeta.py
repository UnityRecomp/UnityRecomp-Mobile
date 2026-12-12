"""Exception-handling metadata of a PE64 image: the continuation points the runtime may resume at.

Two sources, both read from the image's own tables (nothing guessed):
  * MSVC __CxxFrameHandler4 FuncInfo4 (UNWIND_INFO handler data = RVA of FuncInfo4):
    TryBlockMap4 -> HandlerMap4 -> HandlerType4.continuationAddress[1..2]
    (compressed offset from the function start, or an RVA when contIsRVA).
  * __C_specific_handler scope tables: SCOPE_TABLE entries whose JumpTarget is a __except block.
Each language handler is classified by parsing every function that uses it: a handler is FH4 (or C_specific)
only if *all* of its users parse consistently with every target inside the owning function.
"""
from __future__ import annotations
import struct
from collections import defaultdict

UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, UNW_FLAG_CHAININFO = 1, 2, 4


def _handler(img, rf):
    ui = rf.unwind
    b = img.image
    flags = b[ui] >> 3
    if flags & UNW_FLAG_CHAININFO or not flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER):
        return None
    h = ui + 4 + 2 * ((b[ui + 2] + 1) & ~1)
    return struct.unpack_from("<I", b, h)[0], h + 4


class _R:
    def __init__(self, b, p):
        self.b, self.p = b, p

    def u8(self):
        v = self.b[self.p]; self.p += 1; return v

    def i32(self):
        v = struct.unpack_from("<i", self.b, self.p)[0]; self.p += 4; return v

    def cu(self):  # FH4 compressed unsigned (ReadUnsigned)
        lb = self.b[self.p] & 0x0F
        n = 1 if not lb & 1 else 2 if not lb & 2 else 3 if not lb & 4 else 4 if not lb & 8 else 5
        if n == 5:
            v = struct.unpack_from("<I", self.b, self.p + 1)[0]
        else:
            v = int.from_bytes(self.b[self.p:self.p + n], "little") >> n
        self.p += n
        return v


def fh4_continuations(img, func_begin, fi_rva):
    """Continuation RVAs named by a FuncInfo4; raises on malformed data."""
    r = _R(img.image, fi_rva)
    hdr = r.u8()
    if hdr & 0x80:
        raise ValueError("reserved FuncInfo4 header bit")
    if hdr & 0x04:
        r.cu()                      # bbtFlags
    if hdr & 0x08:
        r.i32()                     # dispUnwindMap
    if not hdr & 0x10:
        return []                   # no try blocks -> no catch continuations
    tbm = r.i32()
    out = []
    t = _R(img.image, tbm)
    for _ in range(t.cu()):
        t.cu(); t.cu(); t.cu()      # tryLow, tryHigh, catchHigh
        h = _R(img.image, t.i32())
        nh = h.cu()
        if not 0 < nh < 256:
            raise ValueError("handler count")
        for _ in range(nh):
            hh = h.u8()
            if hh & 0xC0:
                raise ValueError("reserved HandlerType4 bits")
            if hh & 1: h.cu()       # adjectives
            if hh & 2: h.i32()      # dispType
            if hh & 4: h.cu()       # dispCatchObj
            h.i32()                 # dispOfHandler (catch funclet)
            for _ in range((hh >> 4) & 3):
                out.append(h.i32() if hh & 8 else func_begin + h.cu())
    return out


def cspec_targets(img, table_rva):
    b = img.image
    n = struct.unpack_from("<I", b, table_rva)[0]
    if not 0 < n < 4096:
        raise ValueError("scope count")
    out = []
    for i in range(n):
        beg, end, handler, jump = struct.unpack_from("<IIII", b, table_rva + 4 + 16 * i)
        if not beg < end:
            raise ValueError("scope range")
        if jump:
            out.append((beg, end, jump))
    return out


def continuations(img):
    """{pdata begin: [continuation RVAs]} plus a classification report."""
    users = defaultdict(list)
    for rf in img.pdata:
        h = _handler(img, rf)
        if h:
            users[h[0]].append((rf, h[1]))
    out = defaultdict(set)
    report = {}
    for handler, lst in users.items():
        for kind in ("fh4", "c_specific"):
            found, ok = [], True
            for rf, data in lst:
                try:
                    if kind == "fh4":
                        conts = fh4_continuations(img, rf.begin, struct.unpack_from("<I", img.image, data)[0])
                    else:
                        sc = cspec_targets(img, data)
                        if any(not (rf.begin <= bg and en <= rf.end + 0x100000) for bg, en, _ in sc):
                            raise ValueError("scope outside function")
                        conts = [j for _, _, j in sc]
                except (ValueError, struct.error, IndexError):
                    ok = False
                    break
                if any(not rf.begin <= c < rf.end for c in conts):
                    ok = False
                    break
                found.append((rf.begin, conts))
            if ok:
                for beg, conts in found:
                    out[beg].update(conts)
                report[hex(handler)] = {"kind": kind, "functions": len(lst),
                                        "continuations": sum(len(c) for _, c in found)}
                break
        else:
            report[hex(handler)] = {"kind": "other", "functions": len(lst)}
    return {k: sorted(v) for k, v in out.items() if v}, report
