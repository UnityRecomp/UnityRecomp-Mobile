"""V14.1 fixture: SSE floating point special values (NaN/SNaN payloads, +-0, +-Inf, denormals, extremes,
out-of-range conversions) for the differential suites.

Each export walks every (i, j) pair of a 16-entry special-value table (unary ops: every i), runs ONE
instruction form on it and folds the raw result bits (plus flags for compares) into a 64-bit FNV-style hash
returned in RAX; XMM0 keeps the last result. The hash makes 256 operand pairs per instruction visible to the
normal difftest comparison (Windows native x86-64 vs the recompiled code on the phone) regardless of the
vector inputs. RCX seeds the hash, so the 8 vectors still differ.

Build: ml64 + link (MSVC), written to work/fpedge-probe/fpedge.dll.
"""
from __future__ import annotations
import struct
from pathlib import Path

from . import ROOT

WORK = ROOT / "work/fpedge-probe"
DLL = WORK / "fpedge.dll"

F32 = [0x00000000, 0x80000000, 0x3F800000, 0xBFC00000, 0x7F800000, 0xFF800000, 0x7FC00000, 0xFFC12345,
       0x7F800001, 0xFFA00ABC, 0x00000001, 0x807FFFFF, 0x7F7FFFFF, 0x4F000000, 0xCF000001, 0x40600000]
F64 = [0x0000000000000000, 0x8000000000000000, 0x3FF0000000000000, 0xBFF8000000000000,
       0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000000, 0xFFF8000012345678,
       0x7FF0000000000001, 0xFFF4000000000ABC, 0x0000000000000001, 0x800FFFFFFFFFFFFF,
       0x7FEFFFFFFFFFFFFF, 0x43E0000000000000, 0xC1E0000000200000, 0x41DFFFFFFFC00000]
I64 = [0, 1, 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0x0000000001000001,
       0x0020000000000001, 0x000000007FFFFFFF, 0xFFFFFFFF80000000, 0x00000000FFFFFFFF, 0x123456789ABCDEF1,
       0xFFFFFFFFFF000001, 0x4000000000000001, 0x00000000000003FF, 0x8000000000000001, 0x7FFFFFFFFFFFFC00]

# name -> (kind, body). Registers: r11 = table base, r8 = i, r9 = j, rdx = hash prime, r10 = result bits.
# kinds: "ss"/"sd" binary scalar (xmm0 = T[i], xmm1 = T[j]); "ssm"/"sdm" binary with memory operand;
# "uss"/"usd" unary; "ps"/"pd" packed binary (4/2 consecutive entries from i and j); "ups"/"upd" packed unary;
# "i64" integer source.
OPS = {
    "fe_addss": ("ss", "addss xmm0, xmm1"), "fe_subss": ("ss", "subss xmm0, xmm1"),
    "fe_mulss": ("ss", "mulss xmm0, xmm1"), "fe_divss": ("ss", "divss xmm0, xmm1"),
    "fe_minss": ("ss", "minss xmm0, xmm1"), "fe_maxss": ("ss", "maxss xmm0, xmm1"),
    "fe_addss_mem": ("ssm", "addss xmm0, dword ptr [r11+r9*4]"),
    "fe_divss_mem": ("ssm", "divss xmm0, dword ptr [r11+r9*4]"),
    "fe_addsd": ("sd", "addsd xmm0, xmm1"), "fe_subsd": ("sd", "subsd xmm0, xmm1"),
    "fe_mulsd": ("sd", "mulsd xmm0, xmm1"), "fe_divsd": ("sd", "divsd xmm0, xmm1"),
    "fe_minsd": ("sd", "minsd xmm0, xmm1"), "fe_maxsd": ("sd", "maxsd xmm0, xmm1"),
    "fe_mulsd_mem": ("sdm", "mulsd xmm0, qword ptr [r11+r9*8]"),
    "fe_sqrtss": ("uss", "sqrtss xmm0, xmm1"), "fe_sqrtsd": ("usd", "sqrtsd xmm0, xmm1"),
    "fe_rcpss": ("uss", "rcpss xmm0, xmm1"), "fe_rsqrtss": ("uss", "rsqrtss xmm0, xmm1"),
    "fe_cvtss2sd": ("uss", "cvtss2sd xmm0, xmm1"), "fe_cvtsd2ss": ("usd", "cvtsd2ss xmm0, xmm1"),
    "fe_cvttss2si": ("uss", "cvttss2si r10d, xmm1"), "fe_cvtss2si": ("uss", "cvtss2si r10d, xmm1"),
    "fe_cvttss2si64": ("uss", "cvttss2si r10, xmm1"), "fe_cvttsd2si": ("usd", "cvttsd2si r10d, xmm1"),
    "fe_cvtsd2si": ("usd", "cvtsd2si r10d, xmm1"), "fe_cvttsd2si64": ("usd", "cvttsd2si r10, xmm1"),
    "fe_cvtsd2si64": ("usd", "cvtsd2si r10, xmm1"),
    "fe_roundss_near": ("uss", "roundss xmm0, xmm1, 8"), "fe_roundss_floor": ("uss", "roundss xmm0, xmm1, 9"),
    "fe_roundss_ceil": ("uss", "roundss xmm0, xmm1, 10"), "fe_roundss_trunc": ("uss", "roundss xmm0, xmm1, 11"),
    "fe_roundsd_near": ("usd", "roundsd xmm0, xmm1, 8"), "fe_roundsd_floor": ("usd", "roundsd xmm0, xmm1, 9"),
    "fe_ucomiss": ("cmpss", "ucomiss xmm0, xmm1"), "fe_comiss": ("cmpss", "comiss xmm0, xmm1"),
    "fe_ucomisd": ("cmpsd", "ucomisd xmm0, xmm1"),
    "fe_addps": ("ps", "addps xmm0, xmm1"), "fe_mulps": ("ps", "mulps xmm0, xmm1"),
    "fe_divps": ("ps", "divps xmm0, xmm1"), "fe_minps": ("ps", "minps xmm0, xmm1"),
    "fe_maxps": ("ps", "maxps xmm0, xmm1"), "fe_addpd": ("pd", "addpd xmm0, xmm1"),
    "fe_minpd": ("pd", "minpd xmm0, xmm1"),
    "fe_sqrtps": ("ups", "sqrtps xmm0, xmm1"), "fe_rcpps": ("ups", "rcpps xmm0, xmm1"),
    "fe_rsqrtps": ("ups", "rsqrtps xmm0, xmm1"), "fe_cvttps2dq": ("ups", "cvttps2dq xmm0, xmm1"),
    "fe_cvtps2dq": ("ups", "cvtps2dq xmm0, xmm1"), "fe_cvtps2pd": ("ups", "cvtps2pd xmm0, xmm1"),
    "fe_cvtpd2ps": ("upd", "cvtpd2ps xmm0, xmm1"), "fe_cvttpd2dq": ("upd", "cvttpd2dq xmm0, xmm1"),
    "fe_cvtsi2ss64": ("i64", "cvtsi2ss xmm0, r10"), "fe_cvtsi2sd64": ("i64", "cvtsi2sd xmm0, r10"),
    "fe_cvtsi2ss32": ("i64", "cvtsi2ss xmm0, r10d"),
}


def _table(name, values, fmt):
    # Padded with the first entries so packed loads at i = 13..15 stay inside the table.
    pad = values + values[:3]
    width = "dd" if fmt == 4 else "dq"
    return [f"{name} LABEL BYTE"] + [f"    {width} 0{v:0{fmt * 2}X}h" for v in pad]


def _function(name, kind, body):
    scalar_double = kind in ("sd", "sdm", "usd", "cmpsd", "pd", "upd")
    table = "tbl_i64" if kind == "i64" else ("tbl_f64" if scalar_double else "tbl_f32")
    size = 8 if (scalar_double or kind == "i64") else 4
    binary = kind in ("ss", "ssm", "sd", "sdm", "cmpss", "cmpsd", "ps", "pd")
    mov = {4: "movss", 8: "movsd"}[size]
    lines = [f"{name} PROC", "    mov rax, rcx", "    mov rdx, 0100000001B3h", f"    lea r11, {table}",
             "    xor r8d, r8d", f"{name}_i:"]
    if binary:
        lines += ["    xor r9d, r9d", f"{name}_j:"]
    if kind in ("ps", "pd", "ups", "upd"):
        if binary:
            lines += [f"    movups xmm0, xmmword ptr [r11+r8*{size}]", f"    movups xmm1, xmmword ptr [r11+r9*{size}]"]
        else:
            lines += [f"    movups xmm1, xmmword ptr [r11+r8*{size}]", "    xorps xmm0, xmm0"]
    elif kind == "i64":
        lines += ["    mov r10, qword ptr [r11+r8*8]", "    xorps xmm0, xmm0"]
    else:
        lines += [f"    {mov} xmm0, {'dword' if size == 4 else 'qword'} ptr [r11+r8*{size}]"]
        if binary:
            lines += [f"    {mov} xmm1, {'dword' if size == 4 else 'qword'} ptr [r11+r9*{size}]"]
        else:
            lines += [f"    {mov} xmm1, {'dword' if size == 4 else 'qword'} ptr [r11+r8*{size}]",
                      "    xorps xmm0, xmm0"]
    lines.append(f"    {body}")
    if kind in ("cmpss", "cmpsd"):
        # Capture ZF/PF/CF before any flag-writing instruction: ZF -> bit 0, PF -> bit 1, CF -> bit 9.
        lines += ["    setz r10b", "    setp cl", "    setc ch", "    movzx r10d, r10b", "    movzx ecx, cx",
                  "    shl ecx, 1", "    or r10d, ecx"]
    elif "r10" in body.split(",")[0]:
        pass  # integer result already in r10
    else:
        lines += ["    movq r10, xmm0", "    xor rax, r10", "    imul rax, rdx", "    pextrq r10, xmm0, 1"]
    lines += ["    xor rax, r10", "    imul rax, rdx"]
    if binary:
        lines += ["    inc r9d", "    cmp r9d, 16", f"    jb {name}_j"]
    lines += ["    inc r8d", "    cmp r8d, 16", f"    jb {name}_i", "    ret", f"{name} ENDP", ""]
    return lines


def source():
    out = [".data"] + _table("tbl_f32", F32, 4) + _table("tbl_f64", F64, 8) + _table("tbl_i64", I64, 8)
    out += ["", ".code"]
    for name, (kind, body) in OPS.items():
        out += _function(name, kind, body)
    out.append("END")
    return "\n".join(out) + "\n"


def build(log=print):
    from .difftest import msvc
    WORK.mkdir(parents=True, exist_ok=True)
    (WORK / "fpedge.asm").write_text(source(), encoding="ascii")
    (WORK / "fpedge.def").write_text("LIBRARY fpedge\nEXPORTS\n" + "".join(f"{n}\n" for n in OPS), encoding="ascii")
    msvc(WORK, ["ml64 /nologo /c /Fofpedge.obj fpedge.asm",
                "link /nologo /dll /noentry /machine:x64 /incremental:no /opt:noicf /out:fpedge.dll "
                "/def:fpedge.def fpedge.obj"])
    log(f"[fpedge] {DLL} ({len(OPS)} exports)")
    return DLL
