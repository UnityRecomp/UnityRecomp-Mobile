"""Whole-image mnemonic histogram over .pdata ranges (linear sweep, parallel).

Used to prioritise lifter coverage. Linear sweep can misread inline jump tables,
so the authoritative coverage comes from pipeline.py (recursive traversal).
"""
from __future__ import annotations
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import json
import os
import sys

from . import ROOT
from . import pe as pemod

_IMG = None


def _init(path):
    global _IMG
    _IMG = pemod.load(path, want_hash=False)


def _work(ranges):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    img = _IMG.image
    mn, by_sec = Counter(), Counter()
    for b, e, sec in ranges:
        for (_, _, m, _) in md.disasm_lite(bytes(img[b:e]), b):
            mn[m] += 1
            by_sec[sec] += 1
    return mn, by_sec


def run(path, out):
    img = pemod.load(path, want_hash=False)
    ranges = []
    for f in img.pdata:
        s = img.section_of(f.begin)
        ranges.append((f.begin, f.end, s.name if s else "?"))
    chunks = [ranges[i::48] for i in range(48)]
    total, secs = Counter(), Counter()
    with ProcessPoolExecutor(max_workers=os.cpu_count(), initializer=_init, initargs=(str(path),)) as ex:
        for mn, bs in ex.map(_work, chunks):
            total.update(mn)
            secs.update(bs)
    data = {"instructions": sum(total.values()), "by_section": dict(secs),
            "mnemonics": dict(total.most_common())}
    out.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return data


if __name__ == "__main__":
    p = ROOT / "work/among-us-3d/steam-copy/GameAssembly.dll"
    o = ROOT / "reports/among-us-3d/recomp"
    o.mkdir(parents=True, exist_ok=True)
    d = run(p, o / "mnemonic_histogram.json")
    print(d["instructions"], d["by_section"], len(d["mnemonics"]))
