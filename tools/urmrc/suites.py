"""Regression suites for the unified recompiler.

fixtures   own fixture DLLs from V1..V5 (exports), translated by the unified pipeline
v4batch    the 203 GameAssembly functions validated in V4 (report.json)
v6sse      the 8 GameAssembly SSE functions from V6
v7object   the 96 GameAssembly object-field functions from V7
ga_sample  a deterministic random sample of fully lifted GameAssembly functions
           (closure without imports/TLS/CPUID), from both .text and il2cpp sections
"""
from __future__ import annotations
import json
import random
from pathlib import Path

from . import ROOT
from . import pe as pemod
from . import pipeline
from .difftest import run_suite

GA = ROOT / "work/among-us-3d/steam-copy/GameAssembly.dll"
FIXTURES = {
    "v1_oracle": ROOT / "work/native-sample/oracle.dll",
    "v2_call": ROOT / "work/call-probe/oracle_call.dll",
    "v3_memory": ROOT / "work/memory-probe/fixture.dll",
    "v4_combined": ROOT / "work/combined-probe/combined.dll",
    "v5_sse": ROOT / "work/sse-probe/sse.dll",
    "v8_fpedge": ROOT / "work/fpedge-probe/fpedge.dll",   # V14.1, built by fpedge_fixture.build()
}
# Fixture exports that deliberately test non-ABI behaviour. The unified lifter
# stops loudly on them (urm::unsupported) instead of producing a wrong result.
NON_ABI = {"v2_call": {"call_flags": "consumes callee flags after CALL (flags are volatile in Win64)"},
           "v8_fpedge": {f: "approximate reciprocal (vendor-specific bits): rejected by the lifter as unsupported"
                         for f in ("fe_rcpss", "fe_rsqrtss", "fe_rcpps", "fe_rsqrtps")}}
REPORTED = {
    "v3leaf": ROOT / "work/game-leaf-probe/report.json",
    "v4batch": ROOT / "work/game-batch-probe/report.json",
    "v6sse": ROOT / "work/game-sse-probe/report.json",
    "v7object": ROOT / "work/game-object-probe/report.json",
}


def _reported(path):
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    return [int(f["rva"], 16) for f in d.get("functions", [])]


def _deterministic_sample(an, img, n, seed=20261205):
    metas = an["metas"]
    bad_cache = {}

    def clean(r, depth=0, seen=None):
        if r in bad_cache:
            return bad_cache[r]
        seen = seen if seen is not None else set()
        if r in seen:
            return True
        seen.add(r)
        m = metas.get(r)
        ok = bool(m and m["n"] and not m["unsupported"] and not m["imports"] and not m["problems"])
        if ok:
            mn = m.get("mn", {})
            if any(k in mn for k in ("cpuid", "rdtsc", "xgetbv", "int3", "ud2", "int")):
                ok = False
        if ok and depth < 12:
            for t in m["calls"] + m["tails"]:
                if not clean(t, depth + 1, seen):
                    ok = False
                    break
        bad_cache[r] = ok
        return ok
    pool = sorted(r for r, m in metas.items() if m["n"] >= 4 and an["entries"].get(r) in ("pdata", "pointer", "export"))
    rng = random.Random(seed)
    rng.shuffle(pool)
    out = []
    cache_dir = Path(an["work"]) / f"cache-{an['lifter']}"
    import pickle
    groups = {}
    for r in pool:
        if len(out) >= n:
            break
        if not clean(r):
            continue
        g = r >> pipeline.GROUP_SHIFT
        if g not in groups:
            groups[g] = pickle.loads((cache_dir / f"g{g:05x}.pkl").read_bytes())
        code = groups[g][r][0]
        if "c->gs+(0x58)" in code or "c->gs+(0x30)" in code:  # TLS / TEB-dependent
            continue
        if len(pipeline.closure(metas, [r])) > 40:
            continue
        out.append(r)
    return sorted(out)


def run(names, device=True, sample=600, log=print):
    results = []
    want = set(names)
    expand = {"all": {"fixtures", "reported", "ga_sample"}, "fixtures": set(FIXTURES), "reported": set(REPORTED)}
    for k, v in expand.items():
        if k in want:
            want |= v
    for name, dll in FIXTURES.items():
        if name in want:
            if name == "v8_fpedge" and not dll.exists():
                from .fpedge_fixture import build
                build(log=log)
            img = pemod.load(dll, want_hash=False)
            skip = NON_ABI.get(name, {})
            fns = sorted({v for k, v in img.exports.items() if k not in skip})
            log(f"[difftest] {name}: {len(fns)} exports")
            res = run_suite(name, dll, fns, device=device, log=log)
            if skip:
                res["excluded_non_abi"] = skip
            results.append(res)
    an = None
    for name, rep in REPORTED.items():
        if name in want and rep.exists():
            an = an or pipeline.load_analysis()
            fns = _reported(rep)
            log(f"[difftest] {name}: {len(fns)} functions")
            results.append(run_suite(name, GA, fns, an=an, device=device, log=log))
    if "ga_sample" in want:
        an = an or pipeline.load_analysis()
        img = pemod.load(GA, want_hash=False)
        fns = _deterministic_sample(an, img, sample)
        log(f"[difftest] ga_sample: {len(fns)} functions")
        results.append(run_suite("ga_sample", GA, fns, an=an, device=device, log=log))
    return results
