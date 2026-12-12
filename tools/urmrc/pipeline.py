"""Whole-image recompilation pipeline.

  analyze   discover every function (pdata, exports, TLS, entry, relocated code
            pointers, CALL/LEA targets; fixpoint), decode + lift in parallel,
            cache the C++ per function group, record per-function metadata.
  coverage  aggregate opcode/function coverage, problems, closure from roots.
  emit      write translation units (one per 64 KiB of guest code), dispatch
            table, import bridge defaults and a ninja file for the NDK.

Lifted code does not depend on which functions end up in a build (direct calls
always name F_<rva>; functions missing from a build get a fail-loud stub), so
the cache is keyed only by the lifter version.
"""
from __future__ import annotations
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import hashlib
import json
import os
import pickle
import time

from . import ROOT
from . import pe as pemod

WORK = ROOT / "work" / "recomp"
GROUP_SHIFT = 16
_HERE = Path(__file__).resolve().parent


# Conditional branches with an MPX "bnd" prefix (a no-op; MSVC's __chkstk) are branches too. Set here and not in
# decode.py, whose hash is the cache key of every analysis: code without them, all that is cached, is not affected.
from . import decode as _decode
_decode.JCC |= {"bnd " + m for m in tuple(_decode.JCC)}


def lifter_version():
    h = hashlib.sha1()
    for f in ("decode.py", "lift.py"):
        h.update((_HERE / f).read_bytes())
    return h.hexdigest()[:12]


# ---------------------------------------------------------------------------- workers
_W = {}


def _winit(path, entries, version, comments, work=None, resume=None):
    from .decode import Decoder
    from .lift import TranslationContext
    img = pemod.load(path, want_hash=False)
    _W["img"] = img
    _W["dec"] = Decoder(img, set(entries))
    _W["dec"].resume = resume or {}
    _W["resume"] = resume or {}
    _W["ctx"] = TranslationContext(img, set(entries), comments=comments)
    _W["cache"] = Path(work or WORK) / f"cache-{version}"


def _wgroup(args):
    """Decode + lift every entry in one group; write the group cache file."""
    gid, rvas = args
    from .lift import lift_function
    img, dec, ctx = _W["img"], _W["dec"], _W["ctx"]
    cache = _W["cache"] / f"g{gid:05x}.pkl"
    store = {}
    if cache.exists():
        try:
            store = pickle.loads(cache.read_bytes())
        except Exception:
            store = {}
    metas = {}
    dirty = False
    for rva in rvas:
        want_resume = sorted(_W.get("resume", {}).get(rva, ()))
        if rva in store and store[rva][1].get("resume", []) == want_resume:
            metas[rva] = store[rva][1]
            continue
        fn = dec.decode(rva)
        meta = {"n": len(fn.insns), "bytes": fn.size, "calls": sorted(fn.calls), "tails": sorted(fn.tails),
                "imports": sorted(fn.import_refs), "dyn": len(fn.dyn_jumps), "jt": len(fn.jumptables),
                "problems": fn.problems[:8], "unsupported": [], "coderefs": [], "resume": sorted(fn.resume)}
        code = ""
        if fn.insns:
            try:
                code, uns = lift_function(ctx, fn)
                meta["unsupported"] = [(a, m, e) for a, m, e in uns]
            except Exception as e:  # lifter bug: keep going, record it
                meta["problems"].append(f"lifter exception: {type(e).__name__}: {e}")
                code = ""
            meta["mn"] = Counter(i.mnemonic for i in fn.insns.values())
            meta["coderefs"] = _coderefs(img, fn, dec)
        store[rva] = (code, meta)
        metas[rva] = meta
        dirty = True
    if dirty:
        cache.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache.with_suffix(".tmp")
        tmp.write_bytes(pickle.dumps(store, protocol=pickle.HIGHEST_PROTOCOL))
        os.replace(tmp, cache)
    return gid, metas


def _coderefs(img, fn, dec):
    """RIP-relative LEA targets inside executable sections, outside this function."""
    from capstone.x86_const import X86_OP_MEM
    out = set()
    for ins in fn.insns.values():
        if ins.mnemonic != "lea":
            continue
        op = ins.operands[1]
        if op.type == X86_OP_MEM and op.mem.base and ins.reg_name(op.mem.base) == "rip":
            t = ins.address + ins.size + op.mem.disp
            if t not in fn.insns and img.is_code(t):
                out.add(t)
    return sorted(out)


# ---------------------------------------------------------------------------- analysis
def seed_entries(img):
    from .pe import primary_of
    by_begin = {f.begin: f for f in img.pdata}
    seeds = {}
    for f in img.pdata:
        if primary_of(by_begin, f) == f.begin:
            seeds.setdefault(f.begin, "pdata")
    for name, rva in img.exports.items():
        if img.is_code(rva):
            seeds[rva] = "export"
    if img.entry:
        seeds[img.entry] = "entry"
    for cb in img.tls.get("callbacks", []):
        seeds[cb] = "tls"
    interior = 0
    from bisect import bisect_right
    begins = sorted(by_begin)
    for slot in img.relocs:
        t = img.ptr_rva(slot)
        if t is None or not img.is_code(t) or t in seeds:
            continue
        i = bisect_right(begins, t) - 1
        if i >= 0 and t < by_begin[begins[i]].end and begins[i] != t:
            interior += 1
            continue
        seeds[t] = "pointer"
    return seeds, interior


def analyze(dll: Path, jobs=None, comments=True, log=print, work: Path = WORK, max_rounds=6):
    t0 = time.time()
    img = pemod.load(dll)
    version = lifter_version()
    seeds, interior = seed_entries(img)
    log(f"[analyze] {dll.name}: {len(seeds)} seed entries ({interior} interior code pointers ignored); lifter {version}")
    entries = dict(seeds)
    metas = {}
    rnd = 0
    pending = set(entries)
    while pending:
        rnd += 1
        groups = defaultdict(list)
        for rva in sorted(pending):
            groups[rva >> GROUP_SHIFT].append(rva)
        log(f"[analyze] round {rnd}: {len(pending)} functions in {len(groups)} groups")
        with ProcessPoolExecutor(max_workers=jobs or os.cpu_count(), initializer=_winit,
                                 initargs=(str(dll), sorted(entries), version, comments, str(work))) as ex:
            for gid, gm in ex.map(_wgroup, sorted(groups.items()), chunksize=1):
                metas.update(gm)
        new = set()
        for rva in pending:
            m = metas[rva]
            for t in m["calls"] + m["tails"] + m["coderefs"]:
                if t not in entries and img.is_code(t):
                    new.add(t)
        for t in new:
            entries[t] = "call/lea target"
        pending = new
        if rnd >= max_rounds:
            break
    if pending:
        log(f"[analyze] stopped with {len(pending)} unresolved new targets")
    # Final pass: EH continuation addresses. A LEA from one function (catch funclet / unwind helper) to the
    # interior of another function names a point where RtlUnwindEx resumes execution. Those parents are
    # re-decoded with the addresses as extra roots and lifted with a resume entry (lift.py).
    resume = resume_points(img, metas)
    if resume:
        groups = defaultdict(list)
        for rva in sorted(resume):
            groups[rva >> GROUP_SHIFT].append(rva)
        log(f"[analyze] EH resume pass: {sum(len(v) for v in resume.values())} continuation points "
            f"in {len(resume)} functions")
        with ProcessPoolExecutor(max_workers=jobs or os.cpu_count(), initializer=_winit,
                                 initargs=(str(dll), sorted(entries), version, comments, str(work), resume)) as ex:
            for gid, gm in ex.map(_wgroup, sorted(groups.items()), chunksize=1):
                metas.update(gm)
    result = {"dll": str(dll), "sha256": img.sha256, "lifter": version, "entries": entries, "metas": metas,
              "seconds": round(time.time() - t0, 1), "work": str(work)}
    Path(work).mkdir(parents=True, exist_ok=True)
    (Path(work) / "analysis.pkl").write_bytes(pickle.dumps(result, protocol=pickle.HIGHEST_PROTOCOL))
    log(f"[analyze] done: {len(metas)} functions in {result['seconds']} s")
    return result


def resume_points(img, metas):
    """{parent function entry: set(continuation RVAs)} from LEA references into function interiors and from the
    image's EH metadata (FH4 catch continuations, __C_specific_handler __except targets; see ehmeta)."""
    from bisect import bisect_right
    from .pe import primary_of
    from . import ehmeta
    by_begin = {f.begin: f for f in img.pdata}
    begins = sorted(by_begin)
    out = defaultdict(set)
    conts, _ = ehmeta.continuations(img)
    for beg, targets in conts.items():
        parent = primary_of(by_begin, by_begin[beg])
        if parent in metas and metas[parent]["n"]:
            out[parent].update(t for t in targets if t != parent)
    for r, m in metas.items():
        for t in m.get("coderefs", []):
            tm = metas.get(t)
            if tm is not None and tm["n"]:
                continue  # a real function entry, not an interior point
            i = bisect_right(begins, t) - 1
            if i < 0 or t >= by_begin[begins[i]].end:
                continue
            parent = primary_of(by_begin, by_begin[begins[i]])
            if parent == r:
                continue  # a function's own interior (jump table, local address): not an EH continuation
            if parent != t and parent in metas and metas[parent]["n"]:
                out[parent].add(t)
    return dict(out)


def load_analysis(work: Path = WORK):
    an = pickle.loads((Path(work) / "analysis.pkl").read_bytes())
    an.setdefault("work", str(work))
    return an


# ---------------------------------------------------------------------------- coverage
def closure(metas, roots):
    seen, stack = set(), [r for r in roots if r in metas]
    while stack:
        r = stack.pop()
        if r in seen:
            continue
        seen.add(r)
        m = metas[r]
        for t in m["calls"] + m["tails"] + m["coderefs"]:
            if t in metas and t not in seen:
                stack.append(t)
    return seen


def status(m):
    if not m["n"]:
        return "not_a_function"  # LEA/CALL reference into the interior of another function
    if m["problems"] and any(p.startswith("lifter exception") for p in m["problems"]):
        return "lifter_error"
    if m["unsupported"]:
        return "partial"
    if m["dyn"]:
        return "full_indirect_tail"  # jmp reg/mem resolved at run time by the dispatcher
    return "full"


def coverage(an, out_dir: Path, img=None):
    metas = an["metas"]
    img = img or pemod.load(Path(an["dll"]), want_hash=False)
    sec_of = {}
    for rva in metas:
        s = img.section_of(rva)
        sec_of[rva] = s.name if s else "?"
    by_status = Counter()
    by_sec = defaultdict(Counter)
    mn_total, mn_uns, fn_uns = Counter(), Counter(), Counter()
    problems = Counter()
    insn_total = insn_ok = 0
    for rva, m in metas.items():
        st = status(m)
        by_status[st] += 1
        by_sec[sec_of[rva]][st] += 1
        mn_total.update(m.get("mn", {}))
        insn_total += m["n"]
        bad = {a for a, _, _ in m["unsupported"]}
        insn_ok += m["n"] - len(bad)
        seen_m = set()
        for a, mn, err in m["unsupported"]:
            key = f"{mn} [{err}]"
            mn_uns[key] += 1
            seen_m.add(key)
        for k in seen_m:
            fn_uns[k] += 1
        for p in m["problems"]:
            problems[p.split(" at ")[0].split(" 0x")[0]] += 1
    roots = {r for r, why in an["entries"].items() if why in ("export", "entry", "tls")}
    il2cpp_roots = {img.exports[n] for n in img.exports if n.startswith("il2cpp_")}
    reach = closure(metas, roots)
    reach_init = closure(metas, il2cpp_roots | {img.entry} | set(img.tls.get("callbacks", [])))
    imports_reached = Counter()
    for r in reach_init:
        for slot in metas[r]["imports"]:
            dll, sym = img.iat[slot]
            imports_reached[f"{dll}!{sym}"] += 1
    reach_status = Counter(status(metas[r]) for r in reach_init)
    uns_in_init = Counter()
    for r in reach_init:
        for a, mn, err in metas[r]["unsupported"]:
            uns_in_init[f"{mn} [{err}]"] += 1
    rep = {
        "dll": Path(an["dll"]).name, "sha256": an["sha256"], "lifter": an["lifter"],
        "functions": len(metas), "instructions_decoded": insn_total,
        "instructions_lifted": insn_ok,
        "instruction_coverage": round(100.0 * insn_ok / max(1, insn_total), 3),
        "function_status": dict(by_status),
        "function_status_by_section": {k: dict(v) for k, v in by_sec.items()},
        "entry_kinds": dict(Counter(an["entries"].values())),
        "closure_from_all_exports": {"functions": len(reach)},
        "closure_from_il2cpp_exports_dllmain_tls": {"functions": len(reach_init), "status": dict(reach_status),
                                                    "imports_reachable": len(imports_reached)},
        "unsupported_by_occurrence": dict(mn_uns.most_common(80)),
        "unsupported_by_functions": dict(fn_uns.most_common(80)),
        "unsupported_in_init_closure": dict(uns_in_init.most_common(60)),
        "problems": dict(problems.most_common(30)),
        "imports_reachable_from_init": sorted(imports_reached),
        "mnemonics_decoded": dict(mn_total.most_common()),
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "coverage.json").write_text(json.dumps(rep, indent=1), encoding="utf-8")
    with (out_dir / "functions_status.tsv").open("w", encoding="utf-8") as f:
        f.write("rva\tsection\tentry_kind\tstatus\tinstructions\tbytes\tcalls\tunsupported\tproblems\n")
        for rva in sorted(metas):
            m = metas[rva]
            f.write(f"{rva:#x}\t{sec_of[rva]}\t{an['entries'].get(rva, '')}\t{status(m)}\t{m['n']}\t{m['bytes']}\t"
                    f"{len(m['calls'])}\t{';'.join(sorted({x[1] for x in m['unsupported']}))}\t"
                    f"{'; '.join(m['problems'][:2])}\n")
    return rep, reach_init


# ---------------------------------------------------------------------------- emission
def emit_build(an, functions: set[int], out: Path, img=None, tu_shift=GROUP_SHIFT, log=print, module=None):
    """Write generated sources for `functions` into `out` (only files whose content changed).

    module: None for GameAssembly; for a recompiled companion DLL a dict {"id", "dll", "pe_file"}: its code goes
    to namespace m_<id> with its own image base (URM_IMAGE_BASE) and a ModuleDesc registered at load
    (runtime/urmrt/urm_modules.cpp) instead of the global fn_table/import_table."""
    img = img or pemod.load(Path(an["dll"]), want_hash=False)
    metas = an["metas"]
    cache_dir = Path(an.get("work", WORK)) / f"cache-{an['lifter']}"
    out.mkdir(parents=True, exist_ok=True)
    groups = defaultdict(list)
    for rva in sorted(functions):
        if rva in metas and metas[rva]["n"]:
            groups[rva >> GROUP_SHIFT].append(rva)
    emitted = set()
    referenced = set()
    written = 0
    tus = []
    from .lift import import_cname
    import re
    call_re = re.compile(r"\bF_([0-9a-f]+)\(c\)")
    imp_re = re.compile(r"\b(IMP_[A-Za-z0-9_]+)\(c\)")
    imports_used = set()
    if module:
        mid = module["id"]
        mod_prelude = (f"#define URM_IMAGE_BASE ::urm::mod_base_{mid}\n#include \"urm_rt.hpp\"\n"
                       f"namespace urm {{ extern U mod_base_{mid}; }}\n")
        ns_open, ns_close = f"namespace m_{mid} {{\n", "}\n"
    for gid, rvas in sorted(groups.items()):
        store = pickle.loads((cache_dir / f"g{gid:05x}.pkl").read_bytes())
        bodies = []
        refs = set()
        for rva in rvas:
            code = store[rva][0]
            if not code:
                continue
            bodies.append(code)
            emitted.add(rva)
            refs.update(int(x, 16) for x in call_re.findall(code))
            imports_used.update(imp_re.findall(code))
        refs.discard(None)
        referenced |= refs
        decl = "".join(f"void F_{r:x}(urm::Ctx*);\n" for r in sorted(refs))  # incl. same-TU callees defined later
        imps = sorted(set(imp_re.findall("\n".join(bodies))))
        idecl = "".join(f"void {n}(urm::Ctx*);\n" for n in imps)
        if module:
            text = ("// Generated by tools/urmrc from " + Path(an["dll"]).name + " (lifter " + an["lifter"] + ")\n"
                    "#define URM_GENERATED 1\n" + mod_prelude + "using namespace urm;\n" + ns_open + decl + idecl +
                    "#pragma clang diagnostic ignored \"-Wunused-label\"\n" + "\n".join(bodies) + "\n" + ns_close)
        else:
            text = ("// Generated by tools/urmrc from " + Path(an["dll"]).name + " (lifter " + an["lifter"] + ")\n"
                    "#define URM_GENERATED 1\n#include \"urm_rt.hpp\"\nusing namespace urm;\n" + decl + idecl +
                    "#pragma clang diagnostic ignored \"-Wunused-label\"\n" + "\n".join(bodies) + "\n")
        name = f"tu_{gid:05x}.cpp"
        tus.append(name)
        written += _write_if_changed(out / name, text)
    missing = sorted(referenced - emitted)
    if module:
        return _emit_module_tables(an, img, out, module, tus, emitted, missing, metas, written, log)
    # stubs for referenced-but-not-built functions
    stub = ["#define URM_GENERATED 1", '#include "urm_rt.hpp"', "using namespace urm;"]
    for r in missing:
        stub.append(f"void F_{r:x}(urm::Ctx* c) {{ urm::call_rva(c,{r:#x}); }}")
    written += _write_if_changed(out / "stubs.cpp", "\n".join(stub) + "\n")
    # dispatch table (only built functions; stubs are not entries)
    tab = ['#include "urm_runtime.hpp"']
    tab += [f"void F_{r:x}(urm::Ctx*);" for r in sorted(emitted)]
    tab.append("namespace urm { const FnEntry fn_table[] = {")
    tab += [f"{{{r:#x},F_{r:x}}}," for r in sorted(emitted)]
    tab.append("};")
    tab.append(f"const std::size_t fn_table_count = {len(emitted)};")
    rps = sorted({t for r in emitted for t in metas[r].get("resume", [])})
    tab.append("const u32 resume_table[] = {" + ",".join(f"{t:#x}" for t in rps) + ("" if rps else "0") + "};")
    tab.append(f"const std::size_t resume_table_count = {len(rps)}; }}")
    written += _write_if_changed(out / "fn_table.cpp", "\n".join(tab) + "\n")
    # import bridges: weak fail-loud defaults + IAT binding table
    # Each IMP_* resolves (once) to the Android bridge registered under dll!name
    # (runtime/urmrt/win32); without one it stops loudly with the import name.
    imp = ['#include "urm_runtime.hpp"', "#include <cstdlib>",
           "namespace urm { [[noreturn]] void missing_import(Ctx* c, const char* dll, const char* name);",
           "GuestFn resolve_bridge(const char* dll, const char* name); }"]
    rows = []
    for slot in sorted(img.iat):
        dll, sym = img.iat[slot]
        cn = import_cname(dll, sym)
        esc = sym.replace("\\", "\\\\").replace('"', '\\"')
        imp.append(f'void {cn}(urm::Ctx* c) {{ static const urm::GuestFn f = urm::resolve_bridge("{dll}","{esc}"); '
                   f'if (f) f(c); else urm::missing_import(c,"{dll}","{esc}"); }}')
        rows.append(f'{{{slot:#x},{cn},"{dll}","{esc}"}},')
    imp.append("namespace urm { const ImportEntry import_table[] = {")
    imp += rows
    imp.append("};")
    imp.append(f"const std::size_t import_table_count = {len(rows)}; }}")
    written += _write_if_changed(out / "imports_gen.cpp", "\n".join(imp) + "\n")
    manifest = {"functions": len(emitted), "stubs": len(missing), "tus": len(tus),
                "imports_referenced": sorted(imports_used)}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    log(f"[emit] {len(emitted)} functions, {len(missing)} stubs, {len(tus)} TUs, {written} files rewritten")
    return tus, manifest


def _emit_module_tables(an, img, out, module, tus, emitted, missing, metas, written, log):
    from .lift import import_cname
    mid = module["id"]
    pre = (f"#define URM_GENERATED 1\n#define URM_IMAGE_BASE ::urm::mod_base_{mid}\n#include \"urm_runtime.hpp\"\n"
           f"namespace urm {{ extern U mod_base_{mid}; }}\n")
    # referenced but not translated: the dispatcher (translated elsewhere, or a loud failure)
    stub = [pre, f"namespace m_{mid} {{"]
    stub += [f"void F_{r:x}(urm::Ctx* c) {{ urm::call(c, B + {r:#x}ULL); }}" for r in missing]
    stub.append("}")
    written += _write_if_changed(out / "stubs.cpp", "\n".join(stub) + "\n")
    # imports: resolved once (recompiled module export, Win32 bridge) or a loud failure
    imp = [pre, f"namespace m_{mid} {{"]
    rows = []
    for slot in sorted(img.iat):
        dll, sym = img.iat[slot]
        cn = import_cname(dll, sym)
        esc = sym.replace("\\", "\\\\").replace('"', '\\"')
        imp.append(f'void {cn}(urm::Ctx* c) {{ static const urm::ImportTarget t = urm::resolve_import("{dll}","{esc}"); '
                   f'if (t.fn) t.fn(c); else if (t.addr) urm::call(c, t.addr); else urm::missing_import(c,"{dll}","{esc}"); }}')
        rows.append(f'{{{slot:#x},m_{mid}::{cn},"{dll}","{esc}"}},')
    imp.append("}")
    written += _write_if_changed(out / "imports_gen.cpp", "\n".join(imp) + "\n")
    # descriptor
    rps = sorted({t for r in emitted for t in metas[r].get("resume", [])})
    tab = [pre, f"namespace m_{mid} {{"]
    tab += [f"void F_{r:x}(urm::Ctx*);" for r in sorted(emitted)]
    tab += [f"void {import_cname(*img.iat[slot])}(urm::Ctx*);" for slot in sorted(img.iat)]
    tab.append("}")
    tab.append("namespace urm {")
    tab.append(f"U mod_base_{mid} = 0;")
    tab.append("namespace {")
    tab.append("const FnEntry fns[] = {")
    tab += [f"{{{r:#x},m_{mid}::F_{r:x}}}," for r in sorted(emitted)]
    tab.append("};")
    tab.append("const u32 resume[] = {" + ",".join(f"{t:#x}" for t in rps) + ("" if rps else "0") + "};")
    tab.append("const ImportEntry imps[] = {")
    tab += rows
    tab.append("};")
    tab.append(f'const ModuleDesc desc{{"{module["dll"]}", "{module["pe_file"]}", &mod_base_{mid}, fns, {len(emitted)}, '
               f'resume, {len(rps)}, imps, {len(rows)}}};')
    tab.append("const bool registered = (register_module(&desc), true);")
    tab.append("}  // namespace")
    tab.append("}  // namespace urm")
    written += _write_if_changed(out / "module_desc.cpp", "\n".join(tab) + "\n")
    manifest = {"module": module, "functions": len(emitted), "stubs": len(missing), "tus": len(tus),
                "imports": len(rows), "resume_points": len(rps)}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    log(f"[emit {mid}] {len(emitted)} functions, {len(missing)} stubs, {len(tus)} TUs, {len(rows)} imports, "
        f"{written} files rewritten")
    return tus, manifest


def _write_if_changed(path: Path, text: str) -> int:
    data = text.encode("utf-8")
    if path.exists() and path.stat().st_size == len(data) and path.read_bytes() == data:
        return 0
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)
    return 1
