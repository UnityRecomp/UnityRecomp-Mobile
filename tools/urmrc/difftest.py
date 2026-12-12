"""Unified differential testing for the URM recompiler.

Reference: the original x86-64 code, executed natively on Windows from a
manually mapped copy of the PE (fixed base, IAT -> trap, no DllMain).
Subject: the C++ emitted by the unified pipeline, compiled for AArch64 and run
on the phone through the production runtime (loader + dispatcher).
Both sides use identical image/buffer addresses, so return values, pointers,
buffers and the image's writable sections are compared bit for bit.
"""
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import hashlib
import json
import os
import random
import struct
import subprocess

from . import ROOT
from . import pe as pemod
from . import pipeline

HERE = Path(__file__).resolve().parent
RT = ROOT / "runtime" / "urmrt"
NDK_BIN = ROOT / "deps/android-ndk-r23b/toolchains/llvm/prebuilt/windows-x86_64/bin"
CXX = NDK_BIN / "clang++.exe"
TARGET = "--target=aarch64-linux-android29"  # 29: ELF thread-local storage in bionic
ADB = ROOT / "deps/sdk/platform-tools/adb.exe"
IMG_BASE = 0x5000000000
BUF_BASE = 0x6000000000
NBUF, BUFSZ = 4, 1024
DEVICE_DIR = "/data/local/tmp/urm"
CXXFLAGS = ["-std=c++17", "-O2", "-fno-emulated-tls", "-march=armv8.2-a", "-fPIC", "-ffp-contract=off", "-fno-strict-aliasing", "-fwrapv", "-w",
            "-fvisibility=hidden"]


def vectors(seed, n):
    rng = random.Random(seed)
    B = [BUF_BASE + k * BUFSZ for k in range(NBUF)]
    f32 = lambda *v: struct.unpack("<Q", struct.pack("<ff", v[0], v[1]))[0]
    f64 = lambda v: struct.unpack("<Q", struct.pack("<d", v))[0]
    xf = [[f32(1.5, -2.25), f32(3.0, 0.1)], [f32(-0.5, 7.0), f32(2.0, 1e-3)], [f32(100.25, -3.5), 0], [f32(0.75, 9.0), 0]]
    xd = [[f64(1.5), f64(-2.0)], [f64(-0.125), f64(3.0)], [f64(1e10), 0], [f64(2.5e-3), 0]]
    zero = [[0, 0]] * 4
    base = [
        ((B[0], B[1], B[2], B[3]), xf, (B[0] + 128, B[1] + 128, 1, 2, 3, 4, 5, 6)),
        ((0, 0, 0, 0), zero, (0,) * 8),
        ((1, 2, 3, 4), xd, (5, 6, 7, 8, 9, 10, 11, 12)),
        ((B[0], 16, B[1], 7), xf, (B[2], B[3], 0, 1, 0, 1, 0, 1)),
        ((B[0] + 8, B[1] + 64, 100, 3), xd, (B[1], 2, B[2], 4, 5, 6, 7, 8)),
        (tuple(rng.randrange(0, 300) for _ in range(4)), xf, tuple(rng.randrange(0, 64) for _ in range(8))),
        ((B[2], 0xFFFFFFFF, B[3], 1), xd, (B[0], B[1], B[2], B[3], 0, 0, 0, 0)),
        (tuple(rng.getrandbits(64) for _ in range(4)), xf, tuple(rng.getrandbits(32) for _ in range(8))),
    ]
    return base[:n]


def c_in(v):
    gpr, xmm, stack = v
    return ("{{" + ",".join(f"{x:#x}ULL" for x in gpr) + "},{" +
            ",".join("{" + f"{a:#x}ULL,{b:#x}ULL" + "}" for a, b in xmm) + "},{" +
            ",".join(f"{x:#x}ULL" for x in stack) + "}}")


def cases_header(image_path, fns, cases, expected=None, suite=""):
    lines = [f'#define IMAGE_PATH "{image_path}"', f"#define IMG_BASE {IMG_BASE:#x}ULL",
             f"#define BUF_BASE {BUF_BASE:#x}ULL", f"#define NBUF {NBUF}", f"#define BUFSZ {BUFSZ}",
             f'#define SUITE_NAME "{suite}"',
             "typedef struct { unsigned fn; In in; } Case;",
             "static const unsigned functions[] = {" + ",".join(f"{r:#x}" for r in fns) + "};",
             "static const Case cases[] = {"]
    lines += [f"{{{fi},{c_in(v)}}}," for fi, v in cases]
    lines.append("};")
    lines.append(f"static const unsigned ncases = {len(cases)};")
    if expected is not None:
        lines.append("static const Rec expected[] = {")
        for r in expected:
            fn, st, rax, rdx, x0a, x0b, x1a, x1b, bh, dh = r
            lines.append(f"{{{fn},{st},{{{rax:#x}ULL,{rdx:#x}ULL,{{{x0a:#x}ULL,{x0b:#x}ULL}},{{{x1a:#x}ULL,{x1b:#x}ULL}}}},{bh:#x}ULL,{dh:#x}ULL}},")
        lines.append("};")
    return "\n".join(lines) + "\n"


def msvc(work: Path, commands):
    from urm_memory_probe import find_vcvars
    bat = work / "msvc.cmd"
    lines = ["@echo off", f'call "{find_vcvars()}" >nul', "if errorlevel 1 exit /b 1"]
    for c in commands:
        lines += [c, "if errorlevel 1 exit /b 1"]
    bat.write_text("\r\n".join(lines) + "\r\n", encoding="utf-8")
    r = subprocess.run(["cmd.exe", "/d", "/c", str(bat)], cwd=work, capture_output=True, text=True, encoding="cp850", errors="replace")
    if r.returncode:
        raise RuntimeError(f"MSVC step failed:\n{r.stdout[-4000:]}\n{r.stderr[-2000:]}")
    return r.stdout


def compile_android(sources, objdir: Path, out: Path, include_dirs, link_shared=False, extra_flags=(), log=print,
                    jobs=None, extra_link=()):
    objdir.mkdir(parents=True, exist_ok=True)
    incs = [f"-I{d}" for d in include_dirs]
    flags = CXXFLAGS + list(extra_flags)
    hh = hashlib.sha1()
    for d in include_dirs:
        for hp in sorted(Path(d).rglob("*.h*")):  # headers in subdirectories (win32/) included
            hh.update(hp.read_bytes())
    hdr_hash = hh.digest()

    def one(src):
        src = Path(src)
        h = hashlib.sha1(src.read_bytes() + " ".join(flags + incs).encode())
        h.update(hdr_hash)
        obj = objdir / f"{src.stem}-{h.hexdigest()[:10]}.o"
        if not obj.exists():
            cmd = [str(CXX), TARGET] + flags + incs + ["-c", str(src), "-o", str(obj)]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode:
                raise RuntimeError(f"compile failed: {src}\n{r.stderr[-3000:]}")
        return obj
    with ThreadPoolExecutor(max_workers=jobs or os.cpu_count()) as ex:
        objs = list(ex.map(one, sources))
    rsp = objdir / (out.name + ".objs.rsp")  # response file: Windows command-line length limit
    rsp.write_text("\n".join(str(o).replace("\\", "/") for o in objs) + "\n", encoding="utf-8")
    link = [str(CXX), TARGET, "-static-libstdc++", "-Wl,-z,max-page-size=16384", "-o", str(out),
            "@" + str(rsp), "-llog", "-ldl"] + list(extra_link)
    if link_shared:
        link.insert(2, "-shared")
    r = subprocess.run(link, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"link failed\n{r.stderr[-3000:]}")
    return out


def adb(*args, check=True, capture=True):
    r = subprocess.run([str(ADB)] + list(args), capture_output=capture, text=True, encoding="utf-8", errors="replace")
    if check and r.returncode:
        raise RuntimeError(f"adb {' '.join(args)} failed: {r.stdout} {r.stderr}")
    return r


def ensure_device_file(local: Path, remote: str):
    r = adb("shell", f"stat -c %s {remote} 2>/dev/null || echo 0", check=False)
    if r.stdout.strip() != str(local.stat().st_size):
        adb("shell", f"mkdir -p {DEVICE_DIR}")
        adb("push", str(local), remote)


def run_suite(name, dll: Path, functions, an=None, nvec=8, device=True, log=print):
    """Translate `functions` (+ closure) from `dll`, run reference and device, return summary."""
    work = ROOT / "work" / "difftest" / name
    work.mkdir(parents=True, exist_ok=True)
    if an is None:
        an_dir = ROOT / "work" / "recomp-fixtures" / dll.stem
        try:
            an = pipeline.load_analysis(an_dir)
            if an["lifter"] != pipeline.lifter_version() or Path(an["dll"]).resolve() != dll.resolve():
                raise FileNotFoundError
        except (FileNotFoundError, KeyError):
            an = pipeline.analyze(dll, jobs=2, work=an_dir, log=lambda *_: None)
    metas = an["metas"]
    fns = [f for f in functions if f in metas and metas[f]["n"]]
    closure = pipeline.closure(metas, fns)
    cases = []
    for fi, f in enumerate(fns):
        for v in vectors(f, nvec):
            cases.append((fi, v))
    # reference (Windows, native)
    (work / "cases.h").write_text(cases_header(str(dll).replace("\\", "\\\\"), fns, cases, suite=name), encoding="utf-8")
    msvc(work, [f'ml64 /nologo /c /Foref_invoke.obj "{HERE / "ref_invoke.asm"}"',
                f'cl /nologo /O1 /I. "{HERE / "ref_runner.c"}" ref_invoke.obj /Feref_runner.exe'])
    recsz = struct.calcsize("<II6QQQ")
    res = work / "ref_results.bin"
    if res.exists():
        res.unlink()
    start, hard = 0, []
    while True:
        try:
            subprocess.run([str(work / "ref_runner.exe"), str(res), str(start)], cwd=work, capture_output=True,
                           timeout=600)
        except subprocess.TimeoutExpired:
            pass
        done = res.stat().st_size // recsz if res.exists() else 0
        if done >= len(cases):
            break
        # case `done` killed the native process (fault beyond SEH recovery, or hang):
        # record it as a native fault (excluded on device) and resume after it.
        with open(res, "r+b" if res.exists() else "wb") as fh:
            fh.truncate(done * recsz)
            fh.seek(done * recsz)
            fh.write(struct.pack("<II6QQQ", cases[done][0], 0, 0, 0, 0, 0, 0, 0, 0, 0))
        hard.append(done)
        start = done + 1
        if start >= len(cases):
            break
    if hard:
        log(f"[difftest] {name}: {len(hard)} case(s) crashed the native reference process: excluded as native faults")
    raw = res.read_bytes()
    expected = [struct.unpack_from("<II6QQQ", raw, i * recsz) for i in range(len(raw) // recsz)]
    if len(expected) != len(cases):
        raise RuntimeError("reference result count mismatch")
    native_faults = sum(1 for r in expected if r[1] == 0)
    env_dependent = sum(1 for r in expected if r[1] == 2)
    summary = {"suite": name, "image": dll.name, "functions": len(fns), "closure_functions": len(closure),
               "vectors": len(cases), "native_faults": native_faults, "environment_dependent": env_dependent, "lifter": an["lifter"]}
    if not device:
        return summary
    gen = work / "gen"
    tus, manifest = pipeline.emit_build(an, closure, gen, log=lambda *_: None)
    remote_img = f"{DEVICE_DIR}/{dll.name}"
    (work / "dev").mkdir(exist_ok=True)
    (work / "dev" / "cases.h").write_text(cases_header(remote_img, fns, cases, expected, suite=name), encoding="utf-8")
    sources = [RT / "urm_dispatch.cpp", RT / "urm_loader.cpp", RT / "urm_modules.cpp", RT / "win32" / "w32_core.cpp", HERE / "dev_runner.cpp", gen / "stubs.cpp",
               gen / "fn_table.cpp", gen / "imports_gen.cpp"] + [gen / t for t in tus]
    exe = work / "dev" / "runner_arm64"
    compile_android(sources, work / "obj", exe, [RT, work / "dev"], log=log)
    ensure_device_file(dll, remote_img)
    adb("push", str(exe), f"{DEVICE_DIR}/runner_{name}")
    r = adb("shell", f"chmod 755 {DEVICE_DIR}/runner_{name} && {DEVICE_DIR}/runner_{name}", check=False)
    out = (r.stdout or "") + (r.stderr or "")
    (work / "device_output.txt").write_text(out, encoding="utf-8")
    last = [l for l in out.splitlines() if l.startswith(("PASS:", "FAIL:"))]
    summary.update(device_exit=r.returncode, device_result=last[-1] if last else out[-500:])
    (work / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    return summary
