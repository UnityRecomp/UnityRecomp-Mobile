"""V12 numeric probe: precision of the GPU operations behind the ShaderGraph hash noise
(frac(sin(dot(cell, (12.9898, 78.233))) * 43758.5453), used by LavaPool, Lava, SineWave, LiquidTurbulence...).

The probe player (samples/unity-shaderprobe, NumericProbe + Resources/URMNumeric.shader) evaluates 65,536
arguments per pass on the Windows D3D11 device (editor) and on the phone (Vulkan, GLES3); every result is
compared with a double-precision CPU reference of the same fp32 inputs. Unity compiles URM/Numeric itself for
each API, so the measurement is independent of shader_android.py: it characterises the GPUs, not the converter.

    urm.bat shaders probe-numeric   ->  reports/among-us-3d/shaders/numeric_v12.json
"""
from __future__ import annotations

import json
import math
import re
import shutil
import struct
import subprocess
import time
import os

from . import ROOT
from .shader_probe import OUT, PACKAGE, DEVICE_DIR, API_ARG, REPORT, _editor

SIZE = 256
PASSES = {0: "dot", 1: "exact", 2: "reduced", 3: "dotred"}
API_DIR = {"d3d11": "out-Direct3D11", "vulkan": "out-Vulkan", "gles3": "out-OpenGLES3"}
HASH_TOLERANCE = 4 / 255      # same 8-bit tolerance as the render probe


def f32(v):
    return struct.unpack("<f", struct.pack("<f", v))[0]


def frac(v):
    return v - math.floor(v)


def reference(idx, kind):
    """(x, sin x, hash) from fp32 inputs; x of the dot passes without FMA (two rounded products, rounded sum)."""
    if kind in ("exact", "reduced"):
        x = f32(idx * 0.3515625)
    else:
        cx, cy = idx % SIZE, idx // SIZE
        x = f32(f32(cx * f32(12.9898)) + f32(cy * f32(78.233)))
    s = math.sin(x)
    return x, s, frac(f32(f32(s) * f32(43758.5453)))


def _read(path):
    data = path.read_bytes()
    values = struct.unpack(f"<{len(data) // 4}f", data)
    out = {}
    for i in range(0, len(values), 4):
        idx, x, s, h = values[i:i + 4]
        if idx >= 0:
            out[int(idx)] = (x, s, h)
    return out


def _percentile(values, p):
    if not values:
        return None
    values = sorted(values)
    return values[min(len(values) - 1, int(p * len(values)))]


def _hash_distance(a, b):
    d = abs(a - b)
    return min(d, 1 - d)      # frac wraps: 0.999 and 0.001 are neighbours


def run_windows(log=print):
    folder = OUT / "cases" / "numeric" / "win64"
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    env = dict(os.environ, URM_CASES=str(folder))
    _editor("BuildShaderProbe.WindowsNumeric", "Win64", env, log, folder / "player_windows.log", graphics=True)
    text = (folder / "player_windows.log").read_text(encoding="utf-8", errors="replace")
    m = re.search(r"URM_NUMERIC_BEGIN (.*)", text)
    return {"device": m.group(1).strip() if m else None, "folder": folder / API_DIR["d3d11"]}


def run_android(api, log=print, timeout=300):
    from .difftest import adb, ADB
    from .shader_probe import ensure_android_install
    folder = OUT / "cases" / "numeric" / "android"
    folder.mkdir(parents=True, exist_ok=True)
    ensure_android_install()
    out = folder / API_DIR[api]
    if out.exists():
        shutil.rmtree(out)
    out.mkdir()
    adb("shell", "am", "force-stop", PACKAGE)
    adb("shell", "mkdir", "-p", DEVICE_DIR)
    adb("shell", "rm", "-rf", f"{DEVICE_DIR}/{out.name}", f"{DEVICE_DIR}/bench.json", check=False)
    marker = folder / "numeric.txt"
    marker.write_text("numeric\n")
    adb("push", str(marker), f"{DEVICE_DIR}/numeric.txt")
    adb("logcat", "-c")
    adb("shell", "am", "start", "-n", PACKAGE + "/com.unity3d.player.UnityPlayerActivity", "-e", "unity", API_ARG[api])
    deadline, logs = time.monotonic() + timeout, ""
    try:
        while time.monotonic() < deadline:
            time.sleep(2)
            logs = adb("logcat", "-d", "-v", "threadtime", "-s", "Unity:*", "CRASH:*", "DEBUG:*", "libc:*",
                       check=False).stdout
            if "URM_NUMERIC_END" in logs:
                break
            if "URM_NUMERIC_BEGIN" in logs and not adb("shell", "pidof", PACKAGE, check=False).stdout.strip():
                break
    finally:
        adb("shell", "am", "force-stop", PACKAGE)
        # numeric.txt switches the probe player into this mode: never leave it behind.
        adb("shell", "rm", "-f", f"{DEVICE_DIR}/numeric.txt", check=False)
    (folder / f"logcat_{api}.txt").write_text(logs, encoding="utf-8")
    for n in PASSES:
        data = subprocess.run([str(ADB), "exec-out", "cat", f"{DEVICE_DIR}/{out.name}/pass{n}.f32"],
                              capture_output=True).stdout
        (out / f"pass{n}.f32").write_bytes(data)
    m = re.search(r"URM_NUMERIC_BEGIN (.*)", logs)
    log(f"[numeric] {api}: {m.group(1) if m else 'no URM_NUMERIC_BEGIN'} finished={'URM_NUMERIC_END' in logs}")
    return {"device": m.group(1).strip() if m else None, "folder": out, "finished": "URM_NUMERIC_END" in logs}


def analyse(runs):
    results = {}
    data = {api: {n: _read(run["folder"] / f"pass{n}.f32") for n in PASSES} for api, run in runs.items()}
    for n, kind in PASSES.items():
        per = {}
        ref_d3d = data["d3d11"][n]
        for api in runs:
            values = data[api][n]
            x_diff = sin_err = 0
            sin_errors, hash_vs_exact, hash_vs_d3d, x_vs_d3d = [], 0, 0, 0
            for idx, (x, s, h) in values.items():
                rx, rs, rh = reference(idx, kind)
                if x != rx:
                    x_diff += 1
                # sin error against the exact sine of the x that this GPU produced
                sin_errors.append(abs(s - math.sin(x)))
                if _hash_distance(h, rh) > HASH_TOLERANCE:
                    hash_vs_exact += 1
                d = ref_d3d.get(idx)
                if d is not None:
                    if d[0] != x:
                        x_vs_d3d += 1
                    if _hash_distance(h, d[2]) > HASH_TOLERANCE:
                        hash_vs_d3d += 1
            per[api] = {
                "cases": len(values),
                "x_differs_from_unfused_fp32": x_diff,
                "x_differs_from_d3d11": x_vs_d3d,
                "sin_abs_error_max": max(sin_errors) if sin_errors else None,
                "sin_abs_error_p99": _percentile(sin_errors, 0.99),
                "sin_abs_error_p50": _percentile(sin_errors, 0.50),
                "hash_differs_from_exact_sin": hash_vs_exact,
                "hash_differs_from_d3d11": hash_vs_d3d,
            }
        results[kind] = per
    return results


def run(apis=("vulkan", "gles3"), log=print):
    from .shader_probe import build
    build(log)
    runs = {"d3d11": run_windows(log)}
    for api in apis:
        runs[api] = run_android(api, log)
    result = {
        "description": __doc__.strip().splitlines()[0],
        "x_range": {"dot": [0, 255 * 12.9898 + 255 * 78.233], "exact": [0, 65535 * 0.3515625]},
        "hash_tolerance": HASH_TOLERANCE,
        "devices": {api: r["device"] for api, r in runs.items()},
        "passes": analyse(runs),
    }
    REPORT.mkdir(parents=True, exist_ok=True)
    (REPORT / "numeric_v12.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    log(json.dumps(result["passes"], indent=1))
    return result
