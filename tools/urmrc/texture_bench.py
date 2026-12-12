"""HDR lightmap formats on the device: RGBAHalf (default, fallback) vs full ASTC HDR 4x4.

Builds one AssetBundle per (lightmap, format) from the probe's "texcontainer" bundle with the Texture2D type tree
replaced by the game's converted lightmap (work/textures/data.unity3d and data-astchdr.unity3d), runs the probe
player in bench mode (samples/unity-shaderprobe, TextureBench) on GLES3 and Vulkan and records runtime memory,
load+upload time, GPU time of a fixed sampling draw and the GPU-decoded mip `lod` of each texture. The quality
of the ASTC decode is measured against the RGBAHalf readback of the same mip on the same device.
"""
from __future__ import annotations

import json
import re
import subprocess
import time

from . import ROOT
from .shader_probe import OUT, PACKAGE, DEVICE_DIR, API_ARG

REPORT = ROOT / "reports/among-us-3d/textures"
SOURCES = {"rgbahalf": ROOT / "work/textures/data.unity3d", "astc_hdr_4x4": ROOT / "work/textures/data-astchdr.unity3d"}
BENCH = {"size": 1024, "taps": 8, "iterations": 30, "rounds": 3, "lod": 0, "lod_size": 512}  # lightmaps have 1 mip


def _lightmaps(path):
    import UnityPy
    env = UnityPy.load(str(path))
    out = {}
    for obj in env.file.files["sharedassets2.assets"].objects.values():
        if obj.type.name == "Texture2D":
            tree = obj.read_typetree()
            if tree["m_Name"].endswith("_comp_light"):
                out[obj.path_id] = tree
    return out


def prepare(log=print):
    import UnityPy
    folder = OUT / "cases" / "texbench" / "android"
    folder.mkdir(parents=True, exist_ok=True)
    for f in folder.iterdir():
        if f.is_file():
            f.unlink()
    container = OUT / "android" / "tex" / "texcontainer"
    items = []
    for fmt, src in SOURCES.items():
        if not src.exists():
            raise FileNotFoundError(f"{src} (run urm.bat textures{' --astc-hdr' if 'astc' in fmt else ''})")
        for pid, tree in sorted(_lightmaps(src).items()):
            env = UnityPy.load(str(container))
            obj, = (o for o in env.objects if o.type.name == "Texture2D")
            current = obj.read_typetree()
            tree = dict(tree)
            tree["m_Name"] = current["m_Name"]
            tree["image data"] = bytes(tree["image data"])
            obj.save_typetree(tree)
            name = f"{fmt}_{pid}"
            (folder / name).write_bytes(env.file.save(packer="none"))
            items.append({"id": name, "bundle": name})
            log(f"[texbench] {name}: {tree['m_Width']}x{tree['m_Height']} format {tree['m_TextureFormat']}")
    (folder / "bench.json").write_text(json.dumps(dict(BENCH, items=items)), encoding="utf-8")
    return items


def run_device(api, log=print, timeout=600):
    from .difftest import adb, ADB
    folder = OUT / "cases" / "texbench" / "android"
    apk = OUT / "shaderprobe.apk"
    stamp = OUT / "installed.txt"
    if not stamp.exists() or stamp.read_text() != str(apk.stat().st_mtime_ns):
        r = adb("install", "-r", str(apk), check=False)
        if r.returncode:
            raise RuntimeError(f"install failed: {r.stdout} {r.stderr}")
        stamp.write_text(str(apk.stat().st_mtime_ns))
    adb("shell", "am", "force-stop", PACKAGE)
    adb("shell", "mkdir", "-p", DEVICE_DIR)
    for f in folder.iterdir():
        if f.is_file() and not f.name.endswith((".txt", ".log")):
            adb("push", str(f), f"{DEVICE_DIR}/{f.name}")
    adb("logcat", "-c")
    adb("shell", "am", "start", "-n", PACKAGE + "/com.unity3d.player.UnityPlayerActivity", "-e", "unity", API_ARG[api])
    deadline, logs = time.monotonic() + timeout, ""
    try:
        while time.monotonic() < deadline:
            time.sleep(3)
            logs = adb("logcat", "-d", "-v", "threadtime", "-s", "Unity:*", "CRASH:*", "DEBUG:*", "libc:*",
                       check=False).stdout
            if "URM_BENCH_END" in logs:
                break
            if "URM_BENCH_BEGIN" in logs and not adb("shell", "pidof", PACKAGE, check=False).stdout.strip():
                break
    finally:
        adb("shell", "am", "force-stop", PACKAGE)
        # bench.json switches the probe player into bench mode: never leave it behind.
        adb("shell", "rm", "-f", f"{DEVICE_DIR}/bench.json", *[f"{DEVICE_DIR}/{f.name}" for f in folder.iterdir()
                                                               if f.is_file() and not f.suffix], check=False)
    (folder / f"logcat_{api}.txt").write_text(logs, encoding="utf-8")
    out = folder / f"out-{'OpenGLES3' if api == 'gles3' else 'Vulkan'}"
    out.mkdir(exist_ok=True)
    listing = adb("shell", "ls", f"{DEVICE_DIR}/{out.name}", check=False).stdout.split()
    for f in listing:
        if f.endswith(".half"):
            data = subprocess.run([str(ADB), "exec-out", "cat", f"{DEVICE_DIR}/{out.name}/{f}"], capture_output=True).stdout
            (out / f).write_bytes(data)
    begin = re.search(r"URM_BENCH_BEGIN (.*)", logs)
    rows = {}
    for m in re.finditer(r"URM_BENCH id=(\S+) (.*)", logs):
        # the player formats numbers with the device locale (decimal comma on the test phone)
        rows[m[1]] = {k: (v.replace(",", ".") if re.fullmatch(r"-?\d+,\d+", v) else v)
                      for k, v in (kv.split("=", 1) for kv in m[2].split() if "=" in kv)}
    log(f"[texbench] {api}: {begin.group(1) if begin else 'no URM_BENCH_BEGIN'}; {len(rows)} items")
    return {"device": begin.group(1).strip() if begin else None, "items": rows, "finished": "URM_BENCH_END" in logs}


def _quality(api, items):
    import numpy as np
    out = OUT / "cases" / "texbench" / "android" / f"out-{'OpenGLES3' if api == 'gles3' else 'Vulkan'}"
    result = {}
    for item in items:
        if not item["id"].startswith("astc"):
            continue
        pid = item["id"].rsplit("_", 1)[1]
        a, b = out / f"{item['id']}.half", out / f"rgbahalf_{pid}.half"
        if not (a.exists() and b.exists()):
            continue
        got = np.frombuffer(a.read_bytes(), dtype="<f2").astype(np.float64).reshape(-1, 4)[:, :3]
        ref = np.frombuffer(b.read_bytes(), dtype="<f2").astype(np.float64).reshape(-1, 4)[:, :3]
        delta = got - ref
        lit = ref > 1e-3
        hdr = ref >= 1
        result[pid] = {"mip": BENCH["lod"], "pixels": int(len(ref)), "linear_rmse": float(np.sqrt(np.mean(delta ** 2))),
                       "lit_relative_p95": float(np.quantile(np.abs(delta[lit] / ref[lit]), 0.95)) if lit.any() else None,
                       "hdr_samples": int(hdr.sum()),
                       "hdr_relative_p95": float(np.quantile(np.abs(delta[hdr] / ref[hdr]), 0.95)) if hdr.any() else None,
                       "peak_rgbahalf": float(ref.max()), "peak_astc": float(got.max())}
    return result


def run(apis=("vulkan", "gles3"), log=print):
    items = prepare(log)
    result = {"bench": BENCH, "apis": {}}
    for api in apis:
        r = run_device(api, log)
        r["quality_vs_rgbahalf_on_device"] = _quality(api, items)
        fmt = {}
        for key, row in r["items"].items():
            if row.get("status") != "ok":
                continue
            f = key.rsplit("_", 1)[0]
            agg = fmt.setdefault(f, {"memory": 0, "load_ms": 0.0, "draw_ms": []})
            agg["memory"] += int(row["memory"])
            agg["load_ms"] += float(row["load_ms"])
            agg["draw_ms"].append(float(row["draw_ms"]))
        r["totals"] = fmt
        result["apis"][api] = r
    REPORT.mkdir(parents=True, exist_ok=True)
    (REPORT / "astc_hdr_device_bench.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    log(json.dumps({a: v["totals"] for a, v in result["apis"].items()}, indent=1))
    return result
