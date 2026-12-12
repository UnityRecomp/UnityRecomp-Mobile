"""Run the procedural Unity diagnostics and compare Android backends with D3D11."""
import json
import os
import re
import shutil
from statistics import mean
from time import monotonic, sleep

from . import shader_probe as P


def build(log=print):
    from infra import SDK, NDK, JDK

    P.sync_sample()
    env = dict(os.environ, URM_OUT=str(P.OUT), URM_APK=str(P.OUT / "shaderprobe.apk"),
               JAVA_HOME=str(JDK), ANDROID_SDK_ROOT=str(SDK), ANDROID_NDK_HOME=str(NDK))
    P._editor("BuildShaderProbe.Android", "Android", env, log, P.OUT / "editor_diagnostic_build.log")


def run(log=print, windows_only=False, device_only=False):
    from PIL import Image
    import numpy as np
    from .difftest import adb

    def thermal_sample():
        status = adb("shell", "dumpsys", "thermalservice", check=False).stdout
        battery = adb("shell", "dumpsys", "battery", check=False).stdout
        thermal = re.search(r"Thermal Status:\s*(\d+)", status, re.IGNORECASE)
        temperature = re.search(r"^\s*temperature:\s*(\d+)\s*$", battery, re.MULTILINE)
        return {"android_thermal_status": int(thermal[1]) if thermal else None,
                "battery_temperature_c": int(temperature[1]) / 10 if temperature else None}

    name = "diagnostic_v11"
    folder = P.OUT / "cases" / name
    for platform in ("win64", "android"):
        (folder / platform).mkdir(parents=True, exist_ok=True)
    reference = folder / "win64" / P.API_DIR["d3d11"]
    (folder / "android/diagnostic.txt").touch()
    if not device_only:
        if reference.exists():
            shutil.rmtree(reference)
        P._editor("BuildShaderProbe.WindowsDiagnostic", "Win64", dict(os.environ, URM_CASES=str(folder / "win64")),
                  log, folder / "win64/editor.log", graphics=True)
    if not (reference / "done.txt").exists():
        raise RuntimeError("D3D11 diagnostic did not complete")
    if windows_only:
        return
    result = {}
    for api in ("vulkan", "gles3"):
        before = thermal_sample()
        run = P.run_android(name, api, log, timeout=120)
        after = thermal_sample()
        if not run["finished"]:
            result[api] = {"completed": False}
            continue
        output = folder / "android" / P.API_DIR[api]
        samples = [float(x) for x in (output / "timings.txt").read_text().split()]
        frame_ms = sorted(samples)
        load, memory, graphics, instancing, width, height = (output / "stats.txt").read_text().split()
        entry = result[api] = {
            "completed": True, "backend": (output / "done.txt").read_text(),
            "samples": len(frame_ms), "mean_fps": 1000 / mean(frame_ms), "mean_frame_ms": mean(frame_ms),
            "thermal_before": before, "thermal_after": after,
            "duration_seconds": sum(samples) / 1000,
            "first_half_mean_ms": mean(samples[:len(samples) // 2]),
            "last_half_mean_ms": mean(samples[len(samples) // 2:]),
            "p95_frame_ms": frame_ms[(95 * len(frame_ms) + 99) // 100 - 1], "max_frame_ms": max(frame_ms),
            "scene_construction_ms": float(load), "unity_allocated_bytes": int(memory),
            "unity_graphics_driver_bytes": int(graphics), "instancing_supported": instancing == "True",
            "resolution": [int(width), int(height)], "captures": {},
        }
        for snapshot in sorted(x.stem for x in reference.glob("*.png")):
            a = np.asarray(Image.open(reference / f"{snapshot}.png").convert("RGB"), dtype=np.int16)
            b = np.asarray(Image.open(output / f"{snapshot}.png").convert("RGB"), dtype=np.int16)
            delta = np.abs(a - b)
            peak = delta.max(axis=2)
            Image.fromarray(np.minimum(delta * 4, 255).astype(np.uint8)).save(output / f"{snapshot}_diff.png")
            entry["captures"][snapshot] = {
                "pixels": int(peak.size), "pixels_changed": int(np.count_nonzero(peak)),
                "pixels_over_tolerance": int(np.count_nonzero(peak > P.PIXEL_TOLERANCE)),
                "max_channel_delta": int(peak.max()), "mean_abs_channel_delta": float(delta.mean()),
                "reference": str(reference / f"{snapshot}.png"), "result": str(output / f"{snapshot}.png"),
                "diff_4x": str(output / f"{snapshot}_diff.png"),
            }
        base = entry["captures"]["reactor"]["pixels_over_tolerance"]
        entry["ablation_pixel_delta"] = {
            key: value["pixels_over_tolerance"] - base for key, value in entry["captures"].items()
            if key.startswith(("reactor_no_", "reactor_low_"))
        }
    path = P.REPORT / "diagnostics_v11.json"
    path.write_text(json.dumps(result, indent=1), encoding="utf-8")
    log(json.dumps(result, indent=1))
    if any(not entry["completed"] for entry in result.values()):
        raise RuntimeError("one or more diagnostics did not reach the completion marker")


def start_touch(log=print):
    from .difftest import adb

    folder = P.OUT / "cases/touch"
    folder.mkdir(parents=True, exist_ok=True)
    marker = folder / "touch.txt"
    marker.touch()
    P.ensure_android_install()
    adb("shell", "am", "force-stop", P.PACKAGE)
    adb("shell", "mkdir", "-p", P.DEVICE_DIR)
    adb("shell", "rm", "-f", f"{P.DEVICE_DIR}/platform.txt")
    adb("push", str(marker), f"{P.DEVICE_DIR}/touch.txt")
    adb("logcat", "-c")
    adb("shell", "am", "start", "-W", "-n", P.PACKAGE + "/com.unity3d.player.UnityPlayerActivity",
        "-e", "unity", P.API_ARG["vulkan"])
    deadline = monotonic() + 15
    while monotonic() < deadline and not adb("shell", "pidof", P.PACKAGE, check=False).stdout.strip():
        sleep(0.5)
    log("Touch scene launched on Android")


def platform(log=print):
    name = "platform_v11"
    folder = P.OUT / "cases" / name / "android"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "platform.txt").touch()
    run = P.run_android(name, "vulkan", log, timeout=50)
    output = folder / P.API_DIR["vulkan"] / "platform_results.txt"
    if not run["finished"] or not output.is_file():
        raise RuntimeError("platform diagnostic did not finish")
    rows = dict(line.split() for line in output.read_text().splitlines())
    backend, geometry, uav = output.with_name("graphics_capabilities.txt").read_text().split()
    result = {"tests": rows, "backend": backend, "geometry_shaders": geometry == "True",
              "random_write_targets": int(uav)}
    (P.REPORT.parent / "platform_v11.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    log(json.dumps(result))
    if not rows or any(status != "PASS" for status in rows.values()):
        raise RuntimeError("one or more platform probes failed")
