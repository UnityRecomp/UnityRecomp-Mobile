"""Compare boot of the paired RGBAHalf and ASTC HDR APKs on an attached Android device."""
import json
import re
from statistics import median

from . import game_apk as G


def boot_events(logs):
    def event_time(marker):
        for line in logs.splitlines():
            if marker not in line or " Unity " not in line:
                continue
            stamp = re.match(r"\d\d-\d\d (\d\d):(\d\d):(\d\d)\.(\d\d\d)", line)
            if stamp:
                h, m, s, ms = map(int, stamp.groups())
                return (h * 3600 + m * 60 + s) * 1000 + ms
        return None

    vulkan = event_time("[Vulkan init]")
    entitlement = event_time("EntitlementFailure:")
    quit_event = event_time("Application Quit")
    delay = (entitlement - vulkan) % 86400000 if entitlement is not None and vulkan is not None else None
    return {"vulkan_to_entitlement_ms": delay, "unity_reported_quit": quit_event is not None}


def run(log=print, repetitions=3, optimized_first=False):
    if repetitions < 1:
        raise ValueError("at least one repetition is required")
    target = G.WORK / "benchmark-v10"
    target.mkdir(exist_ok=True)
    capabilities = G.adb("shell", "cmd", "gpu", "vkjson").stdout
    if not G.supports_astc_hdr(capabilities):
        raise RuntimeError("the attached device does not report Vulkan ASTC HDR texture support")
    result = {"device": G.adb("shell", "getprop", "ro.product.model").stdout.strip(), "variants": {}}
    path = G.ROOT / "reports/among-us-3d/apk_benchmark_v10.json"
    result["apk_bytes_saved"] = G.OUT.stat().st_size - G.OUT_ASTC.stat().st_size
    variants = [("rgbahalf", G.OUT), ("astc_hdr", G.OUT_ASTC)]
    if optimized_first:
        variants.reverse()
    for variant, apk in variants:
        G.adb("install", "-r", str(apk))
        trials = []
        for index in range(repetitions):
            G.adb("shell", "am", "force-stop", G.PACKAGE)
            G.adb("logcat", "-c")
            launch = G.adb("shell", "am", "start", "-W", "-n", f"{G.PACKAGE}/{G.ACTIVITY}").stdout
            mem = G.adb("shell", f"for i in $(seq 1 24); do "
                        f"pidof {G.PACKAGE} >/dev/null || break; "
                        f"dumpsys meminfo {G.PACKAGE}; sleep 0.55; done", check=False).stdout
            logs = G.adb("logcat", "-d", "-v", "threadtime").stdout
            prefix = target / f"{variant}-{index + 1}"
            prefix.with_suffix(".launch.txt").write_text(launch, encoding="utf-8")
            prefix.with_suffix(".meminfo.txt").write_text(mem, encoding="utf-8")
            prefix.with_suffix(".logcat.txt").write_text(logs, encoding="utf-8")
            timing = re.search(r"^TotalTime:\s*(\d+)", launch, re.M)
            pss = [int(x) for x in re.findall(r"TOTAL PSS:\s*(\d+)", mem)]
            graphics = [int(x) for x in re.findall(r"^\s*Graphics:\s*(\d+)", mem, re.M)]
            crash = bool(re.search(r"Fatal signal.*\(UnityMain\)|FATAL EXCEPTION: UnityMain", logs))
            trial = {
                "activity_total_ms": int(timing[1]) if timing else None,
                "android_total_pss_peak_kib": max(pss, default=None),
                "android_graphics_pss_peak_kib": max(graphics, default=None),
                "samples": len(pss), "vulkan_reported": "[Vulkan init]" in logs,
                "entitlement_failure": "EntitlementFailure" in logs,
                "fatal_unity_signal": crash,
                "still_running": bool(G.adb("shell", "pidof", G.PACKAGE, check=False).stdout.strip()),
                **boot_events(logs),
            }
            trials.append(trial)
            log(f"[{variant} {index + 1}] {json.dumps(trial)}")
        medians = {}
        for key in ("activity_total_ms", "vulkan_to_entitlement_ms", "android_total_pss_peak_kib",
                    "android_graphics_pss_peak_kib"):
            observed = [trial[key] for trial in trials if trial[key] is not None]
            medians[key] = median(observed) if observed else None
        result["variants"][variant] = {"apk_bytes": apk.stat().st_size, "trials": trials, "medians": medians}
        path.write_text(json.dumps(result, indent=1), encoding="utf-8")
    return result
