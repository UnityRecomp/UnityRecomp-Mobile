"""V16: status of each native plugin of Among Us 3D on Android, from the V8 inventory (plugins_report.json:
exports, imports, P/Invoke references from GameAssembly) plus device evidence where it exists.

Statuses follow MASTER_STATUS: PASS (ARM64 build validated on the phone), NOT_TESTED (portable, not yet built or
validated), BLOCKED (needs a vendor's Android binary and/or the publisher's service credentials: never simulated),
NOT_APPLICABLE (Windows/XR-only or replaced by an Android system component), PARTIAL.
"""
from __future__ import annotations
import json

from . import ROOT

INVENTORY = ROOT / "reports/among-us-3d/plugins/plugins_report.json"
REPORT = ROOT / "reports/among-us-3d/plugins/plugins_v16.json"

DEVICE_PROBE = "work/among-us-3d/android-plugins/plugin_probe_device.log"
LOOPBACK = "work/libil2cpp/boot_output_native_plugins.txt"

STATUS = {
    "nanosockets.dll": ("PASS", "ARM64 build; game's own NanoSockets P/Invoke UDP loopback on the phone (boot stage 11)", LOOPBACK),
    "opus.dll": ("PASS", "ARM64 build; float encode/decode on the phone", DEVICE_PROBE),
    "fvad.dll": ("PASS", "ARM64 build; voice activity detection on the phone", DEVICE_PROBE),
    "opusenc.dll": ("NOT_TESTED", "open source; no P/Invoke from GameAssembly (dependency of a vendor SDK)", None),
    "libcurl.dll": ("NOT_TESTED", "open source; no P/Invoke from GameAssembly (dependency of a vendor SDK)", None),
    "openh264-4.dll": ("NOT_TESTED", "Cisco publishes ARM64 builds; no P/Invoke from GameAssembly (VolcEngine dependency)", None),
    "RTCFFmpeg.dll": ("NOT_TESTED", "no P/Invoke from GameAssembly (VolcEngine dependency)", None),
    "steam_api64.dll": ("BLOCKED", "Steamworks has no Android SDK; licensing/identity must not be bypassed or faked", None),
    "EOSSDK-Win64-Shipping.dll": ("BLOCKED", "needs Epic's Android EOS SDK and the game's EOS product credentials (publisher)", None),
    "libtox.dll": ("BLOCKED", "ToxMod by Modulate (proprietary voice moderation; api.modulate.ai, instance token) - "
                              "not the open-source Tox protocol as labelled in V8; needs the vendor's Android SDK and "
                              "the publisher's service token", None),
    "AudioIn.dll": ("BLOCKED", "Photon Voice microphone capture (Photon_Audio_In_*); the vendor ships an Android build "
                               "in the Photon Voice package, which is not in the Steam install", None),
    "AudioPluginPhotonVoice.dll": ("BLOCKED", "Photon Voice vendor plugin; Android build from the vendor package", None),
    "opus_egpv.dll": ("BLOCKED", "Photon Voice's Opus variant; Android build from the vendor package", None),
    "webrtc-audio.dll": ("BLOCKED", "Photon Voice WebRTC audio processing; Android build from the vendor package", None),
    "VolcEngineRTC.dll": ("BLOCKED", "licensed VolcEngine RTC SDK; vendor Android SDK and app credentials required", None),
    "lib_burst_generated.dll": ("PARTIAL", "Burst AOT code for Win64; Burst falls back to the IL2CPP-compiled managed "
                                           "jobs when the library is absent - to be confirmed in game", None),
    "libEGL.dll": ("NOT_APPLICABLE", "ANGLE for Windows; Android has native EGL", None),
    "libGLESv2.dll": ("NOT_APPLICABLE", "ANGLE for Windows; Android has native GLES/Vulkan", None),
    "pthreadVC2.dll": ("NOT_APPLICABLE", "pthreads-win32; Bionic pthreads", None),
    "ucrtbased.dll": ("NOT_APPLICABLE", "debug UCRT; the CRT is statically translated inside GameAssembly", None),
    "zlib1.dll": ("NOT_APPLICABLE", "Android provides libz", None),
    "xaudio2_9redist.dll": ("NOT_APPLICABLE", "Windows audio backend; Unity's Android backend is used", None),
    "steam_api.dll": ("NOT_APPLICABLE", "x86 Steamworks, not loaded by the x64 player", None),
    "UnityMockHMD.dll": ("NOT_APPLICABLE", "Unity XR test HMD; not used for flat-screen play", None),
    "libpxrplatformloader.dll": ("NOT_APPLICABLE", "Pico XR headset", None),
    "PicoAmbisonicDecoder.dll": ("NOT_APPLICABLE", "Pico XR audio", None),
    "PicoSpatializer.dll": ("NOT_APPLICABLE", "Pico XR audio", None),
}


def run(log=print):
    inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    rows, missing = [], []
    for item in inventory:
        name = item["plugin"].replace("\\", "/").split("/")[-1]
        if name not in STATUS:
            missing.append(name)
            continue
        status, evidence, ref = STATUS[name]
        rows.append({"plugin": name, "machine": item["machine"], "pinvoke_refs": item["referenced_by_gameassembly"],
                     "exports": item["exports"], "status": status, "evidence": evidence, "ref": ref})
    if missing:
        raise RuntimeError(f"plugins without a V16 status: {missing}")
    totals = {}
    for r in rows:
        totals[r["status"]] = totals.get(r["status"], 0) + 1
    REPORT.write_text(json.dumps({"totals": totals, "plugins": rows}, indent=1, ensure_ascii=False), encoding="utf-8")
    log("[plugins] " + json.dumps(totals))
    return rows
