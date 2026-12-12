"""ADB end-to-end checks. Only the two disposable test packages are installed or removed."""
import hashlib
import json
import re
import subprocess
import time
import xml.etree.ElementTree as ET

from infra import ADB
from . import ROOT
from .native_library import FIXTURE, PACKAGE, build

TEST_PACKAGE = PACKAGE + ".test"
TARGET_PACKAGE = "dev.unityrecomp.mobile.unityprobe"
TARGET_ACTIVITY = "com.unity3d.player.UnityPlayerActivity"
REFERENCE = ROOT / "out" / "urm-amongus3d-v18-vulkan-astchdr-arm64.apk"
REPORT = ROOT / "reports" / "among-us-3d" / "native-library-v19.3.json"
DUMP = "/data/local/tmp/urm-native-library-test.xml"


def _adb(*args, check=True):
    return subprocess.run([str(ADB), *map(str, args)], capture_output=True, encoding="utf-8",
                          errors="replace", timeout=35, check=check).stdout.strip()


def _screen(*expected):
    for _ in range(5):
        _adb("shell", "uiautomator", "dump", DUMP, check=False)
        try:
            root = ET.fromstring(_adb("shell", "cat", DUMP, check=False))
        except ET.ParseError:
            continue
        finally:
            _adb("shell", "rm", "-f", DUMP, check=False)
        nodes = {node.attrib["text"]: node.attrib for node in root.iter("node") if node.get("text")}
        if all(any(text.startswith(prefix) for text in nodes) for prefix in expected):
            return nodes
    raise RuntimeError("Expected visible text: " + ", ".join(expected))


def _tap(node):
    if node.get("enabled") != "true":
        raise RuntimeError("The launch control is disabled")
    left, top, right, bottom = (int(value) for value in re.findall(r"\d+", node["bounds"]))
    _adb("shell", "input", "tap", (left + right) // 2, (top + bottom) // 2)


def _target_digest():
    paths = _adb("shell", "pm", "path", TARGET_PACKAGE).splitlines()
    if len(paths) != 1 or not paths[0].startswith("package:"):
        raise RuntimeError("Expected the installed monolithic UnityRecomp APK")
    digest = _adb("shell", "sha256sum", paths[0].removeprefix("package:")).split()[0]
    if re.fullmatch(r"[a-f0-9]{64}", digest) is None:
        raise RuntimeError("Could not hash the installed UnityRecomp build")
    return digest


def run():
    for package in (TEST_PACKAGE, FIXTURE):
        if _adb("shell", "pm", "path", package, check=False):
            raise RuntimeError(f"Test package is already installed: {package}")
    screen, fixture_v1, fixture_v2 = build(test=True)
    results = {}
    temporary = []
    report = {"android_api": int(_adb("shell", "getprop", "ro.build.version.sdk")),
              "package": TARGET_PACKAGE, "activity": TARGET_ACTIVITY, "steam_catalog_app_id": 3168600,
              "tests": results}
    try:
        digest = _target_digest()
        with REFERENCE.open("rb") as apk:
            if digest != hashlib.file_digest(apk, "sha256").hexdigest():
                raise RuntimeError("The installed APK does not match the V18 reference")
        report["installed_apk_sha256"] = digest
        _adb("install", screen)
        temporary.append(TEST_PACKAGE)
        activity = TEST_PACKAGE + "/" + PACKAGE + ".MainActivity"
        _adb("shell", "am", "start", "-W", "-n", activity)
        _screen("Versão ARM64 nativa instalada", "Steam AppID 3168600", "Aplicativo ausente")
        results["recompiled_apk_detected"] = "PASS"
        process = _adb("shell", "pidof", TEST_PACKAGE)
        if not process:
            raise RuntimeError("The library UI did not start")

        _adb("install", fixture_v1)
        temporary.append(FIXTURE)
        nodes = _screen("Aplicativo de teste instalado", "Versão 1.0", "Abrir teste")
        results["own_app_detected"] = "PASS"
        results["own_app_displayed"] = "PASS"
        _tap(nodes["Abrir teste"])
        _screen("Activity de teste aberta")
        results["own_activity_started"] = "PASS"
        _adb("shell", "am", "start", "-W", "-n", activity)
        _screen("Versão 1.0")
        if process != _adb("shell", "pidof", TEST_PACKAGE):
            raise RuntimeError("The library process restarted before the update test")
        _adb("install", "-r", fixture_v2)
        _screen("Aplicativo de teste instalado", "Versão 2.0")
        results["own_app_updated"] = "PASS"
        _adb("uninstall", FIXTURE)
        temporary.remove(FIXTURE)
        nodes = _screen("Aplicativo ausente", "Versão ARM64 nativa instalada", "Abrir versão Android")
        if process != _adb("shell", "pidof", TEST_PACKAGE):
            raise RuntimeError("The library process restarted during package events")
        results["own_app_removed"] = "PASS"

        # Inspect only new log records from tapping the native launch control.
        cursor = _adb("shell", "date", "+%m-%dT%H:%M:%S.000").replace("T", " ")
        _tap(nodes["Abrir versão Android"])
        for _ in range(5):
            logs = _adb("logcat", "-d", "-T", cursor, "-s", "ActivityTaskManager:I", check=False)
            if any("START " in line and TARGET_PACKAGE + "/" + TARGET_ACTIVITY in line
                   and "result code=0" in line for line in logs.splitlines()):
                break
            time.sleep(1)
        else:
            raise RuntimeError("No successful ActivityTaskManager launch for the installed target")
        results["recompiled_activity_started"] = "PASS"
        if _target_digest() != digest:
            raise RuntimeError("The installed UnityRecomp APK changed")
        results["recompiled_apk_unchanged"] = "PASS"
        report["result"] = "PASS"
    except (RuntimeError, subprocess.SubprocessError) as error:
        report["result"] = "FAIL"
        report["failure"] = str(error)
        raise
    finally:
        for package in reversed(temporary):
            _adb("uninstall", package, check=False)
        REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report
