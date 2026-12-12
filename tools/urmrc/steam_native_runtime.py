"""Audit the public Android Steamworks SDK and run isolated ARM64 diagnostics."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
import uuid
import zipfile

from apk_probe import WORK as SIGN_WORK, jdk, sign, tool
from elftools.elf.elffile import ELFFile
from infra import BUILD_TOOLS, PLATFORM
import pefile

from . import ROOT
from .difftest import ADB, NDK_BIN, compile_android

SOURCE = ROOT / "samples/steam-native-runtime"
WORK = ROOT / "work/steam-native-runtime"
REPORT_DIR = ROOT / "reports/among-us-3d/steam"
APK = ROOT / "out/urm-steam-native-probe.apk"
PACKAGE = "dev.unityrecomp.mobile.steamprobe"
INVENTORY = REPORT_DIR / "INVENTARIO_V19_2.md"
DECLARATION = re.compile(r"^S_API\s+(.+?)\b((?:SteamAPI_|SteamInternal_)\w+)\s*\(([^;]*)\);", re.M)
EXTRA = (
    "SteamAPI_InitFlat", "SteamInternal_SteamAPI_Init", "SteamInternal_GameServer_Init_V2",
    "SteamAPI_SteamUser_v023", "SteamAPI_ISteamUser_GetAuthSessionTicket",
    "SteamAPI_ISteamUser_GetAuthTicketForWebApi", "SteamAPI_SteamApps_v008",
    "SteamAPI_ISteamApps_BIsSubscribedApp",
)


def _adb(*args, check=True):
    return subprocess.run([str(ADB), *map(str, args)], capture_output=True, encoding="utf-8",
                          errors="replace", timeout=35, check=check)


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def reference():
    entries = {}
    for line in INVENTORY.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^\| `(.+?)\b((?:SteamAPI_|SteamInternal_)\w+)\((.*)\)` \|", line)
        if match:
            result, name, params = match.groups()
            entries[name] = _signature(result, params)
    if len(entries) != 69:
        raise RuntimeError("The V19.2 reference inventory did not contain 69 distinct symbols")
    return entries


def _signature(result, params):
    return re.sub(r"\s+", "", result.replace("S_CALLTYPE", "") + "(" + params + ")")


def _declarations(headers):
    declarations = {}
    for path in sorted(headers.glob("*.h")):
        for result, name, params in DECLARATION.findall(path.read_text(encoding="latin-1")):
            declarations[name] = _signature(result, params)
    return declarations


def _audit_elf(path, catalog):
    with path.open("rb") as binary:
        elf = ELFFile(binary)
        dynamic = elf.get_section_by_name(".dynamic")
        dependencies = [tag.needed for tag in dynamic.iter_tags("DT_NEEDED")]
        symbols = {symbol.name for symbol in elf.get_section_by_name(".dynsym").iter_symbols()
                   if symbol["st_shndx"] != "SHN_UNDEF" and
                   symbol["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK") and
                   symbol["st_other"]["visibility"] in ("STV_DEFAULT", "STV_PROTECTED")}
        return {
            "sha256": _sha(path), "machine": elf.header["e_machine"], "bits": elf.elfclass,
            "needed": dependencies, "match": len(catalog.keys() & symbols),
            "missing": sorted(catalog.keys() - symbols),
            "additional_session_exports": {symbol: symbol in symbols for symbol in EXTRA},
        }, symbols


def _audit_sdk(sdk, catalog):
    headers = sdk / "public/steam"
    redistributables = sdk / "redistributable_bin"
    declarations = _declarations(headers)
    result = {"header_signatures": {}, "platforms": {}}
    windows = redistributables / "win64/steam_api64.dll"
    with pefile.PE(str(windows)) as pe:
        win_symbols = {export.name.decode("ascii") for export in pe.DIRECTORY_ENTRY_EXPORT.symbols if export.name}
    result["platforms"]["win64"] = {
        "sha256": _sha(windows), "match": len(catalog.keys() & win_symbols),
        "missing": sorted(catalog.keys() - win_symbols),
    }
    surfaces = {}
    for platform in ("androidarm64", "linuxarm64"):
        result["platforms"][platform], surfaces[platform] = _audit_elf(
            redistributables / platform / "libsteam_api.so", catalog)
    for name in catalog:
        result["header_signatures"][name] = {
            "comparison": ("missing_declaration" if name not in declarations else
                           "same_text_ignoring_spacing" if declarations[name] == catalog[name] else "changed_text"),
            "android_export": name in surfaces["androidarm64"],
            "linux_export": name in surfaces["linuxarm64"],
            "windows_export": name in win_symbols,
        }
    return result


def _read_probe(stdout, expected_missing):
    tests = dict(re.findall(r"^TEST (\w+) (PASS|FAIL)$", stdout, re.M))
    missing = sorted(re.findall(r"^MISSING (\w+)$", stdout, re.M))
    client = re.search(r"^CLIENT ([01])$", stdout, re.M)
    init = re.search(r"^INIT (\d+)$", stdout, re.M)
    lines = stdout.splitlines()
    return {
        "tests": tests, "missing": missing,
        "dynamic_exports_match_static": missing == expected_missing if tests.get("android_elf_load") == "PASS" else None,
        "steam_running": client[1] == "1" if client else None,
        "init_flat_result": int(init[1]) if init else None,
        "diagnostic": next((line[11:] for line in lines if line.startswith("DIAGNOSTIC ")), None),
        "loader_error": next((line[7:] for line in lines if line.startswith("LOADER ")), None),
        "abi": next((line[4:] for line in lines if line.startswith("ABI ")), None),
        "local_calls": next((line[12:] for line in lines if line.startswith("LOCAL_CALLS ")), None),
    }


def _run_cli(binary, library, expected_missing, with_cpp_runtime):
    mkdir = _adb("shell", "mktemp", "-d", "/data/local/tmp/urm-steam-native.XXXXXX").stdout.strip()
    if not re.fullmatch(r"/data/local/tmp/urm-steam-native\.[A-Za-z0-9]+", mkdir):
        raise RuntimeError("Unexpected Android temporary directory")
    try:
        _adb("push", binary, mkdir + "/probe")
        _adb("push", library, mkdir + "/libsteam_api.so")
        _adb("shell", "chmod", "755", mkdir + "/probe")
        exec_command = [f"LD_LIBRARY_PATH={mkdir}", mkdir + "/probe", mkdir + "/libsteam_api.so"]
        def execute():
            observed = _adb("shell", *exec_command, check=False)
            result = _read_probe(observed.stdout, expected_missing)
            result["exit_code"] = observed.returncode
            return result

        independent = execute()
        if not with_cpp_runtime:
            return {"sdk_only": independent}
        runtime = NDK_BIN.parent / "sysroot/usr/lib/aarch64-linux-android/libc++_shared.so"
        _adb("push", runtime, mkdir + "/libc++_shared.so")
        supported = execute()
        return {"sdk_only": independent, "with_ndk_cpp_runtime": supported}
    finally:
        _adb("shell", "rm", "-f", *(mkdir + "/" + f for f in ("probe", "libsteam_api.so", "libc++_shared.so")), check=False)
        _adb("shell", "rmdir", mkdir, check=False)


def _build_apk(library, probe_lib):
    APK.parent.mkdir(parents=True, exist_ok=True)
    SIGN_WORK.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="apk-", dir=WORK) as work:
        work = Path(work)
        jar = PLATFORM / "android.jar"
        classes = work / "classes"
        classes.mkdir()
        code = work / "classes.jar"
        dex = work / "dex"
        dex.mkdir()
        raw = work / "unsigned.apk"
        aligned = work / "aligned.apk"
        for command in (
            [jdk("javac"), "--release", "8", "-encoding", "UTF-8", "-cp", jar, "-d", classes, SOURCE / "MainActivity.java"],
            [jdk("jar"), "cf", code, "-C", classes, "."],
            [jdk("java"), "-cp", BUILD_TOOLS / "lib/d8.jar", "com.android.tools.r8.D8",
             "--release", "--min-api", "28", "--lib", jar, "--output", dex, code],
            [tool("aapt2"), "link", "-I", jar, "--manifest", SOURCE / "AndroidManifest.xml", "-o", raw],
        ):
            subprocess.run(list(map(str, command)), check=True)
        with zipfile.ZipFile(raw, "a", compression=zipfile.ZIP_DEFLATED) as zip:
            zip.write(dex / "classes.dex", "classes.dex")
            zip.write(probe_lib, "lib/arm64-v8a/liburm_steam_probe.so")
            zip.write(library, "lib/arm64-v8a/libsteam_api.so")
        subprocess.run([tool("zipalign"), "-f", "4", raw, aligned], check=True)
        sign(aligned, APK)


def _run_apk(expected_missing):
    if _adb("shell", "pm", "path", PACKAGE, check=False).stdout.strip():
        raise RuntimeError("The probe package is already installed")
    stamp = _adb("shell", "date", "+%m-%dT%H:%M:%S.000").stdout.strip().replace("T", " ")
    _adb("install", APK)
    try:
        _adb("shell", "am", "start", "-W", "-n", PACKAGE + "/.MainActivity")
        for _ in range(5):
            lines = _adb("logcat", "-d", "-T", stamp, "-v", "brief", "-s", "URMSteamProbe:I").stdout
            messages = [match[1] for match in re.finditer(r"^I/URMSteamProbe\(\s*\d+\): (.*)$", lines, re.M)]
            if "END" in messages:
                return _read_probe("\n".join(messages), expected_missing)
            time.sleep(1)
        raise RuntimeError("No completed diagnostic from the Android application")
    finally:
        _adb("uninstall", PACKAGE, check=False)


def run(sdk163, sdk165a, static_only=False):
    catalog = reference()
    WORK.mkdir(parents=True, exist_ok=True)
    result = {"reference_exports": len(catalog), "sdks": {}}
    for version, path in (("1.63", sdk163), ("1.65a", sdk165a)):
        result["sdks"][version] = _audit_sdk(path, catalog)
    if not static_only:
        header = WORK / "inventory_symbols.inc"
        entries = "".join(f'    "{name}",\n' for name in sorted(catalog))
        header.write_text("constexpr const char* reference_symbols[] = {\n" + entries + "};\n", encoding="ascii")
        flags = ["-D_LINUX"]
        binary = WORK / "steam-native-probe"
        compile_android([SOURCE / "probe.cpp"], WORK / "obj", binary, [sdk163 / "public", WORK],
                        extra_flags=flags)
        for version, sdk in (("1.63", sdk163), ("1.65a", sdk165a)):
            surface = result["sdks"][version]["platforms"]["androidarm64"]
            library = sdk / "redistributable_bin/androidarm64/libsteam_api.so"
            result["sdks"][version]["cli"] = _run_cli(binary, library, surface["missing"],
                                                      "libc++_shared.so" in surface["needed"])
        probe_lib = WORK / "liburm_steam_probe.so"
        compile_android([SOURCE / "probe.cpp"], WORK / "obj", probe_lib, [sdk165a / "public", WORK],
                        link_shared=True, extra_flags=flags + ["-DURM_STEAM_PROBE_JNI"])
        _build_apk(library, probe_lib)
        result["android_api"] = int(_adb("shell", "getprop", "ro.build.version.sdk").stdout.strip())
        result["apk"] = _run_apk(surface["missing"])
        result["apk"]["sha256"] = _sha(APK)
    output = REPORT_DIR / ("steam-native-v19.6-static.json" if static_only else "steam-native-v19.6.json")
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return output
