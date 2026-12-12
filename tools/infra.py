"""Locate and extract Unity Hub's Android tool archives into this workspace."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import os
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DEPS = ROOT / "deps"
SDK = DEPS / "sdk"
NDK = DEPS / "android-ndk-r23b"
JDK = DEPS / "jdk11"
VERS = "2022.3.62f2"
EDITOR = DEPS / "unity" / VERS / "Editor"
BUILD_TOOLS = SDK / "build-tools" / "34.0.0"
PLATFORM = SDK / "platforms" / "android-34"
ADB = SDK / "platform-tools" / "adb.exe"
MSVS = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft Visual Studio"
VSWHERE = MSVS / "Installer" / "vswhere.exe"

def vs_install():
    installation = subprocess.check_output([str(VSWHERE), "-latest", "-products", "*",
        "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
        "-property", "installationPath"], text=True).strip()
    if not installation:
        raise ValueError("MSVC x64 não encontrado")
    return Path(installation)

def cmake_tools():
    installations = subprocess.check_output([str(VSWHERE), "-all", "-products", "*",
        "-property", "installationPath"], text=True).splitlines()
    for item in installations:
        tools = Path(item.strip()) / "Common7/IDE/CommonExtensions/Microsoft/CMake"
        if (tools/"CMake/bin/cmake.exe").is_file() and (tools/"Ninja/ninja.exe").is_file():
            return tools
    raise ValueError("CMake e Ninja do Visual Studio n?o encontrados")

def extract_one(cache, pattern, destination, prefix, marker):
    if (destination / marker).is_file():
        return str(destination)
    found = sorted(cache.glob(pattern))
    if len(found) != 1:
        raise ValueError(f"Arquivo do Unity Hub ausente ou ambíguo: {pattern}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = destination.with_name(destination.name + ".unpacking")
    staging.mkdir(exist_ok=True)
    with zipfile.ZipFile(found[0]) as z:
        for entry in z.infolist():
            name = entry.filename.replace("\\", "/")
            if not name.startswith(prefix):
                continue
            rel = Path(name[len(prefix):])
            if rel.is_absolute() or rel.drive or ".." in rel.parts:
                raise ValueError(f"Caminho inválido em {found[0].name}: {name}")
            target = staging / rel
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(entry) as src, target.open("wb") as dst:
                while data := src.read(1024 * 1024):
                    dst.write(data)
    if not (staging / marker).is_file():
        raise ValueError(f"Conteúdo esperado ausente em {found[0].name}: {marker}")
    staging.rename(destination)
    return str(destination)

def setup():
    cache = Path(os.environ["APPDATA"]) / "UnityHub" / "downloads"
    archives = (
        ("android-ndk-r23b-windows.zip", NDK, "android-ndk-r23b/", "source.properties"),
        ("jdk11.0.14.1-1_*.zip", JDK, "", "bin/java.exe"),
        ("build-tools_r34-windows.zip", BUILD_TOOLS, "android-14/", "aapt2.exe"),
        ("platform-34-ext7_r02.zip", PLATFORM, "android-34/", "android.jar"),
        ("platform-tools_r32.0.0-windows.zip", ADB.parent, "platform-tools/", "adb.exe"),
    )
    with ThreadPoolExecutor(max_workers=4) as workers:
        jobs = [workers.submit(extract_one, cache, *archive) for archive in archives]
        for job in jobs:
            print(job.result(), flush=True)
    tools = cmake_tools()
    env = dict(os.environ, JAVA_HOME=str(JDK), ANDROID_HOME=str(SDK),
               ANDROID_SDK_ROOT=str(SDK), ANDROID_NDK_HOME=str(NDK))
    report = {"sdk": str(SDK), "ndk": (NDK / "source.properties").read_text().splitlines(),
              "java": subprocess.check_output([str(JDK/"bin/java.exe"), "-version"],
                                               stderr=subprocess.STDOUT, text=True, env=env).strip(),
              "cmake": subprocess.check_output([str(tools/"CMake/bin/cmake.exe"), "--version"], text=True).splitlines()[0],
              "ninja": subprocess.check_output([str(tools/"Ninja/ninja.exe"), "--version"], text=True).strip(),
              "adb": subprocess.check_output([str(ADB), "version"], text=True).strip(),
              "source_archives": [path.name for a in archives for path in sorted(cache.glob(a[0]))]}
    (ROOT / "reports").mkdir(exist_ok=True)
    (ROOT/"reports/toolchain.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report

if __name__ == "__main__":
    print(json.dumps(setup(), ensure_ascii=False, indent=2))
