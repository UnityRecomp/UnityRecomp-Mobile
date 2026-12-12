import os
import re
import shutil
import subprocess
import zipfile
from ctypes import CDLL

from infra import ROOT, SDK, NDK, JDK, EDITOR
from infra import cmake_tools, BUILD_TOOLS
from apk_probe import elf_report
import sample

WORK = ROOT / "work/call-apk"
NATIVE = WORK / "native"
PROJECT = WORK / "unity"
OLD = ROOT / "work/native-sample"
CALL = ROOT / "work/call-probe"

APK = ROOT / "out/urm-unity-call-probe-arm64.apk"
PACKAGE = "dev.unityrecomp.mobile.callprobe"

FUNCTIONS = (
    "call_once",
    "call_nested",
    "call_flags",
)

NATIVE.mkdir(parents=True, exist_ok=True)

def run(args, env=None):
    subprocess.run(
        [str(x) for x in args],
        cwd=ROOT,
        env=env,
        check=True,
    )

# Preserve the original generated code.
for source in (
    OLD / "translated.cpp",
    CALL / "translated_call.cpp",
    ROOT / "tools/x64_state.hpp",
    ROOT / "samples/android/probe.cpp",
):
    shutil.copy2(source, NATIVE / source.name)

# Reuse the original 2712 vectors.
header = (OLD / "oracle_cases.hpp").read_text(
    encoding="utf-8-sig"
)

base_count = len(re.findall(
    r"^\s*\{\s*&urm_", header, re.M
))

assert base_count == 2712, base_count

declarations = ""

for name in FUNCTIONS:
    declarations += (
        f'extern "C" urm::U urm_{name}'
        '(urm::U,urm::U,urm::U,urm::U);\n'
    )

assert header.count("using Function =") == 1

header = header.replace(
    "using Function =",
    declarations + "using Function =",
    1,
)

# Generate reference vectors for direct CALL.
guest = CDLL(str(CALL / "oracle_call.dll"))
host = CDLL(str(CALL / "translated_call.dll"))

rows = []
count = 0

for name in FUNCTIONS:
    reference = sample.signature(guest, name)
    candidate = sample.signature(
        host, "urm_" + name
    )

    for args in sample.vectors():
        expected = reference(*args)
        actual = candidate(*args)

        assert expected == actual, (
            name, args, expected, actual
        )

        values = ",".join(
            f"{v:#x}ULL"
            for v in (*args, expected)
        )

        rows.append(
            f"    {{ &urm_{name}, {values} }},\n"
        )

        count += 1

    print("PASS:", name)

assert count == 1356, count

end = header.rfind("};")
assert end >= 0
assert not header[end + 2:].strip()

header = (
    header[:end]
    + "".join(rows)
    + header[end:]
)

(NATIVE / "oracle_cases.hpp").write_text(
    header, encoding="ascii"
)

print("TOTAL VECTORS:", base_count + count)

# Compile both translators for Android ARM64.
(NATIVE / "CMakeLists.txt").write_text(
    """
cmake_minimum_required(VERSION 3.16)
project(urmcallprobe LANGUAGES CXX)

add_library(urmprobe SHARED
    probe.cpp
    translated.cpp
    translated_call.cpp
)

target_compile_features(
    urmprobe PRIVATE cxx_std_17
)

target_include_directories(
    urmprobe PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
)

target_compile_options(
    urmprobe PRIVATE -fno-fast-math
)

target_link_libraries(urmprobe PRIVATE log)

target_link_options(
    urmprobe PRIVATE
    "-Wl,-z,max-page-size=16384"
    "-Wl,--no-undefined"
)
""",
    encoding="ascii",
)

tools = cmake_tools()
cmake = tools / "CMake/bin/cmake.exe"
ninja = tools / "Ninja/ninja.exe"
binary = NATIVE / "build"

run([
    cmake,
    "-S", NATIVE,
    "-B", binary,
    "-G", "Ninja",
    f"-DCMAKE_MAKE_PROGRAM={ninja}",
    f"-DCMAKE_TOOLCHAIN_FILE={NDK / 'build/cmake/android.toolchain.cmake'}",
    "-DANDROID_ABI=arm64-v8a",
    "-DANDROID_PLATFORM=android-23",
    "-DANDROID_STL=c++_static",
    "-DCMAKE_BUILD_TYPE=Release",
])

run([cmake, "--build", binary])

lib = binary / "liburmprobe.so"

print("ELF:", elf_report(lib))

# Create an independent Unity project.
for folder in (
    "Assets",
    "Packages",
    "ProjectSettings",
):
    shutil.copytree(
        ROOT / "samples/unity" / folder,
        PROJECT / folder,
        dirs_exist_ok=True,
    )

# Change package ID only in the copied project.
editor_script = (
    PROJECT / "Assets/Editor/BuildProbe.cs"
)

cs = editor_script.read_text(
    encoding="utf-8-sig"
)

patterns = [
    r'(PlayerSettings\s*\.\s*SetApplicationIdentifier\s*\(\s*BuildTargetGroup\s*\.\s*Android\s*,\s*")[^"]+(")',
    r'(PlayerSettings\s*\.\s*applicationIdentifier\s*=\s*")[^"]+(")',
]

changes = 0

for pattern in patterns:
    cs, n = re.subn(
        pattern,
        lambda m: m.group(1)
        + PACKAGE
        + m.group(2),
        cs,
    )
    changes += n

if not changes:
    raise RuntimeError(
        "Package assignment not found. "
        "Send BuildProbe.cs for inspection."
    )

editor_script.write_text(
    cs, encoding="utf-8"
)

plugin = (
    PROJECT
    / "Assets/Plugins/Android/arm64-v8a"
    / "liburmprobe.so"
)

plugin.parent.mkdir(
    parents=True, exist_ok=True
)

shutil.copy2(lib, plugin)

pending = APK.with_name(
    "urm-unity-call-probe-pending.apk"
)

if pending.exists():
    pending.unlink()

log = WORK / "unity-call-probe.log"

env = dict(
    os.environ,
    URM_SDK=str(SDK),
    URM_NDK=str(NDK),
    URM_JDK=str(JDK),
    URM_UNITY_APK=str(pending),
    JAVA_HOME=str(JDK),
    ANDROID_SDK_ROOT=str(SDK),
    ANDROID_NDK_HOME=str(NDK),
)

run([
    EDITOR / "Unity.exe",
    "-batchmode",
    "-nographics",
    "-quit",
    "-projectPath", PROJECT,
    "-buildTarget", "Android",
    "-executeMethod", "BuildProbe.Android",
    "-logFile", log,
], env=env)

# Validate APK contents and package ID.
with zipfile.ZipFile(pending) as z:
    assert z.testzip() is None

    libraries = [
        n for n in z.namelist()
        if n.endswith(".so")
    ]

    assert all(
        n.startswith("lib/arm64-v8a/")
        for n in libraries
    )

    for name in (
        "libunity.so",
        "libil2cpp.so",
        "liburmprobe.so",
    ):
        assert (
            "lib/arm64-v8a/" + name
        ) in libraries

badging = subprocess.check_output([
    str(BUILD_TOOLS / "aapt2.exe"),
    "dump", "badging", str(pending)
], text=True, errors="replace")

assert f"package: name='{PACKAGE}'" in badging

run([
    JDK / "bin/java.exe",
    "-jar",
    BUILD_TOOLS / "lib/apksigner.jar",
    "verify", "--verbose", pending,
])

pending.replace(APK)

print()
print("APK BUILD PASSED")
print("EXPECTED ARM64 VECTORS: 4068")
print("DEVICE VALIDATION: PENDING")
print(APK)
