"""Build the independent Android library screen and its optional test fixture."""
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile

from apk_probe import WORK as SIGN_WORK, jdk, sign, tool
from infra import PLATFORM, BUILD_TOOLS
from . import ROOT

PROJECT = ROOT / "samples" / "native-library"
OUT = ROOT / "out"
WORK = ROOT / "work" / "native-library"
PACKAGE = "dev.unityrecomp.mobile.nativelibrary"
FIXTURE = "dev.unityrecomp.mobile.nativefixture"
ANDROID = "{http://schemas.android.com/apk/res/android}"


def _build(directory, work, sources, destination, version, fixture=False, test=False):
    manifest = ET.parse(directory / "AndroidManifest.xml")
    manifest.getroot().set(ANDROID + "versionCode", str(version))
    if fixture:
        manifest.getroot().set(ANDROID + "versionName", f"{version}.0")
    elif test:
        manifest.getroot().set("package", PACKAGE + ".test")
        ET.SubElement(manifest.find("queries"), "package", {ANDROID + "name": FIXTURE})
    manifest_path = work / "AndroidManifest.xml"
    manifest.write(manifest_path, encoding="utf-8", xml_declaration=True)
    if not fixture:
        config = work / "BuildConfig.java"
        config.write_text(f"package {PACKAGE}; final class BuildConfig {{ "
                          f"static final boolean TEST_FIXTURE = {str(test).lower()}; }}\n", encoding="ascii")
        sources = [*sources, config]
    classes = work / "classes"
    classes.mkdir()
    android_jar = PLATFORM / "android.jar"
    jar = work / "classes.jar"
    dex = work / "dex"
    dex.mkdir()
    unsigned = work / "unsigned.apk"
    aligned = work / "aligned.apk"
    commands = [
        [jdk("javac"), "--release", "8", "-encoding", "UTF-8", "-classpath", android_jar,
         "-d", classes, *sources],
        [jdk("jar"), "cf", jar, "-C", classes, "."],
        [jdk("java"), "-cp", BUILD_TOOLS / "lib/d8.jar", "com.android.tools.r8.D8", "--release",
         "--min-api", "28", "--lib", android_jar, "--output", dex, jar],
        [tool("aapt2"), "link", "-I", android_jar, "--manifest", manifest_path, "-o", unsigned],
    ]
    for command in commands:
        subprocess.run([str(part) for part in command], check=True)
    with zipfile.ZipFile(unsigned, "a", compression=zipfile.ZIP_DEFLATED) as apk:
        apk.write(dex / "classes.dex", "classes.dex")
    subprocess.run([str(tool("zipalign")), "-f", "4", str(unsigned), str(aligned)], check=True)
    sign(aligned, destination)
    return destination


def build(test=False):
    SIGN_WORK.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="build-", dir=WORK) as temporary:
        work = Path(temporary)
        sources = [PROJECT / "InstalledNativeGame.java", PROJECT / "MainActivity.java"]
        if not test:
            return _build(PROJECT, work, sources, OUT / "urm-native-library.apk", version=1)
        files = []
        directory = PROJECT / "fixture"
        for version in (1, 2):
            output = work / f"fixture-{version}"
            output.mkdir()
            files.append(_build(directory, output, [directory / "MainActivity.java"],
                                WORK / f"fixture-{version}.apk", version, fixture=True))
        screen = work / "screen"
        screen.mkdir()
        return (_build(PROJECT, screen, sources, WORK / "library-test.apk", version=1, test=True), *files)
