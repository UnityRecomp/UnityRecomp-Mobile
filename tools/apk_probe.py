"""Build and sign the project-owned Android probe. Never packages Steam files."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import zipfile
from infra import ROOT, SDK, NDK, JDK, ADB, BUILD_TOOLS, PLATFORM, cmake_tools
from sample import OUT as SAMPLE_OUT, build as build_oracle

sys.path.insert(0,str(ROOT/"deps/python"))
from elftools.elf.elffile import ELFFile

PROJECT = ROOT/"samples/android"
WORK = ROOT/"work/android-probe"
DIST = ROOT/"out"
APK = DIST/"urm-native-probe-arm64.apk"
PACKAGE = "dev.unityrecomp.mobile.probe"

def run(args, **options):
    env = dict(os.environ, JAVA_HOME=str(JDK), ANDROID_HOME=str(SDK), ANDROID_SDK_ROOT=str(SDK))
    subprocess.run([str(a) for a in args], cwd=WORK, env=env, check=True, **options)

def tool(name):
    return BUILD_TOOLS/f"{name}.exe"

def jdk(name):
    return JDK/f"bin/{name}.exe"

def native():
    WORK.mkdir(parents=True,exist_ok=True)
    vectors = SAMPLE_OUT/"oracle_cases.hpp"
    sources = [ROOT/"samples/oracle.asm", ROOT/"samples/oracle.def", ROOT/"tools/sample.py",
               ROOT/"tools/translate_x64.py", ROOT/"tools/x64_state.hpp"]
    if not vectors.is_file() or any(f.stat().st_mtime > vectors.stat().st_mtime for f in sources):
        build_oracle()
    tools = cmake_tools()
    cmake = tools/"CMake/bin/cmake.exe"
    ninja = tools/"Ninja/ninja.exe"
    binary = WORK/"cmake"
    run([cmake,"-S",PROJECT,"-B",binary,"-G","Ninja",f"-DCMAKE_MAKE_PROGRAM={ninja}",
         f"-DCMAKE_TOOLCHAIN_FILE={NDK/'build/cmake/android.toolchain.cmake'}",
         "-DANDROID_ABI=arm64-v8a","-DANDROID_PLATFORM=android-23","-DANDROID_STL=c++_static",
         "-DCMAKE_BUILD_TYPE=Release"])
    run([cmake,"--build",binary])
    return binary/"liburmprobe.so"

def elf_report(path):
    with path.open("rb") as f:
        elf = ELFFile(f)
        if elf.header.e_machine != "EM_AARCH64" or elf.elfclass != 64:
            raise ValueError("ELF do APK precisa ser AArch64 de 64 bits")
        dynamic = elf.get_section_by_name(".dynamic")
        load = [s.header.p_align for s in elf.iter_segments() if s.header.p_type == "PT_LOAD"]
        if not load or min(load) < 16384:
            raise ValueError("ELF sem alinhamento de segmento de 16 KiB")
        return {"machine":elf.header.e_machine,"load_segment_alignments":load,
                "needed":[tag.needed for tag in dynamic.iter_tags("DT_NEEDED")]}

def sign(source, destination):
    keys = ROOT/"work/signing"
    keys.mkdir(exist_ok=True)
    key = keys/"development.p12"
    if not key.is_file():
        run([jdk("keytool"),"-genkeypair","-keystore",key,"-storetype","PKCS12",
             "-storepass","android","-keypass","android","-alias","urm-dev","-keyalg","RSA",
             "-keysize","2048","-validity","3650","-dname","CN=UnityRecomp Mobile Development"])
    if destination.exists():
        destination.unlink()
    signer = BUILD_TOOLS/"lib/apksigner.jar"
    run([jdk("java"),"-jar",signer,"sign","--ks",key,"--ks-pass","pass:android",
         "--ks-key-alias","urm-dev","--out",destination,source])
    run([jdk("java"),"-jar",signer,"verify","--verbose",destination])

def apk():
    lib = native()
    props = elf_report(lib)
    classes, dex = WORK/"classes", WORK/"dex"
    classes.mkdir(exist_ok=True)
    dex.mkdir(exist_ok=True)
    run([jdk("javac"),"--release","8","-encoding","UTF-8","-classpath",PLATFORM/"android.jar",
         "-d",classes,PROJECT/"java/MainActivity.java"])
    jar = WORK/"probe.jar"
    run([jdk("jar"),"cf",jar,"-C",classes,"."])
    run([jdk("java"),"-cp",BUILD_TOOLS/"lib/d8.jar","com.android.tools.r8.D8",
         "--release","--min-api","23","--lib",PLATFORM/"android.jar","--output",dex,jar])
    raw, aligned = WORK/"unaligned.apk", WORK/"aligned.apk"
    run([tool("aapt2"),"link","-I",PLATFORM/"android.jar","--manifest",PROJECT/"AndroidManifest.xml",
         "-o",raw])
    with zipfile.ZipFile(raw,"a",compression=zipfile.ZIP_DEFLATED) as z:
        z.write(dex/"classes.dex","classes.dex")
        z.write(lib,"lib/arm64-v8a/liburmprobe.so")
    run([tool("zipalign"),"-f","4",raw,aligned])
    DIST.mkdir(exist_ok=True)
    sign(aligned,APK)
    run([tool("zipalign"),"-c","4",APK])
    with zipfile.ZipFile(APK) as z:
        assert z.testzip() is None
        assert [n for n in z.namelist() if n.startswith("lib/")] == ["lib/arm64-v8a/liburmprobe.so"]
    props.update({"apk":str(APK),"package":PACKAGE,"runtime_validated":False})
    (ROOT / "reports").mkdir(exist_ok=True)
    (ROOT/"reports/android-probe.json").write_text(json.dumps(props,indent=2),encoding="utf-8")
    print(APK)
    return APK

if __name__ == "__main__":
    apk()
