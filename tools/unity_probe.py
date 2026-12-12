"""Build a Unity-owned diagnostic scene using the isolated official editor."""
from pathlib import Path
import os
import shutil
import subprocess
import zipfile
from infra import ROOT, SDK, NDK, JDK, EDITOR

PROJECT = ROOT / "work/unity-probe"
APK = ROOT / "out/urm-unity-probe-arm64.apk"
ENGINE = EDITOR / "Data/PlaybackEngines/AndroidPlayer/Variations/il2cpp/Development/Libs/arm64-v8a/libunity.so"

def build():
    editor = EDITOR/"Unity.exe"
    if not editor.is_file() or not ENGINE.is_file():
        raise ValueError("Editor Unity ou módulo oficial Android ainda incompleto")
    template = ROOT/"samples/unity"
    PROJECT.mkdir(parents=True, exist_ok=True)
    for folder in ("Assets","Packages","ProjectSettings"):
        shutil.copytree(template/folder,PROJECT/folder,dirs_exist_ok=True)
    from apk_probe import native
    plugin = PROJECT/"Assets/Plugins/Android/arm64-v8a/liburmprobe.so"
    plugin.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(native(), plugin)
    APK.parent.mkdir(exist_ok=True)
    log = ROOT/"reports/unity-probe.log"
    env = dict(os.environ, URM_SDK=str(SDK), URM_NDK=str(NDK), URM_JDK=str(JDK),
               URM_UNITY_APK=str(APK), JAVA_HOME=str(JDK), ANDROID_SDK_ROOT=str(SDK), ANDROID_NDK_HOME=str(NDK))
    subprocess.run([str(editor),"-batchmode","-nographics","-quit","-projectPath",str(PROJECT),
                    "-buildTarget","Android","-executeMethod","BuildProbe.Android","-logFile",str(log)],
                   env=env,cwd=ROOT,check=True,timeout=1500)
    with zipfile.ZipFile(APK) as z:
        binaries = [name for name in z.namelist() if name.endswith(".so")]
        assert all(name.startswith("lib/arm64-v8a/") for name in binaries)
        assert "lib/arm64-v8a/libunity.so" in binaries and "lib/arm64-v8a/libil2cpp.so" in binaries
        assert "lib/arm64-v8a/liburmprobe.so" in binaries
    print(APK)

if __name__ == "__main__":
    build()
