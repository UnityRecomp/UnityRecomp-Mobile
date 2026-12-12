"""Normalize the isolated Unity editor layout after the copied NSIS extractor."""
from pathlib import Path
import shutil
from infra import ROOT, EDITOR, SDK, VERS

def prepare():
    extracted = EDITOR.parent
    if not (ROOT/"reports/unity-editor-extract.log").is_file():
        raise ValueError("Extração do editor ainda não registrada")
    raw = (ROOT/"reports/unity-editor-extract.log").read_bytes()
    log = raw.decode("utf-16" if raw.startswith((b"\xff\xfe",b"\xfe\xff")) else "utf-8-sig")
    if "extracted " not in log:
        raise ValueError("Extração do editor ainda em andamento")
    target = EDITOR/"Data"
    known = ("CGIncludes","DotNetSdkRoslyn","Managed","MonoBleedingEdge","NetCoreRuntime","NetStandard",
             "PluginAPI","Resources","Tools","UnityETWProvider","UnityReferenceAssemblies","il2cpp",
             "PackageManager","PlaybackEngines")
    for name in known:
        src, dst = extracted/name, target/name
        if src.is_dir():
            if dst.exists():
                # Some NSIS instructions encode the full path while others use installer variables.
                shutil.copytree(src,dst,dirs_exist_ok=True)
            else:
                src.rename(dst)
    if not (target/"Managed/UnityEditor.dll").is_file():
        raise ValueError("Layout do editor incompleto: Managed/UnityEditor.dll")
    if not (target/"Resources/Licensing/Client/Unity.Licensing.Client.exe").is_file():
        candidates = list((target/"Resources/Licensing").rglob("Unity.Licensing.Client.exe"))
        if not candidates:
            raise ValueError("Cliente de licenciamento da Unity não encontrado")
    reusing = Path("C:/Program Files/Unity/Hub/Editor")/VERS/"Editor/Data/PlaybackEngines/AndroidPlayer/SDK/cmdline-tools"
    if reusing.is_dir() and not (SDK/"cmdline-tools").exists():
        shutil.copytree(reusing,SDK/"cmdline-tools")
    return EDITOR

if __name__ == "__main__":
    print(prepare())
