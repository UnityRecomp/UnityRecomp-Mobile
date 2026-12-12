"""Local test APK: official Unity 2022.3.62f2 Android player + recompiled libil2cpp.so + the game's own files.

Template: out/urm-unity-probe-arm64.apk (our own Unity sample built by the official editor of the same
version): it provides libunity.so/libmain.so, the Unity Java player (dex), manifest and resources.
Replaced/added:
  lib/arm64-v8a/libil2cpp.so          recompiled GameAssembly (tools/urmrc libbuild, scope all)
  lib/arm64-v8a/libGameAssemblyPE.so  original GameAssembly.dll image (mapped as data by the runtime)
  assets/bin/Data/...                 the game's data files, metadata and il2cpp resources (unmodified)
Kept from the template: Android builtin resources (unity default resources, unity_builtin_extra), unity_app_guid.
The APK is for local testing on the owner's device only (it contains the user's licensed game files);
the package keeps the project's own identity. Steamworks/EOS remain unavailable (no Android SDK bridge).
"""
from __future__ import annotations
import json
import struct
import subprocess
import zipfile
from pathlib import Path

from . import ROOT
from .difftest import adb

TEMPLATE = ROOT / "out/urm-unity-probe-arm64.apk"
GAME = ROOT / "work/among-us-3d/steam-copy"
DATA = GAME / "AmongUs3D_Data"
LIB = ROOT / "work/libil2cpp/libil2cpp.so"
OUT = ROOT / "out/urm-amongus3d-test-arm64.apk"
OUT_ASTC = ROOT / "out/urm-amongus3d-vulkan-astchdr-arm64.apk"
OUT_ASTC_HC = ROOT / "out/urm-amongus3d-v11-vulkan-astchdr-arm64.apk"
WORK = ROOT / "work/game-apk"
PLUGINS = ROOT / "work/among-us-3d/android-plugins"
ANDROID_PLUGINS = {"libnanosockets.so": PLUGINS / "libnanosockets.so",
                   "libopus.so": PLUGINS / "opus-build/libopus.so",
                   "libfvad.so": PLUGINS / "libfvad.so"}
BUILD_TOOLS = ROOT / "deps/sdk/build-tools/34.0.0"
# V20: official EOS SDK for Android 1.19.0.3 (the user's own Epic Developer Portal download, personal use only):
# libEOSSDK.so from its AAR, and its Java side (com.epicgames.mobile.eossdk + the AndroidX/Tink libraries of Epic's
# sample, resolved by work/eos-sdk/resolve and dexed with D8) as an extra classesN.dex.
EOS_SO = ROOT / "work/eos-sdk/aar/jni/arm64-v8a/libEOSSDK.so"
EOS_DEX = ROOT / "work/eos-sdk/dex/classes.dex"
PACKAGE = "dev.unityrecomp.mobile.unityprobe"
ACTIVITY = "com.unity3d.player.UnityPlayerActivity"

# The template's libunity.so was relinked by "Strip Engine Code" for the small probe project and lacks engine
# modules/icalls the game uses (e.g. ProfilerUnsafeUtility::CreateMarker). The official, unstripped Android
# player of the same Unity version (Release variant: the Development one is much slower) comes from the editor install.
PLAYER = ROOT / "deps/unity/2022.3.62f2/Editor/Data/PlaybackEngines/AndroidPlayer/Variations/il2cpp/Release/Libs/arm64-v8a"
PLAYER_LIBS = ("libunity.so", "libmain.so")

GAME_PERMISSIONS = ["android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE",
                    "android.permission.RECORD_AUDIO"]

KEEP_FROM_TEMPLATE = {"assets/bin/Data/unity default resources", "assets/bin/Data/Resources/unity_builtin_extra",
                      "assets/bin/Data/unity_app_guid"}


LOSSLESS = False  # set by gameapk --lossless
# the Android zip reader has no ZIP64; plain ZIP reaches 4 GiB but Python switches to ZIP64 at 2 GiB
zipfile.ZIP64_LIMIT = 0xFFFFFFFE

ANDROID_TARGET = 13  # BuildTarget.Android


GFX_API = {"gles3": 11, "vulkan": 21}  # UnityEngine.Rendering.GraphicsDeviceType
D3D11 = 2


def patch_graphics_api(gfx):
    """BuildSettings.m_GraphicsAPIs of the Windows build is [Direct3D11]; the Android player then falls back to
    an OpenGL ES 2.0 context. Same-size rewrite of the single entry to the requested Android API."""
    want = GFX_API[gfx]

    def patch(data: bytes) -> bytes:
        from .assets_report import parse_serialized
        sf = parse_serialized(data)
        le = "<" if sf["le"] else ">"
        objs = [o for o in sf["objects"] if o[3] == 141]  # BuildSettings
        if len(objs) != 1:
            raise ValueError("BuildSettings not found exactly once in globalgamemanagers")
        _, off, size, _ = objs[0]
        body = bytearray(data[off:off + size])
        # m_Version (aligned string) then m_AuthToken (aligned string) then m_GraphicsAPIs (int array)
        i = body.find(b"2022.3.62f2")
        if i < 4:
            raise ValueError("BuildSettings.m_Version not found")
        p = i + 11
        p = (p + 3) & ~3
        n = struct.unpack_from(le + "i", body, p)[0]
        p = (p + 4 + n + 3) & ~3
        cnt, api = struct.unpack_from(le + "ii", body, p)
        if cnt != 1 or api != D3D11:
            raise ValueError(f"unexpected m_GraphicsAPIs layout: count {cnt}, first {api}")
        struct.pack_into(le + "i", body, p + 4, want)
        data = data[:off] + bytes(body) + data[off + size:]
        if gfx == "vulkan":
            data = patch_vulkan_pretransform(data)
        return data
    return patch


def patch_vulkan_pretransform(data: bytes) -> bytes:
    """PlayerSettings.vulkanEnablePreTransform is true in the Windows build. With it the Vulkan player renders in
    the panel's native (portrait) orientation and relies on the shaders to rotate clip space; the game's shaders
    come from the Windows build and do not, so a landscape game showed rotated by 90 degrees. Off, the Android
    compositor rotates the image, as with OpenGL ES. Same-size rewrite of the one bool, found through its
    neighbours (vulkanNumSwapchainBuffers = 3, SetSRGBWrite = 0, PreTransform = 1, LateAcquire = 0,
    CommandBufferRecycling = 1), which must occur exactly once in the PlayerSettings object."""
    from .assets_report import parse_serialized
    sf = parse_serialized(data)
    objs = [o for o in sf["objects"] if o[3] == 129]  # PlayerSettings
    if len(objs) != 1:
        raise ValueError("PlayerSettings not found exactly once in globalgamemanagers")
    _, off, size, _ = objs[0]
    body = bytearray(data[off:off + size])
    pat = struct.pack(("<" if sf["le"] else ">") + "i", 3) + bytes([0, 1, 0, 1])
    hits = [i for i in range(len(body) - len(pat) + 1) if body[i:i + len(pat)] == pat]
    if len(hits) != 1:
        raise ValueError(f"vulkan PlayerSettings block found {len(hits)} times, expected once")
    body[hits[0] + 5] = 0
    return data[:off] + bytes(body) + data[off + size:]


def retargeted_bundle(log=print, gfx="gles3", textures=False, shaders=False, astc_hdr=False, lz4hc=False):
    """Experimental, explicit (--retarget): a copy of data.unity3d whose serialized files declare BuildTarget
    Android instead of StandaloneWindows64. Only the header field changes; object data (Windows layout, D3D11
    shaders, BC textures) is untouched, so this measures how far the Android player gets with the game's data.
    The Steam copy is read-only; the result lives in work/game-apk/."""
    import sys
    sys.path.insert(0, str(ROOT / "vendor"))
    from unity_data import retarget_bundle
    if LOSSLESS:  # V20.2: RGBA32 / RGBAHalf bundle, already retargeted (tools/urmrc/lossless.py)
        from . import lossless
        dst = WORK / f"retarget-{gfx}-hybrid/data.unity3d"
        return dst if dst.exists() else lossless.build(dst, gfx, log)
    suffix = "-astchdr" if astc_hdr else ("-tex" if textures else "")
    dst = WORK / f"retarget-{gfx}{suffix}{'-sh' if shaders else ''}{'-lz4hc' if lz4hc else ''}/data.unity3d"
    dst.parent.mkdir(parents=True, exist_ok=True)
    src = DATA / "data.unity3d"
    if textures:  # urm.bat textures output: desktop block formats converted to ETC2 (tools/urmrc/textures.py)
        src = ROOT / "work/textures/data.unity3d"
        if not src.exists():
            raise FileNotFoundError("run urm.bat textures first")
    if shaders:  # urm.bat shaders apply output: Shader objects rebuilt for GLES3 + Vulkan (shader_android.py)
        src = ROOT / f"work/shaders/data{'-astchdr' if astc_hdr else ''}.unity3d"
        if not src.exists():
            if astc_hdr:
                raise FileNotFoundError("run urm.bat shaders apply-astc-hdr first")
            raise FileNotFoundError("run urm.bat shaders android-all and urm.bat shaders apply first")
    if not dst.exists() or dst.stat().st_mtime < src.stat().st_mtime:
        n = retarget_bundle(src, dst, ANDROID_TARGET, patches={"globalgamemanagers": patch_graphics_api(gfx)},
                             lz4=True, lz4hc=lz4hc)
        log(f"[apk] retargeted {n} serialized files in data.unity3d -> BuildTarget {ANDROID_TARGET} ({dst})")
    return dst


def controls_dex():
    """classes.dex of runtime/java (dev.urm.UrmControls, the drawing of the touch controls)."""
    import os
    src = sorted((ROOT / "runtime/java").rglob("*.java"))
    out = WORK / "controls-dex"
    dex = out / "classes.dex"
    if dex.exists() and dex.stat().st_mtime >= max(p.stat().st_mtime for p in src):
        return dex
    jdk = ROOT / "deps/jdk11"
    if not (jdk / "bin/javac.exe").exists():
        jdk = next(jdk.glob("*/bin/javac.exe")).parent.parent
    android = ROOT / "deps/sdk/platforms/android-34/android.jar"
    classes = out / "classes"
    classes.mkdir(parents=True, exist_ok=True)
    subprocess.run([str(jdk / "bin/javac.exe"), "-encoding", "UTF-8", "--release", "8", "-cp", str(android), "-d",
                    str(classes), *map(str, src)], check=True)
    subprocess.run([str(jdk / "bin/java.exe"), "-cp", str(BUILD_TOOLS / "lib/d8.jar"), "com.android.tools.r8.D8",
                    "--min-api", "24", "--lib", str(android), "--output", str(out),
                    *map(str, sorted(classes.rglob("*.class")))], check=True)
    return dex


APP_NAME, TEMPLATE_NAME = "Among Us 3D", "URM Unity Probe"


def set_app_name(arsc: bytes) -> bytes:
    """string/app_name of the template, rewritten in place (UTF-8 pool entry: two lengths, text, NUL)."""
    new, old = APP_NAME.encode(), TEMPLATE_NAME.encode()
    entry = bytes([len(old)] * 2) + old + b"\0"
    if arsc.count(entry) != 1 or len(new) > len(old):
        raise ValueError("app_name not found exactly once in resources.arsc")
    return arsc.replace(entry, (bytes([len(new)] * 2) + new).ljust(len(entry), b"\0"))


def _game_assets(retarget=False, gfx="gles3", textures=False, shaders=False, astc_hdr=False, lz4hc=False):
    """(archive name, source path) for the game's data, as the Android player expects under assets/bin/Data."""
    out = []
    for p in sorted(DATA.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(DATA).as_posix()
        if rel.startswith("Plugins/") or rel.startswith("Resources/"):
            continue  # Windows native plugins / Windows builtin resources (Android versions come from the template)
        if rel.startswith("il2cpp_data/"):
            sub = rel[len("il2cpp_data/"):]
            out.append((f"assets/bin/Data/Managed/{sub}", p))  # Metadata/, Resources/, etc/
            continue
        if retarget and rel == "data.unity3d":
            p = retargeted_bundle(gfx=gfx, textures=textures, shaders=shaders, astc_hdr=astc_hdr, lz4hc=lz4hc)
        out.append((f"assets/bin/Data/{rel}", p))
    return out


def build(log=print, retarget=False, gfx="gles3", textures=False, native_plugins=False, shaders=False, astc_hdr=False,
          lz4hc=False, out=None, eos=False):
    modules_packaged = []
    from apk_probe import sign  # noqa: E402  (tools/ on sys.path via urm.py / urmrc __init__)
    if not LIB.exists():
        raise FileNotFoundError("build libil2cpp.so first: urm.bat runtime --scope all")
    if native_plugins:
        for path in ANDROID_PLUGINS.values():
            with path.open("rb") as lib:
                ident = lib.read(20)
            if ident[:6] != b"\x7fELF\x02\x01" or ident[18:20] != b"\xb7\x00":
                raise ValueError(f"invalid Android ARM64 plugin: {path}")
    WORK.mkdir(parents=True, exist_ok=True)
    if astc_hdr and not (retarget and gfx == "vulkan" and shaders):
        raise ValueError("ASTC HDR requires a Vulkan retarget with reconstructed shaders")
    if lz4hc and not astc_hdr:
        raise ValueError("--lz4hc requires --astc-hdr")
    out = Path(out).resolve() if out else (OUT_ASTC_HC if lz4hc else OUT_ASTC if astc_hdr else OUT)
    variant = "-lossless" if LOSSLESS else "-astchdr-lz4hc" if lz4hc else "-astchdr" if astc_hdr else ""
    raw = WORK / f"unaligned{variant}.apk"
    added = []
    if eos and not (EOS_SO.exists() and EOS_DEX.exists()):
        raise FileNotFoundError("EOS SDK for Android not prepared (work/eos-sdk: libEOSSDK.so, dex/classes.dex)")
    with zipfile.ZipFile(TEMPLATE) as src, zipfile.ZipFile(raw, "w") as dst:
        for info in src.infolist():
            n = info.filename
            if n.startswith("META-INF/") or n in ("lib/arm64-v8a/libil2cpp.so", "lib/arm64-v8a/liburmprobe.so") or \
                    n in tuple("lib/arm64-v8a/" + x for x in PLAYER_LIBS):
                continue
            if n.startswith("assets/bin/Data/") and n not in KEEP_FROM_TEMPLATE:
                continue
            if n == "AndroidManifest.xml":
                # V20: permissions the game's Android code needs (Unity internetReachability, voice)
                from . import axml
                manifest = axml.add_permissions(src.read(n), GAME_PERMISSIONS)
                # Windows user pointers have 16 zero high bits and recompiled code packs data there (RapidJSON in
                # EOSSDK keeps string flags in them). Android tags malloc pointers (0xb4 << 56) unless the app opts out.
                manifest = axml.set_application_bool(manifest, "allowNativeHeapPointerTagging", 0x01010612, False)
                # a game: Android's game mode and the phone's own scheduling only consider declared games
                manifest = axml.set_application_bool(manifest, "isGame", 0x010103F4, True)
                manifest = axml.set_application_int(manifest, "appCategory", 0x01010545, 0)
                dst.writestr(info, manifest)
                continue
            if n == "resources.arsc":
                dst.writestr(info, set_app_name(src.read(n)))
                continue
            icon = ROOT / "runtime/icon" / n.rsplit("/", 1)[-1]
            if n.startswith("res/mipmap-mdpi") and icon.exists():  # the game's own icon (from its exe)
                dst.write(icon, n, compress_type=zipfile.ZIP_STORED)
                continue
            dst.writestr(info, src.read(n))
        # native libraries stored uncompressed (page-aligned by zipalign -p)
        for x in PLAYER_LIBS:
            dst.write(PLAYER / x, "lib/arm64-v8a/" + x, compress_type=zipfile.ZIP_STORED)
        dst.write(LIB, "lib/arm64-v8a/libil2cpp.so", compress_type=zipfile.ZIP_STORED)
        dst.write(GAME / "GameAssembly.dll", "lib/arm64-v8a/libGameAssemblyPE.so", compress_type=zipfile.ZIP_STORED)
        # recompiled companion DLLs linked into this libil2cpp.so: their original PE images (data only)
        build_info = json.loads((LIB.parent / "build.json").read_text(encoding="utf-8"))
        for mid, mod in (build_info.get("modules") or {}).items():
            dst.write(mod["src"], "lib/arm64-v8a/" + mod["pe_file"], compress_type=zipfile.ZIP_STORED)
            modules_packaged.append(mod["dll"])
        if native_plugins:
            for name, path in ANDROID_PLUGINS.items():
                dst.write(path, "lib/arm64-v8a/" + name, compress_type=zipfile.ZIP_STORED)
        if eos:
            dst.write(EOS_SO, "lib/arm64-v8a/libEOSSDK.so", compress_type=zipfile.ZIP_STORED)
            n = 2
            while f"classes{n}.dex" in src.namelist():
                n += 1
            dst.write(EOS_DEX, f"classes{n}.dex", compress_type=zipfile.ZIP_DEFLATED)
        n = 2
        while f"classes{n}.dex" in dst.namelist():
            n += 1
        dst.write(controls_dex(), f"classes{n}.dex", compress_type=zipfile.ZIP_DEFLATED)
        for p in sorted((ROOT / "runtime/hud").glob("*.png")):  # pictures of the touch controls
            dst.write(p, "assets/urm/hud/" + p.name, compress_type=zipfile.ZIP_STORED)
        for name, path in _game_assets(retarget, gfx, textures, shaders, astc_hdr, lz4hc):
            # Unity reads .resource/.unity3d streams with seeks: keep them stored (uncompressed)
            dst.write(path, name, compress_type=zipfile.ZIP_STORED)
            added.append(name)
        # V20.1: the game's StreamingAssets, byte for byte, at the Android location (assets/), plus the list the
        # runtime copies into <files dir>/StreamingAssets (runtime/urmrt/urm_streamingassets.cpp)
        streaming = sorted(p for p in (DATA / "StreamingAssets").rglob("*") if p.is_file())
        lines = []
        for p in streaming:
            rel = p.relative_to(DATA / "StreamingAssets").as_posix()
            if rel == "urm_streamingassets.txt" or rel.startswith("bin/"):
                raise ValueError(f"StreamingAssets entry collides with a player asset: {rel}")
            dst.write(p, "assets/" + rel, compress_type=zipfile.ZIP_DEFLATED)
            lines.append(f"{p.stat().st_size} {rel}")
        dst.writestr("assets/urm_streamingassets.txt", "\n".join(lines) + "\n")
    aligned = WORK / f"aligned{variant}.apk"
    subprocess.run([str(BUILD_TOOLS / "zipalign.exe"), "-f", "-p", "4", str(raw), str(aligned)], check=True)
    sign(aligned, out)
    rep = {"apk": str(out), "size_bytes": out.stat().st_size, "game_assets": len(added), "package": PACKAGE,
           "assets_retargeted_to": ANDROID_TARGET if retarget else None, "graphics_api": gfx if retarget else None,
           "textures_converted": textures or astc_hdr, "astc_hdr": astc_hdr, "lz4hc": lz4hc, "lossless": LOSSLESS,
           "shaders_converted": bool(shaders),
           "native_plugins": list(ANDROID_PLUGINS) if native_plugins else [], "eos_sdk_android": "1.19.0.3" if eos else None, "recompiled_modules": modules_packaged,
           "streaming_assets": lines}
    (WORK / f"apk{variant}.json").write_text(json.dumps(rep, indent=1), encoding="utf-8")
    log(json.dumps(rep, indent=1))
    return out


def supports_astc_hdr(vkjson):
    import re

    return bool(re.search(r'"textureCompressionASTC_HDR"\s*:\s*(?:true|1(?:\.0+)?)(?=\s*[,}])', vkjson))


def install_and_launch(log=print, wait=25, astc_hdr=False, lz4hc=False, apk=None):
    out = OUT
    variant = ""
    if apk:
        out = Path(apk).resolve()
        variant = "-" + out.stem
    elif astc_hdr:
        capabilities = adb("shell", "cmd", "gpu", "vkjson", check=False).stdout
        if supports_astc_hdr(capabilities):
            out, variant = (OUT_ASTC_HC, "-astchdr-lz4hc") if lz4hc else (OUT_ASTC, "-astchdr")
        else:
            log("[apk] ASTC HDR support unavailable in vkjson. Installing the RGBAHalf APK.")
    adb("install", "--no-streaming", "-r", str(out))
    adb("logcat", "-c")
    adb("shell", "am", "force-stop", PACKAGE)
    launch = adb("shell", "am", "start", "-W", "-n", f"{PACKAGE}/{ACTIVITY}")
    (WORK / f"launch_timing{variant}.txt").write_text(launch.stdout, encoding="utf-8")
    import time
    time.sleep(wait)
    r = adb("logcat", "-d", "-v", "threadtime", check=False)
    pid = adb("shell", "pidof", PACKAGE, check=False).stdout.strip()
    keep = [l for l in r.stdout.splitlines()
            if any(t in l for t in (" Unity ", " URM ", "il2cpp", "DEBUG", "AndroidRuntime", "libc ", "CRASH",
                                     PACKAGE, " IL2CPP"))]
    (WORK / f"launch_logcat{variant}.txt").write_text("\n".join(keep), encoding="utf-8")
    (WORK / f"launch_logcat_full{variant}.txt").write_text(r.stdout, encoding="utf-8")
    log(f"[apk] process {'running pid ' + pid if pid else 'not running'}; {len(keep)} relevant log lines")
    return pid, keep
