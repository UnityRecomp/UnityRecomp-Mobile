"""Device render validation of reconstructed shaders: Windows (D3D11, the game's original shader) against
Android (OpenGL ES 3 and Vulkan, the shader rebuilt by shader_android.py), with one generic probe player.

    build()                     builds samples/unity-shaderprobe: container bundles + the Android player
    prepare(selection, name)    converts the selected game shaders and writes one case set (bundles + cases.json)
    run_windows(name)           renders the case set with the original D3D11 shaders on this PC (editor D3D11 device)
    run_android(name, api)      renders it on the phone (api: gles3 | vulkan)
    compare(name)               pixel comparison per case and backend -> reports/among-us-3d/shaders/probe_<name>.json

A case is one pass of one shader with one material keyword set, drawn with deterministic inputs (see
ShaderProbe.cs). "equivalent" means every channel of every pixel is within PIXEL_TOLERANCE of the Windows
render of the same case; that is a render-equivalence result for those inputs only, not a proof for every
material or scene. Rendering on the device is the criterion: generating GLSL or SPIR-V is not.
"""
from __future__ import annotations

import json
import os
import pickle
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import ROOT

SAMPLE = ROOT / "samples/unity-shaderprobe"
PROJECT = ROOT / "work/shaders/probeproject"
OUT = ROOT / "work/shaders/probe"
REPORT = ROOT / "reports/among-us-3d/shaders"
TREES = ROOT / "work/shaders/trees/shaders.pkl"
# Reuses the identifier of the earlier reference probe: MIUI asks for an on-screen confirmation for new
# packages over USB, not for updates of an installed one (same debug key).
PACKAGE = "dev.unityrecomp.mobile.shaderref"
DEVICE_DIR = f"/sdcard/Android/data/{PACKAGE}/files"
API_ARG = {"gles3": "-force-gles30", "vulkan": "-force-vulkan"}
API_DIR = {"gles3": "out-OpenGLES3", "vulkan": "out-Vulkan", "d3d11": "out-Direct3D11"}
PIXEL_TOLERANCE = 4          # 8-bit channel delta allowed (mediump/highp and rasterization rounding)
SIZE = 128


def _editor(method, target, env, log, logf, graphics=False):
    sys.path.insert(0, str(ROOT / "tools"))
    from infra import EDITOR
    device = ["-force-d3d11"] if graphics else ["-nographics"]
    r = subprocess.run([str(EDITOR / "Unity.exe"), "-batchmode", *device, "-quit", "-projectPath", str(PROJECT),
                        "-buildTarget", target, "-executeMethod", method, "-logFile", str(logf)], env=env, timeout=7200)
    log(f"[probe] {method}: exit {r.returncode} (log {logf})")
    if r.returncode:
        raise RuntimeError(f"{method} failed, see {logf}")


def build(log=print):
    sys.path.insert(0, str(ROOT / "tools"))
    from infra import SDK, NDK, JDK
    sync_sample()
    OUT.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, URM_OUT=str(OUT), URM_APK=str(OUT / "shaderprobe.apk"),
               JAVA_HOME=str(JDK), ANDROID_SDK_ROOT=str(SDK), ANDROID_NDK_HOME=str(NDK))
    _editor("BuildShaderProbe.Windows", "Win64", env, log, OUT / "editor_windows.log")
    _editor("BuildShaderProbe.Android", "Android", env, log, OUT / "editor_android.log")
    return OUT


def sync_sample():
    for folder in ("Assets", "Packages"):
        shutil.copytree(SAMPLE / folder, PROJECT / folder, dirs_exist_ok=True)
    settings = PROJECT / "ProjectSettings/ProjectSettings.asset"
    if settings.exists():
        data = settings.read_bytes()
        # Android uses the Input System backend. The sample retains legacy source compatibility.
        updated = re.sub(rb"(?m)^(  activeInputHandler: )\d+", rb"\g<1>1", data, count=1)
        # No "Strip Engine Code": the probe has no serialized colliders, so stripping removed the native physics
        # classes ("AddComponent asking for BoxCollider which is not a Unity engine type", V14). The game APK
        # uses the unstripped official player, so the probe must match it.
        updated = re.sub(rb"(?m)^(  stripEngineCode: )\d+", rb"\g<1>0", updated, count=1)
        if updated != data:
            settings.write_bytes(updated)


# ---------------------------------------------------------------------------------------------- cases
def game_trees():
    with open(TREES, "rb") as f:
        return pickle.load(f)


def _bundle(container: Path, tree: dict, target: Path):
    """Writes container with its Shader object replaced by tree (the probe loads the only Shader in it)."""
    import UnityPy
    env = UnityPy.load(str(container))
    obj, = (o for o in env.objects if o.type.name == "Shader")
    current = obj.read_typetree()
    tree = dict(tree)
    # Cross-file references of the game (fallback shaders, built-in textures) do not exist in the probe.
    tree["m_Dependencies"] = []
    tree["m_NonModifiableTextures"] = []
    blob = tree["compressedBlob"]
    tree["compressedBlob"] = list(blob) if isinstance(current["compressedBlob"], list) else bytes(blob)
    obj.save_typetree(tree)
    target.write_bytes(env.file.save(packer="none"))


def _safe(text):
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_")


DRAWER = re.compile(r"^(KeywordEnum|Toggle|ToggleOff)(?:\((.*)\))?$")


def keyword_floats(tree, keywords):
    """Float values that keep KeywordEnum/Toggle/ToggleOff properties consistent with the enabled keywords.

    The editor's material property drawers re-derive those keywords from the float (default 0), so a material
    with only EnableKeyword renders the default variant on the D3D11 reference; game materials store both.
    """
    enabled, out = set(keywords), []
    for prop in tree["m_ParsedForm"]["m_PropInfo"]["m_Props"]:
        for attr in prop["m_Attributes"]:
            m = DRAWER.match(attr.strip())
            if not m:
                continue
            kind, args = m.group(1), m.group(2)
            if kind == "KeywordEnum":
                values = [v.strip() for v in args.split(",")]
                names = [f"{prop['m_Name']}_{v}".upper().replace(" ", "_") for v in values]
                hit = [i for i, n in enumerate(names) if n in enabled]
                if hit:
                    out.append({"name": prop["m_Name"], "value": float(hit[0])})
            else:
                keyword = (args or "").strip() or (prop["m_Name"].upper() + ("_OFF" if kind == "ToggleOff" else "_ON"))
                on = keyword in enabled
                out.append({"name": prop["m_Name"], "value": float(on if kind == "Toggle" else not on)})
    return out


def prepare(selection, name, keyword_sets=None, log=print, pool=None, converted=None, depth_cases=True,
            case_factory=None):
    """selection: [(file, path_id)] of game shaders. keyword_sets: {(file, path_id): [[kw...], ...]}.

    Returns the case-set folder. Shader conversion failures are recorded in conversion.json."""
    from . import shader_android as A
    trees = game_trees()
    folder = OUT / "cases" / name
    if folder.exists():
        shutil.rmtree(folder)
    for platform in ("win64", "android"):
        (folder / platform).mkdir(parents=True)
    cases, conversion = [], {}
    for scene_key in selection:
        key = A.resolve_key(scene_key, trees)
        if key not in trees:
            conversion[_safe(f"{key[0]}_{key[1]}")] = {"shader": None, "error": "shader not in the extracted game data"}
            continue
        tree = trees[key]
        shader = tree["m_ParsedForm"]["m_Name"]
        tag = _safe(f"{key[0]}_{key[1]}")
        if converted is not None and key in converted:
            android = converted[key]
            conversion[tag] = {"shader": shader, "report": "converted by the batch (android_<name>_*.json)"}
        else:
            try:
                android, report = A.convert_shader(tree, f"probe_{tag}", pool=pool, log=lambda *a: None)
            except A.Incompatible as err:
                conversion[tag] = {"shader": shader, "error": str(err)}
                continue
            conversion[tag] = {"shader": shader, "report": report}
        _bundle(OUT / "win64/container", tree, folder / "win64" / tag)
        _bundle(OUT / "android/container", android, folder / "android" / tag)
        if case_factory:
            cases.extend(case_factory(key, tag, tree, android))
            continue
        passes = tree["m_ParsedForm"]["m_SubShaders"][0]["m_Passes"]
        sets = (keyword_sets or {}).get(tuple(scene_key)) or (keyword_sets or {}).get(key) or [[]]
        for pi, shader_pass in enumerate(passes):
            if not shader_pass["progVertex"]["m_PlayerSubPrograms"]:
                continue
            for ki, keywords in enumerate(sets):
                for mode in (("color", "depth") if depth_cases else ("color",)):
                    cases.append({"id": f"{tag}_p{pi}_k{ki}" + ("_d" if mode == "depth" else ""), "bundle": tag,
                                  "pass": pi, "keywords": list(keywords), "mode": mode,
                                  "floats": keyword_floats(tree, keywords), "vectors": [], "mesh": "quad",
                                  "shader": shader, "pass_name": shader_pass["m_Name"] or shader_pass["m_State"]["m_Name"]})
        log(f"[probe] {shader}: {len(passes)} passes, {len(sets)} keyword sets")
    for platform in ("win64", "android"):
        (folder / platform / "cases.json").write_text(json.dumps({"cases": cases}, indent=1), encoding="utf-8")
    (folder / "conversion.json").write_text(json.dumps(conversion, indent=1), encoding="utf-8")
    return folder


# ------------------------------------------------------------------------------------------------ runs
def run_windows(name, log=print):
    """D3D11 reference: the editor (same D3D11 renderer as the Windows player) renders the original shaders."""
    folder = OUT / "cases" / name / "win64"
    out = folder / API_DIR["d3d11"]
    if out.exists():
        shutil.rmtree(out)
    logf = folder / "player_windows.log"
    env = dict(os.environ, URM_CASES=str(folder))
    _editor("BuildShaderProbe.WindowsRender", "Win64", env, log, logf, graphics=True)
    if not (out / "done.txt").exists():
        raise RuntimeError(f"Windows probe did not finish, see {logf}")
    return _case_lines(logf.read_text(encoding="utf-8", errors="replace"))


def _case_lines(text):
    out = {}
    for m in re.finditer(r"URM_PROBE_CASE id=(\S+) status=(\S+)(.*)", text):
        out[m[1]] = {"status": m[2], "detail": m[3].strip()}
    return out


def ensure_android_install():
    from .difftest import adb

    adb("get-state")
    installed = adb("shell", "pm", "path", PACKAGE, check=False).stdout.strip()
    apk = OUT / "shaderprobe.apk"
    stamp = OUT / "installed.txt"
    if not installed or not stamp.exists() or stamp.read_text() != str(apk.stat().st_mtime_ns):
        r = adb("install", "--no-streaming", "-r", str(apk), check=False)
        if r.returncode:
            raise RuntimeError(f"install failed: {r.stdout} {r.stderr}")
        stamp.write_text(str(apk.stat().st_mtime_ns))


def run_android(name, api, log=print, timeout=900):
    from .difftest import adb

    folder = OUT / "cases" / name / "android"
    ensure_android_install()
    adb("shell", "am", "force-stop", PACKAGE)
    # The folder also holds the player's own extracted data (owned by the app): case files are overwritten.
    adb("shell", "mkdir", "-p", DEVICE_DIR)
    adb("shell", "rm", "-f", *(f"{DEVICE_DIR}/{marker}" for marker in
                                ("bench.json", "diagnostic.txt", "touch.txt", "platform.txt",
                                 "input_actions.json")), check=False)
    inputs = [str(f) for f in folder.iterdir()
              if f.is_file() and (not f.name.endswith((".txt", ".log"))
                                  or f.name in ("diagnostic.txt", "platform.txt"))]
    for start in range(0, len(inputs), 48):
        adb("push", *inputs[start:start + 48], f"{DEVICE_DIR}/")
    adb("shell", "rm", "-rf", f"{DEVICE_DIR}/{API_DIR[api]}")
    adb("logcat", "-c")
    adb("shell", "am", "start", "-n", PACKAGE + "/com.unity3d.player.UnityPlayerActivity", "-e", "unity", API_ARG[api])
    deadline = time.monotonic() + timeout
    logs = ""
    while time.monotonic() < deadline:
        time.sleep(3)
        logs = adb("logcat", "-d", "-v", "threadtime", "-s", "Unity:*", "CRASH:*", "DEBUG:*", "libc:*",
                   check=False).stdout
        if "URM_PROBE_FATAL" in logs or adb("shell", "test", "-f",
                                           f"{DEVICE_DIR}/{API_DIR[api]}/done.txt", check=False).returncode == 0:
            break
        if not adb("shell", "pidof", PACKAGE, check=False).stdout.strip() and "URM_PROBE_BEGIN" in logs:
            break
    logs = adb("logcat", "-d", "-v", "threadtime", "-s", "Unity:*", "CRASH:*", "DEBUG:*", "libc:*",
               check=False).stdout
    (folder / f"logcat_{api}.txt").write_text(logs, encoding="utf-8")
    full = adb("logcat", "-d", "-v", "threadtime", check=False).stdout
    (folder / f"logcat_{api}_full.txt").write_text(full, encoding="utf-8")
    out = folder / API_DIR[api]
    if out.exists():
        shutil.rmtree(out)
    pulled = adb("pull", f"{DEVICE_DIR}/{API_DIR[api]}", str(out), check=False)
    if pulled.returncode:
        out.mkdir(exist_ok=True)
    listing = list(out.iterdir())
    adb("shell", "am", "force-stop", PACKAGE)
    adb("shell", "rm", "-f", f"{DEVICE_DIR}/platform.txt", f"{DEVICE_DIR}/diagnostic.txt", check=False)
    begin = re.search(r"URM_PROBE_BEGIN api=(\S+) version=(.*?) gpu=(.*?) dir=", logs)
    log(f"[probe] Android {api}: {begin.group(1) + ' / ' + begin.group(2) if begin else 'no URM_PROBE_BEGIN'}; "
        f"{len(listing)} files")
    return {"device": begin.groups() if begin else None, "cases": _case_lines(logs),
            "finished": (out / "done.txt").exists()}


# --------------------------------------------------------------------------------------------- compare
def _metrics(reference: bytes, result: bytes, clear: bytes):
    if len(reference) != len(result):
        return {"error": f"size {len(result)} != {len(reference)}", "pixels_over_tolerance": -1,
                "max_channel_delta": 255, "pixels_changed": -1, "reference_pixels_drawn": 0}
    changed = over = covered = result_covered = worst = 0
    for i in range(0, len(reference), 4):
        a, b = reference[i:i + 4], result[i:i + 4]
        delta = max(abs(a[0] - b[0]), abs(a[1] - b[1]), abs(a[2] - b[2]), abs(a[3] - b[3]))
        changed += delta > 0
        over += delta > PIXEL_TOLERANCE
        worst = max(worst, delta)
        covered += max(abs(a[0] - clear[0]), abs(a[1] - clear[1]), abs(a[2] - clear[2]), abs(a[3] - clear[3])) > 2
        result_covered += max(abs(b[j] - clear[j]) for j in range(4)) > 2
    return {"pixels_changed": changed, "pixels_over_tolerance": over, "max_channel_delta": worst,
            "reference_pixels_drawn": covered, "result_pixels_drawn": result_covered}


def _reverse_depth(ref, clear):
    out = bytearray(ref)
    for i in range(0, len(out), 4):
        if bytes(out[i:i + 4]) != clear:
            out[i] = 255 - out[i]
    return bytes(out)


DEPTH_TOLERANCE = 1e-4      # absolute, in [0, 1] depth units


def _depth_metrics(reference: bytes, result: bytes, reversed_z=True):
    """Raw depth buffers (float32 per pixel). D3D11 and Vulkan store reversed Z (cleared to 0); GLES stores
    1 - d (cleared to 1), so a GLES result is compared as 1 - value."""
    import struct
    import math

    if len(reference) != SIZE * SIZE * 4 or len(result) != len(reference):
        return {"error": f"invalid depth buffer lengths: reference={len(reference)} result={len(result)}",
                "tolerance": DEPTH_TOLERANCE, "equivalent": False}
    n = len(reference) // 4
    ref = struct.unpack(f"<{n}f", reference)
    got = struct.unpack(f"<{n}f", result[:4 * n])
    if not all(map(math.isfinite, ref)) or not all(map(math.isfinite, got)):
        return {"error": "non-finite depth value", "tolerance": DEPTH_TOLERANCE, "equivalent": False}
    if not reversed_z:
        got = [1.0 - v for v in got]
    written = [i for i, v in enumerate(ref) if v != 0.0]
    written_got = [i for i, v in enumerate(got) if abs(v) > 1e-7]
    deltas = [abs(ref[i] - got[i]) for i in range(n)]
    over = sum(1 for d in deltas if d > DEPTH_TOLERANCE)
    return {"reference_pixels_written": len(written), "result_pixels_written": len(written_got),
            "max_abs_delta": max(deltas) if deltas else 0.0,
            "pixels_over_tolerance": over, "tolerance": DEPTH_TOLERANCE,
            "reference_range": [min((ref[i] for i in written), default=0.0), max((ref[i] for i in written), default=0.0)],
            "equivalent": over == 0}


def compare(name, apis=("gles3", "vulkan"), runs=None, log=print):
    folder = OUT / "cases" / name
    cases = json.loads((folder / "win64/cases.json").read_text(encoding="utf-8"))["cases"]
    runs = runs or {}
    windows = _case_lines((folder / "win64/player_windows.log").read_text(encoding="utf-8", errors="replace"))
    clear = bytes([round(0.025 * 255), round(0.04 * 255), round(0.08 * 255), 255])
    result = {"tolerance": PIXEL_TOLERANCE, "size": SIZE, "cases": {}}
    for case in cases:
        entry = {"shader": case["shader"], "pass": case["pass"], "pass_name": case["pass_name"],
                 "keywords": case["keywords"], "mode": case.get("mode", "color"),
                 "windows": windows.get(case["id"], {"status": "missing"})}
        for field in ("lighting", "stimulus", "material_keywords", "ramp", "rampBundle", "rampOnly", "mesh",
                      "fixedTime", "time"):
            if field in case:
                entry[field] = case[field]
        dref = folder / "win64" / API_DIR["d3d11"] / f"{case['id']}.depth"
        ref = folder / "win64" / API_DIR["d3d11"] / f"{case['id']}.rgba"
        for api in apis:
            run = (runs.get(api) or {}).get("cases") or _case_lines(
                (folder / "android" / f"logcat_{api}.txt").read_text(encoding="utf-8", errors="replace")
                if (folder / "android" / f"logcat_{api}.txt").exists() else "")
            status = run.get(case["id"], {"status": "missing"})
            got = folder / "android" / API_DIR[api] / f"{case['id']}.rgba"
            item = dict(status)
            if status["status"] == "rendered" and ref.exists() and got.exists():
                item.update(_metrics(ref.read_bytes(), got.read_bytes(), clear))
                item["equivalent"] = item["pixels_over_tolerance"] == 0
                if item["reference_pixels_drawn"] == 0:
                    item["note"] = "the Windows render draws nothing over the clear colour for these inputs"
                if not item["equivalent"] and api == "gles3":
                    # Depth-only passes write the fragment depth to the colour target. D3D11 and Vulkan use
                    # reversed Z (UNITY_REVERSED_Z), GLES does not: the GLES value is 1 - d by convention.
                    flipped = _reverse_depth(ref.read_bytes(), clear)
                    if _metrics(flipped, got.read_bytes(), clear)["pixels_over_tolerance"] == 0:
                        item["depth_convention"] = True
                        item["note"] = "matches the reference after 1 - depth (GLES has no reversed Z)"
            else:
                item["equivalent"] = False
            dgot = folder / "android" / API_DIR[api] / f"{case['id']}.depth"
            if status["status"] == "rendered" and dref.exists() and dgot.exists():
                item["depth"] = _depth_metrics(dref.read_bytes(), dgot.read_bytes(), reversed_z=(api != "gles3"))
            entry[api] = item
        result["cases"][case["id"]] = entry
    summary = {}
    for api in apis:
        values = [c[api] for c in result["cases"].values()]
        summary[api] = {"cases": len(values),
                        "rendered": sum(v["status"] == "rendered" for v in values),
                        "equivalent": sum(bool(v.get("equivalent")) for v in values),
                        "equivalent_nonblank": sum(bool(v.get("equivalent")) and v.get("reference_pixels_drawn", 0) > 0
                                                   for v in values),
                        "equivalent_depth_convention": sum(bool(v.get("depth_convention")) for v in values),
                        "depth_compared": sum("depth" in v for v in values),
                        "depth_equivalent": sum(bool(v.get("depth", {}).get("equivalent")) for v in values),
                        "depth_equivalent_written": sum(bool(v.get("depth", {}).get("equivalent")) and
                                                        v["depth"]["reference_pixels_written"] > 0 for v in values),
                        "absent_pass": sum(v["status"] == "absent" for v in values),
                        "unsupported": sum(v["status"] == "unsupported" for v in values),
                        "errors": sum(v["status"] == "error" for v in values)}
    result["summary"] = summary
    REPORT.mkdir(parents=True, exist_ok=True)
    path = REPORT / f"probe_{name}.json"
    path.write_text(json.dumps(result, indent=1), encoding="utf-8")
    log(f"[probe] {name}: " + json.dumps(summary))
    return result


def run(name, selection, keyword_sets=None, apis=("gles3", "vulkan"), log=print, converted=None):
    prepare(selection, name, keyword_sets, log, converted=converted)
    run_windows(name, log)
    runs = {api: run_android(name, api, log) for api in apis}
    return compare(name, apis, runs, log)
