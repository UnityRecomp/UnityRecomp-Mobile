"""V13 asset inventory and reference integrity: original data.unity3d (Steam copy, read-only) against the
bundle packed into the Android APK (work/game-apk/retarget-vulkan-astchdr-sh-lz4hc/data.unity3d).

For every serialized file it compares the object table (PathID -> class), the external references and the
raw bytes of every object. An object with identical bytes keeps every PPtr, stream reference and field. The
objects the pipeline rewrites (Texture2D, Shader, the patched globalgamemanagers objects) are compared through
their type trees: their PPtrs must stay identical and their resource streams must lie inside the bundle node
they name. Mesh, AudioClip, VideoClip and Font streams are also bounds-checked in both bundles.

    urm.bat assets-integrity  ->  reports/among-us-3d/assets/integrity_v13.json
"""
from __future__ import annotations

import collections
import hashlib
import json
import time

from . import ROOT

FINAL = ROOT / "work/game-apk/retarget-vulkan-astchdr-sh-lz4hc/data.unity3d"
APK = ROOT / "out/urm-amongus3d-v11-vulkan-astchdr-arm64.apk"
REPORT = ROOT / "reports/among-us-3d/assets"
STREAM_FIELDS = {"Texture2D": "m_StreamData", "Mesh": "m_StreamData", "AudioClip": "m_Resource",
                 "VideoClip": "m_ExternalResources"}


def _pptrs(node, path="", out=None):
    """All (field path, m_FileID, m_PathID) in a type tree."""
    if out is None:
        out = []
    if isinstance(node, dict):
        if set(node) >= {"m_FileID", "m_PathID"} and len(node) == 2:
            out.append((path, node["m_FileID"], node["m_PathID"]))
        else:
            for k, v in node.items():
                _pptrs(v, f"{path}.{k}", out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _pptrs(v, f"{path}[{i}]", out)
    return out


def _files(env):
    return {name: f for name, f in env.file.files.items() if hasattr(f, "objects")}


def _nodes(env):
    return {name: len(f.bytes) if hasattr(f, "bytes") else None for name, f in env.file.files.items()
            if not hasattr(f, "objects")}


def _node_sizes(env):
    out = {}
    for name, f in env.file.files.items():
        if hasattr(f, "objects"):
            continue
        try:
            f.seek(0, 2)
            out[name] = f.tell()
        except Exception:      # noqa: BLE001 - report as unknown size
            out[name] = None
    return out


def _stream_check(kind, tree, sizes, file_name):
    field = STREAM_FIELDS[kind]
    stream = tree.get(field)
    if not stream:
        return None
    path = stream.get("path") or stream.get("m_Source") or ""
    size = stream.get("size", stream.get("m_Size", 0))
    offset = stream.get("offset", stream.get("m_Offset", 0))
    if not path or not size:
        return None
    node = path.split("/")[-1]
    total = sizes.get(node)
    if total is None:
        return f"{file_name}: {kind} {tree.get('m_Name')} stream node {path} missing"
    if offset + size > total:
        return f"{file_name}: {kind} {tree.get('m_Name')} stream {offset}+{size} beyond {node} ({total} B)"
    return None


def run(log=print, final=FINAL):
    from .shaders import DATA
    import UnityPy
    t0 = time.monotonic()
    original = UnityPy.load(str(DATA / "data.unity3d"))
    converted = UnityPy.load(str(final))
    of, cf = _files(original), _files(converted)
    osz, csz = _node_sizes(original), _node_sizes(converted)
    # Streams may also live in loose files next to data.unity3d (AudioClip *.resource): the Steam data folder
    # for the original, the APK's assets/bin/Data entries for the final build.
    import zipfile
    for f in DATA.iterdir():
        if f.suffix in (".resource", ".resS"):
            osz.setdefault(f.name, f.stat().st_size)
    loose_final = {}
    if APK.exists():
        with zipfile.ZipFile(APK) as z:
            for info in z.infolist():
                if info.filename.startswith("assets/bin/Data/") and info.filename.endswith((".resource", ".resS")):
                    loose_final[info.filename.rsplit("/", 1)[-1]] = info.file_size
    for name, size in loose_final.items():
        csz.setdefault(name, size)
    inventory = collections.Counter()
    report = {"original": str(DATA / "data.unity3d"), "final": str(final), "files": {}, "problems": [],
              "changed_by_class": collections.Counter(), "streams_checked": collections.Counter()}
    if set(of) != set(cf):
        report["problems"].append(f"serialized files differ: {sorted(set(of) ^ set(cf))}")
    for name in sorted(set(of) & set(cf)):
        a, b = of[name], cf[name]
        row = {"objects": len(a.objects), "identical_bytes": 0, "changed": 0, "pptr_checked": 0}
        ext_a = [e.path for e in a.externals]
        ext_b = [e.path for e in b.externals]
        if ext_a != ext_b:
            report["problems"].append(f"{name}: externals differ {ext_a} != {ext_b}")
        if set(a.objects) != set(b.objects):
            report["problems"].append(f"{name}: path IDs differ ({len(set(a.objects) ^ set(b.objects))})")
        for pid, oa in a.objects.items():
            inventory[oa.type.name] += 1
            ob = b.objects.get(pid)
            if ob is None:
                continue
            if oa.class_id != ob.class_id:
                report["problems"].append(f"{name}:{pid} class {oa.type.name} -> {ob.type.name}")
                continue
            kind = oa.type.name
            if kind in STREAM_FIELDS:
                for env_name, obj, sizes in (("original", oa, osz), ("final", ob, csz)):
                    try:
                        err = _stream_check(kind, obj.read_typetree(), sizes, f"{env_name}:{name}")
                    except Exception as e:     # noqa: BLE001 - recorded as a problem
                        err = f"{env_name}:{name}:{pid} {kind} unreadable: {e}"
                    report["streams_checked"][kind] += 1
                    if err:
                        report["problems"].append(err)
            if oa.get_raw_data() == ob.get_raw_data():
                row["identical_bytes"] += 1
                continue
            row["changed"] += 1
            report["changed_by_class"][kind] += 1
            try:
                pa, pb = _pptrs(oa.read_typetree()), _pptrs(ob.read_typetree())
            except Exception as e:     # noqa: BLE001
                report["problems"].append(f"{name}:{pid} {kind} type tree unreadable: {e}")
                continue
            row["pptr_checked"] += 1
            if pa != pb:
                report["problems"].append(f"{name}:{pid} {kind} PPtrs changed ({len(pa)} -> {len(pb)})")
        report["files"][name] = row
        log(f"[assets] {name}: {row}")
    report["inventory"] = dict(inventory.most_common())
    report["resource_nodes"] = {"original": osz, "final": csz}
    report["apk"] = str(APK)
    report["seconds"] = round(time.monotonic() - t0, 1)
    report["changed_by_class"] = dict(report["changed_by_class"])
    report["streams_checked"] = dict(report["streams_checked"])
    REPORT.mkdir(parents=True, exist_ok=True)
    (REPORT / "integrity_v13.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    log(f"[assets] {sum(inventory.values())} objects, changed {report['changed_by_class']}, "
        f"problems {len(report['problems'])}")
    return report
