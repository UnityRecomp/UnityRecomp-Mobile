"""V13 inventory of the original scenes (read-only Steam copy): per level file, the scene name from BuildSettings,
object counts by class, cameras, lights by type and mode, colliders, renderers, particle systems, the lightmaps
of LightmapSettings, external file dependencies and the MonoBehaviour scripts (class names from MonoScript).

    urm.bat scenes-inventory  ->  reports/among-us-3d/assets/scenes_v13.json
"""
from __future__ import annotations

import collections
import json
import struct

from . import ROOT

REPORT = ROOT / "reports/among-us-3d/assets"
LIGHT_TYPES = {0: "spot", 1: "directional", 2: "point", 3: "area", 4: "disc"}
LIGHTMAP_MODES = {1: "realtime", 2: "baked", 4: "mixed"}
COLLIDERS = ("BoxCollider", "SphereCollider", "CapsuleCollider", "MeshCollider", "CharacterController",
             "WheelCollider", "TerrainCollider", "BoxCollider2D", "CircleCollider2D", "PolygonCollider2D")


def run(log=print):
    from .shaders import DATA
    import UnityPy
    env = UnityPy.load(str(DATA / "data.unity3d"))
    files = {n: f for n, f in env.file.files.items() if hasattr(f, "objects")}
    settings = next(o for o in files["globalgamemanagers"].objects.values() if o.type.name == "BuildSettings")
    scenes = settings.read_typetree().get("scenes", [])
    report = {"scenes": []}
    script_names = {}
    for i, scene_path in enumerate(scenes):
        name = f"level{i}"
        f = files.get(name)
        if f is None:
            report["scenes"].append({"index": i, "path": scene_path, "missing": True})
            continue
        classes = collections.Counter(o.type.name for o in f.objects.values())
        lights, cameras, scripts, lightmaps = collections.Counter(), [], collections.Counter(), []
        unresolved_scripts = 0
        for o in f.objects.values():
            kind = o.type.name
            if kind == "Light":
                t = o.read_typetree()
                lights[(LIGHT_TYPES.get(t["m_Type"], t["m_Type"]),
                        LIGHTMAP_MODES.get(t.get("m_Lightmapping"), t.get("m_Lightmapping")),
                        "shadows" if t["m_Shadows"]["m_Type"] else "no_shadows")] += 1
            elif kind == "Camera":
                t = o.read_typetree()
                cameras.append({"fov": round(t["field of view"], 2), "near": t["near clip plane"],
                                "far": t["far clip plane"], "ortho": bool(t["orthographic"]),
                                "enabled": bool(t["m_Enabled"])})
            elif kind == "MonoBehaviour":
                # Release builds carry no type tree for scripts: m_Script is read from the fixed header
                # (m_GameObject PPtr 12 B, m_Enabled 1 B + 3 B alignment, m_Script PPtr).
                try:
                    raw = o.get_raw_data()
                    fid, pid = struct.unpack_from("<iq", raw, 16)
                    target = f if fid == 0 else files[f.externals[fid - 1].path.split("/")[-1]]
                    key = (id(target), pid)
                    if key not in script_names:
                        st = target.objects[pid].read()
                        script_names[key] = f"{st.m_Namespace + '.' if st.m_Namespace else ''}{st.m_ClassName} [{st.m_AssemblyName}]"
                    scripts[script_names[key]] += 1
                except Exception:      # noqa: BLE001 - counted as unresolved
                    unresolved_scripts += 1
            elif kind == "LightmapSettings":
                t = o.read_typetree()
                for lm in t.get("m_Lightmaps", []):
                    ref = lm["m_Lightmap"]
                    lightmaps.append({"file_id": ref["m_FileID"], "path_id": ref["m_PathID"]})
        report["scenes"].append({
            "index": i, "path": scene_path, "file": name, "objects": len(f.objects),
            "externals": [e.path for e in f.externals],
            "classes": dict(classes.most_common()),
            "renderers": {k: classes[k] for k in ("MeshRenderer", "SkinnedMeshRenderer", "ParticleSystemRenderer",
                                                  "SpriteRenderer", "LineRenderer", "TrailRenderer") if classes[k]},
            "colliders": {k: classes[k] for k in COLLIDERS if classes[k]},
            "lights": {" / ".join(map(str, k)): v for k, v in lights.most_common()},
            "cameras": cameras, "lightmaps": lightmaps,
            "scripts": dict(scripts.most_common()), "unresolved_scripts": unresolved_scripts,
        })
        log(f"[scenes] {name} {scene_path}: {len(f.objects)} objects, {sum(lights.values())} lights, "
            f"{len(cameras)} cameras, {len(lightmaps)} lightmaps, {len(scripts)} script classes")
    REPORT.mkdir(parents=True, exist_ok=True)
    (REPORT / "scenes_v13.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    return report
