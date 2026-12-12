"""Find the shader assets referenced directly by serialized scene renderers."""
import collections
import json

from .shaders import DATA, REPORT


def scan(log=print, all_scenes=False):
    import UnityPy

    bundle = UnityPy.load(str(DATA / "data.unity3d")).file
    settings, = (o.read_typetree() for o in bundle.files["globalgamemanagers"].objects.values()
                 if o.type.name == "BuildSettings")
    result = []
    scenes = settings["scenes"] if all_scenes else settings["scenes"][:2]
    for index, scene in enumerate(scenes):
        serialized = bundle.files.get(f"level{index}")
        if serialized is None:
            result.append({"scene": scene, "serialized_file": f"level{index}", "status": "missing", "shaders": []})
            continue
        materials = {}
        shader_objects = {}
        references = collections.Counter()
        renderer_counts = collections.Counter()
        unresolved = []
        for reader in serialized.objects.values():
            kind = reader.type.name
            if not kind.endswith("Renderer"):
                continue
            renderer_counts[kind] += 1
            for material in getattr(reader.read(), "m_Materials", ()):
                if not material.m_PathID:
                    continue
                try:
                    target = material.deref()
                    key = target.assets_file.name, target.path_id
                    if key not in materials:
                        obj = target.read()
                        shader = obj.m_Shader.deref()
                        shader_objects[(shader.assets_file.name, shader.path_id)] = shader
                        keywords = getattr(obj, "m_ValidKeywords", None) or (getattr(obj, "m_ShaderKeywords", "") or "").split()
                        materials[key] = (shader.assets_file.name, shader.path_id, tuple(sorted(keywords)))
                    references[materials[key]] += 1
                except (KeyError, ValueError, FileNotFoundError) as err:
                    unresolved.append({"renderer": reader.path_id, "material": material.m_PathID, "error": str(err)})
        shaders = {}
        for (file, path_id, keywords), count in references.most_common():
            key = file, path_id
            if key not in shaders:
                obj = shader_objects[key].read_typetree()
                name = obj["m_ParsedForm"]["m_Name"]
                shaders[key] = {"file": file, "path_id": path_id, "name": name, "slots": 0, "keywords": []}
            item = shaders[key]
            item["slots"] += count
            item["keywords"].append({"material_keywords": list(keywords), "slots": count})
        profile = {"scene": scene, "serialized_file": serialized.name, "renderers": renderer_counts,
                   "unique_materials": len(materials), "unresolved": unresolved,
                   "shaders": sorted(shaders.values(), key=lambda s: (-s["slots"], s["name"]))}
        result.append(profile)
        log(f"[shaders] {scene}: {sum(renderer_counts.values())} renderers, {len(materials)} materials, "
            f"{len(shaders)} shader assets, {len(unresolved)} unresolved slots")
    path = REPORT / ("all_scene_shaders.json" if all_scenes else "startup_scene_shaders.json")
    path.write_text(json.dumps(result, indent=1), encoding="utf-8")
    return result
