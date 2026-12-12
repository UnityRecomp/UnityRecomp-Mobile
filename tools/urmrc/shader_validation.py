"""Targeted lighting tests and device coverage of the existing Android shader batch."""
from collections import Counter, defaultdict
import json
import pickle

from . import shader_android as A, shader_probe as P

APIS = ("vulkan", "gles3")


def _keywords(shader_pass, names, program_type):
    return {
        tuple(sorted(names[i] for i in program["m_KeywordIndices"]))
        for group in shader_pass["progVertex"]["m_PlayerSubPrograms"]
        for program in group if program["m_GpuProgramType"] == program_type
    }


def _case(tag, tree, shader_pass, index, keywords, suffix, **inputs):
    return {
        "id": f"{tag}_{suffix}", "bundle": tag, "shader": tree["m_ParsedForm"]["m_Name"],
        "pass": index, "pass_name": shader_pass["m_Name"] or shader_pass["m_State"]["m_Name"],
        "keywords": keywords, "floats": P.keyword_floats(tree, keywords),
        "vectors": [], "mode": "color", **inputs,
    }


def _run(name, selection, converted, factory, log):
    P.prepare(selection, name, converted=converted, case_factory=factory, log=log)
    P.run_windows(name, log)
    runs = {api: P.run_android(name, api, log) for api in APIS}
    result = P.compare(name, APIS, runs, log)
    result["device_runs"] = {api: {k: v for k, v in run.items() if k != "cases"} for api, run in runs.items()}
    return result


def _save(name, result):
    (P.REPORT / f"probe_{name}.json").write_text(json.dumps(result, indent=1), encoding="utf-8")


def character(log=print):
    import UnityPy
    from UnityPy.helpers.ResourceReader import get_resource_data
    from .shaders import DATA

    key = ("sharedassets0.assets", 933)
    name = "character_v11"
    converted = pickle.loads((A.WORK / "trees/all.pkl").read_bytes())
    game = UnityPy.load(str(DATA / "data.unity3d"))
    shared = game.file.files[key[0]]
    material = shared.objects[7].read_typetree()
    saved = material["m_SavedProperties"]
    ramp_ref = dict(saved["m_TexEnvs"])["_Ramp"]["m_Texture"]
    if ramp_ref["m_FileID"] != 0:
        raise ValueError("first-person hand material no longer references a local ramp")
    ramp = shared.objects[ramp_ref["m_PathID"]].read_typetree()
    atlas = "character_ramp"
    stream = ramp["m_StreamData"]
    if stream["size"]:
        ramp["image data"] = get_resource_data(stream["path"], shared, stream["offset"], stream["size"])
        ramp["m_StreamData"] = {"offset": 0, "size": 0, "path": ""}

    def factory(_, tag, tree, android):
        shader_pass = android["m_ParsedForm"]["m_SubShaders"][0]["m_Passes"][0]
        floats = [{"name": n, "value": v} for n, v in saved["m_Floats"]]
        vectors = [{"name": n, "x": v["r"], "y": v["g"], "z": v["b"], "w": v["a"]}
                   for n, v in saved["m_Colors"]]
        for stimulus in (0, 1):
            for wrap in ("repeat", "clamp"):
                for isolate in (False, True):
                    suffix = f"{wrap}_{'ramp' if isolate else 'forward'}_{stimulus}"
                    yield _case(tag, tree, shader_pass, 0, (), suffix, lighting="character",
                                stimulus=stimulus, ramp=wrap, rampOnly=isolate)
            for mesh in ("quad", "character"):
                mode = "depth" if mesh == "character" else "color"
                for isolate in (False, True):
                    suffix = f"atlas_{mesh}_{'ramp' if isolate else 'forward'}_{stimulus}"
                    yield _case(tag, tree, shader_pass, 0, material.get("m_ValidKeywords", []), suffix,
                                lighting="character", stimulus=stimulus, rampBundle=atlas,
                                rampOnly=isolate, mesh=mesh, mode=mode, floats=floats, vectors=vectors)

    folder = P.prepare([key], name, converted=converted, case_factory=factory, log=log)
    for platform in ("win64", "android"):
        env = UnityPy.load(str(P.OUT / platform / "tex/texcontainer"))
        obj, = (x for x in env.objects if x.type.name == "Texture2D")
        tree = {**ramp, "m_Name": obj.read_typetree()["m_Name"], "image data": bytes(ramp["image data"])}
        obj.save_typetree(tree)
        (folder / platform / atlas).write_bytes(env.file.save(packer="none"))
    P.run_windows(name, log)
    runs = {api: P.run_android(name, api, log) for api in APIS}
    result = P.compare(name, APIS, runs, log)
    result["original_material"] = material["m_Name"]
    result["atlas"] = {k: ramp[k] for k in ("m_Name", "m_Width", "m_Height", "m_TextureFormat",
                                            "m_ColorSpace", "m_TextureSettings")}
    _lighting_responses(name, result, log)


def divergences(log=print, name="divergences_v11", d3d_trig=False):
    """d3d_trig: reconvert the flagged shaders with URM_D3D_TRIG=1 (D3D11 reference sin/cos model, V12)."""
    import os
    converted = pickle.loads((A.WORK / "trees/all.pkl").read_bytes())
    coverage_report = json.loads((P.REPORT / "probe_coverage.json").read_text(encoding="utf-8"))
    flagged = {(s["file"], s["path_id"]): coverage_report["cases"][s["case"]]
               for s in coverage_report["shaders"] if s["vulkan"]["visual_difference"]}
    slime = ("sharedassets0.assets", 907)

    def factory(key, tag, tree, android):
        entry = flagged.get(key)
        index = entry["pass"] if entry else 0
        keywords = entry["keywords"] if entry else []
        shader_pass = android["m_ParsedForm"]["m_SubShaders"][0]["m_Passes"][index]
        mode = "depth" if key == slime else "color"
        yield _case(tag, tree, shader_pass, index, keywords, "legacy", mode=mode)
        for time in (0.0, 1.0, 3.0):
            yield _case(tag, tree, shader_pass, index, keywords, f"time_{int(time)}",
                        mode=mode, fixedTime=True, time=time)
        if key == ("sharedassets2.assets", 983):
            yield _case(tag, tree, shader_pass, index, keywords, "no_displacement",
                        fixedTime=True, time=1.0, floats=[{"name": "_Intensity", "value": 0.0}])
        if key == ("Resources/unity_builtin_extra", 62):
            yield _case(tag, tree, shader_pass, index, keywords, "view_space_normal", mode="depth")

    selection = [*flagged, slime]
    if d3d_trig:
        os.environ[A.D3D_TRIG_ENV] = "1"
        converted = {k: v for k, v in converted.items() if A.resolve_key(k, converted) not in
                     {A.resolve_key(s, converted) for s in selection}}
    try:
        result = _run(name, selection, converted, factory, log)
    finally:
        os.environ.pop(A.D3D_TRIG_ENV, None)
    result["d3d_trig"] = d3d_trig
    _save(name, result)


def divergences_trig(log=print):
    divergences(log, name="divergences_v12_trig", d3d_trig=True)


def special(log=print):
    converted = pickle.loads((A.WORK / "trees/all.pkl").read_bytes())
    baseline = json.loads((P.REPORT / "probe_coverage.json").read_text(encoding="utf-8"))
    pending = {(s["file"], s["path_id"]): s for s in baseline["shaders"]
               if s["reconstruction"] == "complete" and not s["vulkan"]["visible_output"]}
    # A nonsingular view-space normal provides a control for the built-in depth-normal encoder.
    internal = ("Resources/unity_builtin_extra", 62)
    materials = _material_keywords(log)
    for key in list(materials):
        resolved = A.resolve_key(key, converted)
        if key != resolved:
            materials[resolved].update(materials.pop(key))

    def factory(key, tag, tree, android):
        form = android["m_ParsedForm"]
        tested = 0
        baseline_case = baseline["cases"].get(pending.get(key, {}).get("case"), {})
        for index, shader_pass in enumerate(form["m_SubShaders"][0]["m_Passes"]):
            vk = _keywords(shader_pass, form["m_KeywordNames"], A.GPU_VULKAN)
            if not vk:
                continue
            gles = _keywords(shader_pass, form["m_KeywordNames"], A.GPU_GLES3)
            authored = [k for k, _ in materials[key].most_common()]
            prior = tuple(sorted(baseline_case.get("keywords", ())))
            candidates = [k for k in vk if "STEREO_INSTANCING_ON" not in k] or list(vk)
            keywords = min(candidates, key=lambda k: (k not in gles, k == prior, k not in authored, len(k), k))
            yield _case(tag, tree, shader_pass, index, keywords, f"{index}_perspective", mode="depth",
                        fixedTime=True, time=1.25)
            tested += 1
            if tested == 2:
                break

    name = "special_v11"
    result = _run(name, [*pending, internal], converted, factory, log)
    case_groups = defaultdict(list)
    for case_id, case in result["cases"].items():
        case_groups[case_id.rsplit("_", 2)[0]].append(case)
    result["pending_shaders"] = len(pending)
    result["new_evidence"] = {}
    for api in APIS:
        counts = Counter()
        for key in pending:
            old = pending[key][api]
            cases = case_groups[P._safe(f"{key[0]}_{key[1]}")]
            if not old["visible_output"] and any(c[api].get("result_pixels_drawn", 0) for c in cases):
                counts["visible_output"] += 1
            if not old["visible_equivalence"] and any(
                c[api].get("equivalent") and c[api].get("reference_pixels_drawn", 0)
                and c[api].get("result_pixels_drawn", 0) for c in cases
            ):
                counts["visible_equivalence"] += 1
            if not old["gpu_execution_evidence"] and any(
                c[api].get("result_pixels_drawn", 0) or c[api].get("depth", {}).get("result_pixels_written", 0)
                for c in cases
            ):
                counts["gpu_execution_evidence"] += 1
        result["new_evidence"][api] = counts
    _save(name, result)
    log(json.dumps(result["new_evidence"]))


def lighting(log=print):
    converted = pickle.loads((A.WORK / "trees/all.pkl").read_bytes())
    profiles = {
        "Standard": [("screen-shadow", {"DIRECTIONAL", "SHADOWS_SCREEN"}),
                     ("mixing", {"DIRECTIONAL", "LIGHTMAP_ON", "LIGHTMAP_SHADOW_MIXING"})],
        "Airlock/SG_Environment_V3": [("environment", {"LIGHTMAP_ON"}), ("blob", {"_BLOB_SHADOWS"})],
        "Airlock/Character_V2": [("character", set())],
    }
    selection = [key for key, t in converted.items() if t["m_ParsedForm"]["m_Name"] in profiles]

    def factory(key, tag, tree, android):
        form = android["m_ParsedForm"]
        shader_pass = form["m_SubShaders"][0]["m_Passes"][0]
        available = _keywords(shader_pass, form["m_KeywordNames"], A.GPU_VULKAN)
        for profile, required in profiles[form["m_Name"]]:
            keys = [k for k in available if required.issubset(k) and "STEREO_INSTANCING_ON" not in k]
            if not keys:
                log(f"[lighting] {profile}: no matching Vulkan keyword set")
                continue
            keywords = min(keys, key=lambda k: (len(k), k))
            for stimulus in (0, 1):
                yield _case(tag, tree, shader_pass, 0, keywords, f"{profile}_{stimulus}",
                            lighting=profile, stimulus=stimulus, ramp="clamp" if profile == "character" else "")

    result = _run("lighting", selection, converted, factory, log)
    _lighting_responses("lighting", result, log)


def _lighting_responses(name, result, log):
    folder = P.OUT / "cases" / name
    result["responses"] = {}
    clear = bytes([6, 10, 20, 255])
    for case_id in result["cases"]:
        if not case_id.endswith("_0"):
            continue
        prefix = case_id[:-2]
        response = result["responses"][prefix] = {}
        for api, platform in (("d3d11", "win64"), ("vulkan", "android"), ("gles3", "android")):
            directory = folder / platform / P.API_DIR[api]
            first, second = (directory / f"{prefix}_{i}.rgba" for i in (0, 1))
            if first.exists() and second.exists():
                response[api] = P._metrics(first.read_bytes(), second.read_bytes(), clear)
    _save(name, result)
    log(json.dumps(result["responses"]))


def _material_keywords(log):
    import UnityPy
    from .shaders import DATA

    materials = defaultdict(Counter)
    unresolved = 0
    bundle = UnityPy.load(str(DATA / "data.unity3d"))
    for obj in bundle.objects:
        if obj.type.name != "Material":
            continue
        try:
            material = obj.read()
            shader = material.m_Shader.deref()
            key = (shader.assets_file.name, shader.path_id)
            keywords = getattr(material, "m_ValidKeywords", None) or (getattr(material, "m_ShaderKeywords", "") or "").split()
            materials[key][tuple(sorted(keywords))] += 1
        except (KeyError, ValueError, FileNotFoundError, AttributeError):
            unresolved += 1
    log(f"[coverage] material keyword sets for {len(materials)} shader objects; {unresolved} unresolved")
    return materials


def coverage(log=print):
    converted = pickle.loads((A.WORK / "trees/all.pkl").read_bytes())
    batch = json.loads((P.REPORT / "android_all_programs.json").read_text(encoding="utf-8"))
    variants = json.loads((P.REPORT / "android_all_variants.json").read_text(encoding="utf-8"))
    if len(batch) != len(variants) or any(x["name"] != y["name"] for x, y in zip(batch, variants)):
        raise ValueError("shader batch reports do not match")
    for item, variant in zip(batch, variants):
        item["reconstruction"] = variant["status"]
    materials = _material_keywords(log)
    # Normalize built-in references using the batch keys, independent of material order.
    for key in list(materials):
        resolved = A.resolve_key(key, converted)
        if key != resolved:
            materials[resolved].update(materials.pop(key))
    selection = [(item["file"], item["path_id"]) for item in batch if item["programs_vulkan"]]

    def factory(key, tag, tree, android):
        form = android["m_ParsedForm"]
        for index, shader_pass in enumerate(form["m_SubShaders"][0]["m_Passes"]):
            vk = _keywords(shader_pass, form["m_KeywordNames"], A.GPU_VULKAN)
            if not vk:
                continue
            gles = _keywords(shader_pass, form["m_KeywordNames"], A.GPU_GLES3)
            authored = [k for k, _ in materials[key].most_common()]
            candidates = []
            for material in authored:
                matching = [k for k in vk if set(material).issubset(k) and "STEREO_INSTANCING_ON" not in k]
                if matching:
                    candidates = matching
                    break
            keywords = min(candidates or vk, key=lambda k: (
                "STEREO_INSTANCING_ON" in k, k not in gles, len(k), k))
            yield _case(tag, tree, shader_pass, index, keywords, "representative",
                        material_keywords=bool(candidates))
            return

    result = _run("coverage", selection, converted, factory, log)
    result["shaders"] = batch
    classify_coverage(result)
    _save("coverage", result)
    log(json.dumps(result["complete_shader_summary"]))


def classify_coverage(result):
    totals = {api: Counter() for api in APIS}
    for item in result["shaders"]:
        shader, key = item["name"], (item["file"], item["path_id"])
        tag = P._safe(f"{key[0]}_{key[1]}")
        case_id = f"{tag}_representative"
        case = result["cases"].get(case_id, {})
        if case:
            item["case"] = case_id
        for api in APIS:
            entry = case.get(api, {})
            depth = entry.get("depth", {})
            drawn = entry.get("result_pixels_drawn", 0) > 0
            reference_drawn = entry.get("reference_pixels_drawn", 0) > 0
            written = depth.get("result_pixels_written", 0) > 0
            equivalent = drawn and reference_drawn and entry.get("equivalent", False)
            status = entry.get("status", "missing")
            validation = {
                "unity_supported_pass": status == "rendered",
                "draw_submitted_and_read_back": status == "rendered",
                "visible_output": drawn, "depth_write": written,
                "gpu_execution_evidence": drawn or written,
                "visible_equivalence": equivalent,
                "visual_difference": (drawn or reference_drawn) and not entry.get("equivalent", False),
                "requires_further_validation": not equivalent,
                "device_status": status,
            }
            if not drawn:
                validation["possible_required_inputs"] = _special_inputs(shader)
            item[api] = validation
            if item["reconstruction"] == "complete":
                totals[api].update(k for k, v in validation.items() if v is True)
                totals[api][status] += 1
    result["complete_shader_summary"] = totals


def _special_inputs(shader):
    name = shader.lower()
    hints = []
    for terms, input_type in (
        (("particle", "/vfx/"), "particle vertex streams"),
        (("character", "skin", "avatar"), "skinned mesh and character lighting"),
        (("post", "bloom", "blit", "tonemap", "debug"), "camera source textures or render passes"),
        (("light", "environment", "terrain"), "lightmaps, light buffers or terrain geometry"),
        (("sprite", "/ui/", "textmesh"), "UI geometry, atlas and clip state"),
    ):
        if any(term in name for term in terms):
            hints.append(input_type)
    return hints or ["material-specific geometry, textures, state or buffers"]


# ------------------------------------------------------------------------------------------ V12 materials
TEXTURE_PIXEL_LIMIT = 2048 * 2048
ACTIVATION = __import__("re").compile(r"Scale|Show|Visible|Enable|Opacity", __import__("re").I)     # larger textures (lightmaps) stay on the probe's synthetic input


def _pending_v11(converted):
    """Complete shaders without Vulkan colour or depth evidence after the V10 coverage and V11 special probes."""
    coverage_report = json.loads((P.REPORT / "probe_coverage.json").read_text(encoding="utf-8"))
    special_report = json.loads((P.REPORT / "probe_special_v11.json").read_text(encoding="utf-8"))
    evidence = {c["shader"] for c in special_report["cases"].values()
                if c.get("vulkan", {}).get("status") == "rendered"
                and (c["vulkan"].get("result_pixels_drawn", 0) or c["vulkan"].get("depth", {}).get("result_pixels_written", 0))}
    return [(s["file"], s["path_id"]) for s in coverage_report["shaders"]
            if s["reconstruction"] == "complete" and not s["vulkan"]["gpu_execution_evidence"] and s["name"] not in evidence]


def _texture_tree(obj):
    from UnityPy.helpers.ResourceReader import get_resource_data
    tree = obj.read_typetree()
    stream = tree["m_StreamData"]
    if stream["size"]:
        tree["image data"] = get_resource_data(stream["path"], obj.assets_file, stream["offset"], stream["size"])
        tree["m_StreamData"] = {"offset": 0, "size": 0, "path": ""}
    tree["image data"] = bytes(tree["image data"])
    return tree


def _rgba_tree(obj):
    """The original texture decoded once on the PC and stored as uncompressed RGBA32 (one mip): both backends
    then sample identical texels, separating shader equivalence from BC -> ETC2/ASTC recompression."""
    from PIL import Image
    tree = obj.read_typetree()
    image = obj.read().image.convert("RGBA").transpose(Image.FLIP_TOP_BOTTOM)   # Unity rows are bottom-up
    data = image.tobytes()
    tree.update({"m_TextureFormat": 4, "m_MipCount": 1, "m_CompleteImageSize": len(data), "image data": data,
                 "m_StreamData": {"offset": 0, "size": 0, "path": ""}})
    if "m_PlatformBlob" in tree:
        tree["m_PlatformBlob"] = []
    return tree


def _texture_bundle(platform, tree, target):
    import UnityPy
    env = UnityPy.load(str(P.OUT / platform / "tex/texcontainer"))
    obj, = (x for x in env.objects if x.type.name == "Texture2D")
    obj.save_typetree({**tree, "m_Name": obj.read_typetree()["m_Name"]})
    target.write_bytes(env.file.save(packer="none"))


def _material_meshes(game, targets, log):
    """{material (file, path_id): (Mesh object, submesh index, renderer kind)} from the first renderer of the game
    that uses the material. A raw-byte search for the material PPtr selects candidates before the type tree read."""
    import struct
    found, fallback = {}, {}
    files = {n: f for n, f in game.file.files.items() if hasattr(f, "objects")}
    for name, f in files.items():
        externals = [e.path.split("/")[-1].lower() for e in f.externals]
        patterns = {}
        for mkey in targets:
            if mkey in found:
                continue
            if mkey[0] == name:
                fid = 0
            else:
                base = mkey[0].split("/")[-1].lower()
                if base not in externals:
                    continue
                fid = externals.index(base) + 1
            patterns[struct.pack("<iq", fid, mkey[1])] = mkey
        if not patterns:
            continue
        for obj in f.objects.values():
            if obj.type.name not in ("MeshRenderer", "SkinnedMeshRenderer"):
                continue
            raw = obj.get_raw_data()
            hits = [m for pat, m in patterns.items() if pat in raw and m not in found]
            if not hits:
                continue
            tree = obj.read_typetree()
            mats = [(f.assets_file if hasattr(f, "assets_file") else f, m["m_FileID"], m["m_PathID"]) for m in tree["m_Materials"]]
            try:
                if obj.type.name == "SkinnedMeshRenderer":
                    mesh = obj.read().m_Mesh.deref()
                else:
                    go = obj.read().m_GameObject.deref().read()
                    mesh = None
                    for comp in go.m_Components:
                        c = comp.deref()
                        if c is not None and c.type.name == "MeshFilter":
                            mesh = c.read().m_Mesh.deref()
                            break
            except (KeyError, ValueError, AttributeError, FileNotFoundError):
                continue
            if mesh is None:
                continue
            fids = {m: struct.unpack("<iq", pat)[0] for pat, m in patterns.items()}
            builtin = mesh.assets_file.name.lower().endswith(("default resources", "unity_builtin_extra"))
            for mkey in hits:
                pid = mkey[1]
                index = next((i for i, (_, fid, p) in enumerate(mats) if p == pid and fid == fids[mkey]), None)
                if index is None:
                    continue  # the byte pattern was something else (not a material slot)
                if builtin:
                    fallback.setdefault(mkey, (mesh, index, obj.type.name))
                else:
                    found[mkey] = (mesh, index, obj.type.name)
    for mkey, hit in fallback.items():
        found.setdefault(mkey, hit)
    log(f"[materials] game meshes for {len(found)}/{len(targets)} materials ({len(fallback)} built-in fallbacks)")
    return found


def _mesh_tree(obj):
    from UnityPy.helpers.ResourceReader import get_resource_data
    tree = obj.read_typetree()
    stream = tree["m_StreamData"]
    if stream["size"]:
        tree["m_VertexData"]["m_DataSize"] = bytes(get_resource_data(stream["path"], obj.assets_file,
                                                                     stream["offset"], stream["size"]))
        tree["m_StreamData"] = {"offset": 0, "size": 0, "path": ""}
    return tree


def _mesh_bundle(platform, tree, target):
    import UnityPy
    env = UnityPy.load(str(P.OUT / platform / "mesh/meshcontainer"))
    obj, = (x for x in env.objects if x.type.name == "Mesh")
    obj.save_typetree({**tree, "m_Name": obj.read_typetree()["m_Name"]})
    target.write_bytes(env.file.save(packer="none"))


def materials(log=print):
    """Pending shaders drawn with the game's own materials: saved floats, colours, keywords and textures.

    D3D11 receives the original texture; Android the converted texture of the APK bundle (work/textures), so the
    case also exercises the texture conversion. Shaders without any game material are listed with that reason."""
    import UnityPy
    from .shaders import DATA
    converted = pickle.loads((A.WORK / "trees/all.pkl").read_bytes())
    pending = set(_pending_v11(converted))
    game = UnityPy.load(str(DATA / "data.unity3d"))
    android_game = UnityPy.load(str(A.ROOT / "work/textures/data.unity3d"))
    found = defaultdict(list)
    for obj in game.objects:
        if obj.type.name != "Material":
            continue
        try:
            shader = obj.read().m_Shader.deref()
            key = A.resolve_key((shader.assets_file.name, shader.path_id), converted)
        except (KeyError, ValueError, FileNotFoundError, AttributeError):
            continue
        if key in pending:
            found[key].append(obj)
    textures, cases_by_key, skipped = {}, {}, {}

    def texture(pptr):
        target = pptr.deref()
        if target is None or target.type.name != "Texture2D":
            return None
        tkey = (target.assets_file.name, target.path_id)
        if tkey not in textures:
            tree = target.read_typetree()
            if tree["m_Width"] * tree["m_Height"] > TEXTURE_PIXEL_LIMIT:
                textures[tkey] = None
                skipped[f"{tkey[0]}:{tkey[1]}"] = f"{tree['m_Name']} {tree['m_Width']}x{tree['m_Height']} over the probe limit"
            else:
                android = android_game.file.files[tkey[0]].objects[tkey[1]]
                textures[tkey] = {"tag": "tex_" + P._safe(f"{tkey[0]}_{tkey[1]}"), "name": tree["m_Name"],
                                  "win64": _texture_tree(target), "android": _texture_tree(android),
                                  "rgba": _rgba_tree(target)}
        return textures[tkey]

    for key, objs in found.items():
        chosen, seen = [], set()
        for obj in objs:
            tree = obj.read_typetree()
            kws = tuple(sorted(tree.get("m_ValidKeywords") or (tree.get("m_ShaderKeywords") or "").split()))
            if kws not in seen:
                seen.add(kws)
                chosen.append((obj, tree, kws))
        cases_by_key[key] = chosen[:2]
    material_keys = {(o.assets_file.name, o.path_id) for chosen in cases_by_key.values() for o, _, _ in chosen}
    meshes = _material_meshes(game, material_keys, log)
    mesh_bundles = {}

    def factory(key, tag, tree, android):
        form = android["m_ParsedForm"]
        for mi, (obj, mtree, kws) in enumerate(cases_by_key.get(key, [])):
            material = obj.read()
            saved = mtree["m_SavedProperties"]
            floats = [{"name": n, "value": v} for n, v in saved["m_Floats"]]
            vectors = [{"name": n, "x": v["r"], "y": v["g"], "z": v["b"], "w": v["a"]} for n, v in saved["m_Colors"]]
            texs = []
            for name, env in material.m_SavedProperties.m_TexEnvs:
                if env.m_Texture.path_id == 0:
                    continue
                t = texture(env.m_Texture)
                if t:
                    texs.append({"name": name, "bundle": t["tag"], "sx": env.m_Scale.x, "sy": env.m_Scale.y,
                                 "ox": env.m_Offset.x, "oy": env.m_Offset.y})
            mesh_inputs = {}
            hit = meshes.get((obj.assets_file.name, obj.path_id))
            if hit:
                mesh, submesh, renderer = hit
                mtag = "mesh_" + P._safe(f"{mesh.assets_file.name}_{mesh.path_id}")
                mesh_bundles[mtag] = mesh
                mesh_inputs = {"meshBundle": mtag, "submesh": submesh, "mesh_source": renderer}
            passes = [(i, p) for i, p in enumerate(form["m_SubShaders"][0]["m_Passes"])
                      if _keywords(p, form["m_KeywordNames"], A.GPU_VULKAN)]
            # Parameters the game's scripts drive at run time (part scale/visibility); the saved material keeps 0.
            active = [{"name": f["name"], "value": 1.0 if f["value"] == 0 and ACTIVATION.search(f["name"]) else f["value"]}
                      for f in floats]
            variants = [("", floats, texs)] + ([("_active", active, texs)] if active != floats else [])
            if texs:
                rgba = [{**t, "bundle": "rgba_" + t["bundle"]} for t in texs]
                variants.append(("_rgba", active, rgba))
            for index, shader_pass in passes[:3]:
                for mode in ("color", "depth"):
                    for flip in ((False, True) if mesh_inputs else (False,)):
                        for suffix, values, slots in variants:
                            if suffix == "_rgba" and (flip or mode != "color"):
                                continue
                            yield _case(tag, tree, shader_pass, index, list(kws),
                                        f"m{mi}_{index}_{mode}" + ("_flip" if flip else "") + suffix, mode=mode,
                                        floats=values, vectors=vectors, textures=slots, fixedTime=True, time=1.25,
                                        material=mtree["m_Name"], flip=flip, activated=bool(suffix), **mesh_inputs)

    name = "materials_v12"
    selection = sorted(found)
    folder = P.prepare(selection, name, converted=converted, case_factory=factory, log=log)
    for t in textures.values():
        if t:
            for platform in ("win64", "android"):
                _texture_bundle(platform, t[platform], folder / platform / t["tag"])
                _texture_bundle(platform, t["rgba"], folder / platform / ("rgba_" + t["tag"]))
    for mtag, mesh in mesh_bundles.items():
        tree = _mesh_tree(mesh)
        for platform in ("win64", "android"):
            _mesh_bundle(platform, tree, folder / platform / mtag)
    P.run_windows(name, log)
    runs = {api: P.run_android(name, api, log) for api in APIS}
    result = P.compare(name, APIS, runs, log)
    result["device_runs"] = {api: {k: v for k, v in run.items() if k != "cases"} for api, run in runs.items()}
    names = {k: converted[k]["m_ParsedForm"]["m_Name"] for k in pending}
    result["without_game_material"] = sorted(names[k] for k in pending if k not in found)
    result["textures"] = {t["tag"]: {"name": t["name"], "win64_format": t["win64"]["m_TextureFormat"],
                                     "android_format": t["android"]["m_TextureFormat"]}
                          for t in textures.values() if t}
    result["textures_skipped"] = skipped
    result["meshes"] = {mtag: {"name": m.read().m_Name, "source": f"{m.assets_file.name}:{m.path_id}"}
                        for mtag, m in mesh_bundles.items()}
    result["per_shader"] = _evidence_per_shader(result, names)
    _save(name, result)
    log(json.dumps({api: Counter(v[api] for v in result["per_shader"].values()) for api in APIS}))


def _vat_controller(obj):
    """SG.VAT.VATController (MonoBehaviour without type tree): bounds, meshes, frame counts and state motions."""
    import struct
    b, p = obj.get_raw_data(), 12 + 4 + 12

    def read(fmt):
        nonlocal p
        v = struct.unpack_from("<" + fmt, b, p)
        p += struct.calcsize("<" + fmt)
        return v

    def text():
        nonlocal p
        n, = read("i")
        v = b[p:p + n].decode("utf-8")
        p = (p + n + 3) & ~3
        return v

    def many(fmt):
        n, = read("i")
        return [read(fmt) for _ in range(n)]

    out = {"name": text(), "size": read("i")[0], "min": read("3f"), "max": read("3f")}
    out["meshes"] = [m[1] for m in many("iq")]
    out["frames"] = [v[0] for v in many("i")]
    out["fps"] = [v[0] for v in many("i")]
    out["states"] = []
    for _ in range(read("i")[0]):
        read("2i")
        out["states"].append({"name": text(), "motion": many("4f")})
    if p != len(b):
        raise ValueError(f"VATController layout: {len(b) - p} bytes left")
    return out


def gameplay(log=print):
    """V21: gameplay shaders whose saved materials draw nothing because scripts fill them in at run time.

    Character_VAT takes the parameters SG.VAT.VATAnimation computes (Init/UpdateProperties in GameAssembly) from the
    game's VATController; the UI shaders get their materials seen from a real camera distance. Where the run-time
    value is not stored in the game's data (TransitionNameText, NameTag text), the case sweeps the property."""
    import UnityPy
    from .shaders import DATA
    converted = pickle.loads((A.WORK / "trees/all.pkl").read_bytes())
    game = UnityPy.load(str(DATA / "data.unity3d"))
    android_game = UnityPy.load(str(A.ROOT / "work/textures/data.unity3d"))
    shared = "sharedassets0.assets"
    wanted = {(shared, i) for i in (924, 926, 927, 936)}
    materials_of = defaultdict(list)
    for obj in game.objects:
        if obj.type.name != "Material":
            continue
        try:
            shader = obj.read().m_Shader.deref()
        except (KeyError, ValueError, FileNotFoundError, AttributeError):
            continue
        if shader is not None and (shader.assets_file.name, shader.path_id) in wanted:
            materials_of[(shader.assets_file.name, shader.path_id)].append(obj)
    renderers = _material_meshes(game, {(o.assets_file.name, o.path_id) for v in materials_of.values() for o in v}, log)
    objects = game.file.files[shared].objects
    vat = _vat_controller(objects[454367])
    textures, meshes = {}, {}

    def mesh_tag(mesh):
        tag = "mesh_" + P._safe(f"{mesh.assets_file.name}_{mesh.path_id}")
        meshes[tag] = mesh
        return tag

    def inputs(obj):
        material, saved = obj.read(), obj.read_typetree()["m_SavedProperties"]
        slots = []
        for name, env in material.m_SavedProperties.m_TexEnvs:
            target = env.m_Texture.deref() if env.m_Texture.path_id else None
            if target is None or target.type.name != "Texture2D":
                continue
            key = (target.assets_file.name, target.path_id)
            tag = "tex_" + P._safe(f"{key[0]}_{key[1]}")
            textures[tag] = (target, android_game.file.files[key[0]].objects[key[1]])
            slots.append({"name": name, "bundle": tag, "sx": env.m_Scale.x, "sy": env.m_Scale.y,
                          "ox": env.m_Offset.x, "oy": env.m_Offset.y})
        return dict(saved["m_Floats"]), {n: [c[k] for k in "rgba"] for n, c in saved["m_Colors"]}, slots

    def factory(key, tag, tree, android):
        form = android["m_ParsedForm"]
        passes = [(i, p) for i, p in enumerate(form["m_SubShaders"][0]["m_Passes"])
                  if _keywords(p, form["m_KeywordNames"], A.GPU_VULKAN)]

        def emit(suffix, keywords, floats, vectors, slots, mesh, submesh, time, distance, **extra):
            for index, shader_pass in passes:
                for flip in (False, True):
                    yield _case(tag, tree, shader_pass, index, list(keywords), f"{suffix}_{index}" + ("_flip" if flip else ""),
                                floats=[{"name": n, "value": v} for n, v in floats.items()],
                                vectors=[dict(zip(("name", "x", "y", "z", "w"), (n, *v))) for n, v in vectors.items()],
                                textures=slots, meshBundle=mesh, submesh=submesh, flip=flip, fixedTime=True, time=time,
                                cameraDistance=distance, **extra)

        for mi, obj in enumerate(materials_of[key]):
            floats, vectors, slots = inputs(obj)
            name = obj.read().m_Name
            if key[1] == 924:
                for si, state in enumerate(vat["states"]):
                    for i, (start, end, ox, oy) in enumerate(state["motion"]):
                        if end <= start:
                            continue
                        v = {**vectors, "_MinBounds": [*vat["min"], vat["frames"][i] / vat["size"]],
                             "_MaxBounds": [*vat["max"], float(vat["size"])],
                             "_TimeData0": [start, end, ox, vat["fps"][i] / vat["size"]], "_TimeData1": [0.0, 1.0, 0.0, 0.0]}
                        mesh = mesh_tag(objects[vat["meshes"][i]])
                        for t in (0.0, 0.4, 1.25, 3.0):
                            yield from emit(f"s{si}m{i}t{int(t * 100)}", ["_VAT_SIMPLE"], floats, v, slots, mesh, 0, t, 3.0,
                                            material=name, state=state["name"])
                continue
            hit = renderers.get((obj.assets_file.name, obj.path_id))
            if not hit and name == "MT_UI_NameTag":  # assigned by script: the game's SM_UI_NameTag mesh
                hit = (game.file.files["resources.assets"].objects[433], 0, "SM_UI_NameTag")
            if not hit:
                log(f"[gameplay] {name}: no renderer in the game's scenes uses this material")
                continue
            mesh, submesh, _ = hit
            if mesh.assets_file.name.lower().endswith(("default resources", "unity_builtin_extra")):
                log(f"[gameplay] {name}: built-in mesh")
            mtag = mesh_tag(mesh)
            if key[1] == 926:
                sweeps = [("saved", {}), ("fill", {"_Fill": 0.5}), ("off", {"_Disabled": 1.0}), ("tile", {"_Tile": 5.0, "_ButtonTile": 3.0})]
                sweeps = [(n, d, {}) for n, d in sweeps]
            elif key[1] == 927:
                sweeps = [("saved", {}, {}), ("talk", {"_Talk": 1.0, "_PlayerIconShow": 1.0}, {}), ("muted", {"_Muted": 1.0}, {}), ("id", {"_AtlasID": 4.0}, {})]
            else:
                sweeps = [(f"c{int(c * 100)}f{int(f * 10)}r{int(r * 10)}", {"_CenterOffset": c, "_Fade": f, "_FadeRight": r}, {"_Color": [1.0, 0.8, 0.6, 1.0]})
                          for c in (0.3, 1.5) for f in (0.0, 0.5, 1.0) for r in (0.0, 0.5, 1.0)]
            for sweep, df, dv in sweeps:
                yield from emit(f"m{mi}_{sweep}", [], {**floats, **df}, {**vectors, **dv}, slots, mtag, submesh, 1.25, 3.0, material=name)

    name = "gameplay_v21"
    folder = P.prepare(sorted(wanted), name, converted=converted, case_factory=factory, log=log)
    for tag, (win, android) in textures.items():
        for platform in ("win64", "android"):  # same decoded texels on both: this probe is about the shaders
            _texture_bundle(platform, _rgba_tree(win), folder / platform / tag)
    for tag, mesh in meshes.items():
        tree = _mesh_tree(mesh)
        for platform in ("win64", "android"):
            _mesh_bundle(platform, tree, folder / platform / tag)
    P.run_windows(name, log)
    runs = {api: P.run_android(name, api, log) for api in APIS}
    result = P.compare(name, APIS, runs, log)
    result["device_runs"] = {api: {k: v for k, v in run.items() if k != "cases"} for api, run in runs.items()}
    result["per_shader"] = _evidence_per_shader(result, None)
    _save(name, result)
    for shader, row in result["per_shader"].items():
        log(f"[gameplay] {shader}: {row}")


def _evidence_per_shader(result, names):
    """execution: the device drew colour or depth; equivalent: some case drew visible colour within tolerance."""
    out = {}
    by_shader = defaultdict(list)
    for case in result["cases"].values():
        by_shader[case["shader"]].append(case)
    for shader, cases in by_shader.items():
        row = {}
        for api in APIS:
            drawn = any(c[api].get("result_pixels_drawn", 0) for c in cases)
            depth = any(c[api].get("depth", {}).get("result_pixels_written", 0) for c in cases)
            equivalent = any(c[api].get("equivalent") and c[api].get("reference_pixels_drawn", 0)
                             and c[api].get("result_pixels_drawn", 0) for c in cases)
            reference_blank = not any(c[api].get("reference_pixels_drawn", 0) for c in cases)
            row[api] = ("visible_equivalent" if equivalent else "visible_different" if drawn
                        else "depth_only" if depth else "blank_reference" if reference_blank else "no_output")
        out[shader] = row
    return out


def consolidate(log=print):
    """V12 per-shader classification over every device probe (V10 coverage, V11 special/character/divergences,
    V12 materials and divergences with the D3D11 trig model) -> reports/among-us-3d/shaders/coverage_v12.json."""
    coverage_report = json.loads((P.REPORT / "probe_coverage.json").read_text(encoding="utf-8"))
    probes = ["probe_coverage", "probe_special_v11", "probe_character_v11", "probe_divergences_v11",
              "probe_materials_v12", "probe_gameplay_v21", "probe_divergences_v12_trig", "probe_startup", "probe_lighting"]
    cases = defaultdict(list)
    for name in probes:
        path = P.REPORT / f"{name}.json"
        if not path.exists():
            continue
        for case_id, case in json.loads(path.read_text(encoding="utf-8"))["cases"].items():
            cases[case["shader"]].append((name, case_id, case))
    rows, totals = [], {api: Counter() for api in APIS}
    for s in coverage_report["shaders"]:
        row = {"name": s["name"], "file": s["file"], "path_id": s["path_id"], "reconstruction": s["reconstruction"]}
        for api in APIS:
            mine = [(n, i, c[api]) for n, i, c in cases.get(s["name"], []) if api in c]
            accepted = any(c.get("status") == "rendered" for _, _, c in mine)
            drew = any(c.get("result_pixels_drawn", 0) for _, _, c in mine)
            depth = any(c.get("depth", {}).get("result_pixels_written", 0) for _, _, c in mine)
            equivalent = [f"{n}:{i}" for n, i, c in mine
                          if c.get("equivalent") and c.get("reference_pixels_drawn", 0) and c.get("result_pixels_drawn", 0)]
            reference_blank = mine and not any(c.get("reference_pixels_drawn", 0) for _, _, c in mine)
            if s["reconstruction"] != "complete":
                state = "partial_reconstruction" if s["reconstruction"] == "partial" else s["reconstruction"]
            elif not accepted:
                state = "not_accepted"
            elif equivalent:
                state = "visually_equivalent"
            elif drew:
                state = "different"
            elif depth:
                state = "depth_only"
            elif reference_blank:
                state = "reference_draws_nothing"
            else:
                state = "no_output"
            row[api] = {"state": state, "accepted": accepted, "drew_pixels": drew, "depth_written": depth,
                        "equivalent_case": equivalent[0] if equivalent else None}
            totals[api][state] += 1
        rows.append(row)
    report = {"shaders": len(rows), "totals": {api: dict(totals[api]) for api in APIS}, "rows": rows,
              "probes": probes}
    (P.REPORT / "coverage_v12.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    log(json.dumps(report["totals"], indent=1))
    return report


# ------------------------------------------------------------------------------------------ V13 characters
def _clip_bundle(platform, tree, target):
    import UnityPy
    env = UnityPy.load(str(P.OUT / platform / "clip/clipcontainer"))
    obj, = (x for x in env.objects if x.type.name == "AnimationClip")
    obj.save_typetree({**tree, "m_Name": tree["m_Name"]})
    target.write_bytes(env.file.save(packer="none"))


def _transform(go):
    for comp in go.m_Components:
        obj = comp.deref()
        if obj is not None and obj.type.name in ("Transform", "RectTransform"):
            return obj
    raise ValueError(f"{go.m_Name} has no Transform")


def _skeleton(root_transform):
    """Depth-first list of the Transform subtree: (nodes for the probe, {transform path_id: index})."""
    nodes, index = [], {}
    stack = [(root_transform, -1)]
    while stack:
        obj, parent = stack.pop()
        t = obj.read()
        index[obj.path_id] = len(nodes)
        p, r, s = t.m_LocalPosition, t.m_LocalRotation, t.m_LocalScale
        nodes.append({"name": t.m_GameObject.deref().read().m_Name, "parent": parent,
                      "px": p.x, "py": p.y, "pz": p.z, "rx": r.x, "ry": r.y, "rz": r.z, "rw": r.w,
                      "sx": s.x, "sy": s.y, "sz": s.z})
        me = len(nodes) - 1
        for child in reversed(t.m_Children):
            stack.append((child.deref(), me))
    return nodes, index


CHARACTER_RENDERERS = [("sharedassets0.assets", 446513)]     # SK_Crewmate_01 with MT_Crewmate_01, legacy Animation


def characters(log=print):
    """Original crewmate: game mesh (bone weights, bind poses, vertex colours), game skeleton (names, local TRS),
    game legacy clips sampled at fixed times, game material and textures, drawn with the converted shader."""
    import UnityPy
    from .shaders import DATA
    converted = pickle.loads((A.WORK / "trees/all.pkl").read_bytes())
    game = UnityPy.load(str(DATA / "data.unity3d"))
    android_game = UnityPy.load(str(A.ROOT / "work/textures/data.unity3d"))
    jobs, assets = {}, {"meshes": {}, "clips": {}, "textures": {}}
    for file, pid in CHARACTER_RENDERERS:
        robj = game.file.files[file].objects[pid]
        renderer = robj.read()
        mesh = renderer.m_Mesh.deref()
        material_obj = renderer.m_Materials[0].deref()
        material = material_obj.read()
        mtree = material_obj.read_typetree()
        shader = material.m_Shader.deref()
        skey = A.resolve_key((shader.assets_file.name, shader.path_id), converted)
        # The Animation component sits on an ancestor; clip paths are relative to it.
        holder = _transform(renderer.m_GameObject.deref().read())
        animation, root = None, holder
        while root is not None:
            go = root.read().m_GameObject.deref().read()
            animation = next((c.deref() for c in go.m_Components if c.deref() is not None and c.deref().type.name == "Animation"), None)
            if animation is not None:
                break
            father = root.read().m_Father
            root = father.deref() if father.path_id else None
        if animation is None:
            raise ValueError("no legacy Animation above the renderer")
        nodes, index = _skeleton(root)
        bones = [index[b.path_id] for b in renderer.m_Bones]
        clips = [c.deref() for c in animation.read().m_Animations if c.path_id][:2]
        mtag = "mesh_" + P._safe(f"{mesh.assets_file.name}_{mesh.path_id}")
        assets["meshes"][mtag] = mesh
        clip_inputs = []
        for clip in clips:
            ctree = clip.read_typetree()
            ctag = "clip_" + P._safe(f"{clip.assets_file.name}_{clip.path_id}")
            assets["clips"][ctag] = ctree
            # Legacy clips keep the default m_MuscleClip.m_StopTime (1.0); their length is the last curve key.
            stop = max((k["time"] for kind in ("m_RotationCurves", "m_PositionCurves", "m_EulerCurves",
                                               "m_ScaleCurves", "m_FloatCurves")
                        for curve in ctree.get(kind, []) for k in curve["curve"]["m_Curve"]), default=1.0)
            clip_inputs.append((ctag, ctree["m_Name"], [0.0, round(stop / 3, 4), round(2 * stop / 3, 4)]))
        texs = []
        for name, env in material.m_SavedProperties.m_TexEnvs:
            target = env.m_Texture.deref() if env.m_Texture.path_id else None
            if target is None or target.type.name != "Texture2D":
                continue
            ttag = "tex_" + P._safe(f"{target.assets_file.name}_{target.path_id}")
            assets["textures"][ttag] = {"win64": _texture_tree(target), "rgba": _rgba_tree(target),
                                        "android": _texture_tree(android_game.file.files[target.assets_file.name].objects[target.path_id])}
            texs.append({"name": name, "bundle": ttag, "sx": env.m_Scale.x, "sy": env.m_Scale.y,
                         "ox": env.m_Offset.x, "oy": env.m_Offset.y})
        saved = mtree["m_SavedProperties"]
        jobs.setdefault(skey, []).append({
            "material": mtree["m_Name"], "mesh": mtag, "nodes": nodes, "bones": bones,
            "rootBone": index.get(renderer.m_RootBone.path_id, -1), "rendererNode": index[holder.path_id],
            "keywords": sorted(mtree.get("m_ValidKeywords") or []), "clips": clip_inputs, "textures": texs,
            "floats": [{"name": n, "value": v} for n, v in saved["m_Floats"]],
            "vectors": [{"name": n, "x": v["r"], "y": v["g"], "z": v["b"], "w": v["a"]} for n, v in saved["m_Colors"]]})
        log(f"[characters] {mesh.read().m_Name}: {len(nodes)} nodes, {len(bones)} bones, clips "
            f"{[c[1] for c in clip_inputs]}, shader {converted[skey]['m_ParsedForm']['m_Name']}")

    def factory(key, tag, tree, android):
        form = android["m_ParsedForm"]
        passes = [(i, p) for i, p in enumerate(form["m_SubShaders"][0]["m_Passes"])
                  if _keywords(p, form["m_KeywordNames"], A.GPU_VULKAN)][:2]
        for ji, job in enumerate(jobs[key]):
            rgba = [{**t, "bundle": "rgba_" + t["bundle"]} for t in job["textures"]]
            for ctag, cname, times in job["clips"]:
                for ti, time_ in enumerate(times):
                    for index, shader_pass in passes:
                        for mode, flip in (("color", False), ("color", True), ("depth", False), ("depth", True)):
                            for suffix, slots in (("", job["textures"]), ("_rgba", rgba)):
                                yield _case(tag, tree, shader_pass, index, job["keywords"],
                                            f"c{ji}_{P._safe(cname)}_t{ti}_p{index}_{mode}{'_flip' if flip else ''}{suffix}",
                                            mode=mode, flip=flip,
                                            floats=job["floats"], vectors=job["vectors"], textures=slots,
                                            fixedTime=True, time=1.25, material=job["material"],
                                            meshBundle=job["mesh"], skeleton=job["nodes"], bones=job["bones"],
                                            rootBone=job["rootBone"], rendererNode=job["rendererNode"],
                                            clipBundle=ctag, clipTime=time_, clip=cname,
                                            cameraDistance=3.0 if mode == "color" else 0.0)

    name = "characters_v13"
    folder = P.prepare(sorted(jobs), name, converted=converted, case_factory=factory, log=log)
    for platform in ("win64", "android"):
        for mtag, mesh in assets["meshes"].items():
            _mesh_bundle(platform, _mesh_tree(mesh), folder / platform / mtag)
        for ctag, ctree in assets["clips"].items():
            _clip_bundle(platform, ctree, folder / platform / ctag)
        for ttag, t in assets["textures"].items():
            _texture_bundle(platform, t[platform], folder / platform / ttag)
            _texture_bundle(platform, t["rgba"], folder / platform / ("rgba_" + ttag))
    P.run_windows(name, log)
    runs = {api: P.run_android(name, api, log) for api in APIS}
    result = P.compare(name, APIS, runs, log)
    result["device_runs"] = {api: {k: v for k, v in run.items() if k != "cases"} for api, run in runs.items()}
    # Motion evidence: the same pass/mode at different clip times must differ (the pose is applied).
    result["motion"] = _motion(name, result)
    _save(name, result)
    log(json.dumps({"summary": result["summary"], "motion": result["motion"]}))


def _motion(name, result):
    folder = P.OUT / "cases" / name
    out = {}
    clear = bytes([6, 10, 20, 255])
    for case_id in result["cases"]:
        if "_t0_" not in case_id:
            continue
        for later in ("_t1_", "_t2_"):
            other = case_id.replace("_t0_", later)
            if other not in result["cases"]:
                continue
            row = out.setdefault(f"{case_id}->{later.strip('_')}", {})
            for api, platform in (("d3d11", "win64"), ("vulkan", "android"), ("gles3", "android")):
                d = folder / platform / P.API_DIR[api]
                a, b = d / f"{case_id}.rgba", d / f"{other}.rgba"
                if a.exists() and b.exists():
                    row[api] = P._metrics(a.read_bytes(), b.read_bytes(), clear)["pixels_over_tolerance"]
    return out
