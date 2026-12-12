"""InputActionAsset inventory from the local IL2CPP metadata copy."""
import json
import struct

from . import ROOT


def action_assets(metadata):
    data = metadata.read_bytes()
    if data[:4] != b"\xaf\x1b\xb1\xfa" or len(data) < 24:
        raise ValueError("invalid IL2CPP metadata header")
    offset, size, strings, string_size = struct.unpack_from("<IIII", data, 8)
    if offset + size > len(data) or strings + string_size > len(data) or size % 8:
        raise ValueError("invalid IL2CPP string literal table")
    for index, (length, start) in enumerate(struct.iter_unpack("<II", data[offset:offset + size])):
        if length < 24 or start + length > string_size:
            continue
        raw = data[strings + start:strings + start + length]
        if not raw.lstrip().startswith(b"{") or b'"maps"' not in raw or b'"actions"' not in raw:
            continue
        try:
            asset = json.loads(raw)
        except (ValueError, UnicodeError):
            continue
        if isinstance(asset, dict) and isinstance(asset.get("maps"), list):
            yield index, asset


def run(log=print):
    from .shaders import DATA

    path = DATA / "il2cpp_data/Metadata/global-metadata.dat"
    assets = []
    for index, asset in action_assets(path):
        info = {"name": asset.get("name"), "literal_index": index, "maps": [],
                "control_schemes": [s["name"] for s in asset.get("controlSchemes", ())]}
        for action_map in asset["maps"]:
            actions = []
            for action in action_map["actions"]:
                bindings = [{k: b.get(k, "") for k in ("name", "path", "groups", "processors", "interactions")}
                            for b in action_map["bindings"] if b["action"] == action["name"]]
                actions.append({"name": action["name"], "type": action["type"], "bindings": bindings})
            info["maps"].append({"name": action_map["name"], "actions": actions})
        assets.append(info)
        log(f"{info['name']}: {sum(len(m['actions']) for m in info['maps'])} actions")
    if not assets:
        raise ValueError("no Input Action assets found in metadata literals")
    out = ROOT / "reports/among-us-3d/input_actions_v11.json"
    out.write_text(json.dumps({"source": str(path), "assets": assets}, indent=1), encoding="utf-8")
