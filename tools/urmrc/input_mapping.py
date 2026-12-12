"""V15: the game's UniversalInputActions (61 actions) exercised on the phone through virtual Gamepad, Keyboard and
Mouse devices of the real Input System 1.7.0 (the game's version), inside the probe player.

The asset JSON comes byte-for-byte from the game's global-metadata.dat string literal (game_input.action_assets);
nothing is renamed or rebound. Every action is classified by the devices its bindings use:
  mobile_drivable   at least one Gamepad/Keyboard/Mouse binding: a touch layer feeding those virtual devices
                    reaches it; the probe measures that each such binding performs/changes the action
  xr_only           only XR controller bindings (hand tracking, thumbs up, pointing): no phone equivalent
  unbound           no binding in the shipped asset
Validation scope: isolated (probe player). In-game input depends on the game passing the entitlement flow.
"""
from __future__ import annotations
import json
from pathlib import Path

from . import ROOT
from . import shader_probe as P

NAME = "input_v15"
REPORT = ROOT / "reports/among-us-3d/input/input_mapping_v15.json"
DEVICES = ("<Gamepad>", "<Keyboard>", "<Mouse>")


def _asset():
    from .game_input import action_assets
    from .shaders import DATA
    meta = DATA / "il2cpp_data/Metadata/global-metadata.dat"
    for _, asset in action_assets(meta):
        if asset.get("name") == "UniversalInputActions":
            return asset
    raise RuntimeError("UniversalInputActions not found in the game's metadata")


def classify(asset):
    rows = {}
    for m in asset["maps"]:
        # Unity's asset JSON keeps bindings at map level, each naming its action.
        by_action = {}
        for b in m.get("bindings", []):
            by_action.setdefault(b.get("action"), []).append(b)
        for a in m["actions"]:
            paths = [b["path"] for b in by_action.get(a["name"], []) + a.get("bindings", [])
                     if b.get("path", "").startswith("<")]
            if any(p.startswith(DEVICES) for p in paths):
                kind = "mobile_drivable"
            elif paths and all(p.startswith("<XRController>") for p in paths):
                kind = "xr_only"
            elif paths:
                kind = "other_devices"
            else:
                kind = "unbound"
            rows[a["name"]] = {"map": m["name"], "type": a["type"], "class": kind,
                               "device_bindings": [p for p in paths if p.startswith(DEVICES)]}
    return rows


def run(log=print):
    asset = _asset()
    actions = classify(asset)
    log(f"[input] UniversalInputActions: {len(actions)} actions")
    folder = P.OUT / "cases" / NAME / "android"
    folder.mkdir(parents=True, exist_ok=True)
    for stale in folder.glob("*"):
        if stale.is_file():
            stale.unlink()
    (folder / "input_actions.json").write_text(json.dumps(asset), encoding="utf-8")
    device = P.run_android(NAME, "vulkan", log, timeout=120)
    tsv = folder / P.API_DIR["vulkan"] / "input_results.tsv"
    if not tsv.is_file():
        raise RuntimeError(f"input probe produced no results (finished={device.get('finished')})")
    return analyse(asset, actions, tsv, device.get("device"), log)


def analyse(asset=None, actions=None, tsv=None, device=None, log=print):
    asset = asset or _asset()
    actions = actions or classify(asset)
    tsv = tsv or P.OUT / "cases" / NAME / "android" / P.API_DIR["vulkan"] / "input_results.tsv"
    lines = tsv.read_text(encoding="utf-8").splitlines()
    errors = [l for l in lines if l.startswith("ERROR")]
    tested = []
    for line in lines[1:]:
        if line.startswith("ERROR"):
            continue
        mp, name, kind, path, result, on, off = line.split("\t")
        tested.append({"action": name, "path": path, "result": result, "pressed": on, "released": off})
        actions[name].setdefault("bindings_tested", []).append({"path": path, "result": result})
    for a in actions.values():
        if a["class"] == "mobile_drivable":
            res = [b["result"] for b in a.get("bindings_tested", [])]
            a["status"] = "PASS" if res and all(r in ("PASS", "SYNTHETIC_CONTROL") for r in res) and "PASS" in res \
                else ("NOT_TESTED" if not res else "FAIL")
        else:
            a["status"] = "NOT_APPLICABLE"
    summary = {
        "actions": len(actions),
        "mobile_drivable": sum(a["class"] == "mobile_drivable" for a in actions.values()),
        "mobile_drivable_pass": sum(a.get("status") == "PASS" for a in actions.values()),
        "xr_only": sum(a["class"] == "xr_only" for a in actions.values()),
        "unbound": sum(a["class"] == "unbound" for a in actions.values()),
        "other_devices": sum(a["class"] == "other_devices" for a in actions.values()),
        "bindings_tested": len(tested),
        "bindings_pass": sum(t["result"] == "PASS" for t in tested),
        "errors": errors,
    }
    report = {"scope": "isolated (probe player, Input System 1.7.0 = game version)", "device": device,
              "summary": summary, "actions": actions, "bindings": tested}
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    log("[input] " + json.dumps(summary))
    return report
