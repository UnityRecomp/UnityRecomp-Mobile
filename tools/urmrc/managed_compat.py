"""Platform differences between the Unity 2022.3.62f2 managed engine modules (Windows vs Android).

The game's IL2CPP metadata was generated from the Windows variant of UnityEngine.*.dll. The Android libunity
calls managed members that exist only in the Android variant (e.g. AudioSettings.Mobile.Invoke*), looked up by
name through il2cpp_class_get_method_from_name. This module lists, for every engine assembly, the methods present
in the Android il2cpp variant but absent from the Windows variant, with their native-code attributes, so the
runtime compatibility layer (runtime/urmrt/urm_compat.cpp) covers the whole set instead of one method at a time.
"""
from __future__ import annotations
import json
import sys
from pathlib import Path

from . import ROOT

sys.path.insert(0, str(ROOT / "deps/python"))
ED = ROOT / "deps/unity/2022.3.62f2/Editor/Data/PlaybackEngines"
ANDROID = ED / "AndroidPlayer/Variations/il2cpp/Managed"
WINDOWS = ED / "windowsstandalonesupport/Variations/mono/Managed"
REPORT = ROOT / "reports/among-us-3d/compat"
NATIVE_ATTRS = {"RequiredByNativeCodeAttribute", "UsedByNativeCodeAttribute", "RequiredMemberAttribute"}


def _methods(path: Path):
    import dnfile
    pe = dnfile.dnPE(str(path))
    t = pe.net.mdtables
    if not t.TypeDef or not t.MethodDef:
        return {}
    # owning type of each MethodDef: TypeDef.MethodList ranges
    types = list(t.TypeDef)
    nested = {}
    if t.NestedClass:
        for nc in t.NestedClass:
            nested[nc.NestedClass.row_index] = nc.EnclosingClass.row_index
    def tname(i):
        td = types[i - 1]
        n = str(td.TypeName)
        if i in nested:
            return tname(nested[i]) + "/" + n
        ns = str(td.TypeNamespace)
        return (ns + "." if ns else "") + n
    owner = {}
    for ti, td in enumerate(types, 1):
        for m in (td.MethodList or []):
            owner[m.row_index] = ti
    attrs = {}
    if t.CustomAttribute:
        for ca in t.CustomAttribute:
            par = ca.Parent
            if par.table is None or par.table.name != "MethodDef":
                continue
            ctor = ca.Type.row
            cname = ""
            try:
                cname = str(ctor.Class.row.TypeName) if hasattr(ctor, "Class") else str(owner_name := "")
            except Exception:
                pass
            if not cname and hasattr(ctor, "Name"):
                ti = owner.get(ca.Type.row_index)
                cname = str(types[ti - 1].TypeName) if ti else ""
            attrs.setdefault(par.row_index, set()).add(cname)
    out = {}
    for mi, m in enumerate(t.MethodDef, 1):
        ti = owner.get(mi)
        if not ti:
            continue
        nparams = len(m.ParamList) if m.ParamList else 0
        key = f"{tname(ti)}::{m.Name}"
        out.setdefault(key, []).append({"params": nparams, "static": bool(m.Flags.mdStatic),
                                        "attrs": sorted(attrs.get(mi, set()) & NATIVE_ATTRS)})
    return out


def compare(log=print):
    REPORT.mkdir(parents=True, exist_ok=True)
    rep = {"assemblies": {}, "android_only_total": 0, "android_only_native_required": 0}
    for a in sorted(ANDROID.glob("UnityEngine*.dll")):
        w = WINDOWS / a.name
        am = _methods(a)
        wm = _methods(w) if w.exists() else {}
        only = {}
        for k, sigs in am.items():
            wsigs = {s["params"] for s in wm.get(k, [])}
            for s in sigs:
                if s["params"] not in wsigs:
                    only.setdefault(k, []).append(s)
        if only:
            rep["assemblies"][a.name] = {"windows_variant": w.exists(), "android_only": only}
            rep["android_only_total"] += sum(len(v) for v in only.values())
            rep["android_only_native_required"] += sum(1 for v in only.values() for s in v if s["attrs"])
    (REPORT / "managed_platform_diff.json").write_text(json.dumps(rep, indent=1), encoding="utf-8")
    log(f"[compat] {rep['android_only_total']} Android-only methods, {rep['android_only_native_required']} "
        f"marked as used/required by native code, in {len(rep['assemblies'])} assemblies")
    return rep
