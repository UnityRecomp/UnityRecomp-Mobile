"""V14 audit of the Win32 imports of GameAssembly.dll against the runtime bridges (runtime/urmrt/win32).

Every IAT slot is bound by urm_loader.cpp either to a W32(...) bridge or to missing_import(), which stops the
process with the DLL and function name (explicit, traceable failure). This report lists, per DLL, which imports
are bridged, which are not, and which of the unbridged ones the recompiler found reachable from the IL2CPP
initialisation closure (reports/among-us-3d/recomp/coverage.json).

    urm.bat import-audit  ->  reports/among-us-3d/recomp/imports_v14.json
"""
from __future__ import annotations

import collections
import json
import re

from . import ROOT

GAME = ROOT / "work/among-us-3d/steam-copy/GameAssembly.dll"
BRIDGES = ROOT / "runtime/urmrt/win32"
REPORT = ROOT / "reports/among-us-3d/recomp/imports_v14.json"
CONST = re.compile(r'static constexpr const char\* (\w+) = "([^"]+)";')
W32 = re.compile(r'\bW32\(\s*"?([\w.]+)"?\s*,\s*(BLN\()?"([^"]+)"\)?\s*\)')
BLN_PREFIX = "?Baselib_"      # w32_misc.cpp: #define BLN(x) "?Baselib_" x


def bridges():
    out = collections.defaultdict(dict)
    for src in sorted(BRIDGES.glob("*.cpp")):
        text = src.read_text(encoding="utf-8", errors="replace")
        consts = dict(CONST.findall(text))
        for dll_const, bln, name in W32.findall(text):
            dll = consts.get(dll_const, dll_const)
            out[dll.lower()][(BLN_PREFIX + name) if bln else name] = src.name
    return out


def run(log=print):
    import pefile
    pe = pefile.PE(str(GAME), fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    have = bridges()
    coverage = json.loads((ROOT / "reports/among-us-3d/recomp/coverage.json").read_text(encoding="utf-8"))
    reachable = {x.lower() for x in coverage.get("imports_reachable_from_init", [])}
    report = {"dll": str(GAME), "dlls": {}, "totals": collections.Counter()}
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode()
        rows = {"bridged": [], "unbridged": [], "unbridged_reachable_from_init": []}
        for imp in entry.imports:
            name = imp.name.decode() if imp.name else f"#{imp.ordinal}"
            bridged = have.get(dll.lower(), {})
            if name in bridged or (imp.import_by_ordinal and f"#{imp.ordinal}" in bridged):
                rows["bridged"].append(name)
            else:
                rows["unbridged"].append(name)
                if f"{dll}!{name}".lower() in reachable:
                    rows["unbridged_reachable_from_init"].append(name)
        report["dlls"][dll] = {k: sorted(v) for k, v in rows.items()}
        for k, v in rows.items():
            report["totals"][k] += len(v)
        log(f"[imports] {dll}: {len(rows['bridged'])} bridged, {len(rows['unbridged'])} unbridged "
            f"({len(rows['unbridged_reachable_from_init'])} reachable from init)")
    report["totals"] = dict(report["totals"])
    report["reachable_from_init"] = len(reachable)
    REPORT.write_text(json.dumps(report, indent=1), encoding="utf-8")
    log(json.dumps(report["totals"]))
    return report
