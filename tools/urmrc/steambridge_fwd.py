"""SteamBridge forwarding layer (V19.9): steam_api64 calls of the recompiled game answered by the official
steam_api64.dll on the user's PC, inside a session the Steam client itself started for the app.

Steps:
    sizes()     Win64 sizeof/alignof of every SDK 1.57 struct (MSVC + official headers)
"""
import json
import subprocess
import sys
from pathlib import Path

from . import ROOT
from .difftest import msvc

SRC = ROOT / "tools" / "steambridge"
SDK = ROOT / "work" / "steambridge" / "sdk157"
FWD = ROOT / "work" / "steambridge" / "fwd"
API_JSON = SDK / "steam_api.json"


def sizes(log=print):
    FWD.mkdir(parents=True, exist_ok=True)
    probe = FWD / "sizes_probe.cpp"
    exe = FWD / "sizes_probe.exe"
    subprocess.run([sys.executable, "-I", str(SRC / "gen_sizes.py"), str(API_JSON), str(probe)], check=True)
    # vcvars may change the working directory: every path is absolute.
    msvc(FWD, [f'cl /nologo /EHsc /std:c++17 /W1 /I"{SDK}" "{probe}" /Fe"{exe}" /Fo"{FWD}\\\\"'])
    out = subprocess.run([str(exe)], capture_output=True, text=True, check=True).stdout
    table = json.loads(out)
    (FWD / "sizes_win64.json").write_text(json.dumps(table, indent=1), encoding="utf-8")
    log(f"[steambridge-fwd] {len(table)} structs measured, {sum(v[0] < 0 for v in table.values())} opaque")
    return table


def generate(log=print):
    """Phone and host tables from steam_api.json, the measured sizes and the game's entry-point names."""
    if not (FWD / "sizes_win64.json").exists():
        sizes(log=log)
    ga = ROOT / "work" / "among-us-3d" / "steam-copy" / "GameAssembly.dll"
    r = subprocess.run([sys.executable, "-I", str(SRC / "gen_forward.py"), str(API_JSON), str(FWD / "sizes_win64.json"),
                        str(ga), str(FWD)], capture_output=True, text=True, check=True)
    log("[steambridge-fwd] " + r.stdout.strip())
    # the phone table is compiled into the runtime
    rt = ROOT / "runtime" / "urmrt" / "win32" / "w32_steam_api_gen.inc"
    rt.write_text((FWD / "w32_steam_api_gen.inc").read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
