"""Build and validate the isolated SteamBridge probes."""
import ipaddress
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

from . import ROOT
from .difftest import ADB, adb, compile_android, msvc

SRC = ROOT / "tools" / "steambridge"
OUT = ROOT / "work" / "steambridge"
REPORT_DIR = ROOT / "reports" / "among-us-3d" / "steam"
DEV = "/data/local/tmp/urm/steambridge"
STEAM_EXE = Path(r"C:\Program Files (x86)\Steam\steam.exe")
STEAM_API = Path(r"C:\Program Files (x86)\Steam\steamapps\common\Among Us 3D\AmongUs3D_Data\Plugins\x86_64\steam_api64.dll")
PSK_FILE = Path(os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming"))) / "UnityRecomp-SteamBridge" / "psk.dpapi"
PORT = 27060


def build(log=print):
    OUT.mkdir(parents=True, exist_ok=True)
    host = OUT / "sb_host.exe"
    from .steambridge_fwd import generate, SDK, FWD
    generate(log=log)  # V19.9 forwarding tables (SDK 1.57 prototypes + Win64 struct sizes)
    msvc(OUT, [f'cl /nologo /O2 /EHsc /std:c++17 /W3 /bigobj /I"{SRC}" /I"{SDK}" /I"{FWD}" "{SRC / "host_win.cpp"}" '
               f'"{SRC / "host_forward.cpp"}" /Fe"{host}" /Fo"{OUT}\\\\" user32.lib'])
    client = OUT / "sb_client"
    compile_android([SRC / "client.cpp"], OUT / "obj", client, [SRC], log=log)
    r = subprocess.run([str(host), "--selftest"], capture_output=True, text=True)
    log("[steambridge] host " + r.stdout.strip().splitlines()[-1])
    adb("shell", "mkdir -p " + DEV)
    adb("push", str(client), DEV + "/sb_client")
    r2 = adb("shell", f"chmod 755 {DEV}/sb_client && {DEV}/sb_client --selftest", check=False)
    log("[steambridge] phone " + (r2.stdout or "").strip().splitlines()[-1])
    return host, r.returncode == 0 and "SELFTEST PASS" in (r2.stdout or "")


def pair(host, log=print):
    subprocess.run([str(ADB), "-d", "get-state"], capture_output=True, check=True)
    PSK_FILE.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pair-", dir=PSK_FILE.parent) as directory:
        staged = Path(directory) / "psk.dpapi"
        result = subprocess.run([str(host), "--pair", str(staged)], capture_output=True)
        key = re.fullmatch(rb"PSK ([0-9a-f]{64})\s*", result.stdout)
        if result.returncode or not key:
            raise RuntimeError("Could not create the DPAPI pairing key")
        # ADB over USB copies the key directly into a private file on the handset.
        prepare = f"umask 077; mkdir -p {DEV} && cat > {DEV}/psk.new && chmod 600 {DEV}/psk.new"
        transfer = subprocess.run([str(ADB), "-d", "shell", f"{prepare} && mv {DEV}/psk.new {DEV}/psk.hex"],
                                  input=key[1] + b"\n", capture_output=True)
        if transfer.returncode:
            raise RuntimeError("Could not store the pairing key on the phone")
        staged.replace(PSK_FILE)
    log("[steambridge] paired (Windows DPAPI and Android mode 600)")


def _stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def _has_steam_client():
    result = subprocess.run(["tasklist", "/FI", "IMAGENAME eq steam.exe", "/NH"],
                            capture_output=True, text=True, timeout=5, check=True)
    return "steam.exe" in result.stdout.lower()


def _wait_for_steam(running, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if _has_steam_client() == running:
            return True
        time.sleep(0.25)
    return False


def _lifecycle(command):
    if not STEAM_EXE.is_file() or not _has_steam_client():
        raise RuntimeError("O teste de ciclo requer o cliente Steam aberto")
    # ADB writes only the probe's named tests and timings. Poll the same ADB session while Steam exits.
    with tempfile.TemporaryDirectory(prefix="urm-steambridge-") as directory:
        path = Path(directory) / "probe.log"
        with path.open("wb") as output:
            probe = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        shutdown_requested = False
        relaunched = False
        try:
            deadline = time.monotonic() + 15
            while probe.poll() is None and time.monotonic() < deadline:
                if b"TEST ticket_before_shutdown " in path.read_bytes():
                    break
                time.sleep(0.1)
            if b"TEST ticket_before_shutdown PASS" in path.read_bytes():
                subprocess.Popen([str(STEAM_EXE), "-shutdown"])
                shutdown_requested = True
                if _wait_for_steam(False, 25):
                    deadline = time.monotonic() + 10
                    while probe.poll() is None and time.monotonic() < deadline:
                        if b"TEST shutdown_denies_language " in path.read_bytes():
                            break
                        time.sleep(0.1)
                    subprocess.Popen([str(STEAM_EXE), "-silent"])
                    relaunched = True
            probe.wait(timeout=55)
            return path.read_text(encoding="utf-8", errors="replace")
        finally:
            _stop_process(probe)
            if shutdown_requested and not relaunched and not _has_steam_client():
                subprocess.Popen([str(STEAM_EXE), "-silent"])


def _wifi_peer(host_ip):
    address = ipaddress.IPv4Address(host_ip)
    route = adb("shell", "ip", "-4", "route", "get", str(address)).stdout or ""
    match = re.search(r"\bdev wlan0\b.*\bsrc ([0-9.]+)", route)
    if not match:
        raise RuntimeError("A rota do Android para o host precisa passar por wlan0")
    return str(address), str(ipaddress.IPv4Address(match[1]))


def run(app=480, log=print, pings=200, rebuild=True, repair=False, client_app=None,
        tag="", *, mode="legacy", wifi=None, dll=STEAM_API, port=PORT):
    """Run the standalone Android probe. Own App IDs require the corresponding Steam launch context."""
    if app == 3168600 or not 0 < app <= 0xffffffff:
        raise ValueError("Use Spacewar or the App ID of your authorized application")
    if mode not in ("legacy", "generic", "lifecycle") or (wifi and mode == "legacy"):
        raise ValueError("Wi-Fi requer o modo generic ou lifecycle")
    if not 1 <= pings <= 10000 or not 1 <= port <= 65535:
        raise ValueError("Port or sample count out of range")
    client_app = app if client_app is None else client_app
    if not 0 < client_app <= 0xffffffff or not re.fullmatch(r"[A-Za-z0-9_-]*", tag):
        raise ValueError("Invalid expected App ID or test label")
    host, ok = build(log) if rebuild else (OUT / "sb_host.exe", True)
    if not ok:
        raise RuntimeError("crypto self test failed")
    if repair or not PSK_FILE.exists():
        pair(host, log)
    workdir = OUT / f"app_{app}"
    workdir.mkdir(parents=True, exist_ok=True)
    if app == 480:
        (workdir / "steam_appid.txt").write_text("480\n", encoding="ascii")
    elif (workdir / "steam_appid.txt").exists():
        raise RuntimeError("An authorized app requires its own Steam context without a developer App ID file")

    addr, peer = _wifi_peer(wifi) if wifi else ("127.0.0.1", None)
    reverse = f"tcp:{port}"
    host_cmd = [str(host), "--dll", str(Path(dll).resolve(strict=True)), "--psk-file", str(PSK_FILE),
                "--port", str(port), "--bind", addr, "--authorized-app", str(app),
                "--max-sessions", str({"legacy": 6, "generic": 2, "lifecycle": 1}[mode])]
    owns_reverse = False
    if peer:
        host_cmd += ["--peer", peer]
    else:
        existing = adb("reverse", "--list").stdout or ""
        mappings = [fields[2] for fields in map(str.split, existing.splitlines())
                    if len(fields) == 3 and fields[1] == reverse]
        if mappings and mappings != [reverse]:
            raise RuntimeError("Choose another port. The selected adb reverse port maps to a different target.")
        if not mappings:
            adb("reverse", "--no-rebind", reverse, reverse)
            owns_reverse = True
    command = [str(ADB), "shell", f"{DEV}/sb_client", addr, str(port), DEV + "/psk.hex",
               str(client_app), str(pings)]
    if mode != "legacy":
        command.append(mode)
    output = ""
    host_exit = None
    try:
        # Steam itself may print an account identifier. Discard raw DLL stdout and stderr at source.
        proc = subprocess.Popen(host_cmd, cwd=workdir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.5)
            host_exit = proc.poll()
            if host_exit is None:
                if mode == "lifecycle":
                    output = _lifecycle(command)
                else:
                    result = subprocess.run(command, capture_output=True, text=True, timeout=65)
                    output = result.stdout
                try:
                    host_exit = proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            _stop_process(proc)
    finally:
        if owns_reverse:
            adb("reverse", "--remove", reverse, check=False)

    tests = [{"name": m[1], "status": m[2], "detail": m[3].strip()}
             for m in re.finditer(r"^TEST (\w+) (PASS|FAIL) *([^\r\n]*)", output, re.M)]
    latency = re.search(r"LATENCY n=(\d+) min=([\d.]+) p50=([\d.]+) p95=([\d.]+) p99=([\d.]+) max=([\d.]+)", output)
    entitlement = re.search(r"ENTITLEMENT (VALID|NOT_VALID)", output)
    result = re.search(r"RESULT (PASS|FAIL)", output)
    report = {"host_session_app_id": app, "client_expected_app_id": client_app, "mode": mode,
              "transport": "TCP direto via wlan0" if peer else "USB (adb reverse tcp)",
              "result": result[1] if result else ("FAIL" if tests or host_exit else "NO_RESULT"),
              "entitlement": entitlement[1] if entitlement else None, "tests": tests, "host_exit": host_exit,
              "latency_ms": dict(zip(("n", "min", "p50", "p95", "p99", "max"),
                                     [int(latency[1])] + [float(x) for x in latency.groups()[1:]])) if latency else None}
    name = f"{app}_{mode}_{'wifi' if peer else 'usb'}"
    if client_app != app:
        name += f"_client{client_app}"
    if tag:
        name += f"_{tag}"
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / f"steambridge_v19_2_{name}.json").write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n",
                                                            encoding="utf-8")
    for test in tests:
        log(f"[steambridge] {test['status']} {test['name']} {test['detail']}")
    log(f"[steambridge] {report['transport']} {mode}: {report['result']}, host exit {host_exit}")
    return report
