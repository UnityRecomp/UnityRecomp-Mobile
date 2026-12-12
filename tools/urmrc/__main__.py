"""python -m urmrc <command> — unified recompiler entry point (also wired into urm.bat)."""
import argparse
import json
import sys
from pathlib import Path

from . import ROOT

GA = ROOT / "work/among-us-3d/steam-copy/GameAssembly.dll"
REPORTS = ROOT / "reports/among-us-3d/recomp"


def main(argv=None):
    p = argparse.ArgumentParser(prog="urmrc")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("input-audit", help="inventory Among Us 3D Input Action maps in IL2CPP metadata")
    nlp = sub.add_parser("native-library", help="build the Android screen for already installed native games")
    nlp.add_argument("--test", action="store_true", help="exercise package events with a disposable Android fixture")
    snr = sub.add_parser("steam-native-runtime", help="audit Android ARM64 Steamworks and run isolated probes")
    snr.add_argument("--sdk-163", type=Path, default=Path("work/steam-native-runtime/sdk/1.63"))
    snr.add_argument("--sdk-165a", type=Path, default=Path("work/steam-native-runtime/sdk/1.65a"))
    snr.add_argument("--static-only", action="store_true", help="compare SDK binaries without running Android probes")
    sbp = sub.add_parser("steambridge", help="V19: SteamBridge proof of concept against the official Steam client on this PC")
    sbp.add_argument("--app", type=int, default=480)
    sbp.add_argument("--client-app", type=int)
    sbp.add_argument("--repair", action="store_true", help="create a new pairing key")
    sbp.add_argument("--mode", choices=("legacy", "generic", "lifecycle"), default="legacy")
    sbp.add_argument("--wifi", metavar="HOST_IPV4", help="direct TCP over Android wlan0")
    sbp.add_argument("--port", type=int, default=27060)
    sbp.add_argument("--dll", type=Path, help="path to the official Steamworks SDK 1.57 steam_api64.dll")
    sbp.add_argument("--no-build", action="store_true", help="reuse the built and deployed probes")
    sub.add_parser("trig-cost", help="V17: GPU cost of URM_D3D_TRIG (driver sin vs D3D11 model) on the phone")
    sub.add_parser("input-mapping", help="drive the game's 61 input actions through virtual devices on the phone")
    sub.add_parser("assets-integrity", help="V13: original data.unity3d vs the APK bundle (objects, PPtrs, streams)")
    sub.add_parser("scenes-inventory", help="V13: inventory of the original scenes")
    sub.add_parser("import-audit", help="V14: GameAssembly Win32 imports vs runtime bridges")
    a = sub.add_parser("analyze", help="decode + lift the whole image (parallel, cached)")
    a.add_argument("--dll", type=Path, default=GA)
    a.add_argument("--jobs", type=int)
    sub.add_parser("coverage", help="coverage report from the last analysis")
    d = sub.add_parser("difftest", help="differential suites (Windows native vs AArch64 device)")
    d.add_argument("suites", nargs="*", default=["fixtures"])
    d.add_argument("--no-device", action="store_true")
    d.add_argument("--sample", type=int, default=600)
    bb = sub.add_parser("build", help="build ARM64 libil2cpp.so (translated set + runtime + bridges + il2cpp exports)")
    bb.add_argument("--scope", choices=["init", "runtime", "all"], default="runtime")
    bb.add_argument("--modules", default="", help="recompiled companion DLLs, comma separated (eos,ucrt,vcrt,vcrt1,msvcp)")
    b = sub.add_parser("boot", help="build + device boot test (il2cpp_init with the real metadata), grow set")
    b.add_argument("--iterations", type=int, default=1)
    b.add_argument("--scope", choices=["init", "runtime", "all"], default="runtime")
    sub.add_parser("assets", help="asset compatibility report (BuildTarget, shader platforms, texture/audio formats)")
    profile = sub.add_parser("profile", help="inventory a local Windows IL2CPP build for a new recompilation profile")
    profile.add_argument("--game-dir", type=Path, required=True)
    profile.add_argument("--data-dir", type=Path)
    profile.add_argument("--report-dir", type=Path, required=True)
    plugins = sub.add_parser("plugins", help="native plugin inventory and Android ABI probe")
    plugins.add_argument("--device", action="store_true", help="validate the actual typed plugin bridges on Android")
    plugins.add_argument("--audio", action="store_true", help="include a 400 ms Android audio input and output callback test")
    ga = sub.add_parser("gameapk", help="local test APK: official Unity Android player + recompiled libil2cpp.so + game files")
    ga.add_argument("--retarget", action="store_true",
                    help="experimental: serialized files declare BuildTarget Android (header field only)")
    ga.add_argument("--gfx", choices=["gles3", "vulkan"], default="gles3",
                    help="graphics API written into BuildSettings.m_GraphicsAPIs of the retargeted copy")
    ga.add_argument("--textures", action="store_true", help="use the ETC2-converted bundle (urm.bat textures)")
    ga.add_argument("--native-plugins", action="store_true", help="package built ARM64 NanoSockets, libopus and libfvad")
    ga.add_argument("--shaders", action="store_true",
                    help="use the bundle with Android shaders (urm.bat shaders android-all, then shaders apply)")
    ga.add_argument("--lossless", action="store_true",
                    help="RGBA32/RGBAHalf textures, no lossy conversion (needs --retarget --gfx vulkan --shaders)")
    ga.add_argument("--astc-hdr", action="store_true",
                    help="build a separate Vulkan APK with shaders and ASTC HDR lightmaps")
    ga.add_argument("--lz4hc", action="store_true", help="use LZ4HC blocks for a separate ASTC HDR APK")
    ga.add_argument("--eos", action="store_true", help="V20: include the EOS SDK for Android 1.19.0.3 (work/eos-sdk, personal use)")
    ga.add_argument("--out", type=Path, help="output APK path (default: the variant's name under out/)")
    sh = sub.add_parser("shaders", help="graphics recompilation: extract DXBC, reference shaders, DXBC->SPIR-V->GLSL ES")
    sh.add_argument("stage", nargs="?", default="all",
                    choices=["all", "extract", "reference", "translate", "rebuild-reference", "render-reference",
                             "encode-vulkan", "render-vulkan", "scan-scenes", "scan-all-scenes", "android-startup", "android-all",
                             "probe-startup", "probe-gameplay", "probe-lighting", "probe-coverage", "probe-character",
                             "probe-divergences", "probe-special", "probe-numeric", "probe-materials", "probe-divergences-trig", "probe-characters", "apply", "apply-astc-hdr"])
    diag = sub.add_parser("diagnostics", help="build or run the procedural graphics and touch sample")
    diag.add_argument("stage", choices=["build", "run", "touch", "platform"])
    diag_mode = diag.add_mutually_exclusive_group()
    diag_mode.add_argument("--windows-only", action="store_true", help="capture the D3D11 reference")
    diag_mode.add_argument("--device-only", action="store_true", help="reuse the captured D3D11 reference")
    textures = sub.add_parser("textures", help="convert DXT1/DXT5/BC7 to ETC2 and BC6H to RGBAHalf")
    textures.add_argument("--evaluate-hdr-astc", action="store_true", help="measure ASTC HDR on the converted lightmaps")
    textures.add_argument("--astc-hdr", action="store_true",
                          help="full ASTC HDR 4x4 conversion of the lightmaps into work/textures/data-astchdr.unity3d")
    la = sub.add_parser("launch", help="install the test APK, launch it, capture logcat")
    la.add_argument("--apk", type=Path, help="install this APK instead of the variant's default")
    la.add_argument("--wait", type=int, default=25)
    la.add_argument("--astc-hdr", action="store_true", help="install the experimental ASTC HDR APK")
    la.add_argument("--lz4hc", action="store_true", help="select the separately built LZ4HC APK")
    perf = sub.add_parser("benchmark-apk", help="measure boot of the Vulkan RGBAHalf and ASTC HDR APKs")
    perf.add_argument("--runs", type=int, default=3)
    perf.add_argument("--optimized-first", action="store_true")
    args = p.parse_args(argv)
    # urm.bat forwards commands from tools/, while paths supplied at the CLI are relative to the workspace.
    if args.cmd == "profile":
        from analysis import analyze
        from . import assets_report
        report_dir = ROOT / args.report_dir
        report = analyze(ROOT / args.game_dir, ROOT / args.data_dir if args.data_dir else None, report_dir)
        assets_report.analyze(data=Path(report["source"]["data_dir"]), report_dir=report_dir)
        return

    if args.cmd == "analyze":
        from . import pipeline
        pipeline.analyze(args.dll, jobs=args.jobs)
    elif args.cmd == "coverage":
        from . import pipeline
        an = pipeline.load_analysis()
        rep, _ = pipeline.coverage(an, REPORTS)
        print(json.dumps({k: rep[k] for k in ("functions", "instruction_coverage", "function_status",
                                               "closure_from_il2cpp_exports_dllmain_tls")}, indent=1))
    elif args.cmd == "build":
        from . import libbuild
        _, rep = libbuild.build(scope=args.scope, modules=[m for m in args.modules.split(",") if m])
        print(json.dumps(rep, indent=1))
    elif args.cmd == "boot":
        from . import libbuild
        res = libbuild.boot(iterations=args.iterations, scope=args.scope)
        if not res or res[-1]["exit"] != 0:
            sys.exit(1)
    elif args.cmd == "assets":
        from . import assets_report
        assets_report.analyze()
    elif args.cmd == "plugins":
        sys.path.insert(0, str(ROOT / "deps/python"))
        from . import plugins_report
        if args.device or args.audio:
            sys.exit(plugins_report.probe(audio=args.audio))
        plugins_report.analyze()
    elif args.cmd == "gameapk":
        from . import game_apk
        if args.astc_hdr and not (args.retarget and args.gfx == "vulkan" and args.shaders):
            p.error("--astc-hdr requires --retarget --gfx vulkan --shaders")
        game_apk.LOSSLESS = args.lossless
        game_apk.build(retarget=args.retarget, gfx=args.gfx, textures=args.textures, native_plugins=args.native_plugins,
                       shaders=args.shaders, astc_hdr=args.astc_hdr, lz4hc=args.lz4hc, out=args.out,
                       eos=args.eos)
    elif args.cmd == "shaders":
        sys.path.insert(0, str(ROOT / "deps/python"))
        from . import shaders
        shaders.run(args.stage)
    elif args.cmd == "textures":
        if args.astc_hdr:
            from .texture_hdr_evaluation import convert_full
            convert_full()
        elif args.evaluate_hdr_astc:
            from .texture_hdr_evaluation import evaluate
            evaluate()
        else:
            from . import textures
            textures.run()
    elif args.cmd == "diagnostics":
        from . import diagnostics
        if args.stage == "run":
            diagnostics.run(windows_only=args.windows_only, device_only=args.device_only)
        elif args.windows_only or args.device_only:
            p.error("--windows-only and --device-only apply to diagnostics run")
        else:
            {"build": diagnostics.build, "touch": diagnostics.start_touch, "platform": diagnostics.platform}[args.stage]()
    elif args.cmd == "launch":
        from . import game_apk
        game_apk.install_and_launch(wait=args.wait, astc_hdr=args.astc_hdr or args.lz4hc, lz4hc=args.lz4hc,
                                    apk=args.apk)
    elif args.cmd == "import-audit":
        from . import import_audit
        import_audit.run()
    elif args.cmd == "scenes-inventory":
        from . import scene_inventory
        scene_inventory.run()
    elif args.cmd == "assets-integrity":
        from . import asset_inventory
        asset_inventory.run()
    elif args.cmd == "steambridge":
        from . import steambridge
        report = steambridge.run(args.app, client_app=args.client_app, repair=args.repair,
                                 mode=args.mode, wifi=args.wifi, port=args.port, rebuild=not args.no_build,
                                 dll=ROOT / args.dll if args.dll else steambridge.STEAM_API)
        return 0 if report["result"] == "PASS" else 1
    elif args.cmd == "native-library":
        if args.test:
            from . import native_library_test
            print(json.dumps(native_library_test.run(), indent=2, ensure_ascii=False))
        else:
            from . import native_library
            print(native_library.build())
    elif args.cmd == "steam-native-runtime":
        from . import steam_native_runtime
        print(steam_native_runtime.run(ROOT / args.sdk_163, ROOT / args.sdk_165a, args.static_only))
    elif args.cmd == "trig-cost":
        from . import trig_cost
        trig_cost.run()
    elif args.cmd == "input-mapping":
        from . import input_mapping
        input_mapping.run()
    elif args.cmd == "input-audit":
        from . import game_input
        game_input.run()
    elif args.cmd == "benchmark-apk":
        from . import apk_benchmark
        apk_benchmark.run(repetitions=args.runs, optimized_first=args.optimized_first)
    elif args.cmd == "difftest":
        from .suites import run
        results = run(args.suites, device=not args.no_device, sample=args.sample)
        print(json.dumps(results, indent=1))
        if not args.no_device and (not results or any(
                r.get("device_exit") != 0 or not r.get("device_result", "").startswith("PASS:")
                for r in results)):
            sys.exit(1)


if __name__ == "__main__":
    sys.exit(main())
