"""UnityRecomp-Mobile command line."""
import argparse
from pathlib import Path
import json
import subprocess
import sys

# Commands of the unified recompiler (tools/urmrc). They are forwarded to `python -m urmrc`.
URMRC = {
    "recomp": ["analyze"],          # decode + lift all of GameAssembly (parallel, cached)
    "coverage": ["coverage"],       # coverage by opcode and by function
    "runtime": ["build"],           # ARM64 libil2cpp.so (translated code + runtime + bridges + exports)
    "boot": ["boot"],               # device boot test: il2cpp_init with the game's metadata
    "test": ["difftest", "all"],    # V1..V7 + GameAssembly sample, Windows native vs Android device
    "assets": ["assets"],           # asset compatibility report
    "plugins": ["plugins"],         # native plugin report
    "gameapk": ["gameapk"],         # local test APK (official Unity player + recompiled libil2cpp.so + game files)
    "launch": ["launch"],
    "benchmark-apk": ["benchmark-apk"],
    "shaders": ["shaders"],
    "diagnostics": ["diagnostics"],
    "input-audit": ["input-audit"],
    "input-mapping": ["input-mapping"],
    "trig-cost": ["trig-cost"],
    "steambridge": ["steambridge"],
    "native-library": ["native-library"],
    "steam-native-runtime": ["steam-native-runtime"],
    "assets-integrity": ["assets-integrity"],
    "scenes-inventory": ["scenes-inventory"],
    "import-audit": ["import-audit"],
    "profile": ["profile"],
    "textures": ["textures"],       # DXT1/DXT5/BC7 -> ETC2 (all mips), report with PSNR         # graphics recompilation pipeline (DXBC -> SPIR-V -> GLSL ES, reference shaders)           # install, launch, capture logcat
}


def main():
    if len(sys.argv) > 1 and sys.argv[1] in URMRC:
        tools = Path(__file__).resolve().parent
        cmd = [sys.executable, "-B", "-m", "urmrc"] + URMRC[sys.argv[1]] + sys.argv[2:]
        sys.exit(subprocess.run(cmd, cwd=tools).returncode)
    parser = argparse.ArgumentParser(description="Recompilação estática experimental Windows x64 → Android ARM64")
    commands = parser.add_subparsers(dest="command",required=True)
    commands.add_parser("setup",help="prepara cópias locais do SDK, NDK e JDK")
    commands.add_parser("novo",help="localiza e copia a instalação Steam de Among Us 3D")
    commands.add_parser("analyze",help="inventaria PE, IL2CPP, plugins e assets")
    translate = commands.add_parser("translate",help="traduz exports de um PE x64; sem argumentos valida o próprio exemplo")
    translate.add_argument("--pe",type=Path)
    translate.add_argument("--export",action="append",dest="exports")
    translate.add_argument("--out",type=Path)
    commands.add_parser("build",help="compila a biblioteca nativa Android da amostra")
    for command in ("apk","install","logs"):
        p = commands.add_parser(command)
        p.add_argument("--unity",action="store_true",help="usa a amostra Unity, em vez do diagnóstico nativo")
        if command in ("install","logs"):
            p.add_argument("--serial",help="serial informado por adb devices quando houver mais de um dispositivo")
    for name, help_text in (("recomp", "analisa e traduz todo o GameAssembly (paralelo, com cache)"),
                            ("coverage", "relatório de cobertura por opcode e por função"),
                            ("runtime", "gera libil2cpp.so ARM64 a partir do GameAssembly recompilado"),
                            ("boot", "teste de inicialização no dispositivo (il2cpp_init com a metadata do jogo)"),
                            ("test", "suítes diferenciais V1..V7 + amostra do GameAssembly"),
                            ("assets", "compatibilidade dos assets com Android"),
                            ("plugins", "análise dos plugins nativos"),
                            ("gameapk", "APK de teste local: player Unity oficial + libil2cpp recompilada + arquivos do jogo"),
                            ("launch", "instala, abre e coleta o logcat do APK de teste"),
                            ("benchmark-apk", "mede a inicialização das variantes Vulkan RGBAHalf e ASTC HDR"),
                            ("diagnostics", "compila e executa as cenas próprias de gráficos e controles"),
                            ("input-audit", "inventaria os mapas de entrada do Among Us 3D"),
                            ("input-mapping", "aciona as 61 ações reais por Gamepad/Teclado/Mouse virtuais no POCO"),
                            ("steambridge", "V19: PoC da ponte ao cliente Steam oficial do PC (app 480 por padrão)"),
                            ("trig-cost", "V17: custo de GPU de URM_D3D_TRIG (sin nativo x modelo D3D11) no POCO"),
                            ("assets-integrity", "V13: objetos, referências e streams do bundle do APK"),
                            ("scenes-inventory", "V13: inventário das cenas originais"),
                            ("import-audit", "V14: imports Win32 do GameAssembly x pontes do runtime"),
                            ("profile", "inventaria uma build IL2CPP Windows e escreve relatórios de compatibilidade"),
                            ("shaders", "shaders: extrai DXBC, gera referências Unity, traduz DXBC->SPIR-V->GLSL ES"),
                            ("textures", "converte texturas desktop (DXT1/DXT5/BC7) para ETC2 com todos os mipmaps")):
        commands.add_parser(name, help=help_text)
    commands.add_parser("tudo",help="prepara o SDK, roda o teste Win64 próprio e gera o APK de diagnóstico")
    args = parser.parse_args()
    from infra import ROOT

    if args.command in ("setup","tudo"):
        from infra import setup
        print(json.dumps(setup(),ensure_ascii=False,indent=2))
    if args.command == "novo":
        from analysis import snapshot
        print(json.dumps(snapshot(),ensure_ascii=False,indent=2))
    if args.command == "analyze":
        from analysis import analyze
        result = analyze()
        print(f'{result["unity_version"]}, metadata v{result["metadata"]["version"]}, '
              f'{len(result["windows_plugins"])} plugins PE')
        print(ROOT/"reports/among-us-3d/inventory.json")
    if args.command == "translate":
        if not args.pe:
            if args.exports or args.out:
                parser.error("--export e --out exigem --pe")
            from sample import build
            build()
        else:
            if not args.exports:
                parser.error("informe pelo menos um --export")
            from translate_x64 import emit
            output = (args.out or ROOT/"work/translated.cpp").resolve()
            if not output.is_relative_to(ROOT):
                parser.error("--out precisa ficar dentro do UnityRecomp-Mobile")
            print(json.dumps(emit(args.pe,args.exports,output),indent=2))
    if args.command == "build":
        from apk_probe import native
        print(native())
    if args.command == "tudo":
        from sample import build
        from apk_probe import apk
        build()
        apk()
    if args.command == "apk":
        if args.unity:
            from unity_probe import build
            build()
        else:
            from apk_probe import apk
            apk()
    if args.command in ("install","logs"):
        from infra import ADB
        from apk_probe import APK
        argv = [str(ADB)] + (["-s",args.serial] if args.serial else [])
        if args.command == "install":
            from unity_probe import APK as UNITY_APK
            package = UNITY_APK if args.unity else APK
            if not package.is_file():
                raise ValueError(f"APK ainda não gerado: {package}")
            subprocess.run(argv+["install","-r",str(package)],check=True)
        else:
            tag = "Unity" if args.unity else "URMProbe"
            subprocess.run(argv+["logcat","-d","-s",tag,"AndroidRuntime"],check=True)

if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"URM: {error}",file=sys.stderr)
        sys.exit(1)
