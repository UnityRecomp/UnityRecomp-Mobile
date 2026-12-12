"""Cross-check local metadata strings, PE exports and SDK 1.57 declarations."""
import argparse
import hashlib
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deps" / "python"))
import pefile


NAME = re.compile(rb"(?<![A-Za-z0-9_])(?:SteamAPI_|SteamInternal_)[A-Za-z0-9_]+(?=\x00)")
DECL = re.compile(r"^S_API\s+(.+?)\b((?:SteamAPI_|SteamInternal_)\w+)\s*\(([^;]*)\);", re.M)
DOCUMENTED = {
    "SteamAPI_GetHSteamPipe": ("handle local i32", "Pipe da sessão Steam usado pelo ManualDispatch", "host"),
    "SteamAPI_GetHSteamUser": ("handle local i32", "Usuário IPC da sessão Steam", "pendente"),
    "SteamAPI_GetSteamInstallPath": ("C string emprestada", "Caminho do cliente Windows", "local"),
    "SteamAPI_Init": ("bool", "Cliente Steam, App ID e licença", "host"),
    "SteamAPI_IsSteamRunning": ("bool", "Disponibilidade do cliente local", "host"),
    "SteamAPI_ReleaseCurrentThreadMemory": ("void", "Memória associada à thread local", "local"),
    "SteamAPI_RestartAppIfNecessary": ("u32 → bool", "Bootstrap do executável pelo Steam", "local"),
    "SteamAPI_RunCallbacks": ("void · callback C++", "Alternativa do SDK ao ManualDispatch", "local"),
    "SteamAPI_Shutdown": ("void", "Sessão e handles pertencentes ao processo", "host"),
    "SteamInternal_ContextInit": ("ponteiro → ponteiro", "Estrutura local com função de init e cache", "pendente"),
    "SteamInternal_CreateInterface": ("C string → ponteiro", "Versão da interface e objeto C++ no processo", "pendente"),
    "SteamInternal_FindOrCreateUserInterface": ("i32 + C string → ponteiro", "Usuário, versão da interface e objeto C++ local", "pendente"),
    "SteamInternal_FindOrCreateGameServerInterface": ("i32 + C string → ponteiro", "Sessão separada de game server e ABI de interface C++", "pendente"),
    "SteamInternal_GameServer_Init": ("u32, u16×3, enum, C string → bool", "Contexto de game server, instalação Steam, portas e modo", "pendente"),
}
ADDR_PROBE = {"ParseString", "ToString", "GetIPv4", "IsIPv4"}


def classify(name, result, args):
    if name in DOCUMENTED:
        return DOCUMENTED[name]
    if name.startswith("SteamAPI_ManualDispatch_"):
        op = name.removeprefix("SteamAPI_ManualDispatch_")
        if op == "GetAPICallResult":
            return "i32 + u64 + buffer/bool de saída", "Handle do call result, ID esperado, tamanho e estado de falha", "pendente"
        if op == "GetNextCallback":
            return "i32 + CallbackMsg_t* → bool", "ID, tamanho e memória emprestada até FreeLastCallback", "host"
        return "void · pipe i32 se aplicável", "Ciclo local de callbacks após Init", "host"
    if "Register" in name or "Unregister" in name:
        return "objeto C++ + ID i32 ou handle u64", "CCallbackBase, vtable, lifetime e registro no mesmo processo", "local"
    if "Breakpad" in name or "Dump" in name or name.endswith("SetTryCatchCallbacks"):
        abi = "ponteiros locais + callback C" if name.endswith("UseBreakpadCrashHandler") else "configuração local"
        return abi, "Diagnóstico e configuração de exceções do processo", "local"
    if name.endswith("Message_t_Release"):
        return "ponteiro de objeto → void", "Ownership e função de liberação no processo de origem", "pendente"
    layout = "endereço empacotado" if "IPAddr_" in name else "identidade empacotada"
    if "*" in result:
        abi = f"{layout} + retorno emprestado"
    elif "&" in args or args.count("*") > 1:
        abi = f"{layout} + referência/buffer"
    else:
        abi = f"{layout} + escalares"
    state = "sonda" if layout == "endereço empacotado" and name.split("_")[-1] in ADDR_PROBE else "pendente"
    return abi, "Dados locais do SDK, sem callback", state


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("dll", type=Path)
    parser.add_argument("sdk_headers", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    names = {m.decode("ascii") for m in NAME.findall(args.metadata.read_bytes())}
    with pefile.PE(str(args.dll)) as dll:
        exports = {s.name.decode("ascii") for s in dll.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    declarations = {}
    for filename in ("steam_api.h", "steam_api_common.h", "steam_api_internal.h", "steam_gameserver.h", "steam_api_flat.h"):
        header = (args.sdk_headers / filename).read_text(encoding="latin-1")
        for result, name, params in DECL.findall(header):
            declarations[name] = (" ".join(result.replace("S_CALLTYPE", "").split()), " ".join(params.split()))

    found = sorted(names & exports)
    if unknown := sorted(set(found) - declarations.keys()):
        parser.error("Missing SDK declarations: " + ", ".join(unknown))
    lines = [
        "# Inventário Steamworks da V19.2", "",
        f"O metadata local contém {len(names)} nomes delimitados dos prefixos analisados. "
        f"{len(found)} aparecem também entre os {len(exports)} exports nomeados de steam_api64.dll.",
        "A interseção indica referências estáticas. O uso efetivo exige rastreamento de chamadas. "
        "Os wrappers por interface e as chamadas de tickets descritas no relatório ficam fora desse recorte.", "",
        f"- SHA-256 do metadata: `{fingerprint(args.metadata)}`",
        f"- SHA-256 da DLL: `{fingerprint(args.dll)}`",
        "- Declarações do SDK 1.57. [Referência](https://github.com/rlabrecque/SteamworksSDK/tree/3ed0ffc/public/steam)", "",
        "Para reproduzir, execute `python tools/steambridge/inventory.py <global-metadata.dat> <steam_api64.dll> "
        "<diretório-public/steam-do-SDK-1.57> <saída.md>`.", "",
        "Win64 usa o ABI x64 da Microsoft. No Android ARM64, o consumidor usa AAPCS64. "
        "Bool nativo usa um byte, enums e handles HSteamPipe/HSteamUser usam 32 bits e SteamAPICall_t usa 64 bits. "
        "SteamNetworkingIPAddr e SteamNetworkingIdentity têm pack 1 no SDK. "
        "Ponteiros, referências, vtables, endereços de função e o layout nativo dos eventos ficam no processo proprietário. "
        "O transporte usa campos explícitos em little-endian e strings prefixadas pelo tamanho.", "",
        "`host` indica export usado no host Windows. `sonda` indica operação equivalente validada pela sonda. "
        "`local` indica dependência do processo e `pendente` indica ausência de implementação nesta etapa.", "",
        "| Assinatura do SDK | ABI e marshaling | Callback ou dependência | Estado |",
        "| --- | --- | --- | --- |",
    ]
    for name in found:
        result, params = declarations[name]
        abi, dependency, state = classify(name, result, params)
        lines.append(f"| `{result} {name}({params})` | {abi} | {dependency} | {state} |")
    lines.extend(["", "Nomes presentes no metadata e ausentes dos exports desta DLL.", ""])
    lines.extend(f"- `{name}`" for name in sorted(names - exports))
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
