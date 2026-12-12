"""Generate the steam_api64 forwarding specs (V19.9).

Inputs: Steamworks SDK 1.57 steam_api.json (the SDK of the game's steam_api64.dll 08.02.21.95), the Win64
struct sizes measured by gen_sizes.py, and the entry-point names present in the game's GameAssembly.dll.
Outputs:
  spec.json                       one record per entry point: parameter kinds, return kind, or the reason it is
                                  not forwarded (those stop loudly at run time, never fake a result)
  w32_steam_api_gen.inc           phone table (runtime/urmrt/win32), read by w32_steam_api.cpp
  sb_forward_host_gen.inc         host table (tools/steambridge), each entry type-checked against the official
                                  prototype in steam_api_flat.h at compile time
  review.md                       every heuristic decision, for manual review

Usage: python -I gen_forward.py <steam_api.json> <sizes_win64.json> <GameAssembly.dll> <out-dir>
"""
import json
import re
import sys

SCALAR = {
    "bool": (1, False), "char": (1, True), "signed char": (1, True), "unsigned char": (1, False),
    "short": (2, True), "unsigned short": (2, False), "int": (4, True), "unsigned int": (4, False),
    "long long": (8, True), "unsigned long long": (8, False), "intptr_t": (8, True), "size_t": (8, False),
    "uint64_steamid": (8, False), "uint64_gameid": (8, False), "int64": (8, True), "uint64": (8, False),
}
FLOATS = {"float": "f32", "double": "f64"}
COUNT_NAME = re.compile(r"^(c|cb|cub|cch|n|un|u|i)?[A-Z]?\w*(Size|Len|Length|Max|Count|Capacity|Bytes)\w*$|^(cb|cub|cch)\w*", re.I)

# Core functions written in steam_api.h / steam_api_internal.h (not in steam_api.json). "special" ones are
# implemented by hand on both sides; the rest are described here and forwarded by the generic path.
CORE = {
    "SteamAPI_Init": "special",
    "SteamAPI_Shutdown": "special",
    "SteamAPI_RestartAppIfNecessary": "special",
    "SteamAPI_ManualDispatch_Init": "special",
    "SteamAPI_ManualDispatch_RunFrame": "special",
    "SteamAPI_ManualDispatch_GetNextCallback": "special",
    "SteamAPI_ManualDispatch_FreeLastCallback": "special",
    "SteamAPI_ISteamClient_SetWarningMessageHook": "special",
    "SteamAPI_ISteamUtils_SetWarningMessageHook": "special",
    "SteamAPI_IsSteamRunning": {"params": [], "ret": "bool"},
    "SteamAPI_GetHSteamPipe": {"params": [], "ret": "int"},
    "SteamAPI_GetHSteamUser": {"params": [], "ret": "int"},
    "SteamAPI_GetSteamInstallPath": {"params": [], "ret": "const char *"},
    "SteamAPI_ReleaseCurrentThreadMemory": {"params": [], "ret": "void"},
    "SteamAPI_ManualDispatch_GetAPICallResult": {"params": [
        ("hSteamPipe", "int", {}), ("hSteamAPICall", "uint64", {}), ("pCallback", "void *", {"buffer_count": "cubCallback"}),
        ("cubCallback", "int", {}), ("iCallbackExpected", "int", {}), ("pbFailed", "bool *", {})], "ret": "bool"},
    "SteamInternal_CreateInterface": {"params": [("ver", "const char *", {})], "ret": "opaque"},
    "SteamInternal_FindOrCreateUserInterface": {"params": [("hSteamUser", "int", {}), ("pszVersion", "const char *", {})], "ret": "opaque"},
    "SteamInternal_FindOrCreateGameServerInterface": {"params": [("hSteamUser", "int", {}), ("pszVersion", "const char *", {})], "ret": "opaque"},
    "SteamInternal_GameServer_Init": {"params": [("unIP", "uint32", {}), ("usLegacySteamPort", "uint16", {}), ("usGamePort", "uint16", {}),
        ("usQueryPort", "uint16", {}), ("eServerMode", "int", {}), ("pchVersionString", "const char *", {})], "ret": "bool"},
    "SteamGameServer_BSecure": {"params": [], "ret": "bool"},
    "SteamGameServer_GetHSteamPipe": {"params": [], "ret": "int"},
    "SteamGameServer_GetHSteamUser": {"params": [], "ret": "int"},
    "SteamGameServer_GetSteamID": {"params": [], "ret": "uint64"},
    "SteamGameServer_ReleaseCurrentThreadMemory": {"params": [], "ret": "void"},
    "SteamGameServer_Shutdown": {"params": [], "ret": "void"},
    "SteamClient": {"params": [], "ret": "opaque"},
}
UNSUPPORTED_CORE = {
    "SteamAPI_RunCallbacks": "C++ CCallbackBase dispatch in the calling process (the game uses ManualDispatch)",
    "SteamAPI_RegisterCallback": "C++ CCallbackBase object with vtable in the calling process",
    "SteamAPI_UnregisterCallback": "C++ CCallbackBase object with vtable in the calling process",
    "SteamAPI_RegisterCallResult": "C++ CCallbackBase object with vtable in the calling process",
    "SteamAPI_UnregisterCallResult": "C++ CCallbackBase object with vtable in the calling process",
    "SteamGameServer_RunCallbacks": "C++ CCallbackBase dispatch in the calling process",
    "SteamInternal_ContextInit": "context struct holds a function pointer of the calling process",
    "SteamAPI_SetBreakpadAppID": "crash-dump configuration of the calling process",
    "SteamAPI_SetMiniDumpComment": "crash-dump configuration of the calling process",
    "SteamAPI_SetTryCatchCallbacks": "callback exception policy of the calling process",
    "SteamAPI_UseBreakpadCrashHandler": "crash handler function pointer of the calling process",
    "SteamAPI_WriteMiniDump": "Windows exception record of the calling process",
    "SteamAPI_ISteamNetworkingConnectionSignaling_Release": "C++ signaling object implemented by the caller",
    "SteamAPI_ISteamNetworkingConnectionSignaling_SendSignal": "C++ signaling object implemented by the caller",
    "SteamAPI_ISteamNetworkingSignalingRecvContext_OnConnectRequest": "C++ signaling object implemented by the caller",
    "SteamAPI_ISteamNetworkingSignalingRecvContext_SendRejectionSignal": "C++ signaling object implemented by the caller",
}
# Reviewed overrides: (function, parameter) -> name of the parameter holding the element count.
COUNT_OVERRIDE = {}
# Reviewed: buffers the SDK declares non-const although the callee only reads them (input, not output).
INPUT_OVERRIDE = {
    ("SteamAPI_ISteamHTTP_SetHTTPRequestRawPostBody", "pubBody"),
    ("SteamAPI_ISteamMusicRemote_SetPNGIcon_64x64", "pvBuffer"),
    ("SteamAPI_ISteamMusicRemote_UpdateCurrentEntryCoverArt", "pvBuffer"),
    ("SteamAPI_ISteamNetworking_SendDataOnSocket", "pubData"),
    ("SteamAPI_ISteamScreenshots_WriteScreenshot", "pubRGB"),
    ("SteamAPI_ISteamUser_RequestEncryptedAppTicket", "pDataToInclude"),
}


class Unsupported(Exception):
    pass


def main(api_path, sizes_path, ga_path, out_dir):
    api = json.load(open(api_path, encoding="utf-8"))
    sizes = json.load(open(sizes_path, encoding="utf-8"))
    ga = open(ga_path, "rb").read()
    names = sorted(set(m.group().decode() for m in re.finditer(
        rb"(?<![A-Za-z0-9_])(?:SteamAPI_|SteamInternal_|SteamGameServer_|SteamClient)[A-Za-z0-9_]*(?=\x00)", ga)))

    typedefs = {t["typedef"]: t["type"] for t in api["typedefs"]}
    enums = {e["enumname"] for e in api["enums"]} | {e.get("fqname", "") for e in api["enums"]}
    for i in api["interfaces"]:
        for e in i.get("enums", []):
            enums.add(e["enumname"]); enums.add(e.get("fqname", ""))
    structs = {}
    for group in ("structs", "callback_structs"):
        for s in api[group]:
            structs[s["struct"]] = s
            for e in s.get("enums", []):
                enums.add(e["enumname"]); enums.add(e.get("fqname", ""))
    interfaces = {i["classname"] for i in api["interfaces"]}
    review = []

    def resolve(t):
        t = t.replace("const ", "").strip()
        seen = 0
        while t in typedefs and seen < 16:
            t = typedefs[t].replace("const ", "").strip(); seen += 1
        return t

    def struct_has_pointer(name, depth=0):
        s = structs.get(name)
        if not s or depth > 6:
            return False
        for f in s.get("fields", []):
            ft = resolve(f["fieldtype"].split("[")[0].strip())
            if "*" in ft or "(" in ft:
                return True
            if ft in structs and struct_has_pointer(ft, depth + 1):
                return True
        return False

    def value_kind(t):
        r = resolve(t)
        if r in FLOATS:
            return {"k": FLOATS[r]}
        if r in SCALAR:
            size, signed = SCALAR[r]
            return {"k": "int", "size": size, "signed": signed}
        if r in ("CSteamID", "CGameID"):  # the flat API passes and returns them as uint64
            return {"k": "int", "size": 8, "signed": False}
        if r == "void *":  # handle typedefs such as HServerListRequest: an opaque value of the callee
            return {"k": "int", "size": 8, "signed": False}
        if r in enums or t in enums or r.split("::")[-1] in enums:
            return {"k": "int", "size": 4, "signed": True}
        if "(" in r:
            raise Unsupported(f"function pointer {t}")
        if r in structs:
            sz = sizes.get(r, [-1])[0]
            if sz < 0:
                raise Unsupported(f"opaque struct {r}")
            if struct_has_pointer(r):
                raise Unsupported(f"struct {r} holds pointers")
            return {"k": "byval", "size": sz, "type": r}
        raise Unsupported(f"unknown value type {t} -> {r}")

    def elem_size(base):
        r = resolve(base)
        if r in ("void",):
            return 1
        v = value_kind(base)
        if v["k"] == "int":
            return v["size"]
        if v["k"] == "f32":
            return 4
        if v["k"] == "f64":
            return 8
        return v["size"]

    def classify(fn, params, i, p):
        t = p.get("paramtype_flat") or p["paramtype"]
        t = t.strip()
        name = p["paramname"]
        if t.endswith("&"):
            base = t[:-1].strip()
            const = base.startswith("const ")
            base = base.replace("const ", "").strip()
            r = resolve(base)
            if r in structs:
                sz = sizes.get(r, [-1])[0]
                if sz < 0 or struct_has_pointer(r):
                    raise Unsupported(f"reference to {r} (opaque or holds pointers)")
                return {"k": "in" if const else "inout", "elem": sz, "count": None}
            if r in SCALAR or r in enums:
                return {"k": "in" if const else "inout", "elem": elem_size(r), "count": None}
            if r == "SteamNetworkingErrMsg":
                return {"k": "out", "elem": 1024, "count": None}
            raise Unsupported(f"reference {t}")
        if "*" not in t:
            return value_kind(t)
        if t.count("*") > 1 or "*const" in t.replace(" ", ""):
            raise Unsupported(f"pointer to pointer {t}")
        const = t.startswith("const ")
        base = t.replace("const ", "").replace("*", "").strip()
        r = resolve(base)
        if base in interfaces or r in interfaces or base.startswith("ISteam"):
            raise Unsupported(f"C++ object {t} implemented by the caller")
        if "(" in r:
            raise Unsupported(f"function pointer {t}")
        count = None
        for key in ("out_string_count", "out_array_count", "array_count", "buffer_count", "out_buffer_count"):
            if key in p:
                count = p[key]
        if "out_array_call" in p:
            count = p["out_array_call"].split(",")[0]
        if (fn, name) in COUNT_OVERRIDE:
            count = COUNT_OVERRIDE[(fn, name)]
        nxt = params[i + 1] if i + 1 < len(params) else None
        try:
            nxt_int = bool(nxt) and "*" not in nxt["paramtype"] and "&" not in nxt["paramtype"] and                 value_kind(nxt["paramtype"]).get("k") == "int"
        except Unsupported:
            nxt_int = False
        if r == "char":
            if const:
                return {"k": "str"}
            if count is None and nxt_int and COUNT_NAME.match(nxt["paramname"]):
                count = nxt["paramname"]
                review.append(f"| `{fn}` | `{name}` (char *) | tamanho de saída em `{count}` (heurística) |")
            if count is None:
                raise Unsupported(f"char * {name} without a size")
            return {"k": "out", "elem": 1, "count": count}
        if r in ("void", "unsigned char"):
            if count is None and nxt_int and COUNT_NAME.match(nxt["paramname"]):
                count = nxt["paramname"]
                review.append(f"| `{fn}` | `{name}` ({t}) | {'entrada' if const else 'saída'} de `{count}` bytes (heurística) |")
            if count is None:
                if r == "unsigned char" and fn.endswith("SetIPv6"):
                    return {"k": "in", "elem": 16, "count": None}
                raise Unsupported(f"buffer {name} without a size")
            if (fn, name) in INPUT_OVERRIDE:
                const = True
                review.append(f"| `{fn}` | `{name}` | revisado: entrada (o SDK declara sem const) |")
            return {"k": "in" if const else "out", "elem": 1, "count": count}
        es = elem_size(base)
        if r in structs:
            if sizes.get(r, [-1])[0] < 0 or struct_has_pointer(r):
                raise Unsupported(f"pointer to {r} (opaque or holds pointers)")
        if count is None and nxt_int and COUNT_NAME.match(nxt["paramname"]) and re.search(r"(s|Array|List|IDs|Items|Handles|Origins)$", name):
            count = nxt["paramname"]
            review.append(f"| `{fn}` | `{name}` ({t}) | vetor de `{count}` elementos de {es} B (heurística) |")
        kind = "in" if const else ("out" if p.get("out_struct") else "inout")
        return {"k": kind, "elem": es, "count": count}

    def ret_kind(t):
        t = t.strip()
        if t == "void":
            return {"k": "void"}
        if t == "opaque" or (t.endswith("*") and t.replace("*", "").strip() in interfaces):
            return {"k": "opaque"}
        if t == "const char *":
            return {"k": "str"}
        if t.endswith("*"):
            base = t.replace("const ", "").replace("*", "").strip()
            r = resolve(base)
            if r in ("SteamNetworkingIPAddr", "unsigned char"):
                return {"k": "inner", "size": sizes.get(r, [1])[0]}
            raise Unsupported(f"returns pointer {t} owned by the callee")
        v = value_kind(t)
        if v["k"] == "byval":
            v = {"k": "struct", "size": v["size"], "type": v["type"]}
        return v

    flat = {}
    for iface in api["interfaces"]:
        for m in iface.get("methods", []):
            flat[m["methodname_flat"]] = ("iface", iface["classname"], m)
        for a in iface.get("accessors", []):
            flat[a["name_flat"]] = ("accessor", iface["classname"], {"params": [], "returntype": iface["classname"] + " *"})
    for s in api["structs"]:
        for m in s.get("methods", []):
            flat[m["methodname_flat"]] = ("struct", s["struct"], m)

    # integer #defines of the SDK headers (array bounds such as STEAM_INPUT_MAX_COUNT)
    import glob, os
    defines = {}
    for h in glob.glob(os.path.join(os.path.dirname(api_path), "steam", "*.h")):
        for m in re.finditer(r"^#define\s+(STEAM_\w+)\s+(\d+)\s*$", open(h, encoding="latin1").read(), re.M):
            defines[m.group(1)] = int(m.group(2))

    spec = {}
    for n in names:
        try:
            if n in UNSUPPORTED_CORE:
                raise Unsupported(UNSUPPORTED_CORE[n])
            if n in CORE:
                c = CORE[n]
                if c == "special":
                    spec[n] = {"special": True}
                    continue
                params = [{"paramname": a, "paramtype": t, **extra} for a, t, extra in c["params"]]
                ps = [classify(n, params, i, p) for i, p in enumerate(params)]
                spec[n] = {"params": ps, "ret": ret_kind(c["ret"]), "names": [p["paramname"] for p in params]}
                continue
            if n not in flat:
                raise Unsupported("not described in SDK 1.57 steam_api.json")
            kind, owner, m = flat[n]
            params = m["params"]
            ps = [classify(n, params, i, p) for i, p in enumerate(params)]
            pnames = [p["paramname"] for p in params]
            if kind == "iface":
                ps = [{"k": "opaque"}] + ps; pnames = ["self"] + pnames
            elif kind == "struct":
                sz = sizes[owner][0]
                ps = [{"k": "inout", "elem": sz, "count": None}] + ps; pnames = ["self"] + pnames
            spec[n] = {"params": ps, "ret": ret_kind(m.get("returntype_flat") or m["returntype"]), "names": pnames}
        except Unsupported as e:
            spec[n] = {"unsupported": str(e)}

    # resolve count parameter names to indices
    for n, s in spec.items():
        for p in s.get("params", []):
            if isinstance(p.get("count"), str) and p["count"] in defines:
                p["elem"] *= defines[p["count"]]
                p["count"] = None
            if p.get("count") is not None:
                if p["count"] not in s["names"]:
                    s.clear(); s["unsupported"] = f"count parameter {p['count']} not found"
                    break
                p["count"] = s["names"].index(p["count"])

    json.dump(spec, open(f"{out_dir}/spec.json", "w", encoding="utf-8"), indent=1)
    emit_phone(spec, f"{out_dir}/w32_steam_api_gen.inc")
    emit_host(spec, f"{out_dir}/sb_forward_host_gen.inc")
    unsupported = {n: s["unsupported"] for n, s in spec.items() if "unsupported" in s}
    with open(f"{out_dir}/review.md", "w", encoding="utf-8") as f:
        f.write(f"# Revisão do encaminhamento steam_api64 (gerado)\n\n{len(names)} entradas; "
                f"{sum('params' in s for s in spec.values())} genéricas; {sum('special' in s for s in spec.values())} especiais; "
                f"{len(unsupported)} sem encaminhamento.\n\n## Decisões heurísticas\n\n| Função | Parâmetro | Decisão |\n|---|---|---|\n")
        f.write("\n".join(review) + "\n\n## Sem encaminhamento (falham com log explícito)\n\n| Função | Motivo |\n|---|---|\n")
        f.write("\n".join(f"| `{n}` | {r} |" for n, r in sorted(unsupported.items())) + "\n")
    print(f"{len(names)} names: {sum('params' in s for s in spec.values())} generic, "
          f"{sum('special' in s for s in spec.values())} special, {len(unsupported)} unsupported, {len(review)} heuristic decisions")


KIND = {"int": "P_INT", "f32": "P_F32", "f64": "P_F64", "str": "P_STR", "in": "P_IN", "inout": "P_INOUT",
        "out": "P_OUT", "byval": "P_BYVAL", "opaque": "P_OPAQUE"}
RKIND = {"void": "R_VOID", "int": "R_INT", "f32": "R_F32", "f64": "R_F64", "str": "R_STR", "opaque": "R_OPAQUE",
         "inner": "R_INNER", "struct": "R_STRUCT"}


def emit_phone(spec, path):
    out = ["// generated by tools/steambridge/gen_forward.py from SDK 1.57 steam_api.json: do not edit",
           "// {name, nparams, {kind, size, signed, count-index}..., return kind, return size, unsupported reason}"]
    for n, s in sorted(spec.items()):
        if "special" in s:
            continue
        if "unsupported" in s:
            out.append(f'SB_FN_UNSUPPORTED("{n}", "{s["unsupported"]}")')
            continue
        ps = []
        for p in s["params"]:
            size = p.get("size", p.get("elem", 0))
            cnt = p.get("count")
            ps.append(f'{{{KIND[p["k"]]}, {size}, {1 if p.get("signed") else 0}, {-1 if cnt is None else cnt}}}')
        r = s["ret"]
        out.append(f'SB_FN("{n}", {RKIND[r["k"]]}, {r.get("size", 0)}, {1 if r.get("signed") else 0}, {len(ps)}'
                   + (", " + ", ".join(ps) if ps else "") + ")")
    open(path, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")


def emit_host(spec, path):
    out = ["// generated by tools/steambridge/gen_forward.py from SDK 1.57 steam_api.json: do not edit",
           "// Each entry is type-checked against the prototype in steam_api_flat.h / steam_api.h."]
    for n, s in sorted(spec.items()):
        if "params" not in s:
            continue
        out.append(f'SB_HOST_FN({n}, {RKIND[s["ret"]["k"]]})')
    open(path, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")


if __name__ == "__main__":
    main(*sys.argv[1:5])
