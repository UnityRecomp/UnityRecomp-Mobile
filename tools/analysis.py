"""Read-only Steam discovery and PE/IL2CPP inventory."""
from collections import Counter
from pathlib import Path
import hashlib
import json
import re
import shutil
import struct
import sys
import winreg

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deps/python"), str(ROOT / "vendor")]
import pefile
from unity_data import target_offset
from assets import unityfs

APP_ID = "3168600"
SNAPSHOT = ROOT / "work/among-us-3d/steam-copy"

def info_file(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

def sha256(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def text(value):
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value

def qval(src, name):
    m = re.search(r'"' + re.escape(name) + r'"\s+"((?:\\.|[^"\\])*)"', src, re.I)
    return m.group(1).replace("\\\\", "\\") if m else None

def steam_install(app_id=APP_ID):
    libraries = set()
    for hive, key, name in ((winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
                            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath")):
        try:
            with winreg.OpenKey(hive, key) as h:
                libraries.add(Path(winreg.QueryValueEx(h, name)[0]))
        except FileNotFoundError:
            continue
    for root in list(libraries):
        folders = root / "steamapps/libraryfolders.vdf"
        if folders.is_file():
            library_paths = re.findall(r'"path"\s+"((?:\\.|[^"\\])*)"', folders.read_text(encoding="utf-8-sig"))
            libraries.update(Path(p.replace("\\\\", "\\")) for p in library_paths)
    hits = []
    for root in sorted(libraries):
        acf = root / "steamapps" / f"appmanifest_{app_id}.acf"
        if not acf.is_file():
            continue
        manifest = acf.read_text(encoding="utf-8-sig")
        installdir = qval(manifest, "installdir")
        if not installdir or Path(installdir).name != installdir or installdir in (".", ".."):
            continue
        source = acf.parent / "common" / installdir
        if (source / "GameAssembly.dll").is_file():
            hits.append((source, acf, manifest))
    if len(hits) != 1:
        raise ValueError(f"Esperava uma instalação Steam do app {app_id}. Encontrei {len(hits)}.")
    return hits[0]

def snapshot():
    source, acf, manifest = steam_install()
    if SNAPSHOT.exists():
        record = json.loads((SNAPSHOT / "source.json").read_text(encoding="utf-8"))
        if Path(record["source"]) != source or record["build_id"] != qval(manifest, "buildid"):
            raise ValueError("A instalação Steam mudou desde a cópia existente")
        return record
    staging = SNAPSHOT.with_name("steam-copy.partial")
    staging.mkdir(parents=True, exist_ok=False)
    data_dirs = [p for p in source.glob("*_Data") if (p / "il2cpp_data/Metadata/global-metadata.dat").is_file()]
    if len(data_dirs) != 1:
        raise ValueError("A pasta de dados IL2CPP não é única")
    data = data_dirs[0]
    shutil.copytree(data, staging / data.name)
    artifacts = ["GameAssembly.dll", "UnityPlayer.dll", "baselib.dll", data.name.removesuffix("_Data") + ".exe"]
    for name in artifacts:
        shutil.copy2(source / name, staging / name)
    shutil.copy2(acf, staging / acf.name)
    paths = [*artifacts, f"{data.name}/il2cpp_data/Metadata/global-metadata.dat"]
    hashes = {name: sha256(staging / name) for name in paths}
    for name, digest in hashes.items():
        if sha256(source / name) != digest:
            raise ValueError(f"Arquivo de origem mudou durante a cópia: {name}")
    record = {"app_id": APP_ID, "name": qval(manifest, "name"), "build_id": qval(manifest, "buildid"),
              "source": str(source), "data_dir": data.name, "sha256": hashes}
    info_file(staging / "source.json", record)
    staging.rename(SNAPSHOT)
    return record

def version_info(pe):
    for block in getattr(pe, "FileInfo", ()):
        for item in block:
            for table in getattr(item, "StringTable", ()):
                result = {text(k): text(v) for k, v in table.entries.items()}
                if "ProductVersion" in result:
                    return result["ProductVersion"]
    return None

def pe_inventory(pe, directory=None):
    imports = {}
    for kind in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        imports[kind.removeprefix("DIRECTORY_ENTRY_").lower()] = {
            text(module.dll): [text(s.name) if s.name else f"ordinal:{s.ordinal}" for s in module.imports]
            for module in getattr(pe, kind, ())}
    exports = [{"name": text(s.name), "ordinal": s.ordinal, "rva": s.address, "forwarder": text(s.forwarder)}
               for s in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", ())]
    relocations = Counter(e.type for page in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", ()) for e in page.entries)
    exceptions = getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", ())
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if directory:
        with (directory / "functions.tsv").open("w", encoding="ascii") as f:
            f.write("begin_rva\tend_rva\tunwind_rva\n")
            for fn in exceptions:
                f.write(f"{fn.struct.BeginAddress:#x}\t{fn.struct.EndAddress:#x}\t{fn.struct.UnwindData:#x}\n")
        with (directory / "relocations.tsv").open("w", encoding="ascii") as f:
            f.write("rva\ttype\n")
            for page in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", ()):
                for e in page.entries:
                    if e.type:
                        f.write(f"{e.rva:#x}\t{e.type}\n")
    sections = [{"name": text(s.Name.rstrip(b"\0")), "rva": s.VirtualAddress,
                 "virtual_size": s.Misc_VirtualSize, "raw_size": s.SizeOfRawData,
                 "flags": hex(s.Characteristics)} for s in pe.sections]
    return {"machine": f"{pe.FILE_HEADER.Machine:#06x}", "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "entry_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint), "sections": sections,
            "version": version_info(pe), "imports": imports, "exports": exports,
            "relocations_by_type": dict(relocations), "unwind_function_entries": len(exceptions),
            "tls": tls.struct.dump_dict() if tls else None}

def registration(pe):
    # Unity 2022.3.62f2/metadata 31 layout, verified against il2cpp-class-internals.h.
    base = pe.OPTIONAL_HEADER.ImageBase
    text_section = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
    code = text_section.get_data()
    start = text_section.VirtualAddress
    def read(fmt, rva):
        data = pe.get_data(rva, struct.calcsize(fmt))
        return struct.unpack(fmt, data)
    def ptr(rva):
        return read("<Q", rva)[0] - base
    def section(rva, executable=False):
        s = pe.get_section_by_rva(rva) if rva > 0 else None
        return s is not None and bool(s.Characteristics & 0x20000000) == executable
    def text_rip(i):
        return start + i + 7 + struct.unpack_from("<i", code, i + 3)[0]
    operands = {b"\x48\x8d\x0d": "code", b"\x48\x8d\x15": "metadata", b"\x4c\x8d\x05": "options"}
    pattern = re.compile(b"\x48\x8d[\x0d\x15]|\x4c\x8d\x05")
    writes = re.compile(rb"\x48\x8d\x0d.{4}\x48\x89\x0d.{4}\x48\x8d\x05.{4}\x48\x89\x05", re.S)
    candidates = {}
    anchors = []
    for match in pattern.finditer(code):
        first = match.start()
        short = list(pattern.finditer(code, first, min(first + 34, len(code) - 7)))
        if len(short) >= 3:
            targets = {operands[m.group(0)]: text_rip(m.start()) for m in short[:3]}
            if len(targets) == 3:
                anchors.append((first, targets, "RIP-relative arguments"))
    for match in writes.finditer(code):
        first = match.start()
        anchors.append((first, {"code": text_rip(first), "metadata": text_rip(first + 14)},
                        "RIP-relative GlobalMetadataCache stores"))
    for first, targets, evidence in anchors:
        if not all(section(x) for x in targets.values()):
            continue
        cr, mr = targets["code"], targets["metadata"]
        try:
            count = read("<I", cr + 120)[0]
            types_count = read("<I", mr + 48)[0]
            modules_rva = ptr(cr + 128)
            types_rva = ptr(mr + 56)
            if not (5 <= count <= 2000 and 100 <= types_count <= 2000000
                    and section(modules_rva) and section(types_rva)):
                continue
            mods = []
            for i in range(count):
                module = ptr(modules_rva + 8 * i)
                if not section(module):
                    break
                name = pe.get_string_at_rva(ptr(module), max_length=256)
                if not name or not re.fullmatch(rb"(?:[^\x00-\x1f]+\.dll|__Generated)", name):
                    break
                method_count = read("<I", module + 8)[0]
                if method_count > 1000000:
                    break
                method_rva = ptr(module + 16) if method_count else 0
                if method_count and not section(method_rva):
                    break
                mods.append({"name": text(name), "rva": module, "method_count": method_count,
                             "method_table_rva": method_rva})
            if len(mods) != count:
                continue
            candidates[(cr, mr)] = {k + "_rva": v for k, v in targets.items()} | {
                "lea_sequence_rva": start + first, "evidence": evidence, "types_count": types_count, "types_table_rva": types_rva,
                "generic_pointers": read("<I", cr + 16)[0], "invokers": read("<I", cr + 40)[0],
                "modules_table_rva": modules_rva, "modules": mods}
        except (struct.error, pefile.PEFormatError, OverflowError):
            continue
    return list(candidates.values())

def sample_opcodes(pe):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    entries = pe.DIRECTORY_ENTRY_EXCEPTION
    step = max(1, len(entries)//4096)
    instructions = Counter()
    vector = Counter()
    for fn in entries[::step]:
        start = fn.struct.BeginAddress
        stop = min(fn.struct.EndAddress, start+512)
        for _,_,opcode,operands in decoder.disasm_lite(pe.get_data(start,stop-start), start):
            instructions[opcode] += 1
            if re.search(r"\b[xyz]mm[0-9]+\b",operands):
                vector[opcode] += 1
    return {"stride_in_unwind_table":step,"functions_sampled":len(entries[::step]),
            "max_bytes_per_function":512,"total_instructions":sum(instructions.values()),
            "vector_mnemonics":dict(vector.most_common())}

def inspect_assets(data):
    counts = Counter()
    examples = []
    bundles = {}
    for path in sorted(data.rglob("*")):
        if not path.is_file():
            continue
        with path.open("rb") as f:
            header = f.read(180)
        fmt = target_offset(header, path.stat().st_size)
        if fmt:
            version, _, order, offset = fmt
            target = struct.unpack_from("<i" if not order else ">i", header, offset)[0]
            counts[f"serialized:target={target}"] += 1
            examples.append({"path": path.relative_to(data).as_posix(), "unity": version, "target": target})
        elif header.startswith(b"UnityFS\0"):
            counts["UnityFS"] += 1
            bundles[path.relative_to(data).as_posix()] = unityfs(path)
        else:
            counts[path.suffix.lower() or "(sem extensão)"] += 1
    return {"counts": dict(counts), "serialized_files": examples, "bundles": bundles}

def analyze(game_dir=None, data_dir=None, report_dir=None):
    if game_dir is None:
        record = snapshot()
        game_dir = SNAPSHOT
        data = game_dir / record["data_dir"]
    else:
        game_dir = game_dir.resolve()
        if data_dir is None:
            candidates = [p for p in game_dir.glob("*_Data")
                          if (p / "il2cpp_data/Metadata/global-metadata.dat").is_file()]
            if len(candidates) != 1:
                raise ValueError("provide --data-dir when the IL2CPP data directory is ambiguous or missing")
            data = candidates[0]
        else:
            data = data_dir.resolve()
        record = {"game_dir": str(game_dir), "data_dir": str(data)}
    report_dir = report_dir or ROOT / "reports/among-us-3d"
    report_dir.mkdir(parents=True, exist_ok=True)
    cores = {}
    required = ["GameAssembly.dll", "UnityPlayer.dll"]
    optional = ["baselib.dll", data.name.removesuffix("_Data") + ".exe"]
    for name in required + [name for name in optional if (game_dir / name).is_file()]:
        with pefile.PE(str(game_dir / name)) as pe:
            sub = report_dir / Path(name).stem
            sub.mkdir(exist_ok=True)
            cores[name] = pe_inventory(pe, sub)
            if name == "GameAssembly.dll":
                anchors = registration(pe)
                opcodes = sample_opcodes(pe)
    metadata = data / "il2cpp_data/Metadata/global-metadata.dat"
    with metadata.open("rb") as f:
        magic, meta_version = struct.unpack("<II", f.read(8))
    if magic != 0xFAB11BAF:
        raise ValueError("Metadata sem cabeçalho IL2CPP padrão")
    plugins = {}
    for path in sorted((data / "Plugins").rglob("*.dll")):
        with pefile.PE(str(path)) as pe:
            plugins[path.relative_to(data).as_posix()] = pe_inventory(pe)
    report = {"source": record, "unity_version": cores["UnityPlayer.dll"]["version"], "core_images": cores,
              "metadata": {"version": meta_version, "bytes": metadata.stat().st_size, "magic": hex(magic)},
              "il2cpp_registration_candidates": anchors, "opcode_sample": opcodes,
              "windows_plugins": plugins, "assets": inspect_assets(data)}
    info_file(report_dir / "inventory.json", report)
    return report
