"""UnityRecomp-Mobile: experimental direct CALL translation."""
from pathlib import Path
from ctypes import CDLL
import subprocess
import shutil
import json

import sample
import translate_x64 as tx

ROOT = tx.ROOT
OUT = ROOT / "work" / "call-probe"
OUT.mkdir(parents=True, exist_ok=True)

FUNCTIONS = ("call_once", "call_nested", "call_flags")

ASM = r"""
.code

call_leaf PROC
    mov [rsp+8], rcx
    mov rax, [rsp+8]
    add rax, rdx
    xor rax, r8
    add rax, r9
    ret
call_leaf ENDP

call_once PROC
    sub rsp, 40
    call call_leaf
    add rsp, 40
    ret
call_once ENDP

call_nested PROC
    sub rsp, 40
    mov [rsp+32], rcx
    call call_once
    mov rcx, rax
    mov rdx, [rsp+32]
    call call_leaf
    add rsp, 40
    ret
call_nested ENDP

call_cmp PROC
    cmp rcx, rdx
    ret
call_cmp ENDP

call_flags PROC
    sub rsp, 40
    call call_cmp
    setb al
    movzx eax, al
    add rsp, 40
    ret
call_flags ENDP

unsupported_indirect PROC
    call rax
    ret
unsupported_indirect ENDP

END
"""

EXPORTS = FUNCTIONS + (
    "call_leaf",
    "call_cmp",
    "unsupported_indirect",
)

HEADER = r"""
#include "x64_state.hpp"

using urm::X64;
using urm::U;

using GuestFunction = void (*)(X64&);

static void call_local(
    X64& s,
    GuestFunction target,
    U return_rva
) {
    const U sp = s.read(4, 64);

    if (sp < 8 || (sp & 15) != 0)
        std::abort();

    s.write(4, 64, 0, sp - 8);
    s.store_stack(sp - 8, 64, return_rva);

    target(s);

    if (s.read(4, 64) != sp - 8)
        std::abort();

    if (s.load_stack(sp - 8, 64) != return_rva)
        std::abort();

    s.write(4, 64, 0, sp);
}
"""


def emit_calls(pe_path, exports, output):
    with tx.pefile.PE(str(pe_path)) as pe:
        if pe.FILE_HEADER.Machine != 0x8664:
            raise tx.Unsupported("Expected AMD64 PE")

        symbols = pe.DIRECTORY_ENTRY_EXPORT.symbols

        names = {
            s.name.decode("ascii"): s.address
            for s in symbols
            if s.name and not s.forwarder
        }

        unwind = {
            f.struct.BeginAddress: f.struct.EndAddress
            for f in getattr(
                pe, "DIRECTORY_ENTRY_EXCEPTION", ()
            )
        }

        entries = sorted(set(names.values()) | set(unwind))
        allowed = set(names.values())

        bodies = {}
        dependencies = {}
        pending = [names[n] for n in exports]

        original_lift = tx.lift

        try:
            while pending:
                start = pending.pop()

                if start in bodies:
                    continue

                section = pe.get_section_by_rva(start)

                if section is None or not (
                    section.Characteristics & 0x20000000
                ):
                    raise tx.Unsupported(
                        "Non-executable function"
                    )

                end = min(
                    [
                        section.VirtualAddress
                        + section.SizeOfRawData,
                        start + 65536,
                        unwind.get(start, start + 65536),
                    ]
                    + [x for x in entries if x > start]
                )

                targets = set()

                def lift(ins):
                    if ins.mnemonic == "call":
                        if (
                            len(ins.operands) != 1
                            or ins.operands[0].type
                            != tx.X86_OP_IMM
                        ):
                            raise tx.Unsupported(
                                "Indirect CALL unsupported"
                            )

                        target = tx.jump_target(ins)

                        if target not in allowed:
                            raise tx.Unsupported(
                                "Unknown CALL target"
                            )

                        targets.add(target)
                        ret = ins.address + ins.size

                        return (
                            f"call_local(s, fn_{target:x}, "
                            f"{tx.literal(ret)});"
                        )

                    if (
                        ins.mnemonic == "ret"
                        and not ins.operands
                    ):
                        return "return;"

                    return original_lift(ins)

                tx.lift = lift

                bodies[start] = tx.translate_function(
                    pe, start, end
                )

                dependencies[start] = targets
                pending.extend(sorted(targets))

        finally:
            tx.lift = original_lift

        visited = set()
        active = set()

        def check_cycles(rva):
            if rva in active:
                raise tx.Unsupported(
                    "Recursive CALL unsupported"
                )
            if rva in visited:
                return

            active.add(rva)

            for target in dependencies[rva]:
                check_cycles(target)

            active.remove(rva)
            visited.add(rva)

        for rva in bodies:
            check_cycles(rva)

        parts = [HEADER]

        for rva in sorted(bodies):
            parts.append(
                f"static void fn_{rva:x}(X64& s);"
            )

        for rva, body in sorted(bodies.items()):
            parts.append(
                f"\nstatic void fn_{rva:x}(X64& s) {{"
            )

            for ins in body:
                parts.extend([
                    f"i_{ins.offset:x}: {{",
                    f"    {ins.cpp}",
                    "}",
                ])

            parts.append("}")

        for name in exports:
            rva = names[name]
            parts.extend([
                f'extern "C" U urm_{name}'
                '(U a, U b, U c, U d) {',
                "    X64 s(a,b,c,d);",
                "    const U sp = s.read(4,64);",
                f"    fn_{rva:x}(s);",
                "    if (s.read(4,64) != sp)",
                "        std::abort();",
                "    return s.read(0,64);",
                "}",
            ])

        output.write_text(
            "\n".join(parts), encoding="utf-8"
        )

        return {
            "functions": len(bodies),
            "instructions": sum(
                len(b) for b in bodies.values()
            ),
        }


def main():
    sample.OUT = OUT
    env = sample.msvc_env()

    path = next(
        v for k, v in env.items()
        if k.upper() == "PATH"
    )

    ml, link, cl = [
        shutil.which(x, path=path)
        for x in (
            "ml64.exe", "link.exe", "cl.exe"
        )
    ]

    if not all((ml, link, cl)):
        raise RuntimeError("MSVC x64 not found")

    asm = OUT / "oracle_call.asm"
    definition = OUT / "oracle_call.def"
    obj = OUT / "oracle_call.obj"
    original = OUT / "oracle_call.dll"
    cpp = OUT / "translated_call.cpp"
    translated = OUT / "translated_call.dll"

    asm.write_text(ASM, encoding="ascii")

    definition.write_text(
        "LIBRARY oracle_call\nEXPORTS\n"
        + "\n".join(EXPORTS) + "\n",
        encoding="ascii",
    )

    def run(args):
        subprocess.run(
            args, cwd=OUT, env=env, check=True
        )

    run([
        ml, "/nologo", "/c",
        f"/Fo{obj}", str(asm)
    ])

    run([
        link, "/nologo", "/DLL", "/NOENTRY",
        "/MACHINE:X64", "/INCREMENTAL:NO",
        "/OPT:NOICF",
        f"/OUT:{original}",
        f"/DEF:{definition}", str(obj)
    ])

    flow = emit_calls(original, FUNCTIONS, cpp)

    try:
        emit_calls(
            original,
            ["unsupported_indirect"],
            OUT / "unexpected.cpp",
        )
    except tx.Unsupported as error:
        print("NEGATIVE TEST PASS:", error)
    else:
        raise AssertionError(
            "Indirect CALL incorrectly accepted"
        )

    run([
        cl, "/nologo", "/LD", "/MT", "/O2",
        "/std:c++17",
        f"/I{ROOT / 'tools'}",
        str(cpp), "/link",
        f"/OUT:{translated}",
        *[f"/EXPORT:urm_{n}" for n in FUNCTIONS]
    ])

    guest = CDLL(str(original))
    host = CDLL(str(translated))

    count = 0

    for name in FUNCTIONS:
        reference = sample.signature(guest, name)
        candidate = sample.signature(
            host, "urm_" + name
        )

        for args in sample.vectors():
            expected = reference(*args)
            actual = candidate(*args)

            if expected != actual:
                raise AssertionError(
                    (name, args, expected, actual)
                )

            count += 1

        print("PASS:", name)

    report = {
        "windows_vectors": count,
        "failed": 0,
        "indirect_call_rejected": True,
        **flow,
    }

    (OUT / "report.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print(json.dumps(report, indent=2))
    print("DIRECT CALL PROBE PASSED")


if __name__ == "__main__":
    main()
