"""V20: checks that every EOS SDK 1.19.0.3 struct has the same size, alignment and field offsets on Win64 (MSVC,
the ABI the game's C# wrapper marshals for) and on Android AArch64 (clang, the ABI of libEOSSDK.so).
The EOS bridge passes option and callback-info structs by pointer without translation; this is its proof.

1. generates a probe that prints sizeof/alignof/offsetof of every EOS_STRUCT field;
2. compiles and runs it with MSVC x64 -> work/eos-sdk/layout_win64.json;
3. turns the Win64 numbers into static_asserts and compiles them for aarch64-linux-android with the NDK clang.
Exit code 0 only if every assertion holds."""
from __future__ import annotations
import json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from urmrc.steambridge import msvc  # noqa: E402
from urmrc import difftest  # noqa: E402

INC = ROOT / "work/eos-sdk/x/SDK/Include"
WORK = ROOT / "work/eos-sdk/layout"


def strip_braces(s):
    out, depth = [], 0
    for ch in s:
        if ch == "{": depth += 1; continue
        if ch == "}": depth -= 1; continue
        if depth == 0: out.append(ch)
    return "".join(out)


def structs():
    res = {}
    for p in sorted(INC.glob("*.h")):
        t = re.sub(r"/\*.*?\*/|//[^\n]*", "", p.read_text(encoding="utf-8", errors="replace"), flags=re.S)
        for m in re.finditer(r"EOS_STRUCT\(\s*(EOS_\w+)\s*,\s*\((.*?)\)\s*\)\s*;", t, re.S):
            fields = []
            for decl in strip_braces(m.group(2)).split(";"):
                decl = decl.strip()
                if not decl: continue
                name = re.search(r"(\w+)\s*(\[[^\]]*\])?\s*$", decl)
                if name and name.group(1) not in ("const",):
                    fields.append(name.group(1))
            res[m.group(1)] = fields
    return res


def headers():
    return "".join(f'#include "{p.name}"\n' for p in sorted(INC.glob("eos_*.h")) if "defined before inclusion" not in p.read_text(encoding="utf-8", errors="replace") and p.name not in ("eos_ui_buttons.h", "eos_ui_keys.h"))


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    st = structs()
    probe = WORK / "layout_probe.cpp"
    body = [headers(), "#include <cstdio>\n#include <cstddef>\nint main(){ std::printf(\"{\");\n"]
    first = True
    for s, fields in st.items():
        offs = " ".join(f'std::printf("%s\\"{f}\\":%zu", {"" if i == 0 else ""}"{"" if i == 0 else ","}", offsetof({s}, {f}));'
                        for i, f in enumerate(fields))
        body.append(f'std::printf("{"" if first else ","}\\"{s}\\":[%zu,%zu,{{", sizeof({s}), alignof({s})); {offs} std::printf("}}]");\n')
        first = False
    body.append('std::printf("}"); return 0; }\n')
    probe.write_text("".join(body), encoding="utf-8")
    exe = WORK / "layout_probe.exe"
    msvc(WORK, [f'cl /nologo /EHsc /std:c++17 /W1 /I"{INC}" "{probe}" /Fe"{exe}" /Fo"{WORK}\\\\"'])
    win = json.loads(subprocess.run([str(exe)], capture_output=True, text=True, check=True).stdout)
    (WORK / "layout_win64.json").write_text(json.dumps(win, indent=1), encoding="utf-8")
    asserts = ["#define EOS_BUILD_PLATFORM_NAME Android\n#include \"eos_platform_prereqs.h\"\n", headers(),
               "#include <cstddef>\n"]
    n = 0
    for s, (size, align, offs) in win.items():
        asserts.append(f"static_assert(sizeof({s}) == {size} && alignof({s}) == {align}, \"{s} size/align\");\n")
        n += 1
        for f, o in offs.items():
            asserts.append(f"static_assert(offsetof({s}, {f}) == {o}, \"{s}.{f}\");\n")
            n += 1
    check = WORK / "layout_android_check.cpp"
    check.write_text("".join(asserts), encoding="utf-8")
    r = subprocess.run([str(difftest.CXX), difftest.TARGET, "-std=c++17", "-fsyntax-only", f"-I{INC}", str(check)],
                       capture_output=True, text=True)
    errors = [l for l in (r.stdout + r.stderr).splitlines() if "error:" in l]
    rep = {"structs": len(win), "assertions": n, "android_errors": errors[:50], "ok": r.returncode == 0}
    (WORK / "layout_report.json").write_text(json.dumps(rep, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in rep.items() if k != "android_errors"}), *errors[:20], sep="\n")
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
