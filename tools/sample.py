"""Build original Win64 fixtures, translate them and compare Windows results."""
from ctypes import CDLL, c_uint64
from pathlib import Path
import json
import os
import random
import shutil
import subprocess
from infra import ROOT, vs_install
from translate_x64 import emit, Unsupported

OUT = ROOT / "work/native-sample"
FUNCTIONS = ("combine", "choose", "repeat_sum", "flag_bits", "stack_widths", "sse_mix")

def msvc_env():
    vcvars = vs_install() / "VC/Auxiliary/Build/vcvars64.bat"
    batch = OUT / "msvc_env.cmd"
    batch.write_text(f'@echo off\ncall "{vcvars}" >nul\nif errorlevel 1 exit /b 1\nset\n', encoding="ascii")
    contents = subprocess.check_output(["cmd.exe", "/d", "/c", str(batch)], text=True, encoding="oem")
    return dict(line.split("=",1) for line in contents.splitlines() if "=" in line and not line.startswith("="))

def vectors():
    edges = (0,1,15,16,127,128,255,256,0x7fffffff,0x80000000,0xffffffff,
             0x7fffffffffffffff,0x8000000000000000,0xffffffffffffffff)
    rng = random.Random(7819)
    for a in edges:
        for b in edges:
            yield a,b,edges[(a+b)%len(edges)],(a-b)&((1<<64)-1)
    for _ in range(256):
        yield tuple(rng.getrandbits(64) for _ in range(4))

def signature(dll, name):
    function = getattr(dll,name)
    function.argtypes = (c_uint64,) * 4
    function.restype = c_uint64
    return function

def build():
    OUT.mkdir(parents=True,exist_ok=True)
    env = msvc_env()
    path = next(v for k,v in env.items() if k.upper() == "PATH")
    ml, link, cl = (shutil.which(program, path=path) for program in ("ml64.exe", "link.exe", "cl.exe"))
    if not all((ml, link, cl)):
        raise ValueError("Ferramentas MSVC x64 n?o encontradas no ambiente vcvars")
    asm = ROOT/"samples/oracle.asm"
    original, translated = OUT/"oracle.dll", OUT/"translated.dll"
    subprocess.run([ml,"/nologo","/c", f"/Fo{OUT/'oracle.obj'}",str(asm)],
                   cwd=OUT,env=env,check=True)
    subprocess.run([link,"/nologo","/DLL","/NOENTRY","/MACHINE:X64",
                    f"/OUT:{original}",f"/DEF:{ROOT/'samples/oracle.def'}",str(OUT/"oracle.obj")],
                   cwd=OUT,env=env,check=True)
    cpp = OUT/"translated.cpp"
    flow = emit(original,FUNCTIONS,cpp)
    try:
        emit(original,["unsupported_call"],OUT/"unexpected.cpp")
    except Unsupported as e:
        rejected = str(e)
    else:
        raise AssertionError("CALL foi aceito sem implementação")
    subprocess.run([cl,"/nologo","/LD","/MT","/O2","/std:c++17",f"/I{ROOT/'tools'}",str(cpp),
                    "/link",f"/OUT:{translated}",*[f"/EXPORT:urm_{x}" for x in FUNCTIONS]],
                   cwd=OUT,env=env,check=True)
    guest, host = CDLL(str(original)),CDLL(str(translated))
    hdr = ["#pragma once",'#include "x64_state.hpp"',""]
    for name in FUNCTIONS:
        hdr.append(f'extern "C" urm::U urm_{name}(urm::U,urm::U,urm::U,urm::U);')
    hdr.extend(["using Function = urm::U (*)(urm::U,urm::U,urm::U,urm::U);",
                "struct Case { Function function; urm::U a,b,c,d,result; };","inline constexpr Case cases[] = {"])
    count = 0
    for name in FUNCTIONS:
        reference=signature(guest,name)
        candidate=signature(host,"urm_"+name)
        for args in vectors():
            expected = reference(*args)
            actual = candidate(*args)
            if expected != actual:
                raise AssertionError((name,args,expected,actual))
            sequence = ",".join(f"{v:#x}ULL" for v in (*args,expected))
            hdr.append(f"    {{ &urm_{name}, {sequence} }},")
            count += 1
    hdr.append("};\n")
    (OUT/"oracle_cases.hpp").write_text("\n".join(hdr),encoding="ascii")
    report = {"windows_vectors": count, "failed": 0, "rejected_opcode": rejected, "functions": flow}
    (ROOT / "reports").mkdir(exist_ok=True)
    (ROOT/"reports/translator.json").write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf-8")
    print(f"Win64: {count} comparações nativas concluídas, CALL rejeitado.")
    return OUT

if __name__ == "__main__":
    build()
