"""Isolated PE-memory probe. Does not edit existing tools or the game."""
from pathlib import Path
import argparse
import ctypes
import json
import os
import subprocess
import sys
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / 'work' / 'memory-probe'
TOOLS = ROOT / 'tools'
import translate_x64 as legacy
from capstone.x86_const import X86_OP_MEM

NAMES = ('probe_read', 'probe_write', 'probe_pointer', 'probe_equal', 'probe_zero')
U64 = (1 << 64) - 1

def address(ins, op, stack_only=False):
    m = op.mem
    if m.segment or not m.base:
        raise legacy.Unsupported('segment or absolute addressing')
    if ins.reg_name(m.base) == 'rip':
        if m.index:
            raise legacy.Unsupported('RIP with index')
        rva = ins.address + ins.size + m.disp
        if rva < 0:
            raise legacy.Unsupported('negative RIP target')
        return f's.image_address({legacy.literal(rva)})'
    return OLD_ADDRESS(ins, op, False)

OLD_ADDRESS, OLD_READ, OLD_PUT = legacy.address, legacy.read, legacy.put

def read(ins, op):
    if op.type == X86_OP_MEM:
        return f's.load({address(ins,op)}, {legacy.width(op)})'
    return OLD_READ(ins,op)

def put(ins, op, value):
    if op.type == X86_OP_MEM:
        return f's.store({address(ins,op)}, {legacy.width(op)}, {value});'
    return OLD_PUT(ins,op,value)

@contextmanager
def memory_lifter():
    # Temporary replacement only in this process; original files untouched.
    legacy.address, legacy.read, legacy.put = address, read, put
    try:
        yield
    finally:
        legacy.address, legacy.read, legacy.put = OLD_ADDRESS, OLD_READ, OLD_PUT


def emit(dll, out):
    with legacy.pefile.PE(str(dll)) as pe:
        if pe.FILE_HEADER.Machine != 0x8664:
            raise ValueError('expected AMD64 PE')
        size = pe.OPTIONAL_HEADER.SizeOfImage
        preferred = pe.OPTIONAL_HEADER.ImageBase
        if not 0 < size <= 128*1024*1024:
            raise ValueError('invalid image size for probe')
        lines = ['#pragma once','#include "urm_memory.hpp"',
                 'inline urm::ImageMemory make_image(urm::U base) {',
                 f'    urm::ImageMemory m({legacy.literal(preferred)},base,{size});']
        for sec in pe.sections:
            rva = sec.VirtualAddress
            length = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            raw = sec.get_data()
            if not length:
                continue
            if len(raw) != sec.SizeOfRawData or len(raw)>length or rva+length>size:
                raise ValueError('invalid section in fixture')
            writable = bool(sec.Characteristics & 0x80000000)
            if writable and sec.Characteristics & 0x20000000:
                raise ValueError('writable executable section unsupported')
            lines.append(f'    m.map({rva},{length},{str(writable).lower()},{{')
            for i in range(0,len(raw),24):
                lines.append('        '+','.join(f'0x{x:02x}' for x in raw[i:i+24])+',')
            lines.append('    });')
        relocs = []
        for page in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',()):
            for e in page.entries:
                if e.type == 0:
                    continue
                if e.type != 10:
                    raise ValueError(f'unsupported relocation {e.type} at {e.rva:#x}')
                if e.rva+8>size:
                    raise ValueError('relocation out of bounds')
                relocs.append(e.rva)
                lines.append(f'    m.relocate_dir64({e.rva});')
        if not relocs or len(relocs)!=len(set(relocs)):
            raise ValueError('missing or duplicate DIR64 relocations')
        lines += ['    return m;', '}']
        symbols = getattr(pe.DIRECTORY_ENTRY_EXPORT,'symbols',())
        names = {s.name.decode('ascii'):s.address for s in symbols if s.name and not s.forwarder}
        unwinds = {f.struct.BeginAddress:f.struct.EndAddress for f in getattr(pe,'DIRECTORY_ENTRY_EXCEPTION',())}
        bounds = sorted(set(names.values()) | set(unwinds))
        summary = {'preferred_base':hex(preferred),'image_size':size,'dir64_count':len(relocs),'functions':{}}
        with memory_lifter():
            for name in NAMES:
                start = names[name]
                sec = pe.get_section_by_rva(start)
                if sec is None or not sec.Characteristics & 0x20000000:
                    raise ValueError('export outside executable section')
                end = min([sec.VirtualAddress+sec.SizeOfRawData,start+65536,unwinds.get(start,start+65536)]+[x for x in bounds if x>start])
                body = legacy.translate_function(pe,start,end)
                lines += [f'inline urm::U {name}(urm::ImageMemory& m,urm::U a,urm::U b,urm::U c,urm::U d) {{','    urm::MemoryState s(m,a,b,c,d);']
                for ins in body:
                    lines += [f'i_{ins.offset:x}: {{ // {ins.comment}',f'    {ins.cpp}','}']
                lines.append('}')
                summary['functions'][name] = {'rva':hex(start),'instructions':len(body)}
        out.write_text('\n'.join(lines)+'\n',encoding='utf-8')
        return summary


def find_vcvars():
    root = Path(os.environ.get('ProgramFiles(x86)',r'C:\Program Files (x86)'))
    vswhere = root/'Microsoft Visual Studio'/'Installer'/'vswhere.exe'
    if not vswhere.is_file():
        raise RuntimeError('vswhere not found; install VS C++ Build Tools')
    result = subprocess.check_output([str(vswhere),'-latest','-products','*','-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-property','installationPath'],text=True).strip()
    if not result:
        raise RuntimeError('VS x64 C++ toolchain not found')
    path = Path(result)/'VC'/'Auxiliary'/'Build'/'vcvars64.bat'
    if not path.is_file():
        raise RuntimeError('vcvars64.bat not found')
    return path


def run_msvc(commands):
    batch = WORK/'build_stage.cmd'
    lines = ['@echo off',f'call "{find_vcvars()}" >nul','if errorlevel 1 exit /b 1']
    for command in commands:
        lines += [command,'if errorlevel 1 exit /b 1']
    batch.write_text('\n'.join(lines)+'\n',encoding='utf-8')
    subprocess.run(['cmd.exe','/d','/c',str(batch)],cwd=WORK,check=True)


def vectors(dll):
    native = ctypes.CDLL(str(dll))
    funcs = {}
    for name in NAMES:
        f = getattr(native,name)
        f.argtypes = [ctypes.c_uint64]*4
        f.restype = ctypes.c_uint64
        funcs[name] = f
    initial = 0x1122334455667788
    counter, zero = initial, 0
    result = []
    for value in [0,1,0xffffffff,0x100000000,0x8000000000000000,U64,0x123456789abcdef0]:
        for name,a,b in [('probe_read',value,0),('probe_pointer',0,value),('probe_equal',0,0),('probe_zero',value,0),('probe_write',value,0),('probe_read',1,0),('probe_pointer',0,2)]:
            if name=='probe_read': expected=(counter+a)&U64
            elif name=='probe_pointer': expected=(counter+b)&U64
            elif name=='probe_equal': expected=1
            elif name=='probe_zero': expected,zero=zero,a
            elif name=='probe_write': expected=counter=a
            actual=funcs[name](a,b,0,0)
            if actual!=expected:
                raise RuntimeError(f'original fixture mismatch {name}: {actual:#x} != {expected:#x}')
            result.append((name,a,b,actual))
    return result


def emit_runner(path, cases, preferred):
    lines=['#include "translated_memory.hpp"','#include <cstdio>','#include <exception>',
           'int main() { try {', 'unsigned total=0;',
           f'for (auto base : {{{preferred:#x}ULL,0x10000000000ULL,0x20000000000ULL}}) {{',
           'auto m=make_image(base);', 'urm::U got=0;']
    for name,a,b,expected in cases:
        lines += [f'got={name}(m,{legacy.literal(a)},{legacy.literal(b)},0,0);',
                  f'if(got!={legacy.literal(expected)}) {{ std::printf("FAIL {name} vector %u base=%llx got=%llx\\n",total,(unsigned long long)base,(unsigned long long)got); return 1; }}', '++total;']
    lines += ['}',
              'urm::ImageMemory t(0x1000,0x10000,0x1000); t.map(0x100,8,false,{1});',
              'bool rejected=false; try { t.store(0x10100,8,2); } catch(const std::runtime_error&) { rejected=true; } if(!rejected) return 3;',
              'rejected=false; try { t.load(0x10107,16); } catch(const std::runtime_error&) { rejected=true; } if(!rejected) return 4;',
              'rejected=false; try { t.load(0x10200,8); } catch(const std::runtime_error&) { rejected=true; } if(!rejected) return 5;',
              'std::printf("PASS: %u differential vectors; 3 memory protection checks\\n",total); return 0;',
              '} catch(const std::exception& e) { std::fprintf(stderr,"FAIL: %s\\n",e.what()); return 2; } }']
    path.write_text('\n'.join(lines)+'\n',encoding='utf-8')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--emit-only',type=Path,help='only translate an already built copy of the fixture DLL')
    args=p.parse_args()
    WORK.mkdir(parents=True,exist_ok=True)
    header=WORK/'translated_memory.hpp'
    if args.emit_only:
        print(json.dumps(emit(args.emit_only,header),indent=2)); return
    if os.name!='nt' or ctypes.sizeof(ctypes.c_void_p)!=8:
        raise RuntimeError('full differential test requires 64-bit Python on Windows')
    dll=WORK/'fixture.dll'
    run_msvc([f'cl /nologo /O2 /GS- /c "{TOOLS / "urm_memory_fixture.c"}" /Fofixture.obj',
              'link /nologo /dll /noentry /nodefaultlib /machine:x64 /dynamicbase /fixed:no /out:fixture.dll fixture.obj'])
    summary=emit(dll,header)
    cases=vectors(dll)
    runner=WORK/'runner.cpp'
    emit_runner(runner,cases,int(summary['preferred_base'],16))
    run_msvc([f'cl /nologo /std:c++17 /EHsc /O2 /I"{TOOLS}" runner.cpp /Fememory_probe.exe'])
    subprocess.run([str(WORK/'memory_probe.exe')],cwd=WORK,check=True)
    summary.update({'host_validation':'PASS','differential_vectors':len(cases)*3,'protection_checks':3,'android_validation':'PENDING','game_functions_tested':0})
    (WORK/'report.json').write_text(json.dumps(summary,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(summary,indent=2))
    print('Report:',WORK/'report.json')

if __name__=='__main__':
    main()
