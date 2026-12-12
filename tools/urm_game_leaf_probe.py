"""Read-only IL2CPP PE leaf probe; Windows x64 reference and portable C++ runner.
No DLL loading, no game startup, no service/authentication changes. Only copied,
strictly allowlisted straight-line integer register instructions are executed.
"""
from pathlib import Path
import ctypes as C
import json, os, struct, sys, bisect, subprocess
import translate_x64 as t
from capstone.x86_const import X86_OP_REG, X86_OP_IMM
from urm_memory_probe import find_vcvars
ROOT=Path(__file__).resolve().parents[1]
WORK=ROOT/'work'/'game-leaf-probe'
DLL=ROOT/'work'/'among-us-3d'/'steam-copy'/'GameAssembly.dll'
INV=ROOT/'reports'/'among-us-3d'/'inventory.json'
VOL={0,1,2,8,9,10,11}
OPS={'mov','movabs','add','sub','and','or','xor','not','neg','inc','dec'}
MASK=(1<<64)-1

def executable(pe,rva):
    sec=pe.get_section_by_rva(rva)
    return sec is not None and bool(sec.Characteristics&0x20000000) and rva<sec.VirtualAddress+sec.SizeOfRawData

def collect(pe, report):
    base=pe.OPTIONAL_HEADER.ImageBase
    entries={}
    all_entries=set()
    unwind={x.struct.BeginAddress:x.struct.EndAddress for x in getattr(pe,'DIRECTORY_ENTRY_EXCEPTION',())}
    all_entries.update(unwind)
    regs=report['il2cpp_registration_candidates']
    if len(regs)!=1:
        raise RuntimeError(f'Expected one verified registration candidate, found {len(regs)}; inspect inventory.json')
    for mod in regs[0]['modules']:
        name=mod['name']; n=mod['method_count']; table=mod['method_table_rva']
        if not n: continue
        raw=pe.get_data(table,n*8)
        if len(raw)!=n*8: raise RuntimeError('Truncated method table: '+name)
        excluded=any(x in name.lower() for x in ('steam','auth','eos','epic','license','security','crypto','account','integrity','anti','login'))
        for idx,(ptr,) in enumerate(struct.iter_unpack('<Q',raw)):
            rva=ptr-base
            if ptr and 0<=rva<pe.OPTIONAL_HEADER.SizeOfImage:
                all_entries.add(rva)
                if not excluded and rva not in entries:
                    entries[rva]={'module':name,'method_table_index':idx}
    return entries, sorted(all_entries), unwind

def examine(decoder,pe,rva,end):
    if end<=rva: return None
    raw=pe.get_data(rva,min(64,end-rva)); pos=0; body=[]
    defined={1,2,8,9}; deps={1:{1},2:{2},8:{8},9:{9}}
    for ins in decoder.disasm(raw,rva):
        if ins.address!=rva+pos or len(body)>=12: return None
        # No legacy/segment/lock prefixes, VEX, or EVEX. Only REX and ordinary encodings.
        if any(ins.prefix): return None
        pos+=ins.size
        m=ins.mnemonic; ops=ins.operands
        if m=='ret' and not ops and bytes(ins.bytes)==b'\xc3':
            if 0 not in defined or not body: return None
            body.append(ins)
            return body,raw[:pos],bool(deps.get(0))
        if m not in OPS or len(ops)!=(1 if m in {'not','neg','inc','dec'} else 2): return None
        if ops[0].type!=X86_OP_REG: return None
        try:
            d,db,ds=t.register(ins,ops[0].reg)
            if d not in VOL or db not in (32,64) or ds: return None
            source=set(); zero=False
            if len(ops)==2:
                op=ops[1]
                if op.type==X86_OP_REG:
                    s,sb,ss=t.register(ins,op.reg)
                    if s not in VOL or sb not in (32,64) or ss: return None
                    zero=m=='xor' and ops[0].reg==op.reg
                    if s not in defined and not zero: return None
                    source=deps.get(s,set())
                elif op.type!=X86_OP_IMM: return None
            if m in ('mov','movabs'): new=set(source)
            elif zero: new=set()
            else:
                if d not in defined: return None
                new=deps.get(d,set())|source
            t.lift(ins)
        except (t.Unsupported,KeyError,ValueError): return None
        defined.add(d); deps[d]=new; body.append(ins)
    return None

def original(raw, vectors):
    # A copied register-only leaf has no image-relative references, calls, or
    # nonvolatile register writes. Allocate RW, switch to RX, never RWX.
    k=C.WinDLL('kernel32',use_last_error=True)
    k.VirtualAlloc.argtypes=[C.c_void_p,C.c_size_t,C.c_ulong,C.c_ulong]; k.VirtualAlloc.restype=C.c_void_p
    k.VirtualProtect.argtypes=[C.c_void_p,C.c_size_t,C.c_ulong,C.POINTER(C.c_ulong)]; k.VirtualProtect.restype=C.c_int
    k.VirtualFree.argtypes=[C.c_void_p,C.c_size_t,C.c_ulong]; k.VirtualFree.restype=C.c_int
    k.GetCurrentProcess.restype=C.c_void_p
    k.FlushInstructionCache.argtypes=[C.c_void_p,C.c_void_p,C.c_size_t]; k.FlushInstructionCache.restype=C.c_int
    addr=k.VirtualAlloc(None,len(raw),0x3000,0x04)
    if not addr: raise C.WinError(C.get_last_error())
    try:
        C.memmove(addr,raw,len(raw)); old=C.c_ulong()
        if not k.VirtualProtect(addr,len(raw),0x20,C.byref(old)): raise C.WinError(C.get_last_error())
        if not k.FlushInstructionCache(k.GetCurrentProcess(),addr,len(raw)): raise C.WinError(C.get_last_error())
        f=C.CFUNCTYPE(C.c_uint64,*([C.c_uint64]*4))(addr)
        return [f(*v) for v in vectors]
    finally: k.VirtualFree(addr,0,0x8000)

def main():
    if os.name!='nt' or C.sizeof(C.c_void_p)!=8: raise RuntimeError('Requires Windows x64 Python')
    import platform
    if platform.machine().lower() not in ('amd64','x86_64'): raise RuntimeError('Requires x86-64 Windows')
    WORK.mkdir(parents=True,exist_ok=True)
    report=json.loads(INV.read_text(encoding='utf-8-sig'))
    decoder=t.Cs(t.CS_ARCH_X86,t.CS_MODE_64); decoder.detail=True
    with t.pefile.PE(str(DLL)) as pe:
        if pe.FILE_HEADER.Machine!=0x8664: raise RuntimeError('Not PE AMD64')
        entries,bounds,unwind=collect(pe,report)
        chosen={True:[],False:[]}; seen=set(); checked=0
        for rva,info in entries.items():
            if not executable(pe,rva): continue
            if len(chosen[True])>=8 and len(chosen[False])>=4: break
            sec=pe.get_section_by_rva(rva); i=bisect.bisect_right(bounds,rva)
            end=min(sec.VirtualAddress+sec.SizeOfRawData,unwind.get(rva,rva+64),bounds[i] if i<len(bounds) else rva+64,rva+64)
            checked+=1
            result=examine(decoder,pe,rva,end)
            if result is None: continue
            body,raw,dependent=result
            if raw in seen or len(chosen[dependent])>=(8 if dependent else 4): continue
            seen.add(raw); chosen[dependent].append((rva,info,body,raw,dependent))
    selected=chosen[True]+chosen[False]
    if not selected: raise RuntimeError(f'No safe candidates among {checked} entries; no native execution attempted')
    vectors=[(0,0,0,0),(1,2,3,4),(MASK,0,1,2),(0x80000000,0xffffffff,0x100000000,0x8000000000000000),(0x123456789abcdef0,0xfedcba9876543210,7,13),(MASK,MASK,MASK,MASK),(0x100000001,0x200000003,0x300000005,0x400000007),(0x7fffffffffffffff,1,0,0)]
    cpp=['#include "x64_state.hpp"','#include <cstdio>']
    checks=[]; results=[]
    for j,(rva,info,body,raw,dependent) in enumerate(selected):
        print(f'Candidate {j}: {rva:#x} {info["module"]} ({len(body)} instructions)',flush=True)
        expected=original(raw,vectors)
        cpp += [f'urm::U leaf_{j}(urm::U a,urm::U b,urm::U c,urm::U d) {{','urm::X64 s(a,b,c,d);']
        cpp += [t.lift(ins) for ins in body]; cpp.append('}')
        for v,e in zip(vectors,expected):
            args=','.join(t.literal(x) for x in v)
            checks.append(f'if(leaf_{j}({args})!={t.literal(e)}) {{ std::printf("FAIL: leaf {j} vector %u\\n",total); return 1; }} ++total;')
        results.append(dict(info,rva=hex(rva),instructions=[f'{ins.mnemonic} {ins.op_str}' for ins in body],bytes=raw.hex(),input_dependent=dependent,vectors=len(vectors)))
    cpp += ['int main(){ unsigned total=0;']+checks+[f'std::printf("PASS: %u differential vectors; {len(selected)} real PE leaf functions\\n",total); return 0;','}']
    (WORK/'runner.cpp').write_text('\n'.join(cpp)+'\n',encoding='utf-8')
    batch=WORK/'build_host.cmd'; batch.write_text(f'@echo off\ncall "{find_vcvars()}" >nul\nif errorlevel 1 exit /b 1\ncl /nologo /std:c++17 /EHsc /O2 /I"{ROOT / "tools"}" runner.cpp /Fegame_leaf_host.exe\nif errorlevel 1 exit /b 1\n.\\game_leaf_host.exe\nexit /b %errorlevel%\n',encoding='utf-8')
    subprocess.run(['cmd.exe','/d','/c',str(batch)],cwd=WORK,check=True)
    out={'candidates_checked':checked,'real_functions_tested':len(selected),'input_dependent':len(chosen[True]),'differential_vectors':len(checks),'host_validation':'PASS','android_validation':'PENDING','limitations':'Only isolated integer leaf bodies; not managed signatures, IL2CPP runtime or game startup.','functions':results}
    (WORK/'report.json').write_text(json.dumps(out,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:v for k,v in out.items() if k!='functions'},indent=2)); print('Report:',WORK/'report.json')
if __name__=='__main__': main()
