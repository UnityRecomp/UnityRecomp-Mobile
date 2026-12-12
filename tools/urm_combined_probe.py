"""Combined memory + CALL/RET fixture. No game or external service execution."""
from pathlib import Path
import ctypes as C
import json
import os
import subprocess
import translate_x64 as t
import urm_memory_probe as mem
from capstone.x86_const import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / 'work' / 'combined-probe'
NAMES = ('probe_direct', 'probe_indirect_mem', 'probe_indirect_reg', 'probe_mutate')
EXPORTS = NAMES + ('probe_callee',)
ASM = r'''
.data
urm_global QWORD 1122334455667788h
urm_target QWORD OFFSET probe_callee
.code
probe_callee PROC
    mov rax, QWORD PTR [urm_global]
    add rax, rcx
    xor rax, rdx
    test r8, r8
    jz callee_done
    add rax, r8
callee_done:
    ret
probe_callee ENDP
probe_direct PROC
    sub rsp, 40
    call probe_callee
    add rsp, 40
    ret
probe_direct ENDP
probe_indirect_mem PROC
    sub rsp, 40
    call QWORD PTR [urm_target]
    add rsp, 40
    ret
probe_indirect_mem ENDP
probe_indirect_reg PROC
    sub rsp, 40
    mov r11, QWORD PTR [urm_target]
    call r11
    add rsp, 40
    ret
probe_indirect_reg ENDP
probe_mutate PROC
    sub rsp, 40
    mov QWORD PTR [urm_global], r9
    call probe_direct
    add rsp, 40
    ret
probe_mutate ENDP
END
'''
HEADER = r'''
#include "combined_image.hpp"
#include <cstdio>
#include <stdexcept>
using urm::U;
using urm::MemoryState;
using GuestFunction = void (*)(MemoryState&);
static void call_local(MemoryState& s, GuestFunction target, U ret_rva) {
    const U sp = s.read(4,64);
    if (sp < 8 || (sp & 15) != 0) throw std::runtime_error("bad CALL stack alignment");
    s.write(4,64,0,sp-8);
    s.store(sp-8,64,s.image_address(ret_rva));
    target(s);
    if (s.read(4,64) != sp-8 || s.load(sp-8,64) != s.image_address(ret_rva))
        throw std::runtime_error("bad RET stack");
    s.write(4,64,0,sp);
}
'''

def build(commands):
    batch = WORK/'build_stage.cmd'
    lines = ['@echo off', f'call "{mem.find_vcvars()}" >nul', 'if errorlevel 1 exit /b 1']
    for cmd in commands:
        lines.extend([cmd,'if errorlevel 1 exit /b 1'])
    batch.write_text('\n'.join(lines)+'\n',encoding='utf-8')
    subprocess.run(['cmd.exe','/d','/c',str(batch)],cwd=WORK,check=True)

def emit(dll):
    # Use the already validated section mapper; this stage generates its own function bodies.
    previous = mem.NAMES
    try:
        mem.NAMES = ()
        info = mem.emit(dll, WORK/'combined_image.hpp')
    finally:
        mem.NAMES = previous
    with t.pefile.PE(str(dll)) as pe:
        names = {s.name.decode('ascii'):s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name and not s.forwarder}
        allowed = {names[n] for n in EXPORTS}
        callee = names['probe_callee']
        unwinds = {f.struct.BeginAddress:f.struct.EndAddress for f in getattr(pe,'DIRECTORY_ENTRY_EXCEPTION',())}
        bounds = sorted(set(names.values()) | set(unwinds))
        parts = [HEADER]
        for rva in sorted(allowed):
            parts.append(f'static void fn_{rva:x}(MemoryState& s);')
        # Only the fixture callee can be reached through an indirect call; never cast guest pointers to host pointers.
        parts.extend(['static GuestFunction resolve_indirect(MemoryState& s,U address) {',
                      f'if(address == s.image_address({t.literal(callee)})) return fn_{callee:x};',
                      'throw std::runtime_error("unknown indirect target");','}'])
        calls = {'direct':0,'indirect_mem':0,'indirect_reg':0}
        bodies = {}
        old_lift = t.lift
        def lift(ins):
            if ins.mnemonic == 'ret' and not ins.operands:
                return 'return;'
            if ins.mnemonic == 'call':
                if len(ins.operands)!=1: raise t.Unsupported('CALL operands')
                op=ins.operands[0]; ret=t.literal(ins.address+ins.size)
                if op.type==X86_OP_IMM:
                    dest=t.jump_target(ins)
                    if dest not in allowed: raise t.Unsupported('unknown direct target')
                    # Fixture has a deliberately acyclic, known call graph.
                    if dest not in (callee,names['probe_direct']): raise t.Unsupported('unexpected fixture call edge')
                    calls['direct']+=1
                    return f'call_local(s,fn_{dest:x},{ret});'
                if op.type not in (X86_OP_REG,X86_OP_MEM) or op.size!=8:
                    raise t.Unsupported('unsupported indirect operand')
                calls['indirect_mem' if op.type==X86_OP_MEM else 'indirect_reg']+=1
                return f'call_local(s,resolve_indirect(s,{t.read(ins,op)}),{ret});'
            return old_lift(ins)
        try:
            with mem.memory_lifter():
                t.lift=lift
                for name in EXPORTS:
                    start=names[name]; sec=pe.get_section_by_rva(start)
                    if sec is None or not sec.Characteristics&0x20000000: raise t.Unsupported('non-executable export')
                    end=min([sec.VirtualAddress+sec.SizeOfRawData,start+65536,unwinds.get(start,start+65536)]+[x for x in bounds if x>start])
                    bodies[name]=t.translate_function(pe,start,end)
        finally:
            t.lift=old_lift
        if not all(calls.values()): raise RuntimeError(f'fixture missing CALL form: {calls}')
        for name,body in bodies.items():
            parts.append(f'static void fn_{names[name]:x}(MemoryState& s) {{')
            for ins in body:
                parts.extend([f'i_{ins.offset:x}: {{ // {ins.comment}',ins.cpp,'}'])
            parts.append('}')
        for name in NAMES:
            parts.extend([f'static U {name}(urm::ImageMemory& m,U a,U b,U c,U d) {{',
                          'MemoryState s(m,a,b,c,d); const U sp=s.read(4,64);',
                          f'fn_{names[name]:x}(s);',
                          'if(s.read(4,64)!=sp) throw std::runtime_error("unbalanced root stack");',
                          'return s.read(0,64);','}'])
        info['call_sites']=calls
        info['functions']={n:{'rva':hex(names[n]),'instructions':len(b)} for n,b in bodies.items()}
        return parts,info

def oracle(dll):
    native=C.CDLL(str(dll))
    funcs={}
    for n in NAMES:
        f=getattr(native,n); f.argtypes=[C.c_uint64]*4; f.restype=C.c_uint64; funcs[n]=f
    mask=(1<<64)-1; g=0x1122334455667788
    vals=(0,1,0xffffffff,0x100000000,0x8000000000000000,mask,0x123456789abcdef0)
    cases=[]
    for i,v in enumerate(vals):
        for n in NAMES:
            a,b,c,d=v,vals[(i+1)%len(vals)],0 if i%2==0 else v,vals[-1-i]
            if n=='probe_mutate': g=d
            expected=(((g+a)&mask)^b)+c & mask
            actual=funcs[n](a,b,c,d)
            if actual!=expected: raise RuntimeError(f'fixture oracle mismatch {n}: {actual:#x} != {expected:#x}')
            cases.append((n,(a,b,c,d),actual))
    return cases

def main():
    if os.name!='nt' or C.sizeof(C.c_void_p)!=8: raise RuntimeError('Windows x64 required')
    WORK.mkdir(parents=True,exist_ok=True)
    dll=WORK/'combined.dll'
    (WORK/'combined.asm').write_text(ASM,encoding='ascii')
    (WORK/'combined.def').write_text('LIBRARY combined\nEXPORTS\n'+'\n'.join(EXPORTS)+'\n',encoding='ascii')
    build(['ml64 /nologo /c /Focombined.obj combined.asm',
           'link /nologo /DLL /NOENTRY /NODEFAULTLIB /MACHINE:X64 /DYNAMICBASE /FIXED:NO /INCREMENTAL:NO /OPT:NOICF /OUT:combined.dll /DEF:combined.def combined.obj'])
    parts,info=emit(dll); cases=oracle(dll)
    parts.extend(['int main(){ try { unsigned total=0;',
                  f'for(U base: {{{int(info["preferred_base"],16):#x}ULL,0x10000000000ULL,0x20000000000ULL}}) {{',
                  'auto m=make_image(base);'])
    for n,args,e in cases:
        params=','.join(t.literal(x) for x in args)
        parts.append(f'if({n}(m,{params})!={t.literal(e)}) {{std::printf("FAIL {n} vector %u\\n",total);return 1;}} ++total;')
    parts.extend(['MemoryState s(m,0,0,0,0); bool rejected=false;',
                  'try { resolve_indirect(s,0); } catch(const std::runtime_error&) { rejected=true; }',
                  'if(!rejected) return 3;', '}',
                  'std::printf("PASS: %u combined vectors; 3 indirect target rejection checks\\n",total);return 0;',
                  '} catch(const std::exception& e){std::fprintf(stderr,"FAIL: %s\\n",e.what());return 2;} }'])
    (WORK/'runner.cpp').write_text('\n'.join(parts)+'\n',encoding='utf-8')
    build([f'cl /nologo /std:c++17 /EHsc /O2 /I"{ROOT / "tools"}" runner.cpp /Fecombined_host.exe',r'.\combined_host.exe'])
    info.update(host_validation='PASS',android_validation='PENDING',differential_vectors=len(cases)*3,indirect_rejection_checks=3,game_functions_tested=0)
    (WORK/'report.json').write_text(json.dumps(info,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(info,indent=2));print('Report:',WORK/'report.json')

if __name__=='__main__': main()
