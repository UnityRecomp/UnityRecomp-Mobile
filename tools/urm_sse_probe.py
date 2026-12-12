"""Translate isolated native SSE fixture PE functions and compare bytes on x64/ARM64."""
from pathlib import Path
import ctypes as C
import json, os, struct, subprocess, random
import translate_x64 as t
from urm_memory_probe import find_vcvars
from capstone.x86_const import X86_OP_REG, X86_OP_MEM
ROOT=Path(__file__).resolve().parents[1]
WORK=ROOT/'work'/'sse-probe'
# RCX points at a 32-byte input; RDX points at a 16-byte output. Both aligned.
PROGS={}
for suffix,n in [('ss',4),('sd',8)]:
    for op in ('add','sub','mul','div'):
        PROGS[f'probe_{op}{suffix}']=['movups xmm0, xmmword ptr [rcx]', 'movups xmm1, xmmword ptr [rcx+16]', f'{op}{suffix} xmm0, xmm1', 'movups xmmword ptr [rdx], xmm0']
        PROGS[f'probe_{op}{suffix}_mem']=['movups xmm0, xmmword ptr [rcx]', f'{op}{suffix} xmm0, {"dword" if n==4 else "qword"} ptr [rcx+16]', 'movups xmmword ptr [rdx], xmm0']
    PROGS[f'probe_mov{suffix}_reg']=['movups xmm0, xmmword ptr [rcx]', 'movups xmm1, xmmword ptr [rcx+16]',f'mov{suffix} xmm0, xmm1','movups xmmword ptr [rdx], xmm0']
    PROGS[f'probe_mov{suffix}_load']=['movups xmm0, xmmword ptr [rcx]',f'mov{suffix} xmm0, {"dword" if n==4 else "qword"} ptr [rcx+16]','movups xmmword ptr [rdx], xmm0']
    PROGS[f'probe_mov{suffix}_store']=['movups xmm0, xmmword ptr [rcx]',f'mov{suffix} {"dword" if n==4 else "qword"} ptr [rdx+8], xmm0']
for op in ('movups','movaps','movdqu','movdqa','movupd','movapd'):
    off=0 if op in ('movaps','movdqa','movapd') else 1
    PROGS['probe_'+op]=[f'{op} xmm0, xmmword ptr [rcx+{off}]',f'{op} xmm1, xmm0',f'{op} xmmword ptr [rdx], xmm1']

def xmm(ins,op):
    if op.type!=X86_OP_REG: raise ValueError('expected XMM')
    name=ins.reg_name(op.reg)
    if name not in [f'xmm{i}' for i in range(6)]: raise ValueError('unsupported XMM '+name)
    return int(name[3:])

def mem(ins,op,base,n,aligned=False):
    m=op.mem
    if op.type!=X86_OP_MEM or m.segment or m.index or ins.reg_name(m.base)!=base or op.size!=n: raise ValueError('unsupported memory shape')
    off=m.disp; cap=32 if base=='rcx' else 16
    if off<0 or off+n>cap or (aligned and off%16): raise ValueError('out of bounds or alignment')
    return off

def lift(ins):
    m=ins.mnemonic; ops=ins.operands
    if m=='ret' and not ops and bytes(ins.bytes)==b'\xc3': return None
    if len(ops)!=2: raise ValueError('unsupported instruction shape '+m)
    d,s=ops
    if m in ('movss','movsd','movups','movaps','movdqu','movdqa','movupd','movapd'):
        n={'movss':4,'movsd':8}.get(m,16); al=m in ('movaps','movdqa','movapd'); a=str(al).lower()
        if d.type==X86_OP_REG and s.type==X86_OP_REG: return f's.move({xmm(ins,d)},{xmm(ins,s)},{n});'
        if d.type==X86_OP_REG and s.type==X86_OP_MEM: return f's.put({xmm(ins,d)},s.load({mem(ins,s,"rcx",n,al)},{n},{a}));'
        if d.type==X86_OP_MEM and s.type==X86_OP_REG: return f's.store({mem(ins,d,"rdx",n,al)},{n},{xmm(ins,s)},{a});'
    if m in [p+q for p in ('add','sub','mul','div') for q in ('ss','sd')]:
        n=4 if m.endswith('ss') else 8; typ='float' if n==4 else 'double'; op={'add':'+','sub':'-','mul':'*','div':'/'}[m[:3]]
        rhs=f's.reg({xmm(ins,s)})' if s.type==X86_OP_REG else f's.load({mem(ins,s,"rcx",n)},{n})'
        return f"s.arithmetic<{typ}>({xmm(ins,d)},{rhs},'{op}');"
    raise ValueError('unsupported opcode '+m)

def translate(dll):
    decoder=t.Cs(t.CS_ARCH_X86,t.CS_MODE_64);decoder.detail=True
    cpp=['#include "urm_sse.hpp"','#include <cstdio>','#include <exception>','using namespace urm_sse;','using Input=std::array<Byte,32>;']
    details={}
    with t.pefile.PE(str(dll)) as pe:
        if pe.FILE_HEADER.Machine!=0x8664: raise ValueError('expected AMD64')
        exports={e.name.decode('ascii'):e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name and not e.forwarder}
        bounds=sorted(exports.values())
        for name in PROGS:
            start=exports[name]; sec=pe.get_section_by_rva(start)
            if not sec or not sec.Characteristics&0x20000000: raise ValueError('non executable export')
            end=min([start+128,sec.VirtualAddress+sec.SizeOfRawData]+[x for x in bounds if x>start])
            cpp.append(f'void {name}(const Input& in,V& out) {{ State s(in,out);')
            lines=[]; pos=start; terminated=False
            for ins in decoder.disasm(pe.get_data(start,end-start),start):
                if ins.address!=pos: raise ValueError('decode gap')
                pos+=ins.size; lines.append(f'{ins.mnemonic} {ins.op_str}'); statement=lift(ins)
                if statement is None: terminated=True;break
                cpp.append(statement)
            if not terminated: raise ValueError('missing RET '+name)
            cpp.append('}');details[name]={'rva':hex(start),'instructions':lines}
    return cpp,details

def vectors(name):
    rng=random.Random(8173)
    cases=[(1.0,2.0),(-3.5,4.0),(0.0,-2.0),(-0.0,2.0),(1.0,1.0),(16777216.0,1.0),(1.0,-1.0),(2.0,3.0)]
    cases += [(rng.randint(-50000,50000)/16, rng.choice([-1,1])*rng.randint(1,50000)/16) for _ in range(24)]
    for a,b in cases:
        data=bytearray(rng.getrandbits(8) for _ in range(32))
        if name.split('_')[1] in ('addss','subss','mulss','divss','addsd','subsd','mulsd','divsd'):
            fmt='<f' if name.split('_')[1].endswith('ss') else '<d'
            struct.pack_into(fmt,data,0,a);struct.pack_into(fmt,data,16,b)
        yield bytes(data),bytes(rng.getrandbits(8) for _ in range(16))

def native(dll,name,data,initial):
    f=getattr(dll,name);f.argtypes=[C.c_void_p,C.c_void_p];f.restype=None
    i=C.create_string_buffer(48);o=C.create_string_buffer(32)
    ip=(C.addressof(i)+15)&~15;op=(C.addressof(o)+15)&~15
    C.memmove(ip,data,32);C.memmove(op,initial,16);f(ip,op)
    return C.string_at(op,16)

def init(data):return '{'+','.join(f'0x{b:02x}' for b in data)+'}'

def main():
    if os.name!='nt' or C.sizeof(C.c_void_p)!=8: raise RuntimeError('Windows x64 required for oracle')
    import platform
    if platform.machine().lower() not in ('amd64','x86_64'): raise RuntimeError('native x64 required')
    WORK.mkdir(parents=True,exist_ok=True)
    asm=['.code'];
    for name,body in PROGS.items(): asm += [name+' PROC',*body,'ret',name+' ENDP']
    (WORK/'sse.asm').write_text('\n'.join(asm+['END'])+'\n',encoding='ascii')
    (WORK/'sse.def').write_text('LIBRARY sse\nEXPORTS\n'+'\n'.join(PROGS)+'\n',encoding='ascii')
    def run(commands):
        p=WORK/'build.cmd'; lines=['@echo off',f'call "{find_vcvars()}" >nul','if errorlevel 1 exit /b 1']
        for cmd in commands: lines += [cmd,'if errorlevel 1 exit /b 1']
        p.write_text('\n'.join(lines)+'\n',encoding='utf-8');subprocess.run(['cmd.exe','/d','/c',str(p)],cwd=WORK,check=True)
    run(['ml64 /nologo /c /Fosse.obj sse.asm','link /nologo /dll /noentry /machine:x64 /incremental:no /opt:noicf /out:sse.dll /def:sse.def sse.obj'])
    dllpath=WORK/'sse.dll';cpp,details=translate(dllpath);dll=C.CDLL(str(dllpath));checks=[]
    for name in PROGS:
        for i,(data,initial) in enumerate(vectors(name)):
            expected=native(dll,name,data,initial)
            checks.append(f'{{ Input in={init(data)}; V out={init(initial)}; {name}(in,out); if(out!=V{init(expected)}){{ std::printf("FAIL {name} vector {i}\\n");return 1; }} ++total; }}')
    cpp+=['int main(){try{unsigned total=0;']+checks+[
      'Input in{}; V out{}; State s(in,out); unsigned rejected=0;',
      'try{s.load(1,16,true);}catch(const std::runtime_error&){++rejected;}',
      'try{s.load(24,16);}catch(const std::runtime_error&){++rejected;}',
      'try{s.store(0,16,0);}catch(const std::runtime_error&){++rejected;}',
      'if(rejected!=3)return 2;',
      f'std::printf("PASS: %u SSE differential vectors; {len(PROGS)} fixture functions; 3 rejection checks\\n",total);return 0;',
      '}catch(const std::exception& e){std::fprintf(stderr,"FAIL: %s\\n",e.what());return 3;}}']
    (WORK/'runner.cpp').write_text('\n'.join(cpp)+'\n',encoding='utf-8')
    run([f'cl /nologo /std:c++17 /EHsc /O2 /fp:strict /I"{ROOT / "tools"}" runner.cpp /Fesse_host.exe',r'.\sse_host.exe'])
    summary={'host_validation':'PASS','android_validation':'PENDING','fixture_functions':len(PROGS),'differential_vectors':len(checks),'rejection_checks':3,'game_functions_tested':0,'limitations':'Legacy SSE scalar finite normal/zero arithmetic under default rounding; bounded aligned fixture buffers, not integrated PE memory or game ABI. No MXCSR exception emulation, NaNs, denormals, packed arithmetic or AVX.','functions':details}
    (WORK/'report.json').write_text(json.dumps(summary,indent=2)+'\n',encoding='utf-8');print(json.dumps({k:v for k,v in summary.items() if k!='functions'},indent=2))
if __name__=='__main__':main()
