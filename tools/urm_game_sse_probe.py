"""Read-only SSE leaf scan of the copied PE. Strict register-only scalar ABI probe.
No game DLL loading, memory operands, branches, calls, service or licensing changes.
"""
from pathlib import Path
from collections import Counter
import argparse, bisect, ctypes as C, hashlib, json, math, os, platform, random, struct, subprocess
import translate_x64 as t
import urm_game_leaf_probe as leaf
from urm_memory_probe import find_vcvars
from capstone.x86_const import X86_OP_REG
ROOT=Path(__file__).resolve().parents[1]
WORK=ROOT/'work'/'game-sse-probe'
OPCODES={'mov':0x10,'add':0x58,'sub':0x5c,'mul':0x59,'div':0x5e}
class Reject(ValueError): pass

def examine(dec,pe,start,end):
    if end<=start: raise Reject('empty range')
    raw=pe.get_data(start,min(128,end-start)); pos=0; body=[]; mode=None
    defined={0,1,2,3}
    for ins in dec.disasm(raw,start):
        if ins.address!=start+pos or len(body)>=24: raise Reject('decode/size limit')
        enc=bytes(ins.bytes); pos+=len(enc); m=ins.mnemonic
        if enc==b'\xc3' and m=='ret' and not ins.operands:
            if not body or 0 not in defined: raise Reject('no scalar work/return')
            return mode,body,raw[:pos]
        if m[-2:] not in ('ss','sd') or m[:-2] not in OPCODES: raise Reject('opcode:'+m)
        suffix=m[-2:]; op=m[:-2]
        if mode is not None and suffix!=mode: raise Reject('mixed scalar widths')
        mode=suffix
        # Explicit encoding verification: legacy scalar SSE register-register only.
        prefix=0xf3 if mode=='ss' else 0xf2
        if len(enc) not in (4,5) or enc[0]!=prefix: raise Reject('unsupported encoding')
        rex=enc[1] if len(enc)==5 else 0
        if len(enc)==5 and not 0x40<=rex<=0x4f: raise Reject('unsupported REX')
        i=2 if rex else 1
        if enc[i]!=0x0f or enc[i+1] not in ({0x10,0x11} if op=='mov' else {OPCODES[op]}) or enc[i+2]&0xc0!=0xc0: raise Reject('not register-register SSE')
        if len(ins.operands)!=2 or any(x.type!=X86_OP_REG for x in ins.operands): raise Reject('memory/other operand')
        names=[ins.reg_name(x.reg) for x in ins.operands]
        if any(n not in [f'xmm{j}' for j in range(6)] for n in names): raise Reject('nonvolatile/unsupported register')
        d,s=map(lambda n:int(n[3:]),names)
        # Cross-check decoder against actual ModRM/REX fields.
        modrm=enc[i+2]; reg=((modrm>>3)&7)+(8 if rex&4 else 0); rm=(modrm&7)+(8 if rex&1 else 0)
        if (d,s)!=((rm,reg) if enc[i+1]==0x11 else (reg,rm)): raise Reject('encoding/operand mismatch')
        if s not in defined or (op!='mov' and d not in defined): raise Reject('undefined scalar input')
        defined.add(d); body.append((op,d,s))
    raise Reject('no RET')

def quant(x,mode):
    try: v=struct.unpack('<f' if mode=='ss' else '<d',struct.pack('<f' if mode=='ss' else '<d',x))[0]
    except (OverflowError,struct.error): raise Reject('overflow in vector')
    if not math.isfinite(v) or (v!=0 and abs(v)<(2**-126 if mode=='ss' else 2**-1022)): raise Reject('nonfinite/subnormal vector')
    return v

def evaluate(body,args,mode):
    regs=list(args)+[None,None]
    for op,d,s in body:
        a,b=regs[d],regs[s]
        if op=='mov': v=b
        elif op=='add': v=a+b
        elif op=='sub': v=a-b
        elif op=='mul': v=a*b
        else:
            if b==0: raise Reject('zero divisor in vector')
            v=a/b
        q=quant(v,mode)
        if q==0 and ((op=='mul' and a!=0 and b!=0) or (op=='div' and a!=0)): raise Reject('underflow in vector')
        regs[d]=q
    return regs[0]

def bits(v,mode): return int.from_bytes(struct.pack('<f' if mode=='ss' else '<d',v),'little')

def original(raw,vectors,mode):
    # Only strictly verified scalar XMM register operations + RET reach here.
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
        typ=C.c_float if mode=='ss' else C.c_double
        f=C.CFUNCTYPE(typ,typ,typ,typ,typ)(addr)
        return [bits(f(*v),mode) for v in vectors]
    finally: k.VirtualFree(addr,0,0x8000)

def cases(body,mode):
    rng=random.Random(2147)
    inputs=[(1.,2.,3.,4.),(-1.,2.,-3.,4.),(0.,-0.,2.,-2.),(-0.,0.,-2.,2.),(1.,1.,1.,1.),(16777216.,1.,-1.,2.)]
    inputs.extend(tuple(rng.randint(-1024,1024)/16 for _ in range(4)) for _ in range(96))
    out=[]
    for v in inputs:
        v=tuple(quant(x,mode) for x in v)
        try: evaluate(body,v,mode)
        except Reject: continue
        out.append(v)
        if len(out)==32: break
    return out

def emit_fn(j,body,mode):
    typ='float' if mode=='ss' else 'double'
    lines=[f'{typ} fn_{j}({typ} a,{typ} b,{typ} c,{typ} d) {{',f'  {typ} x[6]={{a,b,c,d,0,0}};']
    for op,d,s in body:
        if op=='mov': lines.append(f'  x[{d}]=x[{s}];')
        else: lines.append(f'  x[{d}]=x[{d}]{ {"add":"+","sub":"-","mul":"*","div":"/"}[op]}x[{s}];')
    return lines+['  return x[0];','}']

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--limit',type=int,default=128); p.add_argument('--scan',type=int,default=0); args=p.parse_args()
    if not 1<=args.limit<=512 or args.scan<0:p.error('invalid limits')
    if os.name!='nt' or C.sizeof(C.c_void_p)!=8 or platform.machine().lower() not in ('amd64','x86_64'): raise RuntimeError('Windows x64 required')
    WORK.mkdir(parents=True,exist_ok=True)
    for name in ('runner.cpp','game_sse_host.exe','game_sse_arm64','report.json'):
        (WORK/name).unlink(missing_ok=True)
    inv=json.loads(leaf.INV.read_text(encoding='utf-8-sig'))
    with leaf.DLL.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
    if digest!=inv.get('source',{}).get('sha256',{}).get('GameAssembly.dll'): raise RuntimeError('hash mismatch; regenerate read-only inventory')
    dec=t.Cs(t.CS_ARCH_X86,t.CS_MODE_64);dec.detail=True
    checked=0; rejects=Counter(); eligible=Counter(); selected=[]; seen=set()
    with t.pefile.PE(str(leaf.DLL)) as pe:
        if pe.FILE_HEADER.Machine!=0x8664:raise RuntimeError('not AMD64 PE')
        entries,bounds,unwind=leaf.collect(pe,inv)
        for start,info in sorted(entries.items(),key=lambda kv:(kv[1]['module']!='Assembly-CSharp.dll',kv[0])):
            if args.scan and checked>=args.scan:break
            if not leaf.executable(pe,start):continue
            sec=pe.get_section_by_rva(start); i=bisect.bisect_right(bounds,start)
            end=min(sec.VirtualAddress+sec.SizeOfRawData,unwind.get(start,start+128),bounds[i] if i<len(bounds) else start+128,start+128)
            checked+=1
            try:mode,body,raw=examine(dec,pe,start,end)
            except Reject as e:rejects[str(e)]+=1;continue
            if raw in seen:continue
            seen.add(raw);eligible[mode]+=1
            if len(selected)>=args.limit:continue
            v=cases(body,mode)
            if len(v)<8:rejects['insufficient safe FP vectors']+=1;continue
            selected.append((start,info,mode,body,raw,v))
    summary={'gameassembly_sha256':digest,'candidates_checked':checked,'eligible_unique_scalar_bodies':dict(eligible),'first_rejections':dict(rejects.most_common(30)),'host_validation':'NOT_RUN','android_validation':'PENDING','real_functions_tested':0,'differential_vectors':0,'limitations':'Homogeneous synthetic scalar argument ABI, legacy SSE register-only; no memory, calls, branches, managed signatures, MXCSR, NaN/subnormal or game startup. Python prefilter is not the native reference.'}
    if not selected:
        summary['android_validation']='NOT_RUN';(WORK/'report.json').write_text(json.dumps(summary,indent=2)+'\n',encoding='utf-8');print(json.dumps(summary,indent=2));print('NO ELIGIBLE FUNCTIONS FOR EXECUTION; report only.');return
    cpp=['#include <cstdint>','#include <cstdio>','#include <cstring>','#include <limits>','static_assert(sizeof(float)==4 && sizeof(double)==8 && std::numeric_limits<float>::is_iec559 && std::numeric_limits<double>::is_iec559);','template<class T,class U> T cast_bits(U v){ static_assert(sizeof(T)==sizeof(U)); T r; std::memcpy(&r,&v,sizeof(r)); return r; }']
    checks=[]; details=[]
    for j,(start,info,mode,body,raw,vectors) in enumerate(selected):
        expected=original(raw,vectors,mode); cpp+=emit_fn(j,body,mode)
        typ='float' if mode=='ss' else 'double'; uint='std::uint32_t' if mode=='ss' else 'std::uint64_t'
        for i,(v,e) in enumerate(zip(vectors,expected)):
            av=','.join(f'cast_bits<{typ}>({uint}{{{bits(a,mode):#x}ULL}})' for a in v)
            checks.append(f'if(cast_bits<{uint}>(fn_{j}({av}))!={uint}{{{e:#x}ULL}}){{ std::printf("FAIL function {j} vector {i}\\n");return 1;}} ++total;')
        details.append(dict(info,rva=hex(start),mode=mode,operations=body,bytes=raw.hex(),vectors=len(vectors)))
        print(f'Selected {start:#x} {info["module"]} {mode}, {len(body)} operations, {len(vectors)} vectors',flush=True)
    cpp+=['int main(){ unsigned total=0;']+checks+[f'std::printf("PASS: %u SSE real differential vectors; {len(selected)} real PE scalar functions\\n",total);return 0;}}']
    (WORK/'runner.cpp').write_text('\n'.join(cpp)+'\n',encoding='utf-8')
    bat=WORK/'build_host.cmd';bat.write_text(f'@echo off\ncall "{find_vcvars()}" >nul\nif errorlevel 1 exit /b 1\ncl /nologo /std:c++17 /EHsc /O2 /fp:strict runner.cpp /Fegame_sse_host.exe\nif errorlevel 1 exit /b 1\n.\\game_sse_host.exe\nexit /b %errorlevel%\n',encoding='utf-8')
    subprocess.run(['cmd.exe','/d','/c',str(bat)],cwd=WORK,check=True)
    summary.update(host_validation='PASS',real_functions_tested=len(selected),differential_vectors=len(checks),functions=details)
    (WORK/'report.json').write_text(json.dumps(summary,indent=2)+'\n',encoding='utf-8');print(json.dumps({k:v for k,v in summary.items() if k!='functions'},indent=2));print('Report:',WORK/'report.json')
if __name__=='__main__':main()
