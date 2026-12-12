"""Bounded object-field probe for real PE integer leaf bodies. No DLL load or game startup.
RCX points to a private synthetic 256-byte buffer; only proven constant-offset access.
No calls, branches, external pointers, globals, or authentication changes.
"""
from pathlib import Path
from collections import Counter
import argparse, bisect, ctypes as C, hashlib, json, os, platform, random, subprocess
import translate_x64 as t
import urm_game_leaf_probe as leaf
from urm_memory_probe import memory_lifter, find_vcvars
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
ROOT=Path(__file__).resolve().parents[1]
WORK=ROOT/'work'/'game-object-probe'
SIZE=256
BASE=0x10000000
MASK=(1<<64)-1
VOL=leaf.VOL-{1}
UNARY={'not','neg','inc','dec'}
BINARY={'add','sub','and','or','xor'}
MOVES={'mov','movabs','movzx','movsx','movsxd'}
class Reject(ValueError): pass

def examine(dec,pe,start,end):
    if end<=start: raise Reject('empty range')
    raw=pe.get_data(start,min(128,end-start)); pos=0; body=[]; defined={2,8,9}; reads=writes=0
    def reg(ins,op):
        if op.type!=X86_OP_REG: raise Reject('expected register')
        s,b,h=t.register(ins,op.reg)
        if s not in VOL or h or b not in (8,16,32,64): raise Reject('pointer or nonvolatile register')
        return s,b
    def mem(ins,op):
        m=op.mem
        if m.segment or not m.base or ins.reg_name(m.base)!='rcx' or m.index: raise Reject('nonconstant object address')
        if op.size not in (1,2,4,8) or not 0<=m.disp<=SIZE-op.size: raise Reject('object access outside buffer')
    def source(ins,op,allow_mem):
        nonlocal reads
        if op.type==X86_OP_REG:
            s,b=reg(ins,op)
            if s not in defined: raise Reject('undefined source')
        elif op.type==X86_OP_MEM and allow_mem:
            mem(ins,op); reads+=1
        elif op.type!=X86_OP_IMM: raise Reject('unsupported source')
    for ins in dec.disasm(raw,start):
        if ins.address!=start+pos or len(body)>=24 or any(ins.prefix): raise Reject('decode, prefix or length')
        pos+=ins.size; m=ins.mnemonic; ops=ins.operands
        if m=='ret':
            if ops or bytes(ins.bytes)!=b'\xc3' or 0 not in defined or not(reads or writes): raise Reject('return or no object access')
            body.append(ins); return body,raw[:pos],reads,writes
        if m in MOVES and len(ops)==2:
            dst,src=ops
            if dst.type==X86_OP_MEM:
                if m!='mov' or src.type==X86_OP_MEM: raise Reject('invalid store')
                mem(ins,dst);source(ins,src,False);writes+=1
            else:
                slot,b=reg(ins,dst)
                if b not in (32,64): raise Reject('partial register write')
                source(ins,src,True);defined.add(slot)
        elif m in BINARY|UNARY and len(ops)==(1 if m in UNARY else 2):
            slot,b=reg(ins,ops[0])
            if b not in (32,64): raise Reject('partial arithmetic')
            zero=m=='xor' and ops[1].type==X86_OP_REG and ops[0].reg==ops[1].reg
            if not zero:
                if slot not in defined: raise Reject('undefined destination')
                if len(ops)==2: source(ins,ops[1],True)
            defined.add(slot)
        else: raise Reject('opcode:'+m)
        # Fail if legacy lifter cannot emit this exact accepted operand form.
        with memory_lifter(): t.lift(ins)
        body.append(ins)
    raise Reject('no bounded return')

def cases(n):
    rng=random.Random(20261205)
    out=[]
    for j in range(n):
        data=(bytes(SIZE) if j==0 else bytes([255])*SIZE if j==1 else bytes(range(SIZE)) if j==2 else rng.randbytes(SIZE))
        args=(0,0,0) if j==0 else (MASK,MASK,MASK) if j==1 else (1,2,3) if j==2 else tuple(rng.getrandbits(64) for _ in range(3))
        out.append((data,args))
    return out

def oracle(raw,vec):
    # Private buffers stay alive during native calls. The decoder has proved all
    # memory accesses use the unchanged RCX with in-bounds constant offsets.
    buffers=[(C.c_ubyte*SIZE).from_buffer_copy(data) for data,_ in vec]
    args=[(C.addressof(buf),*v[1]) for buf,v in zip(buffers,vec)]
    expected=leaf.original(raw,args)
    return [(e,bytes(b)) for e,b in zip(expected,buffers)]

def emit_fn(j,body):
    lines=[f'urm::U obj_{j}(urm::ImageMemory& m,urm::U b,urm::U c,urm::U d) {{',f'urm::MemoryState s(m,{t.literal(BASE)},b,c,d);']
    with memory_lifter():
        lines.extend(t.lift(ins) for ins in body)
    return lines+['}']

def emit_runner(path,selected,vec,expected):
    cpp=['#include "urm_memory.hpp"','#include <cstdio>','#include <array>','#include <exception>']
    cpp += [f'static constexpr std::array<std::array<unsigned char,{SIZE}>,{len(vec)}> initial = {{{{']
    cpp += ['{{'+','.join(str(x) for x in data)+'}},' for data,_ in vec]; cpp+=['}};']
    for j,(_,_,body,_,_,_) in enumerate(selected): cpp+=emit_fn(j,body)
    cpp+=['int main(){try {unsigned total=0;']
    for j,answers in enumerate(expected):
        for k,((data,args),(value,after)) in enumerate(zip(vec,answers)):
            cpp += ['{',f'urm::ImageMemory m({BASE},{BASE},{SIZE}); m.map(0,{SIZE},true,{{}});',f'auto want=initial[{k}]; std::copy(want.begin(),want.end(),m.bytes.begin());']
            for offset,(old,new) in enumerate(zip(data,after)):
                if old!=new: cpp.append(f'want[{offset}]={new};')
            cpp += [f'auto got=obj_{j}(m,{",".join(t.literal(x) for x in args)});',f'if(got!={t.literal(value)} || !std::equal(want.begin(),want.end(),m.bytes.begin())) {{ std::printf("FAIL: function {j} vector {k}\\n");return 1; }} ++total;','}']
    w=sum(bool(x[5]) for x in selected)
    cpp += [f'std::printf("PASS: %u object differential vectors; {len(selected)} real PE functions; {w} with stores\\n",total);return 0;', '} catch(const std::exception& e) {std::fprintf(stderr,"FAIL: %s\\n",e.what());return 2;}}']
    path.write_text('\n'.join(cpp)+'\n',encoding='utf-8')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--limit',type=int,default=96);p.add_argument('--scan',type=int,default=0);p.add_argument('--vectors',type=int,default=16);a=p.parse_args()
    if not 1<=a.limit<=256 or a.scan<0 or not 3<=a.vectors<=64: p.error('invalid limits')
    if os.name!='nt' or C.sizeof(C.c_void_p)!=8 or platform.machine().lower() not in ('amd64','x86_64'): raise RuntimeError('Windows x64 Python required')
    WORK.mkdir(parents=True,exist_ok=True)
    inv=json.loads(leaf.INV.read_text(encoding='utf-8-sig'))
    with leaf.DLL.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
    if digest!=inv.get('source',{}).get('sha256',{}).get('GameAssembly.dll'): raise RuntimeError('GameAssembly hash differs from inventory')
    dec=t.Cs(t.CS_ARCH_X86,t.CS_MODE_64);dec.detail=True
    selected=[]; seen=set(); rejected=Counter(); eligible=Counter(); checked=0
    with t.pefile.PE(str(leaf.DLL)) as pe:
        if pe.FILE_HEADER.Machine!=0x8664: raise RuntimeError('expected PE AMD64')
        entries,bounds,unwind=leaf.collect(pe,inv)
        for rva,info in sorted(entries.items(),key=lambda x:(x[1]['module']!='Assembly-CSharp.dll',x[0])):
            if a.scan and checked>=a.scan:break
            if not leaf.executable(pe,rva):continue
            checked+=1; sec=pe.get_section_by_rva(rva); i=bisect.bisect_right(bounds,rva)
            end=min(sec.VirtualAddress+sec.SizeOfRawData,unwind.get(rva,rva+128),bounds[i] if i<len(bounds) else rva+128,rva+128)
            try: body,raw,reads,writes=examine(dec,pe,rva,end)
            except (Reject,t.Unsupported,ValueError,KeyError) as e: rejected[str(e)]+=1;continue
            eligible['with_stores' if writes else 'read_only']+=1
            if raw in seen:continue
            seen.add(raw);selected.append((rva,info,body,raw,reads,writes))
    # Prefer a mix of reads and stores; reserve half for stores if available.
    wr=[s for s in selected if s[5]];rd=[s for s in selected if not s[5]]
    chosen=wr[:a.limit//2]+rd[:a.limit-len(wr[:a.limit//2])]
    if len(chosen)<a.limit:
        used={s[0] for s in chosen};chosen += [s for s in selected if s[0] not in used][:a.limit-len(chosen)]
    summary={'gameassembly_sha256':digest,'candidates_checked':checked,'eligible':dict(eligible),'unique_bodies':len(selected),'rejections':dict(rejected.most_common()),'host_validation':'PENDING','android_validation':'PENDING','limitations':'Synthetic RCX object buffer only, bounded integer leaf bodies; no actual managed objects or runtime.'}
    (WORK/'report.json').write_text(json.dumps(summary,indent=2)+'\n',encoding='utf-8')
    if not chosen: print('No eligible object bodies; no native execution attempted.');return
    vec=cases(a.vectors);expected=[];results=[]
    for j,(rva,info,body,raw,reads,writes) in enumerate(chosen):
        if j<8 or j%16==0: print(f'Selected {rva:#x} {info["module"]} reads={reads} stores={writes}',flush=True)
        expected.append(oracle(raw,vec));results.append(dict(info,rva=hex(rva),reads=reads,stores=writes,instructions=[f'{i.mnemonic} {i.op_str}' for i in body]))
    emit_runner(WORK/'runner.cpp',chosen,vec,expected)
    batch=WORK/'build_host.cmd';batch.write_text(f'@echo off\ncall "{find_vcvars()}" >nul\nif errorlevel 1 exit /b 1\ncl /nologo /std:c++17 /EHsc /O2 /I"{ROOT / "tools"}" runner.cpp /Fegame_object_host.exe\nif errorlevel 1 exit /b 1\n.\\game_object_host.exe\nexit /b %errorlevel%\n',encoding='utf-8')
    subprocess.run(['cmd.exe','/d','/c',str(batch)],cwd=WORK,check=True)
    summary.update(host_validation='PASS',real_functions_tested=len(chosen),functions_with_stores=sum(bool(s[5]) for s in chosen),differential_vectors=len(chosen)*len(vec),functions=results)
    (WORK/'report.json').write_text(json.dumps(summary,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:v for k,v in summary.items() if k not in ('functions','rejections')},indent=2));print('Report:',WORK/'report.json')
if __name__=='__main__':main()
