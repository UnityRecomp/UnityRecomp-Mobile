"""Batch differential probe for bounded, register-only real PE functions with forward CFGs.
No DLL loading, external calls, memory operands, backward jumps or service modifications.
"""
from pathlib import Path
from collections import Counter
import argparse, bisect, ctypes, hashlib, heapq, json, os, platform, random, subprocess
import translate_x64 as t
import urm_game_leaf_probe as leaf
from urm_memory_probe import find_vcvars
from capstone.x86_const import X86_OP_REG, X86_OP_IMM
ROOT=Path(__file__).resolve().parents[1]
WORK=ROOT/'work'/'game-batch-probe'
OPS=leaf.OPS|{'cmp','test'}
UNARY={'not','neg','inc','dec'}
MASK=(1<<64)-1

class Reject(ValueError): pass

def examine(decoder,pe,start,end):
    """Prove no memory/calls, no nonvolatile writes, no undefined reads, all forward edges."""
    if end<=start: raise Reject('empty range')
    end=min(end,start+128)
    raw=pe.get_data(start,end-start)
    end=start+len(raw)
    if not raw: raise Reject('empty code')
    todo=[start]; states={start:(frozenset((1,2,8,9)),False,False)}
    occupied={}; body={}; branches=0; returns=0
    def propagate(target,pc,state):
        if not pc<target<end: raise Reject('backward or external edge')
        if target in occupied and occupied[target]!=target: raise Reject('overlapping instruction')
        if target in states:
            old=states[target]
            states[target]=(old[0]&state[0],old[1] and state[1],old[2] and state[2])
        else:
            states[target]=state; heapq.heappush(todo,target)
    def reg(ins,op):
        if op.type!=X86_OP_REG: raise Reject('memory or non-register operand')
        slot,width,shift=t.register(ins,op.reg)
        if slot not in leaf.VOL or width not in (32,64) or shift: raise Reject('register/width outside subset')
        return slot
    while todo:
        pc=heapq.heappop(todo)
        if len(body)>=32: raise Reject('instruction limit')
        if pc in occupied: raise Reject('overlapping instruction')
        ins=next(decoder.disasm(raw[pc-start:pc-start+15],pc,count=1),None)
        if ins is None or ins.address!=pc or pc+ins.size>end: raise Reject('decode failure')
        if any(ins.prefix): raise Reject('legacy prefix')
        for off in range(pc,pc+ins.size):
            if off in occupied or (off!=pc and off in states): raise Reject('overlapping instruction')
            occupied[off]=pc
        d,flags,carry=states[pc]; d=set(d)
        m=ins.mnemonic; ops=ins.operands; nxt=pc+ins.size
        if m=='ret':
            if ops or bytes(ins.bytes)!=b'\xc3' or 0 not in d: raise Reject('RET or undefined RAX')
            returns+=1; edges=()
        elif m=='jmp' or (m.startswith('j') and m[1:] in t.CONDITIONS):
            if len(ops)!=1 or ops[0].type!=X86_OP_IMM: raise Reject('indirect jump')
            target=ops[0].imm
            if m=='jmp': edges=(target,)
            else:
                cond=t.CONDITIONS[m[1:]]
                if not flags or ('s.cf' in cond and not carry): raise Reject('undefined branch flags')
                branches+=1; edges=(nxt,target)
        elif m in OPS:
            if len(ops)!=(1 if m in UNARY else 2): raise Reject('operand count')
            dst=reg(ins,ops[0]); zero=False
            if len(ops)==2:
                src=ops[1]
                if src.type==X86_OP_REG:
                    slot=reg(ins,src)
                    zero=m=='xor' and ops[0].reg==src.reg
                    if slot not in d and not zero: raise Reject('undefined source register')
                elif src.type!=X86_OP_IMM: raise Reject('memory operand')
            if m not in ('mov','movabs') and not zero and dst not in d: raise Reject('undefined destination register')
            if m not in ('cmp','test'): d.add(dst)
            if m in ('add','sub','cmp','and','or','xor','test','neg'): flags=carry=True
            elif m in ('inc','dec'): flags=True
            edges=(nxt,)
        else: raise Reject('opcode:'+m)
        cpp=t.lift(ins) # Exact already tested instruction semantics; no fallback stubs.
        body[pc]=(ins,cpp,edges)
        for dest in edges: propagate(dest,pc,(frozenset(d),flags,carry))
    if not returns: raise Reject('no return')
    return [body[k] for k in sorted(body)],raw[:max(occupied)-start+1],branches

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--limit',type=int,default=64,help='maximum distinct bodies to execute, 2..512')
    p.add_argument('--scan',type=int,default=30000,help='candidate scan cap, 0 scans all eligible method entries')
    p.add_argument('--random',type=int,default=24,help='additional deterministic vectors per function, 0..256')
    args=p.parse_args()
    if not 2<=args.limit<=512 or args.scan<0 or not 0<=args.random<=256: p.error('invalid limits')
    if os.name!='nt' or ctypes.sizeof(ctypes.c_void_p)!=8 or platform.machine().lower() not in ('amd64','x86_64'):
        raise RuntimeError('Windows x64 Python required')
    WORK.mkdir(parents=True,exist_ok=True)
    report=json.loads(leaf.INV.read_text(encoding='utf-8-sig'))
    with leaf.DLL.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
    if digest!=report.get('source',{}).get('sha256',{}).get('GameAssembly.dll'):
        raise RuntimeError('GameAssembly hash does not match inventory; regenerate read-only inventory first')
    dec=t.Cs(t.CS_ARCH_X86,t.CS_MODE_64);dec.detail=True
    reject=Counter(); eligible=Counter(); checked=0; seen=set(); selected={True:[],False:[]}
    quotas={True:args.limit//2,False:args.limit-args.limit//2}
    with t.pefile.PE(str(leaf.DLL)) as pe:
        if pe.FILE_HEADER.Machine!=0x8664: raise RuntimeError('not PE AMD64')
        entries,bounds,unwind=leaf.collect(pe,report)
        # Prefer game-code module for sampling, not for determining eligibility.
        ordered=sorted(entries.items(),key=lambda item:(item[1]['module']!='Assembly-CSharp.dll',item[0]))
        for rva,info in ordered:
            if args.scan and checked>=args.scan: break
            if not leaf.executable(pe,rva): continue
            checked+=1
            sec=pe.get_section_by_rva(rva); idx=bisect.bisect_right(bounds,rva)
            end=min(sec.VirtualAddress+sec.SizeOfRawData,unwind.get(rva,rva+128),bounds[idx] if idx<len(bounds) else rva+128,rva+128)
            try: body,raw,nbranch=examine(dec,pe,rva,end)
            except (Reject,t.Unsupported,KeyError,ValueError) as e:
                reject[str(e)]+=1; continue
            kind=bool(nbranch);eligible['conditional' if kind else 'straight_or_unconditional']+=1
            if raw in seen or len(selected[kind])>=quotas[kind]: continue
            seen.add(raw);selected[kind].append((rva,info,body,raw,nbranch))
            if len(selected[kind])<=3 or len(selected[kind])%8==0:
                print(f'Selected {rva:#x} {info["module"]} ({len(body)} instructions, {nbranch} conditional branches)',flush=True)
    chosen=selected[True]+selected[False]
    if not chosen: raise RuntimeError('no eligible bounded bodies; no native code executed')
    vectors=[(0,0,0,0),(1,2,3,4),(MASK,0,1,2),(0x80000000,0xffffffff,0x100000000,0x8000000000000000),(0x123456789abcdef0,0xfedcba9876543210,7,13),(MASK,MASK,MASK,MASK),(0x100000001,0x200000003,0x300000005,0x400000007),(0x7fffffffffffffff,1,0,0)]
    rng=random.Random(20261205)
    vectors += [tuple(rng.getrandbits(64) for _ in range(4)) for _ in range(args.random)]
    cpp=['#include "x64_state.hpp"','#include <cstdio>']; checks=[]; results=[]
    for j,(rva,info,body,raw,nbranch) in enumerate(chosen):
        expected=leaf.original(raw,vectors)
        cpp.extend([f'urm::U batch_{j}(urm::U a,urm::U b,urm::U c,urm::U d) {{','urm::X64 s(a,b,c,d);'])
        for ins,code,edges in body:
            cpp.extend([f'i_{ins.address:x}: {{ // {ins.mnemonic} {ins.op_str}',code,'}'])
        cpp.append('}')
        for v,e in zip(vectors,expected):
            params=','.join(t.literal(x) for x in v)
            checks.append(f'if(batch_{j}({params})!={t.literal(e)}) {{std::printf("FAIL: batch {j} vector %u\\n",total);return 1;}} ++total;')
        results.append(dict(info,rva=hex(rva),conditional_branches=nbranch,raw_bytes=raw.hex(),instructions=[f'{i.address:#x}: {i.mnemonic} {i.op_str}' for i,_,_ in body],vectors=len(vectors)))
    cpp+=['int main(){unsigned total=0;']+checks+[f'std::printf("PASS: %u differential vectors; {len(chosen)} real PE functions; {len(selected[True])} with conditional branches\\n",total);return 0;','}']
    (WORK/'runner.cpp').write_text('\n'.join(cpp)+'\n',encoding='utf-8')
    batch=WORK/'build_host.cmd';batch.write_text(f'@echo off\ncall "{find_vcvars()}" >nul\nif errorlevel 1 exit /b 1\ncl /nologo /std:c++17 /EHsc /O2 /I"{ROOT / "tools"}" runner.cpp /Febatch_host.exe\nif errorlevel 1 exit /b 1\n.\\batch_host.exe\nexit /b %errorlevel%\n',encoding='utf-8')
    subprocess.run(['cmd.exe','/d','/c',str(batch)],cwd=WORK,check=True)
    out={'gameassembly_sha256':digest,'candidates_checked':checked,'method_entries_after_module_filter':len(entries),'eligible_bodies_in_scan':dict(eligible),'rejections':dict(reject.most_common()),'real_functions_tested':len(chosen),'conditional_functions_tested':len(selected[True]),'differential_vectors':len(checks),'host_validation':'PASS','android_validation':'PENDING','limitations':'Bounded register-only integer bodies, forward local CFGs, no managed ABI or game startup; eligibility is not overall translator coverage.','functions':results}
    (WORK/'report.json').write_text(json.dumps(out,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:v for k,v in out.items() if k not in ('functions','rejections')},indent=2)); print('Report:',WORK/'report.json')
if __name__=='__main__': main()
