"""Resolve string arguments passed to selected imports in an ARM64 ELF (V19.8).

Usage: python -I elf_callargs_v19_8.py <llvm-objdump -d --no-show-raw-insn output> <elf>
Tracks adrp/add pairs per function and prints x0..x2 as C strings at each bl to
an import of interest. Used to show how the Android libsteam_api.so locates the
Steam client (lepton.steamclient.path). Static analysis only.
"""
import re
import sys

TARGETS = ('getenv', 'setenv', '__system_property_get', 'dlopen', 'dlsym', 'fopen', 'open')


def main(dis_path, elf_path):
    data = open(elf_path, 'rb').read()

    def cstr(addr):
        end = data.find(b'\0', addr)
        return data[addr:end].decode('latin1')

    regs, func = {}, ''
    for line in open(dis_path, encoding='utf-8', errors='replace'):
        head = re.match(r'[0-9a-f]+ <(.+)>:', line)
        if head:
            func, regs = head.group(1), {}
            continue
        m = re.match(r'\s*([0-9a-f]+):\s+(\w+)\s+(.*)', line)
        if not m:
            continue
        op, args = m.group(2), m.group(3)
        if op == 'adrp':
            r, v = re.match(r'(\w+),\s*0x([0-9a-f]+)', args).groups()
            regs[r] = int(v, 16)
        elif op == 'add':
            mm = re.match(r'(\w+),\s*(\w+),\s*#(0x[0-9a-f]+|\d+)$', args)
            if mm and mm.group(2) in regs:
                regs[mm.group(1)] = regs[mm.group(2)] + int(mm.group(3), 0)
            elif mm:
                regs.pop(mm.group(1), None)
        elif op == 'bl':
            hit = [t for t in TARGETS if '<' + t + '@' in args]
            if hit:
                shown = [repr(cstr(regs[r])) if r in regs and regs[r] < len(data) else '-'
                         for r in ('x0', 'x1', 'x2')]
                print(m.group(1), func.split('+')[0], hit[0], *shown)


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
