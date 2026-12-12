"""Read UnityFS node metadata and just the blocks needed for serialized headers."""
from bisect import bisect_right
from functools import lru_cache
from itertools import accumulate
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"vendor"))
from unity_data import cstr, decompress, target_offset

def unityfs(path):
    with path.open("rb") as f:
        header = f.read(256)
        sig, p = cstr(header,0)
        if sig != "UnityFS":
            raise ValueError("UnityFS signature missing")
        version, = struct.unpack_from(">I",header,p)
        player,p = cstr(header,p+4)
        editor,p = cstr(header,p)
        total,compressed,expanded,flags = struct.unpack_from(">qIII",header,p)
        p += 20
        if version >= 7:
            p = (p+15) & ~15
        if total != path.stat().st_size or not 0 < compressed <= total-p:
            raise ValueError("UnityFS size mismatch")
        f.seek(total-compressed if flags & 128 else p)
        table = decompress(f.read(compressed),flags & 63,expanded)
        q = 16
        count, = struct.unpack_from(">I",table,q)
        q += 4
        if count > (len(table)-q)//10:
            raise ValueError("Block table out of bounds")
        blocks = [struct.unpack_from(">IIH",table,q+10*i) for i in range(count)]
        q += 10*count
        nodes, = struct.unpack_from(">I",table,q)
        q += 4
        if nodes > (len(table)-q)//21:
            raise ValueError("Node table out of bounds")
        start = p if flags & 128 else p+compressed
        if flags & 512:
            start = (start+15)&~15
        uoffsets = list(accumulate((b[0] for b in blocks),initial=0))
        offsets = list(accumulate((b[1] for b in blocks),initial=start))
        if offsets[-1] > (total-compressed if flags & 128 else total):
            raise ValueError("Block offsets exceed file")

        @lru_cache(maxsize=4)
        def block(index):
            usize,csize,mode = blocks[index]
            f.seek(offsets[index])
            return decompress(f.read(csize),mode & 63,usize)

        entries = []
        for _ in range(nodes):
            offset,size,mode = struct.unpack_from(">qqI",table,q)
            name,q = cstr(table,q+20)
            if not 0 <= offset <= offset+size <= uoffsets[-1]:
                raise ValueError("Node data out of bounds")
            limit = offset + min(180,size)
            index = bisect_right(uoffsets,offset)-1
            payload = bytearray()
            while offset < limit:
                end = min(limit,uoffsets[index+1])
                payload.extend(block(index)[offset-uoffsets[index]:end-uoffsets[index]])
                offset = end
                index += 1
            found = target_offset(payload,size)
            record = {"name":name,"size":size}
            if found:
                unity,serial,order,toff = found
                record.update({"unity":unity,"serialization_version":serial,
                               "target":struct.unpack_from(">i" if order else "<i",payload,toff)[0]})
            entries.append(record)
        return {"container_version":version,"editor":editor,"player":player,
                "blocks":count,"nodes":entries}
