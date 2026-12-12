"""Turn a picture into a touch-control icon for runtime/hud (pure Python, no Pillow).

python tools/hud_icon.py SRC.png DST.png [SIZE]
Keeps the piece connected to the centre of the picture: a black background (RGB picture) or stray specks (RGBA
picture) touching nothing are made transparent. The result is cropped to that piece and scaled to SIZE (default 302,
like the other icons)."""
import struct
import sys
import zlib
from collections import deque


def read_png(path):
    d = open(path, "rb").read()
    assert d[:8] == b"\x89PNG\r\n\x1a\n"
    pos, idat, w = 8, b"", 0
    while pos < len(d):
        n, typ = struct.unpack(">I4s", d[pos:pos + 8])
        body = d[pos + 8:pos + 8 + n]
        if typ == b"IHDR":
            w, h, bd, ct, _, _, il = struct.unpack(">IIBBBBB", body)
            assert bd == 8 and ct in (2, 6) and il == 0, (bd, ct, il)
        elif typ == b"IDAT":
            idat += body
        pos += 12 + n
    bpp = 3 if ct == 2 else 4
    raw, stride = zlib.decompress(idat), w * bpp
    rows, prev = [], bytearray(stride)
    for y in range(h):
        f, line = raw[y * (stride + 1)], bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        for i in range(stride):
            a = line[i - bpp] if i >= bpp else 0
            b, c = prev[i], prev[i - bpp] if i >= bpp else 0
            if f == 1: line[i] = (line[i] + a) & 255
            elif f == 2: line[i] = (line[i] + b) & 255
            elif f == 3: line[i] = (line[i] + (a + b) // 2) & 255
            elif f == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        rows.append(line)
        prev = line
    px = []
    for line in rows:
        for x in range(w):
            q = line[x * bpp:(x + 1) * bpp]
            px.append([q[0], q[1], q[2], q[3] if bpp == 4 else 255])
    return w, h, px, bpp == 4


def write_png(path, w, h, px):
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        for x in range(w):
            raw.extend(px[y * w + x])
    def chunk(t, b): return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xFFFFFFFF)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
                           + chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b""))


def main(src, dst, size=302):
    w, h, px, has_alpha = read_png(src)
    if has_alpha:  # keep what is connected to the centre through visible pixels
        solid = [p[3] > 24 for p in px]
        keep = [False] * (w * h)
        q = deque([(h // 2) * w + w // 2])
        keep[q[0]] = True
        while q:
            i = q.popleft()
            x, y = i % w, i // w
            for j in (i - 1 if x else -1, i + 1 if x < w - 1 else -1, i - w if y else -1, i + w if y < h - 1 else -1):
                if j >= 0 and not keep[j] and solid[j]:
                    keep[j] = True
                    q.append(j)
        for i in range(w * h):
            if not keep[i]: px[i][3] = 0
    else:  # black background reached from the corners becomes transparent; its dark edge fades
        bg = [False] * (w * h)
        q = deque()
        for i in (0, w - 1, (h - 1) * w, h * w - 1):
            bg[i] = True
            q.append(i)
        while q:
            i = q.popleft()
            x, y = i % w, i // w
            for j in (i - 1 if x else -1, i + 1 if x < w - 1 else -1, i - w if y else -1, i + w if y < h - 1 else -1):
                if j >= 0 and not bg[j] and max(px[j][:3]) < 48:
                    bg[j] = True
                    q.append(j)
        near = [False] * (w * h)  # pixels within 3 px of the background: the white outline blended with black
        for i in range(w * h):
            if bg[i]: continue
            x, y = i % w, i // w
            for dy in range(-3, 4):
                for dx in range(-3, 4):
                    xx, yy = x + dx, y + dy
                    if 0 <= xx < w and 0 <= yy < h and bg[yy * w + xx]:
                        near[i] = True
                        break
                if near[i]: break
        for i in range(w * h):
            if bg[i]: px[i][3] = 0
            elif near[i]:
                lum = max(px[i][:3])
                px[i] = [255, 255, 255, lum]
    xs = [i % w for i in range(w * h) if px[i][3]]
    ys = [i // w for i in range(w * h) if px[i][3]]
    x0, x1, y0, y1 = min(xs), max(xs) + 1, min(ys), max(ys) + 1
    side = max(x1 - x0, y1 - y0)  # square, centred
    cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
    out = []
    for oy in range(size):
        for ox in range(size):  # box filter with premultiplied alpha
            sx0, sx1 = cx - side / 2 + ox * side / size, cx - side / 2 + (ox + 1) * side / size
            sy0, sy1 = cy - side / 2 + oy * side / size, cy - side / 2 + (oy + 1) * side / size
            acc, n = [0, 0, 0, 0], 0
            for yy in range(int(sy0), max(int(sy0) + 1, int(sy1))):
                for xx in range(int(sx0), max(int(sx0) + 1, int(sx1))):
                    n += 1
                    if 0 <= xx < w and 0 <= yy < h:
                        r, g, b, a = px[yy * w + xx]
                        acc[0] += r * a; acc[1] += g * a; acc[2] += b * a; acc[3] += a
            a = acc[3] / n
            out.append([round(acc[0] / acc[3]), round(acc[1] / acc[3]), round(acc[2] / acc[3]), round(a)] if acc[3] else [0, 0, 0, 0])
    write_png(dst, size, size, out)
    print(dst, size, "crop", (x0, y0, x1, y1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 302)
