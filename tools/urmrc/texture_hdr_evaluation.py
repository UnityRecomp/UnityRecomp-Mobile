"""Measure ASTC HDR error on the brightest 256-square crop of each converted lightmap."""
import json
import math
import struct
import subprocess

from .textures import OUT, REPORT, ROOT, RGBA_HALF, WORK

KTX = b"\xabKTX 11\xbb\r\n\x1a\n"
GL_RGBA, GL_RGB, GL_HALF_FLOAT, GL_RGBA16F = 0x1908, 0x1907, 0x140b, 0x881a
CROP_SIZE = 256


def _write_ktx(path, pixels):
    h, w, _ = pixels.shape
    image = pixels.tobytes(order="C")
    header = (0x04030201, GL_HALF_FLOAT, 2, GL_RGBA, GL_RGBA16F, GL_RGBA, w, h, 0, 0, 1, 1, 0, len(image))
    path.write_bytes(KTX + struct.pack("<14I", *header) + image)


def _read_rgb_ktx(path, size):
    import numpy as np
    data = path.read_bytes()
    header = struct.unpack_from("<14I", data, len(KTX))
    if data[:len(KTX)] != KTX or header[1:4] != (GL_HALF_FLOAT, 2, GL_RGB) or header[6:8] != (size, size):
        raise ValueError(f"unexpected astcenc HDR KTX output: {path}")
    return np.frombuffer(data, dtype="<f2", offset=68, count=size * size * 3).reshape(size, size, 3)


def evaluate(log=print):
    import numpy as np
    import UnityPy
    from .difftest import adb

    vk = json.loads(adb("shell", "cmd", "gpu", "vkjson").stdout)
    def supports_hdr(value):
        if isinstance(value, dict):
            return bool(value.get("textureCompressionASTC_HDR")) or any(supports_hdr(v) for v in value.values())
        return isinstance(value, list) and any(supports_hdr(v) for v in value)

    work = WORK / "astc-hdr-eval"
    work.mkdir(exist_ok=True)
    encoder = ROOT / "deps/hosttools/astcenc/bin/astcenc-avx2.exe"
    results = []
    env = UnityPy.load(str(OUT))
    for obj in env.file.files["sharedassets2.assets"].objects.values():
        if obj.type.name != "Texture2D":
            continue
        texture = obj.read()
        if texture.m_TextureFormat != RGBA_HALF or not texture.m_Name.endswith("_comp_light"):
            continue
        w, h = texture.m_Width, texture.m_Height
        rgb = np.frombuffer(texture.get_image_data(), dtype="<f2").reshape(h, w, 4)
        y, x, _ = np.unravel_index(np.argmax(rgb[:, :, :3]), (h, w, 3))
        size = min(CROP_SIZE, h, w)
        if size % 2:
            raise ValueError("HDR KTX evaluation requires even crop dimensions")
        x0, y0 = min(w - size, max(0, x - size // 2)), min(h - size, max(0, y - size // 2))
        crop = rgb[y0:y0 + size, x0:x0 + size, :]
        base = crop[:, :, :3].astype(np.float64)
        hdr = base >= 1
        src = work / f"{obj.path_id}.ktx"
        _write_ktx(src, crop)
        formats = {}
        for footprint in (4, 6):
            sample = src.with_name(f"{obj.path_id}-{footprint}x{footprint}.astc")
            decoded = sample.with_suffix(".ktx")
            subprocess.run([str(encoder), "-ch", str(src), str(sample), f"{footprint}x{footprint}",
                            "-medium", "-silent", "-j", "4"], check=True)
            subprocess.run([str(encoder), "-dh", str(sample), str(decoded), "-silent"], check=True)
            back = _read_rgb_ktx(decoded, size).astype(np.float64)
            if not np.isfinite(back).all():
                raise ValueError("ASTC HDR decoder produced non-finite pixels")
            delta = back - base
            relative = np.abs(delta[hdr] / base[hdr])
            formats[f"{footprint}x{footprint}"] = {
                "decoded_peak_rgb": float(back.max()), "linear_rmse": float(np.sqrt(np.mean(delta**2))),
                "hdr_relative_p95": float(np.quantile(relative, 0.95)),
                "estimated_full_texture_bytes": math.ceil(w / footprint) * math.ceil(h / footprint) * 16,
            }
        results.append({"path_id": obj.path_id, "format": "RGBAHalf", "source_bytes": w * h * 8,
                        "crop": [int(x0), int(y0), size, size], "hdr_rgb_samples": int(hdr.sum()),
                        "peak_linear_rgb": float(base.max()), "formats": formats})
    result = {"device_vulkan_astc_hdr": supports_hdr(vk), "encoder": "astcenc 5.7.0, HDR RGB, medium",
              "lightmaps": results}
    (REPORT / "astc_hdr_evaluation.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    log(json.dumps(result, indent=1))
    return result


ASTC_HDR = {4: 66, 5: 67, 6: 68, 8: 69}   # UnityEngine.TextureFormat.ASTC_HDR_<n>x<n>
OUT_ASTC = WORK / "data-astchdr.unity3d"


def _read_rgb_ktx_any(path, w, h):
    """astcenc -dh output: KTX 1.1 RGB half float; rows are padded to 4 bytes."""
    import numpy as np
    data = path.read_bytes()
    header = struct.unpack_from("<14I", data, len(KTX))
    if data[:len(KTX)] != KTX or header[1:4] != (GL_HALF_FLOAT, 2, GL_RGB) or header[6:8] != (w, h):
        raise ValueError(f"unexpected astcenc HDR KTX output: {path}")
    pos = len(KTX) + 13 * 4 + header[12] + 4   # 13 header words, key/value data, imageSize
    stride = (w * 6 + 3) & ~3
    rows = np.frombuffer(data, dtype=np.uint8, offset=pos, count=stride * h).reshape(h, stride)
    return rows[:, :w * 6].copy().view("<f2").reshape(h, w, 3)


def convert_full(footprint=4, quality="-medium", log=print):
    """Full ASTC HDR conversion of the RGBAHalf lightmaps (every mip), written to work/textures/data-astchdr.unity3d.

    RGBAHalf (urm.bat textures) stays the default bundle and the fallback. Error is measured on the whole mip 0
    of each lightmap against its RGBAHalf source; memory is the exact size of both mip chains."""
    import numpy as np
    import UnityPy
    import time
    encoder = ROOT / "deps/hosttools/astcenc/bin/astcenc-avx2.exe"
    work = WORK / "astc-hdr-full"
    work.mkdir(parents=True, exist_ok=True)
    env = UnityPy.load(str(OUT))
    results = []
    for obj in env.file.files["sharedassets2.assets"].objects.values():
        if obj.type.name != "Texture2D":
            continue
        tree = obj.read_typetree()
        if tree["m_TextureFormat"] != RGBA_HALF or not tree["m_Name"].endswith("_comp_light"):
            continue
        w, h, mips = tree["m_Width"], tree["m_Height"], tree["m_MipCount"]
        raw = bytes(tree["image data"])
        t0 = time.time()
        blocks, pos, metrics = bytearray(), 0, None
        for level in range(mips):
            mw, mh = max(1, w >> level), max(1, h >> level)
            size = mw * mh * 8
            pixels = np.frombuffer(raw, dtype="<f2", offset=pos, count=mw * mh * 4).reshape(mh, mw, 4)
            pos += size
            src = work / f"{obj.path_id}-{level}.ktx"
            out = src.with_suffix(".astc")
            _write_ktx(src, pixels)
            subprocess.run([str(encoder), "-ch", str(src), str(out), f"{footprint}x{footprint}", quality,
                            "-silent"], check=True)
            data = out.read_bytes()
            expect = -(-mw // footprint) * -(-mh // footprint) * 16
            if data[:4] != b"\x13\xab\xa1\x5c" or len(data) - 16 != expect:
                raise ValueError(f"unexpected astcenc output for {out}")
            blocks += data[16:]
            if level == 0:
                decoded = src.with_name(f"{obj.path_id}-0.decoded.ktx")
                subprocess.run([str(encoder), "-dh", str(out), str(decoded), "-silent"], check=True)
                back = _read_rgb_ktx_any(decoded, mw, mh).astype(np.float64)
                base = pixels[:, :, :3].astype(np.float64)
                if not np.isfinite(back).all():
                    raise ValueError("ASTC HDR decoder produced non-finite pixels")
                delta = back - base
                hdr = base >= 1
                relative = np.abs(delta[hdr] / base[hdr]) if hdr.any() else np.zeros(1)
                lit = base > 1e-3
                rel_lit = np.abs(delta[lit] / base[lit]) if lit.any() else np.zeros(1)
                metrics = {"linear_rmse": float(np.sqrt(np.mean(delta ** 2))),
                           "max_abs_error": float(np.abs(delta).max()),
                           "peak_source": float(base.max()), "peak_decoded": float(back.max()),
                           "hdr_samples": int(hdr.sum()),
                           "hdr_relative_p95": float(np.quantile(relative, 0.95)),
                           "hdr_relative_p99": float(np.quantile(relative, 0.99)),
                           "lit_relative_p95": float(np.quantile(rel_lit, 0.95))}
                decoded.unlink()
            src.unlink()
            out.unlink()
        if pos != len(raw):
            raise ValueError(f"{tree['m_Name']}: mip chain covers {pos} of {len(raw)} bytes")
        tree["m_TextureFormat"] = ASTC_HDR[footprint]
        tree["image data"] = bytes(blocks)
        tree["m_CompleteImageSize"] = len(blocks)
        tree["m_StreamData"] = {"offset": 0, "size": 0, "path": ""}
        obj.save_typetree(tree)
        results.append({"name": tree["m_Name"], "path_id": obj.path_id, "size": [w, h], "mips": mips,
                        "rgbahalf_bytes": len(raw), "astc_bytes": len(blocks),
                        "ratio": round(len(raw) / len(blocks), 2), "encode_seconds": round(time.time() - t0, 1),
                        "mip0": metrics})
        log(f"[astc-hdr] {tree['m_Name']}: {len(raw)} -> {len(blocks)} bytes, mip0 {metrics}")
    OUT_ASTC.write_bytes(env.file.save(packer="none"))
    result = {"encoder": f"astcenc 5.7.0 -ch {footprint}x{footprint} {quality}", "format": f"ASTC_HDR_{footprint}x{footprint}",
              "fallback": "RGBAHalf bundle work/textures/data.unity3d (default)", "output": str(OUT_ASTC),
              "lightmaps": results,
              "totals": {"rgbahalf_bytes": sum(r["rgbahalf_bytes"] for r in results),
                         "astc_bytes": sum(r["astc_bytes"] for r in results)}}
    (REPORT / "astc_hdr_full.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    return result
