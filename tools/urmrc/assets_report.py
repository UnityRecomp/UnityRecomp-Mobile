"""Asset compatibility analysis for the Android port (read-only; the Steam data is never modified).

Reads data.unity3d (UnityFS) and loose serialized files, parses each SerializedFile
object table (format 22, Unity 2022.3), and measures what decides Android compatibility:
  * BuildTarget recorded per serialized file (19 = StandaloneWindows64, 13 = Android)
  * Shader objects: which GPU program platforms are compiled in (D3D11 vs GLES3/Vulkan)
  * Texture2D formats (desktop BC/DXT vs mobile ETC2/ASTC)
  * AudioClip compression formats
  * XR / input / subsystem configuration files
"""
from __future__ import annotations
import collections
import json
import struct
import sys
from pathlib import Path

from . import ROOT

sys.path.insert(0, str(ROOT / "vendor"))
from unity_data import parse_bundle  # noqa: E402

DATA = ROOT / "work/among-us-3d/steam-copy/AmongUs3D_Data"
REPORT = ROOT / "reports/among-us-3d/assets"

CLASS = {1: "GameObject", 4: "Transform", 21: "Material", 23: "MeshRenderer", 28: "Texture2D", 33: "MeshFilter",
         43: "Mesh", 48: "Shader", 49: "TextAsset", 74: "AnimationClip", 83: "AudioClip", 89: "Cubemap",
         90: "Avatar", 91: "AnimatorController", 95: "Animator", 108: "Light", 114: "MonoBehaviour",
         115: "MonoScript", 128: "Font", 129: "PlayerSettings", 137: "SkinnedMeshRenderer", 142: "AssetBundle",
         147: "ResourceManager", 150: "PreloadData", 156: "TerrainData", 187: "Texture2DArray", 212: "SpriteRenderer",
         213: "Sprite", 221: "AnimatorOverrideController", 224: "RectTransform", 329: "VideoClip",
         1113: "LightmapSettings", 30: "GraphicsSettings", 13: "InputManager", 6: "GlobalGameManager"}
SHADER_PLATFORM = {0: "OpenGL(legacy)", 4: "D3D11", 5: "GLES20", 9: "GLES3", 11: "PS4", 12: "XboxOne", 14: "Metal",
                   15: "OpenGLCore", 18: "Vulkan", 19: "Switch", 20: "XboxOne_D3D12", 21: "GameCoreXboxOne",
                   22: "GameCoreScarlett", 23: "PS5", 24: "PS5NGGC"}
TEXFMT = {1: "Alpha8", 3: "RGB24", 4: "RGBA32", 5: "ARGB32", 7: "RGB565", 10: "DXT1", 12: "DXT5", 13: "RGBA4444",
          14: "BGRA32", 15: "RHalf", 16: "RGHalf", 17: "RGBAHalf", 18: "RFloat", 20: "RGBAFloat", 24: "BC6H",
          25: "BC7", 26: "BC4", 27: "BC5", 28: "DXT1Crunched", 29: "DXT5Crunched", 34: "ETC_RGB4", 45: "ETC2_RGB",
          47: "ETC2_RGBA8", 48: "ASTC_4x4", 49: "ASTC_5x5", 50: "ASTC_6x6", 51: "ASTC_8x8", 52: "ASTC_10x10",
          53: "ASTC_12x12", 62: "RG16", 63: "R8", 64: "ETC_RGB4Crunched", 65: "ETC2_RGBA8Crunched", 72: "R16"}
DESKTOP_ONLY_TEX = {"DXT1", "DXT5", "BC4", "BC5", "BC6H", "BC7", "DXT1Crunched", "DXT5Crunched"}
AUDIOFMT = {0: "PCM", 1: "Vorbis", 2: "ADPCM", 3: "MP3", 4: "PSMVAG", 5: "HEVAG", 6: "XMA", 7: "AAC", 8: "GCADPCM",
            9: "ATRAC9"}


class Reader:
    def __init__(self, d, p=0, le=True):
        self.d, self.p, self.e = d, p, "<" if le else ">"

    def u8(self):
        v = self.d[self.p]; self.p += 1; return v

    def i32(self):
        v = struct.unpack_from(self.e + "i", self.d, self.p)[0]; self.p += 4; return v

    def u32(self):
        v = struct.unpack_from(self.e + "I", self.d, self.p)[0]; self.p += 4; return v

    def i64(self):
        v = struct.unpack_from(self.e + "q", self.d, self.p)[0]; self.p += 8; return v

    def cstr(self):
        e = self.d.index(b"\0", self.p); s = self.d[self.p:e].decode("utf-8", "replace"); self.p = e + 1; return s

    def align(self):
        self.p = (self.p + 3) & ~3

    def astr(self):
        n = self.i32()
        if not 0 <= n < 1 << 20:
            raise ValueError("bad string")
        s = self.d[self.p:self.p + n].decode("utf-8", "replace"); self.p += n; self.align(); return s


def parse_serialized(d: bytes):
    """Object table of a SerializedFile (version >= 22). Returns dict or None."""
    if len(d) < 48:
        return None
    version = struct.unpack_from(">I", d, 8)[0]
    if version < 22 or version > 30:
        return None
    endian = d[16]
    meta_size, file_size, data_off = struct.unpack_from(">IQQ", d, 20)
    if file_size != len(d):
        return None
    r = Reader(d, 48, le=(endian == 0))
    unity = r.cstr()
    target = r.i32()
    typetree = r.u8()
    ntypes = r.i32()
    types = []
    for _ in range(ntypes):
        cid = r.i32()
        r.u8()            # stripped
        script_idx = struct.unpack_from(r.e + "h", d, r.p)[0]; r.p += 2
        if cid == 114:
            r.p += 16     # script id hash
        r.p += 16         # old type hash
        if typetree:
            nn = r.i32(); sb = r.i32()
            r.p += nn * 32 + sb  # v22+: 32-byte nodes
            if version >= 21:
                nd = r.i32(); r.p += 4 * nd
        types.append(cid)
    nobj = r.i32()
    objs = []
    for _ in range(nobj):
        r.align()
        path_id = r.i64()
        start = r.i64() if version >= 22 else r.u32()
        size = r.u32()
        tidx = r.i32()
        objs.append((path_id, data_off + start, size, types[tidx] if 0 <= tidx < len(types) else -1))
    return {"unity": unity, "target": target, "typetree": bool(typetree), "version": version, "objects": objs,
            "le": endian == 0}


def texture_format(d, off, size, le):
    r = Reader(d, off, le)
    r.astr()                  # m_Name
    r.i32(); r.u8(); r.u8(); r.align()  # ForcedFallbackFormat, DownscaleFallback, IsAlphaChannelOptional
    w, h = r.i32(), r.i32()
    r.u32(); r.i32()          # CompleteImageSize, MipsStripped
    fmt = r.i32()
    return fmt, w, h


def audio_format(d, off, le):
    r = Reader(d, off, le)
    r.astr()
    r.i32(); r.i32(); r.i32(); r.i32()   # LoadType, Channels, Frequency, BitsPerSample
    r.p += 4                              # Length (float)
    r.u8(); r.u8(); r.align()             # IsTrackerFormat, Ambisonic
    r.i32()                               # SubsoundIndex
    r.u8(); r.u8(); r.u8(); r.align()     # Preload, LoadInBackground, Legacy3D
    r.astr(); r.i64(); r.i64()            # StreamedResource: source, offset, size
    return r.i32()


def shader_platforms(d, off, size, le):
    """Find the compiled-program tables at the end of a Shader object (2022.3):
    platforms: vector<u32> (n), offsets: vector<vector<u32>>, compressedLengths: vector<vector<u32>>,
    decompressedLengths: vector<vector<u32>> - all with n outer entries and matching inner counts."""
    e = "<" if le else ">"
    end = off + size
    u = lambda q: struct.unpack_from(e + "I", d, q)[0]
    best = None
    p = off + 8
    while p + 8 < end:
        n = u(p)
        if 1 <= n <= 12 and p + 4 * (n + 2) <= end:
            ids = struct.unpack_from(e + f"{n}I", d, p + 4)
            if len(set(ids)) == n and all(i in SHADER_PLATFORM and i != 0 for i in ids):
                q = p + 4 + 4 * n
                ok = True
                inner = None
                for _vec in range(3):  # offsets, compressedLengths, decompressedLengths
                    if q + 4 > end or u(q) != n:
                        ok = False; break
                    q += 4
                    counts = []
                    for _k in range(n):
                        if q + 4 > end:
                            ok = False; break
                        m = u(q)
                        if not 0 <= m <= 4096 or q + 4 + 4 * m > end:
                            ok = False; break
                        counts.append(m)
                        q += 4 + 4 * m
                    if not ok or (inner is not None and counts != inner):
                        ok = False; break
                    inner = counts
                if ok:
                    best = ids
        p += 4
    return best


def analyze(log=print, data=DATA, report_dir=REPORT):
    report_dir.mkdir(parents=True, exist_ok=True)
    files = {}
    bundle = data / "data.unity3d"
    bundle_report = None
    if bundle.is_file():
        fmt, _, engine, _, nodes, stream, nblocks = parse_bundle(bundle.read_bytes())
        log(f"[assets] data.unity3d: UnityFS v{fmt}, engine {engine}, {len(nodes)} nodes, {nblocks} blocks")
        for off, size, _, name in nodes:
            files[name] = bytes(stream[off:off + size])
        bundle_report = {"format": fmt, "engine": engine, "nodes": [(n, s) for _, s, _, n in nodes]}
    for p in list(data.glob("*.assets")) + list(data.glob("level*")) + [data / "globalgamemanagers"]:
        if not p.is_file():
            continue
        files[p.name] = p.read_bytes()
    rep = {"bundle": bundle_report, "files": {},
           "totals": {}, "shaders": {}, "textures": {}, "audio": {}}
    tot = collections.Counter()
    shader_sets = collections.Counter()
    shader_names = collections.defaultdict(list)
    texfmt = collections.Counter()
    texbytes = collections.Counter()
    audio = collections.Counter()
    targets = collections.Counter()
    for name, d in sorted(files.items()):
        sf = parse_serialized(d)
        if not sf:
            continue
        cnt = collections.Counter(CLASS.get(o[3], f"class{o[3]}") for o in sf["objects"])
        tot.update(cnt)
        targets[sf["target"]] += 1
        rep["files"][name] = {"unity": sf["unity"], "build_target": sf["target"], "typetree": sf["typetree"],
                              "objects": len(sf["objects"]), "top_classes": dict(cnt.most_common(12))}
        for pid, off, size, cid in sf["objects"]:
            try:
                if cid == 48:
                    plats = shader_platforms(d, off, size, sf["le"])
                    key = "+".join(SHADER_PLATFORM[i] for i in plats) if plats else "unrecognised"
                    shader_sets[key] += 1
                    rr = Reader(d, off, sf["le"]); rr.astr()
                    try:
                        rr.i32()  # m_PropInfo.m_Props count precedes; fall back to object index when unparsable
                        nm = f"pathID {pid}"
                    except Exception:
                        nm = f"pathID {pid}"
                    if len(shader_names[key]) < 8:
                        shader_names[key].append(nm)
                elif cid == 28:
                    f_, w, h = texture_format(d, off, size, sf["le"])
                    k = TEXFMT.get(f_, f"fmt{f_}")
                    texfmt[k] += 1
                    texbytes[k] += w * h
                elif cid == 83:
                    audio[AUDIOFMT.get(audio_format(d, off, sf["le"]), "?")] += 1
            except (ValueError, struct.error, IndexError):
                if cid == 48:
                    shader_sets["unparsed"] += 1
    rep["totals"] = dict(tot.most_common())
    rep["build_targets"] = {str(k): v for k, v in targets.items()}
    rep["shaders"] = {"by_platform_set": dict(shader_sets.most_common()), "examples": dict(shader_names)}
    rep["textures"] = {"by_format": dict(texfmt.most_common()),
                       "desktop_only_formats": sum(v for k, v in texfmt.items() if k in DESKTOP_ONLY_TEX),
                       "total": sum(texfmt.values())}
    rep["audio"] = dict(audio.most_common())
    cfg = {}
    for fn in ("boot.config", "app.info", "ScriptingAssemblies.json", "RuntimeInitializeOnLoads.json"):
        p = data / fn
        if p.exists():
            cfg[fn] = p.read_text(encoding="utf-8", errors="replace")[:4000]
    cfg["UnitySubsystems"] = sorted(str(p.relative_to(data)) for p in (data / "UnitySubsystems").rglob("*") if p.is_file())
    cfg["StreamingAssets"] = sorted(str(p.relative_to(data)) for p in (data / "StreamingAssets").rglob("*") if p.is_file())[:80]
    rep["config"] = cfg
    (report_dir / "assets_report.json").write_text(json.dumps(rep, indent=1, ensure_ascii=False), encoding="utf-8")
    log(json.dumps({k: rep[k] for k in ("build_targets", "shaders", "textures", "audio")}, indent=1))
    return rep
