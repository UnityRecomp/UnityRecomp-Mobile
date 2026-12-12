"""V17: GPU cost of the optional D3D11 reference trigonometry (URM_D3D_TRIG, shader_android.D3D_TRIG_HELPERS).

A native GLES3 executable renders full-screen passes into an offscreen framebuffer at the device resolution.
Each fragment evaluates K chained ShaderGraph hashes frac(sin(dot(v, (12.9898, 78.233))) * 43758.5453), the
pattern found in the converted Among Us 3D programs (up to 37 scalar sin/cos per program). Each K runs once with
the driver's sin and once with the exact helper text the converter injects (urm_sin). GPU time comes from
GL_EXT_disjoint_timer_query; frames whose query reports a disjoint event are discarded. A checksum of the read-back
image proves the work was not optimised away.
"""
import json
import re
from pathlib import Path

from . import ROOT
from .difftest import adb, compile_android
from .shader_android import D3D_TRIG_HELPERS

OUT = ROOT / "work" / "trig-cost"
REPORT = ROOT / "reports" / "among-us-3d" / "shaders" / "trig_cost_v17.json"
DEV = "/data/local/tmp/urm/trigcost"
KS = (1, 12, 25, 37)

FRAG = """#version 300 es
precision highp float;
precision highp int;
{helpers}
uniform highp float u_seed;
out highp vec4 o;
void main() {{
    highp vec2 v = gl_FragCoord.xy * 0.37 + vec2(u_seed, 0.0);
    highp float h = 0.0;
    for (int i = 0; i < {k}; ++i) {{
        h = fract({sin}(dot(v, vec2(12.9898, 78.233))) * 43758.5453);
        v = v.yx + vec2(h * 17.0, float(i));
    }}
    o = vec4(h, fract(h * 7.0), fract(h * 13.0), 1.0);
}}
"""

CPP = r"""
#include <EGL/egl.h>
#include <GLES3/gl3.h>
#include <GLES2/gl2ext.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <vector>
static const char* VS = "#version 300 es\nvoid main(){ vec2 p = vec2(float((gl_VertexID<<1)&2), float(gl_VertexID&2)); gl_Position = vec4(p*2.0-1.0,0.0,1.0); }\n";
struct Variant { const char* name; int k; const char* fs; };
%VARIANTS%
static GLuint sh(GLenum t, const char* s) {
    GLuint x = glCreateShader(t); glShaderSource(x, 1, &s, nullptr); glCompileShader(x);
    GLint ok = 0; glGetShaderiv(x, GL_COMPILE_STATUS, &ok);
    if (!ok) { char log[4096]; glGetShaderInfoLog(x, sizeof log, nullptr, log); printf("COMPILE-FAIL %s\n", log); exit(2); }
    return x;
}
static double now_ms() { timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6; }
int main(int argc, char** argv) {
    const int W = argc > 1 ? atoi(argv[1]) : 2712, H = argc > 2 ? atoi(argv[2]) : 1220, FRAMES = argc > 3 ? atoi(argv[3]) : 60;
    EGLDisplay d = eglGetDisplay(EGL_DEFAULT_DISPLAY); eglInitialize(d, nullptr, nullptr);
    const EGLint ca[] = {EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE, 0x40 /*ES3*/, EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_NONE};
    EGLConfig cfg; EGLint n = 0; eglChooseConfig(d, ca, &cfg, 1, &n);
    if (!n) { printf("EGL-FAIL no config\n"); return 1; }
    const EGLint pa[] = {EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE};
    EGLSurface s = eglCreatePbufferSurface(d, cfg, pa);
    const EGLint xa[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
    EGLContext c = eglCreateContext(d, cfg, EGL_NO_CONTEXT, xa);
    if (!eglMakeCurrent(d, s, s, c)) { printf("EGL-FAIL makecurrent\n"); return 1; }
    printf("RENDERER %s | %s\n", glGetString(GL_RENDERER), glGetString(GL_VERSION));
    auto genQ = (PFNGLGENQUERIESEXTPROC)eglGetProcAddress("glGenQueriesEXT");
    auto beginQ = (PFNGLBEGINQUERYEXTPROC)eglGetProcAddress("glBeginQueryEXT");
    auto endQ = (PFNGLENDQUERYEXTPROC)eglGetProcAddress("glEndQueryEXT");
    auto getQ = (PFNGLGETQUERYOBJECTUI64VEXTPROC)eglGetProcAddress("glGetQueryObjectui64vEXT");
    auto getQi = (PFNGLGETQUERYOBJECTUIVEXTPROC)eglGetProcAddress("glGetQueryObjectuivEXT");
    const bool timer = strstr((const char*)glGetString(GL_EXTENSIONS), "GL_EXT_disjoint_timer_query") && genQ && getQ;
    printf("TIMER %s\n", timer ? "GL_EXT_disjoint_timer_query" : "none (glFinish wall clock)");
    GLuint tex, fb; glGenTextures(1, &tex); glBindTexture(GL_TEXTURE_2D, tex);
    glTexStorage2D(GL_TEXTURE_2D, 1, GL_RGBA8, W, H);
    glGenFramebuffers(1, &fb); glBindFramebuffer(GL_FRAMEBUFFER, fb);
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex, 0);
    glViewport(0, 0, W, H);
    GLuint vao; glGenVertexArrays(1, &vao); glBindVertexArray(vao);
    GLuint vs = sh(GL_VERTEX_SHADER, VS);
    std::vector<unsigned char> px((size_t)W * H * 4);
    for (const Variant& v : VARIANTS) {
        GLuint p = glCreateProgram(); glAttachShader(p, vs); glAttachShader(p, sh(GL_FRAGMENT_SHADER, v.fs)); glLinkProgram(p);
        GLint ok = 0; glGetProgramiv(p, GL_LINK_STATUS, &ok); if (!ok) { printf("LINK-FAIL %s\n", v.name); return 2; }
        glUseProgram(p); GLint us = glGetUniformLocation(p, "u_seed");
        for (int w = 0; w < 10; ++w) { glUniform1f(us, (float)w); glDrawArrays(GL_TRIANGLES, 0, 3); }
        glFinish();
        std::vector<double> ms;
        int disjoint = 0;
        for (int f = 0; f < FRAMES; ++f) {
            glUniform1f(us, 100.0f + f);
            if (timer) {
                GLuint q; genQ(1, &q); beginQ(GL_TIME_ELAPSED_EXT, q); glDrawArrays(GL_TRIANGLES, 0, 3); endQ(GL_TIME_ELAPSED_EXT);
                GLuint avail = 0; while (!avail) getQi(q, GL_QUERY_RESULT_AVAILABLE_EXT, &avail);
                GLint dj = 0; glGetIntegerv(GL_GPU_DISJOINT_EXT, &dj);
                GLuint64 ns = 0; getQ(q, GL_QUERY_RESULT_EXT, &ns);
                if (dj) { ++disjoint; continue; }
                ms.push_back(ns / 1e6);
            } else {
                double t0 = now_ms(); glDrawArrays(GL_TRIANGLES, 0, 3); glFinish(); ms.push_back(now_ms() - t0);
            }
        }
        glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, px.data());
        unsigned long long sum = 1469598103934665603ull;
        for (size_t i = 0; i < px.size(); i += 4) { sum ^= px[i] | (px[i + 1] << 8); sum *= 1099511628211ull; }
        std::sort(ms.begin(), ms.end());
        double mean = 0; for (double x : ms) mean += x; mean /= ms.empty() ? 1 : ms.size();
        const double med = ms.empty() ? 0 : ms[ms.size() / 2], p95 = ms.empty() ? 0 : ms[(size_t)(ms.size() * 0.95)];
        printf("RESULT %s k=%d frames=%zu disjoint=%d mean_ms=%.4f median_ms=%.4f p95_ms=%.4f min_ms=%.4f checksum=%016llx\n",
               v.name, v.k, ms.size(), disjoint, mean, med, p95, ms.empty() ? 0 : ms[0], sum);
        glDeleteProgram(p);
    }
    return 0;
}
"""

LINE = re.compile(r"RESULT (\w+) k=(\d+) frames=(\d+) disjoint=(\d+) mean_ms=([\d.]+) median_ms=([\d.]+) "
                  r"p95_ms=([\d.]+) min_ms=([\d.]+) checksum=(\w+)")


def _cstr(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n\"\n\"") + '"'


def build(log=print):
    OUT.mkdir(parents=True, exist_ok=True)
    variants = []
    for k in KS:
        for name, helpers, fn in (("native", "", "sin"), ("d3d_trig", D3D_TRIG_HELPERS, "urm_sin")):
            variants.append(f'{{"{name}", {k}, {_cstr(FRAG.format(helpers=helpers, k=k, sin=fn))}}}')
    src = OUT / "trig_cost.cpp"
    src.write_text(CPP.replace("%VARIANTS%", "static const Variant VARIANTS[] = {\n" + ",\n".join(variants) + "\n};"),
                   encoding="utf-8")
    exe = OUT / "trig_cost"
    compile_android([src], OUT / "obj", exe, [], log=log, extra_link=["-lEGL", "-lGLESv3"])
    return exe


def run(log=print, rounds=3, frames=60, width=2712, height=1220):
    exe = build(log)
    adb("shell", "mkdir -p " + DEV)
    adb("push", str(exe), DEV + "/trig_cost")
    raw, rows = [], []
    for r in range(rounds):
        res = adb("shell", f"chmod 755 {DEV}/trig_cost && {DEV}/trig_cost {width} {height} {frames}", check=False)
        out = (res.stdout or "") + (res.stderr or "")
        raw.append(out)
        log(f"[trig-cost] round {r + 1}: " + " ".join(l for l in out.splitlines() if l.startswith(("RENDERER", "TIMER"))))
        for m in LINE.finditer(out):
            rows.append({"round": r + 1, "variant": m[1], "k": int(m[2]), "frames": int(m[3]), "disjoint": int(m[4]),
                         "mean_ms": float(m[5]), "median_ms": float(m[6]), "p95_ms": float(m[7]), "min_ms": float(m[8]),
                         "checksum": m[9]})
    (OUT / "raw.txt").write_text("\n=====\n".join(raw), encoding="utf-8")
    summary = []
    for k in KS:
        med = {}
        for v in ("native", "d3d_trig"):
            vals = sorted(x["median_ms"] for x in rows if x["k"] == k and x["variant"] == v)
            med[v] = vals[len(vals) // 2] if vals else None
        if med["native"] and med["d3d_trig"]:
            summary.append({"k": k, "native_median_ms": med["native"], "d3d_trig_median_ms": med["d3d_trig"],
                            "extra_ms": round(med["d3d_trig"] - med["native"], 4),
                            "ratio": round(med["d3d_trig"] / med["native"], 2),
                            "extra_us_per_call_per_mpixel": round((med["d3d_trig"] - med["native"]) * 1e3 / k / (width * height / 1e6), 2)})
    renderer = next((l for l in raw[0].splitlines() if l.startswith("RENDERER")), "") if raw else ""
    timer = next((l for l in raw[0].splitlines() if l.startswith("TIMER")), "") if raw else ""
    rep = {"device": "POCO X7 Pro (LFHQ8TNJXGZXO7X8)", "renderer": renderer, "timer": timer,
           "resolution": [width, height], "frames_per_variant": frames, "rounds": rounds,
           "pattern": "frac(sin(dot(v, (12.9898, 78.233))) * 43758.5453), chained K times per fragment",
           "summary": summary, "runs": rows}
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(rep, indent=1), encoding="utf-8")
    for s in summary:
        log(f"[trig-cost] K={s['k']:>2}: native {s['native_median_ms']:.3f} ms, d3d_trig {s['d3d_trig_median_ms']:.3f} ms "
            f"(+{s['extra_ms']:.3f} ms, x{s['ratio']})")
    return rep
