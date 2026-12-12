// Internal calls (icalls) registered by libunity through il2cpp_add_internal_call.
//
// Translated (Win64) code calls an icall exactly like the original GameAssembly did: Win64 convention,
// arguments in RCX/RDX/R8/R9 or XMM0-3 by position, the rest at [rsp+0x28..]. The callee is native AArch64
// libunity code (AAPCS64). The two conventions differ for float/double arguments and results and for
// structs passed or returned by value, so the bridge needs the icall's real signature. It is taken from the
// game's own metadata through the translated il2cpp runtime (class/method/type queries), once, on the first
// call of each icall. Shapes this bridge cannot express (more than 8 integer or 8 FP register arguments,
// typedref) stop loudly with the icall name; nothing is guessed.
#include "urm_runtime.hpp"
#include <algorithm>
#include "win32/w32.hpp"
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>
#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif

namespace urm {

void trace_log_message(Ctx* c, U str);  // w32_exceptions.cpp
U streaming_assets_path(U original);     // urm_streamingassets.cpp
int setting_int(const char* name, int def);  // urm_dispatch.cpp
bool gc_write_barrier(U target, U value);    // urm_process.cpp

namespace {

enum class K : u8 { Int, F32, F64, Struct };
struct Arg {
    K k = K::Int;
    u32 size = 0;     // Struct: value size
    u8 hfa = 0;       // Struct: number of HFA members (0 = not an HFA)
    bool hfa_f64 = false;
};
struct Icall {
    const char* name;
    u32 hooks = 0;          // H_*: what the bridge does besides the call, decided once from the name
    std::atomic<bool> ready{false};
    std::vector<Arg> args;  // includes the instance pointer
    Arg ret;
    bool ret_void = true;
    bool simple = false;    // at most 4 scalar arguments, no hooks, scalar or no result: the short path of icall_thunk
};

enum : u32 { H_LOG = 1, H_QUIT = 2, H_SCENE = 4, H_CURSOR = 8, H_SETRES = 16, H_RESOLUTIONS = 32, H_STREAMING = 64, H_FRAMERATE = 128 };
u32 hooks_of(const char* n) {
    auto is = [&](const char* p) {  // the name itself or the name with a signature
        const std::size_t k = std::strlen(p);
        return std::strncmp(n, p, k) == 0;
    };
    auto exact = [&](const char* p) { const std::size_t k = std::strlen(p); return is(p) && (n[k] == 0 || n[k] == '('); };
    u32 h = 0;
    if (is("UnityEngine.DebugLogHandler::Internal_Log")) h |= H_LOG;
    if (is("UnityEngine.Application::Quit")) h |= H_QUIT;
    if (std::strstr(n, "SceneManagerAPIInternal::LoadScene") || std::strstr(n, "SceneManagerAPIInternal::UnloadScene")) h |= H_SCENE;
    if (is("UnityEngine.Cursor::set_lockState")) h |= H_CURSOR;
    if (is("UnityEngine.Screen::SetResolution_Injected")) h |= H_SETRES;
    if (exact("UnityEngine.Screen::get_resolutions")) h |= H_RESOLUTIONS;
    if (exact("UnityEngine.Application::get_streamingAssetsPath")) h |= H_STREAMING;
    if (exact("UnityEngine.Application::set_targetFrameRate")) h |= H_FRAMERATE;
    return h;
}
// Application.targetFrameRate. Desktop players treat -1 as "as fast as the display" (the game relies on vSync); the
// Android player treats it as 30 and ignores vSyncCount. -1 therefore becomes the frame limit of the settings file.
int frame_rate(int requested) {
    const int limit = setting_int("fps", 60);
    const int r = requested <= 0 || requested > limit ? limit : requested;
    log("Application.targetFrameRate = %d -> %d", requested, r);
    return r;
}
std::recursive_mutex g_resolve_mu;
std::atomic<unsigned> g_count{0};

U api(const char* fn, std::initializer_list<U> a) {
    U v[8] = {};
    int n = 0;
    for (U x : a) v[n++] = x;
    return invoke_guest(export_addr(fn), v, n);
}
const char* cstr(U p) { return reinterpret_cast<const char*>(p); }

// Il2CppTypeEnum
enum : int { T_VOID = 1, T_R4 = 0x0c, T_R8 = 0x0d, T_VALUETYPE = 0x11, T_GENERICINST = 0x15, T_TYPEDBYREF = 0x16 };
constexpr int FIELD_STATIC = 0x10;

// HFA: 1..4 members, all float or all double (nested structs flattened), AAPCS64 B.5.
bool hfa_members(U klass, int& count, int& base, int depth) {
    if (depth > 4) return false;
    U iter = 0;
    for (;;) {
        const U f = api("il2cpp_class_get_fields", {klass, reinterpret_cast<U>(&iter)});
        if (!f) break;
        if (static_cast<int>(api("il2cpp_field_get_flags", {f})) & FIELD_STATIC) continue;
        const U t = api("il2cpp_field_get_type", {f});
        const int te = static_cast<int>(api("il2cpp_type_get_type", {t}));
        if (te == T_R4 || te == T_R8) {
            if (base && base != te) return false;
            base = te;
            if (++count > 4) return false;
        } else if (te == T_VALUETYPE || te == T_GENERICINST) {
            const U k = api("il2cpp_class_from_type", {t});
            if (!k || (api("il2cpp_class_is_valuetype", {k}) & 0xff) == 0 || (api("il2cpp_class_is_enum", {k}) & 0xff))
                return false;
            if (!hfa_members(k, count, base, depth + 1)) return false;
        } else {
            return false;
        }
    }
    return true;
}

bool classify(U type, Arg& a, bool& is_void, std::string& why) {
    is_void = false;
    if (api("il2cpp_type_is_byref", {type}) & 0xff) { a.k = K::Int; return true; }
    const int te = static_cast<int>(api("il2cpp_type_get_type", {type}));
    if (te == T_VOID) { is_void = true; return true; }
    if (te == T_R4) { a.k = K::F32; return true; }
    if (te == T_R8) { a.k = K::F64; return true; }
    if (te == T_TYPEDBYREF) { why = "TypedReference parameter"; return false; }
    if (te == T_VALUETYPE || te == T_GENERICINST) {
        const U k = api("il2cpp_class_from_type", {type});
        if (k && (api("il2cpp_class_is_valuetype", {k}) & 0xff) && !(api("il2cpp_class_is_enum", {k}) & 0xff)) {
            u32 align = 0;
            a.k = K::Struct;
            a.size = static_cast<u32>(api("il2cpp_class_value_size", {k, reinterpret_cast<U>(&align)}));
            int count = 0, base = 0;
            if (hfa_members(k, count, base, 0) && count > 0) {
                a.hfa = static_cast<u8>(count);
                a.hfa_f64 = base == T_R8;
            }
            if (a.size == 0 || a.size > 4096) { why = "struct of unexpected size"; return false; }
            return true;
        }
    }
    a.k = K::Int;  // integers, bool, char, enums, pointers, object references, IntPtr
    return true;
}

std::string type_name(U t) {
    const U p = api("il2cpp_type_get_name", {t});
    std::string s = p ? cstr(p) : "?";
    if (p) api("il2cpp_free", {p});
    return s;
}

U find_class(const std::string& full) {
    // "Namespace.Outer/Inner" -> outer lookup in every image, then nested types by name.
    std::vector<std::string> parts;
    std::size_t s = 0;
    for (;;) {
        const std::size_t e = full.find('/', s);
        parts.push_back(full.substr(s, e == std::string::npos ? std::string::npos : e - s));
        if (e == std::string::npos) break;
        s = e + 1;
    }
    const std::string& outer = parts[0];
    const std::size_t dot = outer.rfind('.');
    const std::string ns = dot == std::string::npos ? std::string() : outer.substr(0, dot);
    const std::string nm = dot == std::string::npos ? outer : outer.substr(dot + 1);
    const U domain = api("il2cpp_domain_get", {});
    std::size_t n = 0;
    const U list = api("il2cpp_domain_get_assemblies", {domain, reinterpret_cast<U>(&n)});
    for (std::size_t i = 0; i < n; ++i) {
        const U image = api("il2cpp_assembly_get_image", {ld64(list + 8 * i)});
        U k = api("il2cpp_class_from_name", {image, reinterpret_cast<U>(ns.c_str()), reinterpret_cast<U>(nm.c_str())});
        for (std::size_t p = 1; k && p < parts.size(); ++p) {
            U iter = 0, found = 0;
            for (;;) {
                const U nk = api("il2cpp_class_get_nested_types", {k, reinterpret_cast<U>(&iter)});
                if (!nk) break;
                if (parts[p] == cstr(api("il2cpp_class_get_name", {nk}))) { found = nk; break; }
            }
            k = found;
        }
        if (k) return k;
    }
    return 0;
}

[[noreturn]] void fail(Icall* ic, const std::string& why) {
    std::string msg = "icall " + std::string(ic->name) + ": " + why;
    fatal(nullptr, 0, strdup(msg.c_str()));
}

void resolve(Icall* ic) {
    std::lock_guard<std::recursive_mutex> lk(g_resolve_mu);
    if (ic->ready.load(std::memory_order_acquire)) return;
    std::string name = ic->name, sig;
    const std::size_t paren = name.find('(');
    if (paren != std::string::npos) {
        sig = name.substr(paren + 1, name.size() - paren - 2);
        name = name.substr(0, paren);
    }
    const std::size_t sep = name.find("::");
    if (sep == std::string::npos) fail(ic, "name is not Type::Method");
    const U klass = find_class(name.substr(0, sep));
    if (!klass) fail(ic, "declaring type not found in the game's metadata");
    const std::string method = name.substr(sep + 2);
    std::vector<U> cands;
    U iter = 0;
    for (;;) {
        const U m = api("il2cpp_class_get_methods", {klass, reinterpret_cast<U>(&iter)});
        if (!m) break;
        if (method != cstr(api("il2cpp_method_get_name", {m}))) continue;
        if (!sig.empty()) {
            std::string s;
            const U pc = static_cast<u32>(api("il2cpp_method_get_param_count", {m}));
            for (U i = 0; i < pc; ++i) s += (i ? "," : "") + type_name(api("il2cpp_method_get_param", {m, i}));
            if (s != sig) continue;
        }
        cands.push_back(m);
    }
    if (cands.empty()) fail(ic, "method not found in the game's metadata");
    // Managed overloads that share the name (AudioSource.Play() / Play(ulong) wrap the extern Play(double)) are not
    // the internal call: keep only methods whose implementation flags carry METHOD_IMPL_ATTRIBUTE_INTERNAL_CALL.
    if (cands.size() > 1) {
        std::vector<U> ext;
        for (U m : cands) {
            u32 iflags = 0;
            api("il2cpp_method_get_flags", {m, reinterpret_cast<U>(&iflags)});
            if (iflags & 0x1000) ext.push_back(m);
        }
        if (!ext.empty()) cands.swap(ext);
    }
    bool first = true;
    for (U m : cands) {
        std::vector<Arg> args;
        if (api("il2cpp_method_is_instance", {m}) & 0xff) args.push_back(Arg{});
        const U pc = static_cast<u32>(api("il2cpp_method_get_param_count", {m}));
        std::string why;
        bool v = false;
        for (U i = 0; i < pc; ++i) {
            Arg a;
            if (!classify(api("il2cpp_method_get_param", {m, i}), a, v, why)) fail(ic, why);
            args.push_back(a);
        }
        Arg r;
        bool rv = false;
        if (!classify(api("il2cpp_method_get_return_type", {m}), r, rv, why)) fail(ic, why);
        if (first) {
            ic->args = args; ic->ret = r; ic->ret_void = rv; first = false;
            continue;
        }
        // Overloads without a registered signature must agree on the register shape: same return kind and the same
        // kind at every position they share. Extra trailing arguments are harmless (AAPCS64 callees ignore unused
        // argument registers), so the longest list is used.
        bool same = rv == ic->ret_void && r.k == ic->ret.k && r.size == ic->ret.size && r.hfa == ic->ret.hfa;
        const std::size_t common = args.size() < ic->args.size() ? args.size() : ic->args.size();
        for (std::size_t i = 0; same && i < common; ++i)
            same = args[i].k == ic->args[i].k && args[i].size == ic->args[i].size && args[i].hfa == ic->args[i].hfa;
        if (!same) fail(ic, "overloads with different native signatures and no signature in the registered name");
        if (args.size() > ic->args.size()) ic->args = args;
    }
    ic->simple = !ic->hooks && ic->args.size() <= 4 && (ic->ret_void || ic->ret.k != K::Struct);
    for (const Arg& a : ic->args) ic->simple &= a.k != K::Struct;
    ic->ready.store(true, std::memory_order_release);
}

// ---- Screen modes (V20) ----------------------------------------------------------------------------------------
// Windows: Screen.resolutions lists every mode the monitor's driver offers (standard desktop sizes up to the native
// one, per refresh rate). Unity on Android lists only the panel's native size. The game builds its resolution list
// from Screen.resolutions filtered by desktop aspect ratios (16:9, 16:10, 21:9...); a 20:9 phone panel leaves it
// empty. As a desktop driver would, the standard desktop modes that fit inside the panel are listed too, and
// Screen.SetResolution with one of them keeps the panel's aspect ratio (height = requested height, width from the
// panel) so the image is never stretched.
struct ScreenModes { std::mutex mu; int native_w = 0, native_h = 0; } g_screen;
static const int kDesktopModes[][2] = {
    {1280, 720}, {1280, 800}, {1366, 768}, {1440, 900}, {1600, 900}, {1680, 1050}, {1920, 1080}, {1920, 1200},
    {2560, 1080}, {2560, 1440}, {2560, 1600}, {3440, 1440}, {3840, 1600}, {3840, 2160}};

U screen_resolutions(U arr) {
    if (!arr) return arr;
    const U n = ld64(arr + 0x18);
    struct Mode { int w, h; u32 num, den; };
    std::vector<Mode> modes;
    int nw = 0, nh = 0;
    for (U i = 0; i < n; ++i) {
        Mode m;
        std::memcpy(&m, reinterpret_cast<const void*>(arr + 0x20 + 16 * i), 16);
        modes.push_back(m);
        if (m.w * m.h > nw * nh) { nw = m.w; nh = m.h; }
    }
    if (!nw || !nh) return arr;
    std::vector<std::pair<u32, u32>> rates;
    for (const Mode& m : modes)
        if (m.w == nw && m.h == nh) rates.emplace_back(m.num, m.den);
    // a portrait report is the same panel: desktop modes are landscape
    const int lw = nw > nh ? nw : nh, lh = nw > nh ? nh : nw;
    for (const auto& d : kDesktopModes) {
        if (d[0] > lw || d[1] > lh || (d[0] == lw && d[1] == lh)) continue;
        for (const auto& r : rates) modes.push_back(Mode{d[0], d[1], r.first, r.second});
    }
    std::sort(modes.begin(), modes.end(), [](const Mode& a, const Mode& b) {
        if (a.w != b.w) return a.w < b.w;
        if (a.h != b.h) return a.h < b.h;
        return static_cast<double>(a.num) * b.den < static_cast<double>(b.num) * a.den;
    });
    {
        std::lock_guard<std::mutex> lk(g_screen.mu);
        static bool logged = false;
        if (!logged) log("Screen.resolutions: panel %dx%d, %zu native entries + %zu desktop modes that fit", lw, lh,
                         static_cast<std::size_t>(n), modes.size() - static_cast<std::size_t>(n));
        logged = true;
        g_screen.native_w = lw; g_screen.native_h = lh;
    }
    // allocate with the array's own (already initialized) Resolution[] class: a class reached through
    // il2cpp_array_new is set up lazily and the GC liveness walk reads its type hierarchy
    const U klass = ld64(arr) & ~static_cast<U>(1);
    const U out = api("il2cpp_array_new_specific", {klass, modes.size()});
    if (!out) return arr;
    for (std::size_t i = 0; i < modes.size(); ++i) std::memcpy(reinterpret_cast<void*>(out + 0x20 + 16 * i), &modes[i], 16);
    return out;
}

void screen_set_resolution(U& w, U& h) {
    int nw, nh;
    {
        std::lock_guard<std::mutex> lk(g_screen.mu);
        nw = g_screen.native_w; nh = g_screen.native_h;
    }
    const int rw = static_cast<int>(w), rh = static_cast<int>(h);
    if (!nw || !nh || rw <= 0 || rh <= 0 || (rw == nw && rh == nh)) return;
    const int ah = rh > nh ? nh : rh;
    const int aw = static_cast<int>((static_cast<long long>(ah) * nw + nh / 2) / nh);
    log("Screen.SetResolution(%d, %d): panel %dx%d keeps its aspect -> %dx%d", rw, rh, nw, nh, aw, ah);
    w = static_cast<U>(aw);
    h = static_cast<U>(ah);
}

// ---- Display list (V21) ----------------------------------------------------------------------------------------
// Screen.GetDisplayLayout / GetMainWindowDisplayInfo are engine calls of the desktop players only; the Android
// libunity has no implementation, so the game's settings screen got a MissingMethodException. They are answered with
// the one display there is: its size (Screen.resolutions, else currentResolution), its refresh rate (engine) and the
// device's model as its name.
U g_texture_limit = 0;       // libunity: void QualitySettings::set_globalTextureMipmapLimit(int)
U g_current_resolution = 0;  // libunity: void Screen::get_currentResolution_Injected(Resolution*)
struct DisplayInfo { u64 handle; int width, height; u32 num, den; int x, y, w, h; };  // then: string name @40
static_assert(sizeof(DisplayInfo) == 40, "UnityEngine.DisplayInfo");

void store_ref(U at, U value) { if (!gc_write_barrier(at, value)) st64(at, value); }

void write_display(U at) {
    struct { int w, h; u32 num, den; } r{};
    reinterpret_cast<void (*)(void*)>(g_current_resolution)(&r);
    {
        std::lock_guard<std::mutex> lk(g_screen.mu);
        if (g_screen.native_w) { r.w = g_screen.native_w; r.h = g_screen.native_h; }
    }
    char name[128] = "";
#if defined(__ANDROID__)
    __system_property_get("ro.product.model", name);
#endif
    const DisplayInfo d{0, r.w, r.h, r.num, r.den, 0, 0, r.w, r.h};
    std::memcpy(reinterpret_cast<void*>(at), &d, sizeof d);
    store_ref(at + 40, api("il2cpp_string_new", {reinterpret_cast<U>(name)}));
    log("display: %dx%d, %u/%u Hz", r.w, r.h, r.num, r.den);
}
void display_layout(U list) {  // List<DisplayInfo>: _items @0x10, _size @0x18, _version @0x1c
    U items = ld64(list + 0x10);
    if (!items) return;
    if (ld64(items + 0x18) < 1) {  // the list's own (initialized) array class
        items = api("il2cpp_array_new_specific", {ld64(items) & ~static_cast<U>(1), 1});
        if (!items) return;
        store_ref(list + 0x10, items);
    }
    write_display(items + 0x20);
    st32(list + 0x18, 1);
    st32(list + 0x1c, ld32(list + 0x1c) + 1);
}

struct R16 { U a, b; };
struct HF4 { float a, b, c, d; };
struct HD4 { double a, b, c, d; };
struct Big { u8 b[4096]; };
struct Mid { u8 b[128]; };

bool win64_byval(u32 size) { return size == 1 || size == 2 || size == 4 || size == 8; }

void icall_thunk(Ctx* c, U target) {
    Icall* ic;  // stored in front of the registered name (register_icall): no lock, no second table
    std::memcpy(&ic, native_name(target) - sizeof ic, sizeof ic);
    if (!ic->ready.load(std::memory_order_acquire)) resolve(ic);
    static const int kIntReg[4] = {1, 2, 8, 9};
    if (ic->simple) {  // nearly every call: everything in registers on both sides
        U x[4];
        double v[4];
        int nx = 0, nv = 0, p = 0;
        for (const Arg& a : ic->args) {
            if (a.k == K::Int) x[nx++] = c->r[kIntReg[p]];
            else {
                const U bits = a.k == K::F32 ? c->x[p].q[0] & 0xffffffffu : c->x[p].q[0];
                std::memcpy(&v[nv++], &bits, 8);
            }
            ++p;
        }
        while (nx < 4) x[nx++] = 0;
        while (nv < 4) v[nv++] = 0;
#define URM_SIMPLE(R) reinterpret_cast<R (*)(U, U, U, U, double, double, double, double)>(target)(x[0], x[1], x[2], x[3], v[0], v[1], v[2], v[3])
        if (ic->ret_void || ic->ret.k == K::Int) c->r[0] = URM_SIMPLE(U);
        else if (ic->ret.k == K::F32) { const float f = URM_SIMPLE(float); c->x[0] = V128{}; c->x[0].f[0] = f; }
        else { const double d = URM_SIMPLE(double); c->x[0] = V128{}; c->x[0].dd[0] = d; }
#undef URM_SIMPLE
        c->r[4] += 8;  // the callee's RET
        return;
    }
    const u32 hooks = ic->hooks;
    if (hooks) {
        if (hooks & H_LOG) trace_log_message(c, c->r[8]);
        if (hooks & (H_QUIT | H_SCENE)) log("lifecycle: guest invoked %s", ic->name);
        if (hooks & H_QUIT) guest_backtrace(c);
        if (hooks & H_CURSOR) touch_cursor_lock(static_cast<int>(c->r[1]));
        if (hooks & H_FRAMERATE) c->r[1] = static_cast<U>(frame_rate(static_cast<int>(c->r[1])));
    }
    const U sp = c->r[4];  // guest return address
    int pos = 0;
    auto slot_int = [&](int p) -> U { return p < 4 ? c->r[kIntReg[p]] : ld64(sp + 0x28 + 8 * static_cast<U>(p - 4)); };
    auto slot_fp = [&](int p) -> U { return p < 4 ? c->x[p].q[0] : ld64(sp + 0x28 + 8 * static_cast<U>(p - 4)); };

    U xr[8] = {}, st[24] = {};
    double vr[8] = {};
    int nx = 0, nv = 0, ns = 0;
    // AAPCS64: once x0-x7 are used, further integer arguments take 8-byte stack slots in order. FP arguments
    // beyond v0-v7 would interleave with them on the stack and are refused.
    auto put_x = [&](U v) {
        if (nx < 8) { xr[nx++] = v; return; }
        if (ns >= 24) fail(ic, "more than 32 integer arguments");
        st[ns++] = v;
    };
    auto put_v = [&](U bits) { if (nv >= 8) fail(ic, "more than 8 FP register arguments"); std::memcpy(&vr[nv++], &bits, 8); };

    const bool ret_struct = !ic->ret_void && ic->ret.k == K::Struct;
    const bool ret_hidden = ret_struct && !win64_byval(ic->ret.size);  // Win64 hidden result pointer in RCX
    U retptr = 0;
    if (ret_hidden) retptr = slot_int(pos++);

    for (const Arg& a : ic->args) {
        const int p = pos++;
        switch (a.k) {
        case K::Int: put_x(slot_int(p)); break;
        case K::F32: put_v(slot_fp(p) & 0xffffffffu); break;
        case K::F64: put_v(slot_fp(p)); break;
        case K::Struct: {
            // Win64: sizes 1/2/4/8 travel as raw bits, everything else as a pointer to a caller-owned copy.
            u8 buf[4096];
            U src;
            if (win64_byval(a.size)) { const U bits = slot_int(p); std::memcpy(buf, &bits, 8); src = reinterpret_cast<U>(buf); }
            else src = slot_int(p);
            if (a.hfa) {
                const u32 step = a.hfa_f64 ? 8 : 4;
                if (nv + a.hfa > 8) fail(ic, "HFA argument does not fit in FP registers");
                for (int i = 0; i < a.hfa; ++i) {
                    U bits = 0;
                    std::memcpy(&bits, reinterpret_cast<const void*>(src + step * i), step);
                    put_v(bits);
                }
            } else if (a.size <= 16) {
                const int words = a.size <= 8 ? 1 : 2;
                if (nx < 8 && nx + words > 8) fail(ic, "composite argument split between registers and stack");
                for (int i = 0; i < words; ++i) {
                    U w = 0;
                    const u32 n = (i == 0) ? (a.size < 8 ? a.size : 8) : a.size - 8;
                    std::memcpy(&w, reinterpret_cast<const void*>(src + 8 * i), n);
                    put_x(w);
                }
            } else {
                put_x(src);  // AAPCS64: larger composites by reference to a copy (Win64 already made one)
            }
            break;
        }
        }
    }

    if ((hooks & H_SETRES) && nx >= 2) screen_set_resolution(xr[0], xr[1]);
#define URM_ARGS xr[0], xr[1], xr[2], xr[3], xr[4], xr[5], xr[6], xr[7], vr[0], vr[1], vr[2], vr[3], vr[4], vr[5],     vr[6], vr[7], st[0], st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8], st[9], st[10], st[11], st[12], st[13], st[14], st[15], st[16], st[17], st[18], st[19], st[20], st[21], st[22], st[23]
#define URM_SIG(R) R (*)(U, U, U, U, U, U, U, U, double, double, double, double, double, double, double, double,     U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U)
    if (ic->ret_void || ic->ret.k == K::Int) {
        c->r[0] = reinterpret_cast<URM_SIG(U)>(target)(URM_ARGS);
    } else if (ic->ret.k == K::F32) {
        const float f = reinterpret_cast<URM_SIG(float)>(target)(URM_ARGS);
        c->x[0] = V128{}; c->x[0].f[0] = f;
    } else if (ic->ret.k == K::F64) {
        const double d = reinterpret_cast<URM_SIG(double)>(target)(URM_ARGS);
        c->x[0] = V128{}; c->x[0].dd[0] = d;
    } else {
        u8 out[4096];
        const Arg& r = ic->ret;
        if (r.hfa && !r.hfa_f64) {
            const HF4 h = reinterpret_cast<URM_SIG(HF4)>(target)(URM_ARGS);
            std::memcpy(out, &h, sizeof h);
        } else if (r.hfa) {
            const HD4 h = reinterpret_cast<URM_SIG(HD4)>(target)(URM_ARGS);
            std::memcpy(out, &h, sizeof h);
        } else if (r.size <= 16) {
            const R16 h = reinterpret_cast<URM_SIG(R16)>(target)(URM_ARGS);
            std::memcpy(out, &h, sizeof h);
        } else if (r.size <= sizeof(Mid)) {
            const Mid m = reinterpret_cast<URM_SIG(Mid)>(target)(URM_ARGS);
            std::memcpy(out, m.b, r.size);
        } else {
            static thread_local Big big;  // AAPCS64 indirect result (x8)
            big = reinterpret_cast<URM_SIG(Big)>(target)(URM_ARGS);
            std::memcpy(out, big.b, r.size);
        }
        if (ret_hidden) {
            std::memcpy(reinterpret_cast<void*>(retptr), out, r.size);
            c->r[0] = retptr;
        } else {
            U bits = 0;
            std::memcpy(&bits, out, r.size);
            c->r[0] = bits;
        }
    }
#undef URM_ARGS
#undef URM_SIG
    if (hooks & H_RESOLUTIONS) c->r[0] = screen_resolutions(c->r[0]);
    if (hooks & H_STREAMING) c->r[0] = streaming_assets_path(c->r[0]);
    c->r[4] += 8;  // the callee's RET
}

} // namespace

void register_icall(U addr, const char* name) {
    auto* ic = new Icall();
    if (!name) name = "?";
    const std::size_t len = std::strlen(name) + 1;
    char* mem = static_cast<char*>(std::malloc(sizeof ic + len));
    std::memcpy(mem, &ic, sizeof ic);
    std::memcpy(mem + sizeof ic, name, len);
    ic->name = mem + sizeof ic;
    ic->hooks = hooks_of(ic->name);
    register_native(addr, icall_thunk, ic->name);
    g_count.fetch_add(1);
    if (std::strncmp(name, "UnityEngine.QualitySettings::set_globalTextureMipmapLimit", 57) == 0) g_texture_limit = addr;
    if (!g_current_resolution && std::strncmp(name, "UnityEngine.Screen::get_currentResolution_Injected", 50) == 0) {
        g_current_resolution = addr;
        const std::pair<const char*, U> ours[] = {
            {"UnityEngine.Screen::GetDisplayLayoutImpl", reinterpret_cast<U>(&display_layout)},
            {"UnityEngine.Screen::GetMainWindowDisplayInfo_Injected", reinterpret_cast<U>(&write_display)}};
        for (const auto& o : ours) {
            register_icall(o.second, o.first);
            api("il2cpp_add_internal_call", {reinterpret_cast<U>(o.first), o.second});
        }
    }
}
// The engine's own texture resolution setting: 0 full, 1 half... (main thread). False when the player has none.
bool texture_limit(int level) {
    if (!g_texture_limit) return false;
    reinterpret_cast<void (*)(int)>(g_texture_limit)(level);
    return true;
}
unsigned icall_count() { return g_count.load(); }

// Il2CppSetFindPlugInCallback = const Il2CppNativeChar* (*)(const Il2CppNativeChar*). The Windows GameAssembly
// passes and expects UTF-16 (wchar_t); the Android libunity callback takes and returns UTF-8 (char). The result
// is copied into a per-thread UTF-16 buffer that stays valid until the next call on the same thread (il2cpp uses
// it immediately to open the library).
void native_find_plugin_thunk(Ctx* c, U target) {
    typedef const char* (*Find)(const char*);
    const U in = c->r[1];
    U out = 0;
    if (in) {
        const std::string name = w2u(in);
        const char* r = reinterpret_cast<Find>(target)(name.c_str());
        if (r) {
            static thread_local std::u16string buf;
            buf = u2w(r);
            out = reinterpret_cast<U>(buf.c_str());
        }
    }
    c->r[0] = out;
    c->r[4] += 8;
}

} // namespace urm
