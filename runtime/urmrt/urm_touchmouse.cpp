// V20.1 — touch-driven Mouse for the Windows build's Input System on Android.
// V20.3 — touch controls for gameplay (virtual stick, look, buttons).
//
// The game's Input System (1.7.0, compiled for Windows) assumes a Mouse: AirlockInput.Update reads
// Mouse.current every frame and its UI pointer handling is mouse based. On Android the player reports a
// Keyboard and a Touchscreen but no Mouse, so Mouse.current stays null (NullReferenceException every frame).
//
// Contract: before each NativeInputSystem.NotifyUpdate that libunity invokes, this layer
//   1. once, adds a Mouse device through the game's own InputSystem.AddDevice(string layout, string name,
//      string variants) ("Mouse", "URM Touch Mouse");
//   2. scans the native event buffer for TouchState events ('STAT'/'TOUC') of the Touchscreen and appends events a
//      desktop would produce to the same buffer:
//      - cursor free (menus): the first finger is the mouse (position, movement, left button);
//      - cursor locked by the game (Cursor.lockState = Locked, gameplay): left side = virtual stick (W A S D of the
//        Keyboard the game's PlayerInput is paired with), on-screen buttons = their keys or the left button, anywhere
//        else = look (mouse movement) and a short tap = left click at the crosshair.
// The movement is computed from positions: the player leaves TouchState.delta at zero (Touchscreen fills it later).
// Nothing of the touch events is changed or removed: Touchscreen/EnhancedTouch keep working. Real keyboards, mice and
// gamepads are not affected.
// The controls are drawn by dev.urm.UrmControls (runtime/java), a view that takes no touches.
#include "urm_runtime.hpp"
#include "win32/w32.hpp"
#include <atomic>
#include <cmath>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>
#include <dirent.h>
#include <ctime>
#include <unistd.h>
#if defined(__ANDROID__)
#include <dlfcn.h>
#include <jni.h>
#endif

namespace urm {
bool settings_poll();                           // urm_dispatch.cpp
int setting_int(const char* name, int def);
bool texture_limit(int level);                  // urm_icall.cpp
namespace {

U il2(const char* fn, std::initializer_list<U> a) {
    U v[6] = {};
    int i = 0;
    for (U x : a) v[i++] = x;
    return invoke_guest(export_addr(fn), v, i);
}

constexpr u32 fourcc(char a, char b, char c, char d) {
    return (u32(u8(a)) << 24) | (u32(u8(b)) << 16) | (u32(u8(c)) << 8) | u32(u8(d));
}
constexpr u32 kSTAT = fourcc('S', 'T', 'A', 'T'), kTOUC = fourcc('T', 'O', 'U', 'C'), kMOUS = fourcc('M', 'O', 'U', 'S'),
              kKEYS = fourcc('K', 'E', 'Y', 'S');
constexpr int kEventHeader = 20;  // FourCC type @0, u16 size @4, u16 deviceId @6, double time @8, i32 eventId @16
constexpr int kMouseState = 30;   // position, delta, scroll (Vector2 each), u16 buttons, displayIndex, clickCount
constexpr int kKeyState = 14;     // one bit per UnityEngine.InputSystem.Key (110)

std::atomic<U> g_notify_update{0};     // MethodInfo* of NativeInputSystem.NotifyUpdate once seen
U g_input_image = 0;
int g_mouse_id = -1, g_touch_id = -1;
bool g_failed = false;

const char* cstr(U p) { return p ? reinterpret_cast<const char*>(p) : ""; }

U input_class(const char* name) {
    if (!g_input_image) {
        const U asmb = il2("il2cpp_domain_assembly_open", {il2("il2cpp_domain_get", {}), reinterpret_cast<U>("Unity.InputSystem")});
        g_input_image = asmb ? il2("il2cpp_assembly_get_image", {asmb}) : 0;
    }
    return g_input_image ? il2("il2cpp_class_from_name", {g_input_image, reinterpret_cast<U>("UnityEngine.InputSystem"),
                                                           reinterpret_cast<U>(name)}) : 0;
}

int device_id(U device) {
    if (!device) return -1;
    const U kl = il2("il2cpp_object_get_class", {device});
    for (U k = kl; k; k = il2("il2cpp_class_get_parent", {k})) {
        const U f = il2("il2cpp_class_get_field_from_name", {k, reinterpret_cast<U>("m_DeviceId")});
        if (f) return static_cast<int>(ld32(device + il2("il2cpp_field_get_offset", {f})));
    }
    return -1;
}

U static_current(const char* cls) {
    const U kl = input_class(cls);
    if (!kl) return 0;
    il2("il2cpp_runtime_class_init", {kl});
    const U f = il2("il2cpp_class_get_field_from_name", {kl, reinterpret_cast<U>("<current>k__BackingField")});
    const U st = ld64(kl + 0xb8);
    return f && st ? ld64(st + il2("il2cpp_field_get_offset", {f})) : 0;
}

// InputSystem.AddDevice(string layout, string name = null, string variants = null)
bool add_mouse() {
    const U sys = input_class("InputSystem");
    if (!sys) { log("touch mouse: InputSystem class not found"); return false; }
    const U str = il2("il2cpp_class_get_type", {il2("il2cpp_class_from_name", {il2("il2cpp_get_corlib", {}),
        reinterpret_cast<U>("System"), reinterpret_cast<U>("String")})});
    const U str_name = il2("il2cpp_type_get_name", {str});
    U method = 0;
    alignas(8) U iter = 0;
    while (const U m = il2("il2cpp_class_get_methods", {sys, reinterpret_cast<U>(&iter)})) {
        if (std::strcmp(cstr(il2("il2cpp_method_get_name", {m})), "AddDevice") != 0) continue;
        if (il2("il2cpp_method_get_param_count", {m}) != 3) continue;
        bool all_strings = true;
        for (U i = 0; i < 3; ++i) {
            const U pt = il2("il2cpp_method_get_param", {m, i});
            if (std::strcmp(cstr(il2("il2cpp_type_get_name", {pt})), cstr(str_name)) != 0) all_strings = false;
        }
        if (all_strings) { method = m; break; }
    }
    if (!method) { log("touch mouse: InputSystem.AddDevice(string,string,string) not found"); return false; }
    U args[3] = {il2("il2cpp_string_new", {reinterpret_cast<U>("Mouse")}), il2("il2cpp_string_new", {reinterpret_cast<U>("URM Touch Mouse")}), 0};
    alignas(8) U exc = 0;
    const U dev = il2("il2cpp_runtime_invoke", {method, 0, reinterpret_cast<U>(args), reinterpret_cast<U>(&exc)});
    if (exc || !dev) { log("touch mouse: AddDevice(\"Mouse\") failed (exception %#llx)", (unsigned long long)exc); return false; }
    g_mouse_id = device_id(dev);
    log("touch mouse: added Mouse device id %d; Mouse.current %s", g_mouse_id, static_current("Mouse") ? "set" : "still null");
    return g_mouse_id >= 0;
}

// The Keyboard the game listens to. Android reports several "keyboards" (headset jack, power keys, touch panel...) and
// PlayerInput is paired with one of them; events of any other are ignored by its actions.
int paired_keyboard() {
    const U kl = input_class("PlayerInput");
    const U st = kl ? ld64(kl + 0xb8) : 0;
    const U fc = kl ? il2("il2cpp_class_get_field_from_name", {kl, reinterpret_cast<U>("s_AllActivePlayersCount")}) : 0;
    const U fa = kl ? il2("il2cpp_class_get_field_from_name", {kl, reinterpret_cast<U>("s_AllActivePlayers")}) : 0;
    const U get = kl ? il2("il2cpp_class_get_method_from_name", {kl, reinterpret_cast<U>("get_devices"), 0}) : 0;
    if (st && fc && fa && get) {
        const int n = static_cast<int>(ld32(st + il2("il2cpp_field_get_offset", {fc})));
        const U arr = ld64(st + il2("il2cpp_field_get_offset", {fa}));
        for (int i = 0; arr && i < n; ++i) {
            const U pi = ld64(arr + 0x20 + 8 * static_cast<U>(i));
            if (!pi) continue;
            alignas(8) U exc = 0;
            const U devs = il2("il2cpp_runtime_invoke", {get, pi, 0, reinterpret_cast<U>(&exc)});  // ReadOnlyArray<InputDevice>
            if (exc || !devs) continue;
            const U a = ld64(devs + 0x10);
            const int start = static_cast<int>(ld32(devs + 0x18)), len = static_cast<int>(ld32(devs + 0x1c));
            for (int k = 0; a && k < len; ++k) {
                const U d = ld64(a + 0x20 + 8 * static_cast<U>(start + k));
                if (!d) continue;
                for (U c = il2("il2cpp_object_get_class", {d}); c; c = il2("il2cpp_class_get_parent", {c}))
                    if (std::strcmp(cstr(il2("il2cpp_class_get_name", {c})), "Keyboard") == 0) return device_id(d);
            }
        }
    }
    return device_id(static_current("Keyboard"));
}

// Runs Application.targetFrameRate = -1 once: the game may never set it, and the bridge turns it into the frame limit.
void default_frame_rate() {
    const U asmb = il2("il2cpp_domain_assembly_open", {il2("il2cpp_domain_get", {}), reinterpret_cast<U>("UnityEngine.CoreModule")});
    const U img = asmb ? il2("il2cpp_assembly_get_image", {asmb}) : 0;
    const U kl = img ? il2("il2cpp_class_from_name", {img, reinterpret_cast<U>("UnityEngine"), reinterpret_cast<U>("Application")}) : 0;
    const U m = kl ? il2("il2cpp_class_get_method_from_name", {kl, reinterpret_cast<U>("set_targetFrameRate"), 1}) : 0;
    if (!m) { log("Application.targetFrameRate not found"); return; }
    alignas(8) U exc = 0;
    int v = -1;
    U args[1] = {reinterpret_cast<U>(&v)};
    il2("il2cpp_runtime_invoke", {m, 0, reinterpret_cast<U>(args), reinterpret_cast<U>(&exc)});
}

int screen_size(const char* getter) {
    static U kl = 0;
    if (!kl) {
        const U asmb = il2("il2cpp_domain_assembly_open", {il2("il2cpp_domain_get", {}), reinterpret_cast<U>("UnityEngine.CoreModule")});
        const U img = asmb ? il2("il2cpp_assembly_get_image", {asmb}) : 0;
        kl = img ? il2("il2cpp_class_from_name", {img, reinterpret_cast<U>("UnityEngine"), reinterpret_cast<U>("Screen")}) : 0;
    }
    const U m = kl ? il2("il2cpp_class_get_method_from_name", {kl, reinterpret_cast<U>(getter), 0}) : 0;
    if (!m) return 0;
    alignas(8) U exc = 0;
    const U r = il2("il2cpp_runtime_invoke", {m, 0, 0, reinterpret_cast<U>(&exc)});
    return exc || !r ? 0 : static_cast<int>(ld32(r + 0x10));
}

// ---- events waiting for room in the player's buffer --------------------------------------------------------------
// An "Ended" that was dropped when the buffer was full left the button down and every later touch ignored.
struct Ev {
    double time;
    bool key, edge;                  // key: Keyboard state; edge: a press or release, never merged
    float x, y, dx, dy; bool down, right;   // Mouse
    u8 keys[kKeyState]; int device;  // Keyboard
};
std::vector<Ev> g_pending;
bool g_right = false;  // right mouse button
double g_time = 0;

void push_mouse(float x, float y, float dx, float dy, bool down, bool edge) {
    if (!edge && !g_pending.empty() && !g_pending.back().key && !g_pending.back().edge) {
        Ev& b = g_pending.back();
        b.time = g_time; b.x = x; b.y = y; b.dx += dx; b.dy += dy; b.down = down; b.right = g_right;
        return;
    }
    Ev e{};
    e.time = g_time; e.edge = edge; e.x = x; e.y = y; e.dx = dx; e.dy = dy; e.down = down; e.right = g_right;
    g_pending.push_back(e);
}

int ev_size(const Ev& e) { return (kEventHeader + 4 + (e.key ? kKeyState : kMouseState) + 3) & ~3; }

void write_event(U at, const Ev& e) {
    std::memset(reinterpret_cast<void*>(at), 0, static_cast<std::size_t>(ev_size(e)));
    st32(at, kSTAT);
    st16(at + 4, static_cast<u16>(kEventHeader + 4 + (e.key ? kKeyState : kMouseState)));
    st16(at + 6, static_cast<u16>(e.key ? e.device : g_mouse_id));
    std::memcpy(reinterpret_cast<void*>(at + 8), &e.time, 8);
    st32(at + 20, e.key ? kKEYS : kMOUS);
    const U s = at + 24;
    if (e.key) { std::memcpy(reinterpret_cast<void*>(s), e.keys, kKeyState); return; }
    std::memcpy(reinterpret_cast<void*>(s + 0), &e.x, 4);
    std::memcpy(reinterpret_cast<void*>(s + 4), &e.y, 4);
    std::memcpy(reinterpret_cast<void*>(s + 8), &e.dx, 4);
    std::memcpy(reinterpret_cast<void*>(s + 12), &e.dy, 4);
    st16(s + 24, static_cast<u16>((e.down ? 1 : 0) | (e.right ? 2 : 0)));  // MouseButton.Left, Right
}

// ---- gameplay controls -------------------------------------------------------------------------------------------
enum Key { K_None = 0, K_Tab = 3, K_A = 15, K_C = 17, K_M = 27, K_V = 36, K_X = 38, K_Z = 40, K_D = 18, K_E = 19, K_F = 20, K_P = 30, K_Q = 31, K_S = 33, K_W = 37,
           K_1 = 41, K_2, K_3, K_4, K_LeftShift = 51, K_Escape = 60, K_MouseLeft = 1000, K_Settings = 1001, K_Sabotage = 1002, K_MouseRight = 1003 };
// Centre in screen fractions (y from the top), radius in screen heights. The first kDrawn are drawn by UrmControls, in
// this order; the rest sit on icons the game draws itself.
struct Button { float x, y, r; int key; };
const Button kButtons[] = {
    // V22: USE moved above the game's own interact icon (MATCH SETTINGS in the lobby, index 13)
    {0.775f, 0.800f, 0.085f, K_MouseRight}, {0.912f, 0.600f, 0.075f, K_MouseLeft}, {0.695f, 0.720f, 0.055f, K_F},
    {0.695f, 0.905f, 0.055f, K_LeftShift}, {0.845f, 0.055f, 0.045f, K_Escape}, {0.795f, 0.055f, 0.042f, K_Settings},
    {0.745f, 0.055f, 0.042f, K_M}, {0.620f, 0.810f, 0.065f, K_Sabotage}, {0.850f, 0.600f, 0.070f, K_E},
    // the four sabotages, shown while the sabotage button is open
    {0.575f, 0.680f, 0.045f, K_Z}, {0.535f, 0.765f, 0.045f, K_X}, {0.535f, 0.860f, 0.045f, K_C}, {0.575f, 0.945f, 0.045f, K_V},
    // the game's own icons
    {0.905f, 0.800f, 0.095f, K_E},
    {0.905f, 0.055f, 0.055f, K_Q}, {0.967f, 0.055f, 0.055f, K_P}, {0.221f, 0.705f, 0.040f, K_Tab},
    {0.958f, 0.417f, 0.055f, K_1}, {0.975f, 0.500f, 0.028f, K_2}, {0.975f, 0.555f, 0.028f, K_3}, {0.975f, 0.611f, 0.028f, K_4}};
constexpr int kNButtons = sizeof kButtons / sizeof kButtons[0], kDrawn = 13, kSabotage = 9;  // 9..12: the sabotages
bool g_sabotage = false;
constexpr int kGear = 5;
constexpr float kStickX = 0.32f, kStickY = 0.78f, kStickR = 0.13f;  // resting place
float g_look = 0.6f, g_size = 1.f, g_alpha = 1.f;  // settings: sensitivity, size and opacity of the controls
constexpr int kFirstGame = kDrawn;  // buttons from here on sit on the game's own icons and keep their size
// V22: taken off the screen at the user's request: F (2), sabotage (7) and kill (8); with no sabotage button the four
// sabotages (9..12) never open either. Their keys still work from a keyboard.
constexpr bool hidden(int b) { return b == 2 || b == 7 || b == 8; }
float button_radius(int b) {
    if (hidden(b)) return 0;
    if (b >= kSabotage && b < kDrawn && !g_sabotage) return 0;
    return kButtons[b].r * (b < kFirstGame ? g_size : 1.f);
}

std::atomic<bool> g_locked{false};
bool g_mode_locked = false;
int g_w = 0, g_h = 0, g_keyboard = -1;

enum Role { R_None, R_Mouse, R_Stick, R_Look, R_Button };
struct Finger { int id; Role role; int button; float x, y, x0, y0, moved; double t0, seen; };
std::vector<Finger> g_fingers;
u8 g_keys[kKeyState];
bool g_left = false;
bool g_open_settings = false;
int g_tap_updates = 0;  // a tap keeps the button down for a few updates

bool held(int key) {
    for (const Finger& f : g_fingers)
        if (f.role == R_Button && kButtons[f.button].key == key) return true;
    return false;
}

void refresh_controls() {  // Keyboard and left button from the fingers on the screen
    u8 keys[kKeyState] = {};
    auto set = [&](int k) { keys[k >> 3] = static_cast<u8>(keys[k >> 3] | (1 << (k & 7))); };
    for (const Finger& f : g_fingers) {
        if (f.role == R_Button && kButtons[f.button].key < K_MouseLeft) set(kButtons[f.button].key);
        if (f.role == R_Stick) {
            const float dx = (f.x - f.x0) / (kStickR * static_cast<float>(g_h)), dy = (f.y - f.y0) / (kStickR * static_cast<float>(g_h));
            const float len = std::sqrt(dx * dx + dy * dy);
            if (len > 0.25f) {  // eight directions
                if (dx / len > 0.383f) set(K_D); else if (dx / len < -0.383f) set(K_A);
                if (dy / len > 0.383f) set(K_W); else if (dy / len < -0.383f) set(K_S);
            }
        }
    }
    if (std::memcmp(keys, g_keys, kKeyState) != 0) {
        bool pressed = false, was = false;
        for (int i = 0; i < kKeyState; ++i) { pressed |= keys[i] != 0; was |= g_keys[i] != 0; }
        if (pressed && !was) g_keyboard = paired_keyboard();
        std::memcpy(g_keys, keys, kKeyState);
        if (g_keyboard >= 0) {
            Ev e{};
            e.time = g_time; e.key = e.edge = true; e.device = g_keyboard;
            std::memcpy(e.keys, keys, kKeyState);
            g_pending.push_back(e);
        }
    }
    const bool left = g_mode_locked && (held(K_MouseLeft) || g_tap_updates > 0);
    const bool right = g_mode_locked && held(K_MouseRight);
    if (g_mode_locked && (left != g_left || right != g_right)) {
        g_left = left;
        g_right = right;
        push_mouse(static_cast<float>(g_w) / 2, static_cast<float>(g_h) / 2, 0, 0, left, true);
    }
}

void set_mode(bool locked) {
    // whatever was held in the old mode is released
    for (const Finger& f : g_fingers)
        if (f.role == R_Mouse) push_mouse(f.x, f.y, 0, 0, false, true);
    g_fingers.clear();
    g_tap_updates = 0;
    g_sabotage = false;
    refresh_controls();
    g_mode_locked = locked;
    g_w = screen_size("get_width");
    g_h = screen_size("get_height");
    log("touch controls: %s (%dx%d)", locked ? "gameplay" : "pointer", g_w, g_h);
}

void on_touch(int id, int phase, float x, float y) {
    auto it = g_fingers.begin();
    while (it != g_fingers.end() && it->id != id) ++it;
    if (phase == 1) {  // Began
        if (it != g_fingers.end()) return;
        Finger f{id, R_None, -1, x, y, x, y, 0, g_time, g_time};
        if (!g_mode_locked) {
            // a finger without events for 3 s whose end never arrived (focus lost) no longer owns the mouse
            bool busy = false;
            for (Finger& o : g_fingers)
                if (o.role == R_Mouse) { if (g_time - o.seen > 3.0) o.role = R_None; else busy = true; }
            const float gx = x - kButtons[kGear].x * static_cast<float>(g_w), gy = static_cast<float>(g_h) - y - kButtons[kGear].y * static_cast<float>(g_h);
            const float gr = button_radius(kGear) * static_cast<float>(g_h);
            if (g_w > 0 && gx * gx + gy * gy <= gr * gr) { f.role = R_Button; f.button = kGear; }
            else if (!busy) { f.role = R_Mouse; push_mouse(x, y, 0, 0, true, true); }
        } else {
            const float w = static_cast<float>(g_w), h = static_cast<float>(g_h), top = h - y;
            for (int b = 0; b < kNButtons && f.button < 0; ++b) {
                const float dx = x - kButtons[b].x * w, dy = top - kButtons[b].y * h, r = button_radius(b) * h;
                if (r > 0 && dx * dx + dy * dy <= r * r) { f.role = R_Button; f.button = b; }
            }
            bool stick = false;
            for (Finger& o : g_fingers) if (o.role == R_Stick) { if (g_time - o.seen > 10.0) o.role = R_None; else stick = true; }
            if (f.role == R_None) f.role = !stick && x < 0.45f * w && top > 0.25f * h ? R_Stick : R_Look;
        }
        g_fingers.push_back(f);
        refresh_controls();
        return;
    }
    if (it == g_fingers.end()) return;
    const float dx = x - it->x, dy = y - it->y;
    it->x = x; it->y = y; it->seen = g_time;
    it->moved += std::fabs(dx) + std::fabs(dy);
    const bool down = phase == 2 || phase == 5;  // Moved / Stationary
    const bool look = it->role == R_Look || (it->role == R_Button && (kButtons[it->button].key == K_MouseLeft || kButtons[it->button].key == K_MouseRight));
    if (it->role == R_Mouse) {
        push_mouse(x, y, dx, dy, down, !down);
    } else if (look && (dx != 0 || dy != 0)) {
        push_mouse(static_cast<float>(g_w) / 2, static_cast<float>(g_h) / 2, dx * g_look, dy * g_look, g_left, false);
    }
    if (!down) {
        if (it->role == R_Look && phase == 3 && g_time - it->t0 < 0.25 && it->moved < 0.03f * static_cast<float>(g_h)) g_tap_updates = 4;
        if (it->role == R_Button && phase == 3) {
            if (kButtons[it->button].key == K_Sabotage) g_sabotage = !g_sabotage;
            else if (it->button >= kSabotage && it->button < kDrawn) g_sabotage = false;  // chosen
        }
        if (it->role == R_Button && kButtons[it->button].key == K_Settings && phase == 3) g_open_settings = true;
        g_fingers.erase(it);
    }
    refresh_controls();
}

// ---- drawing -----------------------------------------------------------------------------------------------------
#if defined(__ANDROID__)
void draw_controls() {
    static std::vector<float> last;
    static jclass cls = nullptr;
    static jmethodID update = nullptr, settings = nullptr;
    static bool broken = false;
    if (broken) return;
    std::vector<float> v;
    v.push_back(g_mode_locked ? 1.f : 0.f);
    v.push_back(g_alpha);
    if (g_w > 0 && g_h > 0) {
        float bx = kStickX, by = kStickY, kx = 0, ky = 0, on = 0;
        u32 pressed = 0;
        for (const Finger& f : g_fingers) {
            if (f.role == R_Stick) {
                const float w = static_cast<float>(g_w), h = static_cast<float>(g_h);
                bx = f.x0 / w; by = 1 - f.y0 / h; on = 1;
                kx = (f.x - f.x0) / (kStickR * h); ky = -(f.y - f.y0) / (kStickR * h);
                const float len = std::sqrt(kx * kx + ky * ky);
                if (len > 1) { kx /= len; ky /= len; }
            }
            if (f.role == R_Button) pressed |= 1u << f.button;
        }
        for (float a : {bx, by, kStickR, kx, ky, on}) v.push_back(a);
        for (int b = 0; b < kDrawn; ++b)
            for (float a : {kButtons[b].x, kButtons[b].y, button_radius(b), (pressed >> b) & 1 ? 1.f : 0.f}) v.push_back(a);
    }
    if (v == last && !g_open_settings) return;
    if (v.size() < 3) return;
    static JavaVM* vm = []() -> JavaVM* {
        using GetVMs = jint (*)(JavaVM**, jsize, jsize*);
        GetVMs get = nullptr;
        if (void* h = dlopen("libnativehelper.so", RTLD_NOW)) get = reinterpret_cast<GetVMs>(dlsym(h, "JNI_GetCreatedJavaVMs"));
        if (!get) get = reinterpret_cast<GetVMs>(dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs"));
        JavaVM* r = nullptr;
        jsize n = 0;
        return get && get(&r, 1, &n) == JNI_OK && n > 0 ? r : nullptr;
    }();
    JNIEnv* env = nullptr;
    if (!vm || vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) { broken = true; log("touch controls: no JNI"); return; }
    env->PushLocalFrame(16);
    do {
        jclass up = env->FindClass("com/unity3d/player/UnityPlayer");
        if (env->ExceptionCheck() || !up) break;
        jobject act = env->GetStaticObjectField(up, env->GetStaticFieldID(up, "currentActivity", "Landroid/app/Activity;"));
        if (env->ExceptionCheck() || !act) break;
        if (!cls) {
            jclass c = env->FindClass("java/lang/Class");
            jobject loader = env->CallObjectMethod(env->GetObjectClass(act), env->GetMethodID(c, "getClassLoader", "()Ljava/lang/ClassLoader;"));
            if (env->ExceptionCheck() || !loader) {
                env->ExceptionClear();
                loader = env->CallObjectMethod(act, env->GetMethodID(env->GetObjectClass(act), "getClassLoader", "()Ljava/lang/ClassLoader;"));
            }
            if (env->ExceptionCheck() || !loader) break;
            jobject k = env->CallObjectMethod(loader, env->GetMethodID(env->GetObjectClass(loader), "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;"),
                                              env->NewStringUTF("dev.urm.UrmControls"));
            if (env->ExceptionCheck() || !k) break;
            cls = static_cast<jclass>(env->NewGlobalRef(k));
            update = env->GetStaticMethodID(cls, "update", "(Landroid/app/Activity;[F)V");
            if (env->ExceptionCheck() || !update) break;
            settings = env->GetStaticMethodID(cls, "settings", "(Landroid/app/Activity;)V");
            if (env->ExceptionCheck() || !settings) break;
        }
        jfloatArray a = env->NewFloatArray(static_cast<jsize>(v.size()));
        env->SetFloatArrayRegion(a, 0, static_cast<jsize>(v.size()), v.data());
        env->CallStaticVoidMethod(cls, update, act, a);
        if (g_open_settings && !env->ExceptionCheck()) env->CallStaticVoidMethod(cls, settings, act);
        g_open_settings = false;
    } while (false);
    if (env->ExceptionCheck() || !update) {
        env->ExceptionClear();
        broken = true;
        log("touch controls: dev.urm.UrmControls is not available; the controls work but are not drawn");
    }
    env->PopLocalFrame(nullptr);
    last = v;
}
#else
void draw_controls() {}
#endif

// ---- settings and graphics profiles --------------------------------------------------------------------------------
U pipeline_asset() {
    const U asmb = il2("il2cpp_domain_assembly_open", {il2("il2cpp_domain_get", {}), reinterpret_cast<U>("UnityEngine.CoreModule")});
    const U img = asmb ? il2("il2cpp_assembly_get_image", {asmb}) : 0;
    const U kl = img ? il2("il2cpp_class_from_name", {img, reinterpret_cast<U>("UnityEngine.Rendering"), reinterpret_cast<U>("GraphicsSettings")}) : 0;
    const U m = kl ? il2("il2cpp_class_get_method_from_name", {kl, reinterpret_cast<U>("get_currentRenderPipeline"), 0}) : 0;
    if (!m) return 0;
    alignas(8) U exc = 0;
    const U r = il2("il2cpp_runtime_invoke", {m, 0, 0, reinterpret_cast<U>(&exc)});
    return exc ? 0 : r;
}
U prop(U obj, const char* method, const void* value) {  // getter (value null) or setter of a property
    const U m = il2("il2cpp_class_get_method_from_name", {il2("il2cpp_object_get_class", {obj}), reinterpret_cast<U>(method), static_cast<U>(value ? 1 : 0)});
    if (!m) { log("settings: %s not found", method); return 0; }
    alignas(8) U exc = 0;
    U args[1] = {reinterpret_cast<U>(value)};
    const U r = il2("il2cpp_runtime_invoke", {m, obj, reinterpret_cast<U>(args), reinterpret_cast<U>(&exc)});
    if (exc) log("settings: %s threw", method);
    return exc ? 0 : r;
}
// Profiles change the live pipeline asset only (nothing is saved): 0 low, 1 medium, 2 high = the game's own values, 3 ultra.
void apply_graphics() {
    static U asset = 0;
    static float scale0 = 1, shadow0 = 0;
    static int msaa0 = 1, applied = -1;
    const U a = pipeline_asset();
    if (!a) return;
    const int q = setting_int("quality", 2);
    if (a == asset && q == applied) return;
    if (a != asset) {
        U r;
        if ((r = prop(a, "get_renderScale", nullptr))) std::memcpy(&scale0, reinterpret_cast<const void*>(r + 0x10), 4);
        if ((r = prop(a, "get_shadowDistance", nullptr))) std::memcpy(&shadow0, reinterpret_cast<const void*>(r + 0x10), 4);
        if ((r = prop(a, "get_msaaSampleCount", nullptr))) msaa0 = static_cast<int>(ld32(r + 0x10));
        log("graphics: the game's values: render scale %.2f, shadow distance %.1f, MSAA %d", scale0, shadow0, msaa0);
        asset = a;
        applied = 2;
        if (q == 2) return;
    }
    const float scale = q == 0 ? 0.6f : q == 1 ? 0.8f : q == 3 ? (scale0 > 1.f ? scale0 : 1.f) : scale0;
    const float shadow = q == 0 ? shadow0 * 0.25f : q == 1 ? shadow0 * 0.5f : shadow0;
    const int msaa = q == 0 ? 1 : q == 1 ? (msaa0 > 2 ? 2 : msaa0) : q == 3 ? 4 : msaa0;
    prop(a, "set_renderScale", &scale);
    prop(a, "set_shadowDistance", &shadow);
    prop(a, "set_msaaSampleCount", &msaa);
    applied = q;
    log("graphics: profile %d: render scale %.2f, shadow distance %.1f, MSAA %d", q, scale, shadow, msaa);
}
void settings_tick() {
    static int n = 0;
    if (n++ % 60) return;
    const bool changed = settings_poll();
    if (changed || n == 1) {
        g_look = 0.6f * static_cast<float>(setting_int("look", 100)) / 100.f;
        g_size = static_cast<float>(setting_int("size", 100)) / 100.f;
        g_alpha = static_cast<float>(setting_int("alpha", 100)) / 100.f;
        if (n > 1) default_frame_rate();
    }
    if (n > 600 || changed) apply_graphics();
    static int textures = 0;  // 0 full (the game's), 1 half resolution
    const int want = setting_int("textures", 0) ? 1 : 0;
    if (n > 600 && want != textures) {
        textures = want;
        log("graphics: textures at %s resolution: %s", want ? "half" : "full", texture_limit(want) ? "set" : "not supported");
    }
    if (g_w == 0 || n % 300 == 1) { g_w = screen_size("get_width"); g_h = screen_size("get_height"); }
}

// Tells Android how long a frame's work takes against its target, so that the CPU clock follows the game (ADPF, API 33).
void performance_hint() {
#if defined(__ANDROID__)
    using Manager = void* (*)();
    using Create = void* (*)(void*, const int32_t*, size_t, int64_t);
    using Report = int (*)(void*, int64_t);
    static Report report = nullptr;
    static Report target = nullptr;
    static void* session = nullptr;
    static int frames = 0, fps = 0;
    static long long cpu0 = 0;
    if (++frames < 600) return;  // once the player's threads exist
    const int want = setting_int("fps", 60);
    if (frames == 600) {
        void* h = dlopen("libandroid.so", RTLD_NOW);
        auto mgr = h ? reinterpret_cast<Manager>(dlsym(h, "APerformanceHint_getManager")) : nullptr;
        auto make = h ? reinterpret_cast<Create>(dlsym(h, "APerformanceHint_createSession")) : nullptr;
        report = h ? reinterpret_cast<Report>(dlsym(h, "APerformanceHint_reportActualWorkDuration")) : nullptr;
        target = h ? reinterpret_cast<Report>(dlsym(h, "APerformanceHint_updateTargetWorkDuration")) : nullptr;
        void* m = mgr ? mgr() : nullptr;
        std::vector<int32_t> tids{static_cast<int32_t>(gettid())};
        if (DIR* d = opendir("/proc/self/task")) {
            while (dirent* e = readdir(d)) {
                char p[64], name[32] = {};
                std::snprintf(p, sizeof p, "/proc/self/task/%.12s/comm", e->d_name);
                if (FILE* f = std::fopen(p, "r")) { if (!std::fgets(name, sizeof name, f)) name[0] = 0; std::fclose(f); }
                if (std::strncmp(name, "UnityGfx", 8) == 0 || std::strncmp(name, "Vulkan Sub", 10) == 0) tids.push_back(std::atoi(e->d_name));
            }
            closedir(d);
        }
        fps = want;
        if (m && make && report) session = make(m, tids.data(), tids.size(), 1000000000ll / want * 9 / 10);
        log("performance hint: %s, %zu threads, target %d fps", session ? "session open" : "not supported here", tids.size(), want);
    }
    if (!session) return;
    if (want != fps && target) { fps = want; target(session, 1000000000ll / want * 9 / 10); }
    timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    const long long cpu = ts.tv_sec * 1000000000ll + ts.tv_nsec;
    if (cpu0 && cpu > cpu0) report(session, cpu - cpu0);
    cpu0 = cpu;
#endif
}

// NativeInputEventBuffer { void* eventBuffer; int eventCount; int sizeInBytes; int capacityInBytes; }
void translate(U buffer) {
    if (!buffer) return;
    const U events = ld64(buffer);
    const int count = static_cast<int>(ld32(buffer + 8));
    int size = static_cast<int>(ld32(buffer + 12));
    const int cap = static_cast<int>(ld32(buffer + 16));
    if (!events || count < 0 || size < 0) return;
    if (g_locked.load() != g_mode_locked) set_mode(g_locked.load());
    U p = events;
    for (int i = 0; i < count; ++i) {
        const u32 type = ld32(p);
        const int esz = ld16(p + 4);
        const int dev = ld16(p + 6);
        if (esz < kEventHeader) break;
        // Our events carry the player's own clock: a device drops events older than its last one, so a wrong time kills it.
        double time;
        std::memcpy(&time, reinterpret_cast<const void*>(p + 8), 8);
        if (time > g_time && dev != g_mouse_id) g_time = time;
        if (type == kSTAT && ld32(p + 20) == kTOUC && esz >= 24 + 36) {
            const U t = p + 24;
            float x, y;
            std::memcpy(&x, reinterpret_cast<const void*>(t + 4), 4);
            std::memcpy(&y, reinterpret_cast<const void*>(t + 8), 4);
            // every touchscreen counts: the player adds one per Android input device (real panel, injected input)
            static int seen[8], nseen = 0;
            bool known = dev == g_touch_id;
            for (int k = 0; k < nseen; ++k) known |= seen[k] == dev;
            if (!known && nseen < 8) { seen[nseen++] = dev; log("touch mouse: touches also from device id %d", dev); }
            on_touch(static_cast<int>(ld32(t)) ^ (dev == g_touch_id ? 0 : dev << 20), ld8(t + 32), x, y);
        }
        p += static_cast<U>((esz + 3) & ~3);
    }
    if (g_tap_updates > 0 && --g_tap_updates == 0) refresh_controls();
    int added = 0;
    while (static_cast<std::size_t>(added) < g_pending.size()) {
        const Ev& e = g_pending[static_cast<std::size_t>(added)];
        if (size + ev_size(e) > cap) break;
        write_event(events + static_cast<U>(size), e);
        size += ev_size(e);
        ++added;
    }
    g_pending.erase(g_pending.begin(), g_pending.begin() + added);
    if (added) {
        st32(buffer + 8, static_cast<u32>(count + added));
        st32(buffer + 12, static_cast<u32>(size));
    }
    draw_controls();
}

} // namespace

// Cursor.lockState set by the game (urm_icall.cpp): CursorLockMode.Locked = 1
void touch_cursor_lock(int mode) { g_locked.store(mode == 1); }

// Called by the il2cpp_runtime_invoke export before the guest runs the method.
void touch_mouse_on_invoke(const U* av) {
    const U method = av[0];
    if (!method || g_failed) return;
    U known = g_notify_update.load(std::memory_order_relaxed);
    if (!known) {
        if (std::strcmp(cstr(ld64(method + 0x18)), "NotifyUpdate") != 0) return;
        const U kl = ld64(method + 0x20);
        if (!kl || std::strcmp(cstr(ld64(kl + 0x10)), "NativeInputSystem") != 0) return;
        g_notify_update.store(method);
        known = method;
        log("touch mouse: NativeInputSystem.NotifyUpdate invoked by the player");
        default_frame_rate();
    }
    if (method != known) return;
    if (g_mouse_id < 0) {
        const U ts = static_current("Touchscreen");
        if (!ts) return;  // no touchscreen yet: nothing to mirror
        g_touch_id = device_id(ts);
        if (static_current("Mouse")) { g_failed = true; log("touch mouse: a Mouse already exists; not adding one"); return; }
        if (!add_mouse()) { g_failed = true; return; }
        log("touch mouse: mirroring Touchscreen id %d", g_touch_id);
    }
    settings_tick();
    performance_hint();
    const U params = av[2];
    if (!params) return;
    const U bufp = ld64(params + 8);       // second argument: IntPtr eventBuffer (by reference in the args array)
    translate(bufp ? ld64(bufp) : 0);
}

} // namespace urm
