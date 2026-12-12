//
// Every call is answered by the official steam_api64.dll on the user's PC (tools/steambridge, host started by
// the Steam client for the app), through the authenticated and encrypted SteamBridge channel. Nothing is
// answered locally except what belongs to this process: the ManualDispatch queue (filled with the PC's
// callbacks) and the game's warning-hook pointer. Without the pairing file the DLL stays "not found", exactly
// as before (DllNotFoundException -> the game's own EntitlementFailure path).
//
// Pairing file: /storage/emulated/0/Android/data/<package>/files/steambridge.conf
//     endpoint=<ipv4>:<port>     (127.0.0.1:27060 with `adb reverse`, or the PC's Wi-Fi address)
//     psk=<64 hex digits>        (the key paired with the PC host)
#if __has_include("w32_steam_api_gen.inc")
#include "w32.hpp"
#include "sb_client.h"
#include "sb_forward.h"
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace urm {
namespace {

constexpr const char* DLL = "steam_api64.dll";

struct PSpec { uint8_t k; uint32_t size; uint8_t sign; int32_t count; };
struct FSpec {
    const char* name;
    uint8_t rk; uint32_t rsize; uint8_t rsign;
    uint8_t n;
    PSpec p[16];
    const char* unsupported;
};
using namespace sbf;
#define SB_FN(name, rk, rsize, rsign, n, ...) {name, rk, rsize, rsign, n, {__VA_ARGS__}, nullptr},
#define SB_FN_UNSUPPORTED(name, why) {name, 0, 0, 0, 0, {}, why},
const FSpec kFns[] = {
#include "w32_steam_api_gen.inc"
};
#undef SB_FN
#undef SB_FN_UNSUPPORTED
constexpr std::size_t kCount = sizeof(kFns) / sizeof(kFns[0]);

// ---------------------------------------------------------------- pairing and connection
struct Config { bool loaded = false, ok = false; std::string ip; int port = 0; uint8_t psk[32]{}; };
std::mutex g_mu;
Config g_cfg;
sb::Channel g_ch;
bool g_open = false;

std::string package_name() {
    char buf[256]{};
    if (FILE* f = std::fopen("/proc/self/cmdline", "rb")) { std::fread(buf, 1, sizeof buf - 1, f); std::fclose(f); }
    std::string s(buf);
    const auto colon = s.find(':');
    return colon == std::string::npos ? s : s.substr(0, colon);
}

const Config& config() {
    if (g_cfg.loaded) return g_cfg;
    g_cfg.loaded = true;
    const std::string path = "/storage/emulated/0/Android/data/" + package_name() + "/files/steambridge.conf";
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return g_cfg;
    char line[256];
    std::string endpoint, psk;
    while (std::fgets(line, sizeof line, f)) {
        std::string s(line);
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
        if (s.rfind("endpoint=", 0) == 0) endpoint = s.substr(9);
        else if (s.rfind("psk=", 0) == 0) psk = s.substr(4);
    }
    std::fclose(f);
    std::vector<uint8_t> key;
    const auto colon = endpoint.rfind(':');
    if (colon == std::string::npos || psk.size() != 64 || !sb::hex2bin(psk.c_str(), key) || key.size() != 32) {
        log("steam_api64: %s is malformed (endpoint=<ipv4>:<port>, psk=<64 hex>)", path.c_str());
        return g_cfg;
    }
    g_cfg.ip = endpoint.substr(0, colon);
    g_cfg.port = std::atoi(endpoint.c_str() + colon + 1);
    std::memcpy(g_cfg.psk, key.data(), 32);
    sb::wipe(key.data(), key.size());
    g_cfg.ok = g_cfg.port > 0 && g_cfg.port < 65536;
    log("steam_api64: SteamBridge forwarding configured (%s:%d)", g_cfg.ip.c_str(), g_cfg.port);
    return g_cfg;
}

void close_channel() {
    if (g_ch.s != SB_BAD_SOCK) sb_close(g_ch.s);
    g_ch.s = SB_BAD_SOCK;
    g_ch.nsend = g_ch.nrecv = 0;
    g_open = false;
}

// Caller holds g_mu. Returns false (and logs) when the PC host cannot be reached or rejects the pairing.
bool ensure_channel() {
    if (g_open) return true;
    const Config& c = config();
    if (!c.ok) return false;
    std::string why;
    if (!sb::open_channel(c.ip.c_str(), c.port, c.psk, g_ch, why)) {
        log("steam_api64: SteamBridge connection to %s:%d failed: %s", c.ip.c_str(), c.port, why.c_str());
        return false;
    }
    // Long calls (ticket issuance, the PC's confirmation dialog) must not cut the session.
    timeval tv{60, 0};
    setsockopt(g_ch.s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    g_open = true;
    log("steam_api64: SteamBridge session authenticated with the PC host");
    return true;
}

// Caller holds g_mu. One request/response; the channel is closed on any transport or authentication error.
bool rpc(const sb::Writer& w, std::vector<uint8_t>& resp) {
    if (!ensure_channel()) return false;
    if (sb::call(g_ch, w, resp)) return true;
    log("steam_api64: SteamBridge channel lost");
    close_channel();
    return false;
}

[[noreturn]] void stop(Ctx* c, const char* fmt, const char* name, const char* detail) {
    char msg[384];
    std::snprintf(msg, sizeof msg, fmt, name, detail);
    U ret_addr = c ? ld64(c->r[4]) : 0;
    fatal(c, ret_addr >= g_img ? ret_addr - g_img : 0, msg);
}

void note_unavailable(const char* name, const char* why) {
    static std::mutex mu;
    std::lock_guard<std::mutex> lk(mu);
    static std::map<std::string, int> seen;
    if (seen[name]++ < 3)
        log("steam_api64!%s: Steam session unavailable (%s); returning the zero value steam_api64 gives without a Steam pipe",
            name, why);
}

// ---------------------------------------------------------------- generic forwarding
U slot_raw(Ctx* c, int slot) { return arg(c, slot); }

uint64_t int_of(Ctx* c, int slot, const PSpec& p) {
    const U v = slot_raw(c, slot);
    switch (p.size) {
    case 1: return p.sign ? uint64_t(int64_t(int8_t(v))) : (v & 0xff);
    case 2: return p.sign ? uint64_t(int64_t(int16_t(v))) : (v & 0xffff);
    case 4: return p.sign ? uint64_t(int64_t(int32_t(v))) : (v & 0xffffffffu);
    default: return v;
    }
}

const char* intern(const std::string& s) {
    static std::set<std::string> pool;
    return pool.insert(s).first->c_str();
}

void forward(Ctx* c, const FSpec& f) {
    if (f.unsupported) {
        log("steam_api64!%s is not forwarded: %s", f.name, f.unsupported);
        stop(c, "steam_api64!%s called by the game but not forwarded (%s)", f.name, f.unsupported);
    }
    const bool hidden = f.rk == R_STRUCT && !(f.rsize == 1 || f.rsize == 2 || f.rsize == 4 || f.rsize == 8);
    const int off = hidden ? 1 : 0;
    U guest_ptr[16]{};
    uint32_t guest_len[16]{};
    sb::Writer w;
    w.u8(OP_FWD_CALL);
    w.str(f.name);
    w.u8(f.rk);
    w.u8(f.n);
    for (int i = 0; i < f.n; ++i) {
        const PSpec& p = f.p[i];
        const int slot = i + off;
        switch (p.k) {
        case P_INT: case P_OPAQUE:
            w.u8(T_VAL); w.u64(p.k == P_INT ? int_of(c, slot, p) : slot_raw(c, slot)); break;
        case P_F32: {
            uint32_t b = slot < 4 ? c->x[slot].d[0] : uint32_t(slot_raw(c, slot));
            w.u8(T_VAL); w.u64(b); break;
        }
        case P_F64: {
            uint64_t b = slot < 4 ? c->x[slot].q[0] : slot_raw(c, slot);
            w.u8(T_VAL); w.u64(b); break;
        }
        case P_STR: {
            const U s = slot_raw(c, slot);
            if (!s) { w.u8(T_NULL); break; }
            const auto* cs = reinterpret_cast<const char*>(s);
            const std::size_t len = strnlen(cs, MAX_BUFFER);
            w.u8(T_STR); w.bytes(cs, len); break;
        }
        case P_BYVAL:
            if (p.size == 1 || p.size == 2 || p.size == 4 || p.size == 8) { w.u8(T_VAL); w.u64(slot_raw(c, slot)); }
            else { const U s = slot_raw(c, slot); w.u8(T_IN); w.bytes(reinterpret_cast<const void*>(s), p.size); }
            break;
        case P_IN: case P_INOUT: case P_OUT: {
            const U ptr = slot_raw(c, slot);
            uint64_t count = 1;
            if (p.count >= 0) {
                const int64_t v = int64_t(int_of(c, p.count + off, f.p[p.count]));
                count = v > 0 ? uint64_t(v) : 0;
            }
            const uint64_t bytes = count * p.size;
            if (!ptr) { w.u8(T_NULL); break; }
            if (bytes > MAX_BUFFER) stop(c, "steam_api64!%s: %s exceeds the forwarding buffer limit", f.name, "an argument");
            guest_ptr[i] = ptr;
            guest_len[i] = uint32_t(bytes);
            if (p.k == P_OUT) { w.u8(T_OUT); w.u32(uint32_t(bytes)); }
            else { w.u8(p.k == P_IN ? T_IN : T_INOUT); w.bytes(reinterpret_cast<const void*>(ptr), bytes); }
            break;
        }
        default:
            stop(c, "steam_api64!%s: %s", f.name, "unknown parameter kind in the generated table");
        }
    }

    std::vector<uint8_t> resp;
    bool ok;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        ok = rpc(w, resp);
    }
    sb::Reader r(resp);
    const uint8_t st = ok ? r.u8() : ST_STEAM_UNAVAILABLE;
    if (!ok || st == ST_STEAM_UNAVAILABLE) {
        note_unavailable(f.name, ok ? "Steam is not running on the PC" : "PC host unreachable");
        sb::wipe(resp.data(), resp.size());
        if (hidden) { std::memset(reinterpret_cast<void*>(arg(c, 0)), 0, f.rsize); ret(c, arg(c, 0)); }
        else if (f.rk == R_F32 || f.rk == R_F64) { c->x[0].q[0] = 0; c->x[0].q[1] = 0; ret_void(c); }
        else ret(c, 0);
        return;
    }
    if (st != ST_OK) stop(c, "steam_api64!%s refused by the PC host (%s)", f.name,
                          st == ST_NOT_ALLOWED ? "not allowed" : "malformed request");

    // return value
    U rax = 0;
    switch (f.rk) {
    case R_VOID: break;
    case R_INT: case R_OPAQUE: rax = r.u64(); break;
    case R_F32: { const uint32_t b = r.u32(); c->x[0].q[0] = b; c->x[0].q[1] = 0; break; }
    case R_F64: { const uint64_t b = r.u64(); c->x[0].q[0] = b; c->x[0].q[1] = 0; break; }
    case R_STR: {
        const uint8_t present = r.u8();
        if (present) rax = reinterpret_cast<U>(intern(r.str()));
        break;
    }
    case R_INNER: {
        const int32_t index = int32_t(r.u32());
        const uint32_t offset = r.u32();
        if (index == -2 || index >= f.n || (index >= 0 && (!guest_ptr[index] || offset >= guest_len[index])))
            stop(c, "steam_api64!%s: %s", f.name, "returned a pointer outside the caller's memory");
        rax = index < 0 ? 0 : guest_ptr[index] + offset;
        break;
    }
    case R_STRUCT: {
        std::vector<uint8_t> b(f.rsize);
        if (r.need(f.rsize)) { std::memcpy(b.data(), r.p, f.rsize); r.p += f.rsize; r.n -= f.rsize; }
        if (hidden) { std::memcpy(reinterpret_cast<void*>(arg(c, 0)), b.data(), f.rsize); rax = arg(c, 0); }
        else std::memcpy(&rax, b.data(), f.rsize);
        break;
    }
    }
    // output memory
    for (int i = 0; i < f.n; ++i) {
        const PSpec& p = f.p[i];
        if ((p.k != P_INOUT && p.k != P_OUT) || !guest_ptr[i]) continue;
        auto data = r.bytes();
        if (!r.ok || data.size() != guest_len[i]) stop(c, "steam_api64!%s: %s", f.name, "output size mismatch from the PC host");
        std::memcpy(reinterpret_cast<void*>(guest_ptr[i]), data.data(), data.size());
        sb::wipe(data.data(), data.size());
    }
    if (!r.done()) stop(c, "steam_api64!%s: %s", f.name, "unexpected trailing data from the PC host");
    sb::wipe(resp.data(), resp.size());
    if (f.rk == R_F32 || f.rk == R_F64 || f.rk == R_VOID) ret_void(c);
    else ret(c, rax);
}

template <std::size_t I> void bridge(Ctx* c) { forward(c, kFns[I]); }
template <std::size_t... I> constexpr std::array<GuestFn, sizeof...(I)> make_bridges(std::index_sequence<I...>) {
    return {&bridge<I>...};
}
constexpr auto kBridges = make_bridges(std::make_index_sequence<kCount>{});

// Implemented below by hand (they act on this process's ManualDispatch queue).
bool overridden(const char* name) { return std::strcmp(name, "SteamAPI_ManualDispatch_GetAPICallResult") == 0; }

struct Registrar {
    Registrar() {
        for (std::size_t i = 0; i < kCount; ++i)
            if (!overridden(kFns[i].name)) new BridgeReg(DLL, kFns[i].name, kBridges[i]);
    }
} g_registrar;

// ---------------------------------------------------------------- ManualDispatch (queue of the PC's callbacks)
struct Callback { int user = 0, id = 0; std::vector<uint8_t> data; };
struct CallResult { int expected = 0; bool failed = false; std::vector<uint8_t> data; };
std::mutex g_qmu;  // the four below; taken alone or after g_mu, and never held during a request to the PC
std::deque<Callback> g_queue;
Callback g_current;
bool g_has_current = false;
std::map<uint64_t, CallResult> g_results;

}  // namespace

// Used by w32_native_plugins.cpp: steam_api64.dll opens only when the pairing file exists.
bool steam_forward_configured() {
    std::lock_guard<std::mutex> lk(g_mu);
    return config().ok;
}

W32(DLL, "SteamAPI_RestartAppIfNecessary") {
    const uint32_t app = uint32_t(arg(c, 0));
    sb::Writer w; w.u8(OP_FWD_RESTART); w.u32(app);
    std::vector<uint8_t> resp;
    bool ok;
    { std::lock_guard<std::mutex> lk(g_mu); ok = rpc(w, resp); }
    sb::Reader r(resp);
    bool restart = true;  // without an answer from the PC's Steam the original "restart needed" path is taken
    bool answered = false;
    if (ok && r.u8() == ST_OK) { restart = r.u8() != 0; answered = true; }
    else note_unavailable("SteamAPI_RestartAppIfNecessary", ok ? "host refused" : "PC host unreachable");
    log("steam_api64!SteamAPI_RestartAppIfNecessary(%u) -> %s (%s)", app, restart ? "true" : "false",
        answered ? "answered by the PC's steam_api64" : "no answer from the PC; original restart path");
    ret(c, restart ? 1 : 0);
}

W32(DLL, "SteamAPI_Init") {
    sb::Writer w; w.u8(OP_FWD_INIT);
    std::vector<uint8_t> resp;
    bool ok;
    { std::lock_guard<std::mutex> lk(g_mu); ok = rpc(w, resp); }
    sb::Reader r(resp);
    bool init = false;
    uint32_t app = 0;
    if (ok && r.u8() == ST_OK) { init = r.u8() != 0; app = r.u32(); }
    log("steam_api64!SteamAPI_Init -> %s (PC session app %u)", init ? "true" : "false", app);
    ret(c, init ? 1 : 0);
}

W32(DLL, "SteamAPI_Shutdown") {
    sb::Writer w; w.u8(OP_FWD_SHUTDOWN);
    std::vector<uint8_t> resp;
    std::lock_guard<std::mutex> lk(g_mu);
    rpc(w, resp);
    { std::lock_guard<std::mutex> q(g_qmu); g_queue.clear(); g_results.clear(); g_has_current = false; }
    close_channel();
    log("steam_api64!SteamAPI_Shutdown");
    ret_void(c);
}

W32(DLL, "SteamAPI_ManualDispatch_Init") {
    // The PC host's session already runs in ManualDispatch mode (SteamAPI_ManualDispatch_Init there).
    log("steam_api64!SteamAPI_ManualDispatch_Init: callbacks come from the PC session");
    ret_void(c);
}

// One pump of the PC's callbacks into g_queue. False when the PC host cannot be reached.
static bool pump(int32_t pipe) {
    sb::Writer w; w.u8(OP_FWD_PUMP); w.u32(uint32_t(pipe));
    std::vector<uint8_t> resp;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        if (!rpc(w, resp)) { note_unavailable("SteamAPI_ManualDispatch_RunFrame", "PC host unreachable"); return false; }
    }
    sb::Reader r(resp);
    const uint8_t st = r.u8();
    if (st != ST_OK) { note_unavailable("SteamAPI_ManualDispatch_RunFrame", "Steam is not running on the PC"); return true; }
    std::lock_guard<std::mutex> lk(g_qmu);
    const uint32_t count = r.u32();
    for (uint32_t i = 0; i < count && r.ok; ++i) {
        Callback cb;
        cb.user = int(r.u32()); cb.id = int(r.u32()); cb.data = r.bytes();
        if (r.u8()) {
            const uint64_t call = r.u64();
            CallResult res; res.expected = int(r.u32()); res.failed = r.u8() != 0; res.data = r.bytes();
            g_results[call] = std::move(res);
        }
        g_queue.push_back(std::move(cb));
    }
    if (!r.done()) log("steam_api64!SteamAPI_ManualDispatch_RunFrame: malformed callback batch from the PC host");
    return true;
}

// The game calls this every frame on its main thread. The request to the PC is made by a thread of this layer, at most
// 30 times a second and only after the game asked: the frame does not wait for the network, and an unreachable PC does
// not freeze the game. Callbacks reach the game in the PC's order, at the first frame after they arrive.
W32(DLL, "SteamAPI_ManualDispatch_RunFrame") {
    static std::mutex mu;
    static std::condition_variable cv;
    static bool asked = false, started = false;
    static int32_t pipe = 0;
    std::lock_guard<std::mutex> lk(mu);
    pipe = int32_t(arg(c, 0));
    asked = true;
    if (!started) {
        started = true;
        std::thread([] {
            for (;;) {
                int32_t p;
                {
                    std::unique_lock<std::mutex> l(mu);
                    cv.wait(l, [] { return asked; });
                    asked = false;
                    p = pipe;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(pump(p) ? 33 : 2000));
            }
        }).detach();
    }
    cv.notify_one();
    ret_void(c);
}

// bool GetNextCallback(HSteamPipe, CallbackMsg_t*) -- Win64 CallbackMsg_t {i32 user; i32 id; u8* data; i32 size}
W32(DLL, "SteamAPI_ManualDispatch_GetNextCallback") {
    const U msg = arg(c, 1);
    std::lock_guard<std::mutex> lk(g_qmu);
    if (g_queue.empty() || !msg) { ret(c, 0); return; }
    g_current = std::move(g_queue.front());
    g_queue.pop_front();
    g_has_current = true;
    st32(msg + 0, uint32_t(g_current.user));
    st32(msg + 4, uint32_t(g_current.id));
    st64(msg + 8, reinterpret_cast<U>(g_current.data.data()));
    st32(msg + 16, uint32_t(g_current.data.size()));
    ret(c, 1);
}

W32(DLL, "SteamAPI_ManualDispatch_FreeLastCallback") {
    std::lock_guard<std::mutex> lk(g_qmu);
    g_has_current = false;
    g_current.data.clear();
    ret_void(c);
}

// bool GetAPICallResult(HSteamPipe, SteamAPICall_t, void* out, int cb, int expected, bool* failed): the PC host
// fetched the result when the SteamAPICallCompleted_t callback was current; anything else is asked to the PC.
W32(DLL, "SteamAPI_ManualDispatch_GetAPICallResult") {
    const uint64_t call = arg(c, 1);
    const U out = arg(c, 2);
    const int cb = int(int32_t(arg(c, 3)));
    const int expected = int(int32_t(arg(c, 4)));
    const U failed = arg(c, 5);
    {
        std::lock_guard<std::mutex> lk(g_qmu);
        auto it = g_results.find(call);
        if (it != g_results.end() && it->second.expected == expected && out && cb >= int(it->second.data.size())) {
            std::memcpy(reinterpret_cast<void*>(out), it->second.data.data(), it->second.data.size());
            if (failed) st8(failed, it->second.failed ? 1 : 0);
            g_results.erase(it);
            ret(c, 1);
            return;
        }
    }
    for (std::size_t i = 0; i < kCount; ++i)
        if (std::strcmp(kFns[i].name, "SteamAPI_ManualDispatch_GetAPICallResult") == 0) { forward(c, kFns[i]); return; }
    stop(c, "steam_api64!%s: %s", "SteamAPI_ManualDispatch_GetAPICallResult", "missing from the generated table");
}

// The hook is a function of this process; Steam's warnings are printed by the PC host instead.
static void warning_hook(Ctx* c, const char* name) {
    log("steam_api64!%s: hook %#llx kept by the game; Steam warnings are logged by the PC host",
        name, static_cast<unsigned long long>(arg(c, 1)));
    ret_void(c);
}
W32(DLL, "SteamAPI_ISteamClient_SetWarningMessageHook") { warning_hook(c, "SteamAPI_ISteamClient_SetWarningMessageHook"); }
W32(DLL, "SteamAPI_ISteamUtils_SetWarningMessageHook") { warning_hook(c, "SteamAPI_ISteamUtils_SetWarningMessageHook"); }

}  // namespace urm

#else
namespace urm { bool steam_forward_configured() { return false; } }
#endif
