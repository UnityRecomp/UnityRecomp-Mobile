// UnityRecomp-SteamBridge host (Windows x64). Runs next to the official Steam client on the user's PC and answers
// a closed list of read-only Steamworks queries for an authenticated phone (see sb_proto.h).
//
//   sb_host --pair <psk-file>                         create a new PSK (DPAPI-protected file), print it once as hex
//   sb_host --dll <steam_api64.dll> --psk-file <f> [--port 27060] [--bind 127.0.0.1]
//           [--peer <phone-ip>] [--authorized-app 480] [--max-sessions N]
//   sb_host --selftest
//
// The Steam session belongs to this process and is created by the official steam_api64.dll exactly as for a game:
// either the Steam client launched this process for an app (SteamAppId in the environment), or a steam_appid.txt
// is present in the working directory (Valve's developer mechanism, used here only for the public app 480).
// The host never picks the app id, never stores or sees the Steam password, and never invents an answer.
#define WIN32_LEAN_AND_MEAN
#include "sb_proto.h"
#include "sb_forward.h"
#include <windows.h>
#include <deque>
#include <bcrypt.h>
#include <dpapi.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <set>
#include <string>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

using namespace sb;

// Steamworks SDK 1.57, steam_api_internal.h and isteamuser.h (Win64 packing).
struct CallbackMsg {
    int user;
    int id;
    const uint8_t* data;
    int size;
};
struct TicketResponse { uint32_t handle; int result; };
struct NetworkingIPAddr { uint8_t address[16]; uint16_t port; };
static_assert(sizeof(CallbackMsg) == 24 && sizeof(TicketResponse) == 8);
static_assert(sizeof(NetworkingIPAddr) == 18);
constexpr int TICKET_RESPONSE = 163, STEAM_SHUTDOWN = 704, STEAM_RESULT_OK = 1;

static void logf(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    SYSTEMTIME t; GetLocalTime(&t);
    std::printf("[%02d:%02d:%02d.%03d] ", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    std::vprintf(fmt, ap); std::printf("\n"); std::fflush(stdout);
    va_end(ap);
}

// ---------------------------------------------------------------- official steam_api64.dll (flat API, SDK of the game)
struct SteamApi {
    HMODULE dll = nullptr;
    bool (*Init)() = nullptr;
    void (*Shutdown)() = nullptr;
    bool (*IsSteamRunning)() = nullptr;
    int (*GetPipe)() = nullptr;
    void (*DispatchInit)() = nullptr;
    void (*RunFrame)(int) = nullptr;
    bool (*NextCallback)(int, CallbackMsg*) = nullptr;
    void (*FreeCallback)(int) = nullptr;
    void* (*User)() = nullptr;      // SteamAPI_SteamUser_v023
    void* (*Apps)() = nullptr;      // SteamAPI_SteamApps_v008
    void* (*Utils)() = nullptr;     // SteamAPI_SteamUtils_v010
    void* (*Friends)() = nullptr;   // SteamAPI_SteamFriends_v017
    uint64_t (*GetSteamID)(void*) = nullptr;
    bool (*BLoggedOn)(void*) = nullptr;
    uint32_t (*GetAuthSessionTicket)(void*, void*, int, uint32_t*, const void*) = nullptr;
    void (*CancelAuthTicket)(void*, uint32_t) = nullptr;
    bool (*BIsSubscribed)(void*) = nullptr;
    bool (*BIsSubscribedApp)(void*, uint32_t) = nullptr;
    uint32_t (*GetAppID)(void*) = nullptr;
    const char* (*GetPersonaName)(void*) = nullptr;
    const char* (*GetCurrentGameLanguage)(void*) = nullptr;
    bool (*ParseAddress)(NetworkingIPAddr*, const char*) = nullptr;
    void (*FormatAddress)(NetworkingIPAddr*, char*, uint32_t, bool) = nullptr;
    bool (*IsIPv4)(NetworkingIPAddr*) = nullptr;
    uint32_t (*GetIPv4)(NetworkingIPAddr*) = nullptr;
    bool (*RestartAppIfNecessary)(uint32_t) = nullptr;
    bool (*GetAPICallResult)(int, uint64_t, void*, int, int, bool*) = nullptr;

    template <class F> bool get(F& f, const char* n) { f = reinterpret_cast<F>(GetProcAddress(dll, n)); if (!f) logf("missing export %s", n); return f != nullptr; }
    bool load(const char* path) {
        dll = LoadLibraryA(path);
        if (!dll) { logf("LoadLibrary(%s) failed: %lu", path, GetLastError()); return false; }
        return get(Init, "SteamAPI_Init") & get(Shutdown, "SteamAPI_Shutdown") & get(IsSteamRunning, "SteamAPI_IsSteamRunning") &
               get(GetPipe, "SteamAPI_GetHSteamPipe") & get(DispatchInit, "SteamAPI_ManualDispatch_Init") &
               get(RunFrame, "SteamAPI_ManualDispatch_RunFrame") & get(NextCallback, "SteamAPI_ManualDispatch_GetNextCallback") &
               get(FreeCallback, "SteamAPI_ManualDispatch_FreeLastCallback") &
               get(User, "SteamAPI_SteamUser_v023") & get(Apps, "SteamAPI_SteamApps_v008") &
               get(Utils, "SteamAPI_SteamUtils_v010") & get(Friends, "SteamAPI_SteamFriends_v017") &
               get(GetSteamID, "SteamAPI_ISteamUser_GetSteamID") & get(BLoggedOn, "SteamAPI_ISteamUser_BLoggedOn") &
               get(GetAuthSessionTicket, "SteamAPI_ISteamUser_GetAuthSessionTicket") & get(CancelAuthTicket, "SteamAPI_ISteamUser_CancelAuthTicket") &
               get(BIsSubscribed, "SteamAPI_ISteamApps_BIsSubscribed") & get(BIsSubscribedApp, "SteamAPI_ISteamApps_BIsSubscribedApp") &
               get(GetAppID, "SteamAPI_ISteamUtils_GetAppID") & get(GetPersonaName, "SteamAPI_ISteamFriends_GetPersonaName") &
               get(GetCurrentGameLanguage, "SteamAPI_ISteamApps_GetCurrentGameLanguage") &
               get(ParseAddress, "SteamAPI_SteamNetworkingIPAddr_ParseString") &
               get(FormatAddress, "SteamAPI_SteamNetworkingIPAddr_ToString") &
               get(IsIPv4, "SteamAPI_SteamNetworkingIPAddr_IsIPv4") & get(GetIPv4, "SteamAPI_SteamNetworkingIPAddr_GetIPv4") &
               get(RestartAppIfNecessary, "SteamAPI_RestartAppIfNecessary") &
               get(GetAPICallResult, "SteamAPI_ManualDispatch_GetAPICallResult");
    }
};
static SteamApi g_api;
static bool g_steam_ok = false;
static uint8_t g_launch = LAUNCH_NONE;
static uint32_t g_allowed_app = SPACEWAR_APPID;
static bool g_legacy_identity = true;
static std::set<uint32_t> g_tickets;
// Forwarding (V19.9, personal use): callbacks are kept for the phone instead of being discarded here.
static bool g_forward = false;
static bool g_confirm = true;
static bool g_fwd_session = false;
struct QueuedCallback {
    int user = 0, id = 0;
    std::vector<uint8_t> data;
    bool has_result = false;
    uint64_t call = 0;
    int expected = 0;
    bool failed = false;
    std::vector<uint8_t> result;
};
static std::deque<QueuedCallback> g_queue;
constexpr size_t MAX_QUEUE = 4096;

static void cancel_tickets() {
    if (g_steam_ok && g_api.IsSteamRunning()) {
        if (void* user = g_api.User())
            for (const uint32_t ticket : g_tickets) g_api.CancelAuthTicket(user, ticket);
    }
    g_tickets.clear();
}

static void shutdown_steam() {
    cancel_tickets();
    g_api.Shutdown();
    g_steam_ok = false;
}

static uint8_t detect_launch_mode() {
    if (FILE* f = std::fopen("steam_appid.txt", "rb")) {
        char id[16]{};
        const size_t n = std::fread(id, 1, sizeof id, f);
        std::fclose(f);
        const bool spacewar_file = (n == 3 && std::memcmp(id, "480", 3) == 0) ||
            (n == 4 && std::memcmp(id, "480\n", 4) == 0) ||
            (n == 5 && std::memcmp(id, "480\r\n", 5) == 0);
        return g_allowed_app == SPACEWAR_APPID && spacewar_file ? LAUNCH_DEV_APPID_FILE : LAUNCH_NONE;
    }
    char v[32];
    const DWORD n = GetEnvironmentVariableA("SteamAppId", v, sizeof v);
    if (n > 0 && n < sizeof v && std::to_string(g_allowed_app) == v) return LAUNCH_STEAM;
    return LAUNCH_NONE;
}
static bool ensure_steam() {
    if (g_steam_ok && !g_api.IsSteamRunning()) shutdown_steam();
    if (g_steam_ok) return true;
    g_launch = detect_launch_mode();
    if (g_launch == LAUNCH_NONE) { logf("no Steam launch context (not started by Steam, no steam_appid.txt)"); return false; }
    if (!g_api.IsSteamRunning()) { logf("Steam client is not running"); return false; }
    g_steam_ok = g_api.Init();
    logf("SteamAPI_Init -> %s (launch mode %s)", g_steam_ok ? "true" : "false", g_launch == LAUNCH_STEAM ? "steam" : "dev steam_appid.txt");
    if (g_steam_ok) {
        void* utils = g_api.Utils();
        if (!utils || !g_api.User() || !g_api.Apps() || !g_api.GetPipe() || g_api.GetAppID(utils) != g_allowed_app) {
            shutdown_steam();
            return false;
        }
        g_api.DispatchInit();
    }
    return g_steam_ok;
}

static void pump_callbacks(uint32_t ticket = 0, int* result = nullptr) {
    if (!g_steam_ok) return;
    if (!g_api.IsSteamRunning()) { shutdown_steam(); return; }
    const int pipe = g_api.GetPipe();
    g_api.RunFrame(pipe);
    CallbackMsg msg{};
    while (g_api.NextCallback(pipe, &msg)) {
        if (g_forward && g_fwd_session && msg.data && msg.size >= 0) {
            QueuedCallback q;
            q.user = msg.user; q.id = msg.id;
            q.data.assign(msg.data, msg.data + msg.size);
            // SteamAPICallCompleted_t {u64 call; int callback; u32 size}: fetch the call result while it is
            // current, as steam_api's own dispatcher does, so the phone can ask for it later.
            if (msg.id == int(sbf::STEAM_API_CALL_COMPLETED) && msg.size >= 16) {
                uint64_t call; int expected; uint32_t size;
                std::memcpy(&call, msg.data, 8); std::memcpy(&expected, msg.data + 8, 4); std::memcpy(&size, msg.data + 12, 4);
                if (size <= sbf::MAX_BUFFER) {
                    std::vector<uint8_t> buf(size);
                    bool failed = false;
                    if (g_api.GetAPICallResult(pipe, call, buf.data(), int(size), expected, &failed)) {
                        q.has_result = true; q.call = call; q.expected = expected; q.failed = failed; q.result = std::move(buf);
                    }
                }
            }
            if (g_queue.size() >= MAX_QUEUE) { logf("callback queue full: oldest callback %d dropped", g_queue.front().id); g_queue.pop_front(); }
            g_queue.push_back(std::move(q));
        }
        if (ticket && msg.id == TICKET_RESPONSE && msg.data && msg.size == sizeof(TicketResponse)) {
            TicketResponse response;
            std::memcpy(&response, msg.data, sizeof response);
            if (response.handle == ticket) *result = response.result;
        }
        g_api.FreeCallback(pipe);
        if (msg.id == STEAM_SHUTDOWN) { shutdown_steam(); break; }
    }
}

// ---------------------------------------------------------------- PSK storage (DPAPI, current Windows user)
static bool rnd(uint8_t* p, size_t n) { return BCryptGenRandom(nullptr, p, ULONG(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0; }
static bool psk_save(const char* path, const uint8_t psk[32]) {
    DATA_BLOB in{32, const_cast<BYTE*>(psk)}, out{};
    if (!CryptProtectData(&in, L"UnityRecomp-SteamBridge PSK", nullptr, nullptr, nullptr, 0, &out)) return false;
    FILE* f = std::fopen(path, "wb");
    if (!f) { LocalFree(out.pbData); return false; }
    const bool written = std::fwrite(out.pbData, 1, out.cbData, f) == out.cbData;
    const bool closed = std::fclose(f) == 0;
    LocalFree(out.pbData);
    return written && closed;
}
static bool psk_load(const char* path, uint8_t psk[32]) {
    FILE* f = std::fopen(path, "rb");
    if (!f) return false;
    std::vector<uint8_t> buf(4096);
    const size_t n = std::fread(buf.data(), 1, buf.size(), f);
    std::fclose(f);
    DATA_BLOB in{DWORD(n), buf.data()}, out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, 0, &out)) return false;
    const bool ok = out.cbData == 32;
    if (ok) std::memcpy(psk, out.pbData, 32);
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return ok;
}

// ---------------------------------------------------------------- session
static bool handshake(sb_sock s, const uint8_t psk[32], Channel& ch, const char** why) {
    uint8_t hello[4 + 32], cn[32], sn[32], mac[32];
    if (!recv_all(s, hello, sizeof hello) || std::memcmp(hello, "SBv1", 4) != 0) { *why = "bad hello"; return false; }
    std::memcpy(cn, hello + 4, 32);
    if (!rnd(sn, 32)) { *why = "rng"; return false; }
    proof(psk, "sb-server", cn, sn, mac);
    uint8_t reply[64];
    std::memcpy(reply, sn, 32); std::memcpy(reply + 32, mac, 32);
    if (!send_all(s, reply, 64)) { *why = "send"; return false; }
    uint8_t theirs[32], want[32];
    if (!recv_all(s, theirs, 32)) { *why = "closed during handshake"; return false; }
    proof(psk, "sb-client", cn, sn, want);
    if (!ct_equal(theirs, want, 32)) { *why = "client proof rejected (wrong pairing key)"; return false; }
    ch.s = s;
    derive_keys(psk, cn, sn, ch.krecv, ch.ksend);  // host receives c2s, sends s2c
    return true;
}

static std::vector<uint8_t> handle(const std::vector<uint8_t>& req, bool& bye) {
    Reader r(req);
    Writer w;
    const uint8_t op = r.u8();
    auto unavailable = [&]() { w.b.clear(); w.u8(ST_STEAM_UNAVAILABLE); return w.b; };
    auto denied = [&]() { w.u8(ST_NOT_ALLOWED); return w.b; };
    if (!r.ok) { w.u8(ST_BAD_REQUEST); return w.b; }
    if (op >= sbf::OP_FWD_CALL && op <= sbf::OP_FWD_PUMP && !g_forward) { w.u8(ST_NOT_ALLOWED); return w.b; }
    switch (op) {
    case sbf::OP_FWD_INIT: {
        if (!r.done()) break;
        const bool ok = ensure_steam();
        w.u8(ST_OK); w.u8(ok); w.u32(ok ? g_api.GetAppID(g_api.Utils()) : 0);
        logf("forward: SteamAPI_Init -> %s", ok ? "true" : "false");
        return w.b;
    }
    case sbf::OP_FWD_RESTART: {
        const uint32_t app = r.u32();
        if (!r.done()) break;
        // The official export is called only in the session the Steam client started for exactly this app
        // (there it answers "no restart needed"). Anywhere else it would start the Windows build on this PC:
        // the phone is told "restart needed" and the game ends as the original would without Steam.
        bool restart = true;
        if (ensure_steam() && g_launch == LAUNCH_STEAM && app == g_allowed_app) restart = g_api.RestartAppIfNecessary(app);
        w.u8(ST_OK); w.u8(restart);
        logf("forward: SteamAPI_RestartAppIfNecessary(%u) -> %s", app, restart ? "true" : "false");
        return w.b;
    }
    case sbf::OP_FWD_SHUTDOWN:
        if (!r.done()) break;
        logf("forward: SteamAPI_Shutdown");
        g_queue.clear();
        if (g_steam_ok) shutdown_steam();
        w.u8(ST_OK);
        return w.b;
    case sbf::OP_FWD_PUMP: {
        const int pipe = int(r.u32());
        if (!r.done()) break;
        if (!ensure_steam()) return unavailable();
        if (pipe != g_api.GetPipe()) { w.u8(ST_BAD_REQUEST); return w.b; }
        pump_callbacks();
        w.u8(ST_OK);
        const size_t count_at = w.b.size();
        w.u32(0);
        uint32_t count = 0;
        while (!g_queue.empty()) {
            const auto& q = g_queue.front();
            if (w.b.size() + q.data.size() + q.result.size() + 64 > sb::Channel::MAX_FRAME - 64) break;
            w.u32(uint32_t(q.user)); w.u32(uint32_t(q.id)); w.bytes(q.data.data(), q.data.size());
            w.u8(q.has_result);
            if (q.has_result) { w.u64(q.call); w.u32(uint32_t(q.expected)); w.u8(q.failed); w.bytes(q.result.data(), q.result.size()); }
            g_queue.pop_front();
            ++count;
        }
        std::memcpy(w.b.data() + count_at, &count, 4);
        return w.b;
    }
    case sbf::OP_FWD_CALL: {
        if (!ensure_steam()) return unavailable();
        std::string name;
        std::vector<uint8_t> out;
        const Status st = sbf::forward_call(g_api.dll, req.data() + 1, req.size() - 1, out, name);
        if (st != ST_OK) {
            logf("forward: %s refused (status %u)", name.empty() ? "?" : name.c_str(), st);
            w.b.clear(); w.u8(st); return w.b;
        }
        return out;
    }
    case OP_PING: { const uint64_t t = r.u64(); if (!r.done()) break; w.u8(ST_OK); w.u64(t); return w.b; }
    case OP_BYE: if (!r.done()) break; bye = true; w.u8(ST_OK); return w.b;
    case OP_SESSION_STATE:
        if (!r.done()) break;
        if (!ensure_steam()) return unavailable();
        w.u8(ST_OK); w.u32(g_allowed_app);
        w.u8(g_api.BLoggedOn(g_api.User()));
        w.u8(g_api.BIsSubscribed(g_api.Apps()));
        return w.b;
    case OP_GAME_LANGUAGE: {
        if (!r.done()) break;
        if (!ensure_steam()) return unavailable();
        const char* language = g_api.GetCurrentGameLanguage(g_api.Apps());
        if (!language || !*language) return unavailable();
        w.u8(ST_OK); w.str(language);
        return w.b;
    }
    case OP_FORMAT_ENDPOINT: {
        const auto input = r.str();
        if (!r.done() || input.empty() || input.size() >= 48 || input.find('\0') != std::string::npos) break;
        NetworkingIPAddr address{};
        if (!g_api.ParseAddress(&address, input.c_str())) break;
        char canonical[48]{};
        g_api.FormatAddress(&address, canonical, sizeof canonical, true);
        w.u8(ST_OK); w.str(canonical); w.u8(g_api.IsIPv4(&address)); w.u32(g_api.GetIPv4(&address));
        return w.b;
    }
    case OP_HELLO: {
        if (!r.done()) break;
        if (!g_legacy_identity) return denied();
        const bool running = g_api.IsSteamRunning();
        if (!ensure_steam()) {
            w.u8(ST_STEAM_UNAVAILABLE); w.u32(0); w.u8(running); w.u8(0); w.u8(g_launch); w.u64(0); w.str("");
            return w.b;
        }
        void* user = g_api.User();
        const uint64_t id = g_api.GetSteamID(user);
        w.u8(ST_OK);
        w.u32(g_api.GetAppID(g_api.Utils()));
        w.u8(running); w.u8(g_api.BLoggedOn(user)); w.u8(g_launch);
        w.u64(id);
        void* friends = g_api.Friends();
        const char* name = friends ? g_api.GetPersonaName(friends) : nullptr;
        w.str(name ? name : "");
        return w.b;
    }
    case OP_RESTART_CHECK: {
        // SteamAPI_RestartAppIfNecessary(app) semantics evaluated for the host's own session: "false" (no restart
        // needed) only when Steam is initialised in a launch context for exactly that app. The phone is never told
        // "false" for an app the Steam client did not open here. Calling the export itself would make Steam launch
        // the Windows build on the PC, which is not what is being asked.
        const uint32_t app = r.u32();
        if (!r.done()) break;
        if (!g_legacy_identity) return denied();
        if (!ensure_steam()) return unavailable();
        const uint32_t session_app = g_api.GetAppID(g_api.Utils());
        w.u8(ST_OK); w.u8(session_app == app ? 0 : 1);
        logf("RESTART_CHECK app %u (session app %u) -> restart_needed %d", app, session_app, session_app == app ? 0 : 1);
        return w.b;
    }
    case OP_IS_SUBSCRIBED: {
        if (!r.done()) break;
        if (!ensure_steam()) return unavailable();
        const bool v = g_api.BIsSubscribed(g_api.Apps());
        w.u8(ST_OK); w.u8(v);
        logf("BIsSubscribed -> %d", v);
        return w.b;
    }
    case OP_IS_SUBSCRIBED_APP: {
        const uint32_t app = r.u32();
        if (!r.done()) break;
        if (app != g_allowed_app) return denied();
        if (!ensure_steam()) return unavailable();
        const bool v = g_api.BIsSubscribedApp(g_api.Apps(), app);
        w.u8(ST_OK); w.u8(v);
        logf("BIsSubscribedApp(%u) -> %d", app, v);
        return w.b;
    }
    case OP_SESSION_TICKET: {
        const uint32_t expected = r.done() && g_legacy_identity && g_allowed_app == SPACEWAR_APPID
            ? SPACEWAR_APPID : r.u32();
        if (!r.done()) break;
        if (expected != g_allowed_app) return denied();
        if (g_tickets.size() >= 4) return denied();
        if (!ensure_steam() || !g_api.BLoggedOn(g_api.User()) || !g_api.BIsSubscribed(g_api.Apps())) return unavailable();
        uint8_t buf[2048]; uint32_t len = 0;
        const uint32_t h = g_api.GetAuthSessionTicket(g_api.User(), buf, sizeof buf, &len, nullptr);
        if (h) g_tickets.insert(h);
        int result = 0;
        const ULONGLONG deadline = GetTickCount64() + 2500;
        while (h && len && len <= sizeof buf && g_steam_ok && GetTickCount64() < deadline) {
            pump_callbacks(h, &result);
            if (result || !g_steam_ok) break;
            Sleep(10);
        }
        if (!g_steam_ok || !h || !len || len > sizeof buf || result != STEAM_RESULT_OK) {
            if (g_tickets.erase(h)) g_api.CancelAuthTicket(g_api.User(), h);
            wipe(buf, sizeof buf);
            return unavailable();
        }
        w.u8(ST_OK); w.u32(h); w.bytes(buf, len);
        wipe(buf, sizeof buf);
        return w.b;
    }
    case OP_CANCEL_TICKET: {
        const uint32_t h = r.u32();
        if (!r.done()) break;
        if (!ensure_steam()) return unavailable();
        if (!g_tickets.erase(h)) return denied();
        g_api.CancelAuthTicket(g_api.User(), h);
        w.u8(ST_OK);
        return w.b;
    }
    default:
        w.u8(ST_NOT_ALLOWED);
        logf("operation %u refused (not in the allowed list)", op);
        return w.b;
    }
    w.b.clear(); w.u8(ST_BAD_REQUEST);
    return w.b;
}

static bool confirm_session() {
    if (!g_confirm) return true;
    char text[256];
    std::snprintf(text, sizeof text,
                  "O celular pareado quer usar a sua sessão Steam do app %u (Among Us 3D, uso pessoal).\n\nPermitir esta conexão?",
                  g_allowed_app);
    return MessageBoxA(nullptr, text, "UnityRecomp-SteamBridge", MB_YESNO | MB_ICONQUESTION | MB_TOPMOST | MB_SETFOREGROUND) == IDYES;
}

static void serve(sb_sock c, const uint8_t psk[32]) {
    DWORD tmo = 5000;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tmo), sizeof tmo);
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tmo), sizeof tmo);
    int one = 1;
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
    Channel ch;
    const char* why = "";
    if (!handshake(c, psk, ch, &why)) { logf("session rejected: %s", why); sb_close(c); return; }
    logf("session authenticated");
    if (g_forward) {
        if (!confirm_session()) { logf("session refused by the user on this PC"); sb_close(c); return; }
        g_fwd_session = true;
        g_queue.clear();
    }
    ULONGLONG last_request = GetTickCount64();
    for (bool bye = false; !bye;) {
        fd_set rs; FD_ZERO(&rs); FD_SET(c, &rs);
        timeval tv{0, 50000};
        const int k = select(0, &rs, nullptr, nullptr, &tv);
        pump_callbacks();
        if (k < 0) break;
        if (k == 0) {
            if (GetTickCount64() - last_request >= (g_forward ? 120000u : 15000u)) break;
            continue;
        }
        std::vector<uint8_t> req;
        if (!ch.recv(req, &why)) { logf("session closed: %s", why); break; }
        auto response = handle(req, bye);
        last_request = GetTickCount64();
        const bool sent = ch.send(response);
        wipe(response.data(), response.size());
        if (!sent) { logf("session closed: send failed"); break; }
    }
    cancel_tickets();
    g_fwd_session = false;
    g_queue.clear();
    sb_close(c);
}

int main(int argc, char** argv) {
    std::string dll, psk_file, bind_ip = "127.0.0.1", peer_ip;
    int port = 27060, max_sessions = 0;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--selftest") {
            const int f = selftest([](const char* n) { logf("SELFTEST FAIL %s", n); });
            logf("SELFTEST %s (%d failures)", f ? "FAIL" : "PASS", f);
            return f ? 1 : 0;
        }
        if (a == "--pair" && i + 1 < argc) {
            uint8_t psk[32];
            if (!rnd(psk, 32) || !psk_save(argv[i + 1], psk)) { logf("pairing failed"); return 1; }
            std::printf("PSK %s\n", bin2hex(psk, 32).c_str());
            SecureZeroMemory(psk, 32);
            return 0;
        }
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--psk-file" && i + 1 < argc) psk_file = argv[++i];
        else if (a == "--port" && i + 1 < argc) port = std::atoi(argv[++i]);
        else if (a == "--bind" && i + 1 < argc) bind_ip = argv[++i];
        else if (a == "--peer" && i + 1 < argc) peer_ip = argv[++i];
        else if (a == "--authorized-app" && i + 1 < argc) {
            const std::string id = argv[++i];
            char* end = nullptr;
            g_allowed_app = std::strtoul(id.c_str(), &end, 10);
            if (id.empty() || id.find_first_not_of("0123456789") != std::string::npos ||
                id != std::to_string(g_allowed_app) || !g_allowed_app) return 2;
        }
        else if (a == "--forward") g_forward = true;
        else if (a == "--log" && i + 1 < argc) {
            // Steam starts the host from the game's launch options; keep a file the user can read afterwards.
            if (!std::freopen(argv[++i], "a", stdout)) return 2;
        }
        else if (a == "--no-confirm") g_confirm = false;
        else if (a == "--max-sessions" && i + 1 < argc) max_sessions = std::atoi(argv[++i]);
    }
    uint8_t psk[32];
    if (dll.empty() || psk_file.empty() || !psk_load(psk_file.c_str(), psk)) { logf("usage: --dll <steam_api64.dll> --psk-file <file> (pair first)"); return 2; }
    // Among Us 3D (3168600) only through the personal-use forwarding mode, in a session started by Steam.
    if (g_allowed_app == 3168600 && !g_forward) { logf("app 3168600 is only served with --forward"); return 2; }
    if (!g_api.load(dll.c_str())) return 3;
    if (g_forward) logf("forwarding enabled: %zu steam_api64 entry points", sbf::forward_table_size());
    ensure_steam();
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    sb_sock ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(uint16_t(port));
    in_addr peer{};
    g_legacy_identity = bind_ip == "127.0.0.1";
    if (port < 1 || port > 65535 || inet_pton(AF_INET, bind_ip.c_str(), &a.sin_addr) != 1 ||
        a.sin_addr.s_addr == INADDR_ANY ||
        (!g_legacy_identity && inet_pton(AF_INET, peer_ip.c_str(), &peer) != 1)) return 2;
    if (bind(ls, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || listen(ls, 4) != 0) { logf("cannot listen on %s:%d", bind_ip.c_str(), port); return 4; }
    logf("listening on %s:%d", bind_ip.c_str(), port);
    for (int n = 0; max_sessions == 0 || n < max_sessions;) {
        fd_set reads; FD_ZERO(&reads); FD_SET(ls, &reads);
        timeval tick{0, 50000};
        const int ready = select(0, &reads, nullptr, nullptr, &tick);
        pump_callbacks();
        if (ready < 0) break;
        if (ready == 0) continue;
        sockaddr_in from{};
        int size = sizeof from;
        sb_sock c = accept(ls, reinterpret_cast<sockaddr*>(&from), &size);
        if (c == SB_BAD_SOCK) break;
        if (!g_legacy_identity && from.sin_addr.s_addr != peer.s_addr) { sb_close(c); continue; }
        ++n;
        serve(c, psk);
    }
    sb_close(ls);
    WSACleanup();
    if (g_steam_ok) shutdown_steam();
    SecureZeroMemory(psk, 32);
    return 0;
}
