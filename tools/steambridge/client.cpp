// UnityRecomp-SteamBridge test client (Android ARM64, native). Exercises the V19.3 checks against a running host:
//   sb_client --selftest
//   sb_client <host-ip> <port> <psk-hex-file> <expected-app-id> [pings]
// Prints "TEST <name> PASS|FAIL <detail>" lines and a final "RESULT" line.
#include "sb_client.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <string>
#include <thread>
#include <vector>

using namespace sb;

static int g_fail = 0, g_pass = 0;
static void test(const char* name, bool ok, const std::string& detail = "") {
    std::printf("TEST %s %s %s\n", name, ok ? "PASS" : "FAIL", detail.c_str());
    std::fflush(stdout);
    (ok ? g_pass : g_fail)++;
}
static double now_ms() { return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

struct Hello { uint8_t status = 255; uint32_t app = 0; uint8_t running = 0, logged_on = 0, launch = 0; uint64_t id = 0; std::string persona; };
static bool hello(Channel& ch, Hello& h) {
    Writer w; w.u8(OP_HELLO);
    std::vector<uint8_t> resp;
    if (!call(ch, w, resp)) return false;
    Reader r(resp);
    h.status = r.u8(); h.app = r.u32(); h.running = r.u8(); h.logged_on = r.u8(); h.launch = r.u8(); h.id = r.u64(); h.persona = r.str();
    return r.ok;
}
static int query_u8(Channel& ch, uint8_t op, int arg = -1) {  // -1 = transport error, -2 = Steam unavailable/not allowed
    Writer w; w.u8(op);
    if (arg >= 0) w.u32(uint32_t(arg));
    std::vector<uint8_t> resp;
    if (!call(ch, w, resp)) return -1;
    Reader r(resp);
    const uint8_t st = r.u8();
    if (st != ST_OK) return -2 - st;
    return r.u8();
}

// The phone-side decision that replaces nothing in the game: it is what a forwarded SteamAPI_RestartAppIfNecessary
// may answer. "Entitled" requires a Steam session opened for exactly this app, logged on, subscribed, and opened by
// the Steam client itself (developer steam_appid.txt sessions are accepted only for the public app 480).
static bool entitled(const Hello& h, int restart, int subscribed, uint32_t app, std::string& why) {
    if (h.status != ST_OK) { why = "Steam unavailable on the host"; return false; }
    if (h.app != app) { why = "host session is for another app"; return false; }
    if (!h.logged_on) { why = "Steam user not logged on"; return false; }
    if (h.launch == LAUNCH_DEV_APPID_FILE && app != SPACEWAR_APPID) { why = "developer steam_appid.txt session refused for a commercial app"; return false; }
    if (h.launch != LAUNCH_STEAM && h.launch != LAUNCH_DEV_APPID_FILE) { why = "no Steam launch context"; return false; }
    if (restart != 0) { why = "RestartAppIfNecessary says restart"; return false; }
    if (subscribed != 1) { why = "BIsSubscribed is false"; return false; }
    why = "ok";
    return true;
}

static int probe(const std::string& mode, const char* ip, int port, uint32_t app,
                 const uint8_t psk[32], int pings) {
    Connection connection;
    std::string why, language;
    if (!connection.open(ip, port, psk, why)) {
        test("connect_authenticated", false, why);
        return 1;
    }
    test("connect_authenticated", true);
    SessionState state{};
    auto ready = [&]() {
        return connection.state(state) == Result::ok && state.app == app && state.logged_on && state.subscribed;
    };
    if (mode == "lifecycle") {
        const bool active = ready();
        test("steam_active", active);
        if (!active) return 1;
        uint32_t previous = 0;
        std::vector<uint8_t> ticket;
        test("ticket_before_shutdown", connection.issue_ticket(app, previous, ticket) == Result::ok &&
             previous && !ticket.empty());
        wipe(ticket.data(), ticket.size());
        ticket.clear();
        const auto wait_until = [](auto check) {
            const double deadline = now_ms() + 45000;
            do {
                if (check()) return true;
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
            } while (now_ms() < deadline);
            return false;
        };
        const bool down = wait_until([&]() { return connection.state(state) == Result::steam_unavailable; });
        test("steam_shutdown_live", down && state.app == 0);
        if (!down) return 1;
        uint32_t handle = 0;
        test("shutdown_denies_ticket", connection.issue_ticket(app, handle, ticket) == Result::steam_unavailable &&
             handle == 0 && ticket.empty());
        test("shutdown_denies_language", connection.language(language) == Result::steam_unavailable);
        const bool recovered = wait_until(ready);
        test("steam_restart_same_connection", recovered);
        if (recovered) {
            test("shutdown_invalidates_handle", previous && connection.cancel_ticket(previous) == Result::denied);
            test("ticket_after_restart", connection.issue_ticket(app, handle, ticket) == Result::ok &&
                 handle && !ticket.empty());
            wipe(ticket.data(), ticket.size());
        }
        test("disconnect", connection.finish() == Result::ok);
        return g_fail ? 1 : 0;
    }

    test("steam_state", ready());
    test("steam_language", connection.language(language) == Result::ok && !language.empty());
    Endpoint endpoint{};
    test("steam_endpoint_ipv4", connection.format_endpoint("127.0.0.1:27060", endpoint) == Result::ok &&
         endpoint.canonical == "127.0.0.1:27060" && endpoint.is_ipv4 && endpoint.ipv4 == 0x7f000001);
    test("steam_endpoint_ipv6", connection.format_endpoint("[2001:0db8::1]:27060", endpoint) == Result::ok &&
         endpoint.canonical == "[2001:db8::1]:27060" && !endpoint.is_ipv4 && endpoint.ipv4 == 0);
    test("steam_endpoint_invalid", connection.format_endpoint("not-an-ip", endpoint) == Result::bad_request);
    std::vector<double> times;
    for (int i = 0; i < pings; ++i) {
        const double start = now_ms();
        if (!ready()) break;
        times.push_back(now_ms() - start);
    }
    test("round_trips", times.size() == size_t(pings));
    if (!times.empty()) {
        std::sort(times.begin(), times.end());
        std::printf("LATENCY n=%zu min=%.3f p50=%.3f p95=%.3f p99=%.3f max=%.3f ms\n", times.size(),
                    times.front(), times[times.size()/2], times[times.size()*95/100],
                    times[times.size()*99/100], times.back());
    }
    uint32_t old = 0;
    std::vector<uint8_t> ticket;
    uint32_t wrong_handle = 0;
    test("wrong_app_denies_ticket", connection.issue_ticket(app ^ 1, wrong_handle, ticket) == Result::denied &&
         wrong_handle == 0 && ticket.empty());
    test("ticket_callback", connection.issue_ticket(app, old, ticket) == Result::ok && old && !ticket.empty());
    wipe(ticket.data(), ticket.size());
    ticket.clear();
    connection.close();  // EOF without OP_BYE, with a ticket still owned by the session.
    const bool reconnected = connection.open(ip, port, psk, why) && ready();
    test("abrupt_disconnect_reconnect", reconnected, why);
    if (reconnected) {
        test("old_ticket_refused", old && connection.cancel_ticket(old) == Result::denied);
        uint32_t fresh = 0;
        test("new_ticket", connection.issue_ticket(app, fresh, ticket) == Result::ok && fresh && !ticket.empty());
        wipe(ticket.data(), ticket.size());
        test("cancel_once", fresh && connection.cancel_ticket(fresh) == Result::ok &&
             connection.cancel_ticket(fresh) == Result::denied);
        test("disconnect", connection.finish() == Result::ok);
    }
    return g_fail ? 1 : 0;
}

int main(int argc, char** argv) {
    if (argc > 1 && std::string(argv[1]) == "--selftest") {
        const int f = selftest([](const char* n) { std::printf("SELFTEST FAIL %s\n", n); });
        std::printf("SELFTEST %s (%d failures)\n", f ? "FAIL" : "PASS", f);
        return f ? 1 : 0;
    }
    if (argc < 5) { std::printf("usage: sb_client <ip> <port> <psk-hex-file> <app-id> [pings]\n"); return 2; }
    const char* ip = argv[1];
    const int port = std::atoi(argv[2]);
    const uint32_t app = uint32_t(std::strtoul(argv[4], nullptr, 10));
    const int pings = argc > 5 ? std::atoi(argv[5]) : 200;
    if (pings < 1 || pings > 10000) return 2;
    uint8_t psk[32];
    {
        FILE* f = std::fopen(argv[3], "r");
        char hex[80] = {0};
        if (!f) { std::printf("cannot read PSK\n"); return 2; }
        const bool read_key = std::fgets(hex, sizeof hex, f) != nullptr;
        std::fclose(f);
        std::vector<uint8_t> v;
        const size_t length = std::strcspn(hex, "\r\n");
        hex[length] = 0;
        const bool valid = read_key && length == 64 && hex2bin(hex, v) && v.size() == sizeof psk;
        if (valid) std::memcpy(psk, v.data(), sizeof psk);
        wipe(v.data(), v.size());
        wipe(hex, sizeof hex);
        if (!valid) { std::printf("bad PSK\n"); return 2; }
    }
    if (argc > 6) {
        const std::string mode = argv[6];
        if (mode != "generic" && mode != "lifecycle") return 2;
        const int result = probe(mode, ip, port, app, psk, pings);
        wipe(psk, sizeof psk);
        std::printf("RESULT %s passed=%d failed=%d\n", result ? "FAIL" : "PASS", g_pass, g_fail);
        return result;
    }
    test("selftest_crypto", selftest([](const char*) {}) == 0);

    // 1. connection + mutual authentication
    Channel ch;
    std::string why;
    const double t0 = now_ms();
    const bool up = open_channel(ip, port, psk, ch, why);
    test("connect_authenticated", up, up ? "handshake " + std::to_string(now_ms() - t0) + " ms" : why);
    if (!up) { std::printf("RESULT FAIL passed=%d failed=%d\n", g_pass, g_fail); return 1; }

    // 2. initialisation + identity
    Hello h;
    const bool hok = hello(ch, h);
    char detail[256];
    std::snprintf(detail, sizeof detail, "status=%u app=%u steam_running=%u logged_on=%u launch=%u steamid_present=%d",
                  h.status, h.app, h.running, h.logged_on, h.launch, h.id != 0);
    test("hello", hok, detail);
    const bool steam = hok && h.status == ST_OK;
    test("identity_authenticated", steam && h.logged_on && (h.id >> 52) == 0x011, steam ? "individual account SteamID (universe public)" : "Steam unavailable");

    // 3. entitlement state
    const int restart = query_u8(ch, OP_RESTART_CHECK, int(app));
    const int sub = query_u8(ch, OP_IS_SUBSCRIBED);
    const int sub_app = query_u8(ch, OP_IS_SUBSCRIBED_APP, int(app));
    const bool ent = entitled(h, restart, sub, app, why);
    std::snprintf(detail, sizeof detail, "restart=%d subscribed=%d subscribed_app=%d -> %s", restart, sub, sub_app, why.c_str());
    std::printf("ENTITLEMENT %s %s\n", ent ? "VALID" : "NOT_VALID", detail);
    test("entitlement_state_consistent", steam ? (restart == 0) == (h.app == app) &&
         (h.app == app ? sub == sub_app : sub_app <= -2) : (restart <= -2 && sub <= -2), detail);

    // 4. a real ticket from Steam (contents not printed), then cancelled
    if (ent) {
        Writer w; w.u8(OP_SESSION_TICKET); w.u32(app);
        std::vector<uint8_t> resp;
        const bool ok = call(ch, w, resp);
        Reader r(resp);
        const uint8_t st = r.u8(); const uint32_t handle = r.u32(); auto ticket = r.bytes();
        test("session_ticket", ok && st == ST_OK && handle != 0 && ticket.size() > 16, std::to_string(ticket.size()) + " bytes");
        wipe(ticket.data(), ticket.size());
        wipe(resp.data(), resp.size());
        { Writer cw; cw.u8(OP_CANCEL_TICKET); cw.u32(handle); std::vector<uint8_t> cr;
          test("cancel_ticket", call(ch, cw, cr) && !cr.empty() && cr[0] == ST_OK); }
    }

    // 5. operations outside the allowed list are refused
    { Writer w; w.u8(99); std::vector<uint8_t> resp; const bool ok = call(ch, w, resp); test("not_allowed_refused", ok && !resp.empty() && resp[0] == ST_NOT_ALLOWED); }

    // 6. latency (authenticated round trips)
    {
        std::vector<double> lat;
        for (int i = 0; i < pings; ++i) {
            Writer w; w.u8(OP_PING); w.u64(uint64_t(i));
            std::vector<uint8_t> resp;
            const double a = now_ms();
            if (!call(ch, w, resp)) break;
            lat.push_back(now_ms() - a);
        }
        std::sort(lat.begin(), lat.end());
        const bool ok = int(lat.size()) == pings;
        if (ok) std::printf("LATENCY n=%zu min=%.3f p50=%.3f p95=%.3f p99=%.3f max=%.3f ms\n", lat.size(), lat[0], lat[lat.size() / 2],
                            lat[lat.size() * 95 / 100], lat[lat.size() * 99 / 100], lat.back());
        test("latency", ok, std::to_string(lat.size()) + " round trips");
    }

    // 7. orderly disconnect, then reconnection with a fresh session
    { Writer w; w.u8(OP_BYE); std::vector<uint8_t> resp; test("disconnect", call(ch, w, resp) && resp[0] == ST_OK); sb_close(ch.s); }
    {
        Channel c2; Hello h2;
        const bool ok = open_channel(ip, port, psk, c2, why) && hello(c2, h2) && h2.status == h.status && h2.app == h.app;
        test("reconnect", ok, ok ? "new session, same Steam state" : why);
        if (ok) { Writer w; w.u8(OP_BYE); std::vector<uint8_t> resp; call(c2, w, resp); sb_close(c2.s); }
    }

    // 8. security: wrong key, modified frame, replayed frame
    {
        uint8_t bad[32]; std::memcpy(bad, psk, 32); bad[0] ^= 0x80;
        Channel c3;
        test("wrong_key_rejected", !open_channel(ip, port, bad, c3, why), why);
        if (c3.s != SB_BAD_SOCK && c3.s != 0) sb_close(c3.s);
    }
    {
        // the client deliberately ignores the host's proof and sends its own with the wrong key: the host must refuse
        uint8_t bad[32]; std::memcpy(bad, psk, 32); bad[31] ^= 0x01;
        sb_sock s = dial(ip, port);
        bool refused = false;
        if (s != SB_BAD_SOCK) {
            uint8_t cn[32], hello[36], reply[64], mine[32];
            rnd(cn, 32);
            std::memcpy(hello, "SBv1", 4); std::memcpy(hello + 4, cn, 32);
            if (send_all(s, hello, 36) && recv_all(s, reply, 64)) {
                proof(bad, "sb-client", cn, reply, mine);
                send_all(s, mine, 32);
                uint8_t junk[4];
                refused = !recv_all(s, junk, 4);  // host closes instead of answering
            }
            sb_close(s);
        }
        test("wrong_key_rejected_by_host", refused, refused ? "host closed after the client proof" : "host kept the session");
    }
    {
        Channel c4;
        if (open_channel(ip, port, psk, c4, why)) {
            // modified frame: valid PING sealed, one ciphertext bit flipped before sending
            Writer w; w.u8(OP_PING); w.u64(7);
            uint8_t hdr[4]; st32le(hdr, uint32_t(w.b.size()));
            std::vector<uint8_t> frame(4 + w.b.size() + 16);
            std::memcpy(frame.data(), hdr, 4);
            uint8_t nonce[12]; Channel::nonce_of(c4.nsend++, nonce);
            aead_seal(c4.ksend, nonce, hdr, 4, w.b.data(), w.b.size(), frame.data() + 4, frame.data() + 4 + w.b.size());
            frame[5] ^= 1;
            send_all(c4.s, frame.data(), frame.size());
            std::vector<uint8_t> resp;
            test("modified_frame_rejected", !c4.recv(resp), "host closed the session");
            sb_close(c4.s);
        } else test("modified_frame_rejected", false, why);
    }
    {
        Channel c5;
        if (open_channel(ip, port, psk, c5, why)) {
            Writer w; w.u8(OP_PING); w.u64(9);
            uint8_t hdr[4]; st32le(hdr, uint32_t(w.b.size()));
            std::vector<uint8_t> frame(4 + w.b.size() + 16);
            std::memcpy(frame.data(), hdr, 4);
            uint8_t nonce[12]; Channel::nonce_of(c5.nsend++, nonce);
            aead_seal(c5.ksend, nonce, hdr, 4, w.b.data(), w.b.size(), frame.data() + 4, frame.data() + 4 + w.b.size());
            std::vector<uint8_t> resp;
            const bool first = send_all(c5.s, frame.data(), frame.size()) && c5.recv(resp);
            send_all(c5.s, frame.data(), frame.size());  // identical bytes again
            std::vector<uint8_t> resp2;
            test("replayed_frame_rejected", first && !c5.recv(resp2), first ? "first accepted, replay closed the session" : "first frame failed");
            sb_close(c5.s);
        } else test("replayed_frame_rejected", false, why);
    }
    std::printf("RESULT %s passed=%d failed=%d entitlement=%s\n", g_fail ? "FAIL" : "PASS", g_pass, g_fail, ent ? "VALID" : "NOT_VALID");
    wipe(psk, sizeof psk);
    return g_fail ? 1 : 0;
}
