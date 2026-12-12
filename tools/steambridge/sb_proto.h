// UnityRecomp-SteamBridge wire protocol (shared by host_win.cpp and client.cpp).
//
// Pairing: the host generates a 32-byte pre-shared key (PSK); it reaches the phone over the USB adb channel.
// Handshake (mutual authentication, fresh keys per session):
//   C->S  "SBv1" | client_nonce[32]
//   S->C  server_nonce[32] | HMAC(PSK, "sb-server" | cn | sn)
//   C->S  HMAC(PSK, "sb-client" | cn | sn)
//   keys: HKDF-SHA256(salt = cn|sn, ikm = PSK, info = "sb c2s"/"sb s2c") -> 32 bytes each
// Frames: u32 length (LE, of ciphertext) | ciphertext | tag[16]; ChaCha20-Poly1305 with nonce = 64-bit per-direction
// counter, AAD = the length field. A replayed, reordered, truncated or modified frame fails the tag and the
// connection is closed. Nothing is ever accepted unauthenticated.
//
// Operations (closed list; anything else is answered NOT_ALLOWED). The host forwards only read-only queries and
// ticket issuance of the official Steamworks API inside the session Steam itself started; it never chooses or
// changes the app id, never fabricates a value, and reports STEAM_UNAVAILABLE when Steam cannot answer.
#pragma once
#include "sb_crypto.h"
#include <cerrno>
#include <cstdint>
#include <string>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sb_sock;
#define SB_BAD_SOCK INVALID_SOCKET
inline void sb_close(sb_sock s) { closesocket(s); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int sb_sock;
#define SB_BAD_SOCK (-1)
inline void sb_close(sb_sock s) { close(s); }
#endif

namespace sb {

enum Op : uint8_t {
    OP_HELLO = 1,            // -> u32 app_id, u8 steam_running, u8 logged_on, u8 launch_mode, u64 steam_id, str persona
    OP_RESTART_CHECK = 2,    // u32 app_id -> u8 restart_needed (SteamAPI_RestartAppIfNecessary semantics, see host)
    OP_IS_SUBSCRIBED = 3,    // -> u8 (ISteamApps::BIsSubscribed)
    OP_IS_SUBSCRIBED_APP = 4,// u32 app_id -> u8 (ISteamApps::BIsSubscribedApp)
    OP_SESSION_TICKET = 5,   // u32 expected app (omitted only by the USB Spacewar PoC) -> u32 handle, bytes ticket
    OP_CANCEL_TICKET = 6,    // u32 handle -> (ISteamUser::CancelAuthTicket)
    OP_PING = 7,             // u64 -> u64 (echo, latency)
    OP_BYE = 8,
    OP_SESSION_STATE = 9,   // -> u32 app_id, u8 logged_on, u8 subscribed
    OP_GAME_LANGUAGE = 10,  // -> str Steam game language
    OP_FORMAT_ENDPOINT = 11,// str IP endpoint -> str canonical endpoint, u8 is_ipv4, u32 ipv4 in host order
};
enum Status : uint8_t { ST_OK = 0, ST_STEAM_UNAVAILABLE = 1, ST_NOT_ALLOWED = 2, ST_BAD_REQUEST = 3 };
// How the host's Steam session was established. Only LAUNCH_STEAM proves that the Steam client itself started
// the session for the app (it verifies the licence before launching). LAUNCH_DEV_APPID_FILE is Valve's developer
// mechanism (steam_appid.txt) and is accepted by the client only for the public example app 480 (Spacewar).
enum LaunchMode : uint8_t { LAUNCH_NONE = 0, LAUNCH_STEAM = 1, LAUNCH_DEV_APPID_FILE = 2 };
constexpr uint32_t SPACEWAR_APPID = 480;

// ---------------------------------------------------------------- byte buffers
struct Writer {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u32(uint32_t v) { for (int i = 0; i < 4; ++i) b.push_back(uint8_t(v >> (8 * i))); }
    void u64(uint64_t v) { for (int i = 0; i < 8; ++i) b.push_back(uint8_t(v >> (8 * i))); }
    void bytes(const void* p, size_t n) { u32(uint32_t(n)); b.insert(b.end(), (const uint8_t*)p, (const uint8_t*)p + n); }
    void str(const std::string& s) { bytes(s.data(), s.size()); }
};
struct Reader {
    const uint8_t* p; size_t n; bool ok = true;
    Reader(const std::vector<uint8_t>& v) : p(v.data()), n(v.size()) {}
    bool need(size_t k) { if (n < k) ok = false; return ok; }
    bool done() const { return ok && n == 0; }
    uint8_t u8() { if (!need(1)) return 0; uint8_t v = *p; ++p; --n; return v; }
    uint32_t u32() { if (!need(4)) return 0; uint32_t v = 0; for (int i = 0; i < 4; ++i) v |= uint32_t(p[i]) << (8 * i); p += 4; n -= 4; return v; }
    uint64_t u64() { if (!need(8)) return 0; uint64_t v = 0; for (int i = 0; i < 8; ++i) v |= uint64_t(p[i]) << (8 * i); p += 8; n -= 8; return v; }
    std::vector<uint8_t> bytes() { uint32_t k = u32(); if (!need(k)) return {}; std::vector<uint8_t> v(p, p + k); p += k; n -= k; return v; }
    std::string str() { auto v = bytes(); return std::string(v.begin(), v.end()); }
};

inline void wipe(void* memory, size_t size) {
    auto* bytes = static_cast<volatile uint8_t*>(memory);
    while (size--) *bytes++ = 0;
}

// ---------------------------------------------------------------- socket I/O
inline bool send_all(sb_sock s, const void* data, size_t len) {
    const char* p = static_cast<const char*>(data);
    while (len) {
#ifdef _WIN32
        const int k = send(s, p, int(len), 0);
#else
        const int k = send(s, p, int(len), MSG_NOSIGNAL);
        // A socket with SO_SNDTIMEO/SO_RCVTIMEO is not restarted after a signal (e.g. the game's GC suspending
        // threads): retry instead of treating EINTR as a lost connection (V22).
        if (k < 0 && errno == EINTR) continue;
#endif
        if (k <= 0) return false;
        p += k; len -= size_t(k);
    }
    return true;
}
inline bool recv_all(sb_sock s, void* data, size_t len) {
    char* p = static_cast<char*>(data);
    while (len) {
        const int k = recv(s, p, int(len), 0);
#ifndef _WIN32
        if (k < 0 && errno == EINTR) continue;
#endif
        if (k <= 0) return false;
        p += k; len -= size_t(k);
    }
    return true;
}

// ---------------------------------------------------------------- secure channel
struct Channel {
    sb_sock s = SB_BAD_SOCK;
    uint8_t ksend[32], krecv[32];
    uint64_t nsend = 0, nrecv = 0;
    static constexpr uint32_t MAX_FRAME = 64 * 1024;
    ~Channel() { wipe(ksend, sizeof ksend); wipe(krecv, sizeof krecv); }

    static void nonce_of(uint64_t ctr, uint8_t out[12]) {
        std::memset(out, 0, 12);
        for (int i = 0; i < 8; ++i) out[4 + i] = uint8_t(ctr >> (8 * i));
    }
    bool send(const std::vector<uint8_t>& pt) {
        if (pt.size() > MAX_FRAME) return false;
        uint8_t hdr[4];
        st32le(hdr, uint32_t(pt.size()));
        std::vector<uint8_t> frame(4 + pt.size() + 16);
        std::memcpy(frame.data(), hdr, 4);
        uint8_t nonce[12];
        nonce_of(nsend++, nonce);
        aead_seal(ksend, nonce, hdr, 4, pt.data(), pt.size(), frame.data() + 4, frame.data() + 4 + pt.size());
        return send_all(s, frame.data(), frame.size());
    }
    // Returns false on I/O error or on any authentication failure (the caller closes the connection).
    bool recv(std::vector<uint8_t>& pt, const char** why = nullptr) {
        uint8_t hdr[4];
        if (!recv_all(s, hdr, 4)) { if (why) *why = "closed"; return false; }
        const uint32_t len = ld32le(hdr);
        if (len > MAX_FRAME) { if (why) *why = "frame too large"; return false; }
        std::vector<uint8_t> ct(len + 16);
        if (!recv_all(s, ct.data(), ct.size())) { if (why) *why = "closed"; return false; }
        pt.resize(len);
        uint8_t nonce[12];
        nonce_of(nrecv, nonce);
        if (!aead_open(krecv, nonce, hdr, 4, ct.data(), len, ct.data() + len, pt.data())) { if (why) *why = "authentication failed"; return false; }
        ++nrecv;
        return true;
    }
};

inline void derive_keys(const uint8_t psk[32], const uint8_t cn[32], const uint8_t sn[32], uint8_t c2s[32], uint8_t s2c[32]) {
    uint8_t salt[64];
    std::memcpy(salt, cn, 32); std::memcpy(salt + 32, sn, 32);
    hkdf_sha256(salt, 64, psk, 32, reinterpret_cast<const uint8_t*>("sb c2s"), 6, c2s, 32);
    hkdf_sha256(salt, 64, psk, 32, reinterpret_cast<const uint8_t*>("sb s2c"), 6, s2c, 32);
}
inline void proof(const uint8_t psk[32], const char* label, const uint8_t cn[32], const uint8_t sn[32], uint8_t out[32]) {
    uint8_t m[9 + 64];
    std::memcpy(m, label, 9); std::memcpy(m + 9, cn, 32); std::memcpy(m + 41, sn, 32);
    hmac_sha256(psk, 32, m, sizeof m, out);
}

// ---------------------------------------------------------------- self test (RFC vectors)
inline bool hex2bin(const char* h, std::vector<uint8_t>& out) {
    out.clear();
    auto v = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
    for (; h[0] && h[1]; h += 2) { int a = v(h[0]), b = v(h[1]); if (a < 0 || b < 0) return false; out.push_back(uint8_t(a * 16 + b)); }
    return true;
}
inline std::string bin2hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}
// Returns the number of failed vectors (0 = all pass); names the failures through `log`.
template <class Log> int selftest(Log log) {
    int fail = 0;
    std::vector<uint8_t> a, b, c;
    // SHA-256("abc") FIPS 180-2 B.1
    { uint8_t d[32]; Sha256 s; s.update("abc", 3); s.final(d);
      if (bin2hex(d, 32) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") { log("sha256 abc"); ++fail; } }
    // HMAC-SHA-256 RFC 4231 test case 2
    { uint8_t d[32]; hmac_sha256((const uint8_t*)"Jefe", 4, (const uint8_t*)"what do ya want for nothing?", 28, d);
      if (bin2hex(d, 32) != "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") { log("hmac rfc4231 tc2"); ++fail; } }
    // HKDF RFC 5869 A.1
    { std::vector<uint8_t> ikm(22, 0x0b); hex2bin("000102030405060708090a0b0c", a); hex2bin("f0f1f2f3f4f5f6f7f8f9", b);
      uint8_t okm[42]; hkdf_sha256(a.data(), a.size(), ikm.data(), ikm.size(), b.data(), b.size(), okm, 42);
      if (bin2hex(okm, 42) != "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865") { log("hkdf rfc5869 a1"); ++fail; } }
    // ChaCha20 block RFC 8439 2.3.2
    { hex2bin("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", a); hex2bin("000000090000004a00000000", b);
      uint8_t o[64]; chacha20_block(a.data(), 1, b.data(), o);
      if (bin2hex(o, 64) != "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e") { log("chacha20 rfc8439 2.3.2"); ++fail; } }
    // Poly1305 RFC 8439 2.5.2
    { hex2bin("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", a);
      const char* m = "Cryptographic Forum Research Group"; Poly1305 p(a.data()); p.update_raw((const uint8_t*)m, 34); uint8_t t[16]; p.final(t);
      if (bin2hex(t, 16) != "a8061dc1305136c6c22b8baf0c0127a9") { log("poly1305 rfc8439 2.5.2"); ++fail; } }
    // AEAD RFC 8439 2.8.2
    { hex2bin("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", a); hex2bin("070000004041424344454647", b);
      hex2bin("50515253c0c1c2c3c4c5c6c7", c);
      const char* pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
      const size_t n = std::strlen(pt);
      std::vector<uint8_t> ct(n), back(n); uint8_t tag[16];
      aead_seal(a.data(), b.data(), c.data(), c.size(), (const uint8_t*)pt, n, ct.data(), tag);
      if (bin2hex(tag, 16) != "1ae10b594f09e26a7e902ecbd0600691") { log("aead rfc8439 2.8.2 tag"); ++fail; }
      if (bin2hex(ct.data(), 16) != "d31a8d34648e60db7b86afbc53ef7ec2") { log("aead rfc8439 2.8.2 ciphertext"); ++fail; }
      if (!aead_open(a.data(), b.data(), c.data(), c.size(), ct.data(), n, tag, back.data()) || std::memcmp(back.data(), pt, n)) { log("aead open"); ++fail; }
      ct[5] ^= 1;
      if (aead_open(a.data(), b.data(), c.data(), c.size(), ct.data(), n, tag, back.data())) { log("aead accepted a modified ciphertext"); ++fail; } }
    return fail;
}

}  // namespace sb
