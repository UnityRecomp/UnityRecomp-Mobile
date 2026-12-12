// Android/POSIX authenticated client transport for independent bridge consumers.
#pragma once
#include "sb_proto.h"
#include <cerrno>
#include <fcntl.h>
#include <poll.h>

namespace sb {

inline bool rnd(uint8_t* p, size_t n) {
    const int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return false;
    const bool ok = read(fd, p, n) == ssize_t(n);
    close(fd);
    return ok;
}
inline sb_sock dial(const char* ip, int port) {
    sb_sock s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == SB_BAD_SOCK) return s;
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(uint16_t(port));
    if (port < 1 || port > 65535 || inet_pton(AF_INET, ip, &a.sin_addr) != 1 ||
        fcntl(s, F_SETFL, O_NONBLOCK) != 0) { sb_close(s); return SB_BAD_SOCK; }
    timeval tv{5, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (connect(s, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
        pollfd fd{s, POLLOUT, 0};
        int error = 0;
        socklen_t size = sizeof error;
        if (errno != EINPROGRESS || poll(&fd, 1, 5000) != 1 ||
            getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &size) != 0 || error) {
            sb_close(s);
            return SB_BAD_SOCK;
        }
    }
    if (fcntl(s, F_SETFL, 0) != 0) { sb_close(s); return SB_BAD_SOCK; }
    return s;
}
// Client side of the handshake; returns false if the host cannot prove knowledge of the PSK.
inline bool open_channel(const char* ip, int port, const uint8_t psk[32], Channel& ch, std::string& why) {
    sb_sock s = dial(ip, port);
    if (s == SB_BAD_SOCK) { why = "connect failed"; return false; }
    uint8_t cn[32], hello[36], reply[64], want[32], mine[32];
    if (!rnd(cn, 32)) { why = "random source failed"; sb_close(s); return false; }
    std::memcpy(hello, "SBv1", 4); std::memcpy(hello + 4, cn, 32);
    if (!send_all(s, hello, 36) || !recv_all(s, reply, 64)) { why = "host closed during handshake"; sb_close(s); return false; }
    proof(psk, "sb-server", cn, reply, want);
    if (!ct_equal(want, reply + 32, 32)) { why = "host proof rejected"; sb_close(s); return false; }
    proof(psk, "sb-client", cn, reply, mine);
    if (!send_all(s, mine, 32)) { why = "send failed"; sb_close(s); return false; }
    ch.s = s;
    derive_keys(psk, cn, reply, ch.ksend, ch.krecv);
    return true;
}
inline bool call(Channel& ch, const Writer& w, std::vector<uint8_t>& resp) { return ch.send(w.b) && ch.recv(resp); }

enum class Result { ok, steam_unavailable, denied, bad_request, transport_error, malformed };
struct SessionState { uint32_t app; bool logged_on; bool subscribed; };
struct Endpoint { std::string canonical; bool is_ipv4; uint32_t ipv4; };

class Connection {
public:
    Connection() = default;
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    ~Connection() { close(); }

    bool open(const char* ip, int port, const uint8_t psk[32], std::string& reason) {
        close();
        return open_channel(ip, port, psk, channel, reason);
    }
    void close() {
        if (channel.s != SB_BAD_SOCK) sb_close(channel.s);
        channel.s = SB_BAD_SOCK;
        channel.nsend = channel.nrecv = 0;
        wipe(channel.ksend, sizeof channel.ksend);
        wipe(channel.krecv, sizeof channel.krecv);
    }
    Result state(SessionState& value) {
        value = {};
        Writer req; req.u8(OP_SESSION_STATE);
        return exchange(req, [&](Reader& r) {
            const uint32_t app = r.u32();
            const uint8_t logged = r.u8(), subscribed = r.u8();
            if (!r.done() || !app || logged > 1 || subscribed > 1) return false;
            value = {app, logged == 1, subscribed == 1};
            return true;
        });
    }
    Result language(std::string& value) {
        value.clear();
        Writer req; req.u8(OP_GAME_LANGUAGE);
        return exchange(req, [&](Reader& r) {
            auto language = r.str();
            if (!r.done() || language.empty()) return false;
            value = std::move(language);
            return true;
        });
    }
    Result format_endpoint(const std::string& address, Endpoint& value) {
        value = {};
        Writer req; req.u8(OP_FORMAT_ENDPOINT); req.str(address);
        return exchange(req, [&](Reader& r) {
            auto canonical = r.str();
            const uint8_t is_ipv4 = r.u8();
            const uint32_t ipv4 = r.u32();
            if (!r.done() || canonical.empty() || is_ipv4 > 1 || (!is_ipv4 && ipv4)) return false;
            value = {std::move(canonical), is_ipv4 == 1, ipv4};
            return true;
        });
    }
    // The caller takes ownership of the secret buffer and must wipe it after use.
    Result issue_ticket(uint32_t expected_app, uint32_t& handle, std::vector<uint8_t>& ticket) {
        handle = 0;
        wipe(ticket.data(), ticket.size());
        ticket.clear();
        Writer req; req.u8(OP_SESSION_TICKET); req.u32(expected_app);
        return exchange(req, [&](Reader& r) {
            const uint32_t id = r.u32();
            auto bytes = r.bytes();
            if (!r.done() || !id || bytes.empty()) { wipe(bytes.data(), bytes.size()); return false; }
            handle = id;
            ticket = std::move(bytes);
            return true;
        });
    }
    Result cancel_ticket(uint32_t handle) {
        Writer req; req.u8(OP_CANCEL_TICKET); req.u32(handle);
        return exchange(req, [](Reader& r) { return r.done(); });
    }
    Result finish() {
        Writer req; req.u8(OP_BYE);
        const auto result = exchange(req, [](Reader& r) { return r.done(); });
        close();
        return result;
    }

private:
    Channel channel;

    template<class Decode>
    Result exchange(const Writer& request, Decode decode) {
        std::vector<uint8_t> response;
        Result result = Result::transport_error;
        if (channel.s != SB_BAD_SOCK && call(channel, request, response)) {
            Reader r(response);
            const uint8_t status = r.u8();
            result = Result::malformed;
            if (r.ok && status == ST_OK && decode(r)) result = Result::ok;
            if (r.done() && status == ST_STEAM_UNAVAILABLE) result = Result::steam_unavailable;
            if (r.done() && status == ST_NOT_ALLOWED) result = Result::denied;
            if (r.done() && status == ST_BAD_REQUEST) result = Result::bad_request;
        }
        wipe(response.data(), response.size());
        if (result == Result::transport_error || result == Result::malformed) close();
        return result;
    }
};

}  // namespace sb
