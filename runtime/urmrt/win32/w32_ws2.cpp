// WS2_32 (Winsock 2) on Bionic sockets. Winsock differs from POSIX in constants
// (AF_INET6, SOL_SOCKET and option numbers, poll bits, AI_/NI_ flags), structure
// layouts (fd_set, ADDRINFOA, linger, timeouts in ms) and error codes (WSAE*):
// everything is translated explicitly. SOCKET values are the host descriptors.
// Overlapped I/O (WSASend/WSARecv with OVERLAPPED) is not provided and stops loudly.
#include "w32.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <string>
#include <strings.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <chrono>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace urm {

static constexpr const char* WS = "WS2_32.dll";
static constexpr U INVALID_SOCKET = ~U(0);
static constexpr int SOCKET_ERROR = -1;

static u32 wsa_err(int e) {
    switch (e) {
    case EINTR: return 10004; case EBADF: return 10009; case EACCES: return 10013; case EFAULT: return 10014;
    case EINVAL: return 10022; case EMFILE: return 10024; case EAGAIN: return 10035; case EINPROGRESS: return 10036;
    case EALREADY: return 10037; case ENOTSOCK: return 10038; case EDESTADDRREQ: return 10039; case EMSGSIZE: return 10040;
    case EPROTOTYPE: return 10041; case ENOPROTOOPT: return 10042; case EPROTONOSUPPORT: return 10043;
    case ESOCKTNOSUPPORT: return 10044; case EOPNOTSUPP: return 10045; case EAFNOSUPPORT: return 10047;
    case EADDRINUSE: return 10048; case EADDRNOTAVAIL: return 10049; case ENETDOWN: return 10050;
    case ENETUNREACH: return 10051; case ENETRESET: return 10052; case ECONNABORTED: return 10053;
    case ECONNRESET: return 10054; case ENOBUFS: return 10055; case EISCONN: return 10056; case ENOTCONN: return 10057;
    case ESHUTDOWN: return 10058; case ETIMEDOUT: return 10060; case ECONNREFUSED: return 10061;
    case EHOSTDOWN: return 10064; case EHOSTUNREACH: return 10065;
    default: return 10022;
    }
}
static void fail(Ctx* c, U v = static_cast<U>(static_cast<u32>(SOCKET_ERROR))) { set_last_error(c, wsa_err(errno)); ret(c, v); }
static int af_in(int a) { return a == 23 ? AF_INET6 : a; }
static int af_out(int a) { return a == AF_INET6 ? 23 : a; }
static int fd_of(U s) { return s > 0x7FFFFFFF ? -1 : static_cast<int>(s); }

// sockaddr: identical layouts except the AF_INET6 value in the family field.
static socklen_t sa_in(U src, int len, sockaddr_storage& out) {
    if (!src || len <= 0) return 0;
    const socklen_t n = static_cast<socklen_t>(len > static_cast<int>(sizeof out) ? sizeof out : len);
    std::memcpy(&out, reinterpret_cast<const void*>(src), n);
    out.ss_family = static_cast<sa_family_t>(af_in(out.ss_family));
    return n;
}
static void sa_out(const sockaddr_storage& s, socklen_t n, U dst, U plen) {
    if (!dst || !plen) return;
    const int cap = static_cast<int>(ld32(plen));
    sockaddr_storage t = s;
    t.ss_family = static_cast<sa_family_t>(af_out(s.ss_family));
    std::memcpy(reinterpret_cast<void*>(dst), &t, static_cast<std::size_t>(cap < static_cast<int>(n) ? cap : n));
    st32(plen, static_cast<u32>(n));
}

W32(WS, "#115") {  // WSAStartup: Bionic sockets need no initialisation; report Winsock 2.2
    const U data = arg(c, 1);
    if (data) {
        std::memset(reinterpret_cast<void*>(data), 0, 408);
        st16(data, 0x0202); st16(data + 2, 0x0202);
        std::strcpy(reinterpret_cast<char*>(data + 16), "URM Winsock on Android sockets");
        std::strcpy(reinterpret_cast<char*>(data + 273), "Running");
    }
    ret(c, 0);
}
W32(WS, "#116") { ret(c, 0); }                                        // WSACleanup
W32(WS, "#111") { ret(c, c->thread->last_error); }                  // WSAGetLastError
W32(WS, "#112") { set_last_error(c, static_cast<u32>(arg(c, 0))); ret_void(c); }  // WSASetLastError
W32(WS, "#8") { ret(c, htonl(static_cast<u32>(arg(c, 0)))); }       // htonl
W32(WS, "#9") { ret(c, htons(static_cast<u16>(arg(c, 0)))); }       // htons
W32(WS, "#14") { ret(c, ntohl(static_cast<u32>(arg(c, 0)))); }      // ntohl
W32(WS, "#15") { ret(c, ntohs(static_cast<u16>(arg(c, 0)))); }      // ntohs
W32(WS, "#11") { ret(c, inet_addr(reinterpret_cast<const char*>(arg(c, 0)))); }  // inet_addr
W32(WS, "#12") {                                                     // inet_ntoa (per-thread buffer)
    static thread_local char buf[20];
    in_addr a; a.s_addr = static_cast<u32>(arg(c, 0));
    std::strncpy(buf, inet_ntoa(a), sizeof buf - 1);
    ret(c, reinterpret_cast<U>(buf));
}
W32(WS, "#23") {                                                     // socket
    const int fd = socket(af_in(static_cast<int>(arg(c, 0))), static_cast<int>(arg(c, 1)) | SOCK_CLOEXEC,
                          static_cast<int>(arg(c, 2)));
    if (fd < 0) { fail(c, INVALID_SOCKET); return; }
    ret(c, static_cast<U>(fd));
}
static void event_select_forget(int fd);
W32(WS, "#3") {                                                                        // closesocket
    event_select_forget(fd_of(arg(c, 0)));
    if (close(fd_of(arg(c, 0))) != 0) { fail(c); return; }
    ret(c, 0);
}
W32(WS, "#22") {                                                                       // shutdown
    if (shutdown(fd_of(arg(c, 0)), static_cast<int>(arg(c, 1))) != 0) { fail(c); return; }
    ret(c, 0);
}
W32(WS, "#2") {                                                                        // bind
    sockaddr_storage sa; const socklen_t n = sa_in(arg(c, 1), static_cast<int>(arg(c, 2)), sa);
    if (bind(fd_of(arg(c, 0)), reinterpret_cast<sockaddr*>(&sa), n) != 0) { fail(c); return; }
    ret(c, 0);
}
W32(WS, "#4") {                                                                        // connect
    sockaddr_storage sa; const socklen_t n = sa_in(arg(c, 1), static_cast<int>(arg(c, 2)), sa);
    if (connect(fd_of(arg(c, 0)), reinterpret_cast<sockaddr*>(&sa), n) != 0) { fail(c); return; }
    ret(c, 0);
}
W32(WS, "#13") { if (listen(fd_of(arg(c, 0)), static_cast<int>(arg(c, 1))) != 0) { fail(c); return; } ret(c, 0); }
W32(WS, "#1") {                                                                        // accept
    sockaddr_storage sa; socklen_t n = sizeof sa;
    const int fd = accept4(fd_of(arg(c, 0)), reinterpret_cast<sockaddr*>(&sa), &n, SOCK_CLOEXEC);
    if (fd < 0) { fail(c, INVALID_SOCKET); return; }
    sa_out(sa, n, arg(c, 1), arg(c, 2));
    ret(c, static_cast<U>(fd));
}
static int name_op(Ctx* c, bool peer) {
    sockaddr_storage sa; socklen_t n = sizeof sa;
    const int r = peer ? getpeername(fd_of(arg(c, 0)), reinterpret_cast<sockaddr*>(&sa), &n)
                       : getsockname(fd_of(arg(c, 0)), reinterpret_cast<sockaddr*>(&sa), &n);
    if (r == 0) sa_out(sa, n, arg(c, 1), arg(c, 2));
    return r;
}
W32(WS, "#5") { if (name_op(c, true) != 0) { fail(c); return; } ret(c, 0); }          // getpeername
W32(WS, "#6") { if (name_op(c, false) != 0) { fail(c); return; } ret(c, 0); }         // getsockname
static int msg_flags(u32 f) { return static_cast<int>((f & 7) | ((f & 8) ? MSG_WAITALL : 0)); }
W32(WS, "#19") {                                                                       // send
    const ssize_t r = send(fd_of(arg(c, 0)), reinterpret_cast<const void*>(arg(c, 1)), static_cast<u32>(arg(c, 2)),
                           msg_flags(static_cast<u32>(arg(c, 3))) | MSG_NOSIGNAL);
    if (r < 0) { fail(c); return; }
    ret(c, static_cast<U>(r));
}
W32(WS, "#16") {                                                                       // recv
    const ssize_t r = recv(fd_of(arg(c, 0)), reinterpret_cast<void*>(arg(c, 1)), static_cast<u32>(arg(c, 2)),
                           msg_flags(static_cast<u32>(arg(c, 3))));
    if (r < 0) { fail(c); return; }
    ret(c, static_cast<U>(r));
}
W32(WS, "#17") {                                                                       // recvfrom
    sockaddr_storage sa; socklen_t n = sizeof sa;
    const ssize_t r = recvfrom(fd_of(arg(c, 0)), reinterpret_cast<void*>(arg(c, 1)), static_cast<u32>(arg(c, 2)),
                               msg_flags(static_cast<u32>(arg(c, 3))), reinterpret_cast<sockaddr*>(&sa), &n);
    if (r < 0) { fail(c); return; }
    if (arg(c, 4)) sa_out(sa, n, arg(c, 4), arg(c, 5));
    ret(c, static_cast<U>(r));
}
W32(WS, "#20") {                                                                       // sendto
    sockaddr_storage sa; const socklen_t n = sa_in(arg(c, 4), static_cast<int>(arg(c, 5)), sa);
    const ssize_t r = sendto(fd_of(arg(c, 0)), reinterpret_cast<const void*>(arg(c, 1)), static_cast<u32>(arg(c, 2)),
                             msg_flags(static_cast<u32>(arg(c, 3))) | MSG_NOSIGNAL,
                             n ? reinterpret_cast<sockaddr*>(&sa) : nullptr, n);
    if (r < 0) { fail(c); return; }
    ret(c, static_cast<U>(r));
}

// ---- socket options -------------------------------------------------------------------------
enum OptKind { O_INT, O_BOOL_AS_INT, O_TIMEO, O_LINGER, O_ERROR, O_RAW, O_DONTFRAG };
static bool map_opt(int wl, int wo, int& l, int& o, OptKind& k) {
    k = O_INT;
    if (wl == 0xFFFF) {  // SOL_SOCKET
        l = SOL_SOCKET;
        switch (wo) {
        case 0x0004: o = SO_REUSEADDR; return true;
        case 0x0008: o = SO_KEEPALIVE; return true;
        case 0x0020: o = SO_BROADCAST; return true;
        case 0x0080: o = SO_LINGER; k = O_LINGER; return true;
        case 0x0100: o = SO_OOBINLINE; return true;
        case 0x1001: o = SO_SNDBUF; return true;
        case 0x1002: o = SO_RCVBUF; return true;
        case 0x1005: o = SO_SNDTIMEO; k = O_TIMEO; return true;
        case 0x1006: o = SO_RCVTIMEO; k = O_TIMEO; return true;
        case 0x1007: o = SO_ERROR; k = O_ERROR; return true;
        case 0x1008: o = SO_TYPE; return true;
        case 0x0002: o = SO_ACCEPTCONN; return true;
        default: return false;
        }
    }
    if (wl == IPPROTO_TCP) { l = IPPROTO_TCP; if (wo == 1) { o = TCP_NODELAY; return true; } return false; }
    if (wl == IPPROTO_IP) {
        l = IPPROTO_IP;
        switch (wo) {
        case 4: o = IP_TTL; return true;
        case 9: o = IP_MULTICAST_IF; k = O_RAW; return true;
        case 10: o = IP_MULTICAST_TTL; return true;
        case 11: o = IP_MULTICAST_LOOP; return true;
        case 12: o = IP_ADD_MEMBERSHIP; k = O_RAW; return true;
        case 13: o = IP_DROP_MEMBERSHIP; k = O_RAW; return true;
        case 14: o = IP_MTU_DISCOVER; k = O_DONTFRAG; return true;  // IP_DONTFRAGMENT (bool) == PMTU discovery mode
        default: return false;
        }
    }
    if (wl == 41) {  // IPPROTO_IPV6
        l = IPPROTO_IPV6;
        switch (wo) {
        case 4: o = IPV6_UNICAST_HOPS; return true;
        case 9: o = IPV6_MULTICAST_IF; return true;
        case 10: o = IPV6_MULTICAST_HOPS; return true;
        case 11: o = IPV6_MULTICAST_LOOP; return true;
        case 12: o = IPV6_ADD_MEMBERSHIP; k = O_RAW; return true;
        case 13: o = IPV6_DROP_MEMBERSHIP; k = O_RAW; return true;
        case 14: o = IPV6_DONTFRAG; return true;  // IPV6_DONTFRAG: same bool semantics
        case 27: o = IPV6_V6ONLY; return true;
        default: return false;
        }
    }
    return false;
}
W32(WS, "#21") {                                                                       // setsockopt
    const int fd = fd_of(arg(c, 0)), wl = static_cast<int>(arg(c, 1)), wo = static_cast<int>(arg(c, 2));
    const U val = arg(c, 3);
    const int len = static_cast<int>(arg(c, 4));
    if (wl == 0xFFFF && wo == static_cast<int>(0xFFFFFFFB)) { ret(c, 0); return; }  // SO_EXCLUSIVEADDRUSE == POSIX default
    int l, o; OptKind k;
    if (!map_opt(wl, wo, l, o, k)) {
        log("setsockopt(level %#x, option %#x) has no Android mapping", wl, wo);
        set_last_error(c, 10042); ret(c, static_cast<u32>(SOCKET_ERROR)); return;
    }
    int r;
    if (k == O_TIMEO) {
        const u32 ms = ld32(val);
        timeval tv{static_cast<time_t>(ms / 1000), static_cast<suseconds_t>((ms % 1000) * 1000)};
        r = setsockopt(fd, l, o, &tv, sizeof tv);
    } else if (k == O_LINGER) {
        linger lg{ld16(val), ld16(val + 2)};
        r = setsockopt(fd, l, o, &lg, sizeof lg);
    } else if (k == O_RAW) {
        r = setsockopt(fd, l, o, reinterpret_cast<const void*>(val), static_cast<socklen_t>(len));
    } else if (k == O_DONTFRAG) {
        const int on = len >= 4 ? static_cast<int>(ld32(val)) : (len >= 1 ? ld8(val) : 0);
        int v = on ? IP_PMTUDISC_DO : IP_PMTUDISC_DONT;
        r = setsockopt(fd, l, o, &v, sizeof v);
    } else {
        int v = len >= 4 ? static_cast<int>(ld32(val)) : (len >= 1 ? ld8(val) : 0);
        r = setsockopt(fd, l, o, &v, sizeof v);
    }
    if (r != 0) { fail(c); return; }
    ret(c, 0);
}
W32(WS, "#7") {                                                                        // getsockopt
    const int fd = fd_of(arg(c, 0)), wl = static_cast<int>(arg(c, 1)), wo = static_cast<int>(arg(c, 2));
    const U val = arg(c, 3), plen = arg(c, 4);
    int l, o; OptKind k;
    if (!map_opt(wl, wo, l, o, k)) {
        log("getsockopt(level %#x, option %#x) has no Android mapping", wl, wo);
        set_last_error(c, 10042); ret(c, static_cast<u32>(SOCKET_ERROR)); return;
    }
    if (k == O_TIMEO) {
        timeval tv{}; socklen_t n = sizeof tv;
        if (getsockopt(fd, l, o, &tv, &n) != 0) { fail(c); return; }
        st32(val, static_cast<u32>(tv.tv_sec * 1000 + tv.tv_usec / 1000)); st32(plen, 4);
    } else if (k == O_LINGER) {
        linger lg{}; socklen_t n = sizeof lg;
        if (getsockopt(fd, l, o, &lg, &n) != 0) { fail(c); return; }
        st16(val, static_cast<u16>(lg.l_onoff)); st16(val + 2, static_cast<u16>(lg.l_linger)); st32(plen, 4);
    } else if (k == O_RAW) {
        socklen_t n = ld32(plen);
        if (getsockopt(fd, l, o, reinterpret_cast<void*>(val), &n) != 0) { fail(c); return; }
        st32(plen, n);
    } else {
        int v = 0; socklen_t n = sizeof v;
        if (getsockopt(fd, l, o, &v, &n) != 0) { fail(c); return; }
        if (k == O_ERROR && v) v = static_cast<int>(wsa_err(v));
        if (k == O_DONTFRAG) v = (v == IP_PMTUDISC_DO || v == IP_PMTUDISC_PROBE) ? 1 : 0;
        if (o == SO_TYPE && l == SOL_SOCKET) v &= 0xF;
        st32(val, static_cast<u32>(v)); st32(plen, 4);
    }
    ret(c, 0);
}
W32(WS, "#10") {                                                                       // ioctlsocket
    const int fd = fd_of(arg(c, 0));
    const u32 cmd = static_cast<u32>(arg(c, 1));
    const U argp = arg(c, 2);
    if (cmd == 0x8004667Eu) {  // FIONBIO
        const int fl = fcntl(fd, F_GETFL);
        if (fl < 0 || fcntl(fd, F_SETFL, ld32(argp) ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK)) != 0) { fail(c); return; }
        ret(c, 0); return;
    }
    if (cmd == 0x4004667Fu) {  // FIONREAD
        int n = 0;
        if (ioctl(fd, FIONREAD, &n) != 0) { fail(c); return; }
        st32(argp, static_cast<u32>(n)); ret(c, 0); return;
    }
    log("ioctlsocket command %#x has no Android mapping", cmd);
    set_last_error(c, 10045); ret(c, static_cast<u32>(SOCKET_ERROR));
}

// ---- select / poll ------------------------------------------------------------------------------
// Win64 fd_set: u32 fd_count; (pad); SOCKET fd_array[64]
W32(WS, "#151") {                                                                      // __WSAFDIsSet
    const U s = arg(c, 0), set = arg(c, 1);
    const u32 n = ld32(set);
    for (u32 i = 0; i < n && i < 64; ++i) if (ld64(set + 8 + 8 * i) == s) { ret(c, 1); return; }
    ret(c, 0);
}
W32(WS, "#18") {                                                                       // select
    const U sets[3] = {arg(c, 1), arg(c, 2), arg(c, 3)};
    const U tvp = arg(c, 4);
    std::vector<pollfd> pf;
    std::vector<int> which;
    static const short ev[3] = {POLLIN, POLLOUT, POLLPRI};
    for (int k = 0; k < 3; ++k) {
        if (!sets[k]) continue;
        const u32 n = ld32(sets[k]);
        for (u32 i = 0; i < n && i < 64; ++i) { pf.push_back({fd_of(ld64(sets[k] + 8 + 8 * i)), ev[k], 0}); which.push_back(k); }
    }
    const int timeout = tvp ? static_cast<int>(ld32(tvp) * 1000 + ld32(tvp + 4) / 1000) : -1;
    int r;
    do { r = poll(pf.data(), pf.size(), timeout); } while (r < 0 && errno == EINTR);
    if (r < 0) { fail(c); return; }
    int total = 0;
    u32 cnt[3] = {0, 0, 0};
    std::vector<U> ready[3];
    for (std::size_t i = 0; i < pf.size(); ++i) {
        const int k = which[i];
        const short re = pf[i].revents;
        const bool hit = k == 0 ? (re & (POLLIN | POLLHUP | POLLERR)) : k == 1 ? (re & (POLLOUT | POLLERR)) : (re & POLLPRI);
        if (hit) ready[k].push_back(static_cast<U>(pf[i].fd));
    }
    for (int k = 0; k < 3; ++k) {
        if (!sets[k]) continue;
        for (U s : ready[k]) st64(sets[k] + 8 + 8 * cnt[k]++, s);
        st32(sets[k], cnt[k]);
        total += static_cast<int>(cnt[k]);
    }
    ret(c, static_cast<u32>(total));
}
W32(WS, "WSAPoll") {
    const U arr = arg(c, 0);
    const u32 n = static_cast<u32>(arg(c, 1));
    const int timeout = static_cast<int>(arg(c, 2));
    std::vector<pollfd> pf(n);
    auto to_host = [](u16 w) {
        short h = 0;
        if (w & 0x0100) h |= POLLRDNORM | POLLIN; if (w & 0x0200) h |= POLLRDBAND; if (w & 0x0400) h |= POLLPRI;
        if (w & 0x0010) h |= POLLWRNORM | POLLOUT; if (w & 0x0020) h |= POLLWRBAND;
        return h;
    };
    auto to_win = [](short h) {
        u16 w = 0;
        if (h & (POLLIN | POLLRDNORM)) w |= 0x0100; if (h & POLLRDBAND) w |= 0x0200; if (h & POLLPRI) w |= 0x0400;
        if (h & (POLLOUT | POLLWRNORM)) w |= 0x0010; if (h & POLLWRBAND) w |= 0x0020;
        if (h & POLLERR) w |= 0x0001; if (h & POLLHUP) w |= 0x0002; if (h & POLLNVAL) w |= 0x0004;
        return w;
    };
    for (u32 i = 0; i < n; ++i) pf[i] = {fd_of(ld64(arr + 16 * i)), to_host(ld16(arr + 16 * i + 8)), 0};
    int r;
    do { r = poll(pf.data(), n, timeout); } while (r < 0 && errno == EINTR);
    if (r < 0) { fail(c); return; }
    for (u32 i = 0; i < n; ++i) st16(arr + 16 * i + 10, to_win(pf[i].revents));
    ret(c, static_cast<u32>(r));
}

// ---- vectored I/O (non-overlapped only) --------------------------------------------------------
static bool wsabufs(U bufs, u32 n, std::vector<iovec>& iov) {
    iov.resize(n);
    for (u32 i = 0; i < n; ++i) iov[i] = {reinterpret_cast<void*>(ld64(bufs + 16 * i + 8)), ld32(bufs + 16 * i)};
    return true;
}
W32(WS, "WSASend") {
    if (arg(c, 5) || arg(c, 6)) fatal(c, 0, "WSASend with OVERLAPPED/completion routine is not implemented");
    std::vector<iovec> iov; wsabufs(arg(c, 1), static_cast<u32>(arg(c, 2)), iov);
    msghdr m{}; m.msg_iov = iov.data(); m.msg_iovlen = iov.size();
    const ssize_t r = sendmsg(fd_of(arg(c, 0)), &m, msg_flags(static_cast<u32>(arg(c, 4))) | MSG_NOSIGNAL);
    if (r < 0) { fail(c); return; }
    if (arg(c, 3)) st32(arg(c, 3), static_cast<u32>(r));
    ret(c, 0);
}
W32(WS, "WSARecv") {
    if (arg(c, 5) || arg(c, 6)) fatal(c, 0, "WSARecv with OVERLAPPED/completion routine is not implemented");
    std::vector<iovec> iov; wsabufs(arg(c, 1), static_cast<u32>(arg(c, 2)), iov);
    msghdr m{}; m.msg_iov = iov.data(); m.msg_iovlen = iov.size();
    const U pflags = arg(c, 4);
    const ssize_t r = recvmsg(fd_of(arg(c, 0)), &m, pflags ? msg_flags(ld32(pflags)) : 0);
    if (r < 0) { fail(c); return; }
    if (arg(c, 3)) st32(arg(c, 3), static_cast<u32>(r));
    if (pflags) st32(pflags, 0);
    ret(c, 0);
}
W32(WS, "WSAIoctl") {
    const u32 code = static_cast<u32>(arg(c, 1));
    if (code == 0x98000004u) {  // SIO_KEEPALIVE_VALS {onoff, time ms, interval ms}
        const U in = arg(c, 2);
        const int fd = fd_of(arg(c, 0));
        int on = static_cast<int>(ld32(in)), idle = static_cast<int>(ld32(in + 4) / 1000), intv = static_cast<int>(ld32(in + 8) / 1000);
        if (setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on) != 0) { fail(c); return; }
        if (on) {
            if (idle < 1) idle = 1; if (intv < 1) intv = 1;
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intv, sizeof intv);
        }
        if (arg(c, 6)) st32(arg(c, 6), 0);
        ret(c, 0);
        return;
    }
    log("WSAIoctl code %#x (e.g. extension function pointers AcceptEx/ConnectEx) is not provided", code);
    set_last_error(c, 10045);
    ret(c, static_cast<u32>(SOCKET_ERROR));
}

// ---- names -----------------------------------------------------------------------------------------
W32(WS, "#57") {                                                                       // gethostname
    if (gethostname(reinterpret_cast<char*>(arg(c, 0)), static_cast<std::size_t>(static_cast<u32>(arg(c, 1)))) != 0) { fail(c); return; }
    ret(c, 0);
}
static u32 eai_to_wsa(int e) {
    switch (e) {
    case EAI_NONAME: return 11001; case EAI_AGAIN: return 11002; case EAI_FAIL: return 11003;
    case EAI_FAMILY: return 10047; case EAI_MEMORY: return 8; case EAI_SERVICE: return 10109;
    case EAI_SOCKTYPE: return 10044; case EAI_BADFLAGS: return 10022;
#ifdef EAI_NODATA
    case EAI_NODATA: return 11004;
#endif
    case EAI_SYSTEM: return wsa_err(errno);
    default: return 11003;
    }
}
struct SlowDns {  // reports name lookups that took more than a second
    std::string host;
    std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    explicit SlowDns(const char* h) : host(h) {}
    ~SlowDns() {
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        if (ms > 1000) log("slow name lookup: %s, %lld ms, tid %d", host.c_str(), (long long)ms, (int)gettid());
    }
};
W32(WS, "getaddrinfo") {
    const U node = arg(c, 0), service = arg(c, 1), hints = arg(c, 2), res = arg(c, 3);
    addrinfo h{}; addrinfo* hp = nullptr;
    if (hints) {
        const u32 wf = ld32(hints);
        h.ai_flags = static_cast<int>(wf & 7) | ((wf & 8) ? AI_NUMERICSERV : 0) | ((wf & 0x100) ? AI_ALL : 0) |
                     ((wf & 0x400) ? AI_ADDRCONFIG : 0) | ((wf & 0x800) ? AI_V4MAPPED : 0);
        h.ai_family = af_in(static_cast<int>(ld32(hints + 4)));
        h.ai_socktype = static_cast<int>(ld32(hints + 8));
        h.ai_protocol = static_cast<int>(ld32(hints + 12));
        hp = &h;
    }
    addrinfo* out = nullptr;
    const SlowDns slow(node ? reinterpret_cast<const char*>(node) : "");
    const int r = getaddrinfo(node ? reinterpret_cast<const char*>(node) : nullptr,
                              service ? reinterpret_cast<const char*>(service) : nullptr, hp, &out);
    if (r != 0) { const u32 e = eai_to_wsa(r); set_last_error(c, e); ret(c, e); return; }
    // Windows ADDRINFOA: flags,family,socktype,protocol (4 each), size_t addrlen, char* canonname, sockaddr* addr, next
    U head = 0, *link = &head;
    for (addrinfo* a = out; a; a = a->ai_next) {
        auto* w = static_cast<u8*>(std::calloc(1, 48 + sizeof(sockaddr_storage)));
        const U wa = reinterpret_cast<U>(w);
        st32(wa, static_cast<u32>(a->ai_flags & 7));
        st32(wa + 4, static_cast<u32>(af_out(a->ai_family)));
        st32(wa + 8, static_cast<u32>(a->ai_socktype));
        st32(wa + 12, static_cast<u32>(a->ai_protocol));
        st64(wa + 16, a->ai_addrlen);
        if (a->ai_canonname) st64(wa + 24, reinterpret_cast<U>(strdup(a->ai_canonname)));
        if (a->ai_addr) {
            std::memcpy(w + 48, a->ai_addr, a->ai_addrlen);
            st16(wa + 48, static_cast<u16>(af_out(a->ai_addr->sa_family)));
            st64(wa + 32, wa + 48);
        }
        *link = wa;
        link = reinterpret_cast<U*>(w + 40);
    }
    freeaddrinfo(out);
    st64(res, head);
    ret(c, 0);
}
W32(WS, "freeaddrinfo") {
    U p = arg(c, 0);
    while (p) {
        const U next = ld64(p + 40);
        if (ld64(p + 24)) std::free(reinterpret_cast<void*>(ld64(p + 24)));
        std::free(reinterpret_cast<void*>(p));
        p = next;
    }
    ret_void(c);
}
W32(WS, "getnameinfo") {
    sockaddr_storage sa; const socklen_t n = sa_in(arg(c, 0), static_cast<int>(arg(c, 1)), sa);
    const u32 wf = static_cast<u32>(arg(c, 6));
    const int f = ((wf & 1) ? NI_NOFQDN : 0) | ((wf & 2) ? NI_NUMERICHOST : 0) | ((wf & 4) ? NI_NAMEREQD : 0) |
                  ((wf & 8) ? NI_NUMERICSERV : 0) | ((wf & 16) ? NI_DGRAM : 0);
    const int r = getnameinfo(reinterpret_cast<sockaddr*>(&sa), n, reinterpret_cast<char*>(arg(c, 2)),
                              static_cast<socklen_t>(static_cast<u32>(arg(c, 3))), reinterpret_cast<char*>(arg(c, 4)),
                              static_cast<socklen_t>(static_cast<u32>(arg(c, 5))), f);
    if (r != 0) { const u32 e = eai_to_wsa(r); set_last_error(c, e); ret(c, e); return; }
    ret(c, 0);
}
W32(WS, "inet_pton") {
    const int r = inet_pton(af_in(static_cast<int>(arg(c, 0))), reinterpret_cast<const char*>(arg(c, 1)),
                            reinterpret_cast<void*>(arg(c, 2)));
    if (r < 0) { set_last_error(c, 10047); ret(c, static_cast<u32>(-1)); return; }
    ret(c, static_cast<u32>(r));
}
W32(WS, "inet_ntop") {
    const char* r = inet_ntop(af_in(static_cast<int>(arg(c, 0))), reinterpret_cast<const void*>(arg(c, 1)),
                              reinterpret_cast<char*>(arg(c, 2)), static_cast<socklen_t>(arg(c, 3)));
    if (!r) { fail(c, 0); return; }
    ret(c, arg(c, 2));
}

// ---------------------------------------------------------------------------- WSA event model
// WSAEventSelect associates a socket with an event object and a set of FD_* network events; the event becomes
// signaled while one of them is pending. Network state is sampled with poll() (plus a MSG_PEEK to tell FD_READ
// from FD_CLOSE): pending events are level-based, except FD_CONNECT, which is reported once, when a connect in
// progress completes (with its SO_ERROR). WSAWaitForMultipleEvents waits on the events and on the associated
// sockets together.
enum : long { FD_READ = 1, FD_WRITE = 2, FD_OOB = 4, FD_ACCEPT = 8, FD_CONNECT = 0x10, FD_CLOSE = 0x20 };
struct EvAssoc { U ev = 0; long mask = 0; bool connected = false; };
static std::mutex g_evsel_mu;
static std::unordered_map<int, EvAssoc> g_evsel;
static void event_select_forget(int fd) { std::lock_guard<std::mutex> l(g_evsel_mu); g_evsel.erase(fd); }

static long sample_events(int fd, long mask, bool& connected, u32 errs[10]) {
    long out = 0;
    pollfd p{fd, static_cast<short>(POLLIN | POLLOUT | POLLPRI), 0};
    if (poll(&p, 1, 0) <= 0) return 0;
    int type = 0, listening = 0;
    socklen_t tl = sizeof type, ll = sizeof listening;
    getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl);
    getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &ll);
    int soerr = 0;
    socklen_t el = sizeof soerr;
    if (p.revents & (POLLERR | POLLOUT)) getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &el);
    const u32 werr = soerr ? wsa_err(soerr) : 0;
    if (type == SOCK_STREAM && !listening && !connected && (p.revents & (POLLOUT | POLLERR | POLLHUP))) {
        out |= FD_CONNECT;
        errs[4] = werr;
        if (!werr) connected = true;
    }
    if (listening) {
        if (p.revents & POLLIN) out |= FD_ACCEPT;
    } else if (p.revents & POLLIN) {
        if (type == SOCK_STREAM) {
            char b;
            const ssize_t r = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
            if (r > 0) out |= FD_READ;
            else if (r == 0) out |= FD_CLOSE;
            else if (errno != EAGAIN && errno != EWOULDBLOCK) { out |= FD_CLOSE; errs[5] = wsa_err(errno); }
        } else {
            out |= FD_READ;
        }
    }
    if ((p.revents & POLLOUT) && connected && !werr) out |= FD_WRITE;
    if (p.revents & POLLPRI) out |= FD_OOB;
    if (type == SOCK_STREAM && connected && (p.revents & (POLLHUP | POLLERR))) { out |= FD_CLOSE; if (werr) errs[5] = werr; }
    return out & mask;
}

W32(WS, "WSACreateEvent") { ret(c, event_create(true, false)); }   // manual-reset, non-signaled
W32(WS, "WSASetEvent") { if (!event_set(arg(c, 0), true)) { set_last_error(c, 6); ret(c, 0); return; } ret(c, 1); }
W32(WS, "WSAResetEvent") { if (!event_set(arg(c, 0), false)) { set_last_error(c, 6); ret(c, 0); return; } ret(c, 1); }
W32(WS, "WSACloseEvent") {
    if (event_state(arg(c, 0)) < 0) { set_last_error(c, 6); ret(c, 0); return; }
    close_handle(arg(c, 0));
    ret(c, 1);
}
W32(WS, "WSAEventSelect") {
    const int fd = fd_of(arg(c, 0));
    const U ev = arg(c, 1);
    const long mask = static_cast<long>(static_cast<i32>(arg(c, 2)));
    int type = 0;
    socklen_t tl = sizeof type;
    if (fd < 0 || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) != 0) { set_last_error(c, 10038); ret(c, static_cast<u32>(SOCKET_ERROR)); return; }  // WSAENOTSOCK
    if (mask && event_state(ev) < 0) { set_last_error(c, 6); ret(c, static_cast<u32>(SOCKET_ERROR)); return; }  // WSA_INVALID_HANDLE
    // the socket becomes non-blocking, as WSAEventSelect does on Windows
    const int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    std::lock_guard<std::mutex> l(g_evsel_mu);
    auto it = g_evsel.find(fd);
    if (it == g_evsel.end()) {
        EvAssoc a;
        sockaddr_storage ss{};
        socklen_t sl = sizeof ss;
        a.connected = type != SOCK_STREAM || getpeername(fd, reinterpret_cast<sockaddr*>(&ss), &sl) == 0;
        it = g_evsel.emplace(fd, a).first;
    }
    it->second.ev = mask ? ev : 0;
    it->second.mask = mask;
    ret(c, 0);
}
W32(WS, "WSAEnumNetworkEvents") {
    const int fd = fd_of(arg(c, 0));
    const U ev = arg(c, 1), out = arg(c, 2);
    if (!out) { set_last_error(c, 10014); ret(c, static_cast<u32>(SOCKET_ERROR)); return; }  // WSAEFAULT
    u32 errs[10] = {};
    long got = 0;
    {
        std::lock_guard<std::mutex> l(g_evsel_mu);
        auto it = g_evsel.find(fd);
        if (it != g_evsel.end() && it->second.mask) got = sample_events(fd, it->second.mask, it->second.connected, errs);
    }
    st32(out, static_cast<u32>(got));
    for (int i = 0; i < 10; ++i) st32(out + 4 + 4 * i, errs[i]);
    if (ev) event_set(ev, false);
    ret(c, 0);
}
W32(WS, "WSAWaitForMultipleEvents") {
    const u32 n = static_cast<u32>(arg(c, 0));
    const U evs = arg(c, 1);
    const bool all = static_cast<u32>(arg(c, 2)) != 0;
    const u32 timeout = static_cast<u32>(arg(c, 3));
    if (n == 0 || n > 64 || !evs) { set_last_error(c, 87); ret(c, 0xFFFFFFFFu); return; }  // WSA_WAIT_FAILED
    std::vector<U> ev(n);
    for (u32 i = 0; i < n; ++i) ev[i] = ld64(evs + 8 * i);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout);
    for (;;) {
        // signal the events whose sockets have a selected network event pending (sampling does not consume)
        std::vector<pollfd> fds;
        {
            std::lock_guard<std::mutex> l(g_evsel_mu);
            for (auto& [fd, a] : g_evsel) {
                if (!a.mask) continue;
                bool mine = false;
                for (U e : ev) mine = mine || e == a.ev;
                if (!mine) continue;
                bool conn = a.connected;
                u32 errs[10] = {};
                if (sample_events(fd, a.mask, conn, errs)) event_set(a.ev, true);
                short want = 0;
                if (a.mask & (FD_READ | FD_ACCEPT | FD_CLOSE)) want |= POLLIN;
                if ((a.mask & FD_WRITE) || ((a.mask & FD_CONNECT) && !a.connected)) want |= POLLOUT;  // no spin once connected
                if (a.mask & FD_OOB) want |= POLLPRI;
                fds.push_back(pollfd{fd, want, 0});
            }
        }
        u32 signaled = 0, first = n;
        for (u32 i = 0; i < n; ++i) {
            const int st = event_state(ev[i]);
            if (st < 0) { set_last_error(c, 6); ret(c, 0xFFFFFFFFu); return; }
            if (st == 1) { ++signaled; if (first == n) first = i; }
        }
        if (all ? signaled == n : signaled > 0) { ret(c, all ? 0 : first); return; }  // WSA_WAIT_EVENT_0 + i
        const auto now = std::chrono::steady_clock::now();
        if (timeout != 0xFFFFFFFFu && now >= deadline) { ret(c, 0x102); return; }  // WSA_WAIT_TIMEOUT
        long slice = 10;
        if (timeout != 0xFFFFFFFFu) {
            const long left = static_cast<long>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (left < slice) slice = left < 1 ? 1 : left;
        }
        if (fds.empty()) usleep(static_cast<useconds_t>(slice) * 1000);
        else poll(fds.data(), fds.size(), static_cast<int>(slice));
    }
}

// ---------------------------------------------------------------------------- legacy resolver (per-thread results)
// Windows x64 hostent: {char* h_name; char** h_aliases; short h_addrtype; short h_length; char** h_addr_list;}
// protoent: {char* p_name; char** p_aliases; short p_proto;} -- different from Bionic's int fields, so rebuilt.
struct WinHostent { U name; U aliases; i16 addrtype; i16 length; u32 pad; U addr_list; };
struct WinProtoent { U name; U aliases; i16 proto; };
W32(WS, "#52") {                                                                       // gethostbyname
    static thread_local WinHostent he;
    static thread_local std::string name;
    static thread_local std::vector<in_addr> addrs;
    static thread_local std::vector<U> list;
    static thread_local U no_alias = 0;
    const std::string host = arg(c, 0) ? a2u(arg(c, 0)) : std::string();
    addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_flags = AI_CANONNAME;
    const SlowDns slow(host.c_str());
    const int r = getaddrinfo(host.c_str(), nullptr, &hints, &res);
    if (r != 0 || !res) {
        set_last_error(c, r == EAI_NONAME || r == EAI_NODATA ? 11001u /*WSAHOST_NOT_FOUND*/ : 11002u /*WSATRY_AGAIN*/);
        ret(c, 0);
        return;
    }
    name = res->ai_canonname ? res->ai_canonname : host;
    addrs.clear();
    for (addrinfo* a = res; a; a = a->ai_next)
        if (a->ai_family == AF_INET) addrs.push_back(reinterpret_cast<sockaddr_in*>(a->ai_addr)->sin_addr);
    freeaddrinfo(res);
    list.clear();
    for (auto& a : addrs) list.push_back(reinterpret_cast<U>(&a));
    list.push_back(0);
    he = WinHostent{reinterpret_cast<U>(name.c_str()), reinterpret_cast<U>(&no_alias), 2, 4, 0, reinterpret_cast<U>(list.data())};
    ret(c, reinterpret_cast<U>(&he));
}
W32(WS, "#53") {                                                                       // getprotobyname
    static thread_local WinProtoent pe;
    static thread_local std::string name;
    static thread_local U no_alias = 0;
    const std::string n = arg(c, 0) ? a2u(arg(c, 0)) : std::string();
    static const struct { const char* n; int p; } kProtos[] = {{"ip", 0}, {"icmp", 1}, {"tcp", 6}, {"udp", 17}, {"ipv6", 41}, {"icmpv6", 58}};
    for (const auto& k : kProtos) {
        if (strcasecmp(k.n, n.c_str()) != 0) continue;
        name = k.n;
        pe = WinProtoent{reinterpret_cast<U>(name.c_str()), reinterpret_cast<U>(&no_alias), static_cast<i16>(k.p)};
        ret(c, reinterpret_cast<U>(&pe));
        return;
    }
    set_last_error(c, 11004);  // WSANO_DATA
    ret(c, 0);
}

} // namespace urm
