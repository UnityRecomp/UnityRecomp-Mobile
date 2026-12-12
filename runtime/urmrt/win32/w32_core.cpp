// Bridge registry, kernel object handles, string/path helpers, guest callbacks.
#include "w32.hpp"
#include <cerrno>
#include <cstring>
#include <map>
#include <mutex>
#include <string>

namespace urm {

namespace {
struct Key { std::string dll, name; bool operator<(const Key& o) const { return dll != o.dll ? dll < o.dll : name < o.name; } };
std::map<Key, GuestFn>& registry() { static std::map<Key, GuestFn> m; return m; }
std::map<std::string, GuestFn>& by_name() { static std::map<std::string, GuestFn> m; return m; }
std::string lower(std::string s) { for (auto& ch : s) ch = static_cast<char>(tolower(static_cast<unsigned char>(ch))); return s; }
}

BridgeReg::BridgeReg(const char* dll, const char* name, GuestFn fn) {
    registry()[Key{lower(dll), name}] = fn;
    by_name()[name] = fn;
}
GuestFn resolve_bridge(const char* dll, const char* name) {
    auto it = registry().find(Key{lower(dll), name});
    return it == registry().end() ? nullptr : it->second;
}
bool has_bridged_dll(const char* dll) {
    auto it = registry().lower_bound(Key{lower(dll), std::string()});
    return it != registry().end() && it->first.dll == lower(dll);
}
GuestFn resolve_bridge_any(const char* name) {
    auto it = by_name().find(name);
    return it == by_name().end() ? nullptr : it->second;
}

[[noreturn]] void missing_import(Ctx* c, const char* dll, const char* name) {
    char msg[384];
    std::snprintf(msg, sizeof msg, "Win32 import %s!%s has no Android bridge yet (called by translated code)", dll, name);
    U ret_addr = c ? ld64(c->r[4]) : 0;
    fatal(c, ret_addr >= g_img ? ret_addr - g_img : 0, msg);
}

// ---- handles ----------------------------------------------------------------------
static std::mutex g_hmutex;
KObject* kobj(U h, KType type) {
    if (h == 0 || h == INVALID_HANDLE || h == PSEUDO_THREAD || (h & 7)) return nullptr;
    auto* o = reinterpret_cast<KObject*>(h);
    // no lock: the collector resolves thread handles while other threads are stopped at any instruction
    if (__atomic_load_n(&o->magic, __ATOMIC_ACQUIRE) != 0x4A424F4B || o->type != type) return nullptr;
    return o;
}
U new_handle(KObject* o) { return reinterpret_cast<U>(o); }
void close_handle(U h) {
    if (h == 0 || h == INVALID_HANDLE || h == PSEUDO_THREAD || (h & 7)) return;
    auto* o = reinterpret_cast<KObject*>(h);
    {
        GcSafeLock l(g_hmutex);
        if (o->magic != 0x4A424F4B) return;
        if (--o->refs > 0) return;
        __atomic_store_n(&o->magic, 0u, __ATOMIC_RELEASE);
    }
    delete o;
}

// ---- strings -----------------------------------------------------------------------
U wcslen16(U w) { U n = 0; while (ld16(w + 2 * n)) ++n; return n; }

std::string w2u(U w, long len) {
    std::string out;
    if (!w) return out;
    const U n = len < 0 ? wcslen16(w) : static_cast<U>(len);
    for (U i = 0; i < n; ++i) {
        u32 ch = ld16(w + 2 * i);
        if (ch >= 0xD800 && ch < 0xDC00 && i + 1 < n) {
            const u32 lo = ld16(w + 2 * (i + 1));
            if (lo >= 0xDC00 && lo < 0xE000) { ch = 0x10000 + ((ch - 0xD800) << 10) + (lo - 0xDC00); ++i; }
        }
        if (ch < 0x80) out += static_cast<char>(ch);
        else if (ch < 0x800) { out += static_cast<char>(0xC0 | (ch >> 6)); out += static_cast<char>(0x80 | (ch & 63)); }
        else if (ch < 0x10000) { out += static_cast<char>(0xE0 | (ch >> 12)); out += static_cast<char>(0x80 | ((ch >> 6) & 63)); out += static_cast<char>(0x80 | (ch & 63)); }
        else { out += static_cast<char>(0xF0 | (ch >> 18)); out += static_cast<char>(0x80 | ((ch >> 12) & 63)); out += static_cast<char>(0x80 | ((ch >> 6) & 63)); out += static_cast<char>(0x80 | (ch & 63)); }
    }
    return out;
}

std::u16string u2w(const std::string& s) {
    std::u16string out;
    for (std::size_t i = 0; i < s.size();) {
        u32 c = static_cast<unsigned char>(s[i]);
        int n = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 1;
        if (n == 1 && c >= 0x80) c = 0xFFFD;
        else if (n > 1) {
            c &= (0x7F >> n);
            for (int k = 1; k < n && i + k < s.size(); ++k) c = (c << 6) | (static_cast<unsigned char>(s[i + k]) & 63);
        }
        i += n;
        if (c >= 0x10000) { c -= 0x10000; out += static_cast<char16_t>(0xD800 + (c >> 10)); out += static_cast<char16_t>(0xDC00 + (c & 1023)); }
        else out += static_cast<char16_t>(c);
    }
    return out;
}

std::string a2u(U str, long len) {
    if (!str) return {};
    if (len < 0) return std::string(reinterpret_cast<const char*>(str));
    return std::string(reinterpret_cast<const char*>(str), static_cast<std::size_t>(len));
}

U put_w(U buf, U cap, const std::u16string& s, bool& fits) {
    fits = s.size() + 1 <= cap;
    if (!fits) return s.size() + 1;
    for (std::size_t i = 0; i < s.size(); ++i) st16(buf + 2 * i, s[i]);
    st16(buf + 2 * s.size(), 0);
    return s.size();
}

std::string host_path(U wpath) {
    std::string p = w2u(wpath);
    if (p.rfind("\\\\?\\", 0) == 0) p = p.substr(4);
    for (auto& ch : p) if (ch == '\\') ch = '/';
    // The guest sees the Android filesystem as drive Z: (the Wine convention, see GetCurrentDirectoryW): "Z:/x" is "/x".
    // Other drive letters have no meaning on Android; keep them visible in logs.
    if (p.size() >= 2 && (p[0] == 'Z' || p[0] == 'z') && p[1] == ':') p = p.size() == 2 ? "/" : p.substr(2);
    return p;
}

u32 errno_to_win32(int e) {
    switch (e) {
    case 0: return ERROR_SUCCESS;
    case ENOENT: return ERROR_FILE_NOT_FOUND;
    case ENOTDIR: return ERROR_PATH_NOT_FOUND;
    case EACCES: case EPERM: case EROFS: return ERROR_ACCESS_DENIED;
    case EBADF: return ERROR_INVALID_HANDLE;
    case ENOMEM: return ERROR_NOT_ENOUGH_MEMORY;
    case EEXIST: return ERROR_ALREADY_EXISTS;
    case EINVAL: return ERROR_INVALID_PARAMETER;
    case EISDIR: return ERROR_DIRECTORY;
    default: return 1117; // ERROR_IO_DEVICE
    }
}

// ---- guest/native calls -------------------------------------------------------------
U call_guest(Ctx* c, U fn, std::initializer_list<U> args) {
    // Reentrant guest call from a bridge: build a Win64 frame below the current RSP.
    U saved[16];
    std::memcpy(saved, c->r, sizeof saved);
    const std::size_t n = args.size();
    U sp = (c->r[4] - 64 - 8 * (n > 4 ? n : 4)) & ~U(15);
    std::size_t i = 0;
    for (U v : args) {
        if (i < 4) c->r[(const int[]){1, 2, 8, 9}[i]] = v;
        else st64(sp + 8 * i, v);  // arg i>=4 at [rsp+8+8*i] once the return address is pushed
        ++i;
    }
    c->r[4] = sp;
    push(c, 0);
    call(c, fn);
    const U result = c->r[0];
    // Callee-saved registers are restored by the guest itself; restore volatile ones and RSP.
    const U rbx = c->r[3], rbp = c->r[5], rsi = c->r[6], rdi = c->r[7];
    std::memcpy(c->r, saved, sizeof saved);
    c->r[3] = rbx; c->r[5] = rbp; c->r[6] = rsi; c->r[7] = rdi;
    return result;
}

void native_int_thunk(Ctx* c, U target) {
    // Integer/pointer-only native callee: Win64 RCX,RDX,R8,R9,[rsp+0x28..] -> AAPCS64 x0..x7.
    typedef U (*F8)(U, U, U, U, U, U, U, U);
    const U sp = c->r[4];  // points at the guest return address
    const U a4 = ld64(sp + 0x28), a5 = ld64(sp + 0x30), a6 = ld64(sp + 0x38), a7 = ld64(sp + 0x40);
    const U r = reinterpret_cast<F8>(target)(c->r[1], c->r[2], c->r[8], c->r[9], a4, a5, a6, a7);
    c->r[0] = r;
    c->r[4] += 8;  // emulate the callee's RET
}

} // namespace urm
