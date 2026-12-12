// SteamBridge forwarding (V19.9), host side: executes one steam_api64 flat call of the phone with the official
// steam_api64.dll loaded by this process, inside the Steam session the Steam client started for the app.
//
// Every entry of sb_forward_host_gen.inc is instantiated with the prototype declared by the official
// Steamworks SDK 1.57 headers (decltype of the declaration), so the arity and the C types of each argument
// come from the SDK, not from the wire. The wire only carries values and memory; the host checks that their
// shape matches the prototype (arity, pointer vs value, minimum struct sizes) and refuses anything else.
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <dlfcn.h>
#define SB_LINUX_HOST 1
#endif
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <type_traits>
#include <vector>

#include "steam/steam_api.h"
#include "steam/steam_gameserver.h"
#include "steam/isteamnetworkingsockets.h"
#include "steam/isteamnetworkingutils.h"
#include "steam/isteamnetworkingmessages.h"
#include "steam/steamnetworkingfakeip.h"
#include "steam/steam_api_flat.h"

#include "sb_forward.h"

namespace sbf {
namespace {

struct Slot {
    uint8_t tag = T_VAL;
    uint64_t v = 0;
    std::vector<uint8_t> buf;
};

#ifndef _WIN32
// V22, Linux ARM64 host: the phone sends Win64 struct memory; Valve's Linux library uses the Linux packing.
// Lay<E> lists, for each struct whose two layouts differ (gen_layouts.py, measured from the SDK headers),
// the field copies that convert one layout into the other. Structs not listed are identical.
struct Copy { uint32_t win, lin, size; };
template <class E> struct Lay { static constexpr bool differ = false; };
#define SB_UNPAREN(...) __VA_ARGS__
#define SB_LAYOUT(T, id, ws, ls, n, copies)     template <> struct Lay<T> { static constexpr bool differ = true; static constexpr uint32_t win = ws, lin = ls, count = n;                                 static constexpr Copy c[n] = SB_UNPAREN copies; };
#include "sb_layouts_gen.inc"
#undef SB_LAYOUT
// Converts every whole element of a buffer (one struct or an array of them) between the two layouts.
template <class E> std::vector<uint8_t> relayout(const std::vector<uint8_t>& in, bool to_linux) {
    const uint32_t from = to_linux ? Lay<E>::win : Lay<E>::lin, to = to_linux ? Lay<E>::lin : Lay<E>::win;
    const size_t n = in.size() / from;
    std::vector<uint8_t> out(n ? n * to : to, 0);
    for (size_t k = 0; k < n; ++k)
        for (const Copy& c : Lay<E>::c)
            std::memcpy(out.data() + k * to + (to_linux ? c.lin : c.win), in.data() + k * from + (to_linux ? c.win : c.lin), c.size);
    return out;
}
template <class T> using Pointee = std::remove_cv_t<std::remove_pointer_t<std::remove_reference_t<T>>>;
template <class T> void to_linux(Slot& s) {
    using E = Pointee<T>;
    if constexpr ((std::is_pointer_v<T> || std::is_reference_v<T> || std::is_class_v<T>) && std::is_class_v<E>) {
        if constexpr (Lay<E>::differ)
            if (s.tag == T_IN || s.tag == T_INOUT || s.tag == T_OUT) s.buf = relayout<E>(s.buf, true);
    }
}
template <class T> void to_win(Slot& s) {
    using E = Pointee<T>;
    if constexpr ((std::is_pointer_v<T> || std::is_reference_v<T> || std::is_class_v<T>) && std::is_class_v<E>) {
        if constexpr (Lay<E>::differ)
            if (s.tag == T_IN || s.tag == T_INOUT || s.tag == T_OUT) s.buf = relayout<E>(s.buf, false);
    }
}
#endif

template <class T> bool shape_ok(const Slot& s) {
    if constexpr (std::is_pointer_v<T>) {
        using E = std::remove_cv_t<std::remove_pointer_t<T>>;
        if (s.tag == T_NULL || s.tag == T_VAL) return true;   // NULL, or an opaque value of this host (interfaces)
        if constexpr (std::is_class_v<E>) {
            if constexpr (sizeof(E) > 0) return s.buf.size() >= sizeof(E);
        }
        return true;
    } else if constexpr (std::is_lvalue_reference_v<T>) {
        using E = std::remove_cv_t<std::remove_reference_t<T>>;
        return s.tag != T_NULL && s.tag != T_VAL && s.buf.size() >= sizeof(E);
    } else if constexpr (std::is_class_v<T>) {
        return s.tag == T_VAL ? sizeof(T) <= 8 : s.buf.size() >= sizeof(T);
    } else {
        return s.tag == T_VAL;
    }
}

template <class T> T conv(Slot& s) {
    if constexpr (std::is_pointer_v<T>) {
        if (s.tag == T_NULL) return nullptr;
        if (s.tag == T_VAL) return reinterpret_cast<T>(static_cast<uintptr_t>(s.v));
        return reinterpret_cast<T>(s.buf.data());
    } else if constexpr (std::is_lvalue_reference_v<T>) {
        return *reinterpret_cast<std::remove_reference_t<T>*>(s.buf.data());
    } else if constexpr (std::is_same_v<T, float>) {
        float f; const uint32_t b = uint32_t(s.v); std::memcpy(&f, &b, 4); return f;
    } else if constexpr (std::is_same_v<T, double>) {
        double d; std::memcpy(&d, &s.v, 8); return d;
    } else if constexpr (std::is_class_v<T>) {
        T t;
        if (s.tag == T_VAL) std::memcpy(&t, &s.v, sizeof t);
        else std::memcpy(&t, s.buf.data(), sizeof t);
        return t;
    } else if constexpr (std::is_same_v<T, bool>) {
        return (s.v & 0xff) != 0;
    } else {
        return static_cast<T>(s.v);
    }
}

template <class F> struct Inv;
template <class R, class... A> struct Inv<R (*)(A...)> {
    template <std::size_t... I>
    static R call(R (*f)(A...), std::vector<Slot>& s, std::index_sequence<I...>) { return f(conv<A>(s[I])...); }
    template <std::size_t... I>
    static bool shapes(const std::vector<Slot>& s, std::index_sequence<I...>) { return (true && ... && shape_ok<A>(s[I])); }

    static Status run(void* fn, std::vector<Slot>& s, uint8_t rk, std::vector<uint8_t>& ret) {
        if (s.size() != sizeof...(A) || !shapes(s, std::index_sequence_for<A...>{})) return ST_BAD_REQUEST;
        auto f = reinterpret_cast<R (*)(A...)>(fn);
#ifndef _WIN32
        relayout_args(s, true, std::index_sequence_for<A...>{});
        struct Back { std::vector<Slot>& s; ~Back() { relayout_args(s, false, std::index_sequence_for<A...>{}); } } back{s};
#endif
        if constexpr (std::is_void_v<R>) {
            if (rk != R_VOID) return ST_BAD_REQUEST;
            call(f, s, std::index_sequence_for<A...>{});
            return ST_OK;
        } else {
            if (!ret_kind_ok<R>(rk)) return ST_BAD_REQUEST;
            R r = call(f, s, std::index_sequence_for<A...>{});
            encode(r, rk, s, ret);
            return ST_OK;
        }
    }
#ifndef _WIN32
    template <std::size_t... I> static void relayout_args(std::vector<Slot>& s, bool linux, std::index_sequence<I...>) {
        if (linux) (to_linux<A>(s[I]), ...);
        else (to_win<A>(s[I]), ...);
    }
#endif
    template <class T> static bool ret_kind_ok(uint8_t rk) {
        if constexpr (std::is_same_v<T, const char*>) return rk == R_STR;
        else if constexpr (std::is_pointer_v<T>) return rk == R_OPAQUE || rk == R_INNER;
        else if constexpr (std::is_same_v<T, float>) return rk == R_F32;
        else if constexpr (std::is_same_v<T, double>) return rk == R_F64;
        else if constexpr (std::is_class_v<T>) return rk == R_STRUCT;
        else return rk == R_INT;
    }
    template <class T> static void encode(const T& r, uint8_t rk, const std::vector<Slot>& s, std::vector<uint8_t>& out) {
        auto put = [&](const void* p, size_t n) { out.insert(out.end(), (const uint8_t*)p, (const uint8_t*)p + n); };
        if constexpr (std::is_same_v<T, const char*>) {
            const uint8_t present = r != nullptr;
            put(&present, 1);
            if (r) { const uint32_t n = uint32_t(std::strlen(r)); put(&n, 4); put(r, n); }
        } else if constexpr (std::is_pointer_v<T>) {
            if (rk == R_OPAQUE) { const uint64_t v = reinterpret_cast<uintptr_t>(r); put(&v, 8); return; }
            // R_INNER: a pointer into one of the caller's buffers (e.g. inside a SteamNetworkingIdentity).
            int32_t index = -1; uint32_t offset = 0;
            const auto* p = reinterpret_cast<const uint8_t*>(r);
            for (size_t i = 0; p && i < s.size(); ++i)
                if (!s[i].buf.empty() && p >= s[i].buf.data() && p < s[i].buf.data() + s[i].buf.size()) {
                    index = int32_t(i); offset = uint32_t(p - s[i].buf.data()); break;
                }
            if (p && index < 0) index = -2;   // points outside the caller's memory: refused by the phone
            put(&index, 4); put(&offset, 4);
        } else if constexpr (std::is_same_v<T, float>) {
            put(&r, 4);
        } else if constexpr (std::is_class_v<T>) {
#ifndef _WIN32
            if constexpr (Lay<T>::differ) {
                std::vector<uint8_t> lin(reinterpret_cast<const uint8_t*>(&r), reinterpret_cast<const uint8_t*>(&r) + sizeof r);
                const auto win = relayout<T>(lin, false);
                put(win.data(), win.size());
                return;
            }
#endif
            put(&r, sizeof r);
        } else {
            uint64_t v = 0;
            if constexpr (std::is_same_v<T, bool>) v = r ? 1 : 0;
            else std::memcpy(&v, &r, sizeof r);
            put(&v, 8);
        }
    }
};

struct Entry { Status (*run)(void*, std::vector<Slot>&, uint8_t, std::vector<uint8_t>&); };
const std::map<std::string, Entry>& table() {
    static const std::map<std::string, Entry> t = {
#define SB_HOST_FN(name, rk) {#name, {&Inv<decltype(&name)>::run}},
#include "sb_forward_host_gen.inc"
#undef SB_HOST_FN
    };
    return t;
}

}  // namespace

std::size_t forward_table_size() { return table().size(); }

#ifndef _WIN32
// Callback and call-result data from Valve's Linux library, converted to the Win64 layout the game reads.
// Returns false (data unchanged) for callback ids whose two layouts are identical.
bool callback_to_win(int id, std::vector<uint8_t>& data) {
    struct Conv { int id; std::vector<uint8_t> (*f)(const std::vector<uint8_t>&, bool); uint32_t lin; };
    static const std::vector<Conv> convs = {
#define SB_LAYOUT(T, cid, ws, ls, n, copies) {cid, &relayout<T>, ls},
#include "sb_layouts_gen.inc"
#undef SB_LAYOUT
    };
    for (const auto& c : convs)
        if (c.id >= 0 && c.id == id) {
            if (data.size() < c.lin) return false;
            data.resize(c.lin);
            data = c.f(data, false);
            return true;
        }
    return false;
}
#endif

// Request (after the op byte): str name | u8 return kind | u8 n | n x (u8 tag | payload)
// Response: status | return payload | for each INOUT/OUT argument in order: bytes
#ifndef _WIN32
#include "sb_linux_wrappers_gen.inc"
#endif

Status forward_call(SbLib dll, const uint8_t* p, size_t n, std::vector<uint8_t>& out, std::string& name) {
    auto u8 = [&](uint8_t& v) { if (n < 1) return false; v = *p++; --n; return true; };
    auto u32 = [&](uint32_t& v) { if (n < 4) return false; std::memcpy(&v, p, 4); p += 4; n -= 4; return true; };
    auto u64 = [&](uint64_t& v) { if (n < 8) return false; std::memcpy(&v, p, 8); p += 8; n -= 8; return true; };
    auto bytes = [&](std::vector<uint8_t>& v) {
        uint32_t k; if (!u32(k) || n < k) return false; v.assign(p, p + k); p += k; n -= k; return true;
    };
    std::vector<uint8_t> nm;
    uint8_t rk = 0, count = 0;
    if (!bytes(nm) || !u8(rk) || !u8(count) || count > 16) return ST_BAD_REQUEST;
    name.assign(nm.begin(), nm.end());
    const auto it = table().find(name);
    if (it == table().end()) return ST_NOT_ALLOWED;
    std::vector<Slot> slots(count);
    for (auto& s : slots) {
        if (!u8(s.tag)) return ST_BAD_REQUEST;
        switch (s.tag) {
        case T_VAL: if (!u64(s.v)) return ST_BAD_REQUEST; break;
        case T_NULL: break;
        case T_IN: case T_INOUT: if (!bytes(s.buf)) return ST_BAD_REQUEST; break;
        case T_STR: if (!bytes(s.buf)) return ST_BAD_REQUEST; s.buf.push_back(0); break;
        case T_OUT: { uint32_t k; if (!u32(k) || k > MAX_BUFFER) return ST_BAD_REQUEST; s.buf.assign(k, 0); break; }
        default: return ST_BAD_REQUEST;
        }
    }
    if (n) return ST_BAD_REQUEST;
    static std::map<std::string, void*> resolved;
    void*& fn = resolved[name];
#ifdef _WIN32
    if (!fn) fn = reinterpret_cast<void*>(GetProcAddress(dll, name.c_str()));
#else
    // Interface methods: the SDK 1.57 vtable call (see gen_linux_wrappers.py). Everything else (SteamAPI_*,
    // SteamInternal_*, struct helpers): the export of Valve's linuxarm64 libsteam_api.so.
    if (!fn) {
        const auto& w = interface_wrappers();
        const auto wi = w.find(name);
        fn = wi != w.end() ? wi->second : dlsym(dll, name.c_str());
    }
#endif
    if (!fn) return ST_NOT_ALLOWED;
    std::vector<uint8_t> ret;
    const Status st = it->second.run(fn, slots, rk, ret);
    if (st != ST_OK) return st;
    out.push_back(ST_OK);
    out.insert(out.end(), ret.begin(), ret.end());
    for (const auto& s : slots)
        if (s.tag == T_INOUT || s.tag == T_OUT) {
            const uint32_t k = uint32_t(s.buf.size());
            out.insert(out.end(), (const uint8_t*)&k, (const uint8_t*)&k + 4);
            out.insert(out.end(), s.buf.begin(), s.buf.end());
        }
    return ST_OK;
}

}  // namespace sbf
