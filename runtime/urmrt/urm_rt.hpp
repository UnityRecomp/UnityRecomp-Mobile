// URM runtime core: guest CPU context and semantic helpers used by translated code.
// Memory model: identity. Guest addresses ARE host addresses; the PE image is
// mapped into host memory and relocated to its actual base (g_img).
// Compiles with clang (Android NDK, AArch64) and MSVC (Windows x64 host tests).
#pragma once
#include <cstdint>
#include <cstring>
#include <cmath>
#include <climits>
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#define URM_MSVC 1
#define URM_INLINE __forceinline
#define URM_NORETURN [[noreturn]]
#else
#define URM_INLINE inline __attribute__((always_inline))
#define URM_NORETURN [[noreturn]]
#endif

namespace urm {
typedef std::uint8_t u8; typedef std::uint16_t u16; typedef std::uint32_t u32; typedef std::uint64_t u64;
typedef std::int8_t i8; typedef std::int16_t i16; typedef std::int32_t i32; typedef std::int64_t i64;
typedef std::uint64_t U;

union alignas(16) V128 {
    u8 b[16]; u16 w[8]; u32 d[4]; u64 q[2];
    i8 sb[16]; i16 sw[8]; i32 sd[4]; i64 sq[2];
    float f[4]; double dd[2];
};

struct ThreadInfo;
struct alignas(64) Ctx {
    U r[16];          // RAX RCX RDX RBX RSP RBP RSI RDI R8..R15
    V128 x[16];       // XMM0..XMM15 (VEX upper halves are not modelled)
    U gs;             // guest TEB address (GS base)
    U fs;
    u32 mxcsr;
    u32 df;           // direction flag
    u32 fpcw;         // x87 control word (only fnstcw/fldcw are translated; default 0x027F)
    ThreadInfo* thread;
    U last_rva;       // diagnostics only
};

extern U g_img;       // host address where the guest image is mapped (relocated)

typedef void (*GuestFn)(Ctx*);

// ---- runtime services (urm_dispatch.cpp) --------------------------------
void call(Ctx* c, U target);                       // indirect CALL/JMP target dispatch
void call_rva(Ctx* c, U rva);                      // direct target not translated in this build
URM_NORETURN void fatal(Ctx* c, U rva, const char* what);

// Resumption of a translated frame at an EH continuation address (thrown by RtlUnwindEx, caught by the
// translated function that owns `rva` and whose entry RSP lies above the target RSP).
struct GuestResume { U rva; U r[16]; V128 x[16]; u32 mxcsr; U base = 0; };  // base: image owning rva
inline void apply_resume(Ctx* c, const GuestResume& g) {
    for (int i = 0; i < 16; ++i) { c->r[i] = g.r[i]; c->x[i] = g.x[i]; }
    c->mxcsr = g.mxcsr;
}
URM_NORETURN void unsupported(Ctx* c, U rva, const char* text);
URM_NORETURN void bad_jump(Ctx* c, U rva, U target);
void cpuid(Ctx* c);
U rdtsc();

// ---- memory ---------------------------------------------------------------
template<class T> URM_INLINE T ld(U a) { T v; std::memcpy(&v, reinterpret_cast<const void*>(a), sizeof v); return v; }
template<class T> URM_INLINE void st(U a, T v) { std::memcpy(reinterpret_cast<void*>(a), &v, sizeof v); }
URM_INLINE u8 ld8(U a) { return ld<u8>(a); }
URM_INLINE u16 ld16(U a) { return ld<u16>(a); }
URM_INLINE u32 ld32(U a) { return ld<u32>(a); }
URM_INLINE u64 ld64(U a) { return ld<u64>(a); }
URM_INLINE void st8(U a, u8 v) { st<u8>(a, v); }
URM_INLINE void st16(U a, u16 v) { st<u16>(a, v); }
URM_INLINE void st32(U a, u32 v) { st<u32>(a, v); }
URM_INLINE void st64(U a, u64 v) { st<u64>(a, v); }
URM_INLINE V128 ldv(U a) { V128 v; std::memcpy(&v, reinterpret_cast<const void*>(a), 16); return v; }
URM_INLINE V128 ldv32(U a) { V128 v{}; std::memcpy(&v, reinterpret_cast<const void*>(a), 4); return v; }
URM_INLINE V128 ldv64(U a) { V128 v{}; std::memcpy(&v, reinterpret_cast<const void*>(a), 8); return v; }
URM_INLINE void stv(U a, const V128& v) { std::memcpy(reinterpret_cast<void*>(a), &v, 16); }
URM_INLINE void stv32(U a, const V128& v) { std::memcpy(reinterpret_cast<void*>(a), &v, 4); }
URM_INLINE void stv64(U a, const V128& v) { std::memcpy(reinterpret_cast<void*>(a), &v, 8); }

// ---- register partial writes ---------------------------------------------
URM_INLINE void w32(U& r, u64 v) { r = static_cast<u32>(v); }
URM_INLINE void w16(U& r, u64 v) { r = (r & ~U(0xffff)) | static_cast<u16>(v); }
URM_INLINE void w8(U& r, u64 v) { r = (r & ~U(0xff)) | static_cast<u8>(v); }
URM_INLINE void w8h(U& r, u64 v) { r = (r & ~U(0xff00)) | (U(static_cast<u8>(v)) << 8); }

URM_INLINE void push(Ctx* c, U v) { c->r[4] -= 8; st64(c->r[4], v); }
URM_INLINE U pop(Ctx* c) { U v = ld64(c->r[4]); c->r[4] += 8; return v; }

// ---- bit utilities --------------------------------------------------------
URM_INLINE bool parity(U v) {
    unsigned b = static_cast<unsigned>(v & 0xff);
    b ^= b >> 4; b ^= b >> 2; b ^= b >> 1;
    return (b & 1) == 0;
}
#if URM_MSVC
URM_INLINE unsigned ctz64(u64 v) { unsigned long i; _BitScanForward64(&i, v); return i; }
URM_INLINE unsigned clz64(u64 v) { unsigned long i; _BitScanReverse64(&i, v); return 63 - i; }
URM_INLINE unsigned popc64(u64 v) { return static_cast<unsigned>(__popcnt64(v)); }
URM_INLINE u64 bswap64(u64 v) { return _byteswap_uint64(v); }
URM_INLINE u32 bswap32(u32 v) { return _byteswap_ulong(v); }
URM_INLINE u64 mulhu(u64 a, u64 b) { return __umulh(a, b); }
URM_INLINE i64 mulhs(i64 a, i64 b) { return __mulh(a, b); }
#else
URM_INLINE unsigned ctz64(u64 v) { return static_cast<unsigned>(__builtin_ctzll(v)); }
URM_INLINE unsigned clz64(u64 v) { return static_cast<unsigned>(__builtin_clzll(v)); }
URM_INLINE unsigned popc64(u64 v) { return static_cast<unsigned>(__builtin_popcountll(v)); }
URM_INLINE u64 bswap64(u64 v) { return __builtin_bswap64(v); }
URM_INLINE u32 bswap32(u32 v) { return __builtin_bswap32(v); }
URM_INLINE u64 mulhu(u64 a, u64 b) { return static_cast<u64>((static_cast<unsigned __int128>(a) * b) >> 64); }
URM_INLINE i64 mulhs(i64 a, i64 b) { return static_cast<i64>((static_cast<__int128>(a) * b) >> 64); }
#endif

// 128/64 division (x86 DIV/IDIV r/m64). Returns false on #DE.
bool divu128(u64 hi, u64 lo, u64 d, u64& q, u64& r);
bool divs128(u64 hi, u64 lo, i64 d, u64& q, u64& r);

// ---- atomics (LOCK prefix, XCHG with memory) -----------------------------
#if URM_MSVC
template<class T> URM_INLINE T atomic_cas(U a, T expected, T desired);
template<> URM_INLINE u8 atomic_cas<u8>(U a, u8 e, u8 d) { return static_cast<u8>(_InterlockedCompareExchange8(reinterpret_cast<volatile char*>(a), static_cast<char>(d), static_cast<char>(e))); }
template<> URM_INLINE u16 atomic_cas<u16>(U a, u16 e, u16 d) { return static_cast<u16>(_InterlockedCompareExchange16(reinterpret_cast<volatile short*>(a), static_cast<short>(d), static_cast<short>(e))); }
template<> URM_INLINE u32 atomic_cas<u32>(U a, u32 e, u32 d) { return static_cast<u32>(_InterlockedCompareExchange(reinterpret_cast<volatile long*>(a), static_cast<long>(d), static_cast<long>(e))); }
template<> URM_INLINE u64 atomic_cas<u64>(U a, u64 e, u64 d) { return static_cast<u64>(_InterlockedCompareExchange64(reinterpret_cast<volatile long long*>(a), static_cast<long long>(d), static_cast<long long>(e))); }
URM_INLINE void fence() { _ReadWriteBarrier(); __faststorefence(); }
#else
template<class T> URM_INLINE T atomic_cas(U a, T e, T d) {
    __atomic_compare_exchange_n(reinterpret_cast<T*>(a), &e, d, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return e;  // previous value
}
URM_INLINE void fence() { __atomic_thread_fence(__ATOMIC_SEQ_CST); }
#endif
// Generic read-modify-write through CAS: returns the old value.
template<class T, class F> URM_INLINE T atomic_rmw(U a, F f) {
    T old = ld<T>(a);
    for (;;) {
        T prev = atomic_cas<T>(a, old, static_cast<T>(f(old)));
        if (prev == old) return old;
        old = prev;
    }
}
bool cmpxchg16b(U a, u64& lo, u64& hi, u64 new_lo, u64 new_hi);  // returns ZF

// ---- string instructions (DF honoured) ------------------------------------
template<class T> URM_INLINE void movs(Ctx* c) {
    st<T>(c->r[7], ld<T>(c->r[6]));
    const U d = c->df ? U(0) - sizeof(T) : sizeof(T);
    c->r[6] += d; c->r[7] += d;
}
template<class T> URM_INLINE void stos(Ctx* c) {
    st<T>(c->r[7], static_cast<T>(c->r[0]));
    c->r[7] += c->df ? U(0) - sizeof(T) : sizeof(T);
}
template<class T> URM_INLINE void lods(Ctx* c) {
    const T v = ld<T>(c->r[6]);
    if (sizeof(T) == 4) c->r[0] = v; else if (sizeof(T) == 8) c->r[0] = v;
    else c->r[0] = (c->r[0] & ~U(sizeof(T) == 1 ? 0xff : 0xffff)) | v;
    c->r[6] += c->df ? U(0) - sizeof(T) : sizeof(T);
}
template<class T> URM_INLINE void rep_movs(Ctx* c) {
    U n = c->r[1];
    if (!n) return;
    if (!c->df) {
        U s = c->r[6], d = c->r[7], bytes = n * sizeof(T);
        if (d >= s + bytes || s >= d + bytes || d < s) {
            // Non-overlapping, or forward copy with dst below src: element-wise forward semantics hold.
            if (d >= s + bytes || s >= d + bytes) std::memcpy(reinterpret_cast<void*>(d), reinterpret_cast<const void*>(s), bytes);
            else for (U i = 0; i < n; ++i) st<T>(d + i * sizeof(T), ld<T>(s + i * sizeof(T)));
            c->r[6] = s + bytes; c->r[7] = d + bytes; c->r[1] = 0; return;
        }
    }
    while (c->r[1]) { movs<T>(c); --c->r[1]; }
}
template<class T> URM_INLINE void rep_stos(Ctx* c) {
    U n = c->r[1];
    if (!n) return;
    if (!c->df && sizeof(T) == 1) {
        std::memset(reinterpret_cast<void*>(c->r[7]), static_cast<int>(c->r[0] & 0xff), n);
        c->r[7] += n; c->r[1] = 0; return;
    }
    while (c->r[1]) { stos<T>(c); --c->r[1]; }
}

// ---- floating point conversions with x86 "integer indefinite" semantics ---
URM_INLINE i32 cvtt_i32(double v) { return (v > -2147483649.0 && v < 2147483648.0) ? static_cast<i32>(v) : INT32_MIN; }
URM_INLINE i64 cvtt_i64(double v) { return (v >= -9223372036854775808.0 && v < 9223372036854775808.0) ? static_cast<i64>(v) : INT64_MIN; }
URM_INLINE i32 cvtr_i32(double v) { return cvtt_i32(std::nearbyint(v)); }
URM_INLINE i64 cvtr_i64(double v) { return cvtt_i64(std::nearbyint(v)); }

// ---- x86 SSE floating point NaN results (Intel SDM vol. 1, table 4-7) -------
// Invalid operations yield the "QNaN indefinite" (sign bit set); AArch64 yields a
// positive default NaN. With NaN inputs x86 returns the FIRST source operand
// quietened whenever it is a NaN (QNaN or SNaN), otherwise the second; AArch64
// gives an SNaN priority over a QNaN in either position, so (QNaN, SNaN) differs.
// Measured by the v8_fpedge difftest (V14.1). The non-NaN path is unchanged.
URM_INLINE float indef(float) { u32 v = 0xFFC00000u; float f; std::memcpy(&f, &v, 4); return f; }
URM_INLINE double indef(double) { u64 v = 0xFFF8000000000000ull; double f; std::memcpy(&f, &v, 8); return f; }
URM_INLINE float quiet(float x) { u32 v; std::memcpy(&v, &x, 4); v |= 0x00400000u; std::memcpy(&x, &v, 4); return x; }
URM_INLINE double quiet(double x) { u64 v; std::memcpy(&v, &x, 8); v |= 0x0008000000000000ull; std::memcpy(&x, &v, 8); return x; }
template<class T> URM_INLINE T xnan(T r, T a, T b) {
    if (r == r) return r;
    if (a != a) return quiet(a);
    if (b != b) return quiet(b);
    return indef(r);
}
template<class T> URM_INLINE T fadd(T a, T b) { return xnan<T>(a + b, a, b); }
template<class T> URM_INLINE T fsub(T a, T b) { return xnan<T>(a - b, a, b); }
template<class T> URM_INLINE T fmul(T a, T b) { return xnan<T>(a * b, a, b); }
template<class T> URM_INLINE T fdiv(T a, T b) { return xnan<T>(a / b, a, b); }
template<class T> URM_INLINE T fsqrt(T a) { T r = std::sqrt(a); return (r != r && a == a) ? indef(r) : r; }

// ---- SSE helpers ------------------------------------------------------------
#define URM_LANES(T, N, F, EXPR) URM_INLINE V128 F(V128 a, const V128& b) { V128 r; for (int i = 0; i < N; ++i) { r.T[i] = EXPR; } return r; }
URM_LANES(f, 4, addps, fadd(a.f[i], b.f[i]))
URM_LANES(f, 4, subps, fsub(a.f[i], b.f[i]))
URM_LANES(f, 4, mulps, fmul(a.f[i], b.f[i]))
URM_LANES(f, 4, divps, fdiv(a.f[i], b.f[i]))
URM_LANES(f, 4, minps, a.f[i] < b.f[i] ? a.f[i] : b.f[i])
URM_LANES(f, 4, maxps, a.f[i] > b.f[i] ? a.f[i] : b.f[i])
URM_LANES(dd, 2, addpd, fadd(a.dd[i], b.dd[i]))
URM_LANES(dd, 2, subpd, fsub(a.dd[i], b.dd[i]))
URM_LANES(dd, 2, mulpd, fmul(a.dd[i], b.dd[i]))
URM_LANES(dd, 2, divpd, fdiv(a.dd[i], b.dd[i]))
URM_LANES(dd, 2, minpd, a.dd[i] < b.dd[i] ? a.dd[i] : b.dd[i])
URM_LANES(dd, 2, maxpd, a.dd[i] > b.dd[i] ? a.dd[i] : b.dd[i])
URM_LANES(q, 2, andps, a.q[i] & b.q[i])
URM_LANES(q, 2, orps, a.q[i] | b.q[i])
URM_LANES(q, 2, xorps, a.q[i] ^ b.q[i])
URM_LANES(q, 2, andnps, ~a.q[i] & b.q[i])
URM_LANES(b, 16, paddb, static_cast<u8>(a.b[i] + b.b[i]))
URM_LANES(w, 8, paddw, static_cast<u16>(a.w[i] + b.w[i]))
URM_LANES(d, 4, paddd, a.d[i] + b.d[i])
URM_LANES(q, 2, paddq, a.q[i] + b.q[i])
URM_LANES(b, 16, psubb, static_cast<u8>(a.b[i] - b.b[i]))
URM_LANES(w, 8, psubw, static_cast<u16>(a.w[i] - b.w[i]))
URM_LANES(d, 4, psubd, a.d[i] - b.d[i])
URM_LANES(q, 2, psubq, a.q[i] - b.q[i])
URM_LANES(w, 8, pmullw, static_cast<u16>(a.w[i] * b.w[i]))
URM_LANES(d, 4, pmulld, a.d[i] * b.d[i])
URM_LANES(w, 8, pmulhw, static_cast<u16>((static_cast<i32>(a.sw[i]) * b.sw[i]) >> 16))
URM_LANES(w, 8, pmulhuw, static_cast<u16>((static_cast<u32>(a.w[i]) * b.w[i]) >> 16))
URM_LANES(b, 16, pcmpeqb, a.b[i] == b.b[i] ? 0xff : 0)
URM_LANES(w, 8, pcmpeqw, a.w[i] == b.w[i] ? 0xffff : 0)
URM_LANES(d, 4, pcmpeqd, a.d[i] == b.d[i] ? 0xffffffffu : 0u)
URM_LANES(q, 2, pcmpeqq, a.q[i] == b.q[i] ? ~u64(0) : u64(0))
URM_LANES(b, 16, pcmpgtb, a.sb[i] > b.sb[i] ? 0xff : 0)
URM_LANES(w, 8, pcmpgtw, a.sw[i] > b.sw[i] ? 0xffff : 0)
URM_LANES(d, 4, pcmpgtd, a.sd[i] > b.sd[i] ? 0xffffffffu : 0u)
URM_LANES(q, 2, pcmpgtq, a.sq[i] > b.sq[i] ? ~u64(0) : u64(0))
URM_LANES(b, 16, pminub, a.b[i] < b.b[i] ? a.b[i] : b.b[i])
URM_LANES(b, 16, pmaxub, a.b[i] > b.b[i] ? a.b[i] : b.b[i])
URM_LANES(w, 8, pminsw, static_cast<u16>(a.sw[i] < b.sw[i] ? a.sw[i] : b.sw[i]))
URM_LANES(w, 8, pmaxsw, static_cast<u16>(a.sw[i] > b.sw[i] ? a.sw[i] : b.sw[i]))
URM_LANES(d, 4, pminud, a.d[i] < b.d[i] ? a.d[i] : b.d[i])
URM_LANES(d, 4, pmaxud, a.d[i] > b.d[i] ? a.d[i] : b.d[i])
URM_LANES(d, 4, pminsd, static_cast<u32>(a.sd[i] < b.sd[i] ? a.sd[i] : b.sd[i]))
URM_LANES(d, 4, pmaxsd, static_cast<u32>(a.sd[i] > b.sd[i] ? a.sd[i] : b.sd[i]))
URM_LANES(b, 16, pavgb, static_cast<u8>((a.b[i] + b.b[i] + 1) >> 1))
URM_LANES(w, 8, pavgw, static_cast<u16>((a.w[i] + b.w[i] + 1) >> 1))
URM_LANES(b, 16, paddusb, static_cast<u8>(a.b[i] + b.b[i] > 255 ? 255 : a.b[i] + b.b[i]))
URM_LANES(b, 16, psubusb, static_cast<u8>(a.b[i] < b.b[i] ? 0 : a.b[i] - b.b[i]))
URM_LANES(w, 8, paddusw, static_cast<u16>(a.w[i] + b.w[i] > 65535 ? 65535 : a.w[i] + b.w[i]))
URM_LANES(w, 8, psubusw, static_cast<u16>(a.w[i] < b.w[i] ? 0 : a.w[i] - b.w[i]))
#undef URM_LANES
URM_INLINE V128 pandn(V128 a, const V128& b) { return andnps(a, b); }
URM_INLINE V128 sqrtps(const V128& b) { V128 r; for (int i = 0; i < 4; ++i) r.f[i] = fsqrt(b.f[i]); return r; }
URM_INLINE V128 sqrtpd(const V128& b) { V128 r; for (int i = 0; i < 2; ++i) r.dd[i] = fsqrt(b.dd[i]); return r; }
URM_INLINE V128 pmuludq(V128 a, const V128& b) { V128 r; r.q[0] = u64(a.d[0]) * b.d[0]; r.q[1] = u64(a.d[2]) * b.d[2]; return r; }
URM_INLINE V128 pmaddwd(V128 a, const V128& b) { V128 r; for (int i = 0; i < 4; ++i) r.sd[i] = i32(a.sw[2*i]) * b.sw[2*i] + i32(a.sw[2*i+1]) * b.sw[2*i+1]; return r; }
URM_INLINE V128 psadbw(V128 a, const V128& b) {
    V128 r{}; for (int h = 0; h < 2; ++h) { u32 s = 0; for (int i = 0; i < 8; ++i) { int d = int(a.b[8*h+i]) - int(b.b[8*h+i]); s += d < 0 ? -d : d; } r.q[h] = s; } return r;
}
URM_INLINE V128 shufps(V128 a, const V128& b, unsigned m) { V128 r; r.d[0] = a.d[m & 3]; r.d[1] = a.d[(m >> 2) & 3]; r.d[2] = b.d[(m >> 4) & 3]; r.d[3] = b.d[(m >> 6) & 3]; return r; }
URM_INLINE V128 shufpd(V128 a, const V128& b, unsigned m) { V128 r; r.q[0] = a.q[m & 1]; r.q[1] = b.q[(m >> 1) & 1]; return r; }
URM_INLINE V128 pshufd(const V128& a, unsigned m) { V128 r; for (int i = 0; i < 4; ++i) r.d[i] = a.d[(m >> (2 * i)) & 3]; return r; }
URM_INLINE V128 pshuflw(const V128& a, unsigned m) { V128 r = a; for (int i = 0; i < 4; ++i) r.w[i] = a.w[(m >> (2 * i)) & 3]; return r; }
URM_INLINE V128 pshufhw(const V128& a, unsigned m) { V128 r = a; for (int i = 0; i < 4; ++i) r.w[4 + i] = a.w[4 + ((m >> (2 * i)) & 3)]; return r; }
URM_INLINE V128 pshufb(V128 a, const V128& b) { V128 r; for (int i = 0; i < 16; ++i) r.b[i] = (b.b[i] & 0x80) ? 0 : a.b[b.b[i] & 15]; return r; }
URM_INLINE V128 unpcklps(V128 a, const V128& b) { V128 r; r.d[0] = a.d[0]; r.d[1] = b.d[0]; r.d[2] = a.d[1]; r.d[3] = b.d[1]; return r; }
URM_INLINE V128 unpckhps(V128 a, const V128& b) { V128 r; r.d[0] = a.d[2]; r.d[1] = b.d[2]; r.d[2] = a.d[3]; r.d[3] = b.d[3]; return r; }
URM_INLINE V128 unpcklpd(V128 a, const V128& b) { V128 r; r.q[0] = a.q[0]; r.q[1] = b.q[0]; return r; }
URM_INLINE V128 unpckhpd(V128 a, const V128& b) { V128 r; r.q[0] = a.q[1]; r.q[1] = b.q[1]; return r; }
URM_INLINE V128 punpcklbw(V128 a, const V128& b) { V128 r; for (int i = 0; i < 8; ++i) { r.b[2*i] = a.b[i]; r.b[2*i+1] = b.b[i]; } return r; }
URM_INLINE V128 punpckhbw(V128 a, const V128& b) { V128 r; for (int i = 0; i < 8; ++i) { r.b[2*i] = a.b[8+i]; r.b[2*i+1] = b.b[8+i]; } return r; }
URM_INLINE V128 punpcklwd(V128 a, const V128& b) { V128 r; for (int i = 0; i < 4; ++i) { r.w[2*i] = a.w[i]; r.w[2*i+1] = b.w[i]; } return r; }
URM_INLINE V128 punpckhwd(V128 a, const V128& b) { V128 r; for (int i = 0; i < 4; ++i) { r.w[2*i] = a.w[4+i]; r.w[2*i+1] = b.w[4+i]; } return r; }
URM_INLINE V128 punpckldq(V128 a, const V128& b) { return unpcklps(a, b); }
URM_INLINE V128 punpckhdq(V128 a, const V128& b) { return unpckhps(a, b); }
URM_INLINE V128 punpcklqdq(V128 a, const V128& b) { return unpcklpd(a, b); }
URM_INLINE V128 punpckhqdq(V128 a, const V128& b) { return unpckhpd(a, b); }
URM_INLINE i16 sat16(i32 v) { return static_cast<i16>(v > 32767 ? 32767 : v < -32768 ? -32768 : v); }
URM_INLINE i8 sat8(i32 v) { return static_cast<i8>(v > 127 ? 127 : v < -128 ? -128 : v); }
URM_INLINE u8 satu8(i32 v) { return static_cast<u8>(v > 255 ? 255 : v < 0 ? 0 : v); }
URM_INLINE u16 satu16(i32 v) { return static_cast<u16>(v > 65535 ? 65535 : v < 0 ? 0 : v); }
URM_INLINE V128 packsswb(V128 a, const V128& b) { V128 r; for (int i = 0; i < 8; ++i) { r.sb[i] = sat8(a.sw[i]); r.sb[8+i] = sat8(b.sw[i]); } return r; }
URM_INLINE V128 packuswb(V128 a, const V128& b) { V128 r; for (int i = 0; i < 8; ++i) { r.b[i] = satu8(a.sw[i]); r.b[8+i] = satu8(b.sw[i]); } return r; }
URM_INLINE V128 packssdw(V128 a, const V128& b) { V128 r; for (int i = 0; i < 4; ++i) { r.sw[i] = sat16(a.sd[i]); r.sw[4+i] = sat16(b.sd[i]); } return r; }
URM_INLINE V128 packusdw(V128 a, const V128& b) { V128 r; for (int i = 0; i < 4; ++i) { r.w[i] = satu16(a.sd[i]); r.w[4+i] = satu16(b.sd[i]); } return r; }
URM_INLINE V128 pslldq(const V128& a, unsigned n) { V128 r{}; if (n < 16) for (unsigned i = n; i < 16; ++i) r.b[i] = a.b[i - n]; return r; }
URM_INLINE V128 psrldq(const V128& a, unsigned n) { V128 r{}; if (n < 16) for (unsigned i = 0; i + n < 16; ++i) r.b[i] = a.b[i + n]; return r; }
URM_INLINE V128 palignr(const V128& a, const V128& b, unsigned n) {
    u8 t[32]; std::memcpy(t, &b, 16); std::memcpy(t + 16, &a, 16); V128 r{};
    for (unsigned i = 0; i < 16; ++i) r.b[i] = (i + n < 32) ? t[i + n] : 0; return r;
}
#define URM_SHIFT(F, T, N, BITS, EXPR) URM_INLINE V128 F(V128 a, u64 n) { V128 r; for (int i = 0; i < N; ++i) { r.T[i] = EXPR; } return r; }
URM_SHIFT(psllw, w, 8, 16, n > 15 ? 0 : static_cast<u16>(a.w[i] << n))
URM_SHIFT(pslld, d, 4, 32, n > 31 ? 0 : a.d[i] << n)
URM_SHIFT(psllq, q, 2, 64, n > 63 ? 0 : a.q[i] << n)
URM_SHIFT(psrlw, w, 8, 16, n > 15 ? 0 : static_cast<u16>(a.w[i] >> n))
URM_SHIFT(psrld, d, 4, 32, n > 31 ? 0 : a.d[i] >> n)
URM_SHIFT(psrlq, q, 2, 64, n > 63 ? 0 : a.q[i] >> n)
URM_SHIFT(psraw, sw, 8, 16, static_cast<i16>(a.sw[i] >> (n > 15 ? 15 : n)))
URM_SHIFT(psrad, sd, 4, 32, a.sd[i] >> (n > 31 ? 31 : n))
#undef URM_SHIFT
URM_INLINE unsigned movmskps(const V128& a) { unsigned m = 0; for (int i = 0; i < 4; ++i) m |= (a.d[i] >> 31) << i; return m; }
URM_INLINE unsigned movmskpd(const V128& a) { return unsigned(a.q[0] >> 63) | unsigned(a.q[1] >> 63) << 1; }
URM_INLINE unsigned pmovmskb(const V128& a) { unsigned m = 0; for (int i = 0; i < 16; ++i) m |= unsigned(a.b[i] >> 7) << i; return m; }
URM_INLINE V128 cvtdq2ps(const V128& a) { V128 r; for (int i = 0; i < 4; ++i) r.f[i] = static_cast<float>(a.sd[i]); return r; }
URM_INLINE V128 cvttps2dq(const V128& a) { V128 r; for (int i = 0; i < 4; ++i) r.sd[i] = cvtt_i32(a.f[i]); return r; }
URM_INLINE V128 cvtps2dq(const V128& a) { V128 r; for (int i = 0; i < 4; ++i) r.sd[i] = cvtr_i32(a.f[i]); return r; }
URM_INLINE V128 cvtdq2pd(const V128& a) { V128 r; r.dd[0] = a.sd[0]; r.dd[1] = a.sd[1]; return r; }
URM_INLINE V128 cvtps2pd(const V128& a) { V128 r; r.dd[0] = a.f[0]; r.dd[1] = a.f[1]; return r; }
URM_INLINE V128 cvtpd2ps(const V128& a) { V128 r{}; r.f[0] = static_cast<float>(a.dd[0]); r.f[1] = static_cast<float>(a.dd[1]); return r; }
URM_INLINE V128 cvttpd2dq(const V128& a) { V128 r{}; r.sd[0] = cvtt_i32(a.dd[0]); r.sd[1] = cvtt_i32(a.dd[1]); return r; }
URM_INLINE V128 cvtpd2dq(const V128& a) { V128 r{}; r.sd[0] = cvtr_i32(a.dd[0]); r.sd[1] = cvtr_i32(a.dd[1]); return r; }
URM_INLINE V128 pmovzxdq(const V128& a) { V128 r; r.q[0] = a.d[0]; r.q[1] = a.d[1]; return r; }
URM_INLINE V128 pmovsxdq(const V128& a) { V128 r; r.sq[0] = a.sd[0]; r.sq[1] = a.sd[1]; return r; }
URM_INLINE V128 pmovzxbw(const V128& a) { V128 r; for (int i = 0; i < 8; ++i) r.w[i] = a.b[i]; return r; }
URM_INLINE V128 pmovzxwd(const V128& a) { V128 r; for (int i = 0; i < 4; ++i) r.d[i] = a.w[i]; return r; }
URM_INLINE V128 pmovzxbd(const V128& a) { V128 r; for (int i = 0; i < 4; ++i) r.d[i] = a.b[i]; return r; }
URM_INLINE V128 pabsd(const V128& a) { V128 r; for (int i = 0; i < 4; ++i) r.d[i] = a.sd[i] < 0 ? 0u - a.d[i] : a.d[i]; return r; }
URM_INLINE V128 pabsw(const V128& a) { V128 r; for (int i = 0; i < 8; ++i) r.w[i] = static_cast<u16>(a.sw[i] < 0 ? -a.sw[i] : a.sw[i]); return r; }
URM_INLINE V128 pabsb(const V128& a) { V128 r; for (int i = 0; i < 16; ++i) r.b[i] = static_cast<u8>(a.sb[i] < 0 ? -a.sb[i] : a.sb[i]); return r; }
// CMPPS/CMPSS predicate (imm8 & 7): eq lt le unord neq nlt nle ord
template<class T> URM_INLINE bool cmp_pred(T a, T b, unsigned p) {
    const bool un = a != a || b != b;
    switch (p & 7) {
    case 0: return !un && a == b; case 1: return !un && a < b; case 2: return !un && a <= b; case 3: return un;
    case 4: return un || a != b;  case 5: return un || !(a < b); case 6: return un || !(a <= b); default: return !un;
    }
}
URM_INLINE V128 cmpps(V128 a, const V128& b, unsigned p) { V128 r; for (int i = 0; i < 4; ++i) r.d[i] = cmp_pred(a.f[i], b.f[i], p) ? ~0u : 0u; return r; }
URM_INLINE V128 cmppd(V128 a, const V128& b, unsigned p) { V128 r; for (int i = 0; i < 2; ++i) r.q[i] = cmp_pred(a.dd[i], b.dd[i], p) ? ~u64(0) : 0; return r; }
URM_INLINE V128 cmpss(V128 a, const V128& b, unsigned p) { a.d[0] = cmp_pred(a.f[0], b.f[0], p) ? ~0u : 0u; return a; }
URM_INLINE V128 cmpsd(V128 a, const V128& b, unsigned p) { a.q[0] = cmp_pred(a.dd[0], b.dd[0], p) ? ~u64(0) : 0; return a; }
// SSE4.1 rounding (imm bit 2 => MXCSR mode, which is assumed round-to-nearest)
URM_INLINE double round_mode(double v, unsigned m) {
    switch ((m & 4) ? 0 : (m & 3)) { case 0: return std::nearbyint(v); case 1: return std::floor(v); case 2: return std::ceil(v); default: return std::trunc(v); }
}
URM_INLINE float round_modef(float v, unsigned m) {
    switch ((m & 4) ? 0 : (m & 3)) { case 0: return std::nearbyint(v); case 1: return std::floor(v); case 2: return std::ceil(v); default: return std::trunc(v); }
}
URM_INLINE V128 roundss(V128 a, const V128& b, unsigned m) { a.f[0] = round_modef(b.f[0], m); return a; }
URM_INLINE V128 roundsd(V128 a, const V128& b, unsigned m) { a.dd[0] = round_mode(b.dd[0], m); return a; }
URM_INLINE V128 roundps(const V128& b, unsigned m) { V128 r; for (int i = 0; i < 4; ++i) r.f[i] = round_modef(b.f[i], m); return r; }
URM_INLINE V128 roundpd(const V128& b, unsigned m) { V128 r; for (int i = 0; i < 2; ++i) r.dd[i] = round_mode(b.dd[i], m); return r; }
URM_INLINE V128 blendps(V128 a, const V128& b, unsigned m) { for (int i = 0; i < 4; ++i) if (m >> i & 1) a.d[i] = b.d[i]; return a; }
URM_INLINE V128 blendpd(V128 a, const V128& b, unsigned m) { for (int i = 0; i < 2; ++i) if (m >> i & 1) a.q[i] = b.q[i]; return a; }
URM_INLINE V128 blendvps(V128 a, const V128& b, const V128& m) { for (int i = 0; i < 4; ++i) if (m.d[i] >> 31) a.d[i] = b.d[i]; return a; }
URM_INLINE V128 blendvpd(V128 a, const V128& b, const V128& m) { for (int i = 0; i < 2; ++i) if (m.q[i] >> 63) a.q[i] = b.q[i]; return a; }
URM_INLINE V128 pblendvb(V128 a, const V128& b, const V128& m) { for (int i = 0; i < 16; ++i) if (m.b[i] >> 7) a.b[i] = b.b[i]; return a; }
URM_INLINE V128 insertps(V128 a, const V128& b, unsigned m, bool from_mem) {
    const u32 v = from_mem ? b.d[0] : b.d[(m >> 6) & 3];
    a.d[(m >> 4) & 3] = v;
    for (int i = 0; i < 4; ++i) if (m >> i & 1) a.d[i] = 0;
    return a;
}
URM_INLINE V128 movsldup(const V128& a) { V128 r; r.d[0] = r.d[1] = a.d[0]; r.d[2] = r.d[3] = a.d[2]; return r; }
URM_INLINE V128 movshdup(const V128& a) { V128 r; r.d[0] = r.d[1] = a.d[1]; r.d[2] = r.d[3] = a.d[3]; return r; }
URM_INLINE V128 movddup(const V128& a) { V128 r; r.q[0] = r.q[1] = a.q[0]; return r; }
URM_INLINE V128 haddps(V128 a, const V128& b) { V128 r; r.f[0] = a.f[0] + a.f[1]; r.f[1] = a.f[2] + a.f[3]; r.f[2] = b.f[0] + b.f[1]; r.f[3] = b.f[2] + b.f[3]; return r; }
// SSE3 horizontal / alternating double and single ops (x86 NaN propagation through fadd/fsub).
URM_INLINE V128 haddpd(V128 a, const V128& b) { V128 r; r.dd[0] = fadd(a.dd[0], a.dd[1]); r.dd[1] = fadd(b.dd[0], b.dd[1]); return r; }
URM_INLINE V128 hsubpd(V128 a, const V128& b) { V128 r; r.dd[0] = fsub(a.dd[0], a.dd[1]); r.dd[1] = fsub(b.dd[0], b.dd[1]); return r; }
URM_INLINE V128 hsubps(V128 a, const V128& b) { V128 r; r.f[0] = fsub(a.f[0], a.f[1]); r.f[1] = fsub(a.f[2], a.f[3]); r.f[2] = fsub(b.f[0], b.f[1]); r.f[3] = fsub(b.f[2], b.f[3]); return r; }
URM_INLINE V128 addsubpd(V128 a, const V128& b) { V128 r; r.dd[0] = fsub(a.dd[0], b.dd[0]); r.dd[1] = fadd(a.dd[1], b.dd[1]); return r; }
URM_INLINE V128 addsubps(V128 a, const V128& b) { V128 r; for (int i = 0; i < 4; ++i) r.f[i] = (i & 1) ? fadd(a.f[i], b.f[i]) : fsub(a.f[i], b.f[i]); return r; }
// SSSE3 PMADDUBSW: unsigned bytes of the destination times signed bytes of the source, adjacent pairs summed with
// signed saturation.
URM_INLINE V128 pmaddubsw(V128 a, const V128& b) { V128 r; for (int i = 0; i < 8; ++i) r.sw[i] = sat16(i32(a.b[2*i]) * b.sb[2*i] + i32(a.b[2*i+1]) * b.sb[2*i+1]); return r; }
URM_INLINE V128 dpps(V128 a, const V128& b, unsigned m) {
    float s = 0.0f; for (int i = 0; i < 4; ++i) if (m >> (4 + i) & 1) s += a.f[i] * b.f[i];
    V128 r; for (int i = 0; i < 4; ++i) r.f[i] = (m >> i & 1) ? s : 0.0f; return r;
}
} // namespace urm

#ifdef URM_GENERATED
#define R(i) (c->r[i])
#define X(i) (c->x[i])
// Base of the image the including translation unit was generated from: GameAssembly (g_img) by default, or a
// recompiled companion DLL (generated TUs of a module define URM_IMAGE_BASE to its base variable).
#ifndef URM_IMAGE_BASE
#define URM_IMAGE_BASE ::urm::g_img
#endif
#define B (URM_IMAGE_BASE)
#endif
