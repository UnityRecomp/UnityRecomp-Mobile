#include <atomic>
// URM dispatcher, diagnostics, thread contexts and CPU helpers (AArch64 / POSIX).
#include "urm_runtime.hpp"
#include "win32/w32.hpp"
#include <algorithm>
#include <cstdarg>
#include <cstdlib>
#include <ctime>
#include <mutex>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__ANDROID__)
#include <android/log.h>
#endif

namespace urm {

U g_img = 0;
Image g_image;

void log(const char* fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
#if defined(__ANDROID__)
    __android_log_write(ANDROID_LOG_INFO, "URM", buf);
#endif
    std::fprintf(stderr, "URM: %s\n", buf);
    std::fflush(stderr);
}

// <app external files>/urm_settings.txt, one "name=value" per line (written by dev.urm.UrmControls).
static std::mutex g_settings_mu;
static std::string g_settings = "\n";
static const std::string& settings_path() {
    static const std::string path = [] {
        char pkg[128] = {};
        if (FILE* f = std::fopen("/proc/self/cmdline", "r")) { if (!std::fread(pkg, 1, sizeof pkg - 1, f)) pkg[0] = 0; std::fclose(f); }
        return std::string("/storage/emulated/0/Android/data/") + pkg + "/files/urm_settings.txt";
    }();
    return path;
}
bool settings_poll() {  // true when the file changed since the last call
    static long long last = -1;
    struct stat st;
    const long long now = ::stat(settings_path().c_str(), &st) == 0 ? st.st_mtim.tv_sec * 1000000000ll + st.st_mtim.tv_nsec : 0;
    std::lock_guard<std::mutex> l(g_settings_mu);
    if (now == last) return false;
    last = now;
    std::string t = "\n";
    if (FILE* f = std::fopen(settings_path().c_str(), "r")) {
        char buf[2048];
        t.append(buf, std::fread(buf, 1, sizeof buf, f));
        std::fclose(f);
    }
    g_settings = t;
    return true;
}
int setting_int(const char* name, int def) {
    static const bool first = settings_poll();
    (void)first;
    const std::string key = std::string("\n") + name + "=";
    std::lock_guard<std::mutex> l(g_settings_mu);
    const std::size_t p = g_settings.find(key);
    return p == std::string::npos ? def : std::atoi(g_settings.c_str() + p + key.size());
}

GuestFn lookup(U rva) {
    const FnEntry* b = fn_table;
    const FnEntry* e = fn_table + fn_table_count;
    const FnEntry* it = std::lower_bound(b, e, rva, [](const FnEntry& x, U v) { return x.rva < v; });
    return (it != e && it->rva == rva) ? it->fn : nullptr;
}

const char* describe_rva(U rva) {
    static thread_local char buf[96];
    const FnEntry* b = fn_table;
    const FnEntry* e = fn_table + fn_table_count;
    const FnEntry* it = std::upper_bound(b, e, rva, [](U v, const FnEntry& x) { return v < x.rva; });
    if (it == b) { std::snprintf(buf, sizeof buf, "rva %#llx", (unsigned long long)rva); return buf; }
    --it;
    std::snprintf(buf, sizeof buf, "rva %#llx (F_%x+%#llx)", (unsigned long long)rva, it->rva,
                  (unsigned long long)(rva - it->rva));
    return buf;
}

// Registered native addresses (bridges, icalls). Read on every indirect call, also by the guest collector while the
// other threads are stopped at any instruction: lookups must not lock (a thread stopped inside the lock hung the game).
// Insert-only open addressing; a slot's value is written before its key is published. Writers are serialized.
static std::mutex g_reg_mutex;
struct NativeSlot {
    std::atomic<U> addr{0};
    std::atomic<bool> bridge{false};
    std::atomic<NativeThunk> thunk{nullptr};
    std::atomic<const char*> what{nullptr};
};
static constexpr std::size_t kNativeSlots = 1u << 16;
static NativeSlot g_native_slots[kNativeSlots];
static std::size_t g_native_count;
static std::size_t native_hash(U a) { return static_cast<std::size_t>((a * 0x9E3779B97F4A7C15ull) >> 48) & (kNativeSlots - 1); }
static NativeSlot* native_find(U addr) {
    if (!addr) return nullptr;
    for (std::size_t i = native_hash(addr);; i = (i + 1) & (kNativeSlots - 1)) {
        const U k = g_native_slots[i].addr.load(std::memory_order_acquire);
        if (k == addr) return &g_native_slots[i];
        if (!k) return nullptr;
    }
}
template <class Set> static void native_insert(U addr, Set set) {
    if (!addr) return;
    GcSafeLock l(g_reg_mutex);
    std::size_t i = native_hash(addr);
    for (;; i = (i + 1) & (kNativeSlots - 1)) {
        const U k = g_native_slots[i].addr.load(std::memory_order_relaxed);
        if (k == addr) { set(g_native_slots[i]); return; }
        if (!k) break;
    }
    if (++g_native_count > kNativeSlots * 3 / 4) { log("FATAL: native address table full"); std::abort(); }
    set(g_native_slots[i]);
    g_native_slots[i].addr.store(addr, std::memory_order_release);
}

bool is_bridge(U addr) {
    const NativeSlot* s = native_find(addr);
    return s && s->bridge.load(std::memory_order_acquire);
}
void register_bridge(U addr) {
    native_insert(addr, [](NativeSlot& s) { s.bridge.store(true, std::memory_order_release); });
}
void register_native(U addr, NativeThunk thunk, const char* what) {
    native_insert(addr, [&](NativeSlot& s) {
        s.what.store(what, std::memory_order_release);
        s.thunk.store(thunk, std::memory_order_release);
    });
}

// Internal calls registered by libunity (il2cpp_add_internal_call): see urm_icall.cpp (signature-aware).

const char* native_name(U addr) {
    const NativeSlot* s = native_find(addr);
    return s ? s->what.load(std::memory_order_acquire) : nullptr;
}

void guest_backtrace(Ctx* c) {
    if (!c || !g_image.base) return;
    log("guest registers: rax=%#llx rcx=%#llx rdx=%#llx rbx=%#llx rsp=%#llx rbp=%#llx rsi=%#llx rdi=%#llx",
        (unsigned long long)c->r[0], (unsigned long long)c->r[1], (unsigned long long)c->r[2],
        (unsigned long long)c->r[3], (unsigned long long)c->r[4], (unsigned long long)c->r[5],
        (unsigned long long)c->r[6], (unsigned long long)c->r[7]);
    log("guest r8=%#llx r9=%#llx r10=%#llx r11=%#llx", (unsigned long long)c->r[8], (unsigned long long)c->r[9],
        (unsigned long long)c->r[10], (unsigned long long)c->r[11]);
    // Heuristic scan: return addresses pushed by translated CALLs point into code sections.
    U sp = c->r[4];
    if (c->thread == nullptr) return;
    const ThreadInfo* ti = static_cast<const ThreadInfo*>(c->thread);
    if (sp < ti->stack_lo || sp >= ti->stack_hi) { log("  guest rsp outside the guest stack"); return; }
    int found = 0;
    for (int i = 0; i < 4096 && found < 24; ++i) {
        U slot = sp + 8 * static_cast<U>(i);
        if (slot + 8 > ti->stack_hi) break;  // never read past the top of the guest stack
        U v = ld64(slot);
        if (v >= g_img + g_image.code_begin && v < g_img + g_image.code_end) {
            log("  guest frame? [rsp+%#x] -> %s", i * 8, describe_rva(v - g_img));
            ++found;
        }
    }
}

[[noreturn]] void fatal(Ctx* c, U rva, const char* what) {
    log("FATAL at %s: %s", describe_rva(rva), what);
    guest_backtrace(c);
    std::fflush(stdout);
    std::abort();
}

[[noreturn]] void unsupported(Ctx* c, U rva, const char* text) {
    log("UNSUPPORTED instruction reached at %s: %s", describe_rva(rva), text);
    guest_backtrace(c);
    std::abort();
}

[[noreturn]] void bad_jump(Ctx* c, U rva, U target) {
    char msg[128];
    std::snprintf(msg, sizeof msg, "indirect jump to unexpected target %#llx", (unsigned long long)target);
    fatal(c, rva, msg);
}

void call_rva(Ctx* c, U rva) {
    GuestFn f = lookup(rva);
    if (!f) {
        char msg[160];
        std::snprintf(msg, sizeof msg, "direct call to guest function not present in this build: %s", describe_rva(rva));
        fatal(c, rva, msg);
    }
    f(c);
}

// Indirect calls: fn_table index of recent targets, direct mapped. An entry is one 32-bit index checked against the
// table, so concurrent threads can only miss, never call the wrong function.
static std::atomic<u32> g_call_cache[1u << 16];

void call(Ctx* c, U target) {
    if (target >= g_img && target < g_img + g_image.size) {
        const U rva = target - g_img;
        std::atomic<u32>& slot = g_call_cache[((rva >> 4) ^ (rva >> 20)) & 0xffff];
        const u32 hit = slot.load(std::memory_order_relaxed);
        if (fn_table[hit].rva == rva) { fn_table[hit].fn(c); return; }
        const FnEntry* e = fn_table + fn_table_count;
        const FnEntry* it = std::lower_bound(fn_table, e, rva, [](const FnEntry& x, U v) { return x.rva < v; });
        if (it != e && it->rva == rva) {
            slot.store(static_cast<u32>(it - fn_table), std::memory_order_relaxed);
            it->fn(c);
            return;
        }
        char msg[192];
        std::snprintf(msg, sizeof msg, "indirect call/jump to guest address without translation: %s", describe_rva(rva));
        fatal(c, rva, msg);
    }
    // native code before the companion modules: one hash probe, and by far the more frequent of the two
    if (const NativeSlot* s = native_find(target)) {
        if (s->bridge.load(std::memory_order_acquire)) { reinterpret_cast<GuestFn>(target)(c); return; }
        if (NativeThunk t = s->thunk.load(std::memory_order_acquire)) { t(c, target); return; }
    }
    if (const ImageRef* m = image_at(target)) {  // a recompiled companion module (EOS SDK, MSVC runtime, ...)
        const U rva = target - m->base;
        const FnEntry* e = m->fns + m->nfns;
        const FnEntry* it = std::lower_bound(m->fns, e, rva, [](const FnEntry& x, U v) { return x.rva < v; });
        if (it != e && it->rva == rva) { it->fn(c); return; }
        char msg[192];
        std::snprintf(msg, sizeof msg, "indirect call/jump to %s+%#llx without translation", m->name,
                      (unsigned long long)rva);
        fatal(c, 0, msg);
    }
    char msg[160];
    std::snprintf(msg, sizeof msg, "call to native address %#llx with unknown signature (no ABI bridge registered)",
                  (unsigned long long)target);
    fatal(c, 0, msg);
}

void run_guest(Ctx* c, U target) {
    // Win64: 16-byte aligned RSP at the CALL, 32 bytes of home space above the return address.
    c->r[4] = (c->r[4] - 32) & ~U(15);
    push(c, 0);  // sentinel return address
    call(c, target);
}

// ---- CPU helpers --------------------------------------------------------------
bool divu128(u64 hi, u64 lo, u64 d, u64& q, u64& r) {
    if (d == 0 || hi >= d) return false;
    const unsigned __int128 n = (static_cast<unsigned __int128>(hi) << 64) | lo;
    q = static_cast<u64>(n / d);
    r = static_cast<u64>(n % d);
    return true;
}
bool divs128(u64 hi, u64 lo, i64 d, u64& q, u64& r) {
    if (d == 0) return false;
    const __int128 n = static_cast<__int128>((static_cast<unsigned __int128>(hi) << 64) | lo);
    if (d == -1 && n == (static_cast<__int128>(1) << 127)) return false;
    const __int128 qq = n / d;
    if (qq > INT64_MAX || qq < INT64_MIN) return false;
    q = static_cast<u64>(static_cast<i64>(qq));
    r = static_cast<u64>(static_cast<i64>(n % d));
    return true;
}
bool cmpxchg16b(U a, u64& lo, u64& hi, u64 new_lo, u64 new_hi) {
    unsigned __int128* p = reinterpret_cast<unsigned __int128*>(a);
    unsigned __int128 expected = (static_cast<unsigned __int128>(hi) << 64) | lo;
    const unsigned __int128 desired = (static_cast<unsigned __int128>(new_hi) << 64) | new_lo;
    const bool ok = __atomic_compare_exchange_n(p, &expected, desired, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    lo = static_cast<u64>(expected);
    hi = static_cast<u64>(expected >> 64);
    return ok;
}

void cpuid(Ctx* c) {
    const u32 leaf = static_cast<u32>(c->r[0]);
    u32 a = 0, b = 0, cc = 0, d = 0;
    switch (leaf) {
    case 0: a = 1; b = 0x756e6547; d = 0x49656e69; cc = 0x6c65746e; break;  // "GenuineIntel", max leaf 1
    case 1:
        a = 0x000306A9;                   // family 6 model 0x3A (generic)
        b = 0x00010800;                   // CLFLUSH 64 bytes, 1 logical CPU
        cc = (1u << 13) | (1u << 23);     // CX16, POPCNT
        d = (1u << 0) | (1u << 4) | (1u << 8) | (1u << 15) | (1u << 24) | (1u << 25) | (1u << 26);  // FPU TSC CX8 CMOV FXSR SSE SSE2
        break;
    case 0x80000000: a = 0x80000004; break;
    case 0x80000001: cc = 1; d = (1u << 11) | (1u << 20) | (1u << 29); break;
    case 0x80000002: case 0x80000003: case 0x80000004: {
        static const char brand[49] = "URM static recompilation x86-64 -> AArch64      ";
        u32 w[4];
        std::memcpy(w, brand + 16 * (leaf - 0x80000002), 16);
        a = w[0]; b = w[1]; cc = w[2]; d = w[3];
        break;
    }
    default: break;
    }
    c->r[0] = a; c->r[3] = b; c->r[1] = cc; c->r[2] = d;
}

U rdtsc() {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<U>(ts.tv_sec) * 1000000000ull + static_cast<U>(ts.tv_nsec);
}

// ---- threads: guest stack, TEB, TLS --------------------------------------------
static U g_peb;

static void* map_rw(std::size_t n) {
    void* p = mmap(nullptr, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? nullptr : p;
}

void init_thread(Ctx* c, U stack_size) {
    std::memset(c, 0, sizeof *c);
    c->mxcsr = 0x1F80;
    c->fpcw = 0x027F;
    auto* ti = new ThreadInfo();
    ti->pt = pthread_self();
    ti->tid = gettid();
    ti->ctx = c;
    const std::size_t guard = 64 * 1024;
    U stack = reinterpret_cast<U>(map_rw(stack_size + guard));
    if (!stack) { log("guest stack allocation failed"); std::abort(); }
    mprotect(reinterpret_cast<void*>(stack), guard, PROT_NONE);
    ti->stack_lo = stack + guard;
    ti->stack_hi = stack + guard + stack_size;
    if (vm_note_allocation) vm_note_allocation(stack, stack_size + guard, 0x04);
    if (vm_note_stack) vm_note_stack(stack, guard);
    if (!g_peb) {
        g_peb = reinterpret_cast<U>(map_rw(0x1000));
        if (vm_note_allocation) vm_note_allocation(g_peb, 0x1000, 0x04);
        st64(g_peb + 0x10, g_img);             // ImageBaseAddress (best effort)
        // PEB.ProcessParameters (RTL_USER_PROCESS_PARAMETERS, x64) in the same page: a normalized parameter block
        // of an ordinary process (Flags = RTL_USER_PROC_PARAMS_NORMALIZED; the UCRT reads Flags to choose its
        // process-end policy) with ImagePathName and CommandLine as GetModuleFileNameW/GetCommandLineW report them
        const U pp = g_peb + 0x400, str = g_peb + 0x600;
        static const char16_t kImage[] = u"C:\\URM\\AmongUs3D.exe";
        static const char16_t kCmd[] = u"\"C:\\URM\\AmongUs3D.exe\"";
        const u16 ni = static_cast<u16>((sizeof kImage) - 2), nc = static_cast<u16>((sizeof kCmd) - 2);
        std::memcpy(reinterpret_cast<void*>(str), kImage, sizeof kImage);
        std::memcpy(reinterpret_cast<void*>(str + 0x100), kCmd, sizeof kCmd);
        st32(pp + 0x00, 0x400);                // MaximumLength
        st32(pp + 0x04, 0x400);                // Length
        st32(pp + 0x08, 0x1);                  // Flags: RTL_USER_PROC_PARAMS_NORMALIZED
        st16(pp + 0x60, ni); st16(pp + 0x62, static_cast<u16>(ni + 2)); st64(pp + 0x68, str);          // ImagePathName
        st16(pp + 0x70, nc); st16(pp + 0x72, static_cast<u16>(nc + 2)); st64(pp + 0x78, str + 0x100);  // CommandLine
        st64(g_peb + 0x20, pp);
    }
    ti->teb = reinterpret_cast<U>(map_rw(0x2000));
    if (vm_note_allocation) vm_note_allocation(ti->teb, 0x2000, 0x04);
    st64(ti->teb + 0x08, ti->stack_hi);        // NT_TIB.StackBase
    st64(ti->teb + 0x10, ti->stack_lo);        // NT_TIB.StackLimit
    st64(ti->teb + 0x30, ti->teb);             // NT_TIB.Self
    st64(ti->teb + 0x40, static_cast<U>(getpid()));
    st64(ti->teb + 0x48, static_cast<U>(gettid()));
    st64(ti->teb + 0x60, g_peb);
    if (g_image.tls_end > g_image.tls_start || g_image.tls_zero_fill) {
        const U raw = g_image.tls_end - g_image.tls_start;
        const U n = raw + g_image.tls_zero_fill + 64;
        ti->tls_block = reinterpret_cast<U>(map_rw(static_cast<std::size_t>((n + 4095) & ~U(4095))));
        if (vm_note_allocation) vm_note_allocation(ti->tls_block, (n + 4095) & ~U(4095), 0x04);
        std::memcpy(reinterpret_cast<void*>(ti->tls_block), reinterpret_cast<const void*>(g_image.tls_start), raw);
        ti->tls_array[0] = ti->tls_block;      // _tls_index is 0
        st64(ti->teb + 0x58, reinterpret_cast<U>(ti->tls_array));
    }
    c->thread = ti;
    c->gs = ti->teb;
    c->r[4] = ti->stack_hi - 64;
    st64(ti->teb + 0x58, reinterpret_cast<U>(ti->tls_array));  // ThreadLocalStoragePointer (module TLS indices)
    modules_thread_init(ti);
}

void (*g_thread_attach_hook)(Ctx*) = nullptr;

Ctx* thread_ctx() {
    static thread_local Ctx* tc = nullptr;
    if (!tc) {
        void* mem = nullptr;
        if (posix_memalign(&mem, 64, sizeof(Ctx)) != 0) std::abort();
        tc = static_cast<Ctx*>(mem);
        init_thread(tc, 8 * 1024 * 1024);
        if (g_thread_attach_hook) g_thread_attach_hook(tc);  // TLS callbacks + DllMain(DLL_THREAD_ATTACH)
    }
    return tc;
}

} // namespace urm
