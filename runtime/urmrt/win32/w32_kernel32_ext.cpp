// kernel32 bridges needed by the recompiled companion DLLs (EOS SDK, Universal CRT, MSVC runtime): fiber-local
// storage, one-time initialization, system time conversions, the thread pool, process/memory queries and
// version checks. Same rules as the rest of the layer: each call does what Windows documents, or fails with the
// Windows error a real system would give for that situation.
#include "w32.hpp"
#include "../urm_runtime.hpp"
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <mutex>
#include <sched.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace urm {

static constexpr const char* K32 = "KERNEL32.dll";

// ============================================================================ fiber-local storage
// No fibers are created by this layer (ConvertThreadToFiber is not provided), so every thread is its own fiber and
// FLS values live per thread. Callbacks run when the slot is freed (for every thread holding a value, as RtlFlsFree
// does) and when a thread created through CreateThread ends.
static std::mutex g_fls_mu;
static U g_fls_cb[128];
static bool g_fls_used[128];
static std::vector<ThreadInfo*>& fls_threads() { static std::vector<ThreadInfo*> v; return v; }
static void fls_track(Ctx* c) {
    static thread_local bool tracked = false;
    if (tracked) return;
    tracked = true;
    std::lock_guard<std::mutex> l(g_fls_mu);
    fls_threads().push_back(c->thread);
}
W32(K32, "FlsAlloc") {
    std::lock_guard<std::mutex> l(g_fls_mu);
    for (u32 i = 0; i < 128; ++i)
        if (!g_fls_used[i]) {
            g_fls_used[i] = true;
            g_fls_cb[i] = arg(c, 0);
            for (ThreadInfo* t : fls_threads()) t->fls_slots[i] = 0;
            c->thread->fls_slots[i] = 0;
            ret(c, i);
            return;
        }
    set_last_error(c, ERROR_NOT_ENOUGH_MEMORY);  // FLS_OUT_OF_INDEXES
    ret(c, 0xFFFFFFFFu);
}
W32(K32, "FlsFree") {
    const u32 i = static_cast<u32>(arg(c, 0));
    U cb = 0;
    std::vector<std::pair<ThreadInfo*, U>> values;
    {
        std::lock_guard<std::mutex> l(g_fls_mu);
        if (i >= 128 || !g_fls_used[i]) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
        cb = g_fls_cb[i];
        for (ThreadInfo* t : fls_threads()) if (t->fls_slots[i]) values.emplace_back(t, t->fls_slots[i]);
        g_fls_used[i] = false;
        g_fls_cb[i] = 0;
    }
    for (auto& v : values) {
        v.first->fls_slots[i] = 0;
        if (cb) call_guest(c, cb, {v.second});
    }
    ret(c, 1);
}
W32(K32, "FlsGetValue") {
    const u32 i = static_cast<u32>(arg(c, 0));
    if (i >= 128) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    set_last_error(c, 0);
    ret(c, c->thread->fls_slots[i]);
}
W32(K32, "FlsSetValue") {
    const u32 i = static_cast<u32>(arg(c, 0));
    if (i >= 128) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    fls_track(c);
    c->thread->fls_slots[i] = arg(c, 1);
    ret(c, 1);
}
W32(K32, "IsThreadAFiber") { ret(c, 0); }
void fls_thread_exit(Ctx* c) {
    std::vector<std::pair<U, U>> calls;
    {
        std::lock_guard<std::mutex> l(g_fls_mu);
        for (u32 i = 0; i < 128; ++i)
            if (g_fls_used[i] && g_fls_cb[i] && c->thread->fls_slots[i]) calls.emplace_back(g_fls_cb[i], c->thread->fls_slots[i]);
        for (u32 i = 0; i < 128; ++i) c->thread->fls_slots[i] = 0;
        auto& v = fls_threads();
        for (std::size_t k = 0; k < v.size(); ++k) if (v[k] == c->thread) { v.erase(v.begin() + static_cast<long>(k)); break; }
    }
    for (auto& cl : calls) call_guest(c, cl.first, {cl.second});
}

// ============================================================================ one-time initialization
// INIT_ONCE is pointer-sized: 0 = not started, 1 = in progress, 2|context bits = done (context in the upper bits,
// as InitOnceComplete stores it: the low 2 bits are reserved).
static std::mutex g_once_mu;
static std::condition_variable g_once_cv;
W32(K32, "InitOnceExecuteOnce") {
    const U once = arg(c, 0), fn = arg(c, 1), param = arg(c, 2), ctxp = arg(c, 3);
    for (;;) {
        U v = __atomic_load_n(reinterpret_cast<U*>(once), __ATOMIC_ACQUIRE);
        if ((v & 3) == 2) { if (ctxp) st64(ctxp, v & ~U(3)); ret(c, 1); return; }
        if (v == 0) {
            U expected = 0;
            if (__atomic_compare_exchange_n(reinterpret_cast<U*>(once), &expected, U(1), false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                U context = 0;
                const U ok = call_guest(c, fn, {once, param, reinterpret_cast<U>(&context)}) & 0xFFFFFFFF;
                {
                    std::lock_guard<std::mutex> l(g_once_mu);
                    __atomic_store_n(reinterpret_cast<U*>(once), ok ? ((context & ~U(3)) | 2) : U(0), __ATOMIC_RELEASE);
                }
                g_once_cv.notify_all();
                if (ok && ctxp) st64(ctxp, context & ~U(3));
                ret(c, ok ? 1 : 0);
                return;
            }
            continue;
        }
        std::unique_lock<std::mutex> l(g_once_mu);  // another thread runs the callback
        g_once_cv.wait_for(l, std::chrono::milliseconds(5), [&] { return __atomic_load_n(reinterpret_cast<U*>(once), __ATOMIC_ACQUIRE) != 1; });
    }
}

// ============================================================================ time
static U ft_now() {
    timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    return (static_cast<U>(ts.tv_sec) + 11644473600ull) * 10000000ull + static_cast<U>(ts.tv_nsec) / 100;
}
// SYSTEMTIME: wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds (u16 each)
static void put_systemtime(U st, const struct tm& t, u32 ms) {
    st16(st, static_cast<u16>(t.tm_year + 1900)); st16(st + 2, static_cast<u16>(t.tm_mon + 1));
    st16(st + 4, static_cast<u16>(t.tm_wday)); st16(st + 6, static_cast<u16>(t.tm_mday));
    st16(st + 8, static_cast<u16>(t.tm_hour)); st16(st + 10, static_cast<u16>(t.tm_min));
    st16(st + 12, static_cast<u16>(t.tm_sec)); st16(st + 14, static_cast<u16>(ms));
}
static bool get_systemtime(U st, struct tm& t, u32& ms) {
    std::memset(&t, 0, sizeof t);
    t.tm_year = ld16(st) - 1900; t.tm_mon = ld16(st + 2) - 1; t.tm_mday = ld16(st + 6);
    t.tm_hour = ld16(st + 8); t.tm_min = ld16(st + 10); t.tm_sec = ld16(st + 12); ms = ld16(st + 14);
    return ld16(st) >= 1601 && ld16(st) <= 30827 && t.tm_mon >= 0 && t.tm_mon < 12 && t.tm_mday >= 1 && t.tm_mday <= 31 &&
           t.tm_hour < 24 && t.tm_min < 60 && t.tm_sec < 60 && ms < 1000;
}
static bool ft_to_tm(U ft, struct tm& t, u32& ms, bool local) {
    if (ft >= 0x8000000000000000ull) return false;
    const i64 secs = static_cast<i64>(ft / 10000000ull) - 11644473600ll;
    ms = static_cast<u32>((ft / 10000ull) % 1000);
    const time_t tt = static_cast<time_t>(secs);
    return local ? localtime_r(&tt, &t) != nullptr : gmtime_r(&tt, &t) != nullptr;
}
static U tm_to_ft(struct tm& t, u32 ms, bool local) {
    const time_t secs = local ? mktime(&t) : timegm(&t);
    return (static_cast<U>(static_cast<i64>(secs) + 11644473600ll)) * 10000000ull + static_cast<U>(ms) * 10000ull;
}
W32(K32, "GetSystemTime") { struct tm t; u32 ms; ft_to_tm(ft_now(), t, ms, false); put_systemtime(arg(c, 0), t, ms); ret_void(c); }
W32(K32, "GetLocalTime") { struct tm t; u32 ms; ft_to_tm(ft_now(), t, ms, true); put_systemtime(arg(c, 0), t, ms); ret_void(c); }
W32(K32, "FileTimeToSystemTime") {
    struct tm t; u32 ms;
    if (!ft_to_tm(ld64(arg(c, 0)), t, ms, false)) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    put_systemtime(arg(c, 1), t, ms);
    ret(c, 1);
}
W32(K32, "SystemTimeToFileTime") {
    struct tm t; u32 ms;
    if (!get_systemtime(arg(c, 0), t, ms)) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    st64(arg(c, 1), tm_to_ft(t, ms, false));
    ret(c, 1);
}
// Only the current time zone (lpTimeZoneInformation == NULL) is converted: Android's tz database through libc.
W32(K32, "SystemTimeToTzSpecificLocalTime") {
    if (arg(c, 0)) { set_last_error(c, ERROR_NOT_SUPPORTED); ret(c, 0); return; }
    struct tm t; u32 ms;
    if (!get_systemtime(arg(c, 1), t, ms)) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    struct tm lt; u32 lms;
    ft_to_tm(tm_to_ft(t, ms, false), lt, lms, true);
    put_systemtime(arg(c, 2), lt, lms);
    ret(c, 1);
}
W32(K32, "TzSpecificLocalTimeToSystemTime") {
    if (arg(c, 0)) { set_last_error(c, ERROR_NOT_SUPPORTED); ret(c, 0); return; }
    struct tm t; u32 ms;
    if (!get_systemtime(arg(c, 1), t, ms)) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    t.tm_isdst = -1;
    struct tm ut; u32 ums;
    ft_to_tm(tm_to_ft(t, ms, true), ut, ums, false);
    put_systemtime(arg(c, 2), ut, ums);
    ret(c, 1);
}
static U tick_ms() { timespec ts; clock_gettime(CLOCK_BOOTTIME, &ts); return static_cast<U>(ts.tv_sec) * 1000ull + static_cast<U>(ts.tv_nsec) / 1000000ull; }
W32(K32, "GetTickCount") { ret(c, static_cast<u32>(tick_ms())); }
W32(K32, "GetTickCount64") { ret(c, tick_ms()); }

// ============================================================================ process, memory, system
W32(K32, "GlobalMemoryStatusEx") {
    const U p = arg(c, 0);
    if (ld32(p) != 64) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    struct sysinfo si;
    if (sysinfo(&si) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    const U unit = si.mem_unit ? si.mem_unit : 1;
    const U total = static_cast<U>(si.totalram) * unit, avail = (static_cast<U>(si.freeram) + si.bufferram) * unit;
    const U swap = static_cast<U>(si.totalswap) * unit, swapfree = static_cast<U>(si.freeswap) * unit;
    st32(p + 4, total ? static_cast<u32>(100 - avail * 100 / total) : 0);
    st64(p + 8, total); st64(p + 16, avail);
    st64(p + 24, total + swap); st64(p + 32, avail + swapfree);   // commit limit / available (page file = RAM + swap)
    st64(p + 40, U(1) << 47); st64(p + 48, (U(1) << 47) - total + avail);  // user address space (AArch64 48-bit VA, user half)
    st64(p + 56, 0);
    ret(c, 1);
}
static U status_kb(const char* key) {
    FILE* f = std::fopen("/proc/self/status", "r");
    if (!f) return 0;
    char line[256];
    U v = 0;
    const std::size_t kl = std::strlen(key);
    while (std::fgets(line, sizeof line, f))
        if (std::strncmp(line, key, kl) == 0) { v = std::strtoull(line + kl, nullptr, 10); break; }
    std::fclose(f);
    return v * 1024;
}
W32(K32, "K32GetProcessMemoryInfo") {
    const U p = arg(c, 1);
    const u32 cb = static_cast<u32>(arg(c, 2));
    if (arg(c, 0) != PSEUDO_PROCESS) { set_last_error(c, ERROR_ACCESS_DENIED); ret(c, 0); return; }
    if (cb < 72) { set_last_error(c, ERROR_INSUFFICIENT_BUFFER); ret(c, 0); return; }
    std::memset(reinterpret_cast<void*>(p), 0, 72);
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    st32(p, 72);
    st32(p + 4, static_cast<u32>(ru.ru_minflt + ru.ru_majflt));    // PageFaultCount
    st64(p + 8, status_kb("VmHWM:")); st64(p + 16, status_kb("VmRSS:"));
    st64(p + 56, status_kb("VmData:")); st64(p + 64, status_kb("VmPeak:"));  // PagefileUsage (private), PeakPagefileUsage
    ret(c, 1);
}
W32(K32, "GetProcessTimes") {
    if (arg(c, 0) != PSEUDO_PROCESS) { set_last_error(c, ERROR_ACCESS_DENIED); ret(c, 0); return; }
    // creation time: boot time + process start ticks (/proc/self/stat field 22)
    U start_ft = 0;
    if (FILE* f = std::fopen("/proc/self/stat", "r")) {
        char buf[1024];
        const std::size_t n = std::fread(buf, 1, sizeof buf - 1, f);
        std::fclose(f);
        buf[n] = 0;
        const char* q = std::strrchr(buf, ')');
        unsigned long long starttime = 0;
        if (q) {
            int field = 2;
            for (const char* r = q + 1; *r && field < 22; ++r) if (*r == ' ') { ++field; if (field == 22) starttime = std::strtoull(r + 1, nullptr, 10); }
        }
        struct sysinfo si;
        sysinfo(&si);
        const long hz = sysconf(_SC_CLK_TCK);
        const U now = ft_now();
        const U up_ft = static_cast<U>(si.uptime) * 10000000ull;
        start_ft = now - up_ft + (hz > 0 ? starttime * 10000000ull / static_cast<U>(hz) : 0);
    }
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    auto tv = [](const timeval& t) { return static_cast<U>(t.tv_sec) * 10000000ull + static_cast<U>(t.tv_usec) * 10ull; };
    if (arg(c, 1)) st64(arg(c, 1), start_ft);
    if (arg(c, 2)) st64(arg(c, 2), 0);  // exit time: still running
    if (arg(c, 3)) st64(arg(c, 3), tv(ru.ru_stime));
    if (ld64(c->r[4] + 8 + 8 * 4)) st64(ld64(c->r[4] + 8 + 8 * 4), tv(ru.ru_utime));
    ret(c, 1);
}
W32(K32, "GetLargePageMinimum") { ret(c, 0); }  // large pages are not available to applications
W32(K32, "HeapSetInformation") { ret(c, 1); }  // termination-on-corruption / LFH hints for the host allocator
W32(K32, "GetCurrentProcessorNumber") { const int cpu = sched_getcpu(); ret(c, cpu < 0 ? 0 : static_cast<u32>(cpu)); }
W32(K32, "FlushProcessWriteBuffers") {
    // membarrier(MEMBARRIER_CMD_GLOBAL) is the Linux counterpart of the IPI barrier; a full fence otherwise
    if (syscall(__NR_membarrier, 1 /* MEMBARRIER_CMD_GLOBAL */, 0) != 0) __atomic_thread_fence(__ATOMIC_SEQ_CST);
    ret_void(c);
}
W32(K32, "SetThreadAffinityMask") {
    const U mask = arg(c, 1);
    pid_t tid = 0;
    if (arg(c, 0) == PSEUDO_THREAD) tid = static_cast<pid_t>(c->thread->tid);
    else { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    cpu_set_t prev, set;
    CPU_ZERO(&prev); CPU_ZERO(&set);
    if (sched_getaffinity(tid, sizeof prev, &prev) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    for (int i = 0; i < 64; ++i) if (mask >> i & 1) CPU_SET(i, &set);
    if (sched_setaffinity(tid, sizeof set, &set) != 0) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    U old = 0;
    for (int i = 0; i < 64; ++i) if (CPU_ISSET(i, &prev)) old |= U(1) << i;
    ret(c, old);
}
W32(K32, "LocalAlloc") {
    const u32 flags = static_cast<u32>(arg(c, 0));
    if (flags & 2) { set_last_error(c, ERROR_NOT_SUPPORTED); ret(c, 0); return; }  // LMEM_MOVEABLE handles
    const U n = arg(c, 1) ? arg(c, 1) : 1;
    void* p = (flags & 0x40) ? std::calloc(1, n) : std::malloc(n);
    if (!p) set_last_error(c, ERROR_NOT_ENOUGH_MEMORY);
    ret(c, reinterpret_cast<U>(p));
}
W32(K32, "LocalFree") { std::free(reinterpret_cast<void*>(arg(c, 0))); ret(c, 0); }
static std::atomic<u32> g_error_mode{0};
W32(K32, "SetErrorMode") { ret(c, g_error_mode.exchange(static_cast<u32>(arg(c, 0)))); }
W32(K32, "SleepEx") {
    // No APCs are ever queued to guest threads (QueueUserAPC is not provided), so an alertable sleep is a sleep.
    const u32 ms = static_cast<u32>(arg(c, 0));
    if (ms == 0) sched_yield();
    else if (ms == 0xFFFFFFFFu) { for (;;) pause(); }
    else { timespec ts{static_cast<time_t>(ms / 1000), static_cast<long>(ms % 1000) * 1000000L}; nanosleep(&ts, nullptr); }
    ret(c, 0);
}
W32(K32, "GetEnvironmentVariableA") {
    const std::string name = a2u(arg(c, 0));
    const U buf = arg(c, 1);
    const u32 size = static_cast<u32>(arg(c, 2));
    const char* v = std::getenv(name.c_str());
    if (!v) { set_last_error(c, ERROR_ENVVAR_NOT_FOUND); ret(c, 0); return; }
    const U len = std::strlen(v);
    if (len + 1 > size) { ret(c, len + 1); return; }
    std::memcpy(reinterpret_cast<void*>(buf), v, len + 1);
    ret(c, len);
}
W32(K32, "OutputDebugStringA") { log("OutputDebugString: %s", a2u(arg(c, 0)).c_str()); ret_void(c); }
W32(K32, "AreFileApisANSI") { ret(c, 1); }
W32(K32, "SetConsoleCtrlHandler") { ret(c, 1); }  // registered; Android delivers no console control events
W32(K32, "GetConsoleCP") { ret(c, 65001); }
W32(K32, "GetSystemDirectoryA") {
    static const char dir[] = "C:\\Windows\\system32";  // same convention as GetModuleFileName's C:\URM\AmongUs3D.exe
    const u32 size = static_cast<u32>(arg(c, 1));
    if (sizeof dir > size) { ret(c, sizeof dir); return; }
    std::memcpy(reinterpret_cast<void*>(arg(c, 0)), dir, sizeof dir);
    ret(c, sizeof dir - 1);
}
W32(K32, "GetSystemDirectoryW") {
    static const char16_t dir[] = u"C:\\Windows\\system32";
    const u32 size = static_cast<u32>(arg(c, 1)), n = sizeof dir / sizeof dir[0];
    if (n > size) { ret(c, n); return; }
    std::memcpy(reinterpret_cast<void*>(arg(c, 0)), dir, sizeof dir);
    ret(c, n - 1);
}
W32(K32, "InterlockedPushEntrySList") {
    // same header layout as InterlockedFlushSList: the list head pointer at +8
    const U h = arg(c, 0), e = arg(c, 1);
    U old = __atomic_load_n(reinterpret_cast<U*>(h + 8), __ATOMIC_ACQUIRE);
    do { st64(e, old); } while (!__atomic_compare_exchange_n(reinterpret_cast<U*>(h + 8), &old, e, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    ret(c, old);
}

// ============================================================================ version checks
// VerSetConditionMask / VerifyVersionInfoW against the version GetVersionExW reports (10.0.19045, NT workstation).
W32(K32, "VerSetConditionMask") {
    U mask = arg(c, 0);
    const u32 type = static_cast<u32>(arg(c, 1));
    const u8 cond = static_cast<u8>(arg(c, 2) & 7);
    for (int i = 0; i < 8; ++i)
        if (type & (1u << i)) mask = (mask & ~(U(7) << (3 * i))) | (U(cond) << (3 * i));
    ret(c, mask);
}
W32(K32, "VerifyVersionInfoW") {
    const U vi = arg(c, 0);
    const u32 type = static_cast<u32>(arg(c, 1));
    const U mask = arg(c, 2);
    // OSVERSIONINFOEXW: size 0, major 4, minor 8, build 12, platform 16, csd 20 (256 B), spmajor 276, spminor 278, suite 280, product 282
    const u32 have[8] = {0 /*minor*/, 10 /*major*/, 19045 /*build*/, 2 /*platform*/, 0 /*spminor*/, 0 /*spmajor*/, 0x100 /*suite: single user*/, 1 /*workstation*/};
    auto want = [&](int bit) -> u32 {
        switch (bit) {
        case 0: return ld32(vi + 8); case 1: return ld32(vi + 4); case 2: return ld32(vi + 12); case 3: return ld32(vi + 16);
        case 4: return ld16(vi + 278); case 5: return ld16(vi + 276); case 6: return ld16(vi + 280); default: return ld8(vi + 282);
        }
    };
    auto cmp = [](u32 h, u32 w, u32 op) {
        switch (op) { case 1: return h == w; case 2: return h > w; case 3: return h >= w; case 4: return h < w; case 5: return h <= w; default: return true; }
    };
    // major/minor/servicepack are compared hierarchically, as the documentation describes
    const int order[4] = {1, 0, 5, 4};
    bool hier = false;
    int hop = 0;
    for (int k = 0; k < 4; ++k) if (type & (1u << order[k])) { hier = true; hop = static_cast<int>((mask >> (3 * order[k])) & 7); break; }
    bool ok = true;
    if (hier) {
        int res = 0;
        for (int k = 0; k < 4 && res == 0; ++k) {
            const int b = order[k];
            if (!(type & (1u << b))) continue;
            const u32 h = have[b], w = want(b);
            res = h < w ? -1 : (h > w ? 1 : 0);
        }
        switch (hop) {
        case 1: ok = res == 0; break; case 2: ok = res > 0; break; case 3: ok = res >= 0; break;
        case 4: ok = res < 0; break; case 5: ok = res <= 0; break; default: break;
        }
    }
    for (int b : {2, 3, 7}) if (ok && (type & (1u << b))) ok = cmp(have[b], want(b), static_cast<u32>((mask >> (3 * b)) & 7));
    if (ok && (type & 0x40)) {  // VER_SUITENAME: AND / OR
        const u32 op = static_cast<u32>((mask >> 18) & 7), w = want(6);
        ok = op == 7 ? (have[6] & w) != 0 : (have[6] & w) == w;
    }
    if (!ok) { set_last_error(c, 1150); ret(c, 0); return; }  // ERROR_OLD_WIN_VERSION
    ret(c, 1);
}

// ============================================================================ thread pool
// Work items, timers and waits run their callbacks on host threads that enter guest code with their own guest
// context (thread_ctx), as the Windows pool runs them on its worker threads. Callback signatures:
//   work:  (PTP_CALLBACK_INSTANCE, PVOID context, PTP_WORK)
//   timer: (PTP_CALLBACK_INSTANCE, PVOID context, PTP_TIMER)
//   wait:  (PTP_CALLBACK_INSTANCE, PVOID context, PTP_WAIT, TP_WAIT_RESULT)
struct TpObj {
    U magic = 0x5450524D5552ull;  // "URMRPT"
    int kind;                     // 1 work, 2 timer, 3 wait
    U cb, ctx;
    std::mutex m;
    std::condition_variable cv;
    int running = 0;              // callbacks in flight
    // timer
    bool armed = false, closing = false;
    U due_ms = 0;                 // absolute CLOCK_MONOTONIC ms
    u32 period = 0;
    u64 generation = 0;
    // wait
    U handle = 0, wait_due_ms = 0;
};
static U mono_ms() { timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return static_cast<U>(ts.tv_sec) * 1000ull + static_cast<U>(ts.tv_nsec) / 1000000ull; }
static TpObj* tp(U p, int kind) {
    auto* o = reinterpret_cast<TpObj*>(p);
    return (o && o->magic == 0x5450524D5552ull && o->kind == kind) ? o : nullptr;
}
static void tp_run(TpObj* o, std::initializer_list<U> extra) {
    std::vector<U> a = {0, o->ctx, reinterpret_cast<U>(o)};
    for (U x : extra) a.push_back(x);
    invoke_guest(o->cb, a.data(), static_cast<int>(a.size()));
    { std::lock_guard<std::mutex> l(o->m); --o->running; }
    o->cv.notify_all();
}
W32(K32, "CreateThreadpoolWork") {
    auto* o = new TpObj();
    o->kind = 1; o->cb = arg(c, 0); o->ctx = arg(c, 1);
    ret(c, reinterpret_cast<U>(o));
}
W32(K32, "SubmitThreadpoolWork") {
    TpObj* o = tp(arg(c, 0), 1);
    if (!o) { ret_void(c); return; }
    { std::lock_guard<std::mutex> l(o->m); ++o->running; }
    std::thread([o] { tp_run(o, {}); }).detach();
    ret_void(c);
}
W32(K32, "WaitForThreadpoolWorkCallbacks") {
    TpObj* o = tp(arg(c, 0), 1);
    if (o) { std::unique_lock<std::mutex> l(o->m); o->cv.wait(l, [&] { return o->running == 0; }); }
    ret_void(c);
}
W32(K32, "CloseThreadpoolWork") {
    // the object is released once its pending callbacks finish (as Windows does)
    TpObj* o = tp(arg(c, 0), 1);
    if (o) std::thread([o] { { std::unique_lock<std::mutex> l(o->m); o->cv.wait(l, [&] { return o->running == 0; }); } o->magic = 0; delete o; }).detach();
    ret_void(c);
}
static void timer_thread(TpObj* o, u64 gen) {
    for (;;) {
        std::unique_lock<std::mutex> l(o->m);
        for (;;) {
            if (o->closing || o->generation != gen || !o->armed) return;
            const U now = mono_ms();
            if (now >= o->due_ms) break;
            o->cv.wait_for(l, std::chrono::milliseconds(o->due_ms - now));
        }
        ++o->running;
        if (o->period) o->due_ms += o->period; else o->armed = false;
        const bool again = o->period != 0;
        l.unlock();
        tp_run(o, {});
        if (!again) return;
    }
}
W32(K32, "CreateThreadpoolTimer") {
    auto* o = new TpObj();
    o->kind = 2; o->cb = arg(c, 0); o->ctx = arg(c, 1);
    ret(c, reinterpret_cast<U>(o));
}
W32(K32, "SetThreadpoolTimer") {
    TpObj* o = tp(arg(c, 0), 2);
    const U due = arg(c, 1);
    if (!o) { ret_void(c); return; }
    u64 gen;
    {
        std::lock_guard<std::mutex> l(o->m);
        gen = ++o->generation;
        if (!due) { o->armed = false; o->cv.notify_all(); ret_void(c); return; }   // NULL: cancel
        const i64 ft = static_cast<i64>(ld64(due));
        U delay;
        if (ft < 0) delay = static_cast<U>(-ft) / 10000ull;                         // relative, 100 ns units
        else { const U now = ft_now(); delay = static_cast<U>(ft) > now ? (static_cast<U>(ft) - now) / 10000ull : 0; }
        o->due_ms = mono_ms() + delay;
        o->period = static_cast<u32>(arg(c, 2));
        o->armed = true;
    }
    o->cv.notify_all();
    std::thread([o, gen] { timer_thread(o, gen); }).detach();
    ret_void(c);
}
W32(K32, "IsThreadpoolTimerSet") {
    TpObj* o = tp(arg(c, 0), 2);
    if (!o) { ret(c, 0); return; }
    std::lock_guard<std::mutex> l(o->m);
    ret(c, o->armed ? 1 : 0);
}
W32(K32, "WaitForThreadpoolTimerCallbacks") {
    TpObj* o = tp(arg(c, 0), 2);
    if (o) {
        std::unique_lock<std::mutex> l(o->m);
        if (arg(c, 1)) { o->armed = false; ++o->generation; o->cv.notify_all(); }  // fCancelPendingCallbacks
        o->cv.wait(l, [&] { return o->running == 0; });
    }
    ret_void(c);
}
W32(K32, "CloseThreadpoolTimer") {
    TpObj* o = tp(arg(c, 0), 2);
    if (o) {
        { std::lock_guard<std::mutex> l(o->m); o->closing = true; o->armed = false; ++o->generation; }
        o->cv.notify_all();
        std::thread([o] { { std::unique_lock<std::mutex> l(o->m); o->cv.wait(l, [&] { return o->running == 0; }); } o->magic = 0; delete o; }).detach();
    }
    ret_void(c);
}
W32(K32, "FreeLibraryWhenCallbackReturns") { ret_void(c); }  // modules stay resident (FreeLibrary keeps them too)

}  // namespace urm
