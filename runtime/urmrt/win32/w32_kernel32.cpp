// KERNEL32 bridges implemented on Bionic. Semantics follow the Win32 contracts
// the IL2CPP Windows runtime and the static MSVC CRT rely on.
#include "w32.hpp"
#include <algorithm>
#include <cerrno>
#include <climits>
#include <condition_variable>
#include <csetjmp>
#include <csignal>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <malloc.h>
#include <map>
#include <chrono>
#include <unordered_map>
#include <mutex>
#include <sched.h>
#include <semaphore.h>
#include <sys/mman.h>
#include <sys/system_properties.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

extern char** environ;

namespace urm {

static constexpr const char* K32 = "KERNEL32.dll";
static const U FAKE_HEAP = 0x48454150;            // process heap pseudo handle
static U g_kernel32_handle = 0x4B330000;            // module pseudo handle for GetProcAddress
static std::string g_module_path = "C:\\URM\\GameAssembly.dll";

// ============================================================================ process & environment
W32(K32, "GetCurrentProcess") { ret(c, PSEUDO_PROCESS); }
W32(K32, "GetCurrentThread") { ret(c, PSEUDO_THREAD); }
W32(K32, "GetCurrentProcessId") { ret(c, static_cast<U>(getpid())); }
W32(K32, "GetCurrentThreadId") { ret(c, static_cast<U>(static_cast<u32>(c->thread->tid))); }
W32(K32, "GetLastError") { ret(c, c->thread->last_error); }
W32(K32, "SetLastError") { set_last_error(c, static_cast<u32>(arg(c, 0))); ret_void(c); }
W32(K32, "IsDebuggerPresent") { ret(c, 0); }
W32(K32, "IsProcessorFeaturePresent") {
    // Must agree with urm::cpuid: SSE, SSE2, CX16 (PF_XMMI_INSTRUCTIONS_AVAILABLE=6, PF_XMMI64=10, PF_COMPARE_EXCHANGE128=14),
    // RDTSC (8), NX (12). PF_FASTFAIL_AVAILABLE (23): __fastfail is handled as a fatal stop.
    const u32 f = static_cast<u32>(arg(c, 0));
    ret(c, (f == 6 || f == 10 || f == 14 || f == 8 || f == 12 || f == 23) ? 1 : 0);
}
static void fill_sysinfo(U p) {
    std::memset(reinterpret_cast<void*>(p), 0, 48);
    st16(p, 9);                                   // PROCESSOR_ARCHITECTURE_AMD64 (the guest view)
    st32(p + 4, 4096);                            // dwPageSize
    st64(p + 8, 0x10000);                         // lpMinimumApplicationAddress
    st64(p + 16, 0x7FFFFFFEFFFFull);              // lpMaximumApplicationAddress
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    st64(p + 24, n >= 64 ? ~U(0) : ((U(1) << n) - 1));
    st32(p + 32, static_cast<u32>(n));            // dwNumberOfProcessors
    st32(p + 36, 8664);                           // PROCESSOR_AMD_X8664
    st32(p + 40, 0x10000);                        // dwAllocationGranularity
    st16(p + 44, 6);
}
W32(K32, "GetSystemInfo") { fill_sysinfo(arg(c, 0)); ret_void(c); }
W32(K32, "GetNativeSystemInfo") { fill_sysinfo(arg(c, 0)); ret_void(c); }
W32(K32, "GetVersionExW") {
    const U p = arg(c, 0);
    st32(p + 4, 10); st32(p + 8, 0); st32(p + 12, 19045); st32(p + 16, 2);  // Windows 10.0.19045, VER_PLATFORM_WIN32_NT
    ret(c, 1);
}
W32(K32, "GetStartupInfoW") {
    const U p = arg(c, 0);
    std::memset(reinterpret_cast<void*>(p), 0, 104);
    st32(p, 104);
    ret_void(c);
}
static std::u16string g_cmdw = u"\"C:\\URM\\AmongUs3D.exe\"";
static std::string g_cmda = "\"C:\\URM\\AmongUs3D.exe\"";
W32(K32, "GetCommandLineW") { ret(c, reinterpret_cast<U>(g_cmdw.c_str())); }
W32(K32, "GetCommandLineA") { ret(c, reinterpret_cast<U>(g_cmda.c_str())); }
W32(K32, "GetEnvironmentStringsW") {
    std::u16string all;
    for (char** e = environ; e && *e; ++e) { all += u2w(*e); all += u'\0'; }
    all += u'\0';
    auto* mem = static_cast<char16_t*>(std::malloc((all.size() + 1) * 2));
    std::memcpy(mem, all.data(), all.size() * 2);
    ret(c, reinterpret_cast<U>(mem));
}
W32(K32, "FreeEnvironmentStringsW") { std::free(reinterpret_cast<void*>(arg(c, 0))); ret(c, 1); }
W32(K32, "GetEnvironmentVariableW") {
    const std::string name = w2u(arg(c, 0));
    const U buf = arg(c, 1), size = static_cast<u32>(arg(c, 2));
    const char* v = getenv(name.c_str());
    if (!v) { set_last_error(c, ERROR_ENVVAR_NOT_FOUND); ret(c, 0); return; }
    bool fits;
    U n = put_w(buf, size, u2w(v), fits);
    ret(c, n);
}
W32(K32, "SetEnvironmentVariableW") {
    const std::string name = w2u(arg(c, 0));
    if (arg(c, 1)) setenv(name.c_str(), w2u(arg(c, 1)).c_str(), 1); else unsetenv(name.c_str());
    ret(c, 1);
}
W32(K32, "GetModuleHandleW") {
    const U name = arg(c, 0);
    if (!name) { ret(c, g_img); return; }
    std::string n = w2u(name);
    for (auto& ch : n) ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
    if (n.find("kernel32") != std::string::npos) { ret(c, g_kernel32_handle); return; }
    if (n.find("gameassembly") != std::string::npos) { ret(c, g_img); return; }
    if (const U b = module_handle(n.c_str())) { ret(c, b); return; }
    set_last_error(c, ERROR_MOD_NOT_FOUND);
    ret(c, 0);
}
W32(K32, "GetModuleHandleA") {
    const U name = arg(c, 0);
    if (!name) { ret(c, g_img); return; }
    std::string n = a2u(name);
    for (auto& ch : n) ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
    if (n.find("kernel32") != std::string::npos) { ret(c, g_kernel32_handle); return; }
    if (n.find("gameassembly") != std::string::npos) { ret(c, g_img); return; }
    if (const U b = module_handle(n.c_str())) { ret(c, b); return; }
    set_last_error(c, ERROR_MOD_NOT_FOUND);
    ret(c, 0);
}
W32(K32, "GetModuleHandleExW") {
    const u32 flags = static_cast<u32>(arg(c, 0));
    const U what = arg(c, 1), out = arg(c, 2);
    U h = 0;
    if (flags & 4) {  // GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
        if (const ImageRef* m = image_at(what)) h = m->base;
    } else if (!what) h = g_img;
    else {
        std::string n = w2u(what);
        for (auto& ch : n) ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
        if (n.find("gameassembly") != std::string::npos) h = g_img;
        else if (n.find("kernel32") != std::string::npos) h = g_kernel32_handle;
        else h = module_handle(n.c_str());
    }
    if (out) st64(out, h);
    if (!h) set_last_error(c, ERROR_MOD_NOT_FOUND);
    ret(c, h ? 1 : 0);
}
W32(K32, "GetModuleFileNameW") {
    const U h = arg(c, 0), buf = arg(c, 1), size = static_cast<u32>(arg(c, 2));
    std::u16string p = u2w(h == 0 ? std::string("C:\\URM\\AmongUs3D.exe") : g_module_path);
    bool fits;
    U n = put_w(buf, size, p, fits);
    if (!fits) { if (size) st16(buf + 2 * (size - 1), 0); set_last_error(c, ERROR_INSUFFICIENT_BUFFER); ret(c, size); return; }
    ret(c, n);
}
W32(K32, "GetModuleFileNameA") {
    const U h = arg(c, 0), buf = arg(c, 1), size = static_cast<u32>(arg(c, 2));
    std::string p = h == 0 ? std::string("C:\\URM\\AmongUs3D.exe") : g_module_path;
    const U n = p.size() < size ? p.size() : (size ? size - 1 : 0);
    std::memcpy(reinterpret_cast<void*>(buf), p.data(), n);
    if (size) st8(buf + n, 0);
    ret(c, n);
}
W32(K32, "GetProcAddress") {
    const U mod = arg(c, 0), name = arg(c, 1);
    if (module_name(mod)) {  // a recompiled companion module: its real export table
        const U a = name < 0x10000 ? module_export_ordinal(mod, static_cast<u32>(name)) : module_export(mod, a2u(name).c_str());
        if (!a) set_last_error(c, ERROR_PROC_NOT_FOUND);
        ret(c, a);
        return;
    }
    if (name < 0x10000) { set_last_error(c, ERROR_PROC_NOT_FOUND); ret(c, 0); return; }  // by ordinal
    const std::string n = a2u(name);
    GuestFn f = resolve_bridge_any(n.c_str());
    if (!f) {
        log("GetProcAddress(%s): not provided on Android (caller falls back)", n.c_str());
        set_last_error(c, ERROR_PROC_NOT_FOUND);
        ret(c, 0);
        return;
    }
    register_bridge(reinterpret_cast<U>(f));
    ret(c, reinterpret_cast<U>(f));
}
static void load_library(Ctx* c, const std::string& name) {
    std::string n = name;
    for (auto& ch : n) ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
    if (n.find("kernel32") != std::string::npos || n.find("api-ms-win-core") != std::string::npos ||
        n.find("kernelbase") != std::string::npos) {
        ret(c, g_kernel32_handle);
        return;
    }
    if (has_module(n.c_str())) {  // recompiled companion DLL (DllMain runs on first load)
        const U b = module_load(n.c_str());
        if (!b) set_last_error(c, 1114);  // ERROR_DLL_INIT_FAILED
        ret(c, b);
        return;
    }
    // a system DLL whose functions are provided as bridges (secur32, ws2_32, ...): a distinct pseudo handle per
    // DLL; GetProcAddress on it returns the bridge or fails with ERROR_PROC_NOT_FOUND for what is not provided
    std::string base = n;
    for (auto& ch : base) if (ch == '\\') ch = '/';
    if (const std::size_t sl = base.rfind('/'); sl != std::string::npos) base = base.substr(sl + 1);
    if (base.find('.') == std::string::npos) base += ".dll";
    if (has_bridged_dll(base.c_str())) {
        static std::mutex mu;
        static std::vector<std::string> names;
        std::lock_guard<std::mutex> lk(mu);
        std::size_t i = 0;
        while (i < names.size() && names[i] != base) ++i;
        if (i == names.size()) names.push_back(base);
        ret(c, g_kernel32_handle + 0x10000 * (i + 1));
        return;
    }
    log("LoadLibrary(%s): Windows DLL is not available on Android", name.c_str());
    set_last_error(c, ERROR_MOD_NOT_FOUND);
    ret(c, 0);
}
W32(K32, "LoadLibraryW") { load_library(c, w2u(arg(c, 0))); }
W32(K32, "LoadLibraryExW") { load_library(c, w2u(arg(c, 0))); }
W32(K32, "LoadLibraryA") { load_library(c, a2u(arg(c, 0))); }
W32(K32, "LoadLibraryExA") { load_library(c, a2u(arg(c, 0))); }
W32(K32, "DisableThreadLibraryCalls") { module_disable_thread_calls(arg(c, 0)); ret(c, 1); }
W32(K32, "FreeLibrary") { ret(c, 1); }
struct GuestThreadExit { u32 code; };  // see thread_main
static bool g_in_guest_thread(Ctx* c);
[[noreturn]] static void exit_thread(Ctx* c, u32 code) {
    if (!g_in_guest_thread(c)) {
        // a thread the host created (Unity's): it cannot end under the host's frames
        log("ExitThread(%u) on a thread not created by CreateThread", code);
        missing_import(c, K32, "ExitThread");
    }
    throw GuestThreadExit{code};
}
W32(K32, "ExitThread") { exit_thread(c, static_cast<u32>(arg(c, 0))); }
// modules are never unmapped (FreeLibrary keeps them loaded), so this is ExitThread
W32(K32, "FreeLibraryAndExitThread") { exit_thread(c, static_cast<u32>(arg(c, 1))); }
W32(K32, "GetComputerNameW") {
    const U buf = arg(c, 0), psize = arg(c, 1);
    bool fits;
    U n = put_w(buf, ld32(psize), u"ANDROID", fits);
    if (!fits) { st32(psize, static_cast<u32>(n)); set_last_error(c, 111); ret(c, 0); return; }
    st32(psize, static_cast<u32>(n));
    ret(c, 1);
}
W32(K32, "ExitProcess") { log("ExitProcess(%u)", static_cast<u32>(arg(c, 0))); fflush(nullptr); _exit(static_cast<int>(arg(c, 0))); }
W32(K32, "TerminateProcess") {
    log("TerminateProcess(%#llx, %u)", (unsigned long long)arg(c, 0), static_cast<u32>(arg(c, 1)));
    if (arg(c, 0) == PSEUDO_PROCESS) { fflush(nullptr); _exit(static_cast<int>(arg(c, 1))); }
    set_last_error(c, ERROR_ACCESS_DENIED);
    ret(c, 0);
}
W32(K32, "OutputDebugStringW") { log("OutputDebugString: %s", w2u(arg(c, 0)).c_str()); ret_void(c); }
W32(K32, "EncodePointer") { ret(c, arg(c, 0)); }   // encode/decode pair is identity-consistent
W32(K32, "DecodePointer") { ret(c, arg(c, 0)); }
W32(K32, "InitializeSListHead") { st64(arg(c, 0), 0); st64(arg(c, 0) + 8, 0); ret_void(c); }
W32(K32, "InterlockedFlushSList") {
    // SLIST_HEADER (16 bytes): first qword holds Next pointer (low bits used as depth/sequence in Windows;
    // here the header is only manipulated through these bridges, so it holds a plain pointer).
    const U h = arg(c, 0);
    U old = __atomic_exchange_n(reinterpret_cast<U*>(h + 8), U(0), __ATOMIC_SEQ_CST);
    st64(h, 0);
    ret(c, old);
}
W32(K32, "SetUnhandledExceptionFilter") {
    static U prev = 0;
    const U old = prev;
    prev = arg(c, 0);
    ret(c, old);
}
W32(K32, "UnhandledExceptionFilter") {
    log("UnhandledExceptionFilter called by guest");
    ret(c, 1);  // EXCEPTION_EXECUTE_HANDLER
}
W32(K32, "SetThreadErrorMode") { if (arg(c, 1)) st32(arg(c, 1), 0); ret(c, 1); }

// ============================================================================ memory
struct Region { U base, size; u32 protect, state; U stack_guard = 0; };  // stack_guard: guest stack, its guard size
// Diagnostic trace of guest virtual-memory calls, off unless `setprop debug.urm.vmtrace 1`.
static bool vm_trace() {
    static const bool on = [] { char v[PROP_VALUE_MAX] = {0}; __system_property_get("debug.urm.vmtrace", v); return v[0] == '1'; }();
    return on;
}
// Diagnostic SIGSEGV logger (only with debug.urm.vmtrace=1): logs the fault address, the /proc/self/maps
// lines around it and the faulting thread's guest stack, then hands the signal to the previous handler.
static struct sigaction g_prev_segv;
// reads another address of this process without faulting (process_vm_readv reports EFAULT instead)
static bool segv_peek(U a, void* out, std::size_t n) {
    if (a < 0x10000) return false;
    iovec l{out, n}, r{reinterpret_cast<void*>(a), n};
    return process_vm_readv(getpid(), &l, 1, &r, 1, 0) == static_cast<ssize_t>(n);
}
static bool segv_cstr(U a, char* out, std::size_t n) {
    if (!segv_peek(a, out, n - 1)) { std::size_t k = 0; for (; k + 1 < n && segv_peek(a + k, out + k, 1); ++k) if (!out[k]) break; out[k] = 0; return k > 0; }
    out[n - 1] = 0;
    for (std::size_t k = 0; k + 1 < n; ++k) if (out[k] == 0) return k > 0; else if (out[k] < 0x20 || out[k] > 0x7e) return false;
    return true;
}
// names a guest value as an il2cpp class (Il2CppClass: name @0x10, namespaze @0x18) or as an object of one
static void segv_name(const char* reg, U v) {
    char ns[96], nm[96];
    U klass = 0, nmp = 0, nsp = 0;
    const char* what = nullptr;
    if (segv_peek(v + 0x10, &nmp, 8) && segv_peek(v + 0x18, &nsp, 8) && segv_cstr(nmp, nm, sizeof nm) && segv_cstr(nsp, ns, sizeof ns) && nm[0]) {
        klass = v; what = "class";
    } else if (segv_peek(v, &klass, 8) && (klass &= ~U(1), segv_peek(klass + 0x10, &nmp, 8)) && segv_peek(klass + 0x18, &nsp, 8) &&
               segv_cstr(nmp, nm, sizeof nm) && segv_cstr(nsp, ns, sizeof ns) && nm[0]) {
        what = "object of";
    }
    if (!what) return;
    U th = 0; unsigned char depth = 0, init = 0;
    segv_peek(klass + 0xc8, &th, 8); segv_peek(klass + 0x130, &depth, 1); segv_peek(klass + 0x136, &init, 1);
    log("segv-diag:   %s=%#llx %s %s%s%s (class %#llx typeHierarchy %#llx depth %u flags136 %#x)", reg, (unsigned long long)v, what,
        ns, ns[0] ? "." : "", nm, (unsigned long long)klass, (unsigned long long)th, depth, init);
}
static void segv_diag(int sig, siginfo_t* si, void* uc) {
    const U fa = reinterpret_cast<U>(si->si_addr);
    log("segv-diag: signal %d code %d fault %#llx", sig, si->si_code, (unsigned long long)fa);
    if (FILE* f = fopen("/proc/self/maps", "r")) {
        char line[512];
        const U lo = fa > (U(64) << 20) ? fa - (U(64) << 20) : 0, hi = fa + (U(64) << 20);
        while (fgets(line, sizeof line, f)) {
            unsigned long long a, b;
            if (sscanf(line, "%llx-%llx", &a, &b) != 2) continue;
            if (b > lo && a < hi) { line[strcspn(line, "\n")] = 0; log("segv-diag: %s%s", line, (fa >= a && fa < b) ? "   <== fault" : ""); }
        }
        fclose(f);
    }
    if (Ctx* c = thread_ctx()) {
        ThreadInfo* t = c->thread;
        log("segv-diag: guest stack %#llx-%#llx teb %#llx rsp %#llx r12 %#llx r15 %#llx rva %#llx",
            (unsigned long long)t->stack_lo, (unsigned long long)t->stack_hi, (unsigned long long)t->teb,
            (unsigned long long)c->r[4], (unsigned long long)c->r[12], (unsigned long long)c->r[15], (unsigned long long)c->last_rva);
        static const char* const kReg[16] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
        for (int i = 0; i < 16; i += 4)
            log("segv-diag: %s %#llx %s %#llx %s %#llx %s %#llx", kReg[i], (unsigned long long)c->r[i], kReg[i + 1],
                (unsigned long long)c->r[i + 1], kReg[i + 2], (unsigned long long)c->r[i + 2], kReg[i + 3], (unsigned long long)c->r[i + 3]);
        for (int i = 0; i < 16; ++i) if (i != 4) segv_name(kReg[i], c->r[i]);
        // raw words: the value just read (rbx), its class word, and the FieldInfo being walked (rsi: name @0, type @8, parent @0x10, offset @0x18)
        auto words = [](const char* tag, U a, int n) {
            U w[8] = {};
            for (int i = 0; i < n && i < 8; ++i) segv_peek(a + 8 * i, &w[i], 8);
            log("segv-diag: %s @%#llx: %#llx %#llx %#llx %#llx %#llx %#llx %#llx %#llx", tag, (unsigned long long)a,
                (unsigned long long)w[0], (unsigned long long)w[1], (unsigned long long)w[2], (unsigned long long)w[3],
                (unsigned long long)w[4], (unsigned long long)w[5], (unsigned long long)w[6], (unsigned long long)w[7]);
        };
        U k = 0;
        words("rbx", c->r[3], 8);
        if (segv_peek(c->r[3], &k, 8)) { k &= ~U(1); words("rbx.klass", k, 8); words("rbx.klass+0x40", k + 0x40, 8);
            words("rbx.klass+0xc0", k + 0xc0, 8); words("rbx.klass+0x100", k + 0x100, 8); words("rbx.klass+0x130", k + 0x130, 2);
            Dl_info di{}; if (dladdr(reinterpret_cast<void*>(k), &di) && di.dli_fname) log("segv-diag: rbx.klass in %s", di.dli_fname); }
        char fname[96] = {};
        U fn = 0, ft = 0;
        if (segv_peek(c->r[6], &fn, 8) && segv_cstr(fn, fname, sizeof fname)) {
            segv_peek(c->r[6] + 8, &ft, 8);
            u32 off = 0; segv_peek(c->r[6] + 0x18, &off, 4);
            log("segv-diag: field rsi=%#llx name '%s' type %#llx offset %#x", (unsigned long long)c->r[6], fname, (unsigned long long)ft, off);
            words("field.type", ft, 2);
        }
        // the guest stack words just above rsp (spilled callers' registers / locals)
        for (int i = 0; i < 48; ++i) { U w = 0; if (segv_peek(c->r[4] + 8 * i, &w, 8)) { char tag[24]; std::snprintf(tag, sizeof tag, "[rsp+%#x]", 8 * i); segv_name(tag, w); } }
    }
    if (g_prev_segv.sa_flags & SA_SIGINFO) { if (g_prev_segv.sa_sigaction) g_prev_segv.sa_sigaction(sig, si, uc); return; }
    if (g_prev_segv.sa_handler == SIG_DFL || g_prev_segv.sa_handler == SIG_IGN) { signal(sig, SIG_DFL); return; }
    g_prev_segv.sa_handler(sig);
}
static bool segv_diag_file() {
    static const bool on = [] {
        char pkg[128] = {};
        if (FILE* f = std::fopen("/proc/self/cmdline", "rb")) { std::fread(pkg, 1, sizeof pkg - 1, f); std::fclose(f); }
        char path[256];
        std::snprintf(path, sizeof path, "/storage/emulated/0/Android/data/%s/files/urm_segv_diag", pkg);
        return access(path, F_OK) == 0;
    }();
    return on;
}
static void install_segv_diag() {
    static std::once_flag once;
    std::call_once(once, [] {
        struct sigaction sa;
        std::memset(&sa, 0, sizeof sa);
        sa.sa_sigaction = segv_diag;
        sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
        sigaction(SIGSEGV, &sa, &g_prev_segv);
        log("segv-diag: installed");
    });
}
static std::mutex g_vm_mutex;
static std::map<U, Region>& regions() { static std::map<U, Region> m; return m; }
static int prot_of(u32 p) {
    switch (p & 0xFF) {
    case 0x01: return PROT_NONE;
    case 0x02: case 0x20: return PROT_READ;
    case 0x04: case 0x08: case 0x40: case 0x80: return PROT_READ | PROT_WRITE;  // guest "execute" = data here
    default: return PROT_READ | PROT_WRITE;
    }
}
void vm_note_allocation(U base, U size, u32 protect) {
    GcSafeLock l(g_vm_mutex);
    regions()[base] = Region{base, size, protect, 0x1000u};
}
void vm_note_stack(U base, U guard) {
    GcSafeLock l(g_vm_mutex);
    regions()[base].stack_guard = guard;
}
W32(K32, "VirtualAlloc") {
    if (vm_trace() || segv_diag_file()) install_segv_diag();
    U addr = arg(c, 0);
    const U size = (arg(c, 1) + 4095) & ~U(4095);
    const u32 type = static_cast<u32>(arg(c, 2)), protect = static_cast<u32>(arg(c, 3));
    GcSafeLock l(g_vm_mutex);
    if (addr && (type & 0x1000) && !(type & 0x2000)) {  // MEM_COMMIT inside an existing reservation
        addr &= ~U(4095);
        if (mprotect(reinterpret_cast<void*>(addr), size, prot_of(protect)) != 0) {
            if (vm_trace()) log("vm: commit %#llx+%#llx prot %#x FAILED errno %d", (unsigned long long)addr, (unsigned long long)size, protect, errno);
            set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return;
        }
        if (vm_trace()) log("vm: commit %#llx+%#llx prot %#x", (unsigned long long)addr, (unsigned long long)size, protect);
        ret(c, addr);
        return;
    }
    const int prot = (type & 0x1000) ? prot_of(protect) : PROT_NONE;
    int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    if (addr) flags |= 0x100000;  // MAP_FIXED_NOREPLACE
    void* p = mmap(reinterpret_cast<void*>(addr), size, prot, flags, -1, 0);
    if (p == MAP_FAILED || (addr && reinterpret_cast<U>(p) != addr)) {
        if (p != MAP_FAILED) munmap(p, size);
        set_last_error(c, ERROR_NOT_ENOUGH_MEMORY);
        ret(c, 0);
        return;
    }
    regions()[reinterpret_cast<U>(p)] = Region{reinterpret_cast<U>(p), size, protect, (type & 0x1000) ? 0x1000u : 0x2000u};
    if (vm_trace()) log("vm: alloc hint %#llx size %#llx type %#x prot %#x -> %p", (unsigned long long)addr, (unsigned long long)size, type, protect, p);
    ret(c, reinterpret_cast<U>(p));
}
W32(K32, "VirtualFree") {
    const U addr = arg(c, 0), size = arg(c, 1);
    const u32 type = static_cast<u32>(arg(c, 2));
    GcSafeLock l(g_vm_mutex);
    if (type & 0x8000) {  // MEM_RELEASE
        auto it = regions().find(addr);
        if (it == regions().end()) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
        if (vm_trace()) log("vm: release %#llx size %#llx", (unsigned long long)addr, (unsigned long long)it->second.size);
        munmap(reinterpret_cast<void*>(addr), it->second.size);
        regions().erase(it);
        ret(c, 1);
        return;
    }
    // MEM_DECOMMIT
    const U a = addr & ~U(4095), n = (size + (addr - a) + 4095) & ~U(4095);
    if (vm_trace()) log("vm: decommit %#llx size %#llx (arg %#llx+%#llx type %#x)", (unsigned long long)a, (unsigned long long)n,
                        (unsigned long long)addr, (unsigned long long)size, type);
    madvise(reinterpret_cast<void*>(a), n, MADV_DONTNEED);
    mprotect(reinterpret_cast<void*>(a), n, PROT_NONE);
    ret(c, 1);
}
W32(K32, "VirtualProtect") {
    const U addr = arg(c, 0), size = arg(c, 1), oldp = arg(c, 3);
    const u32 protect = static_cast<u32>(arg(c, 2));
    const U a = addr & ~U(4095), n = (size + (addr - a) + 4095) & ~U(4095);
    GcSafeLock l(g_vm_mutex);
    u32 previous = 0x04;  // PAGE_READWRITE
    auto it = regions().upper_bound(a);
    if (it != regions().begin()) { --it; if (a < it->second.base + it->second.size) previous = it->second.protect; }
    if (g_img && a >= g_img && a < g_img + g_image.size) previous = 0x04;
    // guest code is never executed from these pages (it runs translated), so EXECUTE_* maps to data access
    if (mprotect(reinterpret_cast<void*>(a), n, prot_of(protect)) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    if (it != regions().end() && a >= it->second.base && a + n <= it->second.base + it->second.size && a == it->second.base &&
        n == it->second.size)
        it->second.protect = protect;
    if (oldp) st32(oldp, previous);
    ret(c, 1);
}
W32(K32, "VirtualUnlock") {
    if (munlock(reinterpret_cast<void*>(arg(c, 0) & ~U(4095)), (arg(c, 1) + (arg(c, 0) & 4095) + 4095) & ~U(4095)) != 0) {
        set_last_error(c, 158);  // ERROR_NOT_LOCKED
        ret(c, 0);
        return;
    }
    ret(c, 1);
}
static bool maps_lookup(U addr, U& lo, U& hi, int& prot) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof line, f)) {
        unsigned long long a, b;
        char perms[8];
        if (sscanf(line, "%llx-%llx %7s", &a, &b, perms) != 3) continue;
        if (addr >= a && addr < b) {
            lo = a; hi = b;
            prot = (perms[0] == 'r' ? PROT_READ : 0) | (perms[1] == 'w' ? PROT_WRITE : 0);
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}
W32(K32, "VirtualQuery") {
    const U addr = arg(c, 0), out = arg(c, 1), len = arg(c, 2);
    if (len < 48) { set_last_error(c, ERROR_INSUFFICIENT_BUFFER); ret(c, 0); return; }
    U lo, hi; int prot;
    std::memset(reinterpret_cast<void*>(out), 0, 48);
    // The guest collector walks every new thread's stack page by page with this call while it holds its lock; reading
    // /proc/self/maps (thousands of lines) for each page stopped the game for seconds. Guest stacks are known.
    bool stack = false;
    {
        GcSafeLock l(g_vm_mutex);
        auto it = regions().upper_bound(addr);
        if (it != regions().begin()) {
            const Region& r = (--it)->second;
            if (r.stack_guard && addr >= r.base + r.stack_guard && addr < r.base + r.size) {
                stack = true; lo = r.base + r.stack_guard; hi = r.base + r.size; prot = PROT_READ | PROT_WRITE;
            }
        }
    }
    if (!stack && !maps_lookup(addr, lo, hi, prot)) {
        st64(out, addr & ~U(4095)); st64(out + 24, 4096); st32(out + 32, 0x10000);  // MEM_FREE
        st32(out + 36, 1);
        ret(c, 48);
        return;
    }
    U alloc = lo;
    u32 type = 0x20000;  // MEM_PRIVATE
    // /proc/self/maps merges adjacent anonymous mappings that have the same permissions, so the VMA can run
    // across several allocations. On Windows a region never extends past its own allocation: clamp it to
    // the allocation containing addr, or to the start of the next known allocation. Boehm's
    // GC_get_stack_base takes VirtualQuery(sp).RegionSize as the stack extent, so an unclamped value
    // made it scan past the top of a guest stack into a neighbour that later became PROT_NONE.
    const U hi_maps = hi;
    {
        GcSafeLock l(g_vm_mutex);
        auto it = regions().upper_bound(addr);
        if (it != regions().end() && it->second.base < hi) hi = it->second.base;
        if (it != regions().begin()) {
            --it;
            const U end = it->second.base + it->second.size;
            if (addr < end) { alloc = it->second.base; if (end < hi) hi = end; }
        }
    }
    const U img_end = (g_img + g_image.size + 4095) & ~U(4095);  // regions are whole pages
    if (addr >= g_img && addr < img_end) {
        alloc = g_img; type = 0x1000000;  // MEM_IMAGE
        if (img_end < hi) hi = img_end;
    } else if (addr < g_img && g_img < hi) {
        hi = g_img;
    }
    if (vm_trace() && hi != hi_maps)
        log("vm: query %#llx region clamped %#llx -> %#llx", (unsigned long long)addr, (unsigned long long)hi_maps, (unsigned long long)hi);
    const u32 p = prot == 0 ? 0x01 : (prot & PROT_WRITE) ? 0x04 : 0x02;
    st64(out, addr & ~U(4095));                  // BaseAddress
    st64(out + 8, alloc);                        // AllocationBase
    st32(out + 16, p);                           // AllocationProtect
    st64(out + 24, hi - (addr & ~U(4095)));      // RegionSize
    st32(out + 32, prot == 0 ? 0x2000u : 0x1000u);  // MEM_RESERVE / MEM_COMMIT
    st32(out + 36, p);
    st32(out + 40, type);
    ret(c, 48);
}
W32(K32, "GetProcessHeap") { ret(c, FAKE_HEAP); }
W32(K32, "HeapAlloc") {
    const u32 flags = static_cast<u32>(arg(c, 1));
    const U n = arg(c, 2);
    void* p = (flags & 8) ? std::calloc(1, n ? n : 1) : std::malloc(n ? n : 1);  // HEAP_ZERO_MEMORY
    ret(c, reinterpret_cast<U>(p));
}
W32(K32, "HeapFree") { std::free(reinterpret_cast<void*>(arg(c, 2))); ret(c, 1); }
W32(K32, "HeapReAlloc") {
    const u32 flags = static_cast<u32>(arg(c, 1));
    void* old = reinterpret_cast<void*>(arg(c, 2));
    const U n = arg(c, 3);
    const std::size_t oldsz = old ? malloc_usable_size(old) : 0;
    void* p = std::realloc(old, n ? n : 1);
    if (p && (flags & 8) && n > oldsz) std::memset(static_cast<char*>(p) + oldsz, 0, n - oldsz);
    ret(c, reinterpret_cast<U>(p));
}
W32(K32, "HeapSize") { ret(c, malloc_usable_size(reinterpret_cast<void*>(arg(c, 2)))); }
W32(K32, "HeapQueryInformation") { set_last_error(c, ERROR_NOT_SUPPORTED); ret(c, 0); }
W32(K32, "GlobalAlloc") {
    const u32 flags = static_cast<u32>(arg(c, 0));
    if (flags & 2) { log("GlobalAlloc(GMEM_MOVEABLE) is not supported"); set_last_error(c, ERROR_NOT_SUPPORTED); ret(c, 0); return; }
    ret(c, reinterpret_cast<U>((flags & 0x40) ? std::calloc(1, arg(c, 1) ? arg(c, 1) : 1) : std::malloc(arg(c, 1) ? arg(c, 1) : 1)));
}
W32(K32, "GlobalFree") { std::free(reinterpret_cast<void*>(arg(c, 0))); ret(c, 0); }

// ============================================================================ synchronization
// CRITICAL_SECTION (40 bytes): we store a pointer to a host recursive mutex at offset 0 and a tag at +8.
static const U CS_TAG = 0x55524D4353ull;  // "URMCS"
static pthread_mutex_t* cs_mutex(U cs, bool create) {
    U p = ld64(cs);
    if (p && ld64(cs + 8) == CS_TAG) return reinterpret_cast<pthread_mutex_t*>(p);
    if (!create) {
        log("critical section %#llx used before initialization; initializing", (unsigned long long)cs);
    }
    auto* m = new pthread_mutex_t;
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(m, &a);
    pthread_mutexattr_destroy(&a);
    std::memset(reinterpret_cast<void*>(cs), 0, 40);
    st64(cs, reinterpret_cast<U>(m));
    st64(cs + 8, CS_TAG);
    return m;
}
static void init_cs(Ctx* c) { cs_mutex(arg(c, 0), true); }
W32(K32, "InitializeCriticalSection") { std::memset(reinterpret_cast<void*>(arg(c, 0)), 0, 40); init_cs(c); ret_void(c); }
W32(K32, "InitializeCriticalSectionAndSpinCount") { std::memset(reinterpret_cast<void*>(arg(c, 0)), 0, 40); init_cs(c); ret(c, 1); }
W32(K32, "InitializeCriticalSectionEx") { std::memset(reinterpret_cast<void*>(arg(c, 0)), 0, 40); init_cs(c); ret(c, 1); }
// A wait of more than a second is reported with both sides: the owner's context is kept in the (opaque) section.
W32(K32, "EnterCriticalSection") {
    const U cs = arg(c, 0);
    pthread_mutex_t* m = cs_mutex(cs, false);
    if (pthread_mutex_trylock(m) != 0) {
        timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 1;
        if (pthread_mutex_timedlock(m, &ts) != 0) {
            auto* owner = reinterpret_cast<Ctx*>(__atomic_load_n(reinterpret_cast<U*>(cs + 16), __ATOMIC_RELAXED));
            log("slow lock %#llx: tid %d waits, called from %#llx", (unsigned long long)cs, (int)gettid(), (unsigned long long)ld64(c->r[4]));
            guest_backtrace(c);
            if (owner) { log("slow lock: owner's stack (top return %#llx)", (unsigned long long)ld64(owner->r[4])); guest_backtrace(owner); }
            pthread_mutex_lock(m);
            log("slow lock %#llx: tid %d got it", (unsigned long long)cs, (int)gettid());
        }
    }
    __atomic_store_n(reinterpret_cast<U*>(cs + 16), reinterpret_cast<U>(c), __ATOMIC_RELAXED);
    ret_void(c);
}
W32(K32, "LeaveCriticalSection") { pthread_mutex_unlock(cs_mutex(arg(c, 0), false)); ret_void(c); }
W32(K32, "DeleteCriticalSection") {
    const U cs = arg(c, 0);
    if (ld64(cs + 8) == CS_TAG) {
        auto* m = reinterpret_cast<pthread_mutex_t*>(ld64(cs));
        pthread_mutex_destroy(m);
        delete m;
        std::memset(reinterpret_cast<void*>(cs), 0, 40);
    }
    ret_void(c);
}
// SRWLOCK / CONDITION_VARIABLE: pointer-sized, statically initialisable to 0 -> lazily attach a host object.
template<class T, class Init> static T* lazy_obj(U slot, Init init) {
    U p = __atomic_load_n(reinterpret_cast<U*>(slot), __ATOMIC_ACQUIRE);
    if (p) return reinterpret_cast<T*>(p);
    T* o = new T;
    init(o);
    U expected = 0;
    if (__atomic_compare_exchange_n(reinterpret_cast<U*>(slot), &expected, reinterpret_cast<U>(o), false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return o;
    delete o;
    return reinterpret_cast<T*>(expected);
}
static pthread_rwlock_t* srw(U slot) {
    return lazy_obj<pthread_rwlock_t>(slot, [](pthread_rwlock_t* r) { pthread_rwlock_init(r, nullptr); });
}
W32(K32, "InitializeSRWLock") { st64(arg(c, 0), 0); ret_void(c); }
W32(K32, "AcquireSRWLockExclusive") { pthread_rwlock_wrlock(srw(arg(c, 0))); ret_void(c); }
W32(K32, "ReleaseSRWLockExclusive") { pthread_rwlock_unlock(srw(arg(c, 0))); ret_void(c); }
W32(K32, "AcquireSRWLockShared") { pthread_rwlock_rdlock(srw(arg(c, 0))); ret_void(c); }
W32(K32, "ReleaseSRWLockShared") { pthread_rwlock_unlock(srw(arg(c, 0))); ret_void(c); }
// CONDITION_VARIABLE (pointer-sized, statically initialisable to 0): one host object serves both lock kinds. The
// waiter takes the CV's own mutex before releasing the CRITICAL_SECTION / SRW lock and the waker takes it before
// notifying, so a wake issued after the predicate changed under the user's lock is never lost.
struct HostCv { std::mutex m; std::condition_variable_any cv; };
static HostCv* cv(U slot) { return lazy_obj<HostCv>(slot, [](HostCv*) {}); }
W32(K32, "InitializeConditionVariable") { st64(arg(c, 0), 0); ret_void(c); }
static void cv_wake(U slot, bool all) {
    if (!__atomic_load_n(reinterpret_cast<U*>(slot), __ATOMIC_ACQUIRE)) return;  // never waited on: nobody to wake
    HostCv* x = cv(slot);
    { std::lock_guard<std::mutex> g(x->m); }
    if (all) x->cv.notify_all(); else x->cv.notify_one();
}
W32(K32, "WakeAllConditionVariable") { cv_wake(arg(c, 0), true); ret_void(c); }
W32(K32, "WakeConditionVariable") { cv_wake(arg(c, 0), false); ret_void(c); }
template<class Release, class Reacquire>
static bool cv_sleep(U slot, u32 ms, Release release, Reacquire reacquire) {
    HostCv* x = cv(slot);
    std::unique_lock<std::mutex> g(x->m);
    release();
    bool ok = true;
    if (ms == 0xFFFFFFFFu) x->cv.wait(g);
    else ok = x->cv.wait_for(g, std::chrono::milliseconds(ms)) == std::cv_status::no_timeout;
    g.unlock();
    reacquire();
    return ok;
}
W32(K32, "SleepConditionVariableCS") {
    pthread_mutex_t* m = cs_mutex(arg(c, 1), false);
    const bool ok = cv_sleep(arg(c, 0), static_cast<u32>(arg(c, 2)), [&] { pthread_mutex_unlock(m); },
                             [&] { pthread_mutex_lock(m); });
    if (!ok) { set_last_error(c, WAIT_TIMEOUT); ret(c, 0); return; }
    ret(c, 1);
}
W32(K32, "SleepConditionVariableSRW") {
    pthread_rwlock_t* l = srw(arg(c, 1));
    const bool shared = static_cast<u32>(arg(c, 3)) & 1;  // CONDITION_VARIABLE_LOCKMODE_SHARED
    const bool ok = cv_sleep(arg(c, 0), static_cast<u32>(arg(c, 2)), [&] { pthread_rwlock_unlock(l); },
                             [&] { if (shared) pthread_rwlock_rdlock(l); else pthread_rwlock_wrlock(l); });
    if (!ok) { set_last_error(c, WAIT_TIMEOUT); ret(c, 0); return; }
    ret(c, 1);
}
W32(K32, "TryEnterCriticalSection") { ret(c, pthread_mutex_trylock(cs_mutex(arg(c, 0), false)) == 0 ? 1 : 0); }
W32(K32, "SetCriticalSectionSpinCount") { ret(c, 0); }  // previous spin count: host mutexes do their own spinning
W32(K32, "TryAcquireSRWLockExclusive") { ret(c, pthread_rwlock_trywrlock(srw(arg(c, 0))) == 0 ? 1 : 0); }
W32(K32, "TryAcquireSRWLockShared") { ret(c, pthread_rwlock_tryrdlock(srw(arg(c, 0))) == 0 ? 1 : 0); }

struct Event : KObject {
    std::mutex m;
    std::condition_variable cvar;
    bool manual, state;
    Event(bool man, bool init) : KObject(K_EVENT), manual(man), state(init) {}
};
struct Thread : KObject {
    std::mutex m;
    std::condition_variable cvar;
    bool done = false, started = false;
    u32 exit_code = 259;  // STILL_ACTIVE
    ThreadInfo* info = nullptr;
    U start = 0, param = 0, stack = 0;
    sem_t resume;
    Thread() : KObject(K_THREAD) { sem_init(&resume, 0, 0); }
};
W32(K32, "CreateEventW") {
    auto* e = new Event(arg(c, 1) != 0, arg(c, 2) != 0);
    if (arg(c, 3)) log("CreateEventW: named event '%s' created as unnamed (no cross-process sharing)", w2u(arg(c, 3)).c_str());
    ret(c, new_handle(e));
}
W32(K32, "SetEvent") {
    auto* e = static_cast<Event*>(kobj(arg(c, 0), K_EVENT));
    if (!e) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    { std::lock_guard<std::mutex> l(e->m); e->state = true; }
    if (e->manual) e->cvar.notify_all(); else e->cvar.notify_one();
    ret(c, 1);
}
W32(K32, "ResetEvent") {
    auto* e = static_cast<Event*>(kobj(arg(c, 0), K_EVENT));
    if (!e) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    { std::lock_guard<std::mutex> l(e->m); e->state = false; }
    ret(c, 1);
}
// internal event API (Winsock event objects, w32_ws2.cpp)
U event_create(bool manual, bool initial) { return new_handle(new Event(manual, initial)); }
int event_state(U h) {
    auto* e = static_cast<Event*>(kobj(h, K_EVENT));
    if (!e) return -1;
    std::lock_guard<std::mutex> l(e->m);
    return e->state ? 1 : 0;
}
bool event_set(U h, bool on) {
    auto* e = static_cast<Event*>(kobj(h, K_EVENT));
    if (!e) return false;
    { std::lock_guard<std::mutex> l(e->m); e->state = on; }
    if (on) { if (e->manual) e->cvar.notify_all(); else e->cvar.notify_one(); }
    return true;
}
static u32 wait_one(Ctx* c, U h, u32 ms) {
    if (auto* e = static_cast<Event*>(kobj(h, K_EVENT))) {
        std::unique_lock<std::mutex> l(e->m);
        auto ready = [&] { return e->state; };
        if (ms == 0xFFFFFFFFu) e->cvar.wait(l, ready);
        else if (!e->cvar.wait_for(l, std::chrono::milliseconds(ms), ready)) return WAIT_TIMEOUT;
        if (!e->manual) e->state = false;
        return 0;
    }
    if (auto* t = static_cast<Thread*>(kobj(h, K_THREAD))) {
        std::unique_lock<std::mutex> l(t->m);
        auto ready = [&] { return t->done; };
        if (ms == 0xFFFFFFFFu) t->cvar.wait(l, ready);
        else if (!t->cvar.wait_for(l, std::chrono::milliseconds(ms), ready)) return WAIT_TIMEOUT;
        return 0;
    }
    log("WaitForSingleObject on unsupported handle %#llx", (unsigned long long)h);
    set_last_error(c, ERROR_INVALID_HANDLE);
    return 0xFFFFFFFFu;  // WAIT_FAILED
}
// WaitForMultipleObjects: polled at 1 ms granularity over the objects' own non-consuming state checks; the
// signalled object (any) or all objects (bWaitAll, acquired together once all are signalled) are consumed as the
// single-object waits do.
static bool signalled(U h) {
    if (auto* e = static_cast<Event*>(kobj(h, K_EVENT))) { std::lock_guard<std::mutex> l(e->m); return e->state; }
    if (auto* t = static_cast<Thread*>(kobj(h, K_THREAD))) { std::lock_guard<std::mutex> l(t->m); return t->done; }
    return false;
}
static bool valid_waitable(U h) { return kobj(h, K_EVENT) || kobj(h, K_THREAD); }
W32(K32, "WaitForMultipleObjects") {
    const u32 n = static_cast<u32>(arg(c, 0));
    const U hs = arg(c, 1);
    const bool all = static_cast<u32>(arg(c, 2)) != 0;
    const u32 ms = static_cast<u32>(arg(c, 3));
    if (n == 0 || n > 64) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0xFFFFFFFFu); return; }
    for (u32 i = 0; i < n; ++i)
        if (!valid_waitable(ld64(hs + 8 * i))) {
            log("WaitForMultipleObjects: unsupported handle %#llx", (unsigned long long)ld64(hs + 8 * i));
            set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0xFFFFFFFFu); return;
        }
    const auto t0 = std::chrono::steady_clock::now();
    for (;;) {
        if (all) {
            bool every = true;
            for (u32 i = 0; i < n && every; ++i) every = signalled(ld64(hs + 8 * i));
            if (every) {
                for (u32 i = 0; i < n; ++i) wait_one(c, ld64(hs + 8 * i), 0);
                ret(c, 0);
                return;
            }
        } else {
            for (u32 i = 0; i < n; ++i)
                if (signalled(ld64(hs + 8 * i)) && wait_one(c, ld64(hs + 8 * i), 0) == 0) { ret(c, i); return; }
        }
        if (ms != 0xFFFFFFFFu &&
            std::chrono::steady_clock::now() - t0 >= std::chrono::milliseconds(ms)) { ret(c, WAIT_TIMEOUT); return; }
        timespec ts{0, 1000000L};
        nanosleep(&ts, nullptr);
    }
}
W32(K32, "CreateEventExW") {
    const u32 flags = static_cast<u32>(arg(c, 2));  // CREATE_EVENT_MANUAL_RESET 1, CREATE_EVENT_INITIAL_SET 2
    auto* e = new Event((flags & 1) != 0, (flags & 2) != 0);
    if (arg(c, 1)) log("CreateEventExW: named event '%s' created as unnamed (no cross-process sharing)", w2u(arg(c, 1)).c_str());
    ret(c, new_handle(e));
}
W32(K32, "WaitForSingleObjectEx") { ret(c, wait_one(c, arg(c, 0), static_cast<u32>(arg(c, 1)))); }
W32(K32, "WaitForSingleObject") { ret(c, wait_one(c, arg(c, 0), static_cast<u32>(arg(c, 1)))); }
W32(K32, "Sleep") {
    const u32 ms = static_cast<u32>(arg(c, 0));
    if (ms == 0) sched_yield(); else { timespec ts{static_cast<time_t>(ms / 1000), static_cast<long>(ms % 1000) * 1000000L}; nanosleep(&ts, nullptr); }
    ret_void(c);
}
W32(K32, "SwitchToThread") { sched_yield(); ret(c, 1); }

// ============================================================================ threads
static thread_local Thread* t_self_obj = nullptr;
static thread_local bool t_created_thread = false;
static bool g_in_guest_thread(Ctx*) { return t_created_thread; }
// running threads that have a thread object (created by CreateThread, or the target of a handle to itself),
// by thread id: OpenThread
static std::mutex g_tid_mu;
static std::unordered_map<long, Thread*> g_by_tid;
static void tid_register(Thread* t) { std::lock_guard<std::mutex> l(g_tid_mu); ++t->refs; g_by_tid[t->info->tid] = t; }
static void tid_unregister(Thread* t) {
    std::lock_guard<std::mutex> l(g_tid_mu);
    auto it = g_by_tid.find(t->info->tid);
    if (it != g_by_tid.end() && it->second == t) { g_by_tid.erase(it); close_handle(new_handle(t)); }
}
// ExitThread: like Windows, the thread ends where it is without unwinding guest frames (no __finally, no
// destructors of guest code); the host unwinds out of the translated frames to thread_main with this exception.
static void* thread_main(void* p) {
    auto* t = static_cast<Thread*>(p);
    Ctx* c = thread_ctx();
    t->info = c->thread;
    t_self_obj = t;
    t_created_thread = true;
    tid_register(t);
    {
        std::lock_guard<std::mutex> l(t->m);
        t->started = true;
    }
    t->cvar.notify_all();
    sem_wait(&t->resume);   // CREATE_SUSPENDED or start gate
    c->r[1] = t->param;
    u32 code;
    try {
        run_guest(c, t->start);
        code = static_cast<u32>(c->r[0]);
    } catch (const GuestThreadExit& e) {
        code = e.code;
    }
    fls_thread_exit(c);
    {
        std::lock_guard<std::mutex> l(t->m);
        t->exit_code = code;
        t->done = true;
    }
    t->cvar.notify_all();
    tid_unregister(t);
    close_handle(new_handle(t));
    return nullptr;
}
W32(K32, "CreateThread") {
    const U stack = arg(c, 1), start = arg(c, 2), param = arg(c, 3);
    const u32 flags = static_cast<u32>(arg(c, 4));
    const U ptid = arg(c, 5);
    auto* t = new Thread();
    t->start = start; t->param = param; t->stack = stack;
    t->refs = 2;  // one for the returned handle, one for the running thread
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, 4 * 1024 * 1024);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_t pt;
    if (pthread_create(&pt, &a, thread_main, t) != 0) {
        pthread_attr_destroy(&a);
        delete t;
        set_last_error(c, ERROR_NOT_ENOUGH_MEMORY);
        ret(c, 0);
        return;
    }
    pthread_attr_destroy(&a);
    {
        std::unique_lock<std::mutex> l(t->m);
        t->cvar.wait(l, [&] { return t->started; });
    }
    if (ptid) st32(ptid, static_cast<u32>(t->info->tid));
    if (!(flags & 4)) sem_post(&t->resume);  // CREATE_SUSPENDED
    else t->info->suspend_count = 1;
    ret(c, new_handle(t));
}
W32(K32, "GetExitCodeThread") {
    const U h = arg(c, 0), out = arg(c, 1);
    if (h == PSEUDO_THREAD) { st32(out, 259); ret(c, 1); return; }
    auto* t = static_cast<Thread*>(kobj(h, K_THREAD));
    if (!t) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    std::lock_guard<std::mutex> l(t->m);
    st32(out, t->done ? t->exit_code : 259);  // STILL_ACTIVE
    ret(c, 1);
}
W32(K32, "GetThreadId") {
    const U h = arg(c, 0);
    if (h == PSEUDO_THREAD) { ret(c, static_cast<u32>(c->thread->tid)); return; }
    auto* t = static_cast<Thread*>(kobj(h, K_THREAD));
    if (!t || !t->info) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    ret(c, static_cast<u32>(t->info->tid));
}
static Thread* self_thread_object(Ctx* c) {
    if (t_self_obj) { ++t_self_obj->refs; return t_self_obj; }
    auto* t = new Thread();
    t->info = c->thread;
    t->started = true;
    t->refs = 2;
    t_self_obj = t;
    tid_register(t);
    return t;
}
W32(K32, "OpenThread") {
    const u32 tid = static_cast<u32>(arg(c, 2));
    if (tid == static_cast<u32>(c->thread->tid)) { ret(c, new_handle(self_thread_object(c))); return; }
    {
        std::lock_guard<std::mutex> l(g_tid_mu);
        auto it = g_by_tid.find(static_cast<long>(tid));
        if (it != g_by_tid.end()) { ++it->second->refs; ret(c, new_handle(it->second)); return; }
    }
    // a thread that never ran guest code through CreateThread and never asked for a handle to itself has no
    // thread object here (its exit could not be signaled): reported as Windows does for an unknown id
    log("OpenThread(%u): no thread object for that id", tid);
    set_last_error(c, 87);  // ERROR_INVALID_PARAMETER
    ret(c, 0);
}
W32(K32, "DuplicateHandle") {
    const U src = arg(c, 1), out = arg(c, 3);
    U h = 0;
    if (src == PSEUDO_THREAD) h = new_handle(self_thread_object(c));
    else if (auto* o = kobj(src, K_THREAD)) { ++o->refs; h = src; }
    else if (auto* o2 = kobj(src, K_EVENT)) { ++o2->refs; h = src; }
    else if (auto* o3 = kobj(src, K_FILE)) { ++o3->refs; h = src; }
    if (!h) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    if (out) st64(out, h);
    ret(c, 1);
}
W32(K32, "CloseHandle") { close_handle(arg(c, 0)); ret(c, 1); }
W32(K32, "SetThreadPriority") { ret(c, 1); }
W32(K32, "GetThreadPriority") { ret(c, 0); }

// Thread suspension for the guest garbage collector (Boehm on Win32 uses SuspendThread + GetThreadContext).
static int suspend_signal() { return gc_suspend_signal(); }
static void suspend_handler(int, siginfo_t*, void*) {
    Ctx* c = thread_ctx();
    ThreadInfo* t = c->thread;
    // everything the interrupted host code holds is above this frame: its frames and the signal frame
    // with the interrupted registers
    volatile U here = 0;
    t->host_sp.store(reinterpret_cast<U>(&here));
    t->suspended_ack.store(1);
    while (t->suspend_count.load() > 0) {
        timespec ts{0, 200000};
        nanosleep(&ts, nullptr);
    }
    t->host_sp.store(0);
    t->suspended_ack.store(0);
}
static void install_suspend_handler() {
    static std::once_flag once;
    std::call_once(once, [] {
        struct sigaction sa;
        std::memset(&sa, 0, sizeof sa);
        sa.sa_sigaction = suspend_handler;
        sa.sa_flags = SA_SIGINFO | SA_RESTART;
        sigfillset(&sa.sa_mask);
        sigaction(suspend_signal(), &sa, nullptr);
    });
}
// ---- host stacks as collector roots -------------------------------------------------------------
// GameAssembly's Boehm collector scans each registered thread's guest stack, but libunity runs on the
// separate host stack and keeps managed references there (a fresh array while its elements are created,
// for example); unseen, those objects get collected while still in use. GC_push_roots ends with a tail
// call through GC_push_other_roots: a bridge is chained there that pushes the live part of the host
// stack of every thread the collector suspended, and of the collecting thread, then continues with the
// original hook. The addresses are this build's (GameAssembly of Among Us 3D, Unity 2022.3.62f2); the
// instructions that use them are checked before anything is changed.
static const U kRvaPushOtherRootsUse = 0x40611f;   // mov rax, [rip+0x46c12da]  (GC_push_other_roots)
static const U kRvaPushOtherRoots = 0x4ac7400;
static const U kRvaMarkStackUse = 0x405fb8;         // mov rax, [rip+0x46e2709]; add rax, 0x10; cmp rax, [rip+0x46e26f6]
static const U kRvaMarkStackTop = 0x4ae86c8, kRvaMarkStackLimit = 0x4ae86c0;
static std::mutex g_susp_mu;
static std::vector<ThreadInfo*> g_suspended;
static U g_orig_push_other_roots = 0;
static int g_host_roots_state = 0;  // 0 unchecked, 1 installed, -1 build mismatch
static bool host_stack_bounds(ThreadInfo* t) {
    if (t->host_stack_hi) return true;
    pthread_attr_t a;
    if (pthread_getattr_np(t->pt, &a) != 0) return false;
    void* base = nullptr; std::size_t size = 0;
    const bool ok = pthread_attr_getstack(&a, &base, &size) == 0 && base && size;
    pthread_attr_destroy(&a);
    if (!ok) return false;
    t->host_stack_lo = reinterpret_cast<U>(base);
    t->host_stack_hi = reinterpret_cast<U>(base) + size;
    return true;
}
static void push_range(U lo, U hi) {
    lo = (lo + 7) & ~U(7); hi &= ~U(7);
    if (hi <= lo) return;
    const U top = ld64(g_img + kRvaMarkStackTop) + 16;
    if (top >= ld64(g_img + kRvaMarkStackLimit)) { log("gc host roots: mark stack full, range %#llx-%#llx not pushed", (unsigned long long)lo, (unsigned long long)hi); return; }
    st64(g_img + kRvaMarkStackTop, top);
    st64(top, lo);
    st64(top + 8, hi - lo);  // GC_DS_LENGTH descriptor: byte length, tag bits 00
}
__attribute__((noinline)) static void push_host_roots(Ctx* c) {
    jmp_buf regs;  // callee-saved host registers of the frames below are spilled into this frame
    setjmp(regs);
    const U here = reinterpret_cast<U>(&regs);
    static std::atomic<int> logged{0};
    int pushed = 0;
    if (host_stack_bounds(c->thread) && here > c->thread->host_stack_lo && here < c->thread->host_stack_hi) {
        push_range(here, c->thread->host_stack_hi); ++pushed;
    }
    {
        std::lock_guard<std::mutex> l(g_susp_mu);
        for (ThreadInfo* t : g_suspended) {
            const U sp = t->host_sp.load();
            if (!sp || !t->host_stack_hi || sp <= t->host_stack_lo || sp >= t->host_stack_hi) continue;
            push_range(sp, t->host_stack_hi); ++pushed;
        }
    }
    if (logged.fetch_add(1) < 3) log("gc host roots: pushed %d host stacks", pushed);
    if (g_orig_push_other_roots) call(c, g_orig_push_other_roots);  // continues as the original tail call
    else c->r[4] += 8;
}
static void install_host_roots() {
    if (g_host_roots_state) return;
    static const unsigned char kUse1[] = {0x48, 0x8b, 0x05, 0xda, 0x12, 0x6c, 0x04};
    static const unsigned char kUse2[] = {0x48, 0x8b, 0x05, 0x09, 0x27, 0x6e, 0x04, 0x48, 0x83, 0xc0, 0x10, 0x48, 0x3b, 0x05, 0xf6, 0x26, 0x6e, 0x04};
    if (std::memcmp(reinterpret_cast<const void*>(g_img + kRvaPushOtherRootsUse), kUse1, sizeof kUse1) != 0 ||
        std::memcmp(reinterpret_cast<const void*>(g_img + kRvaMarkStackUse), kUse2, sizeof kUse2) != 0) {
        g_host_roots_state = -1;
        log("gc host roots: GameAssembly does not match the analysed build; host stacks are NOT collector roots");
        return;
    }
    g_orig_push_other_roots = ld64(g_img + kRvaPushOtherRoots);
    register_bridge(reinterpret_cast<U>(&push_host_roots));
    st64(g_img + kRvaPushOtherRoots, reinterpret_cast<U>(&push_host_roots));
    g_host_roots_state = 1;
    log("gc host roots: chained into GC_push_other_roots (previous %#llx)", (unsigned long long)g_orig_push_other_roots);
}
static ThreadInfo* thread_of(Ctx* c, U h) {
    if (h == PSEUDO_THREAD) return c->thread;
    auto* t = static_cast<Thread*>(kobj(h, K_THREAD));
    return t ? t->info : nullptr;
}
W32(K32, "SuspendThread") {
    ThreadInfo* t = thread_of(c, arg(c, 0));
    if (!t) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, ~U(0) & 0xFFFFFFFF); return; }
    install_suspend_handler();
    install_host_roots();
    host_stack_bounds(c->thread);
    host_stack_bounds(t);
    {   // room for every thread before one is stopped: a stopped thread may hold the allocator's lock
        std::lock_guard<std::mutex> l(g_susp_mu);
        if (g_suspended.empty()) g_suspended.reserve(1024);
    }
    const int prev = t->suspend_count.fetch_add(1);
    if (prev == 0 && t != c->thread) {
        if (pthread_kill(t->pt, suspend_signal()) != 0) { t->suspend_count.fetch_sub(1); ret(c, 0xFFFFFFFF); return; }
        timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        while (!t->suspended_ack.load()) sched_yield();
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if (t1.tv_sec - t0.tv_sec > 1) log("SuspendThread: thread took %d s to stop", (int)(t1.tv_sec - t0.tv_sec));
        std::lock_guard<std::mutex> l(g_susp_mu);
        g_suspended.push_back(t);
    }
    ret(c, static_cast<u32>(prev));
}
W32(K32, "ResumeThread") {
    const U h = arg(c, 0);
    ThreadInfo* t = thread_of(c, h);
    if (!t) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0xFFFFFFFF); return; }
    auto* tobj = static_cast<Thread*>(kobj(h, K_THREAD));
    const int prev = t->suspend_count.load();
    if (prev == 1) {
        std::lock_guard<std::mutex> l(g_susp_mu);
        g_suspended.erase(std::remove(g_suspended.begin(), g_suspended.end(), t), g_suspended.end());
    }
    if (prev > 0) t->suspend_count.fetch_sub(1);
    if (prev == 1 && tobj && !tobj->done && !t->suspended_ack.load()) sem_post(&tobj->resume);  // CREATE_SUSPENDED start
    ret(c, static_cast<u32>(prev));
}
// CONTEXT (x64) layout: ContextFlags @0x30, SegCs.. @0x38, EFlags @0x44, Rax @0x78 .. R15 @0xF0, Rip @0xF8, Xmm0 @0x1A0
void fill_context(Ctx* src, U ctx, U rip, U rsp) {
    st32(ctx + 0x30, 0x10001F);  // CONTEXT_AMD64 | FULL | SEGMENTS ...
    st32(ctx + 0x44, 0x202);
    for (int i = 0; i < 16; ++i) st64(ctx + 0x78 + 8 * i, src->r[i]);
    st64(ctx + 0x98, rsp);
    st64(ctx + 0xF8, rip);
    for (int i = 0; i < 16; ++i) { st64(ctx + 0x1A0 + 16 * i, src->x[i].q[0]); st64(ctx + 0x1A8 + 16 * i, src->x[i].q[1]); }
}
W32(K32, "GetThreadContext") {
    ThreadInfo* t = thread_of(c, arg(c, 0));
    if (!t || !t->ctx) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    fill_context(t->ctx, arg(c, 1), t->ctx->last_rva ? g_img + t->ctx->last_rva : 0, t->ctx->r[4]);
    ret(c, 1);
}

// TLS (TlsAlloc indexes are process-wide, values per thread)
static std::mutex g_tls_mutex;
static std::vector<bool> g_tls_used(1088, false);
W32(K32, "TlsAlloc") {
    std::lock_guard<std::mutex> l(g_tls_mutex);
    for (u32 i = 0; i < g_tls_used.size(); ++i)
        if (!g_tls_used[i]) { g_tls_used[i] = true; ret(c, i); return; }
    ret(c, 0xFFFFFFFF);
}
W32(K32, "TlsFree") {
    std::lock_guard<std::mutex> l(g_tls_mutex);
    const u32 i = static_cast<u32>(arg(c, 0));
    if (i < g_tls_used.size()) g_tls_used[i] = false;
    ret(c, 1);
}
W32(K32, "TlsGetValue") {
    const u32 i = static_cast<u32>(arg(c, 0));
    set_last_error(c, 0);
    ret(c, i < 1088 ? c->thread->tls_slots[i] : 0);
}
W32(K32, "TlsSetValue") {
    const u32 i = static_cast<u32>(arg(c, 0));
    if (i >= 1088) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    c->thread->tls_slots[i] = arg(c, 1);
    ret(c, 1);
}

// ============================================================================ time
W32(K32, "QueryPerformanceCounter") {
    timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    st64(arg(c, 0), static_cast<U>(ts.tv_sec) * 1000000000ull + static_cast<U>(ts.tv_nsec));
    ret(c, 1);
}
W32(K32, "QueryPerformanceFrequency") { st64(arg(c, 0), 1000000000ull); ret(c, 1); }
static U filetime_now() {
    timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    return (static_cast<U>(ts.tv_sec) + 11644473600ull) * 10000000ull + static_cast<U>(ts.tv_nsec) / 100;
}
W32(K32, "GetSystemTimeAsFileTime") { st64(arg(c, 0), filetime_now()); ret_void(c); }
W32(K32, "GetSystemTimePreciseAsFileTime") { st64(arg(c, 0), filetime_now()); ret_void(c); }
W32(K32, "GetSystemTimes") {
    // Only aggregate idle/kernel/user times are meaningful; derive from /proc/stat.
    FILE* f = fopen("/proc/stat", "r");
    unsigned long long u = 0, n = 0, s = 0, idle = 0;
    if (f) { if (fscanf(f, "cpu %llu %llu %llu %llu", &u, &n, &s, &idle) != 4) u = n = s = idle = 0; fclose(f); }
    const U tick = 100000;  // 10 ms in 100 ns units (USER_HZ=100)
    if (arg(c, 0)) st64(arg(c, 0), idle * tick);
    if (arg(c, 1)) st64(arg(c, 1), (s + idle) * tick);
    if (arg(c, 2)) st64(arg(c, 2), (u + n) * tick);
    ret(c, 1);
}
W32(K32, "GetTimeZoneInformation") {
    std::memset(reinterpret_cast<void*>(arg(c, 0)), 0, 172);
    tzset();
    st32(arg(c, 0), static_cast<u32>(timezone / 60));
    ret(c, 0);  // TIME_ZONE_ID_UNKNOWN
}
W32(K32, "GetDynamicTimeZoneInformation") {
    std::memset(reinterpret_cast<void*>(arg(c, 0)), 0, 432);
    tzset();
    st32(arg(c, 0), static_cast<u32>(timezone / 60));
    ret(c, 0);
}

// ============================================================================ files
struct File : KObject {
    int fd;
    std::string path;
    bool console;
    explicit File(int f, std::string p, bool con = false) : KObject(K_FILE), fd(f), path(std::move(p)), console(con) {}
    ~File() override { if (fd > 2) close(fd); }
};
static File* g_std[3];
static File* std_file(int i) {
    static std::once_flag once;
    std::call_once(once, [] {
        g_std[0] = new File(0, "<stdin>", true);
        g_std[1] = new File(1, "<stdout>", true);
        g_std[2] = new File(2, "<stderr>", true);
        for (auto* f : g_std) f->refs = 1 << 30;
    });
    return g_std[i];
}
W32(K32, "GetStdHandle") {
    const int32_t n = static_cast<int32_t>(arg(c, 0));
    const int i = n == -10 ? 0 : n == -11 ? 1 : n == -12 ? 2 : -1;
    ret(c, i < 0 ? INVALID_HANDLE : new_handle(std_file(i)));
}
W32(K32, "SetStdHandle") { ret(c, 1); }
W32(K32, "GetFileType") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    if (!f) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    if (f->console) { ret(c, 2); return; }  // FILE_TYPE_CHAR
    struct stat sb;
    if (fstat(f->fd, &sb) == 0 && S_ISFIFO(sb.st_mode)) { ret(c, 3); return; }
    ret(c, 1);  // FILE_TYPE_DISK
}
W32(K32, "GetConsoleMode") { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); }  // not a console
W32(K32, "GetConsoleOutputCP") { ret(c, 65001); }
W32(K32, "WriteConsoleW") {
    log("console: %s", w2u(arg(c, 1), static_cast<long>(static_cast<u32>(arg(c, 2)))).c_str());
    if (arg(c, 3)) st32(arg(c, 3), static_cast<u32>(arg(c, 2)));
    ret(c, 1);
}
W32(K32, "ReadConsoleW") { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); }
// Win32 path in UTF-8 (CreateFileA & co.) -> host path, as host_path does for UTF-16
static std::string host_path_a(U apath) {
    std::string p = a2u(apath);
    if (p.rfind("\\\\?\\", 0) == 0) p = p.substr(4);
    for (auto& ch : p) if (ch == '\\') ch = '/';
    if (p.size() >= 2 && (p[0] == 'Z' || p[0] == 'z') && p[1] == ':') p = p.size() == 2 ? "/" : p.substr(2);
    return p;
}
static void create_file(Ctx* c, const std::string& path) {
    const u32 access = static_cast<u32>(arg(c, 1)), disp = static_cast<u32>(arg(c, 4)), attrs = static_cast<u32>(arg(c, 5));
    int flags = O_CLOEXEC;
    const bool rd = access & (0x80000000u | 0x10000000u | 0x1u), wr = access & (0x40000000u | 0x10000000u | 0x2u | 0x4u);
    flags |= (rd && wr) ? O_RDWR : wr ? O_WRONLY : O_RDONLY;
    switch (disp) {
    case 1: flags |= O_CREAT | O_EXCL; break;          // CREATE_NEW
    case 2: flags |= O_CREAT | O_TRUNC; break;         // CREATE_ALWAYS
    case 3: break;                                     // OPEN_EXISTING
    case 4: flags |= O_CREAT; break;                   // OPEN_ALWAYS
    case 5: flags |= O_TRUNC; break;                   // TRUNCATE_EXISTING
    default: break;
    }
    struct stat sb;
    const bool existed = stat(path.c_str(), &sb) == 0;
    if (existed && S_ISDIR(sb.st_mode)) {
        if (attrs & 0x02000000) flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;  // FILE_FLAG_BACKUP_SEMANTICS
    }
    const int fd = open(path.c_str(), flags, 0644);
    if (fd < 0) {
        const int e = errno;
        set_last_error(c, errno_to_win32(e));
        log("CreateFileW(%s) failed: %s", path.c_str(), strerror(e));
        ret(c, INVALID_HANDLE);
        return;
    }
    if ((disp == 2 || disp == 4) && existed) set_last_error(c, ERROR_ALREADY_EXISTS); else set_last_error(c, 0);
    ret(c, new_handle(new File(fd, path)));
}
W32(K32, "CreateFileW") { create_file(c, host_path(arg(c, 0))); }
W32(K32, "CreateFileA") { create_file(c, host_path_a(arg(c, 0))); }
W32(K32, "ReadFile") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    const U buf = arg(c, 1), n = static_cast<u32>(arg(c, 2)), pread_n = arg(c, 3), ov = arg(c, 4);
    if (!f) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    ssize_t r;
    if (ov) r = pread(f->fd, reinterpret_cast<void*>(buf), n, static_cast<off_t>(ld32(ov + 16) | (U(ld32(ov + 20)) << 32)));
    else r = read(f->fd, reinterpret_cast<void*>(buf), n);
    if (r < 0) { set_last_error(c, errno_to_win32(errno)); if (pread_n) st32(pread_n, 0); ret(c, 0); return; }
    if (pread_n) st32(pread_n, static_cast<u32>(r));
    if (ov) { st64(ov, 0); st64(ov + 8, static_cast<U>(r)); }
    ret(c, 1);
}
W32(K32, "WriteFile") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    const U buf = arg(c, 1), n = static_cast<u32>(arg(c, 2)), pw = arg(c, 3), ov = arg(c, 4);
    if (!f) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    if (f->console) {
        log("%s: %.*s", f->path.c_str(), static_cast<int>(n), reinterpret_cast<const char*>(buf));
        if (pw) st32(pw, static_cast<u32>(n));
        ret(c, 1);
        return;
    }
    ssize_t r = ov ? pwrite(f->fd, reinterpret_cast<const void*>(buf), n, static_cast<off_t>(ld32(ov + 16) | (U(ld32(ov + 20)) << 32)))
                   : write(f->fd, reinterpret_cast<const void*>(buf), n);
    if (r < 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    if (pw) st32(pw, static_cast<u32>(r));
    ret(c, 1);
}
W32(K32, "SetFilePointerEx") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    if (!f) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    const off_t r = lseek(f->fd, static_cast<off_t>(static_cast<i64>(arg(c, 1))), static_cast<int>(arg(c, 3)));
    if (r < 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    if (arg(c, 2)) st64(arg(c, 2), static_cast<U>(r));
    ret(c, 1);
}
W32(K32, "SetFilePointer") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    if (!f) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0xFFFFFFFF); return; }
    i64 dist = static_cast<i32>(arg(c, 1));
    if (arg(c, 2)) dist = static_cast<i64>((static_cast<U>(static_cast<u32>(ld32(arg(c, 2)))) << 32) | static_cast<u32>(arg(c, 1)));
    const off_t r = lseek(f->fd, static_cast<off_t>(dist), static_cast<int>(arg(c, 3)));
    if (r < 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0xFFFFFFFF); return; }
    if (arg(c, 2)) st32(arg(c, 2), static_cast<u32>(static_cast<U>(r) >> 32));
    set_last_error(c, 0);
    ret(c, static_cast<u32>(r));
}
W32(K32, "GetFileSize") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    struct stat sb;
    if (!f || fstat(f->fd, &sb) != 0) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0xFFFFFFFFu); return; }
    const U size = static_cast<U>(sb.st_size);
    if (arg(c, 1)) st32(arg(c, 1), static_cast<u32>(size >> 32));
    set_last_error(c, 0);
    ret(c, static_cast<u32>(size));
}
static U to_filetime(const timespec& ts) {
    return (static_cast<U>(ts.tv_sec) + 11644473600ull) * 10000000ull + static_cast<U>(ts.tv_nsec) / 100;
}
static timespec from_filetime(U ft) {
    const U t = ft - 116444736000000000ull;
    timespec ts{static_cast<time_t>(t / 10000000ull), static_cast<long>((t % 10000000ull) * 100)};
    return ts;
}
W32(K32, "GetFileInformationByHandle") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    const U out = arg(c, 1);
    struct stat sb;
    if (!f || fstat(f->fd, &sb) != 0) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    std::memset(reinterpret_cast<void*>(out), 0, 52);
    u32 attrs = S_ISDIR(sb.st_mode) ? 0x10 : 0x80;               // FILE_ATTRIBUTE_DIRECTORY / NORMAL
    if (!(sb.st_mode & S_IWUSR)) attrs = (attrs & ~0x80u) | 0x1;  // READONLY
    st32(out, attrs);
    st64(out + 4, to_filetime(sb.st_ctim)); st64(out + 12, to_filetime(sb.st_atim)); st64(out + 20, to_filetime(sb.st_mtim));
    st32(out + 28, static_cast<u32>(sb.st_dev));
    st32(out + 32, static_cast<u32>(static_cast<U>(sb.st_size) >> 32)); st32(out + 36, static_cast<u32>(sb.st_size));
    st32(out + 40, static_cast<u32>(sb.st_nlink));
    st32(out + 44, static_cast<u32>(static_cast<U>(sb.st_ino) >> 32)); st32(out + 48, static_cast<u32>(sb.st_ino));
    ret(c, 1);
}
W32(K32, "SetFileTime") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    if (!f) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    timespec t[2] = {{0, UTIME_OMIT}, {0, UTIME_OMIT}};  // creation time has no POSIX counterpart
    if (arg(c, 2)) t[0] = from_filetime(ld64(arg(c, 2)));
    if (arg(c, 3)) t[1] = from_filetime(ld64(arg(c, 3)));
    if (futimens(f->fd, t) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    ret(c, 1);
}
W32(K32, "GetFinalPathNameByHandleW") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    if (!f) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    const u32 flags = static_cast<u32>(arg(c, 3));
    std::string p = f->path;
    char real[4096];
    if (realpath(p.c_str(), real)) p = real;
    for (auto& ch : p) if (ch == '/') ch = '\\';
    if ((flags & 0xF) == 0) p = "\\\\?\\Z:" + p;   // VOLUME_NAME_DOS (the Android filesystem is drive Z:)
    else if (flags & 0x4) { /* VOLUME_NAME_NONE: path without volume */ }
    else { set_last_error(c, ERROR_NOT_SUPPORTED); ret(c, 0); return; }
    bool fits;
    const U n = put_w(arg(c, 1), static_cast<u32>(arg(c, 2)), u2w(p), fits);
    ret(c, n);
}
W32(K32, "SetHandleInformation") {
    // HANDLE_FLAG_INHERIT / PROTECT_FROM_CLOSE: no child processes are created on Android, so inheritance has
    // no observable effect; the handle must still be valid.
    const U h = arg(c, 0);
    if (!(kobj(h, K_FILE) || kobj(h, K_EVENT) || kobj(h, K_THREAD) || kobj(h, K_MAPPING) || kobj(h, K_SEMAPHORE) || kobj(h, K_MUTEX))) {
        set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return;
    }
    ret(c, 1);
}
W32(K32, "SetFileAttributesW") {
    const std::string p = host_path(arg(c, 0));
    const u32 attrs = static_cast<u32>(arg(c, 1));
    struct stat sb;
    if (stat(p.c_str(), &sb) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    const mode_t m = (attrs & 0x1) ? (sb.st_mode & ~mode_t(0222)) : (sb.st_mode | S_IWUSR);
    if (chmod(p.c_str(), m & 07777) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    ret(c, 1);
}
W32(K32, "GetDiskFreeSpaceExW") {
    const std::string p = arg(c, 0) ? host_path(arg(c, 0)) : std::string(".");
    struct statvfs v;
    if (statvfs(p.c_str(), &v) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    if (arg(c, 1)) st64(arg(c, 1), static_cast<U>(v.f_bavail) * v.f_frsize);
    if (arg(c, 2)) st64(arg(c, 2), static_cast<U>(v.f_blocks) * v.f_frsize);
    if (arg(c, 3)) st64(arg(c, 3), static_cast<U>(v.f_bfree) * v.f_frsize);
    ret(c, 1);
}
W32(K32, "GetFileSizeEx") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    struct stat sb;
    if (!f || fstat(f->fd, &sb) != 0) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    st64(arg(c, 1), static_cast<U>(sb.st_size));
    ret(c, 1);
}
W32(K32, "FlushFileBuffers") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    if (f && !f->console) fsync(f->fd);
    ret(c, f ? 1 : 0);
}
W32(K32, "SetEndOfFile") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    if (!f) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    const off_t pos = lseek(f->fd, 0, SEEK_CUR);
    ret(c, ftruncate(f->fd, pos) == 0 ? 1 : 0);
}
static U unix_to_filetime(const timespec& t) { return (static_cast<U>(t.tv_sec) + 11644473600ull) * 10000000ull + static_cast<U>(t.tv_nsec) / 100; }
static u32 attrs_of(const struct stat& sb, const std::string& path) {
    u32 a = S_ISDIR(sb.st_mode) ? 0x10 : 0x80;  // DIRECTORY : NORMAL
    if (!(sb.st_mode & S_IWUSR)) a |= 1;
    const std::size_t slash = path.rfind('/');
    if (path.size() > slash + 1 && path[slash + 1] == '.') a |= 2;
    if (a & ~0x80u) a &= ~0x80u;
    return a;
}
W32(K32, "GetFileAttributesExW") {
    const std::string path = host_path(arg(c, 0));
    const U out = arg(c, 2);
    struct stat sb;
    if (stat(path.c_str(), &sb) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    st32(out, attrs_of(sb, path));
    st64(out + 4, unix_to_filetime(sb.st_ctim));
    st64(out + 12, unix_to_filetime(sb.st_atim));
    st64(out + 20, unix_to_filetime(sb.st_mtim));
    st32(out + 28, static_cast<u32>(static_cast<U>(sb.st_size) >> 32));
    st32(out + 32, static_cast<u32>(sb.st_size));
    ret(c, 1);
}
W32(K32, "GetFileAttributesW") {
    const std::string path = host_path(arg(c, 0));
    struct stat sb;
    if (stat(path.c_str(), &sb) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0xFFFFFFFF); return; }
    ret(c, attrs_of(sb, path));
}
W32(K32, "GetFileInformationByHandleEx") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    const u32 cls = static_cast<u32>(arg(c, 1));
    const U out = arg(c, 2);
    struct stat sb;
    if (!f || fstat(f->fd, &sb) != 0) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    if (cls == 0) {  // FileBasicInfo
        st64(out, unix_to_filetime(sb.st_ctim)); st64(out + 8, unix_to_filetime(sb.st_atim));
        st64(out + 16, unix_to_filetime(sb.st_mtim)); st64(out + 24, unix_to_filetime(sb.st_ctim));
        st32(out + 32, attrs_of(sb, f->path));
        ret(c, 1);
        return;
    }
    if (cls == 1) {  // FileStandardInfo
        st64(out, static_cast<U>(sb.st_blocks) * 512); st64(out + 8, static_cast<U>(sb.st_size));
        st32(out + 16, static_cast<u32>(sb.st_nlink)); st8(out + 20, 0); st8(out + 21, S_ISDIR(sb.st_mode) ? 1 : 0);
        ret(c, 1);
        return;
    }
    log("GetFileInformationByHandleEx class %u not supported", cls);
    set_last_error(c, ERROR_NOT_SUPPORTED);
    ret(c, 0);
}
struct Mapping : KObject {
    int fd; U size; bool writable;
    Mapping(int f, U s, bool w) : KObject(K_MAPPING), fd(f), size(s), writable(w) {}
    ~Mapping() override { if (fd >= 0) close(fd); }
};
W32(K32, "CreateFileMappingW") {
    auto* f = static_cast<File*>(kobj(arg(c, 0), K_FILE));
    const u32 protect = static_cast<u32>(arg(c, 2));
    const U size = (static_cast<U>(static_cast<u32>(arg(c, 3))) << 32) | static_cast<u32>(arg(c, 4));
    if (!f) { log("CreateFileMappingW without a file (pagefile-backed) is not supported"); set_last_error(c, ERROR_NOT_SUPPORTED); ret(c, 0); return; }
    struct stat sb;
    fstat(f->fd, &sb);
    ret(c, new_handle(new Mapping(dup(f->fd), size ? size : static_cast<U>(sb.st_size), (protect & 0x04) != 0)));
}
W32(K32, "MapViewOfFile") {
    auto* m = static_cast<Mapping*>(kobj(arg(c, 0), K_MAPPING));
    const u32 access = static_cast<u32>(arg(c, 1));
    const U off = (static_cast<U>(static_cast<u32>(arg(c, 2))) << 32) | static_cast<u32>(arg(c, 3));
    U n = arg(c, 4);
    if (!m) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    if (!n) n = m->size - off;
    const bool w = (access & 0x2) && m->writable;
    void* p = mmap(nullptr, n, PROT_READ | (w ? PROT_WRITE : 0) | ((access & 0x1) && !w ? PROT_WRITE : 0),
                   (access & 0x1) && !w ? MAP_PRIVATE : (w ? MAP_SHARED : MAP_PRIVATE), m->fd, static_cast<off_t>(off));
    if (p == MAP_FAILED) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    GcSafeLock l(g_vm_mutex);
    regions()[reinterpret_cast<U>(p)] = Region{reinterpret_cast<U>(p), n, 0x02, 0x1000};
    ret(c, reinterpret_cast<U>(p));
}
W32(K32, "UnmapViewOfFile") {
    const U p = arg(c, 0);
    GcSafeLock l(g_vm_mutex);
    auto it = regions().find(p);
    if (it == regions().end()) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    munmap(reinterpret_cast<void*>(p), it->second.size);
    regions().erase(it);
    ret(c, 1);
}
struct Find : KObject {
    DIR* d; std::string dir, pattern;
    Find(DIR* dd, std::string di, std::string pa) : KObject(K_FIND), d(dd), dir(std::move(di)), pattern(std::move(pa)) {}
    ~Find() override { if (d) closedir(d); }
};
static bool find_next(Find* f, U out) {
    while (dirent* e = readdir(f->d)) {
        if (fnmatch(f->pattern.c_str(), e->d_name, FNM_CASEFOLD) != 0) continue;
        const std::string full = f->dir + "/" + e->d_name;
        struct stat sb;
        if (stat(full.c_str(), &sb) != 0) std::memset(&sb, 0, sizeof sb);
        std::memset(reinterpret_cast<void*>(out), 0, 592);
        st32(out, attrs_of(sb, full));
        st64(out + 4, unix_to_filetime(sb.st_ctim)); st64(out + 12, unix_to_filetime(sb.st_atim));
        st64(out + 20, unix_to_filetime(sb.st_mtim));
        st32(out + 28, static_cast<u32>(static_cast<U>(sb.st_size) >> 32)); st32(out + 32, static_cast<u32>(sb.st_size));
        std::u16string name = u2w(e->d_name);
        if (name.size() > 259) name.resize(259);
        for (std::size_t i = 0; i < name.size(); ++i) st16(out + 44 + 2 * i, name[i]);
        return true;
    }
    return false;
}
static void find_first(Ctx* c, const std::string& path, U out) {
    std::string p = path;
    const std::size_t slash = p.rfind('/');
    std::string dir = slash == std::string::npos ? "." : p.substr(0, slash);
    std::string pat = slash == std::string::npos ? p : p.substr(slash + 1);
    if (pat == "*.*") pat = "*";
    DIR* d = opendir(dir.empty() ? "/" : dir.c_str());
    if (!d) { set_last_error(c, errno_to_win32(errno)); ret(c, INVALID_HANDLE); return; }
    auto* f = new Find(d, dir, pat);
    if (!find_next(f, out)) { delete f; set_last_error(c, ERROR_FILE_NOT_FOUND); ret(c, INVALID_HANDLE); return; }
    ret(c, new_handle(f));
}
W32(K32, "FindFirstFileExW") { find_first(c, host_path(arg(c, 0)), arg(c, 2)); }
W32(K32, "FindFirstFileW") { find_first(c, host_path(arg(c, 0)), arg(c, 1)); }
W32(K32, "FindNextFileW") {
    auto* f = static_cast<Find*>(kobj(arg(c, 0), K_FIND));
    if (!f) { set_last_error(c, ERROR_INVALID_HANDLE); ret(c, 0); return; }
    if (!find_next(f, arg(c, 1))) { set_last_error(c, ERROR_NO_MORE_FILES); ret(c, 0); return; }
    ret(c, 1);
}
W32(K32, "FindClose") { close_handle(arg(c, 0)); ret(c, 1); }
W32(K32, "CreateDirectoryW") {
    const std::string p = host_path(arg(c, 0));
    if (mkdir(p.c_str(), 0755) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    ret(c, 1);
}
W32(K32, "RemoveDirectoryW") {
    if (rmdir(host_path(arg(c, 0)).c_str()) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    ret(c, 1);
}
W32(K32, "DeleteFileW") {
    if (unlink(host_path(arg(c, 0)).c_str()) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    ret(c, 1);
}
W32(K32, "MoveFileExW") {
    if (rename(host_path(arg(c, 0)).c_str(), host_path(arg(c, 1)).c_str()) != 0) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    ret(c, 1);
}
W32(K32, "GetCurrentDirectoryW") {
    char buf[4096];
    if (!getcwd(buf, sizeof buf)) { set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
    // A Windows current directory always starts with a drive ("X:\"); the guest's corlib relies on it (Mono's
    // Path.InsecureGetFullPath reads current[1] to root "\path" and "/path" on the current drive). The Android
    // filesystem is drive Z: (Wine convention); host_path maps "Z:\x" back to "/x".
    std::string w = std::string("Z:") + buf;
    for (auto& ch : w) if (ch == '/') ch = '\\';
    bool fits;
    U n = put_w(arg(c, 1), static_cast<u32>(arg(c, 0)), u2w(w), fits);
    ret(c, n);
}
W32(K32, "GetFullPathNameW") {
    const std::string in = w2u(arg(c, 0));
    std::string p = host_path(arg(c, 0));
    const bool relative = p.empty() || p[0] != '/';
    if (relative) { char buf[4096]; if (getcwd(buf, sizeof buf)) p = std::string(buf) + "/" + p; }
    // Drive-qualified or relative input yields a drive-qualified result (the current directory is on Z:, see
    // GetCurrentDirectoryW); a host-absolute input stays as given.
    if (relative || (in.size() >= 2 && in[1] == ':')) {
        p = "Z:" + p;
        for (auto& ch : p) if (ch == '/') ch = '\\';
    }
    bool fits;
    U n = put_w(arg(c, 2), static_cast<u32>(arg(c, 1)), u2w(p), fits);
    if (fits && arg(c, 3)) {
        const std::size_t slash = p.find_last_of("/\\");
        st64(arg(c, 3), arg(c, 2) + 2 * (slash + 1));
    }
    ret(c, n);
}
W32(K32, "GetTempPathW") {
    const char* t = getenv("TMPDIR");
    std::string p = std::string(t ? t : "/data/local/tmp") + "/";
    bool fits;
    ret(c, put_w(arg(c, 1), static_cast<u32>(arg(c, 0)), u2w(p), fits));
}
W32(K32, "GetLongPathNameW") {
    bool fits;
    ret(c, put_w(arg(c, 1), static_cast<u32>(arg(c, 2)), u2w(w2u(arg(c, 0))), fits));
}

// ============================================================================ code pages and locale
static bool utf8_cp(u32 cp) { return cp == 0 || cp == 1 || cp == 3 || cp == 65001; }  // CP_ACP/OEMCP/THREAD_ACP mapped to UTF-8
W32(K32, "GetACP") { ret(c, 65001); }
W32(K32, "GetOEMCP") { ret(c, 65001); }
W32(K32, "IsValidCodePage") { const u32 cp = static_cast<u32>(arg(c, 0)); ret(c, (cp == 65001 || cp == 20127 || cp == 1252 || cp == 28591) ? 1 : 0); }
W32(K32, "GetCPInfo") {
    const u32 cp = static_cast<u32>(arg(c, 0));
    const U out = arg(c, 1);
    std::memset(reinterpret_cast<void*>(out), 0, 20);
    st32(out, (utf8_cp(cp)) ? 4 : 1);
    st8(out + 4, '?');
    ret(c, 1);
}
W32(K32, "MultiByteToWideChar") {
    const u32 cp = static_cast<u32>(arg(c, 0));
    const U src = arg(c, 2), dst = arg(c, 4);
    const i32 n = static_cast<i32>(arg(c, 3)), cap = static_cast<i32>(arg(c, 5));
    std::string s = n < 0 ? std::string(reinterpret_cast<const char*>(src)) + std::string(1, '\0')
                          : std::string(reinterpret_cast<const char*>(src), static_cast<std::size_t>(n));
    std::u16string w;
    if (utf8_cp(cp)) w = u2w(s);
    else for (unsigned char ch : s) w += static_cast<char16_t>(ch);  // 1252/28591/20127: Latin-1 subset
    if (cap == 0) { ret(c, w.size()); return; }
    if (static_cast<i32>(w.size()) > cap) { set_last_error(c, ERROR_INSUFFICIENT_BUFFER); ret(c, 0); return; }
    for (std::size_t i = 0; i < w.size(); ++i) st16(dst + 2 * i, w[i]);
    ret(c, w.size());
}
W32(K32, "WideCharToMultiByte") {
    const u32 cp = static_cast<u32>(arg(c, 0));
    const U src = arg(c, 2), dst = arg(c, 4), used_default = arg(c, 7);
    const i32 n = static_cast<i32>(arg(c, 3)), cap = static_cast<i32>(arg(c, 5));
    const long len = n < 0 ? static_cast<long>(wcslen16(src)) + 1 : n;
    std::string s;
    bool lossy = false;
    if (utf8_cp(cp)) s = w2u(src, len);
    else for (long i = 0; i < len; ++i) { u16 ch = ld16(src + 2 * i); if (ch > 255) { lossy = true; ch = '?'; } s += static_cast<char>(ch); }
    if (used_default) st32(used_default, lossy ? 1 : 0);
    if (cap == 0) { ret(c, s.size()); return; }
    if (static_cast<i32>(s.size()) > cap) { set_last_error(c, ERROR_INSUFFICIENT_BUFFER); ret(c, 0); return; }
    std::memcpy(reinterpret_cast<void*>(dst), s.data(), s.size());
    ret(c, s.size());
}
W32(K32, "GetUserDefaultLCID") { ret(c, 0x409); }
W32(K32, "GetThreadLocale") { ret(c, 0x409); }
W32(K32, "IsValidLocale") { ret(c, static_cast<u32>(arg(c, 0)) == 0x409 ? 1 : 0); }
W32(K32, "EnumSystemLocalesW") {
    static const char16_t loc[] = u"00000409";
    call_guest(c, arg(c, 0), {reinterpret_cast<U>(loc)});
    ret(c, 1);
}
static void get_locale_info(Ctx* c) {
    const u32 type = static_cast<u32>(arg(c, 1)) & 0x0FFFFFFF;
    const U buf = arg(c, 2), cap = static_cast<u32>(arg(c, 3));
    std::u16string v;
    switch (type) {
    case 0x01: v = u"0409"; break;                 // LOCALE_ILANGUAGE
    case 0x02: v = u"English (United States)"; break;
    case 0x03: v = u"ENU"; break;                  // LOCALE_SABBREVLANGNAME
    case 0x59: v = u"en"; break;                   // LOCALE_SISO639LANGNAME
    case 0x5A: v = u"US"; break;                   // LOCALE_SISO3166CTRYNAME
    case 0x5C: v = u"en-US"; break;                // LOCALE_SNAME
    case 0x0B: v = u"1252"; break;                 // LOCALE_IDEFAULTANSICODEPAGE
    case 0x1004: v = u"1252"; break;
    case 0x0E: v = u"."; break;                    // LOCALE_SDECIMAL
    case 0x0F: v = u","; break;                    // LOCALE_STHOUSAND
    case 0x14: v = u"$"; break;
    case 0x1001: v = u"English"; break;            // LOCALE_SENGLISHLANGUAGENAME
    case 0x1002: v = u"United States"; break;      // LOCALE_SENGLISHCOUNTRYNAME
    default: {
        // en-US calendar data (LOCALE_SDAYNAME1..7 = Monday..Sunday, SABBREVDAYNAME*, SMONTHNAME1..12, SABBREVMONTHNAME*)
        static const char16_t* days[7] = {u"Monday", u"Tuesday", u"Wednesday", u"Thursday", u"Friday", u"Saturday", u"Sunday"};
        static const char16_t* months[12] = {u"January", u"February", u"March", u"April", u"May", u"June", u"July",
                                            u"August", u"September", u"October", u"November", u"December"};
        if (type >= 0x2A && type <= 0x30) { v = days[type - 0x2A]; break; }
        if (type >= 0x31 && type <= 0x37) { v = std::u16string(days[type - 0x31]).substr(0, 3); break; }
        if (type >= 0x38 && type <= 0x43) { v = months[type - 0x38]; break; }
        if (type >= 0x44 && type <= 0x4F) { v = std::u16string(months[type - 0x44]).substr(0, 3); break; }
        switch (type) {
        case 0x1D: v = u"/"; goto have;                       // LOCALE_SDATE
        case 0x1E: v = u":"; goto have;                       // LOCALE_STIME
        case 0x1F: v = u"M/d/yyyy"; goto have;                // LOCALE_SSHORTDATE
        case 0x20: v = u"dddd, MMMM d, yyyy"; goto have;      // LOCALE_SLONGDATE
        case 0x28: v = u"AM"; goto have;                      // LOCALE_S1159
        case 0x29: v = u"PM"; goto have;                      // LOCALE_S2359
        case 0x1003: v = u"h:mm:ss tt"; goto have;            // LOCALE_STIMEFORMAT
        case 0x1009: v = u"1"; goto have;                     // LOCALE_ICALENDARTYPE (Gregorian)
        case 0x100C: v = u"6"; goto have;                     // LOCALE_IFIRSTDAYOFWEEK (Sunday)
        default: break;
        }
        log("GetLocaleInfoW: LCTYPE %#x not provided", type);
        set_last_error(c, ERROR_INVALID_PARAMETER);
        ret(c, 0);
        return;
    }
    }
have:
    if (static_cast<u32>(arg(c, 1)) & 0x20000000) {  // LOCALE_RETURN_NUMBER
        u32 num = 0; for (char16_t ch : v) num = num * 10 + (ch - u'0');
        if (cap >= 2) st32(buf, num);
        ret(c, 2);
        return;
    }
    if (!cap) { ret(c, v.size() + 1); return; }
    bool fits;
    U n = put_w(buf, cap, v, fits);
    if (!fits) { set_last_error(c, ERROR_INSUFFICIENT_BUFFER); ret(c, 0); return; }
    ret(c, n + 1);
}
W32(K32, "GetLocaleInfoW") { get_locale_info(c); }
// The locale data of this layer is en-US (IsValidLocale/EnumSystemLocalesW): a locale name selects it when it is
// the user default (NULL), "en-US" or the invariant locale ("").
static bool en_us_name(U name) {
    if (!name) return true;
    const std::string n = w2u(name);
    return n.empty() || n == "en-US" || n == "!x-sys-default-locale";
}
W32(K32, "GetLocaleInfoEx") {
    if (!en_us_name(arg(c, 0))) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    get_locale_info(c);
}
static char16_t fold(char16_t ch, bool upper) {
    if (upper) { if (ch >= u'a' && ch <= u'z') return ch - 32; if (ch >= 0xE0 && ch <= 0xFE && ch != 0xF7) return ch - 32; }
    else { if (ch >= u'A' && ch <= u'Z') return ch + 32; if (ch >= 0xC0 && ch <= 0xDE && ch != 0xD7) return ch + 32; }
    return ch;
}
static void lcmap(Ctx* c, U flags, U src, i32 n, U dst, i32 cap) {
    const long len = n < 0 ? static_cast<long>(wcslen16(src)) + 1 : n;
    if (flags & ~U(0x300)) {
        if (!(flags & 0x300)) { log("LCMapStringW flags %#llx not supported", (unsigned long long)flags); set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    }
    if (!cap) { ret(c, len); return; }
    if (cap < len) { set_last_error(c, ERROR_INSUFFICIENT_BUFFER); ret(c, 0); return; }
    const bool upper = flags & 0x200;
    for (long i = 0; i < len; ++i) st16(dst + 2 * i, fold(ld16(src + 2 * i), upper));
    ret(c, len);
}
W32(K32, "LCMapStringW") { lcmap(c, arg(c, 1), arg(c, 2), static_cast<i32>(arg(c, 3)), arg(c, 4), static_cast<i32>(arg(c, 5))); }
W32(K32, "LCMapStringEx") { lcmap(c, arg(c, 1), arg(c, 2), static_cast<i32>(arg(c, 3)), arg(c, 4), static_cast<i32>(arg(c, 5))); }
static void compare_string(Ctx* c) {
    const u32 flags = static_cast<u32>(arg(c, 1));
    const U a = arg(c, 2), b = arg(c, 4);
    const i32 na = static_cast<i32>(arg(c, 3)), nb = static_cast<i32>(arg(c, 5));
    const long la = na < 0 ? static_cast<long>(wcslen16(a)) : na, lb = nb < 0 ? static_cast<long>(wcslen16(b)) : nb;
    const bool icase = flags & 0x1;
    for (long i = 0; i < la && i < lb; ++i) {
        char16_t x = ld16(a + 2 * i), y = ld16(b + 2 * i);
        if (icase) { x = fold(x, false); y = fold(y, false); }
        if (x != y) { ret(c, x < y ? 1 : 3); return; }
    }
    ret(c, la == lb ? 2 : (la < lb ? 1 : 3));
}
W32(K32, "CompareStringW") { compare_string(c); }
W32(K32, "CompareStringEx") {
    if (!en_us_name(arg(c, 0))) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }
    compare_string(c);
}
W32(K32, "GetStringTypeW") {
    const u32 type = static_cast<u32>(arg(c, 0));
    const U src = arg(c, 1), out = arg(c, 3);
    const i32 n = static_cast<i32>(arg(c, 2));
    const long len = n < 0 ? static_cast<long>(wcslen16(src)) + 1 : n;
    if (type != 1) { set_last_error(c, ERROR_INVALID_PARAMETER); ret(c, 0); return; }  // CT_CTYPE1 only
    for (long i = 0; i < len; ++i) {
        const char16_t ch = ld16(src + 2 * i);
        u16 t = 0;
        if (ch < 128) {
            if (isupper(ch)) t |= 0x1; if (islower(ch)) t |= 0x2; if (isdigit(ch)) t |= 0x4; if (isspace(ch)) t |= 0x8;
            if (ispunct(ch)) t |= 0x10; if (iscntrl(ch)) t |= 0x20; if (ch == ' ' || ch == '\t') t |= 0x40;
            if (isxdigit(ch)) t |= 0x80; if (isalpha(ch)) t |= 0x100;
        } else if (ch >= 0xC0) t = 0x100 | (fold(ch, true) == ch ? 0x1 : 0x2);
        st16(out + 2 * i, t);
    }
    ret(c, 1);
}

} // namespace urm
