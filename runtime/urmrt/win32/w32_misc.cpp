// Bridges for baselib.dll, ole32, oleaut32 (BSTR), user32, advapi32, dbghelp.
// Only APIs with a real Android implementation are registered; everything else
// stays unregistered and stops loudly through urm::missing_import.
#include "w32.hpp"
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>
#include <ctime>
#include <pwd.h>
#include <sched.h>
#include <semaphore.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace urm {

bool can_open_plugin(const char* dll);
bool has_plugin_symbol(const char* dll, const char* name);

// ============================================================================ baselib.dll (il2cpp_baselib)
static constexpr const char* BL = "baselib.dll";
#define BLN(x) "?Baselib_" x
// Handles are passed/returned by value as one pointer-sized struct (RCX / RAX).

// ---- Baselib_DynamicLibrary (contract: il2cpp/external/baselib/Include/C/Baselib_DynamicLibrary.h) --------
// Baselib_ErrorState: SourceLocation{file,function,line} @0, nativeErrorCode @0x18, extraInformation @0x20,
// code @0x28 (u32), nativeErrorCodeType @0x2C, extraInformationType @0x2D. RaiseError keeps the first error.
static constexpr u32 BL_InvalidArgument = 0x01000003, BL_FailedToOpenDynamicLibrary = 0x06000000,
                     BL_FunctionNotFound = 0x06000001;
static constexpr U BL_HandleInvalid = static_cast<U>(-100);
static void bl_raise(U es, u32 code) {
    if (!es || ld32(es + 0x28) != 0) return;
    std::memset(reinterpret_cast<void*>(es), 0, 0x28);
    st32(es + 0x28, code);
    st8(es + 0x2C, 0);
    st8(es + 0x2D, 0);
}
// Loaded "libraries" are the Windows DLLs whose exports this runtime bridges (kernel32, ws2_32, ...):
// P/Invoke into them reaches the same bridges as the IAT. Native plugin DLLs have no Android build in this
// package and fail with FailedToOpenDynamicLibrary (il2cpp then raises DllNotFoundException, as on Windows).
static std::mutex g_bl_mu;
static std::vector<std::string> g_bl_dlls;
static constexpr U BL_HandleBase = 0x4B400000;
static std::string bl_dll_name(std::string n) {
    for (auto& ch : n) ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
    const auto slash = n.find_last_of("/\\");
    if (slash != std::string::npos) n = n.substr(slash + 1);
    if (n == "libnanosockets.so") return "nanosockets.dll";
    if (n == "libopus.so") return "opus.dll";
    if (n == "libfvad.so") return "fvad.dll";
    if (n.find('.') == std::string::npos) n += ".dll";
    return n;
}
static U bl_open(Ctx* c, const std::string& path, U es) {
    const std::string dll = bl_dll_name(path);
    // opus and fvad also exist recompiled, as imports of libtox: the game's own P/Invokes keep the native ARM64 build.
    const bool native_first = (dll == "opus.dll" || dll == "fvad.dll") && can_open_plugin(dll.c_str());
    if (!native_first && has_module(dll.c_str())) {  // recompiled companion DLL: the handle is its HMODULE (DllMain on first load)
        const U b = module_load(dll.c_str());
        if (b) return b;
        log("Baselib_DynamicLibrary_Open(%s): recompiled module failed to load", path.c_str());
        bl_raise(es, BL_FailedToOpenDynamicLibrary);
        return BL_HandleInvalid;
    }
    if (has_bridged_dll(dll.c_str()) && can_open_plugin(dll.c_str())) {
        std::lock_guard<std::mutex> lk(g_bl_mu);
        for (std::size_t i = 0; i < g_bl_dlls.size(); ++i)
            if (g_bl_dlls[i] == dll) return BL_HandleBase + 0x10000 * i;
        g_bl_dlls.push_back(dll);
        return BL_HandleBase + 0x10000 * (g_bl_dlls.size() - 1);
    }
    log("Baselib_DynamicLibrary_Open(%s): native library not available on Android in this package", path.c_str());
    (void)c;
    bl_raise(es, BL_FailedToOpenDynamicLibrary);
    return BL_HandleInvalid;
}
W32(BL, BLN("DynamicLibrary_OpenUtf16@il2cpp_baselib@@YA?AUBaselib_DynamicLibrary_Handle@1@PEBGPEAUBaselib_ErrorState@1@@Z")) {
    const U path = arg(c, 0), es = arg(c, 1);
    if (!path) { bl_raise(es, BL_InvalidArgument); ret(c, BL_HandleInvalid); return; }
    ret(c, bl_open(c, w2u(path), es));
}
W32(BL, BLN("DynamicLibrary_GetFunction@il2cpp_baselib@@YAPEAXUBaselib_DynamicLibrary_Handle@1@PEBDPEAUBaselib_ErrorState@1@@Z")) {
    const U h = arg(c, 0), name = arg(c, 1), es = arg(c, 2);
    if (name && module_name(h)) {
        const U a = module_export(h, a2u(name).c_str());
        if (!a) {
            log("Baselib_DynamicLibrary_GetFunction(%s!%s): not exported", module_name(h), a2u(name).c_str());
            bl_raise(es, BL_FunctionNotFound);
        }
        ret(c, a);
        return;
    }
    std::string dll;
    {
        std::lock_guard<std::mutex> lk(g_bl_mu);
        const U i = (h - BL_HandleBase) / 0x10000;
        if (h >= BL_HandleBase && (h - BL_HandleBase) % 0x10000 == 0 && i < g_bl_dlls.size()) dll = g_bl_dlls[i];
    }
    if (dll.empty() || !name) { bl_raise(es, BL_InvalidArgument); ret(c, 0); return; }
    const std::string sym = a2u(name);
    GuestFn f = resolve_bridge(dll.c_str(), sym.c_str());
    if (!f || !has_plugin_symbol(dll.c_str(), sym.c_str())) {
        log("Baselib_DynamicLibrary_GetFunction(%s!%s): no Android bridge", dll.c_str(), sym.c_str());
        bl_raise(es, BL_FunctionNotFound);
        ret(c, 0);
        return;
    }
    register_bridge(reinterpret_cast<U>(f));
    ret(c, reinterpret_cast<U>(f));
}
// u32 Baselib_ErrorState_Explain(const Baselib_ErrorState*, char buffer[], u32 bufferLen, verbosity):
// writes a NUL-terminated explanation, returns the length it needs including the NUL.
W32(BL, BLN("ErrorState_Explain@il2cpp_baselib@@YAIPEBUBaselib_ErrorState@1@QEADIW4Baselib_ErrorState_ExplainVerbosity@1@@Z")) {
    const U es = arg(c, 0), buf = arg(c, 1);
    const u32 len = static_cast<u32>(arg(c, 2));
    std::string text;
    if (es) {
        const u32 code = ld32(es + 0x28);
        const char* name = "Unknown";
        switch (code) {
        case 0x00000000: name = "Success"; break;
        case 0x01000000: name = "OutOfMemory"; break;
        case 0x01000001: name = "OutOfSystemResources"; break;
        case 0x01000002: name = "InvalidAddressRange"; break;
        case 0x01000003: name = "InvalidArgument"; break;
        case 0x01000004: name = "InvalidBufferSize"; break;
        case 0x01000005: name = "InvalidState"; break;
        case 0x01000006: name = "NotSupported"; break;
        case 0x01000007: name = "Timeout"; break;
        case 0x05000000: name = "InvalidPathname"; break;
        case 0x05000001: name = "RequestedAccessIsNotAllowed"; break;
        case 0x05000002: name = "IOError"; break;
        case 0x06000000: name = "FailedToOpenDynamicLibrary"; break;
        case 0x06000001: name = "FunctionNotFound"; break;
        case 0xFFFFFFFF: name = "UnexpectedError"; break;
        default: break;
        }
        char tmp[128];
        std::snprintf(tmp, sizeof tmp, "%s (0x%08x)", name, code);
        text = tmp;
    }
    if (buf && len) {
        const std::size_t n = text.size() < len - 1 ? text.size() : len - 1;
        std::memcpy(reinterpret_cast<void*>(buf), text.data(), n);
        st8(buf + n, 0);
    }
    ret(c, static_cast<u32>(text.size() + 1));
}
W32(BL, BLN("DynamicLibrary_Close@il2cpp_baselib@@YAXUBaselib_DynamicLibrary_Handle@1@@Z")) {
    (void)c;  // bridged system DLLs stay resident (Windows keeps kernel32 etc. loaded as well)
}
W32(BL, BLN("SystemSemaphore_CreateInplace@il2cpp_baselib@@YA?AUBaselib_SystemSemaphore_Handle@1@PEAX@Z")) {
    auto* s = new sem_t;
    sem_init(s, 0, 0);
    const U mem = arg(c, 0);
    if (mem) st64(mem, reinterpret_cast<U>(s));  // in-place storage holds the host semaphore pointer
    ret(c, reinterpret_cast<U>(s));
}
W32(BL, BLN("SystemSemaphore_FreeInplace@il2cpp_baselib@@YAXUBaselib_SystemSemaphore_Handle@1@@Z")) {
    auto* s = reinterpret_cast<sem_t*>(arg(c, 0));
    sem_destroy(s);
    delete s;
    ret_void(c);
}
W32(BL, BLN("SystemSemaphore_Acquire@il2cpp_baselib@@YAXUBaselib_SystemSemaphore_Handle@1@@Z")) {
    auto* s = reinterpret_cast<sem_t*>(arg(c, 0));
    while (sem_wait(s) != 0 && errno == EINTR) {}
    ret_void(c);
}
W32(BL, BLN("SystemSemaphore_TryAcquire@il2cpp_baselib@@YA_NUBaselib_SystemSemaphore_Handle@1@@Z")) {
    ret(c, sem_trywait(reinterpret_cast<sem_t*>(arg(c, 0))) == 0 ? 1 : 0);
}
W32(BL, BLN("SystemSemaphore_TryTimedAcquire@il2cpp_baselib@@YA_NUBaselib_SystemSemaphore_Handle@1@I@Z")) {
    auto* s = reinterpret_cast<sem_t*>(arg(c, 0));
    const u32 ms = static_cast<u32>(arg(c, 1));
    timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += ms / 1000;
    ts.tv_nsec += static_cast<long>(ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    int r;
    while ((r = sem_timedwait(s, &ts)) != 0 && errno == EINTR) {}
    ret(c, r == 0 ? 1 : 0);
}
W32(BL, BLN("SystemSemaphore_Release@il2cpp_baselib@@YAXUBaselib_SystemSemaphore_Handle@1@I@Z")) {
    auto* s = reinterpret_cast<sem_t*>(arg(c, 0));
    for (u32 i = static_cast<u32>(arg(c, 1)); i; --i) sem_post(s);
    ret_void(c);
}
W32(BL, BLN("Thread_GetCurrentThreadId@il2cpp_baselib@@YA_JXZ")) { ret(c, static_cast<U>(c->thread->tid)); }
W32(BL, BLN("Thread_YieldExecution@il2cpp_baselib@@YAXXZ")) { sched_yield(); ret_void(c); }

// ============================================================================ bcrypt.dll (P/Invoke from the BCL)
// BOOLEAN RtlGenRandom(PVOID, ULONG), exported as SystemFunction036: the Universal CRT's rand_s / std::random_device
// (the voice moderation library needs it). Kernel CSPRNG.
W32("advapi32.dll", "SystemFunction036") {
    const U buf = arg(c, 0), len = static_cast<u32>(arg(c, 1));
    U done = 0;
    while (done < len) {
        const long r = syscall(SYS_getrandom, reinterpret_cast<void*>(buf + done), len - done, 0);
        if (r > 0) done += static_cast<U>(r);
        else if (errno != EINTR) break;
    }
    ret(c, done == len ? 1 : 0);
}
// NTSTATUS BCryptGenRandom(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG): the Windows class library uses it for
// RandomNumberGenerator / Guid.NewGuid. Kernel CSPRNG (getrandom), the same source Android's BCL uses.
W32("bcrypt.dll", "BCryptGenRandom") {
    const U alg = arg(c, 0), buf = arg(c, 1);
    const u32 len = static_cast<u32>(arg(c, 2)), flags = static_cast<u32>(arg(c, 3));
    if (!alg && !(flags & 2)) { ret(c, 0xC0000008u); return; }  // STATUS_INVALID_HANDLE
    if (!buf && len) { ret(c, 0xC000000Du); return; }           // STATUS_INVALID_PARAMETER
    u32 done = 0;
    while (done < len) {
        const long r = syscall(SYS_getrandom, reinterpret_cast<void*>(buf + done), len - done, 0);
        if (r < 0) { if (errno == EINTR) continue; ret(c, 0xC0000001u); return; }  // STATUS_UNSUCCESSFUL
        done += static_cast<u32>(r);
    }
    ret(c, 0);
}

// ============================================================================ ole32
static constexpr const char* OLE = "ole32.dll";
static thread_local int t_com_inits = 0;
W32(OLE, "CoInitializeEx") {
    // Apartment bookkeeping only: there are no COM servers on Android, so no object can be created
    // (CoCreateInstance is not imported by GameAssembly; CoCreateFreeThreadedMarshaler stays unbridged).
    ret(c, t_com_inits++ == 0 ? 0 /*S_OK*/ : 1 /*S_FALSE*/);
}
W32(OLE, "CoInitialize") { ret(c, t_com_inits++ == 0 ? 0 : 1); }  // = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)
W32(OLE, "CoUninitialize") { if (t_com_inits > 0) --t_com_inits; ret_void(c); }
W32(OLE, "CoGetContextToken") {
    if (!t_com_inits) { ret(c, 0x800401F0u); return; }  // CO_E_NOTINITIALIZED
    static thread_local int token_storage;
    st64(arg(c, 0), reinterpret_cast<U>(&token_storage));
    ret(c, 0);
}
W32(OLE, "CoTaskMemAlloc") { ret(c, reinterpret_cast<U>(std::malloc(arg(c, 0) ? arg(c, 0) : 1))); }
W32(OLE, "CoTaskMemFree") { std::free(reinterpret_cast<void*>(arg(c, 0))); ret_void(c); }

// ============================================================================ oleaut32 (BSTR by ordinal)
// BSTR = pointer to UTF-16 chars, preceded by a 4-byte byte-length prefix.
static constexpr const char* OA = "OLEAUT32.dll";
static U bstr_alloc(U src, u32 nchars) {
    auto* p = static_cast<u8*>(std::malloc(4 + 2 * static_cast<std::size_t>(nchars) + 2));
    if (!p) return 0;
    const u32 bytes = nchars * 2;
    std::memcpy(p, &bytes, 4);
    if (src) std::memcpy(p + 4, reinterpret_cast<const void*>(src), bytes); else std::memset(p + 4, 0, bytes);
    p[4 + bytes] = 0; p[5 + bytes] = 0;
    return reinterpret_cast<U>(p + 4);
}
W32(OA, "#4") { ret(c, bstr_alloc(arg(c, 0), static_cast<u32>(arg(c, 1)))); }                  // SysAllocStringLen
W32(OA, "#6") { if (arg(c, 0)) std::free(reinterpret_cast<void*>(arg(c, 0) - 4)); ret_void(c); }  // SysFreeString
W32(OA, "#7") { ret(c, arg(c, 0) ? ld32(arg(c, 0) - 4) / 2 : 0); }                               // SysStringLen

// ============================================================================ user32
W32("USER32.dll", "MessageBoxA") {
    // No window system for a Win32 message box: the text goes to logcat (error) and the box is
    // reported as acknowledged with its only button (MB_OK -> IDOK).
    const std::string text = a2u(arg(c, 1)), caption = a2u(arg(c, 2));
    log("MessageBoxA [%s]: %s", caption.c_str(), text.c_str());
    const u32 type = static_cast<u32>(arg(c, 3)) & 0xF;
    if (type != 0) {
        fatal(c, 0, "MessageBoxA with a choice (not MB_OK) cannot be answered without a UI");
    }
    ret(c, 1);
}

// ============================================================================ advapi32
static constexpr const char* ADV = "ADVAPI32.dll";
static int g_crypt_token;
W32(ADV, "CryptAcquireContextW") { st64(arg(c, 0), reinterpret_cast<U>(&g_crypt_token)); ret(c, 1); }
W32(ADV, "CryptReleaseContext") { ret(c, 1); }
W32(ADV, "CryptGenRandom") {
    U p = arg(c, 2);
    U n = static_cast<u32>(arg(c, 1));
    while (n) {
        const long r = syscall(__NR_getrandom, reinterpret_cast<void*>(p), n, 0);  // API 23-safe
        if (r < 0) { if (errno == EINTR) continue; set_last_error(c, errno_to_win32(errno)); ret(c, 0); return; }
        p += static_cast<U>(r); n -= static_cast<U>(r);
    }
    ret(c, 1);
}
W32(ADV, "GetUserNameW") {
    const passwd* pw = getpwuid(getuid());
    const std::u16string name = u2w(pw && pw->pw_name ? pw->pw_name : "android");
    const U psize = arg(c, 1);
    bool fits;
    put_w(arg(c, 0), ld32(psize), name, fits);
    st32(psize, static_cast<u32>(name.size() + 1));
    if (!fits) { set_last_error(c, ERROR_INSUFFICIENT_BUFFER); ret(c, 0); return; }
    ret(c, 1);
}

// ============================================================================ dbghelp (symbolication unavailable)
W32("dbghelp.dll", "SymInitialize") { set_last_error(c, ERROR_NOT_SUPPORTED); ret(c, 0); }
W32("dbghelp.dll", "SymFromAddr") { set_last_error(c, ERROR_NOT_SUPPORTED); ret(c, 0); }

} // namespace urm
