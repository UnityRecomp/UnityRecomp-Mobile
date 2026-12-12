// Win32 -> Android (Bionic) bridge infrastructure.
// Every bridge is `void f(urm::Ctx*)`: it reads Win64 arguments from the guest
// context, performs the operation natively and returns like the callee would
// (RAX = result, RSP += 8). Unimplemented APIs fail loudly (urm::missing_import);
// nothing here fakes success for services that are not actually provided.
#pragma once
#include <atomic>
#include <csignal>
#include <mutex>
#include <pthread.h>
#include "../urm_runtime.hpp"
#include <atomic>
#include <cstdlib>
#include <string>
#include <vector>
#include <pthread.h>

namespace urm {

// ---- registry ---------------------------------------------------------------
struct BridgeReg {
    BridgeReg(const char* dll, const char* name, GuestFn fn);
};
GuestFn resolve_bridge(const char* dll, const char* name);
GuestFn resolve_bridge_any(const char* name);  // GetProcAddress
bool has_bridged_dll(const char* dll);         // any bridge registered for this DLL (lower-case name)
[[noreturn]] void missing_import(Ctx* c, const char* dll, const char* name);

#define URM_CAT2(a, b) a##b
#define URM_CAT(a, b) URM_CAT2(a, b)
#define W32(dll, name) \
    static void URM_CAT(br_, __LINE__)(::urm::Ctx* c); \
    static ::urm::BridgeReg URM_CAT(reg_, __LINE__)(dll, name, URM_CAT(br_, __LINE__)); \
    static void URM_CAT(br_, __LINE__)(::urm::Ctx* c)

// ---- Win64 argument access ---------------------------------------------------
inline U arg(Ctx* c, int i) {
    static const int m[4] = {1, 2, 8, 9};
    return i < 4 ? c->r[m[i]] : ld64(c->r[4] + 8 + 8 * static_cast<U>(i));
}
inline void ret(Ctx* c, U v) { c->r[0] = v; c->r[4] += 8; }
inline void ret_void(Ctx* c) { c->r[4] += 8; }

// ---- threads ------------------------------------------------------------------
struct ThreadInfo {
    U stack_lo, stack_hi;
    U teb;
    U tls_block;
    U tls_array[64];
    u32 last_error;
    U tls_slots[1088];
    U fls_slots[128];              // FlsAlloc values (fibers are not created: one FLS block per thread)
    pthread_t pt;
    long tid;
    Ctx* ctx;
    std::atomic<int> suspend_count;
    std::atomic<int> suspended_ack;
    // host (AArch64) stack of this thread: libunity frames hold managed references there, and the guest
    // collector has to see them as roots (on Windows they share the one native stack it scans)
    std::atomic<U> host_sp{0};     // stack pointer inside the suspend handler while suspended, else 0
    U host_stack_lo = 0, host_stack_hi = 0;
};
inline ThreadInfo* ti(Ctx* c) { return c->thread; }
void fls_thread_exit(Ctx* c);      // w32_kernel32_ext.cpp: FLS callbacks of an exiting thread
// Record a runtime-made allocation (guest stack, TEB, PEB, TLS block) so VirtualQuery reports
// it as one Windows allocation: RegionSize never runs past its end into a neighbouring mapping.
// Weak: hosts linked without the kernel32 bridges (difftest runner) have no VirtualQuery to feed.
__attribute__((weak)) void vm_note_allocation(U base, U size, u32 protect);
// The allocation at base is a guest stack: read-write for its whole life above the guard at its bottom.
__attribute__((weak)) void vm_note_stack(U base, U guard);
inline void set_last_error(Ctx* c, u32 e) { c->thread->last_error = e; st32(c->thread->teb + 0x68, e); }

// ---- kernel objects ------------------------------------------------------------
enum KType : u32 { K_FILE = 1, K_EVENT, K_THREAD, K_MAPPING, K_FIND, K_SEMAPHORE, K_MUTEX };
struct KObject {
    u32 magic = 0x4A424F4B;
    KType type;
    std::atomic<int> refs{1};
    explicit KObject(KType t) : type(t) {}
    virtual ~KObject() {}
};
// The guest collector stops threads with SuspendThread (signal SIGRTMIN + 5) wherever they are. A lock the collecting
// thread may need while the others are stopped must never be held by a stopped thread: this guard keeps the signal
// out while the lock is held (it is delivered right after the release).
inline int gc_suspend_signal() { return SIGRTMIN + 5; }
class GcSafeLock {
public:
    explicit GcSafeLock(std::mutex& m) : m_(m) {
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, gc_suspend_signal());
        pthread_sigmask(SIG_BLOCK, &s, &old_);
        m_.lock();
    }
    ~GcSafeLock() { m_.unlock(); pthread_sigmask(SIG_SETMASK, &old_, nullptr); }
    GcSafeLock(const GcSafeLock&) = delete;
    GcSafeLock& operator=(const GcSafeLock&) = delete;
private:
    std::mutex& m_;
    sigset_t old_;
};
KObject* kobj(U handle, KType type);   // nullptr if invalid / wrong type
U new_handle(KObject* o);
void close_handle(U h);
U event_create(bool manual, bool initial);  // Win32 event object (w32_kernel32.cpp)
int event_state(U h);                       // 1 signaled, 0 not, -1 not an event handle
bool event_set(U h, bool on);               // SetEvent / ResetEvent

constexpr U INVALID_HANDLE = ~U(0);
constexpr U PSEUDO_PROCESS = ~U(0);
constexpr U PSEUDO_THREAD = ~U(1);

// ---- strings ---------------------------------------------------------------------
std::string w2u(U wstr, long len = -1);           // guest UTF-16 -> UTF-8
std::u16string u2w(const std::string& s);          // UTF-8 -> UTF-16
std::string a2u(U str, long len = -1);
U wcslen16(U w);
std::string host_path(U wpath);                    // Win32 path -> host path
// Write a UTF-16 string into a guest buffer of `cap` chars (with terminator). Returns length or required size.
U put_w(U buf, U cap, const std::u16string& s, bool& fits);

// Win32 error codes used by bridges
enum : u32 {
    ERROR_SUCCESS = 0, ERROR_FILE_NOT_FOUND = 2, ERROR_PATH_NOT_FOUND = 3, ERROR_ACCESS_DENIED = 5,
    ERROR_INVALID_HANDLE = 6, ERROR_NOT_ENOUGH_MEMORY = 8, ERROR_INVALID_DATA = 13, ERROR_NO_MORE_FILES = 18,
    ERROR_NOT_SUPPORTED = 50, ERROR_FILE_EXISTS = 80, ERROR_INVALID_PARAMETER = 87, ERROR_INSUFFICIENT_BUFFER = 122,
    ERROR_MOD_NOT_FOUND = 126, ERROR_PROC_NOT_FOUND = 127, ERROR_ALREADY_EXISTS = 183, ERROR_ENVVAR_NOT_FOUND = 203,
    ERROR_NO_UNICODE_TRANSLATION = 1113, ERROR_CALL_NOT_IMPLEMENTED = 120, ERROR_HANDLE_EOF = 38,
    ERROR_DIRECTORY = 267, ERROR_NOT_FOUND = 1168, WAIT_TIMEOUT = 258
};
u32 errno_to_win32(int e);

// Native callbacks with integer-only signatures (Il2CppLogCallback, memory callbacks, ...)
void native_int_thunk(Ctx* c, U target);
// Guest call from bridges (e.g. EnumSystemLocalesW callback, thread start routine)
U call_guest(Ctx* c, U fn, std::initializer_list<U> args);

} // namespace urm
