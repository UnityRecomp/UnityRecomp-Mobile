// Process layer of the recompiled GameAssembly: locates and maps the original PE
// image (data only: code runs as translated ARM64), runs the PE's TLS callbacks
// and DllMain for process/thread attach exactly as the Windows loader would, and
// provides the native -> guest call path used by the exported il2cpp_* API.
#include "urm_runtime.hpp"
#include "win32/w32.hpp"
#include <cstring>
#include <dlfcn.h>
#include <mutex>
#include <string>
#include <unistd.h>

namespace urm {

static std::mutex g_proc_mutex;
static bool g_attached = false, g_failed = false;
static std::string g_image_path;

std::string lib_dir() {
    Dl_info di;
    if (dladdr(reinterpret_cast<void*>(&lib_dir), &di) && di.dli_fname) {
        std::string self = di.dli_fname;
        const std::size_t slash = self.rfind('/');
        if (slash != std::string::npos) return self.substr(0, slash);
    }
    return ".";
}

static std::string locate_image() {
    if (const char* p = getenv("URM_GAMEASSEMBLY")) return p;
    return lib_dir() + "/libGameAssemblyPE.so";
}

// il2cpp_gc_wbarrier_set_field, natively: store the reference and, while the collector marks incrementally, set the
// page's dirty bit. Same memory operations as the original (checked below); false = not that code, run the original.
bool gc_write_barrier(U target, U value) {
    static const bool known = [] {
        static const unsigned char head[] = {0x83, 0x3d, 0x3d, 0x02, 0x62, 0x04, 0x00, 0x4c, 0x8b, 0xca, 0x4c, 0x89, 0x02, 0x74, 0x42, 0x49, 0xc1, 0xe9, 0x0c,
            0x48, 0x8d, 0x0d, 0x86, 0x43, 0x68, 0x04, 0x41, 0x81, 0xe1, 0xff, 0xff, 0x1f, 0x00, 0x41, 0x8b, 0xc1, 0x48, 0xc1, 0xe8, 0x06, 0x41, 0x83, 0xe1, 0x3f};
        static const unsigned char tail[] = {0x48, 0x8b, 0x02, 0x48, 0x8b, 0xc8, 0x4c, 0x0f, 0xab, 0xc9, 0xf0, 0x48, 0x0f, 0xb1, 0x0a, 0x75, 0xef, 0xc3};
        const bool ok = std::memcmp(reinterpret_cast<const void*>(g_img + 0x4aa580), head, sizeof head) == 0 &&
                        std::memcmp(reinterpret_cast<const void*>(g_img + 0x4aa5c0), tail, sizeof tail) == 0;
        log("gc write barrier: %s", ok ? "native" : "GameAssembly does not match the analysed build, running the original");
        return ok;
    }();
    if (!known) return false;
    st64(target, value);
    if (ld32(g_img + 0x4aca7c4)) {
        const U page = (target >> 12) & 0x1fffff;
        u64* word = reinterpret_cast<u64*>(g_img + 0x4b2e920 + 8 * (page >> 6));
        const u64 bit = u64(1) << (page & 63);
        // Mostly already dirty. The bits are cleared only with this thread stopped, and the store came before the check.
        if (!(__atomic_load_n(word, __ATOMIC_RELAXED) & bit)) __atomic_fetch_or(word, bit, __ATOMIC_SEQ_CST);
    }
    return true;
}

U invoke_guest(U target, const U* args, int nargs) {
    Ctx* c = thread_ctx();
    U saved[16];
    std::memcpy(saved, c->r, sizeof saved);
    static const int map[4] = {1, 2, 8, 9};
    // keep whatever guest frame is live below (re-entrant callbacks): start under it
    U sp = (c->r[4] - 0x80 - 8 * static_cast<U>(nargs > 4 ? nargs : 4)) & ~U(15);
    for (int i = 0; i < nargs; ++i) {
        if (i < 4) c->r[map[i]] = args[i];
        else st64(sp + 8 * static_cast<U>(i), args[i]);
    }
    c->r[4] = sp;
    push(c, 0);  // sentinel return address
    call(c, target);
    const U result = c->r[0];
    std::memcpy(c->r, saved, sizeof saved);
    return result;
}

static void run_tls_callbacks(u32 reason) {
    const U nt = g_img + ld32(g_img + 0x3C);
    const U dd = nt + 24 + 112;
    const u32 trva = ld32(dd + 9 * 8);
    if (!trva) return;
    U cb = ld64(g_img + trva + 24);  // AddressOfCallBacks (VA, relocated)
    for (; cb && ld64(cb); cb += 8) {
        const U fn = ld64(cb);
        log("TLS callback %s (reason %u)", describe_rva(fn - g_img), reason);
        const U a[3] = {g_img, reason, 0};
        invoke_guest(fn, a, 3);
    }
}

static void thread_attach(Ctx* c) {
    // Called for each new thread that enters guest code once the process is attached.
    run_tls_callbacks(2);
    const U a[3] = {g_img, 2, 0};
    invoke_guest(g_img + g_image.entry, a, 3);
    modules_thread_attach(c);
}

bool ensure_process() {
    std::lock_guard<std::mutex> l(g_proc_mutex);
    if (g_attached) return true;
    if (g_failed) return false;
    g_image_path = locate_image();
    char err[256];
    if (!load_image(g_image_path.c_str(), 0, err, sizeof err)) {
        log("cannot map GameAssembly image %s: %s", g_image_path.c_str(), err);
        g_failed = true;
        return false;
    }
    // DLL_PROCESS_ATTACH on the current thread: TLS callbacks first, then the entry point.
    thread_ctx();
    run_tls_callbacks(1);
    const U a[3] = {g_img, 1, 0};
    const U ok = invoke_guest(g_img + g_image.entry, a, 3);
    log("DllMain(DLL_PROCESS_ATTACH) returned %llu", (unsigned long long)static_cast<u32>(ok));
    if (!static_cast<u32>(ok)) {
        g_failed = true;
        return false;
    }
    g_attached = true;
    g_thread_attach_hook = thread_attach;
    return true;
}

U export_addr(const char* name) {
    const U nt = g_img + ld32(g_img + 0x3C);
    const U dd = nt + 24 + 112;
    const u32 erva = ld32(dd);
    if (!erva) fatal(nullptr, 0, "GameAssembly has no export directory");
    const U ed = g_img + erva;
    const u32 nnames = ld32(ed + 24);
    const U funcs = g_img + ld32(ed + 28), names = g_img + ld32(ed + 32), ords = g_img + ld32(ed + 36);
    u32 lo = 0, hi = nnames;
    while (lo < hi) {  // export names are sorted
        const u32 mid = (lo + hi) / 2;
        const int cmp = std::strcmp(reinterpret_cast<const char*>(g_img + ld32(names + 4 * mid)), name);
        if (cmp == 0) return g_img + ld32(funcs + 4 * ld16(ords + 2 * mid));
        if (cmp < 0) lo = mid + 1; else hi = mid;
    }
    char msg[256];
    std::snprintf(msg, sizeof msg, "GameAssembly does not export %s", name);
    fatal(nullptr, 0, msg);
}

} // namespace urm
