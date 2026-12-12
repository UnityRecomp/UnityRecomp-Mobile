// Recompiled companion DLLs: Windows DLLs of the game translated like GameAssembly (the EOS SDK, the MSVC runtime
// DLLs it links against, ...). Each one ships as its original PE (data only, never executable) plus the translated
// code generated in namespace m_<id> with a ModuleDesc (tools/urmrc, emit_build(module=...)).
//
// Loading follows the Windows loader: map + relocate, bind every IAT slot (imports from other recompiled modules
// load those first and bind to their real export addresses -- code or data --; everything else binds to the
// module's IMP_* bridge, which resolves to the Win32 bridge or fails loudly), give the module a TLS index and a TLS
// block in every existing thread, then run its TLS callbacks and DllMain(DLL_PROCESS_ATTACH). New threads get the
// TLS blocks of all loaded modules and DLL_THREAD_ATTACH unless the module called DisableThreadLibraryCalls.
#include "urm_runtime.hpp"
#include "win32/w32.hpp"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace urm {
namespace {

std::vector<const ModuleDesc*>& descs() { static std::vector<const ModuleDesc*> v; return v; }

enum State { LOADING, READY, FAILED };
struct Loaded {
    const ModuleDesc* d = nullptr;
    Image img;
    ImageRef ref{};
    u32 tls_index = 0;
    bool no_thread_calls = false;
    State state = LOADING;
    std::string name;
};
constexpr int kMaxModules = 32;
Loaded g_loaded[kMaxModules];
std::atomic<int> g_nloaded{0};          // entries [0, n) are published (mapped, image_at sees them)
std::recursive_mutex g_load_mu;          // LoadLibrary is serialized (DllMain may load further modules)
std::mutex g_threads_mu;
std::vector<ThreadInfo*>& threads() { static std::vector<ThreadInfo*> v; return v; }
u32 g_next_tls = 1;                      // index 0 belongs to GameAssembly

std::string lower(std::string s) {
    for (auto& ch : s) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return s;
}

// DLL name as the loader keys it: base name, lower case, ".dll" added when there is no extension. API sets are
// resolved to their host DLL (api-ms-win-crt-* is the Universal CRT, ucrtbase.dll).
std::string normalize(const char* dll) {
    std::string n = lower(dll ? dll : "");
    for (auto& ch : n) if (ch == '\\') ch = '/';
    const std::size_t slash = n.rfind('/');
    if (slash != std::string::npos) n = n.substr(slash + 1);
    if (n.find('.') == std::string::npos) n += ".dll";
    if (n.rfind("api-ms-win-crt-", 0) == 0) return "ucrtbase.dll";
    return n;
}
bool is_core_apiset(const std::string& n) {
    return n.rfind("api-ms-win-core-", 0) == 0 || n.rfind("api-ms-win-eventing-", 0) == 0 ||
           n.rfind("api-ms-win-security-", 0) == 0 || n.rfind("ext-ms-win-", 0) == 0;
}

const ModuleDesc* find_desc(const std::string& n) {
    for (const ModuleDesc* d : descs()) if (n == d->dll) return d;
    return nullptr;
}
Loaded* find_loaded(const std::string& n) {
    const int cnt = g_nloaded.load(std::memory_order_acquire);
    for (int i = 0; i < cnt; ++i) if (g_loaded[i].name == n) return &g_loaded[i];
    return nullptr;
}
Loaded* loaded_by_base(U base) {
    const int cnt = g_nloaded.load(std::memory_order_acquire);
    for (int i = 0; i < cnt; ++i) if (g_loaded[i].img.base == base) return &g_loaded[i];
    return nullptr;
}

void alloc_tls(const Loaded& m, ThreadInfo* t) {
    const U raw = m.img.tls_end - m.img.tls_start;
    const U n = raw + m.img.tls_zero_fill + 64;
    void* block = std::calloc(1, static_cast<std::size_t>(n));
    if (!block) { log("module %s: TLS block allocation failed", m.name.c_str()); std::abort(); }
    std::memcpy(block, reinterpret_cast<const void*>(m.img.tls_start), static_cast<std::size_t>(raw));
    t->tls_array[m.tls_index] = reinterpret_cast<U>(block);
}

void run_tls_callbacks(const Loaded& m, u32 reason) {
    const U b = m.img.base;
    const U nt = b + ld32(b + 0x3C);
    const u32 trva = ld32(nt + 24 + 112 + 9 * 8);
    if (!trva) return;
    for (U cb = ld64(b + trva + 24); cb && ld64(cb); cb += 8) {
        const U a[3] = {b, reason, 0};
        invoke_guest(ld64(cb), a, 3);
    }
}

U export_rva_by_name(U b, const char* name, u32& dir_rva, u32& dir_size) {
    const U nt = b + ld32(b + 0x3C);
    dir_rva = ld32(nt + 24 + 112);
    dir_size = ld32(nt + 24 + 116);
    if (!dir_rva) return 0;
    const U ed = b + dir_rva;
    const u32 nnames = ld32(ed + 24);
    const U funcs = b + ld32(ed + 28), names = b + ld32(ed + 32), ords = b + ld32(ed + 36);
    u32 lo = 0, hi = nnames;
    while (lo < hi) {  // export names are sorted (binary order)
        const u32 mid = (lo + hi) / 2;
        const int cmp = std::strcmp(reinterpret_cast<const char*>(b + ld32(names + 4 * mid)), name);
        if (cmp == 0) return ld32(funcs + 4 * ld16(ords + 2 * mid));
        if (cmp < 0) lo = mid + 1; else hi = mid;
    }
    return 0;
}

// An export whose RVA lies inside the export directory is a forwarder: "DLL.Name" or "DLL.#ordinal".
U finish_export(U b, u32 rva, u32 dir_rva, u32 dir_size) {
    if (!rva) return 0;
    if (rva >= dir_rva && rva < dir_rva + dir_size) {
        const std::string fwd = reinterpret_cast<const char*>(b + rva);
        const std::size_t dot = fwd.rfind('.');
        if (dot == std::string::npos) return 0;
        const std::string dll = fwd.substr(0, dot) + ".dll", sym = fwd.substr(dot + 1);
        const ImportTarget t = resolve_import(dll.c_str(), sym.c_str());
        if (t.fn) { register_bridge(reinterpret_cast<U>(t.fn)); return reinterpret_cast<U>(t.fn); }
        return t.addr;
    }
    return b + rva;
}

}  // namespace

void register_module(const ModuleDesc* d) { descs().push_back(d); }
bool has_module(const char* dll) { return find_desc(normalize(dll)) != nullptr; }

const ImageRef* image_at(U addr) {
    static ImageRef ga{};
    if (g_img && addr >= g_img && addr < g_img + g_image.size) {
        if (ga.base != g_img) {
            ga = ImageRef{g_img, g_image.size, fn_table, fn_table_count, resume_table, resume_table_count,
                          g_img + g_image.pdata_rva, g_image.pdata_size / 12, "GameAssembly.dll"};
        }
        return &ga;
    }
    const int cnt = g_nloaded.load(std::memory_order_acquire);
    for (int i = 0; i < cnt; ++i) {
        const ImageRef& r = g_loaded[i].ref;
        if (addr >= r.base && addr < r.base + r.size) return &r;
    }
    return nullptr;
}

const char* module_name(U base) {
    Loaded* m = loaded_by_base(base);
    return m ? m->d->dll : nullptr;
}

U module_export(U base, const char* name) {
    if (!base || !name) return 0;
    if (name[0] == '#') return module_export_ordinal(base, static_cast<u32>(std::strtoul(name + 1, nullptr, 10)));
    u32 dr = 0, ds = 0;
    const u32 rva = static_cast<u32>(export_rva_by_name(base, name, dr, ds));
    return finish_export(base, rva, dr, ds);
}
U module_export_ordinal(U base, u32 ordinal) {
    const U nt = base + ld32(base + 0x3C);
    const u32 dr = ld32(nt + 24 + 112), ds = ld32(nt + 24 + 116);
    if (!dr) return 0;
    const U ed = base + dr;
    const u32 first = ld32(ed + 16), nfuncs = ld32(ed + 20);
    if (ordinal < first || ordinal - first >= nfuncs) return 0;
    return finish_export(base, ld32(base + ld32(ed + 28) + 4 * (ordinal - first)), dr, ds);
}

ImportTarget resolve_import(const char* dll, const char* name) {
    const std::string n = normalize(dll);
    if (find_desc(n)) {
        const U b = module_load(n.c_str());
        return ImportTarget{nullptr, b ? module_export(b, name) : 0};
    }
    if (GuestFn f = resolve_bridge(n.c_str(), name)) return ImportTarget{f, 0};
    if (is_core_apiset(n)) {
        // API set contracts of the Windows core are implemented by kernel32/kernelbase/ntdll
        for (const char* host : {"kernel32.dll", "kernelbase.dll", "ntdll.dll", "advapi32.dll"})
            if (GuestFn f = resolve_bridge(host, name)) return ImportTarget{f, 0};
    }
    return ImportTarget{nullptr, 0};
}

U module_load(const char* dll) {
    const std::string n = normalize(dll);
    std::lock_guard<std::recursive_mutex> lk(g_load_mu);
    if (Loaded* m = find_loaded(n)) return m->state == FAILED ? 0 : m->img.base;
    const ModuleDesc* d = find_desc(n);
    if (!d) return 0;
    const int idx = g_nloaded.load(std::memory_order_relaxed);
    if (idx >= kMaxModules) { log("module %s: too many recompiled modules", n.c_str()); return 0; }
    const std::string path = lib_dir() + "/" + d->pe_file;
    Loaded& m = g_loaded[idx];
    char err[256];
    if (!map_pe(path.c_str(), 0, m.img, err, sizeof err)) {
        log("module %s: cannot map %s: %s", n.c_str(), path.c_str(), err);
        return 0;
    }
    m.d = d;
    m.name = n;
    m.img.path = d->pe_file;
    const U base = m.img.base;
    *d->base = base;
    m.ref = ImageRef{base, m.img.size, d->fns, d->nfns, d->resume, d->nresume, base + m.img.pdata_rva,
                     m.img.pdata_size / 12, d->dll};
    m.state = LOADING;
    g_nloaded.store(idx + 1, std::memory_order_release);  // visible to dispatch before its imports run any code
    // Imports: recompiled modules first (dependency order, real export addresses), then Win32 bridges.
    std::size_t to_modules = 0, unresolved = 0;
    for (std::size_t i = 0; i < d->nimps; ++i) {
        const ImportEntry& ie = d->imps[i];
        const ImportTarget t = resolve_import(ie.dll, ie.name);
        if (t.addr) { st64(base + ie.iat_rva, t.addr); ++to_modules; continue; }
        st64(base + ie.iat_rva, reinterpret_cast<U>(ie.fn));   // IMP_* bridge: Win32 bridge or loud failure
        register_bridge(reinterpret_cast<U>(ie.fn));
        if (!t.fn) ++unresolved;
    }
    if (m.img.has_tls) {
        if (g_next_tls >= 64) { log("module %s: no TLS index left", n.c_str()); m.state = FAILED; return 0; }
        m.tls_index = g_next_tls++;
        st32(base + m.img.tls_index_rva, m.tls_index);
        std::lock_guard<std::mutex> tl(g_threads_mu);
        for (ThreadInfo* t : threads()) alloc_tls(m, t);
    }
    log("module %s mapped at %#llx (size %#llx, %zu relocations, %zu translated functions, %zu imports: %zu to "
        "recompiled modules, %zu without an Android bridge yet)%s",
        n.c_str(), (unsigned long long)base, (unsigned long long)m.img.size, m.img.relocations, d->nfns, d->nimps,
        to_modules, unresolved, m.img.has_tls ? " TLS" : "");
    thread_ctx();
    run_tls_callbacks(m, 1);
    if (m.img.entry) {
        const U a[3] = {base, 1, 0};
        const u32 ok = static_cast<u32>(invoke_guest(base + m.img.entry, a, 3));
        log("module %s: DllMain(DLL_PROCESS_ATTACH) returned %u", n.c_str(), ok);
        if (!ok) { m.state = FAILED; return 0; }
    }
    m.state = READY;
    return base;
}

U module_handle(const char* dll) {
    Loaded* m = find_loaded(normalize(dll));
    return m && m->state != FAILED ? m->img.base : 0;
}

void module_disable_thread_calls(U base) {
    if (Loaded* m = loaded_by_base(base)) m->no_thread_calls = true;
}

void modules_thread_init(ThreadInfo* t) {
    std::lock_guard<std::mutex> tl(g_threads_mu);
    threads().push_back(t);
    const int cnt = g_nloaded.load(std::memory_order_acquire);
    for (int i = 0; i < cnt; ++i)
        if (g_loaded[i].img.has_tls && g_loaded[i].tls_index) alloc_tls(g_loaded[i], t);
}

void modules_thread_attach(Ctx*) {
    const int cnt = g_nloaded.load(std::memory_order_acquire);
    for (int i = 0; i < cnt; ++i) {
        Loaded& m = g_loaded[i];
        if (m.state != READY || m.no_thread_calls) continue;
        run_tls_callbacks(m, 2);
        if (m.img.entry) {
            const U a[3] = {m.img.base, 2, 0};
            invoke_guest(m.img.base + m.img.entry, a, 3);
        }
    }
}

}  // namespace urm
