// URM differential device runner: executes translated functions through the
// production runtime (loader + dispatcher) and compares with Windows results.
#include "urm_runtime.hpp"
#include <csetjmp>
#include <initializer_list>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <sys/mman.h>

struct In { std::uint64_t gpr[4]; std::uint64_t xmm[4][2]; std::uint64_t stack[8]; };
struct Out { std::uint64_t rax, rdx; std::uint64_t xmm0[2], xmm1[2]; };
struct Rec { std::uint32_t fn; std::uint32_t status; Out out; std::uint64_t buf_hash, data_hash; };
// Only module_load() (companion DLLs) uses these, and no suite loads one: reaching them is a harness error.
namespace urm {
std::string lib_dir() { std::fputs("FAIL: lib_dir() in the differential runner", stderr); std::abort(); }
U invoke_guest(U, const U*, int) { std::fputs("FAIL: invoke_guest() in the differential runner", stderr); std::abort(); }
}  // namespace urm
#include "cases.h"   // IMAGE_PATH, IMG_BASE, BUF_BASE, NBUF, BUFSZ, functions[], cases[], ncases, expected[]

static std::uint64_t hash64(const std::uint8_t* p, std::size_t n) {
    std::uint64_t h = 1469598103934665603ULL;
    for (std::size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 1099511628211ULL; }
    return h;
}
static void fill_buffers(std::uint8_t* b) {
    for (int k = 0; k < NBUF; ++k) {
        std::uint8_t* p = b + static_cast<std::size_t>(k) * BUFSZ;
        for (int i = 0; i < BUFSZ; ++i) p[i] = static_cast<std::uint8_t>(i * 7 + k * 31 + 1);
        for (int i = 0; i < 8; ++i) {
            std::uint64_t v = BUF_BASE + static_cast<std::uint64_t>((k + 1) % NBUF) * BUFSZ + 64 * i;
            std::memcpy(p + 8 * i, &v, 8);
        }
    }
}

static sigjmp_buf g_jb;
static volatile int g_sig;
static void on_signal(int s) { g_sig = s; siglongjmp(g_jb, 1); }

// urm::missing_import / resolve_bridge come from runtime/urmrt/win32/w32_core.cpp
// (no Win32 bridges are linked into the differential runner: any import stops loudly).

int main() {
    char err[256];
    if (!urm::load_image(IMAGE_PATH, IMG_BASE, err, sizeof err)) { std::printf("FAIL: load_image: %s\n", err); return 2; }
    const urm::U base = urm::g_img;
    // writable sections snapshot
    const urm::U pe = base + urm::ld32(base + 0x3C);
    const unsigned nsec = urm::ld16(pe + 6);
    const urm::U sec = pe + 24 + urm::ld16(pe + 20);
    std::uint8_t* snap[16]; urm::U wrva[16], wsz[16]; int nw = 0;
    for (unsigned i = 0; i < nsec && nw < 16; ++i) {
        const urm::U s = sec + 40 * i;
        if (urm::ld32(s + 36) & 0x80000000u) {
            wrva[nw] = urm::ld32(s + 12); wsz[nw] = urm::ld32(s + 8);
            snap[nw] = static_cast<std::uint8_t*>(std::malloc(wsz[nw]));
            std::memcpy(snap[nw], reinterpret_cast<void*>(base + wrva[nw]), wsz[nw]);
            ++nw;
        }
    }
    void* bm = mmap(reinterpret_cast<void*>(BUF_BASE), static_cast<std::size_t>(NBUF) * BUFSZ, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | 0x100000 /*MAP_FIXED_NOREPLACE*/, -1, 0);
    if (bm != reinterpret_cast<void*>(BUF_BASE)) { std::printf("FAIL: fixed buffer base unavailable\n"); return 2; }
    auto* bufs = static_cast<std::uint8_t*>(bm);
    urm::Ctx* c = urm::thread_ctx();
    struct sigaction sa; std::memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal; sa.sa_flags = SA_NODEFER;
    for (int s : {SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGFPE}) sigaction(s, &sa, nullptr);
    unsigned pass = 0, fail = 0, crash = 0, skipped = 0, envdep = 0, shown = 0;
    std::uint32_t last_fn = ~0u;
    unsigned fn_fail = 0, fns_bad = 0, fns = 0;
    const urm::U top = c->r[4];
    for (unsigned i = 0; i < ncases; ++i) {
        if (i % 128 == 0) std::fprintf(stderr, "%s: running vector %u/%u\n", SUITE_NAME, i + 1, ncases);
        const Rec& want = expected[i];
        const auto& cs = cases[i];
        if (cs.fn != last_fn) {
            if (last_fn != ~0u) { ++fns; if (fn_fail) { ++fns_bad; std::printf("FNFAIL: fn %#x %u\n", functions[last_fn], fn_fail); } }
            last_fn = cs.fn; fn_fail = 0;
        }
        if (want.status == 2) { ++envdep; continue; }
        if (want.status != 1) { ++skipped; continue; }
        for (int w = 0; w < nw; ++w) std::memcpy(reinterpret_cast<void*>(base + wrva[w]), snap[w], wsz[w]);
        fill_buffers(bufs);
        std::memset(c->r, 0, sizeof c->r);
        c->r[0] = cs.in.stack[7];  // reference trampoline leaves stack[7] in RAX
        c->r[1] = cs.in.gpr[0]; c->r[2] = cs.in.gpr[1]; c->r[8] = cs.in.gpr[2]; c->r[9] = cs.in.gpr[3];
        for (int k = 0; k < 4; ++k) { c->x[k].q[0] = cs.in.xmm[k][0]; c->x[k].q[1] = cs.in.xmm[k][1]; }
        for (int k = 4; k < 16; ++k) { c->x[k].q[0] = c->x[k].q[1] = 0; }
        urm::U sp = (top - 0x400) & ~urm::U(15);
        for (int k = 0; k < 8; ++k) urm::st64(sp + 0x20 + 8 * k, cs.in.stack[k]);
        c->r[4] = sp;
        c->df = 0;
        g_sig = 0;
        if (sigsetjmp(g_jb, 1) == 0) {
            urm::push(c, 0);
            urm::call(c, base + functions[cs.fn]);
        } else {
            ++crash; ++fn_fail;
            if (shown++ < 40) std::printf("CRASH: fn %#x case %u signal %d\n", functions[cs.fn], i, g_sig);
            continue;
        }
        Out got{c->r[0], c->r[2], {c->x[0].q[0], c->x[0].q[1]}, {c->x[1].q[0], c->x[1].q[1]}};
        std::uint64_t bh = hash64(bufs, static_cast<std::size_t>(NBUF) * BUFSZ), dh = 0;
        for (int w = 0; w < nw; ++w) dh ^= hash64(reinterpret_cast<std::uint8_t*>(base + wrva[w]), wsz[w]) + static_cast<std::uint64_t>(w);
        const bool ok = got.rax == want.out.rax && got.rdx == want.out.rdx && got.xmm0[0] == want.out.xmm0[0] &&
                        got.xmm0[1] == want.out.xmm0[1] && got.xmm1[0] == want.out.xmm1[0] && got.xmm1[1] == want.out.xmm1[1] &&
                        bh == want.buf_hash && dh == want.data_hash && c->r[4] == sp;
        if (ok) { ++pass; continue; }
        ++fail; ++fn_fail;
        if (shown++ < 40)
            std::printf("MISMATCH: fn %#x case %u rax %llx/%llx rdx %llx/%llx xmm0 %llx/%llx buf %d data %d rsp %d\n",
                        functions[cs.fn], i, (unsigned long long)got.rax, (unsigned long long)want.out.rax,
                        (unsigned long long)got.rdx, (unsigned long long)want.out.rdx,
                        (unsigned long long)got.xmm0[0], (unsigned long long)want.out.xmm0[0],
                        bh == want.buf_hash, dh == want.data_hash, c->r[4] == sp);
    }
    if (last_fn != ~0u) { ++fns; if (fn_fail) { ++fns_bad; std::printf("FNFAIL: fn %#x %u\n", functions[last_fn], fn_fail); } }
    std::printf("%s: %u differential vectors passed, %u mismatched, %u crashed, %u excluded (faulted natively), "
                "%u excluded (environment-dependent in the reference); %u functions, %u with failures [%s]\n",
                (fail || crash) ? "FAIL" : "PASS", pass, fail, crash, skipped, envdep, fns, fns_bad, SUITE_NAME);
    return (fail || crash) ? 1 : 0;
}
