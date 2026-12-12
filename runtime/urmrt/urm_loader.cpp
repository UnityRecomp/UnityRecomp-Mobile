// URM PE image loader for translated code (AArch64 / POSIX).
// Maps the original PE as DATA (never executable), relocates it to the chosen
// base and binds every IAT slot to its generated bridge function.
#include "urm_runtime.hpp"
#include <cstdlib>
#include <vector>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace urm {

static bool fail(char* err, std::size_t n, const char* msg) {
    std::snprintf(err, n, "%s", msg);
    return false;
}

// Map + relocate one PE file (sections copied, DIR64 relocations applied, TLS directory read). Nothing is bound.
bool map_pe(const char* path, U fixed_base, Image& out, char* err, std::size_t errlen) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return fail(err, errlen, "cannot open PE image");
    struct stat stbuf;
    if (fstat(fd, &stbuf) != 0) { close(fd); return fail(err, errlen, "stat failed"); }
    const std::size_t fsize = static_cast<std::size_t>(stbuf.st_size);
    void* file = mmap(nullptr, fsize, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (file == MAP_FAILED) return fail(err, errlen, "mmap of PE file failed");
    const U f = reinterpret_cast<U>(file);
    auto done = [&](bool ok) { munmap(file, fsize); return ok; };
    if (fsize < 0x400 || ld16(f) != 0x5A4D) return done(fail(err, errlen, "not an MZ file"));
    const U pe = f + ld32(f + 0x3C);
    if (ld32(pe) != 0x4550 || ld16(pe + 4) != 0x8664) return done(fail(err, errlen, "not a PE AMD64 image"));
    const unsigned nsec = ld16(pe + 6);
    const U opt = pe + 24;
    const unsigned optsize = ld16(pe + 20);
    if (ld16(opt) != 0x20B) return done(fail(err, errlen, "not PE32+"));
    const U preferred = ld64(opt + 24);
    const U size = ld32(opt + 56);
    const U headers = ld32(opt + 60);
    const U entry = ld32(opt + 16);
    auto dir = [&](unsigned i, U& rva, U& sz) { rva = ld32(opt + 112 + 8 * i); sz = ld32(opt + 116 + 8 * i); };

    int flags = MAP_PRIVATE | MAP_ANONYMOUS;
    if (fixed_base) flags |= MAP_FIXED_NOREPLACE;
    void* m = mmap(reinterpret_cast<void*>(fixed_base), static_cast<std::size_t>(size), PROT_READ | PROT_WRITE, flags, -1, 0);
    if (m == MAP_FAILED) return done(fail(err, errlen, "image mapping failed"));
    const U base = reinterpret_cast<U>(m);
    if (fixed_base && base != fixed_base) { munmap(m, size); return done(fail(err, errlen, "fixed base unavailable")); }
    std::memcpy(m, file, static_cast<std::size_t>(headers));
    U code_lo = ~U(0), code_hi = 0;
    const U sec = opt + optsize;
    for (unsigned i = 0; i < nsec; ++i) {
        const U s = sec + 40 * i;
        const U vsize = ld32(s + 8), rva = ld32(s + 12), rawsize = ld32(s + 16), rawptr = ld32(s + 20), ch = ld32(s + 36);
        const U n = vsize ? (rawsize < vsize ? rawsize : vsize) : rawsize;
        if (rva + n > size || rawptr + n > fsize) { munmap(m, size); return done(fail(err, errlen, "section out of bounds")); }
        std::memcpy(reinterpret_cast<void*>(base + rva), reinterpret_cast<const void*>(f + rawptr), static_cast<std::size_t>(n));
        if (ch & 0x20000000) { code_lo = rva < code_lo ? rva : code_lo; code_hi = rva + n > code_hi ? rva + n : code_hi; }
    }
    // Base relocations (DIR64 only, as validated by the analyzer)
    const U delta = base - preferred;
    U rrva, rsz;
    dir(5, rrva, rsz);
    std::size_t nrel = 0;
    for (U p = base + rrva; p < base + rrva + rsz;) {
        const U page = ld32(p), block = ld32(p + 4);
        if (block < 8) break;
        for (U e = p + 8; e < p + block; e += 2) {
            const unsigned v = ld16(e);
            const unsigned type = v >> 12;
            if (type == 10) { const U slot = base + page + (v & 0xFFF); st64(slot, ld64(slot) + delta); ++nrel; }
            else if (type != 0) { munmap(m, size); return done(fail(err, errlen, "unsupported relocation type")); }
        }
        p += block;
    }
    out = Image();
    out.base = base; out.size = size; out.preferred = preferred; out.entry = entry;
    out.code_begin = code_lo; out.code_end = code_hi; out.path = path;
    out.relocations = nrel;
    // TLS directory (VAs already relocated)
    U trva, tsz;
    dir(9, trva, tsz);
    if (trva) {
        out.tls_start = ld64(base + trva);
        out.tls_end = ld64(base + trva + 8);
        out.tls_index_rva = ld64(base + trva + 16) - base;
        out.tls_zero_fill = ld32(base + trva + 32);
        out.has_tls = true;
    }
    dir(3, out.pdata_rva, out.pdata_size);
    return done(true);
}

bool load_image(const char* path, U fixed_base, char* err, std::size_t errlen) {
    Image img;
    if (!map_pe(path, fixed_base, img, err, errlen)) return false;
    const U base = img.base;
    g_img = base;
    g_image = img;
    if (g_image.has_tls) st32(base + g_image.tls_index_rva, 0);  // GameAssembly owns TLS index 0
    // Bind IAT slots to bridges
    for (std::size_t i = 0; i < import_table_count; ++i) {
        const ImportEntry& ie = import_table[i];
        st64(base + ie.iat_rva, reinterpret_cast<U>(ie.fn));
        register_bridge(reinterpret_cast<U>(ie.fn));
    }
    log("image %s mapped at %#llx (size %#llx, %zu DIR64 relocations, %zu IAT bridges, %zu translated functions)",
        path, (unsigned long long)base, (unsigned long long)img.size, img.relocations, import_table_count, fn_table_count);
    return true;
}

} // namespace urm
