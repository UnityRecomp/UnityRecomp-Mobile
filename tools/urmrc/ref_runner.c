/* URM differential reference runner (Windows x64, MSVC).
 * Maps a PE image as data at a fixed base (no DllMain, no import resolution:
 * every IAT slot points to a trap), registers .pdata for SEH unwinding, and
 * executes selected original functions natively through urm_invoke (MASM).
 * Writes one record per case to the results file. Inputs come from cases.h.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <malloc.h>

typedef struct { uint64_t gpr[4]; uint64_t xmm[4][2]; uint64_t stack[8]; } In;
typedef struct { uint64_t rax, rdx; uint64_t xmm0[2], xmm1[2]; } Out;
typedef struct { uint32_t fn; uint32_t status; Out out; uint64_t buf_hash, data_hash; } Rec;
extern void urm_invoke(void* fn, const In* in, Out* out);

#include "cases.h"   /* IMAGE_PATH, IMG_BASE, BUF_BASE, NBUF, BUFSZ, functions[], cases[], ncases */

static uint64_t hash64(const uint8_t* p, size_t n) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 1099511628211ULL; }
    return h;
}
static void fill_buffers(uint8_t* b) {
    for (int k = 0; k < NBUF; ++k) {
        uint8_t* p = b + (size_t)k * BUFSZ;
        for (int i = 0; i < BUFSZ; ++i) p[i] = (uint8_t)(i * 7 + k * 31 + 1);
        /* first 64 bytes of each buffer: pointers into the next buffer (object-like graphs) */
        for (int i = 0; i < 8; ++i) {
            uint64_t v = BUF_BASE + (uint64_t)((k + 1) % NBUF) * BUFSZ + 64 * i;
            memcpy(p + 8 * i, &v, 8);
        }
    }
}
static void trap(void) { __debugbreak(); }
static volatile int g_trap2_hits;
static void trap2(void) { ++g_trap2_hits; __debugbreak(); }  /* distinct body: must not be COMDAT-folded with trap */
static uint64_t* g_iat[8192]; static int g_niat;

/* Environment variation for the determinism check: stack depth, uninitialised
   stack contents and IAT contents differ between run 0 and run 1. A case whose
   result changes is environment-dependent (status 2) and not used as an oracle. */
static __declspec(noinline) void dirty_stack(int variant) {
    volatile uint8_t junk[16384];
    for (int i = 0; i < (int)sizeof junk; ++i) junk[i] = (uint8_t)(variant ? 0xA5 ^ i : 0x11 + i * 3);
}
static __declspec(noinline) void invoke_at_depth(int variant, void* fn, const In* in, Out* out) {
    volatile uint8_t* pad = (volatile uint8_t*)_alloca(variant ? 4144 : 16);
    pad[0] = 0;
    urm_invoke(fn, in, out);
}

int main(int argc, char** argv) {
    FILE* f = fopen(IMAGE_PATH, "rb");
    if (!f) { printf("cannot open image\n"); return 2; }
    fseek(f, 0, SEEK_END); long fsz = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t* file = (uint8_t*)malloc(fsz); fread(file, 1, fsz, f); fclose(f);
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(file + ((IMAGE_DOS_HEADER*)file)->e_lfanew);
    SIZE_T size = nt->OptionalHeader.SizeOfImage;
    uint8_t* img = (uint8_t*)VirtualAlloc((void*)IMG_BASE, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if ((uint64_t)img != IMG_BASE) { printf("fixed image base unavailable\n"); return 2; }
    memcpy(img, file, nt->OptionalHeader.SizeOfHeaders);
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        DWORD n = sec[i].SizeOfRawData < sec[i].Misc.VirtualSize || !sec[i].Misc.VirtualSize ? sec[i].SizeOfRawData : sec[i].Misc.VirtualSize;
        memcpy(img + sec[i].VirtualAddress, file + sec[i].PointerToRawData, n);
    }
    uint64_t delta = IMG_BASE - nt->OptionalHeader.ImageBase;
    IMAGE_DATA_DIRECTORY rd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    for (uint8_t* p = img + rd.VirtualAddress; p < img + rd.VirtualAddress + rd.Size;) {
        IMAGE_BASE_RELOCATION* b = (IMAGE_BASE_RELOCATION*)p;
        if (b->SizeOfBlock < 8) break;
        WORD* e = (WORD*)(b + 1);
        for (DWORD k = 0; k < (b->SizeOfBlock - 8) / 2; ++k)
            if ((e[k] >> 12) == 10) *(uint64_t*)(img + b->VirtualAddress + (e[k] & 0xFFF)) += delta;
        p += b->SizeOfBlock;
    }
    IMAGE_DATA_DIRECTORY id = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (id.VirtualAddress) {
        for (IMAGE_IMPORT_DESCRIPTOR* d = (IMAGE_IMPORT_DESCRIPTOR*)(img + id.VirtualAddress); d->Name; ++d)
            for (uint64_t* t = (uint64_t*)(img + d->FirstThunk); *t; ++t) { *t = (uint64_t)trap; if (g_niat < 8192) g_iat[g_niat++] = t; }
    }
    /* writable sections snapshot (restored before every case) */
    uint8_t* wsnap[16]; DWORD wrva[16], wsize[16]; int nw = 0;
    for (int i = 0; i < nt->FileHeader.NumberOfSections && nw < 16; ++i) {
        DWORD ch = sec[i].Characteristics;
        if (ch & IMAGE_SCN_MEM_WRITE) {
            wrva[nw] = sec[i].VirtualAddress;
            wsize[nw] = sec[i].Misc.VirtualSize;
            wsnap[nw] = (uint8_t*)malloc(wsize[nw]);
            memcpy(wsnap[nw], img + wrva[nw], wsize[nw]);
            ++nw;
        }
        if (ch & IMAGE_SCN_MEM_EXECUTE) {
            DWORD old; VirtualProtect(img + sec[i].VirtualAddress, sec[i].Misc.VirtualSize, PAGE_EXECUTE_READ, &old);
        }
    }
    IMAGE_DATA_DIRECTORY ed = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (ed.VirtualAddress)
        RtlAddFunctionTable((PRUNTIME_FUNCTION)(img + ed.VirtualAddress), ed.Size / sizeof(RUNTIME_FUNCTION), (DWORD64)img);
    uint8_t* bufs = (uint8_t*)VirtualAlloc((void*)BUF_BASE, (SIZE_T)NBUF * BUFSZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if ((uint64_t)bufs != BUF_BASE) { printf("fixed buffer base unavailable\n"); return 2; }
    /* argv[2] = first case: the driver restarts the runner after a case that
       corrupts the process beyond SEH recovery (records are flushed per case). */
    unsigned first = argc > 2 ? (unsigned)strtoul(argv[2], NULL, 10) : 0;
    FILE* out = fopen(argc > 1 ? argv[1] : "ref_results.bin", first ? "ab" : "wb");
    unsigned faults = 0, envdep = 0;
    for (unsigned i = first; i < ncases; ++i) {
        const Case* cs = &cases[i];
        Rec rv[2];
        for (int v = 0; v < 2; ++v) {
            Rec* r = &rv[v]; memset(r, 0, sizeof *r);
            r->fn = cs->fn;
            for (int w = 0; w < nw; ++w) memcpy(img + wrva[w], wsnap[w], wsize[w]);
            for (int k = 0; k < g_niat; ++k) *g_iat[k] = (uint64_t)(v ? trap2 : trap);
            fill_buffers(bufs);
            dirty_stack(v);
            __try {
                invoke_at_depth(v, img + functions[cs->fn], &cs->in, &r->out);
                r->status = 1;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                r->status = 0;
            }
            r->buf_hash = hash64(bufs, (size_t)NBUF * BUFSZ);
            uint64_t h = 0;
            for (int w = 0; w < nw; ++w) h ^= hash64(img + wrva[w], wsize[w]) + (uint64_t)w;
            r->data_hash = h;
            if (!r->status) break;
        }
        Rec r = rv[0];
        if (!r.status || !rv[1].status) { r.status = 0; ++faults; }
        else if (memcmp(&rv[0].out, &rv[1].out, sizeof(Out)) || rv[0].buf_hash != rv[1].buf_hash || rv[0].data_hash != rv[1].data_hash) {
            r.status = 2; ++envdep;
        }
        fwrite(&r, sizeof r, 1, out);
        fflush(out);
    }
    fclose(out);
    printf("REF: %u cases, %u faulted natively (excluded from device run)\n", ncases, faults);
    return 0;
}
