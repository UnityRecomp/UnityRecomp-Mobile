// Exception / unwind support: .pdata lookup, x64 virtual unwinding (UNWIND_INFO
// interpretation with epilogue detection), context capture and stack back-traces.
// SEH dispatch: RaiseException walks the guest frames calling language handlers
// (__CxxFrameHandler*, __C_specific_handler: translated guest code); RtlUnwindEx runs
// termination handlers up to the target frame, calls the consolidation callback and
// resumes the target frame at its continuation (urm::GuestResume, see lift.py).
#include "w32.hpp"
#include <string>
#include <cctype>
#include <map>
#include <dlfcn.h>
#include <unwind.h>
#include <cstdio>
#include <unistd.h>
#include <vector>
#include <mutex>
#include <atomic>
#include <algorithm>
#include <cstring>

namespace urm {

static constexpr const char* K32 = "KERNEL32.dll";

// ---------------------------------------------------------------------------- .pdata
struct RtFn { u32 begin, end, unwind; };
// Every image (GameAssembly and the recompiled companion modules) has its own exception directory; RVAs in a
// RUNTIME_FUNCTION are relative to the image that holds it, found from the entry's own address.
static const RtFn* lookup_fn(U pc) {
    const ImageRef* m = image_at(pc);
    if (!m || !m->npdata) return nullptr;
    const RtFn* pd = reinterpret_cast<const RtFn*>(m->pdata);
    const std::size_t npd = static_cast<std::size_t>(m->npdata);
    const u32 rva = static_cast<u32>(pc - m->base);
    std::size_t lo = 0, hi = npd;
    while (lo < hi) {
        const std::size_t mid = (lo + hi) / 2;
        if (pd[mid].end <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo < npd && pd[lo].begin <= rva && rva < pd[lo].end) return &pd[lo];
    return nullptr;
}
static U fn_base(const RtFn* fn) {
    const ImageRef* m = image_at(reinterpret_cast<U>(fn));
    return m ? m->base : g_img;
}

// ---------------------------------------------------------------------------- unwinding
struct UContext { U r[16]; U rip; V128 x[16]; };
enum { UNW_EHANDLER = 1, UNW_UHANDLER = 2, UNW_CHAININFO = 4 };

static bool in_epilogue(U pc, const RtFn* fn, U& off_after) {
    // Recognise the canonical x64 epilogue: [add rsp,imm | lea rsp,[rsp+imm]] pop* (ret | jmp)
    const u8* p = reinterpret_cast<const u8*>(pc);
    std::size_t i = 0;
    if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xC4) i = 4;
    else if (p[0] == 0x48 && p[1] == 0x81 && p[2] == 0xC4) i = 7;
    else if (p[0] == 0x48 && p[1] == 0x8D && p[2] == 0x64 && p[3] == 0x24) i = 5;
    else if (p[0] == 0x48 && p[1] == 0x8D && p[2] == 0xA4 && p[3] == 0x24) i = 8;
    for (;;) {
        if (p[i] >= 0x58 && p[i] <= 0x5F) { i += 1; continue; }
        if ((p[i] == 0x41) && p[i + 1] >= 0x58 && p[i + 1] <= 0x5F) { i += 2; continue; }
        break;
    }
    if (p[i] == 0xC3 || (p[i] == 0xF3 && p[i + 1] == 0xC3) || p[i] == 0xC2) { off_after = i; return true; }
    if (p[i] == 0xFF && p[i + 1] == 0x25) { off_after = i; return true; }
    if (p[i] == 0x48 && p[i + 1] == 0xFF && p[i + 2] == 0x25) { off_after = i; return true; }
    if (p[i] == 0xE9) {
        const U target = pc + i + 5 + static_cast<U>(static_cast<i64>(static_cast<i32>(ld32(pc + i + 1))));
        const U ib = fn_base(fn);
        if (target < ib + fn->begin || target >= ib + fn->end) { off_after = i; return true; }
    }
    return false;
}
static void emulate_epilogue(UContext& k) {
    const U pc = k.rip;
    const u8* p = reinterpret_cast<const u8*>(pc);
    std::size_t i = 0;
    U& rsp = k.r[4];
    if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xC4) { rsp += static_cast<U>(static_cast<i64>(static_cast<int8_t>(p[3]))); i = 4; }
    else if (p[0] == 0x48 && p[1] == 0x81 && p[2] == 0xC4) { rsp += static_cast<U>(static_cast<i64>(static_cast<i32>(ld32(pc + 3)))); i = 7; }
    else if (p[0] == 0x48 && p[1] == 0x8D && p[2] == 0x64 && p[3] == 0x24) { rsp += static_cast<U>(static_cast<i64>(static_cast<int8_t>(p[4]))); i = 5; }
    else if (p[0] == 0x48 && p[1] == 0x8D && p[2] == 0xA4 && p[3] == 0x24) { rsp += static_cast<U>(static_cast<i64>(static_cast<i32>(ld32(pc + 4)))); i = 8; }
    for (;;) {
        if (p[i] >= 0x58 && p[i] <= 0x5F) { k.r[p[i] - 0x58] = ld64(rsp); rsp += 8; i += 1; continue; }
        if (p[i] == 0x41 && p[i + 1] >= 0x58 && p[i + 1] <= 0x5F) { k.r[8 + p[i + 1] - 0x58] = ld64(rsp); rsp += 8; i += 2; continue; }
        break;
    }
    k.rip = ld64(rsp);
    rsp += 8;
}

// Unwind one frame. Returns the language handler RVA (0 if none applies); sets establisher frame.
static u32 virtual_unwind(u32 handler_type, const RtFn* fn, UContext& k, U& handler_data, U& establisher) {
    const U pc = k.rip;
    const U ib = fn_base(fn);
    U ui = ib + fn->unwind;
    if (fn->unwind & 1) ui = ib + ld32(ib + (fn->unwind & ~1u) + 8);  // indirect (rare)
    const u8 flags0 = ld8(ui) >> 3;
    const u8 frame_reg = ld8(ui + 3) & 15, frame_off = ld8(ui + 3) >> 4;
    const U pc_off = pc - (ib + fn->begin);
    // Establisher frame
    if (frame_reg) {
        // the frame register is established once the SET_FPREG code has been executed
        bool set = pc_off >= ld8(ui + 1);
        if (!set) {
            const u8 n = ld8(ui + 2);
            for (u8 i = 0; i < n; ++i) {
                const U code = ui + 4 + 2 * i;
                if ((ld8(code + 1) & 15) == 3 && pc_off >= ld8(code)) { set = true; break; }
            }
        }
        establisher = set ? k.r[frame_reg] - 16 * static_cast<U>(frame_off) : k.r[4];
    } else establisher = k.r[4];
    U after;
    if (pc_off >= ld8(ui + 1) && in_epilogue(pc, fn, after)) {
        emulate_epilogue(k);
        handler_data = 0;
        return 0;
    }
    bool primary = true;
    bool machframe = false;
    const RtFn* cur = fn;
    U cui = ui;
    for (;;) {
        const u8 n = ld8(cui + 2);
        const u8 freg = ld8(cui + 3) & 15, foff = ld8(cui + 3) >> 4;
        for (u8 i = 0; i < n;) {
            const U code = cui + 4 + 2 * i;
            const u8 off = ld8(code), op = ld8(code + 1) & 15, info = ld8(code + 1) >> 4;
            int slots = 1;
            switch (op) {
            case 1: slots = info ? 3 : 2; break;
            case 4: case 8: slots = 2; break;
            case 5: case 9: slots = 3; break;
            default: break;
            }
            if (primary && off > pc_off) { i += slots; continue; }  // not yet executed in the prolog
            U& rsp = k.r[4];
            switch (op) {
            case 0: k.r[info] = ld64(rsp); rsp += 8; break;                               // PUSH_NONVOL
            case 1: rsp += info ? ld32(code + 2) : static_cast<U>(ld16(code + 2)) * 8; break; // ALLOC_LARGE
            case 2: rsp += static_cast<U>(info) * 8 + 8; break;                            // ALLOC_SMALL
            case 3: rsp = k.r[freg] - 16 * static_cast<U>(foff); break;                     // SET_FPREG
            case 4: k.r[info] = ld64(rsp + static_cast<U>(ld16(code + 2)) * 8); break;      // SAVE_NONVOL
            case 5: k.r[info] = ld64(rsp + ld32(code + 2)); break;                          // SAVE_NONVOL_FAR
            case 6: case 7: break;                                                          // EPILOG / SPARE (v2)
            case 8: { const U a = rsp + static_cast<U>(ld16(code + 2)) * 16; k.x[info].q[0] = ld64(a); k.x[info].q[1] = ld64(a + 8); break; }
            case 9: { const U a = rsp + ld32(code + 2); k.x[info].q[0] = ld64(a); k.x[info].q[1] = ld64(a + 8); break; }
            case 10:                                                                         // PUSH_MACHFRAME
                if (info) rsp += 8;
                k.rip = ld64(rsp);
                rsp = ld64(rsp + 24);
                machframe = true;
                break;
            default: break;
            }
            i += slots;
        }
        const u8 fl = ld8(cui) >> 3;
        if (!(fl & UNW_CHAININFO)) break;
        const U chained = cui + 4 + 2 * ((n + 1) & ~1);
        const u32 cb = ld32(chained + 8);
        cui = ib + cb;
        (void)cur;
        primary = false;
    }
    if (!machframe) { k.rip = ld64(k.r[4]); k.r[4] += 8; }
    if ((flags0 & handler_type) && !(flags0 & UNW_CHAININFO)) {
        const u8 n = ld8(ui + 2);
        const U h = ui + 4 + 2 * ((n + 1) & ~1);
        handler_data = h + 4;
        return ld32(h);
    }
    handler_data = 0;
    return 0;
}
static void unwind_leaf(UContext& k) { k.rip = ld64(k.r[4]); k.r[4] += 8; }

static void ctx_to_u(U ctx, UContext& k) {
    for (int i = 0; i < 16; ++i) k.r[i] = ld64(ctx + 0x78 + 8 * i);
    k.rip = ld64(ctx + 0xF8);
    for (int i = 0; i < 16; ++i) { k.x[i].q[0] = ld64(ctx + 0x1A0 + 16 * i); k.x[i].q[1] = ld64(ctx + 0x1A8 + 16 * i); }
}
static void u_to_ctx(const UContext& k, U ctx) {
    for (int i = 0; i < 16; ++i) st64(ctx + 0x78 + 8 * i, k.r[i]);
    st64(ctx + 0xF8, k.rip);
    for (int i = 0; i < 16; ++i) { st64(ctx + 0x1A0 + 16 * i, k.x[i].q[0]); st64(ctx + 0x1A8 + 16 * i, k.x[i].q[1]); }
}
// The bridge is entered with RSP pointing at the guest return address: the caller's
// state "after the call returns" is exact (RIP = return address, RSP = RSP+8).
static void caller_context(Ctx* c, UContext& k) {
    for (int i = 0; i < 16; ++i) k.r[i] = c->r[i];
    k.rip = ld64(c->r[4]);
    k.r[4] = c->r[4] + 8;
    for (int i = 0; i < 16; ++i) k.x[i] = c->x[i];
}

W32(K32, "RtlLookupFunctionEntry") {
    const U pc = arg(c, 0), base_out = arg(c, 1);
    const RtFn* f = lookup_fn(pc);
    if (base_out) st64(base_out, f ? fn_base(f) : 0);
    ret(c, reinterpret_cast<U>(f));
}
W32(K32, "RtlPcToFileHeader") {
    const U pc = arg(c, 0), out = arg(c, 1);
    const ImageRef* m = image_at(pc);
    const U b = m ? m->base : 0;
    st64(out, b);
    ret(c, b);
}
W32(K32, "RtlCaptureContext") {
    const U ctx = arg(c, 0);
    UContext k;
    caller_context(c, k);
    st32(ctx + 0x30, 0x10000F);  // CONTEXT_AMD64 | CONTROL | INTEGER | FLOATING_POINT
    st32(ctx + 0x34, c->mxcsr);
    st16(ctx + 0x38, 0x33); st16(ctx + 0x42, 0x2B);
    st32(ctx + 0x44, 0x202);
    st32(ctx + 0x118, c->mxcsr);  // FltSave.MxCsr
    u_to_ctx(k, ctx);
    ret_void(c);
}
W32(K32, "RtlVirtualUnwind") {
    const u32 type = static_cast<u32>(arg(c, 0));
    const U pc = arg(c, 2), fe = arg(c, 3), ctx = arg(c, 4), hdata = arg(c, 5), est = arg(c, 6), ptrs = arg(c, 7);
    static bool warned = false;
    if (ptrs && !warned) { warned = true; log("RtlVirtualUnwind: ContextPointers are not filled (not used by this runtime's callers)"); }
    UContext k;
    ctx_to_u(ctx, k);
    k.rip = pc;
    U hd = 0, ef = 0;
    const u32 h = virtual_unwind(type, reinterpret_cast<const RtFn*>(fe), k, hd, ef);
    u_to_ctx(k, ctx);
    if (hdata) st64(hdata, hd);
    if (est) st64(est, ef);
    ret(c, h ? fn_base(reinterpret_cast<const RtFn*>(fe)) + h : 0);
}
W32(K32, "RtlCaptureStackBackTrace") {
    const u32 skip = static_cast<u32>(arg(c, 0)), want = static_cast<u32>(arg(c, 1));
    const U out = arg(c, 2), hash = arg(c, 3);
    UContext k;
    caller_context(c, k);
    u32 n = 0, idx = 0;
    U h = 0;
    for (int guard = 0; guard < 512 && n < want; ++guard) {
        if (!image_at(k.rip)) break;  // left the guest images (sentinel / host)
        if (idx++ >= skip) { st64(out + 8 * n, k.rip); h += k.rip; ++n; }
        const RtFn* f = lookup_fn(k.rip);
        U hd, ef;
        if (f) virtual_unwind(0, f, k, hd, ef); else unwind_leaf(k);
    }
    if (hash) st32(hash, static_cast<u32>(h));
    ret(c, n);
}

// ---------------------------------------------------------------------------- RaiseException
static bool plausible(U p, U align = 8) { return p >= 0x10000 && p < (U(1) << 47) && (p & (align - 1)) == 0; }
static std::string managed_string(U s) {
    if (!plausible(s)) return "<null>";
    const u32 len = ld32(s + 0x10);
    if (len > 4096) return "<bad string>";
    return w2u(s + 0x14, len);
}
static void describe_cxx_exception(U params) {
    const U obj = ld64(params + 8), throw_info = ld64(params + 16), image = ld64(params + 24);
    if (!plausible(throw_info, 4) || !plausible(image)) { log("  C++ exception: ThrowInfo unavailable"); return; }
    const u32 cta = ld32(throw_info + 12);
    if (!cta) return;
    const U arr = image + cta;
    const u32 n = ld32(arr);
    for (u32 i = 0; i < n && i < 8; ++i) {
        const U ct = image + ld32(arr + 4 + 4 * i);
        const U td = image + ld32(ct + 4);
        log("  C++ exception type[%u]: %s", i, reinterpret_cast<const char*>(td + 16));
    }
    const U td0 = image + ld32(image + ld32(arr + 4) + 4);
    const char* name0 = reinterpret_cast<const char*>(td0 + 16);
    if (std::strstr(name0, "Il2CppExceptionWrapper") && plausible(obj)) {
        const U ex = ld64(obj);  // Il2CppExceptionWrapper { Il2CppException* ex; }
        if (plausible(ex)) {
            const U klass = ld64(ex);
            if (plausible(klass)) {
                const U nm = ld64(klass + 0x10), ns = ld64(klass + 0x18);
                log("  managed exception: %s.%s", plausible(ns, 1) ? reinterpret_cast<const char*>(ns) : "?",
                    plausible(nm, 1) ? reinterpret_cast<const char*>(nm) : "?");
            }
            log("  message: %s", managed_string(ld64(ex + 0x18)).c_str());
        }
    }
}
// ---------------------------------------------------------------------------- managed exception trace (V20)
// Enabled by URM_TRACE_EH or by the file <app external files>/urm_trace_eh. Symbolizes guest frames with the
// game's own method table, read through the il2cpp API (MethodInfo::methodPointer @0) on first use.
static bool trace_eh() {
    static const bool on = [] {
        if (getenv("URM_TRACE_EH")) return true;
        char pkg[128] = {};
        if (FILE* f = std::fopen("/proc/self/cmdline", "rb")) { std::fread(pkg, 1, sizeof pkg - 1, f); std::fclose(f); }
        char path[256];
        std::snprintf(path, sizeof path, "/storage/emulated/0/Android/data/%s/files/urm_trace_eh", pkg);
        const bool r = access(path, F_OK) == 0;
        if (r) log("managed exception trace enabled (%s)", path);
        return r;
    }();
    return on;
}

static std::vector<std::pair<U, std::string>>* g_methods;
static std::mutex g_methods_mu;
static void build_method_table() {
    auto call = [](const char* n, std::initializer_list<U> a) {
        U v[4] = {};
        int i = 0;
        for (U x : a) v[i++] = x;
        return invoke_guest(export_addr(n), v, i);
    };
    auto* t = new std::vector<std::pair<U, std::string>>();
    // trace mode: the game's own instance field layout (Class<TAB>offset<TAB>field<TAB>type) for SG.* classes
    char fpkg[128] = {};
    if (FILE* f = std::fopen("/proc/self/cmdline", "rb")) { std::fread(fpkg, 1, sizeof fpkg - 1, f); std::fclose(f); }
    char fpath[256];
    std::snprintf(fpath, sizeof fpath, "/storage/emulated/0/Android/data/%s/files/urm_fields.txt", fpkg);
    FILE* ff = std::fopen(fpath, "w");
    const U dom = call("il2cpp_domain_get", {});
    alignas(8) U count = 0;
    const U arr = call("il2cpp_domain_get_assemblies", {dom, reinterpret_cast<U>(&count)});
    for (U i = 0; i < count; ++i) {
        const U img = call("il2cpp_assembly_get_image", {ld64(arr + 8 * i)});
        const U n = call("il2cpp_image_get_class_count", {img});
        for (U j = 0; j < n; ++j) {
            const U k = call("il2cpp_image_get_class", {img, j});
            if (!k) continue;
            const U nm = call("il2cpp_class_get_name", {k}), ns = call("il2cpp_class_get_namespace", {k});
            std::string cls = ns && ld8(ns) ? std::string(reinterpret_cast<const char*>(ns)) + "." : std::string();
            cls += nm ? reinterpret_cast<const char*>(nm) : "?";
            if (ff && cls.compare(0, 3, "SG.") == 0) {
                alignas(8) U fit = 0;
                while (const U fld = call("il2cpp_class_get_fields", {k, reinterpret_cast<U>(&fit)})) {
                    const U fn = call("il2cpp_field_get_name", {fld});
                    const U off = call("il2cpp_field_get_offset", {fld});
                    const U ty = call("il2cpp_field_get_type", {fld});
                    const U tn = ty ? call("il2cpp_type_get_name", {ty}) : 0;
                    std::fprintf(ff, "%s\t%#llx\t%s\t%s\n", cls.c_str(), static_cast<unsigned long long>(off),
                                 fn ? reinterpret_cast<const char*>(fn) : "?", tn ? reinterpret_cast<const char*>(tn) : "?");
                }
            }
            alignas(8) U iter = 0;
            while (const U m = call("il2cpp_class_get_methods", {k, reinterpret_cast<U>(&iter)})) {
                const U ptr = ld64(m), mn = ld64(m + 0x18);
                if (ptr >= g_img && ptr < g_img + g_image.size)
                    t->emplace_back(ptr, cls + "::" + (mn ? reinterpret_cast<const char*>(mn) : "?"));
            }
        }
    }
    if (ff) std::fclose(ff);
    std::sort(t->begin(), t->end());
    log("managed symbolizer: %zu methods", t->size());
    // trace mode: also keep the table next to the flag file (rva<TAB>Class::Method), for offline analysis
    char pkg[128] = {};
    if (FILE* f = std::fopen("/proc/self/cmdline", "rb")) { std::fread(pkg, 1, sizeof pkg - 1, f); std::fclose(f); }
    char path[256];
    std::snprintf(path, sizeof path, "/storage/emulated/0/Android/data/%s/files/urm_methods.txt", pkg);
    if (FILE* f = std::fopen(path, "w")) {
        for (const auto& e : *t) std::fprintf(f, "%llx\t%s\n", static_cast<unsigned long long>(e.first - g_img), e.second.c_str());
        std::fclose(f);
    }
    g_methods = t;
}
static const char* managed_name(U pc) {
    {
        std::lock_guard<std::mutex> lk(g_methods_mu);
        if (!g_methods) build_method_table();
    }
    auto it = std::upper_bound(g_methods->begin(), g_methods->end(), pc,
                               [](U v, const std::pair<U, std::string>& e) { return v < e.first; });
    if (it == g_methods->begin()) return nullptr;
    --it;
    return pc - it->first < 0x20000 ? it->second.c_str() : nullptr;
}

// ---------------------------------------------------------------------------- SEH dispatch
// EXCEPTION_RECORD64: Code @0, Flags @4, Record @8, Address @16, NumberParameters @24, Information[15] @32
// DISPATCHER_CONTEXT: ControlPc 0, ImageBase 8, FunctionEntry 16, EstablisherFrame 24, TargetIp 32,
//                     ContextRecord 40, LanguageHandler 48, HandlerData 56, HistoryTable 64, ScopeIndex 72
enum : u32 { EXC_NONCONTINUABLE = 1, EXC_UNWINDING = 2, EXC_EXIT_UNWIND = 4, EXC_TARGET_UNWIND = 0x20,
             STATUS_UNWIND_CONSOLIDATE = 0x80000029u, STATUS_UNWIND = 0xC0000027u };
enum : U { DISP_CONTINUE_EXECUTION = 0, DISP_CONTINUE_SEARCH = 1, DISP_NESTED = 2, DISP_COLLIDED = 3 };
static constexpr std::size_t CONTEXT_SIZE = 0x4D0;

// Each active dispatch remembers the context of the RaiseException caller: when a walk started
// inside a language handler reaches the handler's sentinel frame, it continues from there (this
// is what walking through RtlDispatchException/KiUserExceptionDispatcher achieves on Windows).
struct DispatchFrame { UContext origin; U handler_sp; DispatchFrame* prev; };
static thread_local DispatchFrame* t_dispatch = nullptr;

static bool step(UContext& k, u32 handler_type, const RtFn*& fn, u32& handler, U& hdata, U& ef, UContext& before) {
    // Unwind one frame; transparently cross a dispatcher boundary (sentinel return address 0).
    for (;;) {
        if (image_at(k.rip)) break;
        if (k.rip != 0) return false;
        // Sentinel of a handler call. With nested dispatches (an exception raised while another one is being
        // handled) the walk may already have left the inner handler calls: the owner of this sentinel is the
        // innermost dispatch whose handler call region (below handler_sp) still contains the current rsp.
        DispatchFrame* d = t_dispatch;
        while (d && k.r[4] > d->handler_sp) d = d->prev;
        if (!d) return false;
        k = d->origin;  // leave the handler invocation: continue at the frame that raised
    }
    before = k;
    fn = lookup_fn(k.rip);
    if (!fn) { unwind_leaf(k); handler = 0; hdata = 0; ef = before.r[4]; return true; }
    handler = virtual_unwind(handler_type, fn, k, hdata, ef);
    return true;
}
static U make_dc(U dc, const UContext& before, const RtFn* fn, U ef, U target_ip, U ctxrec, u32 handler, U hdata) {
    std::memset(reinterpret_cast<void*>(dc), 0, 80);
    const U ib = fn_base(fn);
    st64(dc, before.rip); st64(dc + 8, ib); st64(dc + 16, reinterpret_cast<U>(fn)); st64(dc + 24, ef);
    st64(dc + 32, target_ip); st64(dc + 40, ctxrec); st64(dc + 48, ib + handler); st64(dc + 56, hdata);
    return dc;
}

[[noreturn]] static void resume_at(Ctx* c, const UContext& k) {
    const ImageRef* m = image_at(k.rip);
    const U rva = m ? k.rip - m->base : 0;
    if (!m || !std::binary_search(m->resume, m->resume + m->nresume, static_cast<u32>(rva))) {
        char msg[192];
        std::snprintf(msg, sizeof msg, "EH resume at %s+%#llx: not a translated continuation point",
                      m ? m->name : "?", (unsigned long long)rva);
        fatal(c, m && m->base == g_img ? rva : 0, msg);
    }
    GuestResume g;
    g.rva = rva;
    g.base = m->base;
    for (int i = 0; i < 16; ++i) { g.r[i] = k.r[i]; g.x[i] = k.x[i]; }
    g.mxcsr = c->mxcsr;
    throw g;
}

static void managed_backtrace(Ctx* c) {
    UContext k;
    caller_context(c, k);
    for (int depth = 0; depth < 48; ++depth) {
        const U pc = k.rip;
        if (pc >= g_img && pc < g_img + g_image.size) {
            const char* m = managed_name(pc);
            log("    at %s%s%s", describe_rva(pc - g_img), m ? "  " : "", m ? m : "");
            // V20 input diagnosis: the AirlockInput whose _playerInput (+0x38) is null; rdi is `this` in Update
            static std::atomic<int> dumped{0};
            if (m && std::strstr(m, "AirlockInput::Update") && dumped.fetch_add(1) < 2) {
                const U self = k.r[7];
                auto cls = [](U obj) -> std::string {
                    if (!obj) return "null";
                    const U kl = ld64(obj) & ~U(1);
                    const U nm = kl ? ld64(kl + 0x10) : 0, ns = kl ? ld64(kl + 0x18) : 0;
                    std::string s = ns && ld8(ns) ? std::string(reinterpret_cast<const char*>(ns)) + "." : std::string();
                    return s + (nm ? reinterpret_cast<const char*>(nm) : "?");
                };
                log("      this=%#llx (%s) cachedPtr=%#llx", (unsigned long long)self, cls(self).c_str(), (unsigned long long)ld64(self + 0x10));
                for (U off = 0x28; off <= 0x50; off += 8) {
                    const U v = ld64(self + off);
                    log("      +%#llx = %#llx %s", (unsigned long long)off, (unsigned long long)v, cls(v).c_str());
                }
                // the two other null checks in Update: TypeInfo slots 0x4865468 (static[0] -> +0x170, a ButtonControl)
                // and 0x4808120 (read by 0x2389570, static[0] -> +0x178)
                for (U slot : {U(0x4865468), U(0x4808120)}) {
                    const U kl = ld64(g_img + slot);
                    const U nm = kl ? ld64(kl + 0x10) : 0, ns = kl ? ld64(kl + 0x18) : 0;
                    const U st = kl ? ld64(kl + 0xb8) : 0;
                    const U cur = st ? ld64(st) : 0;
                    log("      TypeInfo slot %#llx = %s%s%s static[0]=%#llx %s", (unsigned long long)slot,
                        ns ? reinterpret_cast<const char*>(ns) : "", ns && ld8(ns) ? "." : "", nm ? reinterpret_cast<const char*>(nm) : "?",
                        (unsigned long long)cur, cls(cur).c_str());
                }
                // the Input System's current devices, by name (static <current>k__BackingField)
                auto call = [](const char* n, std::initializer_list<U> a) {
                    U v[4] = {}; int i = 0; for (U x : a) v[i++] = x; return invoke_guest(export_addr(n), v, i);
                };
                const U dom = call("il2cpp_domain_get", {});
                const U asmb = call("il2cpp_domain_assembly_open", {dom, reinterpret_cast<U>("Unity.InputSystem")});
                const U img = asmb ? call("il2cpp_assembly_get_image", {asmb}) : 0;
                for (const char* dev : {"Keyboard", "Mouse", "Pointer", "Touchscreen", "Gamepad", "Pen", "Joystick"}) {
                    const U kl = img ? call("il2cpp_class_from_name", {img, reinterpret_cast<U>("UnityEngine.InputSystem"), reinterpret_cast<U>(dev)}) : 0;
                    const U st = kl ? ld64(kl + 0xb8) : 0;
                    U cur = 0;
                    const U fld = kl ? call("il2cpp_class_get_field_from_name", {kl, reinterpret_cast<U>("<current>k__BackingField")}) : 0;
                    if (fld && st) cur = ld64(st + call("il2cpp_field_get_offset", {fld}));
                    log("      InputSystem %s.current = %#llx %s", dev, (unsigned long long)cur, cls(cur).c_str());
                }
            }
        }
        else if (const ImageRef* im = image_at(pc)) {
            log("    at %s+%#llx", im->name, (unsigned long long)(pc - im->base));
        }
        const RtFn* fn; u32 h; U hd, ef; UContext before;
        if (!step(k, 0, fn, h, hd, ef, before)) break;
    }
}

static void raise_dispatch(Ctx* c, U er) {
    UContext origin;
    caller_context(c, origin);
    alignas(16) u8 ctxbuf[CONTEXT_SIZE];
    alignas(16) u8 dcbuf[80];
    const U ctxrec = reinterpret_cast<U>(ctxbuf), dc = reinterpret_cast<U>(dcbuf);
    std::memset(ctxbuf, 0, sizeof ctxbuf);
    st32(ctxrec + 0x30, 0x10001F);
    u_to_ctx(origin, ctxrec);
    DispatchFrame df{origin, c->r[4], t_dispatch};
    UContext k = origin;
    for (int depth = 0; depth < 4096; ++depth) {
        const RtFn* fn; u32 h; U hd, ef; UContext before;
        if (!step(k, UNW_EHANDLER, fn, h, hd, ef, before)) break;
        if (!h) continue;
        make_dc(dc, before, fn, ef, 0, ctxrec, h, hd);
        df.handler_sp = c->r[4];
        U disp;
        {
            // restored on normal return and when a resume (GuestResume) propagates through this frame
            struct Guard { DispatchFrame* prev; ~Guard() { t_dispatch = prev; } } guard{df.prev};
            t_dispatch = &df;
            const U a[4] = {er, ef, ctxrec, dc};
            disp = invoke_guest(fn_base(fn) + h, a, 4) & 0xFFFFFFFF;
        }
        if (disp == DISP_CONTINUE_SEARCH) continue;
        if (disp == DISP_CONTINUE_EXECUTION) {
            if (ld32(er + 4) & EXC_NONCONTINUABLE) fatal(c, 0, "handler continued a non-continuable exception");
            ctx_to_u(ctxrec, k);
            resume_at(c, k);
        }
        fatal(c, 0, "nested/collided exception dispositions are not implemented");
    }
    log("unhandled exception %#x: no guest frame handled it", ld32(er));
    fatal(c, 0, "unhandled structured exception");
}

W32(K32, "RaiseException") {
    const u32 code = static_cast<u32>(arg(c, 0)), flags = static_cast<u32>(arg(c, 1));
    u32 nparams = static_cast<u32>(arg(c, 2));
    const U params = arg(c, 3);
    const U ret_addr = ld64(c->r[4]);
    if (code == 0x406D1388u) {
        // MSVC "set thread name": meant for an attached debugger, swallowed by the raiser's own __except.
        if (nparams >= 3 && params && ld32(params) == 0x1000 && plausible(ld64(params + 8), 1)) {
            const std::string name = a2u(ld64(params + 8));
            pthread_setname_np(pthread_self(), name.substr(0, 15).c_str());
        }
        ret_void(c);
        return;
    }
    if (nparams > 15) nparams = 15;
    alignas(16) u8 erbuf[152];
    const U er = reinterpret_cast<U>(erbuf);
    std::memset(erbuf, 0, sizeof erbuf);
    st32(er, code); st32(er + 4, flags & EXC_NONCONTINUABLE); st64(er + 16, ret_addr); st32(er + 24, nparams);
    for (u32 i = 0; i < nparams; ++i) st64(er + 32 + 8 * i, ld64(params + 8 * i));
    if (trace_eh()) {
        static std::atomic<int> traced{0};
        if (traced.fetch_add(1) < 300) {
            log("RaiseException(%#x) from %s", code, ret_addr >= g_img ? describe_rva(ret_addr - g_img) : "?");
            if (code == 0xE06D7363u && nparams >= 3) {
                describe_cxx_exception(params);
                managed_backtrace(c);
            }
        }
    }
    raise_dispatch(c, er);
}

// V20 diagnostic: native frames of this thread (which library called back into the guest).
static void native_backtrace_log() {
    struct State { int n; };
    State st{0};
    _Unwind_Backtrace([](_Unwind_Context* uc, void* arg) -> _Unwind_Reason_Code {
        auto* s = static_cast<State*>(arg);
        const uintptr_t pc = _Unwind_GetIP(uc);
        Dl_info info{};
        if (pc && dladdr(reinterpret_cast<void*>(pc), &info)) {
            const char* lib = info.dli_fname ? std::strrchr(info.dli_fname, '/') : nullptr;
            log("  native #%d %s+%#lx (%s)", s->n, lib ? lib + 1 : "?", static_cast<unsigned long>(pc - reinterpret_cast<uintptr_t>(info.dli_fbase)),
                info.dli_sname ? info.dli_sname : "");
        }
        return ++s->n < 40 ? _URC_NO_REASON : _URC_END_OF_STACK;
    }, &st);
}

static void unwind_ex(Ctx* c, U target_frame, U target_ip, U er_in, U retval, U hist) {
    UContext k;
    caller_context(c, k);
    alignas(16) u8 erbuf[152];
    U er = er_in;
    if (!er) {
        er = reinterpret_cast<U>(erbuf);
        std::memset(erbuf, 0, sizeof erbuf);
        st32(er, STATUS_UNWIND);
        st64(er + 16, k.rip);
    }
    st32(er + 4, ld32(er + 4) | EXC_UNWINDING | (target_frame ? 0 : EXC_EXIT_UNWIND));
    alignas(16) u8 ctxbuf[CONTEXT_SIZE];
    alignas(16) u8 dcbuf[80];
    const U ctxrec = reinterpret_cast<U>(ctxbuf), dc = reinterpret_cast<U>(dcbuf);
    std::memset(ctxbuf, 0, sizeof ctxbuf);
    st32(ctxrec + 0x30, 0x10001F);
    for (int depth = 0; depth < 4096; ++depth) {
        const RtFn* fn; u32 h; U hd, ef; UContext before;
        if (!step(k, UNW_UHANDLER, fn, h, hd, ef, before)) {
            // V20 diagnostic: which exception, which target, where the walk stopped.
            log("RtlUnwindEx: target frame %#llx ip %s not reached; walk stopped at rsp %#llx rip %#llx (depth %d), thread stack [%#llx, %#llx)",
                static_cast<unsigned long long>(target_frame), target_ip >= g_img ? describe_rva(target_ip - g_img) : "?",
                static_cast<unsigned long long>(k.r[4]), static_cast<unsigned long long>(k.rip), depth,
                static_cast<unsigned long long>(c->thread ? c->thread->stack_lo : 0), static_cast<unsigned long long>(c->thread ? c->thread->stack_hi : 0));
            if (ld32(er) == 0xE06D7363u && ld32(er + 24) >= 3) describe_cxx_exception(er + 32);
            else log("  exception code %#x", ld32(er));
            for (U i = 0; i < ld32(er + 24) && i < 15; ++i) {
                const U v = ld64(er + 32 + 8 * i);
                log("  er.info[%llu] = %#llx%s", static_cast<unsigned long long>(i), static_cast<unsigned long long>(v),
                    v >= g_img && v < g_img + g_image.size ? describe_rva(v - g_img) : "");
                // STATUS_UNWIND_CONSOLIDATE carries the original EXCEPTION_RECORD among its parameters
                if (v && plausible(v, 8) && c->thread && v >= c->thread->stack_lo && v + 152 <= c->thread->stack_hi && ld32(v) == 0xE06D7363u && ld32(v + 24) >= 3 && ld32(v + 24) <= 15) {
                    log("  original C++ exception record at info[%llu]:", static_cast<unsigned long long>(i));
                    describe_cxx_exception(v + 32);
                }
            }
            for (DispatchFrame* d = t_dispatch; d; d = d->prev)
                log("  dispatch frame: raised at %s rsp %#llx, handler_sp %#llx",
                    d->origin.rip >= g_img ? describe_rva(d->origin.rip - g_img) : "?",
                    static_cast<unsigned long long>(d->origin.r[4]), static_cast<unsigned long long>(d->handler_sp));
            for (U a = k.r[4]; a < target_frame + 0x200 && a < (c->thread ? c->thread->stack_hi : a + 1); a += 8) {
                const U v = ld64(a);
                if (v >= g_img && v < g_img + g_image.size) log("  above sentinel [%#llx] -> %s", static_cast<unsigned long long>(a), describe_rva(v - g_img));
            }
            native_backtrace_log();
            fatal(c, 0, "RtlUnwindEx: target frame not found on the guest stack");
        }
        const bool target = target_frame && ef == target_frame;
        if (target) st32(er + 4, ld32(er + 4) | EXC_TARGET_UNWIND);
        if (h) {
            u_to_ctx(before, ctxrec);
            make_dc(dc, before, fn, ef, target_ip, ctxrec, h, hd);
            st64(dc + 64, hist);
            const U a[4] = {er, ef, ctxrec, dc};
            const U disp = invoke_guest(fn_base(fn) + h, a, 4) & 0xFFFFFFFF;
            if (disp != DISP_CONTINUE_SEARCH) fatal(c, 0, "RtlUnwindEx: collided unwind is not implemented");
        }
        if (target) {
            UContext t = before;
            t.r[0] = retval;
            if (ld32(er) == STATUS_UNWIND_CONSOLIDATE && ld32(er + 24) >= 1) {
                // consolidation callback (e.g. __CxxCallCatchBlock): runs the catch funclet, returns continuation
                const U cb = ld64(er + 32);
                const U a[1] = {er};
                t.rip = invoke_guest(cb, a, 1);
            } else {
                t.rip = target_ip;
            }
            resume_at(c, t);
        }
    }
    fatal(c, 0, "RtlUnwindEx: walk did not terminate");
}
W32(K32, "RtlUnwindEx") { unwind_ex(c, arg(c, 0), arg(c, 1), arg(c, 2), arg(c, 3), arg(c, 5)); }
W32(K32, "RtlUnwind") { unwind_ex(c, arg(c, 0), arg(c, 1), arg(c, 2), arg(c, 3), 0); }

// il2cpp_class_from_name that found nothing (trace mode): which image, namespace and class, at most 300 lines
void trace_class_lookup_miss(U image, U ns, U name) {
    if (!trace_eh()) return;
    static std::atomic<int> n{0};
    const U in = image ? invoke_guest(export_addr("il2cpp_image_get_name"), &image, 1) : 0;
    // libunity probes every engine module for optional native-bound types at startup: expected, not logged
    if (in) {
        const char* s = reinterpret_cast<const char*>(in);
        const std::size_t l = std::strlen(s);
        if (std::strncmp(s, "UnityEngine.", 12) == 0 && l > 10 && std::strcmp(s + l - 10, "Module.dll") == 0) return;
    }
    if (n.fetch_add(1) >= 300) return;
    log("class lookup miss: [%s] %s%s%s", in ? reinterpret_cast<const char*>(in) : "?",
        ns ? reinterpret_cast<const char*>(ns) : "", ns && ld8(ns) ? "." : "", name ? reinterpret_cast<const char*>(name) : "?");
}

// Debug.Log trace (with the managed exception trace on): a log line containing "error" (any case) gets the
// managed call stack of the code that logged it, at most 6 times per distinct message.
void trace_log_message(Ctx* c, U str) {
    if (!trace_eh() || !str) return;
    const u32 n = ld32(str + 0x10);
    std::string m;
    for (u32 i = 0; i < n && i < 200; ++i) { const u16 ch = ld16(str + 0x14 + 2 * i); m.push_back(ch < 0x80 ? static_cast<char>(ch) : '?'); }
    std::string low = m;
    for (char& ch : low) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    if (low.find("error") == std::string::npos) return;
    static std::mutex mu;
    static std::map<std::string, int>* seen = new std::map<std::string, int>();
    {
        std::lock_guard<std::mutex> l(mu);
        if ((*seen)[m]++ >= 6) return;
    }
    log("Debug.Log \"%s\" from:", m.c_str());
    managed_backtrace(c);
}

} // namespace urm
