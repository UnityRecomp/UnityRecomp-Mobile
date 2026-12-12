// Device boot test for the recompiled libil2cpp.so (Among Us 3D GameAssembly).
// Loads the library with dlopen exactly as libunity would, and drives the real
// il2cpp C API with the game's original global-metadata.dat:
//   register_log_callback -> set_data_dir -> il2cpp_init -> domain/assemblies/images/classes.
// Every stage prints a STAGE line; the last line is PASS/FAIL. Nothing is simulated:
// a missing translation or bridge aborts inside the library with its own diagnostic.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdarg>
#include <ctime>
#include <dlfcn.h>
#include <initializer_list>
#include <string>
#include <unistd.h>

static void* g_lib;
template <class F> static F sym(const char* n) {
    void* p = dlsym(g_lib, n);
    if (!p) { std::printf("FAIL: libil2cpp.so does not export %s\n", n); std::exit(2); }
    return reinterpret_cast<F>(p);
}
// --dump-class <namespace> <name>...: method names, parameter counts and GameAssembly RVAs of the given classes
// (and their nested types), read from the real runtime. Used to locate code for static analysis (V19).
static void dump_class_methods(void* klass, unsigned long long base, int depth) {
    auto class_name = sym<const char* (*)(void*)>("il2cpp_class_get_name");
    auto class_ns = sym<const char* (*)(void*)>("il2cpp_class_get_namespace");
    auto methods = sym<void* (*)(void*, void**)>("il2cpp_class_get_methods");
    auto method_name = sym<const char* (*)(void*)>("il2cpp_method_get_name");
    auto argc = sym<unsigned (*)(void*)>("il2cpp_method_get_param_count");
    auto nested = sym<void* (*)(void*, void**)>("il2cpp_class_get_nested_types");
    auto parent = sym<void* (*)(void*)>("il2cpp_class_get_parent");
    void* par = parent(klass);
    std::printf("DUMP-CLASS %*s%s.%s : %s\n", depth * 2, "", class_ns(klass), class_name(klass), par ? class_name(par) : "-");
    void* it = nullptr;
    while (void* m = methods(klass, &it)) {
        const unsigned long long ptr = *reinterpret_cast<unsigned long long*>(m);  // MethodInfo::methodPointer
        // The image is mapped anonymously by the URM loader: subtract the base from its "mapped at" log line.
        std::printf("DUMP-METHOD %*s%s/%u ptr=%#llx\n", depth * 2, "", method_name(m), argc(m), ptr);
        (void)base;
    }
    void* nit = nullptr;
    while (void* n = nested(klass, &nit)) dump_class_methods(n, base, depth + 1);
}
static void log_cb(const char* msg) { std::printf("il2cpp-log: %s\n", msg); std::fflush(stdout); }

static bool test_audio_bindings(void* image) {
    if (!image) return false;
    auto from_name = sym<void* (*)(void*, const char*, const char*)>("il2cpp_class_from_name");
    auto nested = sym<void* (*)(void*, void**)>("il2cpp_class_get_nested_types");
    auto class_name = sym<const char* (*)(void*)>("il2cpp_class_get_name");
    auto declaring_type = sym<void* (*)(void*)>("il2cpp_class_get_declaring_type");
    void* outer = from_name(image, "UnityEngine", "AudioSettings");
    if (!outer) return false;
    void* mobile = nullptr;
    void* iter = nullptr;
    while (void* klass = nested(outer, &iter)) {
        if (std::strcmp(class_name(klass), "Mobile") == 0) mobile = klass;
    }
    if (!mobile || declaring_type(mobile) != outer) return false;

    auto methods = sym<void* (*)(void*, void**)>("il2cpp_class_get_methods");
    auto find = sym<void* (*)(void*, const char*, int)>("il2cpp_class_get_method_from_name");
    auto method_name = sym<const char* (*)(void*)>("il2cpp_method_get_name");
    auto method_class = sym<void* (*)(void*)>("il2cpp_method_get_declaring_type");
    auto argc = sym<unsigned (*)(void*)>("il2cpp_method_get_param_count");
    auto flags = sym<unsigned (*)(void*, unsigned*)>("il2cpp_method_get_flags");
    auto ret = sym<void* (*)(void*)>("il2cpp_method_get_return_type");
    auto param = sym<void* (*)(void*, unsigned)>("il2cpp_method_get_param");
    auto kind = sym<int (*)(void*)>("il2cpp_type_get_type");
    const char* getter_name = "InvokeIsStopAudioOutputOnMuteEnabled";
    const char* callback_name = "InvokeOnMuteStateChanged";
    void* getter = nullptr;
    void* callback = nullptr;
    void* method_iter = nullptr;
    while (void* m = methods(mobile, &method_iter)) {
        if (std::strcmp(method_name(m), getter_name) == 0) getter = m;
        if (std::strcmp(method_name(m), callback_name) == 0) callback = m;
    }
    if (!getter || !callback || method_class(getter) != mobile || method_class(callback) != mobile) return false;
    if (find(mobile, getter_name, 0) != getter || find(mobile, callback_name, -1) != callback ||
        find(mobile, callback_name, 0)) return false;
    constexpr int kVoid = 1, kBoolean = 2;
    constexpr unsigned kStatic = 0x10;
    if (argc(getter) != 0 || argc(callback) != 1 || !(flags(getter, nullptr) & kStatic) ||
        !(flags(callback, nullptr) & kStatic) || kind(ret(getter)) != kBoolean ||
        kind(ret(callback)) != kVoid || kind(param(callback, 0)) != kBoolean || param(callback, 1)) return false;

    auto invoke = sym<void* (*)(void*, void*, void**, void**)>("il2cpp_runtime_invoke");
    auto invoke_boxed = sym<void* (*)(void*, void*, void**, int, void**)>("il2cpp_runtime_invoke_convert_args");
    void* exc = nullptr;
    void* boxed_false = invoke(getter, nullptr, nullptr, &exc);
    if (exc || !boxed_false) return false;
    auto unbox = sym<void* (*)(void*)>("il2cpp_object_unbox");
    if (*static_cast<bool*>(unbox(boxed_false))) return false;
    bool mute = true;
    void* raw[] = {&mute};
    if (invoke(callback, nullptr, raw, &exc) || exc) return false;
    void* boxed[] = {boxed_false};
    return !invoke_boxed(callback, nullptr, boxed, 1, &exc) && !exc;
}

static bool test_nanosockets(void* image) {
    if (!image) return false;
    auto from_name = sym<void* (*)(void*, const char*, const char*)>("il2cpp_class_from_name");
    auto udp = from_name(image, "NanoSockets", "UDP");
    if (!udp) return false;
    auto methods = sym<void* (*)(void*, void**)>("il2cpp_class_get_methods");
    auto method_name = sym<const char* (*)(void*)>("il2cpp_method_get_name");
    auto param = sym<void* (*)(void*, unsigned)>("il2cpp_method_get_param");
    auto count = sym<unsigned (*)(void*)>("il2cpp_method_get_param_count");
    auto byref = sym<bool (*)(void*)>("il2cpp_type_is_byref");
    auto type_class = sym<void* (*)(void*)>("il2cpp_class_from_type");
    auto class_name = sym<const char* (*)(void*)>("il2cpp_class_get_name");
    auto invoke = sym<void* (*)(void*, void*, void**, void**)>("il2cpp_runtime_invoke");
    auto unbox = sym<void* (*)(void*)>("il2cpp_object_unbox");
    auto find = [&](const char* name, unsigned argc, bool address, bool buffer) -> void* {
        void* cursor = nullptr;
        while (void* method = methods(udp, &cursor)) {
            if (std::strcmp(method_name(method), name) || count(method) != argc) continue;
            if (address && !byref(param(method, 1))) continue;
            if (buffer && std::strcmp(class_name(type_class(param(method, 2))), "IntPtr")) continue;
            return method;
        }
        return nullptr;
    };
    bool success = true;
    auto call = [&](const char* name, unsigned argc, void** params, bool address = false, bool buffer = false) -> void* {
        void* method = find(name, argc, address, buffer);
        if (!method) {
            std::printf("NanoSockets method not found: %s\n", name);
            success = false;
            return nullptr;
        }
        void* exc = nullptr;
        void* boxed = invoke(method, nullptr, params, &exc);
        if (exc) {
            auto object_class = sym<void* (*)(void*)>("il2cpp_object_get_class");
            std::printf("NanoSockets %s raised %s\n", name, class_name(object_class(exc)));
            success = false;
            return nullptr;
        }
        return boxed ? unbox(boxed) : nullptr;
    };
    auto status = [&](const char* name, unsigned argc, void** args, bool address = false, bool buffer = false) {
        void* value = call(name, argc, args, address, buffer);
        return value ? *static_cast<std::int32_t*>(value) : -1;
    };
    if (status("Initialize", 0, nullptr) != 0) return false;
    int buffer_size = 32768;
    void* create[] = {&buffer_size, &buffer_size};
    auto sock = [&] {
        void* value = call("Create", 2, create);
        return value ? *static_cast<std::int64_t*>(value) : std::int64_t{-1};
    };
    std::int64_t rx = sock(), tx = sock();
    if (rx < 0 || tx < 0) return false;
    struct AddressTest {
        std::uint8_t bytes[18];
        std::uint8_t canary[2];
    } target{}, sender{};
    target.bytes[15] = 1; // ::1
    target.canary[0] = sender.canary[0] = 0xa5;
    target.canary[1] = sender.canary[1] = 0x5a;
    void* bind[] = {&rx, target.bytes};
    if (status("Bind", 2, bind, true) != 0 || status("GetAddress", 2, bind, true) != 0 ||
        (target.bytes[16] == 0 && target.bytes[17] == 0)) return false;
    void* nonblocking[] = {&rx};
    if (status("SetNonBlocking", 1, nonblocking) != 0) return false;
    const char payload[] = "urm nanosockets";
    const void* out = payload;
    char received[sizeof(payload)]{};
    void* in = received;
    int length = sizeof(payload);
    void* send[] = {&tx, target.bytes, &out, &length};
    void* receive[] = {&rx, sender.bytes, &in, &length};
    std::int64_t timeout = 1000;
    void* poll[] = {&rx, &timeout};
    if (status("Send", 4, send, true, true) != length || status("Poll", 2, poll) != 1 ||
        status("Receive", 4, receive, true, true) != length) return false;
    void* close_rx[] = {&rx};
    void* close_tx[] = {&tx};
    call("Destroy", 1, close_rx);
    call("Destroy", 1, close_tx);
    call("Deinitialize", 0, nullptr);
    return success && rx == 0 && tx == 0 && std::memcmp(payload, received, sizeof(payload)) == 0 &&
        target.canary[0] == 0xa5 && target.canary[1] == 0x5a &&
        sender.canary[0] == 0xa5 && sender.canary[1] == 0x5a;
}

// ---- V14.3 IL2CPP runtime probes ---------------------------------------------------------------------------
// Managed code from the game's own class libraries, run through the recompiled runtime: GC (main thread and a
// managed Thread created from a delegate), generic instantiation via reflection, invariant-culture number
// formatting/parsing (including denormals), UTF-8, Regex (System.dll), checked overflow, DateTime, Stopwatch.
// Each probe prints its observed value; nothing is assumed.
namespace probes {
struct Api {
    void* (*from_name)(void*, const char*, const char*);
    void* (*methods)(void*, void**);
    const char* (*mname)(void*);
    unsigned (*argc)(void*);
    unsigned (*flags)(void*, unsigned*);
    void* (*param)(void*, unsigned);
    char* (*tname)(void*);
    void* (*parent)(void*);
    void* (*invoke)(void*, void*, void**, void**);
    void* (*str_new)(const char*);
    unsigned short* (*chars)(void*);
    int (*slen)(void*);
    void* (*unbox)(void*);
    void* (*obj_class)(void*);
    const char* (*cname)(void*);
    void* (*box)(void*, void*);
    void* (*array_new)(void*, std::uintptr_t);
    unsigned (*alen)(void*);
    void* (*method_obj)(void*, void*);
    void* (*type_obj)(void*);
    void* (*class_type)(void*);
    void* (*object_new)(void*);
    void* (*virt)(void*, void*);
};
static Api A;
static int g_fail = 0, g_pass = 0;
static bool g_quiet = false;  // soak mode: only failures are printed

static void result(const char* name, bool ok, const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (!ok || !g_quiet) std::printf("PROBE %s %s %s\n", name, ok ? "PASS" : "FAIL", buf);
    (ok ? g_pass : g_fail)++;
}

static std::string str(void* s) {
    if (!s) return "<null>";
    std::string out;
    const unsigned short* c = A.chars(s);
    for (int i = 0, n = A.slen(s); i < n; ++i) out += c[i] < 128 ? static_cast<char>(c[i]) : '?';
    return out;
}

// Method by name, arity, static-ness and (optionally) parameter type names; searches the parent chain.
static void* method(void* klass, const char* name, unsigned argc, int want_static,
                    std::initializer_list<const char*> types = {}) {
    for (void* k = klass; k; k = A.parent(k)) {
        void* it = nullptr;
        while (void* m = A.methods(k, &it)) {
            if (std::strcmp(A.mname(m), name) != 0 || A.argc(m) != argc) continue;
            if (want_static >= 0 && ((A.flags(m, nullptr) & 0x10) != 0) != (want_static != 0)) continue;
            bool ok = true;
            unsigned i = 0;
            for (const char* t : types) {
                if (t && std::strcmp(A.tname(A.param(m, i)), t) != 0) { ok = false; break; }
                ++i;
            }
            if (ok) return m;
        }
    }
    std::printf("PROBE-LOOKUP-MISS %s.%s/%u static=%d\n", A.cname(klass), name, argc, want_static);
    return nullptr;
}

static void* call(void* m, void* obj, void** args, const char** exc_name) {
    if (!m) { *exc_name = "<method not found>"; return nullptr; }  // never hand a null MethodInfo to the runtime
    void* exc = nullptr;
    void* r = A.invoke(m, obj, args, &exc);
    *exc_name = exc ? A.cname(A.obj_class(exc)) : nullptr;
    return r;
}

template <class T> static T value(void* boxed, T fallback) { return boxed ? *static_cast<T*>(A.unbox(boxed)) : fallback; }

static constexpr std::size_t kArrayData = 32;  // Il2CppArray: object header 16, bounds 8, max_length 8

static void run(void* corlib, void* system) {
#define SYM(f, n) A.f = sym<decltype(A.f)>(n)
    SYM(from_name, "il2cpp_class_from_name"); SYM(methods, "il2cpp_class_get_methods");
    SYM(mname, "il2cpp_method_get_name"); SYM(argc, "il2cpp_method_get_param_count");
    SYM(flags, "il2cpp_method_get_flags"); SYM(param, "il2cpp_method_get_param");
    SYM(tname, "il2cpp_type_get_name"); SYM(parent, "il2cpp_class_get_parent");
    SYM(invoke, "il2cpp_runtime_invoke"); SYM(str_new, "il2cpp_string_new");
    SYM(chars, "il2cpp_string_chars"); SYM(slen, "il2cpp_string_length"); SYM(unbox, "il2cpp_object_unbox");
    SYM(obj_class, "il2cpp_object_get_class"); SYM(cname, "il2cpp_class_get_name");
    SYM(box, "il2cpp_value_box"); SYM(array_new, "il2cpp_array_new"); SYM(alen, "il2cpp_array_length");
    SYM(method_obj, "il2cpp_method_get_object"); SYM(type_obj, "il2cpp_type_get_object");
    SYM(class_type, "il2cpp_class_get_type"); SYM(object_new, "il2cpp_object_new");
    SYM(virt, "il2cpp_object_get_virtual_method");
#undef SYM
    const char* ex = nullptr;
    void* gc = A.from_name(corlib, "System", "GC");
    void* count_m = method(gc, "CollectionCount", 1, 1);
    auto collections = [&]() {
        int gen = 0;
        void* a[] = {&gen};
        void* r = call(count_m, nullptr, a, &ex);
        return r ? *static_cast<int*>(A.unbox(r)) : -1;
    };

    std::printf("PROBE-BEGIN gc_collect_main_thread\n");
    // GC on the calling thread.
    {
        const int before = collections();
        void* collect = method(gc, "Collect", 0, 1);
        call(collect, nullptr, nullptr, &ex);
        const int after = collections();
        // GC.GetTotalMemory is not in the game's build (stripped by the IL2CPP linker; absent from
        // global-metadata.dat), so the collection counter is the evidence.
        result("gc_collect_main_thread", collect && after > before, "CollectionCount(0) %d -> %d", before, after);
    }
    std::printf("PROBE-BEGIN managed_thread_gc\n");
    // Managed thread: new Thread(ThreadStart(GC.Collect)).Start(); Join() — CreateThread bridge, thread attach,
    // stop-the-world requested from a second managed thread.
    {
        void* thread_k = A.from_name(corlib, "System.Threading", "Thread");
        void* start_k = A.from_name(corlib, "System.Threading", "ThreadStart");
        void* delegate_k = A.from_name(corlib, "System", "Delegate");
        void* collect = method(gc, "Collect", 0, 1);
        void* create = method(delegate_k, "CreateDelegate", 2, 1, {"System.Type", "System.Reflection.MethodInfo"});
        void* ctor = method(thread_k, ".ctor", 1, 0, {"System.Threading.ThreadStart"});
        void* id_m = method(thread_k, "get_ManagedThreadId", 0, 0);
        void* current = method(thread_k, "get_CurrentThread", 0, 1);
        bool ok = create && ctor && id_m && current;
        int main_id = -1, worker_id = -1, before = collections(), after = -1;
        const char* stage = "lookup";
        if (ok) {
            void* a[] = {A.type_obj(A.class_type(start_k)), A.method_obj(collect, gc)};
            void* del = call(create, nullptr, a, &ex);
            stage = "CreateDelegate";
            ok = del && !ex;
            void* th = ok ? A.object_new(thread_k) : nullptr;
            if (ok) {
                void* c[] = {del};
                call(ctor, th, c, &ex);
                stage = ".ctor";
                ok = !ex;
            }
            if (ok) { call(method(thread_k, "Start", 0, 0), th, nullptr, &ex); stage = "Start"; ok = !ex; }
            if (ok) { call(method(thread_k, "Join", 0, 0), th, nullptr, &ex); stage = "Join"; ok = !ex; }
            if (ok) {
                worker_id = value<int>(call(id_m, th, nullptr, &ex), -1);
                void* me = call(current, nullptr, nullptr, &ex);
                main_id = me ? value<int>(call(id_m, me, nullptr, &ex), -1) : -1;
                after = collections();
                stage = "done";
            }
        }
        result("managed_thread_gc", ok && after > before && worker_id != main_id,
               "stage=%s exc=%s ManagedThreadId main=%d worker=%d CollectionCount(0) %d -> %d", stage, ex ? ex : "none",
               main_id, worker_id, before, after);
    }
    std::printf("PROBE-BEGIN generic_dictionary_reflection\n");
    // Generic instantiation through reflection: Dictionary<string,int>.
    {
        void* type_k = A.from_name(corlib, "System", "Type");
        void* act_k = A.from_name(corlib, "System", "Activator");
        void* a[] = {A.str_new("System.Collections.Generic.Dictionary`2[[System.String],[System.Int32]]")};
        void* type = call(method(type_k, "GetType", 1, 1, {"System.String"}), nullptr, a, &ex);
        void* b[] = {type};
        void* dict = type ? call(method(act_k, "CreateInstance", 1, 1, {"System.Type"}), nullptr, b, &ex) : nullptr;
        int got = -1, count = -1;
        bool contains_missing = true;
        if (dict) {
            void* k = A.obj_class(dict);
            for (int i = 0; i < 100; ++i) {
                char key[16];
                std::snprintf(key, sizeof key, "k%d", i);
                int v = i * i;
                void* s[] = {A.str_new(key), &v};
                call(method(k, "set_Item", 2, 0), dict, s, &ex);
            }
            void* g[] = {A.str_new("k37")};
            void* r = call(method(k, "get_Item", 1, 0), dict, g, &ex);
            got = r ? *static_cast<int*>(A.unbox(r)) : -1;
            void* cnt = call(method(k, "get_Count", 0, 0), dict, nullptr, &ex);
            count = cnt ? *static_cast<int*>(A.unbox(cnt)) : -1;
            void* m[] = {A.str_new("missing")};
            void* c = call(method(k, "ContainsKey", 1, 0), dict, m, &ex);
            contains_missing = c ? *static_cast<bool*>(A.unbox(c)) : true;
        }
        result("generic_dictionary_reflection", dict && got == 1369 && count == 100 && !contains_missing,
               "class=%s get_Item(k37)=%d Count=%d ContainsKey(missing)=%d", dict ? A.cname(A.obj_class(dict)) : "null",
               got, count, contains_missing);
    }
    std::printf("PROBE-BEGIN double_parse_invariant\n");
    // Invariant-culture parsing (normal, denormal) and formatting.
    void* culture_k = A.from_name(corlib, "System.Globalization", "CultureInfo");
    void* invariant = call(method(culture_k, "get_InvariantCulture", 0, 1), nullptr, nullptr, &ex);
    {
        void* double_k = A.from_name(corlib, "System", "Double");
        void* parse = method(double_k, "Parse", 2, 1, {"System.String", "System.IFormatProvider"});
        struct { const char* text; std::uint64_t bits; } cases[] = {
            {"0.1", 0x3FB999999999999Aull}, {"2.2250738585072014E-308", 0x0010000000000000ull},
            {"4.9406564584124654E-324", 0x0000000000000001ull}, {"-1.7976931348623157E+308", 0xFFEFFFFFFFFFFFFFull},
            {"123456789.125", 0x419D6F3454800000ull}};
        bool ok = parse && invariant;
        char detail[256] = "";
        for (auto& c : cases) {
            void* a[] = {A.str_new(c.text), invariant};
            void* r = ok ? call(parse, nullptr, a, &ex) : nullptr;
            std::uint64_t bits = 0;
            if (r) std::memcpy(&bits, A.unbox(r), 8);
            if (!r || bits != c.bits) {
                ok = false;
                std::snprintf(detail, sizeof detail, "%s -> %016llx (expected %016llx) exc=%s", c.text,
                              (unsigned long long)bits, (unsigned long long)c.bits, ex ? ex : "none");
                break;
            }
        }
        result("double_parse_invariant", ok, "%s", ok ? "5/5 bit-exact (normal, min normal, min denormal, -max, exact binary)"
                                                         : detail);
    }
    {
        void* string_k = A.from_name(corlib, "System", "String");
        void* object_k = A.from_name(corlib, "System", "Object");
        void* int_k = A.from_name(corlib, "System", "Int32");
        void* double_k = A.from_name(corlib, "System", "Double");
        void* format = method(string_k, "Format", 3, 1, {"System.IFormatProvider", "System.String", "System.Object[]"});
        void* arr = A.array_new(object_k, 3);
        int i = 42;
        double d = 2.5;
        void** data = reinterpret_cast<void**>(static_cast<char*>(arr) + kArrayData);
        data[0] = A.box(int_k, &i);
        data[1] = A.box(double_k, &d);
        data[2] = A.str_new("ok");
        void* a[] = {invariant, A.str_new("{0}|{1:F2}|{2}|{0:X8}"), arr};
        std::string s = format ? str(call(format, nullptr, a, &ex)) : "<no method>";
        result("string_format_invariant", s == "42|2.50|ok|0000002A", "\"%s\" exc=%s", s.c_str(), ex ? ex : "none");
    }
    std::printf("PROBE-BEGIN utf8_getbytes\n");
    // UTF-8 encoding.
    {
        void* enc_k = A.from_name(corlib, "System.Text", "Encoding");
        void* utf8 = call(method(enc_k, "get_UTF8", 0, 1), nullptr, nullptr, &ex);
        void* get_bytes = utf8 ? method(enc_k, "GetBytes", 1, 0, {"System.String"}) : nullptr;
        void* impl = get_bytes ? A.virt(utf8, get_bytes) : nullptr;
        void* a[] = {A.str_new("\xC3\xA7\xC3\xA3o")};  // "ção"
        void* bytes = impl ? call(impl, utf8, a, &ex) : nullptr;
        const unsigned n = bytes ? A.alen(bytes) : 0;
        const unsigned char* b = bytes ? static_cast<unsigned char*>(bytes) + kArrayData : nullptr;
        const unsigned char want[] = {0xC3, 0xA7, 0xC3, 0xA3, 0x6F};
        result("utf8_getbytes", n == 5 && std::memcmp(b, want, 5) == 0, "%u bytes %02x %02x %02x %02x %02x", n,
               n > 0 ? b[0] : 0, n > 1 ? b[1] : 0, n > 2 ? b[2] : 0, n > 3 ? b[3] : 0, n > 4 ? b[4] : 0);
    }
    std::printf("PROBE-BEGIN regex_system_dll\n");
    // Regex from System.dll.
    {
        void* regex_k = system ? A.from_name(system, "System.Text.RegularExpressions", "Regex") : nullptr;
        void* is_match = regex_k ? method(regex_k, "IsMatch", 2, 1, {"System.String", "System.String"}) : nullptr;
        bool r1 = false, r2 = true;
        if (is_match) {
            void* a[] = {A.str_new("crew-123"), A.str_new("^[a-z]+-\\d{3}$")};
            void* o = call(is_match, nullptr, a, &ex);
            r1 = o && *static_cast<bool*>(A.unbox(o));
            void* b[] = {A.str_new("crew-12x"), A.str_new("^[a-z]+-\\d{3}$")};
            o = call(is_match, nullptr, b, &ex);
            r2 = !o || *static_cast<bool*>(A.unbox(o));
        }
        result("regex_system_dll", is_match && r1 && !r2, "IsMatch(crew-123)=%d IsMatch(crew-12x)=%d exc=%s", r1, r2,
               ex ? ex : "none");
    }
    std::printf("PROBE-BEGIN overflow_exception\n");
    // Checked overflow raised from managed code.
    {
        void* convert_k = A.from_name(corlib, "System", "Convert");
        void* to_int = method(convert_k, "ToInt32", 1, 1, {"System.String"});
        void* a[] = {A.str_new("99999999999")};
        if (to_int) call(to_int, nullptr, a, &ex);
        result("overflow_exception", ex && std::strcmp(ex, "OverflowException") == 0, "Convert.ToInt32(99999999999) raised %s",
               ex ? ex : "nothing");
    }
    std::printf("PROBE-BEGIN datetime_utcnow\n");
    // DateTime.UtcNow vs the device clock; Stopwatch monotonic; Environment.
    {
        void* dt_k = A.from_name(corlib, "System", "DateTime");
        void* now = call(method(dt_k, "get_UtcNow", 0, 1), nullptr, nullptr, &ex);
        std::uint64_t data = 0;
        if (now) std::memcpy(&data, A.unbox(now), 8);
        const long long ticks = static_cast<long long>(data & 0x3FFFFFFFFFFFFFFFull);
        const long long unix_managed = ticks / 10000000LL - 62135596800LL;
        const long long unix_device = static_cast<long long>(std::time(nullptr));
        result("datetime_utcnow", now && std::llabs(unix_managed - unix_device) <= 2, "managed=%lld device=%lld",
               unix_managed, unix_device);
        void* sw_k = system ? A.from_name(system, "System.Diagnostics", "Stopwatch") : nullptr;
        void* ts = sw_k ? method(sw_k, "GetTimestamp", 0, 1) : nullptr;
        long long t0 = -1, t1 = -1;
        if (ts) {
            t0 = value<long long>(call(ts, nullptr, nullptr, &ex), -1);
            timespec pause{0, 20 * 1000 * 1000};
            nanosleep(&pause, nullptr);
            t1 = value<long long>(call(ts, nullptr, nullptr, &ex), -1);
        }
        result("stopwatch_monotonic", ts && t1 > t0, "GetTimestamp %lld -> %lld after 20 ms", t0, t1);
        void* env_k = A.from_name(corlib, "System", "Environment");
        void* pc = call(method(env_k, "get_ProcessorCount", 0, 1), nullptr, nullptr, &ex);
        const int cpus = pc ? *static_cast<int*>(A.unbox(pc)) : -1;
        result("environment_processor_count", cpus >= 1, "managed=%d device_online=%ld", cpus, sysconf(_SC_NPROCESSORS_ONLN));
    }
}
}  // namespace probes

int main(int argc, char** argv) {
    if (argc < 3) { std::printf("usage: boot_test <libil2cpp.so> <il2cpp_data dir>\n"); return 2; }
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    g_lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!g_lib) { std::printf("FAIL: dlopen: %s\n", dlerror()); return 2; }
    std::printf("STAGE 1 dlopen ok\n");

    sym<void (*)(void (*)(const char*))>("il2cpp_register_log_callback")(log_cb);
    std::printf("STAGE 2 GameAssembly mapped, DllMain(PROCESS_ATTACH) ran, log callback registered\n");

    sym<void (*)(const char*)>("il2cpp_set_data_dir")(argv[2]);
    std::printf("STAGE 3 data dir set: %s\n", argv[2]);

    const char* args[] = {"AmongUs3D"};
    sym<void (*)(int, const char* const*, const char*)>("il2cpp_set_commandline_arguments")(1, args, nullptr);

    const int ok = sym<int (*)(const char*)>("il2cpp_init")("IL2CPP Root Domain");
    std::printf("STAGE 4 il2cpp_init returned %d\n", ok);
    if (!ok) { std::printf("FAIL: il2cpp_init returned 0\n"); return 1; }

    void* domain = sym<void* (*)()>("il2cpp_domain_get")();
    std::size_t n = 0;
    void** assemblies = sym<void** (*)(void*, std::size_t*)>("il2cpp_domain_get_assemblies")(domain, &n);
    std::printf("STAGE 5 domain %p with %zu assemblies\n", domain, n);
    auto get_image = sym<void* (*)(void*)>("il2cpp_assembly_get_image");
    auto image_name = sym<const char* (*)(void*)>("il2cpp_image_get_name");
    auto class_count = sym<std::size_t (*)(void*)>("il2cpp_image_get_class_count");
    std::size_t total = 0;
    void* game_image = nullptr;
    void* audio_image = nullptr;
    void* nano_image = nullptr;
    void* system_image = nullptr;
    for (std::size_t i = 0; i < n; ++i) {
        void* img = get_image(assemblies[i]);
        const char* nm = image_name(img);
        const std::size_t cc = class_count(img);
        total += cc;
        std::printf("  assembly %zu: %s (%zu classes)\n", i, nm, cc);
        if (std::strcmp(nm, "Assembly-CSharp.dll") == 0) game_image = img;
        if (std::strcmp(nm, "UnityEngine.AudioModule.dll") == 0) audio_image = img;
        if (std::strcmp(nm, "NanoSockets.dll") == 0) nano_image = img;
        if (std::strcmp(nm, "System.dll") == 0) system_image = img;
    }
    std::printf("STAGE 6 %zu classes across %zu images\n", total, n);
    if (game_image) {
        auto get_class = sym<void* (*)(void*, std::size_t)>("il2cpp_image_get_class");
        auto class_name = sym<const char* (*)(void*)>("il2cpp_class_get_name");
        auto class_ns = sym<const char* (*)(void*)>("il2cpp_class_get_namespace");
        const std::size_t cc = class_count(game_image);
        for (std::size_t i = 0; i < cc && i < 12; ++i) {
            void* k = get_class(game_image, i);
            std::printf("  Assembly-CSharp class %zu: %s.%s\n", i, class_ns(k), class_name(k));
        }
        std::printf("STAGE 7 enumerated game classes from Assembly-CSharp\n");
    }
    // Managed code execution through the real runtime: System.Int32.Parse (mscorlib, translated code).
    void* corlib = sym<void* (*)()>("il2cpp_get_corlib")();
    void* int32 = sym<void* (*)(void*, const char*, const char*)>("il2cpp_class_from_name")(corlib, "System", "Int32");
    void* parse = int32 ? sym<void* (*)(void*, const char*, int)>("il2cpp_class_get_method_from_name")(int32, "Parse", 1) : nullptr;
    if (!parse) { std::printf("FAIL: System.Int32.Parse(string) not found\n"); return 1; }
    auto str_new = sym<void* (*)(const char*)>("il2cpp_string_new");
    auto invoke = sym<void* (*)(void*, void*, void**, void**)>("il2cpp_runtime_invoke");
    auto unbox = sym<void* (*)(void*)>("il2cpp_object_unbox");
    auto obj_class = sym<void* (*)(void*)>("il2cpp_object_get_class");
    auto class_name = sym<const char* (*)(void*)>("il2cpp_class_get_name");
    void* exc = nullptr;
    void* args1[] = {str_new("123")};
    void* boxed = invoke(parse, nullptr, args1, &exc);
    if (exc || !boxed) { std::printf("FAIL: Int32.Parse(\"123\") raised %s\n", exc ? class_name(obj_class(exc)) : "null result"); return 1; }
    const int v = *static_cast<int*>(unbox(boxed));
    std::printf("STAGE 8 managed call System.Int32.Parse(\"123\") = %d\n", v);
    if (v != 123) { std::printf("FAIL: wrong managed result %d\n", v); return 1; }
    exc = nullptr;
    void* args2[] = {str_new("abc")};
    invoke(parse, nullptr, args2, &exc);
    if (!exc) { std::printf("FAIL: Int32.Parse(\"abc\") did not raise\n"); return 1; }
    std::printf("STAGE 9 managed exception caught through SEH/C++ EH dispatch: %s\n", class_name(obj_class(exc)));
    if (!test_audio_bindings(audio_image)) {
        std::printf("FAIL: AudioSettings.Mobile API contract\n");
        return 1;
    }
    std::printf("STAGE 10 AudioSettings.Mobile class, signatures, lookup and raw/boxed invocation verified\n");
    if (argc > 3 && std::strcmp(argv[3], "--plugins") == 0) {
        if (!test_nanosockets(nano_image)) {
            std::printf("FAIL: NanoSockets managed P/Invoke loopback\n");
            return 1;
        }
        std::printf("STAGE 11 NanoSockets managed P/Invoke UDP loopback and address packing verified\n");
    }
    if (argc > 4 && std::strcmp(argv[3], "--dump-all") == 0) {
        // Every method of every class (nested included) with its pointer, written to argv[4]:
        // "<pointer> <image> <namespace>.<class>::<method>/<params>". Used to name call targets in static analysis.
        FILE* out = std::fopen(argv[4], "w");
        if (!out) { std::printf("FAIL: cannot write %s\n", argv[4]); return 1; }
        auto get_class = sym<void* (*)(void*, std::size_t)>("il2cpp_image_get_class");
        auto cname = sym<const char* (*)(void*)>("il2cpp_class_get_name");
        auto cns = sym<const char* (*)(void*)>("il2cpp_class_get_namespace");
        auto decl = sym<void* (*)(void*)>("il2cpp_class_get_declaring_type");
        auto methods = sym<void* (*)(void*, void**)>("il2cpp_class_get_methods");
        auto mname = sym<const char* (*)(void*)>("il2cpp_method_get_name");
        auto margc = sym<unsigned (*)(void*)>("il2cpp_method_get_param_count");
        std::size_t count = 0;
        for (std::size_t i = 0; i < n; ++i) {
            void* img = get_image(assemblies[i]);
            const std::size_t cc = class_count(img);
            for (std::size_t k = 0; k < cc; ++k) {
                void* klass = get_class(img, k);
                std::string full = cname(klass);
                for (void* d = decl(klass); d; d = decl(d)) full = std::string(cname(d)) + "/" + full;
                void* top = klass;
                while (decl(top)) top = decl(top);
                void* it = nullptr;
                while (void* m = methods(klass, &it)) {
                    std::fprintf(out, "%#llx %s %s.%s::%s/%u\n", *reinterpret_cast<unsigned long long*>(m), image_name(img),
                                 cns(top), full.c_str(), mname(m), margc(m));
                    ++count;
                }
            }
        }
        std::fclose(out);
        std::printf("DUMP-ALL %zu methods\n", count);
        return 0;
    }
    if (argc > 5 && std::strcmp(argv[3], "--dump-class") == 0) {
        auto from_name = sym<void* (*)(void*, const char*, const char*)>("il2cpp_class_from_name");
        const unsigned long long base = 0;
        for (int a = 4; a + 1 < argc; a += 2) {
            void* found = nullptr;
            for (std::size_t i = 0; i < n && !found; ++i) found = from_name(get_image(assemblies[i]), argv[a], argv[a + 1]);
            if (!found) { std::printf("DUMP-MISSING %s.%s\n", argv[a], argv[a + 1]); continue; }
            dump_class_methods(found, base, 0);
        }
        return 0;
    }
    probes::run(corlib, system_image);
    std::printf("STAGE 12 IL2CPP runtime probes: %d passed, %d failed\n", probes::g_pass, probes::g_fail);
    if (probes::g_fail) { std::printf("FAIL: IL2CPP runtime probes\n"); return 1; }
    if (argc > 4 && std::strcmp(argv[3], "--soak") == 0) {
        // V17 stability: the probes in a loop for N seconds (thread creation/teardown, cross-thread GC,
        // allocation, reflection, Regex, exceptions); one line per minute with failures and resident memory.
        const long seconds = std::atol(argv[4]);
        probes::g_quiet = true;
        auto rss_kb = []() {
            long pages = 0, resident = 0;
            if (FILE* f = std::fopen("/proc/self/statm", "r")) { std::fscanf(f, "%ld %ld", &pages, &resident); std::fclose(f); }
            return resident * (sysconf(_SC_PAGESIZE) / 1024);
        };
        timespec start{};
        clock_gettime(CLOCK_MONOTONIC, &start);
        long iterations = 0, next = 0;
        const int base_pass = probes::g_pass, base_fail = probes::g_fail;
        for (;;) {
            timespec now{};
            clock_gettime(CLOCK_MONOTONIC, &now);
            const long elapsed = now.tv_sec - start.tv_sec;
            if (elapsed >= next || elapsed >= seconds) {
                std::printf("SOAK t=%lds iterations=%ld probes_passed=%d probes_failed=%d rss_kb=%ld\n", elapsed,
                            iterations, probes::g_pass - base_pass, probes::g_fail - base_fail, rss_kb());
                next += 60;
            }
            if (elapsed >= seconds) break;
            probes::run(corlib, system_image);
            ++iterations;
        }
        std::printf("SOAK-END seconds=%ld iterations=%ld probes_failed=%d\n", seconds, iterations,
                    probes::g_fail - base_fail);
        if (probes::g_fail != base_fail) { std::printf("FAIL: soak\n"); return 1; }
    }
    std::printf("PASS: recompiled GameAssembly initialised the IL2CPP runtime with the game's metadata "
                "(%zu assemblies, %zu classes), ran managed code and caught a managed exception\n", n, total);
    return 0;
}
