// V20: EOSSDK-Win64-Shipping.dll (Epic Online Services 1.19.0.3) -> the official EOS SDK for Android of the
// same version (libEOSSDK.so 1.19.0.3-49960398, from the user's own Epic Developer Portal download; personal use).
//
// The game's C# EOS wrapper P/Invokes the Win64 DLL. Every entry point is bound to the Android export of the same
// name; argument and return types come from the SDK headers through decltype (both platforms share the headers,
// enums are int32_t, structs are pack(8): the option/callback-info structs have the same layout on Win64 and
// AArch64, checked by tools/eos/layout_check.py). Guest (Win64) function pointers handed to EOS -- completion
// callbacks, notifications, the log callback, allocator hooks, storage read/write callbacks -- are replaced by
// native trampolines that call the guest function with invoke_guest().
//
// Platform adaptation only, as the game's own Android build of the EOS C# SDK does: EOS_Initialize gets the
// EOS_Android_InitializeOptions (app directories) and EOS_Platform_Create drops the Windows-only option structs
// (EOS_Windows_RTCOptions / system-specific options). Credentials, flags and every other value the game passes
// are forwarded unchanged; nothing about authentication or entitlement is altered. Functions the Android library
// does not export (EOS Inventory, not in the public headers) have no bridge: EntryPointNotFoundException.
#if __has_include("eos_platform_prereqs.h") && __has_include("w32_eos_headers.inc") && __has_include("w32_eos_gen.inc")
#define EOS_BUILD_PLATFORM_NAME Android
#include "eos_platform_prereqs.h"
#include "w32_eos_headers.inc"
#include "Android/eos_Android.h"

#include "w32.hpp"
#include <array>
#include <atomic>
#include <cstring>
#include <dlfcn.h>
#include <jni.h>
#include <mutex>
#include <string>
#include <tuple>
#include <type_traits>
#include <utility>

namespace urm {
namespace {

constexpr const char* EOS_DLL = "eossdk-win64-shipping.dll";

std::mutex g_open_mu;
void* g_eos = nullptr;
bool g_tried = false;
std::string g_files_dir, g_external_dir;

// ---------------------------------------------------------------- JNI setup (EOSSDK Java side)
JavaVM* java_vm() {
    using GetVMs = jint (*)(JavaVM**, jsize, jsize*);
    GetVMs get = nullptr;
    if (void* h = dlopen("libnativehelper.so", RTLD_NOW | RTLD_NOLOAD)) get = reinterpret_cast<GetVMs>(dlsym(h, "JNI_GetCreatedJavaVMs"));
    if (!get) if (void* h = dlopen("libnativehelper.so", RTLD_NOW)) get = reinterpret_cast<GetVMs>(dlsym(h, "JNI_GetCreatedJavaVMs"));
    if (!get) get = reinterpret_cast<GetVMs>(dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs"));
    JavaVM* vm = nullptr;
    jsize n = 0;
    if (!get || get(&vm, 1, &n) != JNI_OK || n < 1) return nullptr;
    return vm;
}

bool jni_failed(JNIEnv* env, const char* step) {
    if (!env->ExceptionCheck()) return false;
    log("EOS: Java exception during %s:", step);
    env->ExceptionDescribe();  // to logcat (System.err)
    env->ExceptionClear();
    return true;
}

std::string jstr(JNIEnv* env, jobject file) {  // java.io.File -> absolute path
    if (!file) return {};
    jclass fc = env->GetObjectClass(file);
    auto* s = static_cast<jstring>(env->CallObjectMethod(file, env->GetMethodID(fc, "getAbsolutePath", "()Ljava/lang/String;")));
    if (jni_failed(env, "File.getAbsolutePath") || !s) return {};
    const char* c = env->GetStringUTFChars(s, nullptr);
    std::string r = c ? c : "";
    if (c) env->ReleaseStringUTFChars(s, c);
    return r;
}

jclass load_class(JNIEnv* env, jobject loader, const char* dotted) {
    jclass lc = env->GetObjectClass(loader);
    jmethodID m = env->GetMethodID(lc, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    jstring n = env->NewStringUTF(dotted);
    auto* k = static_cast<jclass>(env->CallObjectMethod(loader, m, n));
    env->DeleteLocalRef(n);
    if (jni_failed(env, dotted)) return nullptr;
    return k;
}

bool register_natives(JNIEnv* env, jobject loader) {
    struct Nat { const char* cls; const char* name; const char* sig; const char* sym; };
    static const Nat nats[] = {
        {"com.epicgames.mobile.eossdk.EOSLog", "IsIncludeRedactEnabled", "()Z", "Java_com_epicgames_mobile_eossdk_EOSLog_IsIncludeRedactEnabled"},
        {"com.epicgames.mobile.eossdk.EOSLogger", "Log",
         "(Lcom/epicgames/mobile/eossdk/EOSLog$Category;Lcom/epicgames/mobile/eossdk/EOSLog$Level;Ljava/lang/String;)Z",
         "Java_com_epicgames_mobile_eossdk_EOSLogger_Log"},
        {"com.epicgames.mobile.eossdk.EOSOverlay", "OnLoadURL", "(JJZ)V", "Java_com_epicgames_mobile_eossdk_EOSOverlay_OnLoadURL"},
        {"com.epicgames.mobile.eossdk.EOSOverlay", "OnExecuteJavascriptFunction", "(JJLjava/lang/String;)V",
         "Java_com_epicgames_mobile_eossdk_EOSOverlay_OnExecuteJavascriptFunction"},
        {"com.epicgames.mobile.eossdk.EOSOverlay", "OnEvaluateJavascriptResult", "(JJJLjava/lang/String;)V",
         "Java_com_epicgames_mobile_eossdk_EOSOverlay_OnEvaluateJavascriptResult"},
        {"com.epicgames.mobile.eossdk.EOSOverlay", "OnBrowserStatusChange",
         "(JJLcom/epicgames/mobile/eossdk/EOSOverlay$BrowserStatus;)V", "Java_com_epicgames_mobile_eossdk_EOSOverlay_OnBrowserStatusChange"},
        {"com.epicgames.mobile.eossdk.EOSSDK", "auth", "(Ljava/lang/String;)V", "Java_com_epicgames_mobile_eossdk_EOSSDK_auth__Ljava_lang_String_2"},
    };
    for (const auto& n : nats) {
        void* fn = dlsym(g_eos, n.sym);
        jclass k = load_class(env, loader, n.cls);
        if (!fn || !k) { log("EOS: cannot bind Java native %s.%s", n.cls, n.name); return false; }
        JNINativeMethod m{n.name, n.sig, fn};
        if (env->RegisterNatives(k, &m, 1) != JNI_OK || jni_failed(env, n.name)) {
            log("EOS: RegisterNatives %s.%s failed", n.cls, n.name);
            return false;
        }
        env->DeleteLocalRef(k);
    }
    return true;
}

// The official Android integration (EOS SDK sample): System.loadLibrary("EOSSDK") (JNI_OnLoad stores the JavaVM)
// and EOSSDK.init(activity). libEOSSDK.so is opened in this library's linker namespace (the app's, as the other
// plugins), so JNI_OnLoad is called here and the Java natives are registered explicitly.
bool open_eos() {
    std::lock_guard<std::mutex> lk(g_open_mu);
    if (g_tried) return g_eos != nullptr;
    g_tried = true;
    void* h = dlopen("libEOSSDK.so", RTLD_NOW | RTLD_LOCAL);
    if (!h) { log("EOS: dlopen libEOSSDK.so failed: %s", dlerror()); return false; }
    g_eos = h;
    JavaVM* vm = java_vm();
    if (!vm) { log("EOS: no JavaVM (JNI_GetCreatedJavaVMs)"); g_eos = nullptr; return false; }
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK &&
        vm->AttachCurrentThread(&env, nullptr) != JNI_OK) {
        log("EOS: cannot attach the thread to the JavaVM");
        g_eos = nullptr;
        return false;
    }
    env->PushLocalFrame(64);
    bool ok = false;
    do {
        jclass up = env->FindClass("com/unity3d/player/UnityPlayer");
        if (jni_failed(env, "FindClass UnityPlayer") || !up) break;
        jobject act = env->GetStaticObjectField(up, env->GetStaticFieldID(up, "currentActivity", "Landroid/app/Activity;"));
        if (jni_failed(env, "UnityPlayer.currentActivity") || !act) break;
        jclass ac = env->GetObjectClass(act);
        jobject loader = env->CallObjectMethod(act, env->GetMethodID(ac, "getClassLoader", "()Ljava/lang/ClassLoader;"));
        if (jni_failed(env, "getClassLoader") || !loader) break;
        g_files_dir = jstr(env, env->CallObjectMethod(act, env->GetMethodID(ac, "getFilesDir", "()Ljava/io/File;")));
        g_external_dir = jstr(env, env->CallObjectMethod(act, env->GetMethodID(ac, "getExternalFilesDir", "(Ljava/lang/String;)Ljava/io/File;"), nullptr));
        if (jni_failed(env, "app directories")) break;
        auto onload = reinterpret_cast<jint (*)(JavaVM*, void*)>(dlsym(h, "JNI_OnLoad"));
        const jint ver = onload ? onload(vm, nullptr) : -1;
        if (jni_failed(env, "libEOSSDK JNI_OnLoad") || ver < JNI_VERSION_1_2) { log("EOS: JNI_OnLoad -> %d", ver); break; }
        if (!register_natives(env, loader)) break;
        jclass sdk = load_class(env, loader, "com.epicgames.mobile.eossdk.EOSSDK");
        if (!sdk) break;
        env->CallStaticVoidMethod(sdk, env->GetStaticMethodID(sdk, "init", "(Landroid/app/Activity;)V"), act);
        if (jni_failed(env, "EOSSDK.init")) break;
        ok = true;
    } while (false);
    env->PopLocalFrame(nullptr);
    if (!ok) { log("EOS: Android EOS SDK setup failed; EOSSDK-Win64-Shipping stays unavailable"); g_eos = nullptr; return false; }
    log("EOS: libEOSSDK.so 1.19.0.3 loaded, EOSSDK.init(activity) done (files=%s)", g_files_dir.c_str());
    return true;
}

void* eos_sym(Ctx* c, const char* name) {
    void* f = g_eos ? dlsym(g_eos, name) : nullptr;
    if (!f) missing_import(c, EOS_DLL, name);
    return f;
}

// ---------------------------------------------------------------- guest callbacks -> native trampolines
template<class T> constexpr bool is_fnptr_v = std::is_pointer_v<T> && std::is_function_v<std::remove_pointer_t<T>>;

template<class T> U to_u(T v) {
    if constexpr (std::is_pointer_v<T>) return reinterpret_cast<U>(v);
    else if constexpr (std::is_enum_v<T>) return static_cast<U>(static_cast<std::int64_t>(static_cast<std::underlying_type_t<T>>(v)));
    else { static_assert(std::is_integral_v<T>, "EOS callback argument type"); return static_cast<U>(static_cast<std::int64_t>(v)); }
}
template<class R> R from_u(U v) {
    if constexpr (std::is_pointer_v<R>) return reinterpret_cast<R>(v);
    else if constexpr (std::is_enum_v<R>) return static_cast<R>(static_cast<std::underlying_type_t<R>>(v));
    else { static_assert(std::is_integral_v<R>, "EOS callback return type"); return static_cast<R>(v); }
}

// One pool per function-pointer type: each slot is a distinct native function bound to one guest address.
// The EOS C# wrapper passes one static reverse-P/Invoke function per callback type, so few slots are used.
template<class F> struct Thunks;
template<class R, class... A> struct Thunks<R (*)(A...)> {
    using F = R (*)(A...);
    static constexpr int N = 32;
    static inline std::atomic<U> slot[N];
    static inline std::mutex mu;
    template<int I> static R fn(A... a) {
        const U args[sizeof...(A) ? sizeof...(A) : 1] = {to_u(a)...};
        const U r = invoke_guest(slot[I].load(std::memory_order_acquire), args, static_cast<int>(sizeof...(A)));
        if constexpr (!std::is_void_v<R>) return from_u<R>(r);
        else (void)r;
    }
    template<std::size_t... I> static constexpr std::array<F, N> make(std::index_sequence<I...>) { return {&fn<int(I)>...}; }
    static inline constexpr std::array<F, N> table = make(std::make_index_sequence<N>{});
    static F wrap(U guest) {
        if (!guest) return nullptr;
        std::lock_guard<std::mutex> lk(mu);
        for (int i = 0; i < N; ++i) {
            const U s = slot[i].load(std::memory_order_relaxed);
            if (s == guest) return table[i];
            if (!s) { slot[i].store(guest, std::memory_order_release); return table[i]; }
        }
        log("EOS: more than %d distinct guest callbacks of one type (guest fn %#llx)", N, static_cast<unsigned long long>(guest));
        std::abort();
    }
};
template<class F> F wrap_cb(U guest) { return Thunks<F>::wrap(guest); }

// ---------------------------------------------------------------- Win64 arguments / return
template<class T> T rd(Ctx* c, int i) {
    if constexpr (std::is_floating_point_v<T>) {
        const U bits = i < 4 ? c->x[i].q[0] : arg(c, i);
        T v;
        std::memcpy(&v, &bits, sizeof v);
        return v;
    } else if constexpr (is_fnptr_v<T>) {
        return wrap_cb<T>(arg(c, i));
    } else if constexpr (std::is_pointer_v<T>) {
        return reinterpret_cast<T>(arg(c, i));
    } else if constexpr (std::is_enum_v<T>) {
        return static_cast<T>(static_cast<std::underlying_type_t<T>>(arg(c, i)));
    } else {
        static_assert(std::is_integral_v<T>, "EOS argument passed by value must be scalar");
        return static_cast<T>(arg(c, i));
    }
}

template<class R> void wr(Ctx* c, R v) {
    if constexpr (std::is_floating_point_v<R>) {
        c->x[0].q[0] = 0; c->x[0].q[1] = 0;
        std::memcpy(&c->x[0].q[0], &v, sizeof v);
        ret_void(c);
    } else if constexpr (std::is_pointer_v<R>) {
        ret(c, reinterpret_cast<U>(v));
    } else if constexpr (std::is_enum_v<R>) {
        ret(c, static_cast<U>(static_cast<std::make_unsigned_t<std::underlying_type_t<R>>>(v)));
    } else {
        static_assert(std::is_integral_v<R>, "EOS return value must be scalar");
        if constexpr (sizeof(R) <= 4) ret(c, static_cast<U>(static_cast<std::make_unsigned_t<R>>(v)));
        else ret(c, static_cast<U>(v));
    }
}

template<class F> struct Call;
template<class R, class... A> struct Call<R (*)(A...)> {
    template<std::size_t... I> static void run(Ctx* c, R (*f)(A...), std::index_sequence<I...>) {
        if constexpr (std::is_void_v<R>) { f(rd<A>(c, int(I))...); ret_void(c); }
        else wr<R>(c, f(rd<A>(c, int(I))...));
    }
    static void run(Ctx* c, R (*f)(A...)) { run(c, f, std::index_sequence_for<A...>{}); }
};

// Bridges are named after the EOS function (W32 uses __LINE__, which repeats across the generated .inc).
#define EOS_BRIDGE(name) \
    static void br_##name(::urm::Ctx* c); \
    static ::urm::BridgeReg reg_##name(EOS_DLL, #name, br_##name); \
    static void br_##name(::urm::Ctx* c)

#define EOS_FN(name) \
    EOS_BRIDGE(name) { \
        static auto f = reinterpret_cast<decltype(&::name)>(eos_sym(c, #name)); \
        Call<decltype(&::name)>::run(c, f); \
    }
#include "w32_eos_gen.inc"
#undef EOS_FN

// ---------------------------------------------------------------- special entry points
// libil2cpp.so must not link against libEOSSDK.so (it is optional): every EOS symbol goes through dlsym.
const char* result_name(EOS_EResult r) {
    static auto f = g_eos ? reinterpret_cast<decltype(&::EOS_EResult_ToString)>(dlsym(g_eos, "EOS_EResult_ToString")) : nullptr;
    return f ? f(r) : "?";
}

template<class T> bool api_ok(const T* o, int latest, const char* what) {
    if (o && o->ApiVersion != latest)
        log("EOS: %s ApiVersion %d (SDK latest %d): forwarded as is", what, o->ApiVersion, latest);
    return o != nullptr;
}

EOS_BRIDGE(EOS_Initialize) {
    static auto f = reinterpret_cast<decltype(&::EOS_Initialize)>(eos_sym(c, "EOS_Initialize"));
    const auto* in = reinterpret_cast<const EOS_InitializeOptions*>(arg(c, 0));
    if (!api_ok(in, EOS_INITIALIZE_API_LATEST, "EOS_InitializeOptions")) { wr(c, f(nullptr)); return; }
    EOS_InitializeOptions o = *in;
    o.AllocateMemoryFunction = wrap_cb<EOS_AllocateMemoryFunc>(reinterpret_cast<U>(in->AllocateMemoryFunction));
    o.ReallocateMemoryFunction = wrap_cb<EOS_ReallocateMemoryFunc>(reinterpret_cast<U>(in->ReallocateMemoryFunction));
    o.ReleaseMemoryFunction = wrap_cb<EOS_ReleaseMemoryFunc>(reinterpret_cast<U>(in->ReleaseMemoryFunction));
    static EOS_Android_InitializeOptions android{};
    android.ApiVersion = EOS_ANDROID_INITIALIZEOPTIONS_API_LATEST;
    android.Reserved = nullptr;
    android.OptionalInternalDirectory = g_files_dir.empty() ? nullptr : g_files_dir.c_str();
    android.OptionalExternalDirectory = g_external_dir.empty() ? nullptr : g_external_dir.c_str();
    if (in->SystemInitializeOptions)
        log("EOS: EOS_Initialize: the game's Windows SystemInitializeOptions %p replaced by EOS_Android_InitializeOptions", in->SystemInitializeOptions);
    o.SystemInitializeOptions = &android;
    const EOS_EResult r = f(&o);
    log("EOS: EOS_Initialize(product '%s' %s, allocators %s) -> %s", in->ProductName ? in->ProductName : "",
        in->ProductVersion ? in->ProductVersion : "", in->AllocateMemoryFunction ? "game" : "default", result_name(r));
    wr(c, r);
}

EOS_BRIDGE(EOS_Platform_Create) {
    static auto f = reinterpret_cast<decltype(&::EOS_Platform_Create)>(eos_sym(c, "EOS_Platform_Create"));
    const auto* in = reinterpret_cast<const EOS_Platform_Options*>(arg(c, 0));
    if (!api_ok(in, EOS_PLATFORM_OPTIONS_API_LATEST, "EOS_Platform_Options")) { wr(c, f(nullptr)); return; }
    EOS_Platform_Options o = *in;
    EOS_Platform_RTCOptions rtc{};
    if (in->RTCOptions) {
        api_ok(in->RTCOptions, EOS_PLATFORM_RTCOPTIONS_API_LATEST, "EOS_Platform_RTCOptions");
        rtc = *in->RTCOptions;
        if (rtc.PlatformSpecificOptions)
            log("EOS: Platform_Create: Windows RTC options (EOS_Windows_RTCOptions/XAudio2) not used on Android");
        rtc.PlatformSpecificOptions = nullptr;
        o.RTCOptions = &rtc;
    }
    if (in->SystemSpecificOptions) log("EOS: Platform_Create: Windows SystemSpecificOptions not used on Android");
    o.SystemSpecificOptions = nullptr;
    EOS_HPlatform p = f(&o);
    log("EOS: EOS_Platform_Create(api %d, server %d, flags %#llx, rtc %s, integrated platforms %s, cache '%s') -> %p",
        in->ApiVersion, in->bIsServer, static_cast<unsigned long long>(in->Flags), in->RTCOptions ? "yes" : "no",
        in->IntegratedPlatformOptionsContainerHandle ? "yes" : "no", in->CacheDirectory ? in->CacheDirectory : "", static_cast<void*>(p));
    wr(c, p);
}

// Storage transfers carry guest callbacks inside their options struct: copy it, wrap them, pass the copy.
template<class F> struct ArgsOfT;
template<class R, class... A> struct ArgsOfT<R (*)(A...)> { using type = std::tuple<A...>; };
template<class F> using ArgsOf = typename ArgsOfT<F>::type;

#define STORAGE_FILE_BRIDGE(NAME, OPT, FIX) \
    EOS_BRIDGE(NAME) { \
        static auto f = reinterpret_cast<decltype(&::NAME)>(eos_sym(c, #NAME)); \
        using F = decltype(&::NAME); \
        const auto* in = reinterpret_cast<const OPT*>(arg(c, 1)); \
        OPT o{}; \
        if (in) { o = *in; FIX } \
        wr(c, f(rd<std::tuple_element_t<0, ArgsOf<F>>>(c, 0), in ? &o : nullptr, \
                rd<std::tuple_element_t<2, ArgsOf<F>>>(c, 2), rd<std::tuple_element_t<3, ArgsOf<F>>>(c, 3))); \
    }

STORAGE_FILE_BRIDGE(EOS_PlayerDataStorage_ReadFile, EOS_PlayerDataStorage_ReadFileOptions,
    o.ReadFileDataCallback = wrap_cb<EOS_PlayerDataStorage_OnReadFileDataCallback>(reinterpret_cast<U>(in->ReadFileDataCallback));
    o.FileTransferProgressCallback = wrap_cb<EOS_PlayerDataStorage_OnFileTransferProgressCallback>(reinterpret_cast<U>(in->FileTransferProgressCallback));)
STORAGE_FILE_BRIDGE(EOS_PlayerDataStorage_WriteFile, EOS_PlayerDataStorage_WriteFileOptions,
    o.WriteFileDataCallback = wrap_cb<EOS_PlayerDataStorage_OnWriteFileDataCallback>(reinterpret_cast<U>(in->WriteFileDataCallback));
    o.FileTransferProgressCallback = wrap_cb<EOS_PlayerDataStorage_OnFileTransferProgressCallback>(reinterpret_cast<U>(in->FileTransferProgressCallback));)
STORAGE_FILE_BRIDGE(EOS_TitleStorage_ReadFile, EOS_TitleStorage_ReadFileOptions,
    o.ReadFileDataCallback = wrap_cb<EOS_TitleStorage_OnReadFileDataCallback>(reinterpret_cast<U>(in->ReadFileDataCallback));
    o.FileTransferProgressCallback = wrap_cb<EOS_TitleStorage_OnFileTransferProgressCallback>(reinterpret_cast<U>(in->FileTransferProgressCallback));)
#undef STORAGE_FILE_BRIDGE

} // namespace

bool eos_open() { return open_eos(); }
bool eos_has_symbol(const char* name) { return open_eos() && dlsym(g_eos, name) != nullptr; }

} // namespace urm

#else
namespace urm {
bool eos_open() { return false; }
bool eos_has_symbol(const char*) { return false; }
}
#endif
