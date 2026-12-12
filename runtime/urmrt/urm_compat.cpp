// Managed engine-module compatibility layer (Windows-built GameAssembly <-> Android libunity).
//
// The game's IL2CPP metadata comes from the Windows variant of Unity 2022.3.62f2's UnityEngine.*.dll. The
// Android libunity looks up, by name, managed members that exist only in the Android variant and calls them.
// tools/urmrc/managed_compat.py compares every engine module (Android il2cpp vs Windows): 55 methods exist only on
// Android and exactly two of them are [RequiredByNativeCode] (called by libunity):
//   UnityEngine.AudioSettings/Mobile::InvokeIsStopAudioOutputOnMuteEnabled()      (static bool)
//   UnityEngine.AudioSettings/Mobile::InvokeOnMuteStateChanged(bool)               (static void)
// The desktop build may strip Mobile entirely. In that case a native-only class handle
// supplies the two bindings at the IL2CPP export boundary.
#include "urm_runtime.hpp"
#include "win32/w32.hpp"
#include <atomic>
#include <cstring>
#include <string_view>
#include <string>

namespace urm {

namespace {

enum class CompatKind : u32 { IsStopAudioOutputOnMuteEnabled = 1, OnMuteStateChanged = 2 };
struct CompatMethod {
    CompatKind kind;
    const char* name;
    u32 argc;
};
constexpr CompatMethod kMethods[] = {
    {CompatKind::IsStopAudioOutputOnMuteEnabled, "InvokeIsStopAudioOutputOnMuteEnabled", 0},
    {CompatKind::OnMuteStateChanged, "InvokeOnMuteStateChanged", 1},
};
std::atomic<U> g_audio_settings{0};
std::atomic<U> g_mobile_class{0};
std::atomic<bool> g_mute_state{false};
const char kMobileHandle = 0;

U mobile_handle() { return reinterpret_cast<U>(&kMobileHandle); }
U method_handle(const CompatMethod& m) { return reinterpret_cast<U>(&m); }

U api(const char* fn, std::initializer_list<U> a) {
    U v[8] = {};
    int n = 0;
    for (U x : a) v[n++] = x;
    return invoke_guest(export_addr(fn), v, n);
}
const char* cs(U p) { return p ? reinterpret_cast<const char*>(p) : ""; }

std::string full_name(U klass) {
    const U outer = api("il2cpp_class_get_declaring_type", {klass});
    std::string n = cs(api("il2cpp_class_get_name", {klass}));
    if (outer) return full_name(outer) + "/" + n;
    const std::string ns = cs(api("il2cpp_class_get_namespace", {klass}));
    return ns.empty() ? n : ns + "." + n;
}

const CompatMethod* as_compat(U p) {
    for (const auto& m : kMethods)
        if (p == method_handle(m)) return &m;
    return nullptr;
}

U system_class(const char* name) {
    return api("il2cpp_class_from_name", {api("il2cpp_get_corlib", {}), reinterpret_cast<U>("System"),
                                          reinterpret_cast<U>(name)});
}

U game_method(U klass, const char* name, int argc) {
    return api("il2cpp_class_get_method_from_name", {klass, reinterpret_cast<U>(name), static_cast<U>(argc)});
}
bool invoke_bool(U method) {
    U exc = 0;
    const U boxed = api("il2cpp_runtime_invoke", {method, 0, 0, reinterpret_cast<U>(&exc)});
    if (exc) fatal(nullptr, 0, "compat: managed getter raised an exception");
    return boxed && ld8(api("il2cpp_object_unbox", {boxed})) != 0;
}
void invoke_void(U method) {
    U exc = 0;
    api("il2cpp_runtime_invoke", {method, 0, 0, reinterpret_cast<U>(&exc)});
    if (exc) fatal(nullptr, 0, "compat: managed audio output call raised an exception");
}
// get_stopAudioOutputOnMute exists in both variants; in the Windows one it returns false.
bool stop_audio_output_on_mute(U klass) {
    const U g = game_method(klass, "get_stopAudioOutputOnMute", 0);
    return g ? invoke_bool(g) : false;  // stripped from the game: the Windows variant's constant
}
U box_bool(bool v) {
    u8 b = v ? 1 : 0;
    return api("il2cpp_value_box", {system_class("Boolean"), reinterpret_cast<U>(&b)});
}

U run(const CompatMethod& m, U arg, U exc_out) {
    const U klass = g_mobile_class.load();
    if (m.kind == CompatKind::IsStopAudioOutputOnMuteEnabled) {
        // The getter in the official Windows module is constant false. When the entire
        // class was stripped, there is also no managed event or managed setter.
        const bool enabled = klass != mobile_handle() && stop_audio_output_on_mute(klass);
        log("compat: invoked %s -> %s", m.name, enabled ? "true" : "false");
        return box_bool(enabled);
    }
    if (!arg) fatal(nullptr, 0, "compat: missing Boolean argument for InvokeOnMuteStateChanged");
    const bool mute = ld8(arg) != 0;
    log("compat: invoked %s(%s)", m.name, mute ? "true" : "false");
    if (g_mute_state.exchange(mute) == mute || klass == mobile_handle()) return 0;
    if (stop_audio_output_on_mute(klass)) {
        const U f = game_method(klass, mute ? "StopAudioOutput" : "StartAudioOutput", 0);
        if (!f) fatal(nullptr, 0, "compat: AudioSettings.Mobile Start/StopAudioOutput missing from the game");
        invoke_void(f);
    }
    const U field = api("il2cpp_class_get_field_from_name", {klass, reinterpret_cast<U>("OnMuteStateChanged")});
    if (!field) return 0;  // event stripped from the game: no managed subscriber can exist
    U del = 0;
    api("il2cpp_field_static_get_value", {field, reinterpret_cast<U>(&del)});
    if (!del) return 0;
    const U inv = game_method(api("il2cpp_object_get_class", {del}), "Invoke", 1);
    if (!inv) fatal(nullptr, 0, "compat: Action<bool>.Invoke missing");
    U args[1] = {arg};
    U exc = 0;
    api("il2cpp_runtime_invoke", {inv, del, reinterpret_cast<U>(args), reinterpret_cast<U>(&exc)});
    if (exc_out) st64(exc_out, exc);
    else if (exc) api("il2cpp_raise_exception", {exc});
    return 0;
}

} // namespace

static bool is_audio_settings(U klass) {
    if (!klass) return false;
    static std::atomic<U> rejected_last{0};
    if (klass == g_audio_settings.load()) return true;
    if (klass == rejected_last.load()) return false;
    if (std::string_view(cs(api("il2cpp_class_get_name", {klass}))) == "AudioSettings" &&
        full_name(klass) == "UnityEngine.AudioSettings" &&
        std::string_view(cs(api("il2cpp_image_get_name", {api("il2cpp_class_get_image", {klass})}))) ==
            "UnityEngine.AudioModule.dll") {
        g_audio_settings.store(klass);
        return true;
    }
    rejected_last.store(klass);
    return false;
}

static void set_mobile_class(U klass) {
    U expected = 0;
    if (g_mobile_class.compare_exchange_strong(expected, klass))
        log("compat: AudioSettings/Mobile resolved through %s", klass == mobile_handle() ? "native proxy" : "metadata");
    else if (expected != klass)
        fatal(nullptr, 0, "compat: inconsistent AudioSettings/Mobile class handle");
}

static bool is_mobile_class(U klass) {
    if (!klass) return false;
    if (klass == g_mobile_class.load()) return true;
    if (klass == mobile_handle()) return false;
    static std::atomic<U> rejected_last{0};
    if (klass == rejected_last.load()) return false;
    if (std::string_view(cs(api("il2cpp_class_get_name", {klass}))) == "Mobile" &&
        is_audio_settings(api("il2cpp_class_get_declaring_type", {klass}))) {
        log("compat: metadata class %s", full_name(klass).c_str());
        set_mobile_class(klass);
        return true;
    }
    rejected_last.store(klass);
    return false;
}

U compat_nested_types(U target, U klass, U iter) {
    if (klass == mobile_handle()) return 0;
    if (!iter) return 0;
    if (ld64(iter) == mobile_handle()) return 0;
    const U args[] = {klass, iter};
    const U result = invoke_guest(target, args, 2);
    if (result || !is_audio_settings(klass)) return result;

    // Check for a real Mobile independently of the caller's iterator state.
    U scan = 0;
    while (const U nested = api("il2cpp_class_get_nested_types", {klass, reinterpret_cast<U>(&scan)}))
        if (is_mobile_class(nested)) return 0;

    set_mobile_class(mobile_handle());
    st64(iter, mobile_handle());
    return mobile_handle();
}

U compat_lookup(U target, U klass, U name, U argc) {
    if (klass != mobile_handle()) {
        const U args[] = {klass, name, argc};
        const U result = invoke_guest(target, args, 3);
        if (result) return result;
    }
    for (const auto& m : kMethods) {
        if (std::strcmp(cs(name), m.name) != 0) continue;
        log("compat: compat_lookup %s, argc=%d", m.name, static_cast<int>(argc));
        if (is_mobile_class(klass) && (static_cast<int>(argc) == -1 || argc == m.argc))
            return method_handle(m);
    }
    return 0;
}

U compat_iterate(U target, U klass, U iter) {
    if (!iter) return 0;
    const U cursor = ld64(iter);
    if (cursor == method_handle(kMethods[1])) return 0;

    const CompatMethod* next = &kMethods[1];
    if (cursor != method_handle(kMethods[0])) {
        if (klass != mobile_handle()) {
            const U args[] = {klass, iter};
            const U result = invoke_guest(target, args, 2);
            if (result) return result;
        }
        if (!is_mobile_class(klass)) return 0;
        next = &kMethods[0];
    }
    const U handle = method_handle(*next);
    st64(iter, handle);
    log("compat: compat_iterate %s, argc=%u", next->name, next->argc);
    return handle;
}

bool compat_class_api(const char* fn, U klass, U arg, U* result) {
    if (klass != mobile_handle()) return false;
    const std::string_view f = fn;
    if (f == "il2cpp_class_get_name") *result = reinterpret_cast<U>("Mobile");
    else if (f == "il2cpp_class_get_namespace") *result = reinterpret_cast<U>("");
    else if (f == "il2cpp_class_get_declaring_type") *result = g_audio_settings.load();
    else if (f == "il2cpp_class_get_image") *result = api("il2cpp_class_get_image", {g_audio_settings.load()});
    else if (f == "il2cpp_array_new" && arg == 0) {
        // Mobile is a static class. The native proxy roots a zero-length array
        // as its empty-array cache. Allocate a real managed reference array for that cache.
        *result = api("il2cpp_array_new", {system_class("Object"), arg});
    } else {
        log("compat: unsupported Mobile proxy class API %s", fn);
        fatal(nullptr, 0, "compat: Mobile proxy class cannot leave the native binding");
    }
    return true;
}

bool compat_method_api(const char* fn, const U* av, int n, U* result) {
    const CompatMethod* m = nullptr;
    for (int i = 0; i < n && !m; ++i) m = as_compat(av[i]);
    if (!m) return false;
    const std::string_view f = fn;
    if (f == "il2cpp_method_get_param_count") *result = m->argc;
    else if (f == "il2cpp_method_get_name") *result = reinterpret_cast<U>(m->name);
    else if (f == "il2cpp_method_get_class" || f == "il2cpp_method_get_declaring_type") *result = g_mobile_class.load();
    else if (f == "il2cpp_method_is_instance" || f == "il2cpp_method_is_generic" || f == "il2cpp_method_is_inflated")
        *result = 0;
    else if (f == "il2cpp_method_get_flags") {
        if (n > 1 && av[1]) st32(av[1], 0);              // iflags
        *result = 0x0093;  // Android metadata: assembly, static, hidebysig
    } else if (f == "il2cpp_method_get_return_type")
        *result = api("il2cpp_class_get_type", {system_class(m->argc ? "Void" : "Boolean")});
    else if (f == "il2cpp_method_get_param") *result = (m->argc && av[1] == 0) ? api("il2cpp_class_get_type", {system_class("Boolean")}) : 0;
    else if (f == "il2cpp_method_get_param_name") *result = (m->argc && av[1] == 0) ? reinterpret_cast<U>("mute") : 0;
    else if (f == "il2cpp_runtime_invoke" || f == "il2cpp_runtime_invoke_convert_args") {
        const bool boxed = f == "il2cpp_runtime_invoke_convert_args";
        const U exc = av[boxed ? 4 : 3];
        if (exc) st64(exc, 0);
        if (boxed && av[3] != m->argc) fatal(nullptr, 0, "compat: incorrect invoke argument count");
        U arg = m->argc && av[2] ? ld64(av[2]) : 0;
        if (boxed && arg) {
            if (api("il2cpp_object_get_class", {arg}) != system_class("Boolean"))
                fatal(nullptr, 0, "compat: expected boxed Boolean");
            arg = api("il2cpp_object_unbox", {arg});
        }
        *result = run(*m, arg, exc);
    } else {
        log("compat: unsupported method API %s for %s", fn, m->name);
        fatal(nullptr, 0, "compat: method handle cannot leave the native binding");
    }
    return true;
}

} // namespace urm
