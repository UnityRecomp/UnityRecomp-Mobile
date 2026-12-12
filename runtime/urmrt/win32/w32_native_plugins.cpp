// Typed Win64 entry points for the locally built Android plugins.
#include "w32.hpp"
#include <aaudio/AAudio.h>
#include <atomic>
#include <climits>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <vector>
#include <netinet/in.h>
#include <poll.h>
#include <type_traits>
#include <utility>

namespace urm {
namespace {

struct Library {
    const char* windows;
    const char* android;
    void* handle = nullptr;
};

Library nano{"nanosockets.dll", "libnanosockets.so"};
Library opus{"opus.dll", "libopus.so"};
Library fvad{"fvad.dll", "libfvad.so"};
Library egpv{"opus_egpv.dll", "libopus.so"};  // Photon Voice's Opus: the standard API plus typed *_ctl_set / *_ctl_get
Library audioin{"audioin.dll", "libaaudio.so"};
std::mutex library_mutex;

void* open(Library& lib) {
    std::lock_guard<std::mutex> guard(library_mutex);
    if (!lib.handle) lib.handle = dlopen(lib.android, RTLD_NOW | RTLD_LOCAL);
    return lib.handle;
}

Library* library(const char* name) {
    for (auto* candidate : {&nano, &opus, &fvad, &egpv, &audioin})
        if (std::strcmp(name, candidate->windows) == 0) return candidate;
    return nullptr;
}

template<class T> T read_arg(Ctx* c, unsigned index) {
    if constexpr (std::is_pointer_v<T>) return reinterpret_cast<T>(arg(c, index));
    else return static_cast<T>(arg(c, index));
}

template<class T> void write_ret(Ctx* c, T value) {
    if constexpr (std::is_pointer_v<T>) ret(c, reinterpret_cast<U>(value));
    else if constexpr (sizeof(T) <= 4) ret(c, static_cast<u32>(value));
    else ret(c, static_cast<U>(value));
}

template<class F> F symbol(Ctx* c, Library& lib, const char* name) {
    void* handle = open(lib);
    auto* address = handle ? dlsym(handle, name) : nullptr;
    if (!address) missing_import(c, lib.windows, name);
    return reinterpret_cast<F>(address);
}

template<class R, class... A, std::size_t... I>
void invoke(Ctx* c, Library& lib, const char* name, std::index_sequence<I...>) {
    auto f = symbol<R (*)(A...)>(c, lib, name);
    if constexpr (std::is_void_v<R>) {
        f(read_arg<A>(c, I)...);
        ret_void(c);
    } else {
        write_ret(c, f(read_arg<A>(c, I)...));
    }
}

// NanoSockets C# explicitly packs sixteen IPv6 bytes and a host-order port in 18 bytes.
// The native C type may have trailing padding. Copy the actual fields into aligned storage.
struct NanoAddress { in6_addr ipv6; u16 port; };
constexpr std::size_t address_bytes = 18;
static_assert(offsetof(NanoAddress, port) == 16);
using Socket = std::int64_t;

NanoAddress read_address(U ptr) {
    NanoAddress address{};
    if (ptr) std::memcpy(&address, reinterpret_cast<const void*>(ptr), address_bytes);
    return address;
}

void store_address(U ptr, const NanoAddress& address) {
    if (ptr) std::memcpy(reinterpret_cast<void*>(ptr), &address, address_bytes);
}

template<class R, class... A>
void invoke_plugin(Ctx* c, Library& lib, const char* name) {
    invoke<R, A...>(c, lib, name, std::index_sequence_for<A...>{});
}

constexpr const char* nano_dll = "nanosockets.dll";
constexpr const char* opus_dll = "opus.dll";
constexpr const char* fvad_dll = "fvad.dll";
constexpr const char* egpv_dll = "opus_egpv.dll";
constexpr const char* audioin_dll = "audioin.dll";
#define PLUGIN(lib, name, ...) \
    W32(lib##_dll, #name) { invoke_plugin<__VA_ARGS__>(c, lib, #name); }

PLUGIN(nano, nanosockets_initialize, int)
PLUGIN(nano, nanosockets_deinitialize, void)
PLUGIN(nano, nanosockets_create, Socket, int, int)
PLUGIN(nano, nanosockets_destroy, void, Socket*)

W32(nano_dll, "nanosockets_bind") {
    const auto address = read_address(arg(c, 1));
    write_ret(c, symbol<int (*)(Socket, const NanoAddress*)>(c, nano, "nanosockets_bind")(
        read_arg<Socket>(c, 0), arg(c, 1) ? &address : nullptr));
}
W32(nano_dll, "nanosockets_connect") {
    const auto address = read_address(arg(c, 1));
    write_ret(c, symbol<int (*)(Socket, const NanoAddress*)>(c, nano, "nanosockets_connect")(
        read_arg<Socket>(c, 0), arg(c, 1) ? &address : nullptr));
}
W32(nano_dll, "nanosockets_set_option") {
    // The Windows plugin takes Winsock option numbers and layouts.
    resolve_bridge("ws2_32.dll", "#21")(c);
}
W32(nano_dll, "nanosockets_get_option") {
    resolve_bridge("ws2_32.dll", "#7")(c);
}
W32(nano_dll, "nanosockets_set_nonblocking") {
    const int fd = read_arg<int>(c, 0);
    const int flags = fcntl(fd, F_GETFL);
    write_ret(c, flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK));
}
W32(nano_dll, "nanosockets_set_dontfragment") {
    const int state = read_arg<u8>(c, 1) == 1;
    write_ret(c, setsockopt(read_arg<int>(c, 0), IPPROTO_IPV6, IPV6_DONTFRAG, &state, sizeof(state)));
}
W32(nano_dll, "nanosockets_poll") {
    const auto fd = read_arg<Socket>(c, 0);
    const int timeout = read_arg<int>(c, 1);
    if (fd < 0 || fd > INT_MAX || timeout < 0) {
        write_ret(c, -1);
        return;
    }
    pollfd p{static_cast<int>(fd), POLLIN, 0};
    const int count = poll(&p, 1, timeout);
    write_ret(c, p.revents & POLLNVAL ? -1 : count);
}
W32(nano_dll, "nanosockets_send") {
    const auto address = read_address(arg(c, 1));
    write_ret(c, symbol<int (*)(Socket, const NanoAddress*, const u8*, int)>(c, nano, "nanosockets_send")(
        read_arg<Socket>(c, 0), arg(c, 1) ? &address : nullptr, read_arg<const u8*>(c, 2), read_arg<int>(c, 3)));
}
W32(nano_dll, "nanosockets_receive") {
    NanoAddress address{};
    const auto ptr = arg(c, 1);
    const auto count = symbol<int (*)(Socket, NanoAddress*, u8*, int)>(c, nano, "nanosockets_receive")(
        read_arg<Socket>(c, 0), ptr ? &address : nullptr, read_arg<u8*>(c, 2), read_arg<int>(c, 3));
    if (count >= 0) store_address(ptr, address);
    write_ret(c, count);
}
W32(nano_dll, "nanosockets_address_get") {
    NanoAddress address{};
    const int status = symbol<int (*)(Socket, NanoAddress*)>(c, nano, "nanosockets_address_get")(
        read_arg<Socket>(c, 0), &address);
    if (status == 0) store_address(arg(c, 1), address);
    write_ret(c, status);
}
W32(nano_dll, "nanosockets_address_is_equal") {
    const auto a = read_address(arg(c, 0)), b = read_address(arg(c, 1));
    write_ret(c, symbol<int (*)(const NanoAddress*, const NanoAddress*)>(c, nano, "nanosockets_address_is_equal")(&a, &b));
}

#define NANO_SET(name) \
    W32(nano_dll, #name) { \
        const auto ptr = arg(c, 0); \
        auto address = read_address(ptr); \
        const int status = symbol<int (*)(NanoAddress*, const char*)>(c, nano, #name)(&address, read_arg<const char*>(c, 1)); \
        if (status == 0) store_address(ptr, address); \
        write_ret(c, status); \
    }
#define NANO_GET(name) \
    W32(nano_dll, #name) { \
        const auto address = read_address(arg(c, 0)); \
        write_ret(c, symbol<int (*)(const NanoAddress*, char*, int)>(c, nano, #name)( \
            &address, read_arg<char*>(c, 1), read_arg<int>(c, 2))); \
    }
NANO_SET(nanosockets_address_set_ip)
NANO_SET(nanosockets_address_set_hostname)
NANO_GET(nanosockets_address_get_ip)
NANO_GET(nanosockets_address_get_hostname)
#undef NANO_SET
#undef NANO_GET

struct OpusEncoder;
struct OpusDecoder;
PLUGIN(opus, opus_encoder_create, OpusEncoder*, int, int, int, int*)
PLUGIN(opus, opus_encoder_destroy, void, OpusEncoder*)
PLUGIN(opus, opus_encoder_get_size, int, int)
PLUGIN(opus, opus_encoder_init, int, OpusEncoder*, int, int, int)
PLUGIN(opus, opus_encode, int, OpusEncoder*, const std::int16_t*, int, u8*, int)
PLUGIN(opus, opus_encode_float, int, OpusEncoder*, const float*, int, u8*, int)
PLUGIN(opus, opus_decoder_create, OpusDecoder*, int, int, int*)
PLUGIN(opus, opus_decoder_destroy, void, OpusDecoder*)
PLUGIN(opus, opus_decoder_get_size, int, int)
PLUGIN(opus, opus_decoder_init, int, OpusDecoder*, int, int)
PLUGIN(opus, opus_decode, int, OpusDecoder*, const u8*, int, std::int16_t*, int, int)
PLUGIN(opus, opus_decode_float, int, OpusDecoder*, const u8*, int, float*, int, int)
PLUGIN(opus, opus_packet_get_nb_channels, int, const u8*)
PLUGIN(opus, opus_packet_get_bandwidth, int, const u8*)
// opus_encoder_ctl / opus_decoder_ctl are variadic. The game's C# declares them with fixed signatures
// (st, request, int value) and (st, request, out int value); on Win64 a variadic call is an ordinary call, so
// the guest passes the third argument in R8. AAPCS64 variadic arguments must be passed with their real type.
// opus_defines.h fixes the types of the generic requests 4000..4099: even = SET (opus_int32 by value), odd =
// GET (pointer to a 32-bit value), 4028 OPUS_RESET_STATE takes no argument. Other requests (multistream,
// private CELT/SILK ones) have per-request types: they are not forwarded and return OPUS_UNIMPLEMENTED, the
// value libopus itself returns for a request it does not handle, with a diagnostic.
constexpr int opus_unimplemented = -5;
constexpr int opus_reset_state = 4028;

template<class State>
void opus_ctl(Ctx* c, const char* name, Library& lib = opus) {
    auto f = symbol<int (*)(State*, int, ...)>(c, lib, name);
    auto* st = read_arg<State*>(c, 0);
    const int request = read_arg<int>(c, 1);
    int result;
    if (request == opus_reset_state) {
        result = f(st, request);
    } else if (request >= 4000 && request < 4100 && (request & 1)) {
        result = f(st, request, read_arg<std::int32_t*>(c, 2));
    } else if (request >= 4000 && request < 4100) {
        result = f(st, request, read_arg<std::int32_t>(c, 2));
    } else {
        std::fprintf(stderr, "urm: %s request %d has no typed bridge (OPUS_UNIMPLEMENTED)\n", name, request);
        result = opus_unimplemented;
    }
    write_ret(c, result);
}

W32(opus_dll, "opus_encoder_ctl") { opus_ctl<OpusEncoder>(c, "opus_encoder_ctl"); }
W32(opus_dll, "opus_decoder_ctl") { opus_ctl<OpusDecoder>(c, "opus_decoder_ctl"); }

PLUGIN(opus, opus_get_version_string, const char*)
PLUGIN(opus, opus_strerror, const char*, int)

// ---- Photon Voice: Opus -------------------------------------------------------------------------------------------
PLUGIN(egpv, opus_encoder_create, OpusEncoder*, int, int, int, int*)
PLUGIN(egpv, opus_encoder_destroy, void, OpusEncoder*)
PLUGIN(egpv, opus_encoder_get_size, int, int)
PLUGIN(egpv, opus_encoder_init, int, OpusEncoder*, int, int, int)
PLUGIN(egpv, opus_encode, int, OpusEncoder*, const std::int16_t*, int, u8*, int)
PLUGIN(egpv, opus_encode_float, int, OpusEncoder*, const float*, int, u8*, int)
PLUGIN(egpv, opus_decoder_create, OpusDecoder*, int, int, int*)
PLUGIN(egpv, opus_decoder_destroy, void, OpusDecoder*)
PLUGIN(egpv, opus_decoder_get_size, int, int)
PLUGIN(egpv, opus_decoder_init, int, OpusDecoder*, int, int)
PLUGIN(egpv, opus_decode, int, OpusDecoder*, const u8*, int, std::int16_t*, int, int)
PLUGIN(egpv, opus_decode_float, int, OpusDecoder*, const u8*, int, float*, int, int)
PLUGIN(egpv, opus_packet_get_nb_channels, int, const u8*)
PLUGIN(egpv, opus_packet_get_bandwidth, int, const u8*)
PLUGIN(egpv, opus_get_version_string, const char*)
PLUGIN(egpv, opus_strerror, const char*, int)
// The fixed-argument wrappers of the variadic ctl functions: int by value (set), int* (get).
#define EGPV_CTL(kind, suffix, type)     W32(egpv_dll, "opus_" #kind "_ctl_" #suffix) {         write_ret(c, symbol<int (*)(void*, int, ...)>(c, egpv, "opus_" #kind "_ctl")(             read_arg<void*>(c, 0), read_arg<int>(c, 1), read_arg<type>(c, 2)));     }
EGPV_CTL(encoder, set, std::int32_t)
EGPV_CTL(encoder, get, std::int32_t*)
EGPV_CTL(decoder, set, std::int32_t)
EGPV_CTL(decoder, get, std::int32_t*)
#undef EGPV_CTL
W32(egpv_dll, "opus_encoder_ctl") { opus_ctl<OpusEncoder>(c, "opus_encoder_ctl", egpv); }
W32(egpv_dll, "opus_decoder_ctl") { opus_ctl<OpusDecoder>(c, "opus_decoder_ctl", egpv); }

// ---- Photon Voice: microphone (AudioIn.dll) ------------------------------------------------------------------------
// The Windows plugin captures 16 kHz mono 16-bit audio with the system's voice processing and hands it to
// callback(instance, buffer, bytes) on its own thread. Here: AAudio, voice communication preset (the device's echo
// cancellation and noise suppression). One capture thread serves every instance and is never ended, because the guest
// runtime attaches it on its first callback; the stream is open only while an instance exists.
struct Mic { int id; U callback; };
std::mutex mic_mutex;
std::condition_variable mic_changed;
std::vector<Mic*> mics;
constexpr int mic_rate = 16000, mic_frames = 160;  // 10 ms

AAudioStream* mic_open(Ctx* c) {
    AAudioStreamBuilder* b = nullptr;
    auto r = symbol<aaudio_result_t (*)(AAudioStreamBuilder**)>(c, audioin, "AAudio_createStreamBuilder")(&b);
    if (r != AAUDIO_OK) { log("microphone: no stream builder (%d)", r); return nullptr; }
#define SET(name, value) symbol<void (*)(AAudioStreamBuilder*, int32_t)>(c, audioin, "AAudioStreamBuilder_set" #name)(b, value)
    SET(Direction, AAUDIO_DIRECTION_INPUT);
    SET(SampleRate, mic_rate);
    SET(ChannelCount, 1);
    SET(Format, AAUDIO_FORMAT_PCM_I16);
    SET(InputPreset, AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION);
#undef SET
    AAudioStream* s = nullptr;
    r = symbol<aaudio_result_t (*)(AAudioStreamBuilder*, AAudioStream**)>(c, audioin, "AAudioStreamBuilder_openStream")(b, &s);
    symbol<aaudio_result_t (*)(AAudioStreamBuilder*)>(c, audioin, "AAudioStreamBuilder_delete")(b);
    if (r == AAUDIO_OK) r = symbol<aaudio_result_t (*)(AAudioStream*)>(c, audioin, "AAudioStream_requestStart")(s);
    if (r != AAUDIO_OK) {
        log("microphone: cannot record (AAudio %d)", r);
        if (s) symbol<aaudio_result_t (*)(AAudioStream*)>(c, audioin, "AAudioStream_close")(s);
        return nullptr;
    }
    log("microphone: recording, 16 kHz mono");
    return s;
}

void mic_thread() {
    Ctx* c = thread_ctx();
    const auto read = symbol<aaudio_result_t (*)(AAudioStream*, void*, int32_t, int64_t)>(c, audioin, "AAudioStream_read");
    const auto close = symbol<aaudio_result_t (*)(AAudioStream*)>(c, audioin, "AAudioStream_close");
    AAudioStream* s = nullptr;
    std::int16_t pcm[mic_frames];
    for (;;) {
        std::vector<Mic> now;
        {
            std::unique_lock<std::mutex> l(mic_mutex);
            if (mics.empty() && s) { l.unlock(); close(s); s = nullptr; log("microphone: closed"); l.lock(); }
            mic_changed.wait(l, [] { return !mics.empty(); });
        }
        if (!s && !(s = mic_open(c))) { std::this_thread::sleep_for(std::chrono::seconds(2)); continue; }
        const int n = read(s, pcm, mic_frames, 200000000);
        if (n < 0) { log("microphone: read failed (AAudio %d), reopening", n); close(s); s = nullptr; continue; }
        if (n == 0) continue;
        {
            std::lock_guard<std::mutex> l(mic_mutex);
            for (Mic* m : mics) now.push_back(*m);
        }
        for (const Mic& m : now) {  // a callback for an instance that was just destroyed is ignored by the game
            const U a[3] = {static_cast<u32>(m.id), reinterpret_cast<U>(pcm), static_cast<U>(n) * 2};
            invoke_guest(m.callback, a, 3);
        }
    }
}

W32(audioin_dll, "Photon_Audio_In_Create") {  // (instance, mode, microphone, speaker, callback, 4 feature flags)
    auto* m = new Mic{read_arg<int>(c, 0), arg(c, 4)};
    {
        std::lock_guard<std::mutex> l(mic_mutex);
        mics.push_back(m);
    }
    static std::once_flag once;
    std::call_once(once, [] { std::thread(mic_thread).detach(); });
    mic_changed.notify_one();
    ret(c, reinterpret_cast<U>(m));
}
W32(audioin_dll, "Photon_Audio_In_Destroy") {
    auto* m = read_arg<Mic*>(c, 0);
    std::lock_guard<std::mutex> l(mic_mutex);
    for (auto it = mics.begin(); it != mics.end(); ++it)
        if (*it == m) { mics.erase(it); delete m; break; }
    ret_void(c);
}
// Android picks the active microphone itself (built-in, headset...): one entry. Strings are read as UTF-16.
int mic_enumerator;
W32(audioin_dll, "Photon_Audio_In_CreateMicEnumerator") { ret(c, reinterpret_cast<U>(&mic_enumerator)); }
W32(audioin_dll, "Photon_Audio_In_DestroyMicEnumerator") { ret_void(c); }
W32(audioin_dll, "Photon_Audio_In_MicEnumerator_Count") { ret(c, 1); }
W32(audioin_dll, "Photon_Audio_In_MicEnumerator_IDAtIndex") { ret(c, 0); }
W32(audioin_dll, "Photon_Audio_In_MicEnumerator_NameAtIndex") {
    static const char16_t name[] = u"Microphone";
    ret(c, reinterpret_cast<U>(name));
}

struct Fvad;
PLUGIN(fvad, fvad_new, Fvad*)
PLUGIN(fvad, fvad_free, void, Fvad*)
PLUGIN(fvad, fvad_reset, void, Fvad*)
PLUGIN(fvad, fvad_set_mode, int, Fvad*, int)
PLUGIN(fvad, fvad_set_sample_rate, int, Fvad*, int)
PLUGIN(fvad, fvad_process, int, Fvad*, const std::int16_t*, std::size_t)
#undef PLUGIN
} // namespace

bool steam_forward_configured();  // w32_steam_api.cpp
bool eos_open();                         // w32_eos.cpp (V20)
bool eos_has_symbol(const char* name);   // w32_eos.cpp

// A missing library must keep producing DllNotFoundException through Baselib.
// steam_api64.dll opens only when the SteamBridge pairing file exists (V19.9, personal use).
bool can_open_plugin(const char* dll) {
    if (std::strcmp(dll, "steam_api64.dll") == 0) return steam_forward_configured();
    // EOSSDK-Win64-Shipping.dll -> official EOS SDK for Android 1.19.0.3 (libEOSSDK.so), V20.
    if (std::strcmp(dll, "eossdk-win64-shipping.dll") == 0) return eos_open();
    auto* lib = library(dll);
    return !lib || open(*lib);
}

bool has_plugin_symbol(const char* dll, const char* name) {
    if (std::strcmp(dll, "eossdk-win64-shipping.dll") == 0) return eos_has_symbol(name);
    auto* lib = library(dll);
    if (!lib) return true;
    if (lib == &audioin) return true;  // implemented above over AAudio
    if (lib == &egpv && (std::strstr(name, "_ctl_set") || std::strstr(name, "_ctl_get"))) return open(egpv);
    void* handle = open(*lib);
    return handle && dlsym(handle, name);
}
} // namespace urm
