// Exercise Baselib library opening and the real typed Win64 plugin bridges on Android.
#include "win32/w32.hpp"
#include <array>
#include <cmath>
#include <cstdio>
#include <initializer_list>
#include <cstring>
#include <string_view>
#include <chrono>
#include <thread>
#include <sys/resource.h>
#include <aaudio/AAudio.h>
#include <algorithm>
#include <atomic>
#include <dlfcn.h>

namespace urm {
const FnEntry fn_table[] = {};
const std::size_t fn_table_count = 0;
const u32 resume_table[] = {};
const std::size_t resume_table_count = 0;
const ImportEntry import_table[] = {};
const std::size_t import_table_count = 0;
}

using namespace urm;

static U ptr(const void* p) { return reinterpret_cast<U>(p); }

static U invoke(GuestFn fn, std::initializer_list<U> params) {
    if (!fn) std::exit(2);
    Ctx* c = thread_ctx();
    alignas(16) U frame[13] = {};
    const U sp = ptr(frame + 1);
    constexpr int regs[] = {1, 2, 8, 9};
    int i = 0;
    for (U arg : params) {
        if (i < 4) c->r[regs[i]] = arg;
        else frame[i + 2] = arg;
        ++i;
    }
    const U saved = c->r[4];
    c->r[4] = sp;
    fn(c);
    if (c->r[4] != sp + 8) std::exit(3);
    c->r[4] = saved;
    return c->r[0];
}

static U open_plugin(const char16_t* name, std::array<u64, 8>& error) {
    auto f = resolve_bridge("baselib.dll",
        "?Baselib_DynamicLibrary_OpenUtf16@il2cpp_baselib@@YA?AUBaselib_DynamicLibrary_Handle@1@PEBGPEAUBaselib_ErrorState@1@@Z");
    return invoke(f, {ptr(name), ptr(error.data())});
}

static GuestFn get_plugin_symbol(U lib, const char* name, std::array<u64, 8>& error) {
    auto f = resolve_bridge("baselib.dll",
        "?Baselib_DynamicLibrary_GetFunction@il2cpp_baselib@@YAPEAXUBaselib_DynamicLibrary_Handle@1@PEBDPEAUBaselib_ErrorState@1@@Z");
    return reinterpret_cast<GuestFn>(invoke(f, {lib, ptr(name), ptr(error.data())}));
}

static U test_call(const char16_t* plugin, const char* name, std::initializer_list<U> args) {
    std::array<u64, 8> error{};
    const U handle = open_plugin(plugin, error);
    if (error[5]) {
        std::fprintf(stderr, "Baselib open failed for %s with code %#llx\n", name,
                     static_cast<unsigned long long>(error[5]));
        std::exit(1);
    }
    auto f = get_plugin_symbol(handle, name, error);
    if (error[5] || !f) {
        std::fprintf(stderr, "Baselib GetFunction failed for %s\n", name);
        std::exit(1);
    }
    return invoke(f, args);
}

struct PluginSymbols {
    U handle;

    explicit PluginSymbols(const char16_t* name) {
        std::array<u64, 8> error{};
        handle = open_plugin(name, error);
        if (!handle || error[5]) std::exit(4);
    }

    GuestFn get(const char* name) const {
        std::array<u64, 8> error{};
        const auto fn = get_plugin_symbol(handle, name, error);
        if (error[5] || !fn) {
            std::fprintf(stderr, "Baselib stream symbol failed: %s\n", name);
            std::exit(4);
        }
        return fn;
    }
};

static bool exercise_stream(const PluginSymbols& opus, const PluginSymbols& fvad,
                            const PluginSymbols& nano, int worker, int iterations) {
    constexpr int rate = 16000, samples = 320;
    int error = 0;
    const U enc = invoke(opus.get("opus_encoder_create"), {rate, 1, 2048, ptr(&error)});
    const U dec = invoke(opus.get("opus_decoder_create"), {rate, 1, ptr(&error)});
    const U vad = invoke(fvad.get("fvad_new"), {});
    U tx = invoke(nano.get("nanosockets_create"), {65536, 65536});
    U rx = invoke(nano.get("nanosockets_create"), {65536, 65536});
    std::array<u8, 18> endpoint{}, from{};
    const auto address_set = nano.get("nanosockets_address_set_ip");
    const auto send = nano.get("nanosockets_send");
    const auto receive = nano.get("nanosockets_receive");
    const auto poll = nano.get("nanosockets_poll");
    const auto encode = opus.get("opus_encode_float");
    const auto decode = opus.get("opus_decode_float");
    const auto process = fvad.get("fvad_process");
    bool ok = enc && dec && vad && !error && static_cast<int>(tx) >= 0 && static_cast<int>(rx) >= 0 &&
        !invoke(fvad.get("fvad_set_sample_rate"), {vad, rate}) &&
        !invoke(address_set, {ptr(endpoint.data()), ptr("::1")}) &&
        !invoke(nano.get("nanosockets_bind"), {rx, ptr(endpoint.data())}) &&
        !invoke(nano.get("nanosockets_address_get"), {rx, ptr(endpoint.data())}) &&
        (endpoint[16] || endpoint[17]);
    std::array<float, samples> input{}, output{};
    std::array<std::int16_t, samples> pcm{};
    std::array<u8, 1275> packet{}, delivered{};
    int active = 0;
    for (int frame = 0; ok && frame < iterations; ++frame) {
        for (int i = 0; i < samples; ++i)
            input[i] = 0.24f * std::sin((frame * samples + i) * (0.13f + 0.01f * worker));
        const int bytes = static_cast<int>(invoke(encode,
            {enc, ptr(input.data()), samples, ptr(packet.data()), packet.size()}));
        ok = bytes > 0 && bytes <= static_cast<int>(packet.size()) &&
            static_cast<int>(invoke(send, {tx, ptr(endpoint.data()), ptr(packet.data()), static_cast<U>(bytes)})) == bytes &&
            static_cast<int>(invoke(poll, {rx, 1000})) > 0 &&
            static_cast<int>(invoke(receive, {rx, ptr(from.data()), ptr(delivered.data()), delivered.size()})) == bytes &&
            std::memcmp(packet.data(), delivered.data(), bytes) == 0 &&
            static_cast<int>(invoke(decode, {dec, ptr(delivered.data()), static_cast<U>(bytes),
                                              ptr(output.data()), samples, 0})) == samples;
        if (!ok) break;
        for (int i = 0; i < samples; ++i) {
            if (!std::isfinite(output[i])) { ok = false; break; }
            pcm[i] = static_cast<std::int16_t>(std::fmax(-1, std::fmin(1, output[i])) * 32767);
        }
        if (!ok) break;
        const auto voice = static_cast<int>(invoke(process, {vad, ptr(pcm.data()), samples}));
        ok = voice == 0 || voice == 1;
        active += voice == 1;
    }
    if (enc) invoke(opus.get("opus_encoder_destroy"), {enc});
    if (dec) invoke(opus.get("opus_decoder_destroy"), {dec});
    if (vad) invoke(fvad.get("fvad_free"), {vad});
    const auto destroy = nano.get("nanosockets_destroy");
    if (static_cast<int>(tx) >= 0) invoke(destroy, {ptr(&tx)});
    if (static_cast<int>(rx) >= 0) invoke(destroy, {ptr(&rx)});
    std::printf("%s stream worker=%d frames=%d vad_active=%d\n", ok ? "PASS" : "FAIL", worker,
                iterations, active);
    return ok;
}

struct AudioBuffer {
    std::array<float, 6400> samples{};
    std::atomic<int> offset{0};
    std::atomic<int> callbacks{0};
    bool capture = true;
};

static aaudio_data_callback_result_t audio_callback(AAudioStream*, void* data, void* buffer, int32_t frames) {
    auto& state = *static_cast<AudioBuffer*>(data);
    auto* pcm = static_cast<float*>(buffer);
    const int offset = state.offset.load();
    const int count = std::min(frames, static_cast<int>(state.samples.size()) - offset);
    if (state.capture) {
        std::copy_n(pcm, count, state.samples.data() + offset);
    } else {
        std::copy_n(state.samples.data() + offset, count, pcm);
        std::fill(pcm + count, pcm + frames, 0.0f);
    }
    ++state.callbacks;
    state.offset.store(offset + count);
    return offset + count == static_cast<int>(state.samples.size())
        ? AAUDIO_CALLBACK_RESULT_STOP : AAUDIO_CALLBACK_RESULT_CONTINUE;
}

static int audio_io(const PluginSymbols& opus, const PluginSymbols& fvad) {
    auto* lib = dlopen("libaaudio.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        std::fprintf(stderr, "AAudio unavailable: %s\n", dlerror());
        return 1;
    }
    // Resolve API 26 symbols at runtime so the other plugin tests retain their API 23 target.
    using Config = void (*)(AAudioStreamBuilder*, int32_t);
    using StreamControl = aaudio_result_t (*)(AAudioStream*);
    using Create = aaudio_result_t (*)(AAudioStreamBuilder**);
    using Open = aaudio_result_t (*)(AAudioStreamBuilder*, AAudioStream**);
    using Release = aaudio_result_t (*)(AAudioStreamBuilder*);
    using SetCallback = void (*)(AAudioStreamBuilder*, AAudioStream_dataCallback, void*);
    const auto create = reinterpret_cast<Create>(dlsym(lib, "AAudio_createStreamBuilder"));
    const auto set_direction = reinterpret_cast<Config>(dlsym(lib, "AAudioStreamBuilder_setDirection"));
    const auto set_format = reinterpret_cast<Config>(dlsym(lib, "AAudioStreamBuilder_setFormat"));
    const auto set_rate = reinterpret_cast<Config>(dlsym(lib, "AAudioStreamBuilder_setSampleRate"));
    const auto set_channels = reinterpret_cast<Config>(dlsym(lib, "AAudioStreamBuilder_setChannelCount"));
    const auto set_callback = reinterpret_cast<SetCallback>(dlsym(lib, "AAudioStreamBuilder_setDataCallback"));
    const auto open = reinterpret_cast<Open>(dlsym(lib, "AAudioStreamBuilder_openStream"));
    const auto release = reinterpret_cast<Release>(dlsym(lib, "AAudioStreamBuilder_delete"));
    const auto start = reinterpret_cast<StreamControl>(dlsym(lib, "AAudioStream_requestStart"));
    const auto close = reinterpret_cast<StreamControl>(dlsym(lib, "AAudioStream_close"));
    if (!create || !set_direction || !set_format || !set_rate || !set_channels || !set_callback || !open ||
        !release || !start || !close) {
        dlclose(lib);
        std::fputs("AAudio callback API unavailable\n", stderr);
        return 1;
    }
    constexpr int rate = 16000, samples = 320;
    const auto run = [&](AudioBuffer& buffer, aaudio_direction_t direction) {
        AAudioStreamBuilder* builder = nullptr;
        AAudioStream* stream = nullptr;
        auto result = create(&builder);
        if (result != AAUDIO_OK) return result;
        set_direction(builder, direction);
        set_format(builder, AAUDIO_FORMAT_PCM_FLOAT);
        set_rate(builder, rate);
        set_channels(builder, 1);
        set_callback(builder, audio_callback, &buffer);
        result = open(builder, &stream);
        release(builder);
        if (result != AAUDIO_OK) return result;
        result = start(stream);
        if (result == AAUDIO_OK) {
            const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (buffer.offset.load() < static_cast<int>(buffer.samples.size()) && std::chrono::steady_clock::now() < limit)
                std::this_thread::sleep_for(std::chrono::milliseconds(15));
            if (buffer.offset.load() != static_cast<int>(buffer.samples.size())) result = AAUDIO_ERROR_TIMEOUT;
        }
        close(stream);
        return result;
    };
    AudioBuffer input, output;
    output.capture = false;
    const int recorded = run(input, AAUDIO_DIRECTION_INPUT);
    std::printf("AAudio input result=%d frames=%d callbacks=%d\n", recorded, input.offset.load(), input.callbacks.load());
    int error = 0;
    const U enc = invoke(opus.get("opus_encoder_create"), {rate, 1, 2048, ptr(&error)});
    const U dec = invoke(opus.get("opus_decoder_create"), {rate, 1, ptr(&error)});
    const U vad = invoke(fvad.get("fvad_new"), {});
    if (!enc || !dec || !vad || error || invoke(fvad.get("fvad_set_sample_rate"), {vad, rate})) return 1;
    const auto encode = opus.get("opus_encode_float"), decode = opus.get("opus_decode_float");
    const auto process = fvad.get("fvad_process");
    std::array<u8, 1275> packet{};
    std::array<std::int16_t, samples> pcm{};
    int active = 0;
    double energy = 0;
    bool ok = true;
    for (std::size_t frame = 0; ok && frame < input.samples.size(); frame += samples) {
        for (std::size_t i = frame; i < frame + samples; ++i) {
            if (recorded != AAUDIO_OK) input.samples[i] = 0.12f * std::sin(0.143f * i);
            energy += input.samples[i] * input.samples[i];
        }
        const int bytes = static_cast<int>(invoke(encode,
            {enc, ptr(input.samples.data() + frame), samples, ptr(packet.data()), packet.size()}));
        ok = bytes > 0 && static_cast<int>(invoke(decode,
            {dec, ptr(packet.data()), static_cast<U>(bytes), ptr(output.samples.data() + frame), samples, 0})) == samples;
        if (!ok) break;
        for (int i = 0; i < samples; ++i)
            pcm[i] = static_cast<std::int16_t>(std::fmax(-1, std::fmin(1, output.samples[frame + i])) * 32767);
        const auto voice = static_cast<int>(invoke(process, {vad, ptr(pcm.data()), samples}));
        ok = voice == 0 || voice == 1;
        active += voice == 1;
    }
    invoke(opus.get("opus_encoder_destroy"), {enc});
    invoke(opus.get("opus_decoder_destroy"), {dec});
    invoke(fvad.get("fvad_free"), {vad});
    const int played = ok ? run(output, AAUDIO_DIRECTION_OUTPUT) : AAUDIO_ERROR_INTERNAL;
    std::printf("AAudio output result=%d frames=%d callbacks=%d source=%s rms=%.6f vad_active=%d\n",
        played, output.offset.load(), output.callbacks.load(), recorded == AAUDIO_OK ? "microphone" : "generated",
        std::sqrt(energy / input.samples.size()), active);
    dlclose(lib);
    return recorded == AAUDIO_OK && played == AAUDIO_OK && ok ? 0 : 1;
}

int main(int argc, char** argv) {
    constexpr auto opus = u"opus";
    constexpr auto fvad = u"fvad";
    constexpr int rate = 16000, frames = 320;
    int err = -1;
    const U enc = test_call(opus, "opus_encoder_create", {rate, 1, 2048, ptr(&err)});
    if (!enc || err) return 1;
    const U dec = test_call(opus, "opus_decoder_create", {rate, 1, ptr(&err)});
    if (!dec || err) return 1;
    const U version = test_call(opus, "opus_get_version_string", {});
    std::array<float, frames> input{}, output{};
    for (int i = 0; i < frames; ++i) input[i] = 0.6f * std::sin(0.19f * i);
    std::array<u8, 1275> packet{};
    int encoded = static_cast<int>(test_call(opus, "opus_encode_float",
                                           {enc, ptr(input.data()), frames, ptr(packet.data()), packet.size()}));
    if (encoded <= 0 || encoded > static_cast<int>(packet.size())) return 1;
    int decoded = static_cast<int>(test_call(opus, "opus_decode_float", {dec, ptr(packet.data()),
                                      static_cast<U>(encoded), ptr(output.data()), frames, 0}));
    float energy = 0;
    for (float x : output) {
        if (!std::isfinite(x)) return 1;
        energy += x * x;
    }
    if (decoded != frames || energy <= 0.01f) return 1;
    test_call(opus, "opus_encoder_destroy", {enc});
    test_call(opus, "opus_decoder_destroy", {dec});
    std::printf("PASS %s: %d encoded bytes, %d decoded samples, energy %.5f\n",
                reinterpret_cast<const char*>(version), encoded, decoded, energy);

    const U state = test_call(fvad, "fvad_new", {});
    if (!state || test_call(fvad, "fvad_set_mode", {state, 2}) ||
        test_call(fvad, "fvad_set_sample_rate", {state, rate})) return 1;
    std::array<std::int16_t, 160> silence{};
    if (test_call(fvad, "fvad_process", {state, ptr(silence.data()), silence.size()}) ||
        static_cast<int>(test_call(fvad, "fvad_process", {state, ptr(silence.data()), 3})) != -1) return 1;
    test_call(fvad, "fvad_reset", {state});
    test_call(fvad, "fvad_free", {state});
    std::puts("PASS libfvad: 10 ms silence, invalid frame length, reset and free");

    // Variadic CTLs: SET by value, GET through a pointer, RESET without argument, unknown request refused.
    const U enc2 = test_call(opus, "opus_encoder_create", {48000, 1, 2048, ptr(&err)});
    const U dec2 = test_call(opus, "opus_decoder_create", {48000, 1, ptr(&err)});
    if (!enc2 || !dec2 || err) return 1;
    std::int32_t value = 0, lookahead = 0, rate_out = 0;
    std::uint32_t range = 0;
    if (static_cast<int>(test_call(opus, "opus_encoder_ctl", {enc2, 4002, 24000})) != 0 ||      // SET_BITRATE
        static_cast<int>(test_call(opus, "opus_encoder_ctl", {enc2, 4003, ptr(&value)})) != 0 ||  // GET_BITRATE
        value != 24000) { std::fprintf(stderr, "bitrate %d\n", value); return 1; }
    if (static_cast<int>(test_call(opus, "opus_encoder_ctl", {enc2, 4010, 3})) != 0 ||          // SET_COMPLEXITY
        static_cast<int>(test_call(opus, "opus_encoder_ctl", {enc2, 4011, ptr(&value)})) != 0 || value != 3) return 1;
    if (static_cast<int>(test_call(opus, "opus_encoder_ctl", {enc2, 4027, ptr(&lookahead)})) != 0 ||  // LOOKAHEAD
        lookahead <= 0) return 1;
    if (static_cast<int>(test_call(opus, "opus_encoder_ctl", {enc2, 4028})) != 0) return 1;      // RESET_STATE
    std::array<float, 960> pcm{};
    for (int i = 0; i < 960; ++i) pcm[i] = 0.5f * std::sin(0.05f * i);
    std::array<u8, 1275> pkt{};
    const int bytes = static_cast<int>(test_call(opus, "opus_encode_float",
                                                 {enc2, ptr(pcm.data()), 960, ptr(pkt.data()), pkt.size()}));
    if (bytes <= 0 || static_cast<int>(test_call(opus, "opus_encoder_ctl", {enc2, 4031, ptr(&range)})) != 0 ||
        range == 0) return 1;                                                                       // FINAL_RANGE
    if (static_cast<int>(test_call(opus, "opus_decoder_ctl", {dec2, 4029, ptr(&rate_out)})) != 0 ||  // SAMPLE_RATE
        rate_out != 48000) return 1;
    if (static_cast<int>(test_call(opus, "opus_encoder_ctl", {enc2, 10024, 1})) != -5) return 1;  // private: refused
    test_call(opus, "opus_encoder_destroy", {enc2});
    test_call(opus, "opus_decoder_destroy", {dec2});
    std::printf("PASS opus ctl: bitrate 24000, complexity 3, lookahead %d, reset, final range %#x, decoder rate %d, "
                "private request -> OPUS_UNIMPLEMENTED\n", lookahead, range, rate_out);

    // Packed 18-byte struct by pointer (C# NanoSockets.Address: 16 IPv6 bytes + u16 port, Pack = 1).
    constexpr auto nano = u"nanosockets";
    alignas(2) std::array<u8, 18 + 2> a{}, b{};   // trailing guard bytes must stay untouched
    a[18] = a[19] = b[18] = b[19] = 0xA5;
    if (static_cast<int>(test_call(nano, "nanosockets_address_set_ip", {ptr(a.data()), ptr("127.0.0.1")})) != 0) return 1;
    a[16] = 0x39; a[17] = 0x30;                    // port 12345, host order as the C# struct stores it
    char text[64] = {};
    if (static_cast<int>(test_call(nano, "nanosockets_address_get_ip", {ptr(a.data()), ptr(text), sizeof text})) != 0 ||
        std::string_view(text).find("127.0.0.1") == std::string_view::npos) {
        std::fprintf(stderr, "address text '%s'\n", text);
        return 1;
    }
    std::memcpy(b.data(), a.data(), 18);
    // NanoStatus: 0 = OK (equal), -1 = Error (different)
    if (static_cast<int>(test_call(nano, "nanosockets_address_is_equal", {ptr(a.data()), ptr(b.data())})) != 0) return 1;
    b[17] ^= 1;
    if (static_cast<int>(test_call(nano, "nanosockets_address_is_equal", {ptr(a.data()), ptr(b.data())})) != -1) return 1;
    if (a[18] != 0xA5 || a[19] != 0xA5) return 1;
    std::printf("PASS NanoSockets Address: set/get ip '%s', port compared, no write past 18 bytes\n", text);

    // Unbridged exports must surface as FunctionNotFound instead of a raw AArch64 pointer.
    std::array<u64, 8> error{};
    const U handle = open_plugin(opus, error);
    if (error[5] || get_plugin_symbol(handle, "opus_multistream_encoder_ctl", error) ||
        static_cast<u32>(error[5]) != 0x06000001) return 1;
    std::puts("PASS Baselib: unbridged variadic export rejected");
    const PluginSymbols opus_stream(opus), fvad_stream(fvad), nano_stream(nano);
    if (invoke(nano_stream.get("nanosockets_initialize"), {})) return 1;
    constexpr int workers = 4, frames_per_worker = 256;
    std::array<std::thread, workers> threads;
    std::array<bool, workers> results{};
    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < workers; ++i)
        threads[i] = std::thread([&, i] { results[i] = exercise_stream(opus_stream, fvad_stream, nano_stream,
                                                                       i, frames_per_worker); });
    for (auto& thread : threads) thread.join();
    invoke(nano_stream.get("nanosockets_deinitialize"), {});
    for (bool ok : results) if (!ok) return 1;
    rusage usage{};
    if (getrusage(RUSAGE_SELF, &usage) != 0) return 1;
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
    std::printf("PASS pipeline: %d threads, %d UDP/Opus/VAD frames, %.1f ms, peak RSS %ld KiB\n",
                workers, workers * frames_per_worker, ms, usage.ru_maxrss);
    if (argc == 2 && std::string_view(argv[1]) == "--audio") return audio_io(opus_stream, fvad_stream);
    return 0;
}
