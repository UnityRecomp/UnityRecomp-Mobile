// Standalone diagnostic for the SDK's public Android ABI. No app ID or account data is supplied.
#include <dlfcn.h>
#include <jni.h>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <steam/steam_api_flat.h>
#include "inventory_symbols.inc"

namespace {

template <typename Function>
Function resolve(void* library, const char* name) {
    return reinterpret_cast<Function>(dlsym(library, name));
}

void record(std::ostream& report, const char* check, bool success) {
    report << "TEST " << check << (success ? " PASS\n" : " FAIL\n");
}

void check_local_functions(void* library, std::ostream& report) {
    const auto parse = resolve<decltype(&SteamAPI_SteamNetworkingIPAddr_ParseString)>(
        library, "SteamAPI_SteamNetworkingIPAddr_ParseString");
    const auto format = resolve<decltype(&SteamAPI_SteamNetworkingIPAddr_ToString)>(
        library, "SteamAPI_SteamNetworkingIPAddr_ToString");
    const auto ipv4 = resolve<decltype(&SteamAPI_SteamNetworkingIPAddr_GetIPv4)>(
        library, "SteamAPI_SteamNetworkingIPAddr_GetIPv4");
    const auto is_ipv4 = resolve<decltype(&SteamAPI_SteamNetworkingIPAddr_IsIPv4)>(
        library, "SteamAPI_SteamNetworkingIPAddr_IsIPv4");
    const auto clear = resolve<decltype(&SteamAPI_SteamNetworkingIdentity_Clear)>(
        library, "SteamAPI_SteamNetworkingIdentity_Clear");
    const auto set_bytes = resolve<decltype(&SteamAPI_SteamNetworkingIdentity_SetGenericBytes)>(
        library, "SteamAPI_SteamNetworkingIdentity_SetGenericBytes");
    const auto get_bytes = resolve<decltype(&SteamAPI_SteamNetworkingIdentity_GetGenericBytes)>(
        library, "SteamAPI_SteamNetworkingIdentity_GetGenericBytes");
    const auto is_invalid = resolve<decltype(&SteamAPI_SteamNetworkingIdentity_IsInvalid)>(
        library, "SteamAPI_SteamNetworkingIdentity_IsInvalid");

    SteamNetworkingIPAddr address{};
    char text[SteamNetworkingIPAddr::k_cchMaxString]{};
    bool valid = parse && format && is_ipv4 && ipv4 && parse(&address, "192.0.2.42:27015");
    if (valid) format(&address, text, sizeof text, true);
    record(report, "ipv4_roundtrip", valid && is_ipv4(&address) && ipv4(&address) == 0xc000022a &&
        std::strcmp(text, "192.0.2.42:27015") == 0);
    valid = parse && format && is_ipv4 && parse(&address, "[2001:db8::1]:27015");
    if (valid) format(&address, text, sizeof text, true);
    record(report, "ipv6_roundtrip", valid && !is_ipv4(&address) &&
        std::strcmp(text, "[2001:db8::1]:27015") == 0);
    record(report, "invalid_ip_rejected", parse && !parse(&address, "not-an-ip"));

    SteamNetworkingIdentity identity{};
    const unsigned char payload[] = {0x00, 0x7f, 0x80, 0xff};
    int length = 0;
    const uint8* bytes = nullptr;
    if (clear && set_bytes && get_bytes) {
        clear(&identity);
        if (set_bytes(&identity, payload, sizeof payload)) bytes = get_bytes(&identity, length);
    }
    record(report, "generic_identity_bytes", bytes && length == sizeof payload &&
        std::memcmp(bytes, payload, sizeof payload) == 0);
    if (clear) clear(&identity);
    record(report, "cleared_identity_invalid", clear && is_invalid && is_invalid(&identity));
}

void probe(const char* path, std::ostream& report) {
    void* library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    record(report, "android_elf_load", library != nullptr);
    if (!library) {
        const char* error = dlerror();
        if (error) report << "LOADER " << error << '\n';
        return;
    }

    report << "ABI address=" << sizeof(SteamNetworkingIPAddr)
           << " identity=" << sizeof(SteamNetworkingIdentity)
           << " pointer=" << sizeof(void*) << '\n';
    for (const char* symbol : reference_symbols) {
        if (!dlsym(library, symbol)) report << "MISSING " << symbol << '\n';
    }
    const auto running = resolve<decltype(&SteamAPI_IsSteamRunning)>(library, "SteamAPI_IsSteamRunning");
    const auto init = resolve<decltype(&SteamAPI_InitFlat)>(library, "SteamAPI_InitFlat");
    const auto shutdown = resolve<decltype(&SteamAPI_Shutdown)>(library, "SteamAPI_Shutdown");
    if (running) report << "CLIENT " << running() << '\n';
    if (init && shutdown) {
        SteamErrMsg error{};
        const auto result = init(&error);
        report << "INIT " << result << '\n';
        error[sizeof error - 1] = 0;
        if (error[0]) report << "DIAGNOSTIC " << error << '\n';
        if (result == k_ESteamAPIInitResult_OK) {
            check_local_functions(library, report);
            shutdown();
        } else {
            report << "LOCAL_CALLS skipped_without_session\n";
        }
    }
    dlclose(library);
}

}  // namespace

#ifdef URM_STEAM_PROBE_JNI
extern "C" JNIEXPORT jstring JNICALL
Java_dev_unityrecomp_mobile_steamprobe_MainActivity_runProbe(JNIEnv* env, jclass) {
    std::ostringstream report;
    probe("libsteam_api.so", report);
    return env->NewStringUTF(report.str().c_str());
}
#else
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    std::cout << std::unitbuf;
    probe(argv[1], std::cout);
    return 0;
}
#endif
