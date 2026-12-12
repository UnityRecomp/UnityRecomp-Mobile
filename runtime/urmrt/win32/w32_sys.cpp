// System-service bridges needed by the recompiled EOS SDK module: GUID generation (ole32), multimedia timer
// queries (winmm), known folders (shell32) and read-only registry access (advapi32). Each call does what Windows
// documents, or returns the Windows error a real system gives for that state (Android has no registry, so every
// key is absent and every open reports ERROR_FILE_NOT_FOUND, logged). Writes to the registry stay unbridged.
#include "w32.hpp"
#include "../urm_runtime.hpp"
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <dlfcn.h>
#include <jni.h>
#include <mutex>
#include <string>
#include <vector>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <unistd.h>

namespace urm {

// ============================================================================ ole32
W32("ole32.dll", "CoCreateGuid") {
    // RFC 4122 version 4 GUID from the kernel CSPRNG (what UuidCreate does on Windows)
    u8 b[16];
    std::size_t got = 0;
    while (got < sizeof b) {
        const long r = syscall(SYS_getrandom, b + got, sizeof b - got, 0);
        if (r < 0) { if (errno == EINTR) continue; ret(c, 0x80004005u); return; }  // E_FAIL
        got += static_cast<std::size_t>(r);
    }
    b[7] = static_cast<u8>((b[7] & 0x0F) | 0x40);  // Data3 (little-endian) high nibble = version 4
    b[8] = static_cast<u8>((b[8] & 0x3F) | 0x80);  // variant 10xx
    const U out = arg(c, 0);
    if (!out) { ret(c, 0x80070057u); return; }      // E_INVALIDARG
    for (int i = 0; i < 16; ++i) st8(out + i, b[i]);
    ret(c, 0);
}

// ============================================================================ winmm
static constexpr const char* WINMM = "WINMM.dll";
W32(WINMM, "timeGetTime") {
    // milliseconds since system start (wraps every 2^32 ms like Windows)
    timespec ts{};
    clock_gettime(CLOCK_BOOTTIME, &ts);
    ret(c, static_cast<u32>(static_cast<U>(ts.tv_sec) * 1000u + static_cast<U>(ts.tv_nsec) / 1000000u));
}
// timeBeginPeriod/timeEndPeriod request a minimum timer resolution of uPeriod ms (1..1000000). Bionic sleeps and
// waits already have sub-millisecond resolution, so every valid request is met as Windows guarantees it.
W32(WINMM, "timeBeginPeriod") { const u32 p = static_cast<u32>(arg(c, 0)); ret(c, (p >= 1 && p <= 1000000) ? 0 : 97); }  // TIMERR_NOCANDO
W32(WINMM, "timeEndPeriod") { const u32 p = static_cast<u32>(arg(c, 0)); ret(c, (p >= 1 && p <= 1000000) ? 0 : 97); }

// ============================================================================ shell32: known folders
// The app's private files directory stands in for the user profile: each known folder maps to a directory under
// it (created on demand), returned in the Z: drive form the rest of the layer uses.
static std::string app_files_dir() {
    static std::string dir;
    static std::once_flag once;
    std::call_once(once, [] {
        char pkg[256] = {};
        if (FILE* f = std::fopen("/proc/self/cmdline", "rb")) {
            const std::size_t n = std::fread(pkg, 1, sizeof pkg - 1, f);
            pkg[n] = 0;
            std::fclose(f);
        }
        if (char* colon = std::strchr(pkg, ':')) *colon = 0;  // ":process" suffix of secondary processes
        dir = std::string("/data/user/0/") + pkg + "/files";
    });
    return dir;
}
static void mkdirs(const std::string& p) {
    for (std::size_t i = 1; i <= p.size(); ++i)
        if (i == p.size() || p[i] == '/') mkdir(p.substr(0, i).c_str(), 0700);
}
struct KnownFolder { u32 d1; u16 d2, d3; u8 d4[8]; const char* sub; };
static const KnownFolder kKnown[] = {
    {0xF1B32785, 0x6FBA, 0x4FCF, {0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91}, "Users/user/AppData/Local"},
    {0x3EB685DB, 0x65F9, 0x4CF6, {0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D}, "Users/user/AppData/Roaming"},
    {0xA520A1A4, 0x1780, 0x4FF6, {0xBD, 0x18, 0x16, 0x73, 0x43, 0xC5, 0xAF, 0x16}, "Users/user/AppData/LocalLow"},
    {0xFDD39AD0, 0x238F, 0x46AF, {0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7}, "Users/user/Documents"},
    {0x5E6C858F, 0x0E22, 0x4760, {0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73}, "Users/user"},          // Profile
    {0x62AB5D82, 0xFDC1, 0x4DC3, {0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97}, "ProgramData"},
};
W32("SHELL32.dll", "SHGetKnownFolderPath") {
    const U rfid = arg(c, 0), out = arg(c, 3);
    if (out) st64(out, 0);
    if (!rfid || !out) { ret(c, 0x80070057u); return; }  // E_INVALIDARG
    const u32 d1 = ld32(rfid);
    const u16 d2 = ld16(rfid + 4), d3 = ld16(rfid + 6);
    for (const KnownFolder& k : kKnown) {
        if (k.d1 != d1 || k.d2 != d2 || k.d3 != d3) continue;
        bool same = true;
        for (int i = 0; i < 8; ++i) same = same && ld8(rfid + 8 + i) == k.d4[i];
        if (!same) continue;
        const std::string host = app_files_dir() + "/" + k.sub;
        mkdirs(host);
        std::string win = "Z:" + host;
        for (char& ch : win) if (ch == '/') ch = '\\';
        const std::u16string w = u2w(win);
        auto* mem = static_cast<char16_t*>(std::malloc((w.size() + 1) * sizeof(char16_t)));  // CoTaskMemFree = free
        if (!mem) { ret(c, 0x8007000Eu); return; }  // E_OUTOFMEMORY
        std::memcpy(mem, w.data(), w.size() * sizeof(char16_t));
        mem[w.size()] = 0;
        st64(out, reinterpret_cast<U>(mem));
        ret(c, 0);
        return;
    }
    log("SHGetKnownFolderPath({%08X-%04X-%04X-...}): folder not present on Android", d1, d2, d3);
    ret(c, 0x80070002u);  // HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)
}

// ============================================================================ advapi32: registry (read-only)
static constexpr const char* ADV = "ADVAPI32.dll";
static bool predefined_key(U h) { return h >= 0x80000000u && h <= 0x80000007u; }  // HKEY_CLASSES_ROOT..
W32(ADV, "RegOpenKeyExW") {
    const U key = arg(c, 0), sub = arg(c, 1), out = arg(c, 4);
    if (out) st64(out, 0);
    if (!predefined_key(key)) { ret(c, 6); return; }  // ERROR_INVALID_HANDLE: no key is ever opened
    log("RegOpenKeyExW(%#llx, \"%s\"): no registry on Android, key absent", static_cast<unsigned long long>(key),
        sub ? w2u(sub).c_str() : "");
    ret(c, 2);  // ERROR_FILE_NOT_FOUND
}
W32(ADV, "RegQueryValueExW") {
    const U key = arg(c, 0), name = arg(c, 1);
    if (!predefined_key(key)) { ret(c, 6); return; }
    log("RegQueryValueExW(%#llx, \"%s\"): no registry on Android, value absent",
        static_cast<unsigned long long>(key), name ? w2u(name).c_str() : "");
    ret(c, 2);
}
W32(ADV, "RegCloseKey") { ret(c, predefined_key(arg(c, 0)) ? 0 : 6); }

// ============================================================================ crypt32: system certificate stores
// "ROOT" is the device's trusted CA set (the Conscrypt APEX copy on Android 14+, else /system/etc/security/cacerts;
// PEM files) exposed as read-only X.509 CERT_CONTEXTs. Other system stores ("CA", "MY", ...) have no Android
// counterpart readable by an app and open empty. The store is process-lifetime (Windows caches system stores too):
// contexts stay valid until exit, so Free/Duplicate are reference no-ops on Android.
static constexpr const char* CRYPT32 = "CRYPT32.dll";
struct CertCtx {                 // CERT_CONTEXT (x64 layout)
    u32 encoding;                // +0x00 dwCertEncodingType
    u32 pad;
    U pb;                        // +0x08 pbCertEncoded
    u32 cb;                      // +0x10 cbCertEncoded
    u32 pad2;
    U info;                      // +0x18 pCertInfo (not decoded: CERT_INFO consumers stay unbridged)
    U store;                     // +0x20 hCertStore
};
static_assert(sizeof(CertCtx) == 0x28, "CERT_CONTEXT layout");
struct CertStore { u32 magic = 0x43535452; std::vector<CertCtx*> certs; };
static int b64v(char ch) {
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9') return ch - '0' + 52;
    if (ch == '+') return 62;
    if (ch == '/') return 63;
    return -1;
}
static void pem_certs(const std::string& text, std::vector<std::vector<u8>>& out) {
    static const char kBegin[] = "-----BEGIN CERTIFICATE-----", kEnd[] = "-----END CERTIFICATE-----";
    std::size_t pos = 0;
    while ((pos = text.find(kBegin, pos)) != std::string::npos) {
        const std::size_t b = pos + sizeof kBegin - 1, e = text.find(kEnd, b);
        if (e == std::string::npos) break;
        std::vector<u8> der;
        u32 acc = 0;
        int bits = 0;
        for (std::size_t i = b; i < e; ++i) {
            const int v = b64v(text[i]);
            if (v < 0) continue;
            acc = (acc << 6) | static_cast<u32>(v);
            bits += 6;
            if (bits >= 8) { bits -= 8; der.push_back(static_cast<u8>(acc >> bits)); }
        }
        if (!der.empty()) out.push_back(std::move(der));
        pos = e + sizeof kEnd - 1;
    }
}
static CertStore* root_store() {
    static CertStore* st = nullptr;
    static std::once_flag once;
    std::call_once(once, [] {
        st = new CertStore;
        const char* dir = nullptr;
        for (const char* d : {"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"}) {
            if (DIR* h = opendir(d)) { closedir(h); dir = d; break; }
        }
        std::vector<std::vector<u8>> ders;
        if (dir) {
            if (DIR* h = opendir(dir)) {
                while (dirent* de = readdir(h)) {
                    if (de->d_name[0] == '.') continue;
                    const std::string path = std::string(dir) + "/" + de->d_name;
                    if (FILE* f = std::fopen(path.c_str(), "rb")) {
                        std::string text;
                        char buf[4096];
                        std::size_t n;
                        while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) text.append(buf, n);
                        std::fclose(f);
                        pem_certs(text, ders);
                    }
                }
                closedir(h);
            }
        }
        for (auto& der : ders) {
            auto* bytes = static_cast<u8*>(std::malloc(der.size()));
            std::memcpy(bytes, der.data(), der.size());
            auto* cc = new CertCtx{1 /*X509_ASN_ENCODING*/, 0, reinterpret_cast<U>(bytes), static_cast<u32>(der.size()),
                                   0, 0, reinterpret_cast<U>(st)};
            st->certs.push_back(cc);
        }
        log("crypt32: ROOT store = %zu certificates from %s", st->certs.size(), dir ? dir : "(no CA directory)");
    });
    return st;
}
static CertStore* empty_store() { static CertStore* st = new CertStore; return st; }
static CertStore* as_store(U h) {
    auto* s = reinterpret_cast<CertStore*>(h);
    return (s && s->magic == 0x43535452) ? s : nullptr;
}
static U open_system_store(const std::string& name) {
    std::string n = name;
    for (char& ch : n) ch = static_cast<char>(toupper(static_cast<unsigned char>(ch)));
    if (n == "ROOT") return reinterpret_cast<U>(root_store());
    log("crypt32: system store \"%s\" has no Android counterpart: opened empty", name.c_str());
    return reinterpret_cast<U>(empty_store());
}
W32(CRYPT32, "CertOpenSystemStoreW") { ret(c, arg(c, 1) ? open_system_store(w2u(arg(c, 1))) : 0); }
W32(CRYPT32, "CertOpenSystemStoreA") { ret(c, arg(c, 1) ? open_system_store(a2u(arg(c, 1))) : 0); }
W32(CRYPT32, "CertCloseStore") { ret(c, as_store(arg(c, 0)) || !arg(c, 0) ? 1 : 0); }
W32(CRYPT32, "CertEnumCertificatesInStore") {
    CertStore* s = as_store(arg(c, 0));
    if (!s) { set_last_error(c, 0x80092004u); ret(c, 0); return; }  // CRYPT_E_NOT_FOUND
    const U prev = arg(c, 1);
    std::size_t i = 0;
    if (prev) {
        while (i < s->certs.size() && reinterpret_cast<U>(s->certs[i]) != prev) ++i;
        ++i;
    }
    if (i >= s->certs.size()) { set_last_error(c, 0x80092004u); ret(c, 0); return; }
    ret(c, reinterpret_cast<U>(s->certs[i]));
}
W32(CRYPT32, "CertDuplicateCertificateContext") { ret(c, arg(c, 0)); }
W32(CRYPT32, "CertFreeCertificateContext") { ret(c, 1); }

// ============================================================================ winhttp: proxy settings
// Windows reads the WinHTTP/IE proxy from the registry; the Android equivalent is the active network's proxy, which
// the framework publishes as the Java system properties http.proxyHost / http.proxyPort / http.nonProxyHosts.
// Strings are GlobalAlloc'd (malloc here; GlobalFree = free), as the caller frees them.
static JavaVM* sys_java_vm() {
    using GetVMs = jint (*)(JavaVM**, jsize, jsize*);
    GetVMs get = nullptr;
    if (void* h = dlopen("libnativehelper.so", RTLD_NOW)) get = reinterpret_cast<GetVMs>(dlsym(h, "JNI_GetCreatedJavaVMs"));
    if (!get) get = reinterpret_cast<GetVMs>(dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs"));
    JavaVM* vm = nullptr;
    jsize n = 0;
    if (!get || get(&vm, 1, &n) != JNI_OK || n < 1) return nullptr;
    return vm;
}
static bool java_property(const char* key, std::string& out) {
    out.clear();
    JavaVM* vm = sys_java_vm();
    if (!vm) return false;
    JNIEnv* env = nullptr;
    bool attached = false;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK) return false;
        attached = true;
    }
    bool ok = false;
    env->PushLocalFrame(8);
    jclass sys = env->FindClass("java/lang/System");
    jmethodID gp = sys ? env->GetStaticMethodID(sys, "getProperty", "(Ljava/lang/String;)Ljava/lang/String;") : nullptr;
    if (gp) {
        auto v = static_cast<jstring>(env->CallStaticObjectMethod(sys, gp, env->NewStringUTF(key)));
        if (!env->ExceptionCheck()) {
            ok = true;
            if (v) { const char* u = env->GetStringUTFChars(v, nullptr); out = u; env->ReleaseStringUTFChars(v, u); }
        }
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->PopLocalFrame(nullptr);
    if (attached) vm->DetachCurrentThread();
    return ok;
}
struct ProxyInfo { bool known = false; std::string proxy, bypass; };
static ProxyInfo android_proxy() {
    ProxyInfo p;
    std::string host, port, non;
    if (!java_property("http.proxyHost", host) || !java_property("http.proxyPort", port) ||
        !java_property("http.nonProxyHosts", non)) return p;
    p.known = true;
    if (!host.empty()) {
        p.proxy = host + ":" + (port.empty() ? "80" : port);
        for (char& ch : non) if (ch == '|') ch = ';';
        p.bypass = non;
    }
    return p;
}
static U wdup(const std::string& s) {
    if (s.empty()) return 0;
    const std::u16string w = u2w(s);
    auto* m = static_cast<char16_t*>(std::malloc((w.size() + 1) * sizeof(char16_t)));
    std::memcpy(m, w.data(), w.size() * sizeof(char16_t));
    m[w.size()] = 0;
    return reinterpret_cast<U>(m);
}
static constexpr const char* WINHTTP = "WINHTTP.dll";
W32(WINHTTP, "WinHttpGetDefaultProxyConfiguration") {
    const U info = arg(c, 0);  // WINHTTP_PROXY_INFO {DWORD dwAccessType; LPWSTR lpszProxy; LPWSTR lpszProxyBypass;}
    if (!info) { set_last_error(c, 87); ret(c, 0); return; }  // ERROR_INVALID_PARAMETER
    const ProxyInfo p = android_proxy();
    if (!p.known) { log("WinHttpGetDefaultProxyConfiguration: Java system properties unavailable"); set_last_error(c, 12004); ret(c, 0); return; }  // ERROR_WINHTTP_INTERNAL_ERROR
    st32(info, p.proxy.empty() ? 1u /*NO_PROXY*/ : 3u /*NAMED_PROXY*/);
    st64(info + 8, wdup(p.proxy));
    st64(info + 16, wdup(p.bypass));
    log("WinHttpGetDefaultProxyConfiguration: %s", p.proxy.empty() ? "no proxy" : p.proxy.c_str());
    ret(c, 1);
}
W32(WINHTTP, "WinHttpGetIEProxyConfigForCurrentUser") {
    const U cfg = arg(c, 0);  // {BOOL fAutoDetect; LPWSTR lpszAutoConfigUrl; LPWSTR lpszProxy; LPWSTR lpszProxyBypass;}
    if (!cfg) { set_last_error(c, 87); ret(c, 0); return; }
    const ProxyInfo p = android_proxy();
    if (!p.known) { set_last_error(c, 12004); ret(c, 0); return; }
    st32(cfg, 0);
    st64(cfg + 8, 0);
    st64(cfg + 16, wdup(p.proxy));
    st64(cfg + 24, wdup(p.bypass));
    ret(c, 1);
}

// ============================================================================ secur32: SSPI
// The only SSPI package on Android is the Schannel TLS client (w32_schannel.cpp). NTLM, Kerberos and Negotiate do not
// exist: requests for them fail as on a Windows system without the package (SEC_E_SECPKG_NOT_FOUND).
static constexpr const char* SECUR32 = "secur32.dll";
static constexpr u32 SEC_E_SECPKG_NOT_FOUND = 0x80090305u, SEC_E_INVALID_HANDLE = 0x80090301u,
                     SEC_E_UNSUPPORTED_FUNCTION = 0x80090302u;
static void sspi_no_package(Ctx* c, const char* fn, U pkg_name, bool wide) {
    const std::string pkg = pkg_name ? (wide ? w2u(pkg_name) : a2u(pkg_name)) : std::string("(null)");
    log("%s(\"%s\"): no SSPI security package on Android", fn, pkg.c_str());
    ret(c, SEC_E_SECPKG_NOT_FOUND);
}
W32(SECUR32, "EnumerateSecurityPackagesA") { st32(arg(c, 0), 0); st64(arg(c, 1), 0); ret(c, 0); }
W32(SECUR32, "EnumerateSecurityPackagesW") { st32(arg(c, 0), 0); st64(arg(c, 1), 0); ret(c, 0); }
W32(SECUR32, "QuerySecurityPackageInfoA") { if (arg(c, 1)) st64(arg(c, 1), 0); sspi_no_package(c, "QuerySecurityPackageInfoA", arg(c, 0), false); }
W32(SECUR32, "QuerySecurityPackageInfoW") { if (arg(c, 1)) st64(arg(c, 1), 0); sspi_no_package(c, "QuerySecurityPackageInfoW", arg(c, 0), true); }
// every context/credential handle would come from AcquireCredentialsHandle, which never succeeds
W32(SECUR32, "AcceptSecurityContext") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "CompleteAuthToken") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "QueryCredentialsAttributesA") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "QueryCredentialsAttributesW") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "MakeSignature") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "VerifySignature") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "ImpersonateSecurityContext") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "RevertSecurityContext") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "QuerySecurityContextToken") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "ExportSecurityContext") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "ImportSecurityContextA") { ret(c, SEC_E_SECPKG_NOT_FOUND); }
W32(SECUR32, "ImportSecurityContextW") { ret(c, SEC_E_SECPKG_NOT_FOUND); }
W32(SECUR32, "AddCredentialsA") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "AddCredentialsW") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "SetContextAttributesA") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "SetContextAttributesW") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "SetCredentialsAttributesA") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "SetCredentialsAttributesW") { ret(c, SEC_E_INVALID_HANDLE); }
W32(SECUR32, "ChangeAccountPasswordA") { ret(c, SEC_E_UNSUPPORTED_FUNCTION); }
W32(SECUR32, "ChangeAccountPasswordW") { ret(c, SEC_E_UNSUPPORTED_FUNCTION); }
W32(SECUR32, "FreeContextBuffer") { std::free(reinterpret_cast<void*>(arg(c, 0))); ret(c, 0); }
// SecurityFunctionTable{A,W} (SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION_4): dwVersion then 32 entry points,
// each a registered bridge (callable from translated code)
static U sspi_table(bool wide) {
    static const char* kA[32] = {"EnumerateSecurityPackagesA", "QueryCredentialsAttributesA",
        "AcquireCredentialsHandleA", "FreeCredentialsHandle", nullptr, "InitializeSecurityContextA",
        "AcceptSecurityContext", "CompleteAuthToken", "DeleteSecurityContext", "ApplyControlToken",
        "QueryContextAttributesA", "ImpersonateSecurityContext", "RevertSecurityContext", "MakeSignature",
        "VerifySignature", "FreeContextBuffer", "QuerySecurityPackageInfoA", nullptr, nullptr,
        "ExportSecurityContext", "ImportSecurityContextA", "AddCredentialsA", nullptr, "QuerySecurityContextToken",
        "EncryptMessage", "DecryptMessage", "SetContextAttributesA", "SetCredentialsAttributesA",
        "ChangeAccountPasswordA", nullptr, nullptr, nullptr};
    static U tables[2] = {0, 0};
    static std::once_flag once[2];
    std::call_once(once[wide ? 1 : 0], [wide] {
        auto* t = static_cast<U*>(std::calloc(33, sizeof(U)));
        t[0] = 4;
        for (int i = 0; i < 32; ++i) {
            if (!kA[i]) continue;
            std::string n = kA[i];
            if (wide && n.back() == 'A') n.back() = 'W';
            if (GuestFn f = resolve_bridge(SECUR32, n.c_str())) {
                register_bridge(reinterpret_cast<U>(f));
                t[1 + i] = reinterpret_cast<U>(f);
            }
        }
        tables[wide ? 1 : 0] = reinterpret_cast<U>(t);
    });
    return tables[wide ? 1 : 0];
}
W32(SECUR32, "InitSecurityInterfaceA") { ret(c, sspi_table(false)); }
W32(SECUR32, "InitSecurityInterfaceW") { ret(c, sspi_table(true)); }
W32("security.dll", "InitSecurityInterfaceA") { ret(c, sspi_table(false)); }
W32("security.dll", "InitSecurityInterfaceW") { ret(c, sspi_table(true)); }

// ============================================================================ kernel32: FormatMessage
// Android has no Windows message tables (system or module resources), so a message is never found: the call fails
// with ERROR_MR_MID_NOT_FOUND as Windows does for an unknown id; callers print the numeric code instead.
static void format_message(Ctx* c, const char* fn) {
    const u32 flags = static_cast<u32>(arg(c, 0)), id = static_cast<u32>(arg(c, 2));
    if (flags & 0x100) { const U pbuf = arg(c, 4); if (pbuf) st64(pbuf, 0); }  // FORMAT_MESSAGE_ALLOCATE_BUFFER
    log("%s(flags %#x, id %#x): no Windows message table on Android", fn, flags, id);
    set_last_error(c, 317);  // ERROR_MR_MID_NOT_FOUND
    ret(c, 0);
}
W32("KERNEL32.dll", "FormatMessageW") { format_message(c, "FormatMessageW"); }
W32("KERNEL32.dll", "FormatMessageA") { format_message(c, "FormatMessageA"); }

// ============================================================================ shell32: CommandLineToArgvW
// Windows parsing rules: argv[0] runs to the next quote (if quoted) or whitespace, with no escapes; afterwards 2n
// backslashes + quote -> n backslashes and a quote toggle, 2n+1 backslashes + quote -> n backslashes and a literal
// quote, other backslashes are literal, and "" inside a quoted run is a literal quote. The result is one LocalAlloc
// block (LocalFree = free): the pointer array followed by the strings.
W32("SHELL32.dll", "CommandLineToArgvW") {
    const U cmd = arg(c, 0), pargc = arg(c, 1);
    if (!pargc) { set_last_error(c, 87); ret(c, 0); return; }
    std::u16string in;
    if (cmd) for (U p = cmd; ld16(p); p += 2) in.push_back(static_cast<char16_t>(ld16(p)));
    std::vector<std::u16string> args;
    if (in.empty()) {
        args.push_back(u"C:\\URM\\AmongUs3D.exe");  // = GetCommandLineW / module file name
    } else {
        std::size_t i = 0;
        std::u16string a0;
        if (in[0] == u'"') { i = 1; while (i < in.size() && in[i] != u'"') a0 += in[i++]; if (i < in.size()) ++i; }
        else { while (i < in.size() && in[i] != u' ' && in[i] != u'\t') a0 += in[i++]; }
        args.push_back(a0);
        for (;;) {
            while (i < in.size() && (in[i] == u' ' || in[i] == u'\t')) ++i;
            if (i >= in.size()) break;
            std::u16string a;
            bool quoted = false;
            while (i < in.size()) {
                const char16_t ch = in[i];
                if (!quoted && (ch == u' ' || ch == u'\t')) break;
                if (ch == u'\\') {
                    std::size_t n = 0;
                    while (i < in.size() && in[i] == u'\\') { ++n; ++i; }
                    if (i < in.size() && in[i] == u'"') {
                        a.append(n / 2, u'\\');
                        if (n % 2) { a += u'"'; ++i; }
                    } else {
                        a.append(n, u'\\');
                    }
                    continue;
                }
                if (ch == u'"') {
                    if (quoted && i + 1 < in.size() && in[i + 1] == u'"') { a += u'"'; i += 2; continue; }
                    quoted = !quoted;
                    ++i;
                    continue;
                }
                a += ch;
                ++i;
            }
            args.push_back(a);
        }
    }
    std::size_t bytes = (args.size() + 1) * sizeof(U);
    for (auto& a : args) bytes += (a.size() + 1) * sizeof(char16_t);
    auto* block = static_cast<u8*>(std::calloc(1, bytes));
    if (!block) { set_last_error(c, 8); ret(c, 0); return; }
    U* ptrs = reinterpret_cast<U*>(block);
    auto* str = reinterpret_cast<char16_t*>(block + (args.size() + 1) * sizeof(U));
    for (std::size_t k = 0; k < args.size(); ++k) {
        ptrs[k] = reinterpret_cast<U>(str);
        std::memcpy(str, args[k].data(), args[k].size() * sizeof(char16_t));
        str += args[k].size() + 1;
    }
    st32(pargc, static_cast<u32>(args.size()));
    ret(c, reinterpret_cast<U>(block));
}

// ============================================================================ version.dll
// Version resources are read from the named file. A path with no file behind it (the Windows executable and system
// DLLs are not present on Android) fails as on Windows with ERROR_FILE_NOT_FOUND; reading the resource of a file
// that does exist is not implemented yet and stops loudly.
static constexpr const char* VERSION = "VERSION.dll";
static bool version_file_missing(Ctx* c, const char* fn) {
    const U path = arg(c, 0);
    const std::string host = path ? host_path(path) : std::string();
    struct stat st{};
    if (!host.empty() && stat(host.c_str(), &st) == 0) {
        log("%s(%s): file exists, version-resource parsing is not implemented", fn, host.c_str());
        missing_import(c, VERSION, fn);
    }
    set_last_error(c, 2);  // ERROR_FILE_NOT_FOUND
    ret(c, 0);
    return true;
}
W32(VERSION, "GetFileVersionInfoSizeW") { if (arg(c, 1)) st32(arg(c, 1), 0); version_file_missing(c, "GetFileVersionInfoSizeW"); }
W32(VERSION, "GetFileVersionInfoW") { version_file_missing(c, "GetFileVersionInfoW"); }

}  // namespace urm
