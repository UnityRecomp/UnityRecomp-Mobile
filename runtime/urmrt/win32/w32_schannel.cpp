// Schannel (the SSPI TLS client package of secur32) on top of Android's own TLS: javax.net.ssl.SSLEngine (Conscrypt).
//
// libcurl inside the recompiled EOS SDK has Schannel as its only TLS backend. SSPI and SSLEngine share one model:
// neither touches sockets, both turn buffers into buffers, so each SSPI call maps to wrap()/unwrap() calls.
//
// Trust contract (never relaxed, whatever the caller's credential flags ask for):
//   * certificate chain: the platform's default TrustManager (system CAs + the app's network security config);
//   * server name: endpoint identification "HTTPS" in the engine, and HttpsURLConnection's default HostnameVerifier
//     again before the handshake is reported complete;
//   * TLS 1.2 and 1.3 only. Client certificates and the server role are not provided (errors, not emulation).
// SCH_CRED_MANUAL_CRED_VALIDATION / NO_SERVERNAME_CHECK therefore do not turn validation off here. Revocation
// follows Android's policy (the platform does not query CRL/OCSP online for app TLS connections).
#include "w32.hpp"
#include "../urm_runtime.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <dlfcn.h>
#include <jni.h>
#include <map>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace urm {
namespace {

constexpr u32 OK = 0, CONTINUE_NEEDED = 0x00090312u, CONTEXT_EXPIRED = 0x00090317u, E_INVALID_HANDLE = 0x80090301u,
    E_UNSUPPORTED = 0x80090302u, E_TARGET_UNKNOWN = 0x80090303u, E_INTERNAL = 0x80090304u, E_NO_PACKAGE = 0x80090305u,
    E_INVALID_TOKEN = 0x80090308u, E_UNKNOWN_CRED = 0x8009030Du, E_NO_CREDENTIALS = 0x8009030Eu,
    E_INCOMPLETE = 0x80090318u, E_BUFFER_TOO_SMALL = 0x80090321u, E_WRONG_PRINCIPAL = 0x80090322u,
    E_UNTRUSTED_ROOT = 0x80090325u, E_ILLEGAL_MESSAGE = 0x80090326u, E_CERT_EXPIRED = 0x80090328u,
    E_ENCRYPT = 0x80090329u, E_DECRYPT = 0x80090330u, E_ALGORITHM = 0x80090331u;
constexpr u32 BT_EMPTY = 0, BT_DATA = 1, BT_TOKEN = 2, BT_EXTRA = 5, BT_TRAILER = 6, BT_HEADER = 7, BT_ALPN = 18;
constexpr u32 PROTO_TLS12 = 0x800, PROTO_TLS13 = 0x2000;   // SP_PROT_*_CLIENT
constexpr u32 HEADER = 5, TRAILER = 256, MAX_MESSAGE = 16384;

// ---------------------------------------------------------------- JNI
JavaVM* java_vm() {
    static JavaVM* vm = []() -> JavaVM* {
        using GetVMs = jint (*)(JavaVM**, jsize, jsize*);
        GetVMs get = nullptr;
        if (void* h = dlopen("libnativehelper.so", RTLD_NOW)) get = reinterpret_cast<GetVMs>(dlsym(h, "JNI_GetCreatedJavaVMs"));
        if (!get) get = reinterpret_cast<GetVMs>(dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs"));
        JavaVM* v = nullptr;
        jsize n = 0;
        return get && get(&v, 1, &n) == JNI_OK && n > 0 ? v : nullptr;
    }();
    return vm;
}
pthread_key_t g_detach_key;
// JNIEnv of this thread; a thread attached here detaches when it exits (ART aborts otherwise).
JNIEnv* jenv() {
    JavaVM* vm = java_vm();
    if (!vm) return nullptr;
    JNIEnv* e = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&e), JNI_VERSION_1_6) == JNI_OK) return e;
    static std::once_flag once;
    std::call_once(once, [] { pthread_key_create(&g_detach_key, [](void*) { if (JavaVM* v = java_vm()) v->DetachCurrentThread(); }); });
    if (vm->AttachCurrentThread(&e, nullptr) != JNI_OK) return nullptr;
    pthread_setspecific(g_detach_key, reinterpret_cast<void*>(1));
    return e;
}
struct Frame {
    JNIEnv* e;
    explicit Frame(JNIEnv* env) : e(env) { e->PushLocalFrame(64); }
    ~Frame() { if (e->ExceptionCheck()) e->ExceptionClear(); e->PopLocalFrame(nullptr); }
};
std::string str(JNIEnv* e, jobject s) {
    if (!s) return {};
    const char* u = e->GetStringUTFChars(static_cast<jstring>(s), nullptr);
    std::string out = u ? u : "";
    if (u) e->ReleaseStringUTFChars(static_cast<jstring>(s), u);
    return out;
}

struct J {   // classes and methods, resolved once
    bool ok = false;
    jclass string, https, sslctx, sni, array_list;
    jmethodID ctx_get, ctx_init, ctx_engine, set_client, get_params, set_params, set_endpoint, set_protocols, set_alpn,
        set_sni, sni_new, begin, hs_status, task, run, wrap, unwrap, close_out, session, get_alpn, res_status, res_hs,
        consumed, produced, ordinal, protocol, cipher, peer_certs, encoded, verifier, verify, tostring, cause,
        array_list_new, list_add;
};
jclass gcls(JNIEnv* e, const char* n) {
    jclass l = e->FindClass(n);
    return l ? static_cast<jclass>(e->NewGlobalRef(l)) : nullptr;
}
const J& jni(JNIEnv* e) {
    static J j;
    static std::once_flag once;
    std::call_once(once, [e] {
        Frame f(e);
#define CLS(var, name) jclass var = gcls(e, name); if (!var) { log("schannel: class %s missing", name); return; }
#define MID(field, cls, name, sig) j.field = e->GetMethodID(cls, name, sig); if (!j.field) { log("schannel: method %s%s missing", name, sig); return; }
        CLS(ctx, "javax/net/ssl/SSLContext") CLS(eng, "javax/net/ssl/SSLEngine") CLS(par, "javax/net/ssl/SSLParameters")
        CLS(res, "javax/net/ssl/SSLEngineResult") CLS(ses, "javax/net/ssl/SSLSession") CLS(sni, "javax/net/ssl/SNIHostName")
        CLS(hv, "javax/net/ssl/HostnameVerifier") CLS(hu, "javax/net/ssl/HttpsURLConnection") CLS(rn, "java/lang/Runnable")
        CLS(en, "java/lang/Enum") CLS(thr, "java/lang/Throwable") CLS(cert, "java/security/cert/Certificate")
        CLS(st, "java/lang/String") CLS(al, "java/util/ArrayList")
        j.sslctx = ctx; j.sni = sni; j.string = st; j.https = hu; j.array_list = al;
        j.ctx_get = e->GetStaticMethodID(ctx, "getInstance", "(Ljava/lang/String;)Ljavax/net/ssl/SSLContext;");
        j.verifier = e->GetStaticMethodID(hu, "getDefaultHostnameVerifier", "()Ljavax/net/ssl/HostnameVerifier;");
        if (!j.ctx_get || !j.verifier) return;
        MID(ctx_init, ctx, "init", "([Ljavax/net/ssl/KeyManager;[Ljavax/net/ssl/TrustManager;Ljava/security/SecureRandom;)V")
        MID(ctx_engine, ctx, "createSSLEngine", "(Ljava/lang/String;I)Ljavax/net/ssl/SSLEngine;")
        MID(set_client, eng, "setUseClientMode", "(Z)V")
        MID(get_params, eng, "getSSLParameters", "()Ljavax/net/ssl/SSLParameters;")
        MID(set_params, eng, "setSSLParameters", "(Ljavax/net/ssl/SSLParameters;)V")
        MID(set_endpoint, par, "setEndpointIdentificationAlgorithm", "(Ljava/lang/String;)V")
        MID(set_protocols, par, "setProtocols", "([Ljava/lang/String;)V")
        MID(set_alpn, par, "setApplicationProtocols", "([Ljava/lang/String;)V")
        MID(set_sni, par, "setServerNames", "(Ljava/util/List;)V")
        MID(sni_new, sni, "<init>", "(Ljava/lang/String;)V")
        MID(array_list_new, al, "<init>", "()V")
        MID(list_add, al, "add", "(Ljava/lang/Object;)Z")
        MID(begin, eng, "beginHandshake", "()V")
        MID(hs_status, eng, "getHandshakeStatus", "()Ljavax/net/ssl/SSLEngineResult$HandshakeStatus;")
        MID(task, eng, "getDelegatedTask", "()Ljava/lang/Runnable;")
        MID(run, rn, "run", "()V")
        MID(wrap, eng, "wrap", "(Ljava/nio/ByteBuffer;Ljava/nio/ByteBuffer;)Ljavax/net/ssl/SSLEngineResult;")
        MID(unwrap, eng, "unwrap", "(Ljava/nio/ByteBuffer;Ljava/nio/ByteBuffer;)Ljavax/net/ssl/SSLEngineResult;")
        MID(close_out, eng, "closeOutbound", "()V")
        MID(session, eng, "getSession", "()Ljavax/net/ssl/SSLSession;")
        MID(get_alpn, eng, "getApplicationProtocol", "()Ljava/lang/String;")
        MID(res_status, res, "getStatus", "()Ljavax/net/ssl/SSLEngineResult$Status;")
        MID(res_hs, res, "getHandshakeStatus", "()Ljavax/net/ssl/SSLEngineResult$HandshakeStatus;")
        MID(consumed, res, "bytesConsumed", "()I")
        MID(produced, res, "bytesProduced", "()I")
        MID(ordinal, en, "ordinal", "()I")
        MID(protocol, ses, "getProtocol", "()Ljava/lang/String;")
        MID(cipher, ses, "getCipherSuite", "()Ljava/lang/String;")
        MID(peer_certs, ses, "getPeerCertificates", "()[Ljava/security/cert/Certificate;")
        MID(encoded, cert, "getEncoded", "()[B")
        MID(verify, hv, "verify", "(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z")
        MID(tostring, thr, "toString", "()Ljava/lang/String;")
        MID(cause, thr, "getCause", "()Ljava/lang/Throwable;")
#undef CLS
#undef MID
        j.ok = true;
    });
    return j;
}
// Pending Java exception -> SSPI status (logged with its cause chain, cleared).
u32 take_exception(JNIEnv* e, const J& j, const char* step, u32 fallback) {
    jthrowable t = e->ExceptionOccurred();
    if (!t) return OK;
    e->ExceptionClear();
    u32 status = fallback;
    std::string text;
    for (int depth = 0; t && depth < 6; ++depth) {
        const std::string s = str(e, e->CallObjectMethod(t, j.tostring));
        if (e->ExceptionCheck()) { e->ExceptionClear(); break; }
        text += (depth ? " <- " : "") + s;
        if (s.find("CertificateExpired") != std::string::npos || s.find("CertificateNotYetValid") != std::string::npos) status = E_CERT_EXPIRED;
        else if (status != E_CERT_EXPIRED && (s.find("SSLPeerUnverified") != std::string::npos || s.find("ostname") != std::string::npos || s.find("subjectAltNames") != std::string::npos)) status = E_WRONG_PRINCIPAL;
        else if (status == fallback && (s.find("CertPathValidator") != std::string::npos || s.find("CertificateException") != std::string::npos)) status = E_UNTRUSTED_ROOT;
        t = static_cast<jthrowable>(e->CallObjectMethod(t, j.cause));
        if (e->ExceptionCheck()) { e->ExceptionClear(); break; }
    }
    log("schannel: %s failed (0x%08x): %s", step, status, text.substr(0, 600).c_str());
    return status;
}

// ---------------------------------------------------------------- one TLS client connection
struct Tls {
    std::mutex mu;
    jobject engine = nullptr;     // global ref
    std::string host, alpn;
    bool established = false, closing = false;
    ~Tls() { if (engine) if (JNIEnv* e = jenv()) e->DeleteGlobalRef(engine); }

    u32 create(const std::string& target, u32 protocols, const std::vector<std::string>& alpns) {
        JNIEnv* e = jenv();
        if (!e) { log("schannel: no JavaVM"); return E_INTERNAL; }
        const J& j = jni(e);
        if (!j.ok) return E_INTERNAL;
        if (target.empty()) { log("schannel: no target name: the server could not be verified"); return E_TARGET_UNKNOWN; }
        host = target;
        Frame f(e);
        std::vector<const char*> versions;
        if (protocols & PROTO_TLS12) versions.push_back("TLSv1.2");
        if (protocols & PROTO_TLS13) versions.push_back("TLSv1.3");
        if (versions.empty()) { log("schannel: no TLS 1.2/1.3 in the protocol mask 0x%x", protocols); return E_ALGORITHM; }
        jobject ctx = e->CallStaticObjectMethod(j.sslctx, j.ctx_get, e->NewStringUTF("TLS"));
        if (u32 s = take_exception(e, j, "SSLContext.getInstance", E_INTERNAL)) return s;
        e->CallVoidMethod(ctx, j.ctx_init, nullptr, nullptr, nullptr);   // platform key/trust managers
        if (u32 s = take_exception(e, j, "SSLContext.init", E_INTERNAL)) return s;
        jobject eng = e->CallObjectMethod(ctx, j.ctx_engine, e->NewStringUTF(host.c_str()), jint(443));
        if (u32 s = take_exception(e, j, "createSSLEngine", E_INTERNAL)) return s;
        e->CallVoidMethod(eng, j.set_client, JNI_TRUE);
        jobject p = e->CallObjectMethod(eng, j.get_params);
        if (u32 s = take_exception(e, j, "getSSLParameters", E_INTERNAL)) return s;
        e->CallVoidMethod(p, j.set_endpoint, e->NewStringUTF("HTTPS"));
        jobjectArray pv = e->NewObjectArray(static_cast<jsize>(versions.size()), j.string, nullptr);
        for (std::size_t i = 0; i < versions.size(); ++i) e->SetObjectArrayElement(pv, static_cast<jsize>(i), e->NewStringUTF(versions[i]));
        e->CallVoidMethod(p, j.set_protocols, pv);
        if (!alpns.empty()) {
            jobjectArray a = e->NewObjectArray(static_cast<jsize>(alpns.size()), j.string, nullptr);
            for (std::size_t i = 0; i < alpns.size(); ++i) e->SetObjectArrayElement(a, static_cast<jsize>(i), e->NewStringUTF(alpns[i].c_str()));
            e->CallVoidMethod(p, j.set_alpn, a);
        }
        if (u32 s = take_exception(e, j, "SSLParameters", E_INTERNAL)) return s;
        // SNI carries DNS names only (RFC 6066); an IP literal goes without it and is still checked against the SANs
        const bool ip = host.find(':') != std::string::npos || host.find_first_not_of("0123456789.") == std::string::npos;
        if (!ip) {
            jobject list = e->NewObject(j.array_list, j.array_list_new);
            jobject name = e->NewObject(j.sni, j.sni_new, e->NewStringUTF(host.c_str()));
            if (u32 s = take_exception(e, j, "SNIHostName", E_TARGET_UNKNOWN)) return s;
            e->CallBooleanMethod(list, j.list_add, name);
            e->CallVoidMethod(p, j.set_sni, list);
        }
        e->CallVoidMethod(eng, j.set_params, p);
        if (u32 s = take_exception(e, j, "setSSLParameters", E_INTERNAL)) return s;
        e->CallVoidMethod(eng, j.begin);
        if (u32 s = take_exception(e, j, "beginHandshake", E_INTERNAL)) return s;
        engine = e->NewGlobalRef(eng);
        return OK;
    }

    struct R { u32 err = 0; int status = 2, hs = 0; u32 in = 0, out = 0; };   // status: 0 UNDERFLOW 1 OVERFLOW 2 OK 3 CLOSED
    R step(JNIEnv* e, const J& j, bool wrap, const u8* in, u32 nin, u8* out, u32 nout) {
        static u8 none;
        Frame f(e);
        R r;
        jobject a = e->NewDirectByteBuffer(const_cast<u8*>(nin ? in : &none), nin), b = e->NewDirectByteBuffer(out, nout);
        jobject res = e->CallObjectMethod(engine, wrap ? j.wrap : j.unwrap, a, b);
        const std::string what = std::string(wrap ? "wrap " : "unwrap ") + host;
        if ((r.err = take_exception(e, j, what.c_str(), E_ILLEGAL_MESSAGE))) return r;
        r.status = e->CallIntMethod(e->CallObjectMethod(res, j.res_status), j.ordinal);
        r.hs = e->CallIntMethod(e->CallObjectMethod(res, j.res_hs), j.ordinal);
        r.in = static_cast<u32>(e->CallIntMethod(res, j.consumed));
        r.out = static_cast<u32>(e->CallIntMethod(res, j.produced));
        r.err = take_exception(e, j, "SSLEngineResult", E_INTERNAL);
        return r;
    }
    // HandshakeStatus ordinal: 0 NOT_HANDSHAKING 1 FINISHED 2 NEED_TASK 3 NEED_WRAP 4 NEED_UNWRAP
    u32 hs_status(JNIEnv* e, const J& j, int& hs) {
        Frame f(e);
        hs = e->CallIntMethod(e->CallObjectMethod(engine, j.hs_status), j.ordinal);
        return take_exception(e, j, "getHandshakeStatus", E_INTERNAL);
    }
    u32 verify_peer(JNIEnv* e, const J& j) {
        Frame f(e);
        jobject ses = e->CallObjectMethod(engine, j.session);
        jobject v = e->CallStaticObjectMethod(j.https, j.verifier);
        if (u32 s = take_exception(e, j, "session", E_INTERNAL)) return s;
        const bool match = e->CallBooleanMethod(v, j.verify, e->NewStringUTF(host.c_str()), ses);
        if (u32 s = take_exception(e, j, "host name verification", E_WRONG_PRINCIPAL)) return s;
        if (!match) { log("schannel: the certificate of %s does not match the host name: refused", host.c_str()); return E_WRONG_PRINCIPAL; }
        e->CallObjectMethod(ses, j.peer_certs);   // throws SSLPeerUnverifiedException for an unauthenticated peer
        if (u32 s = take_exception(e, j, "peer certificate", E_UNTRUSTED_ROOT)) return s;
        alpn = str(e, e->CallObjectMethod(engine, j.get_alpn));
        const std::string pr = str(e, e->CallObjectMethod(ses, j.protocol)), ci = str(e, e->CallObjectMethod(ses, j.cipher));
        if (u32 s = take_exception(e, j, "session", E_INTERNAL)) return s;
        log("schannel: %s verified (chain + host name), %s %s%s%s", host.c_str(), pr.c_str(), ci.c_str(), alpn.empty() ? "" : ", ALPN ", alpn.c_str());
        return OK;
    }
    // Advance the handshake with the peer's bytes; `used` of them are consumed, `out` receives what must be sent.
    u32 handshake(const u8* in, u32 nin, u32& used, std::vector<u8>& out) {
        used = 0;
        JNIEnv* e = jenv();
        if (!e) return E_INTERNAL;
        const J& j = jni(e);
        std::vector<u8> buf(65536);
        const u32 cap = static_cast<u32>(buf.size());
        for (int guard = 0; guard < 1000; ++guard) {
            int hs = 0;
            if (u32 s = hs_status(e, j, hs)) return s;
            if (hs == 0 || hs == 1) {
                if (u32 s = verify_peer(e, j)) return s;
                established = true;
                return OK;
            }
            if (hs == 2) {
                Frame f(e);
                while (jobject t = e->CallObjectMethod(engine, j.task)) {
                    e->CallVoidMethod(t, j.run);
                    if (u32 s = take_exception(e, j, "delegated task", E_ILLEGAL_MESSAGE)) return s;
                    e->DeleteLocalRef(t);
                }
                continue;
            }
            if (hs == 3) {
                const R r = step(e, j, true, nullptr, 0, buf.data(), cap);
                if (r.err) return r.err;
                out.insert(out.end(), buf.begin(), buf.begin() + r.out);
                if (r.status == 3) return E_ILLEGAL_MESSAGE;
                if (r.status != 2) return E_INTERNAL;
                continue;
            }
            const R r = step(e, j, false, in + used, nin - used, buf.data(), cap);
            if (r.err) return r.err;
            used += r.in;
            if (r.status == 3) { log("schannel: %s closed the connection during the handshake", host.c_str()); return E_ILLEGAL_MESSAGE; }
            if (r.status == 1 || r.out) return E_INTERNAL;        // application data cannot precede the handshake's end
            if (r.status == 0 || (!r.in && r.hs == 4)) return used || !out.empty() ? CONTINUE_NEEDED : E_INCOMPLETE;
        }
        return E_INTERNAL;
    }
    u32 encrypt(const u8* in, u32 n, std::vector<u8>& out) {
        JNIEnv* e = jenv();
        if (!e || !established) return E_INVALID_HANDLE;
        const J& j = jni(e);
        std::vector<u8> buf(n + 32768);
        u32 off = 0;
        do {
            const R r = step(e, j, true, in + off, n - off, buf.data(), static_cast<u32>(buf.size()));
            if (r.err) return r.err;
            if (r.status == 3) return CONTEXT_EXPIRED;
            if (r.status != 2 || (!r.in && !r.out)) return E_ENCRYPT;
            off += r.in;
            out.insert(out.end(), buf.begin(), buf.begin() + r.out);
        } while (off < n);
        return OK;
    }
    u32 decrypt(const u8* in, u32 n, u32& used, std::vector<u8>& out) {
        used = 0;
        JNIEnv* e = jenv();
        if (!e || !established) return E_INVALID_HANDLE;
        const J& j = jni(e);
        out.resize(65536);
        const R r = step(e, j, false, in, n, out.data(), static_cast<u32>(out.size()));
        out.resize(r.err ? 0 : r.out);
        if (r.err) return E_DECRYPT;
        used = r.in;
        if (r.status == 3) return CONTEXT_EXPIRED;
        if (r.status == 1) return E_INTERNAL;
        return r.status == 0 && !used && out.empty() ? E_INCOMPLETE : OK;
    }
    u32 close_notify(std::vector<u8>& out) {
        JNIEnv* e = jenv();
        if (!e || !engine) return E_INVALID_HANDLE;
        const J& j = jni(e);
        e->CallVoidMethod(engine, j.close_out);
        if (u32 s = take_exception(e, j, "closeOutbound", E_INTERNAL)) return s;
        std::vector<u8> buf(65536);
        const R r = step(e, j, true, nullptr, 0, buf.data(), static_cast<u32>(buf.size()));
        if (r.err) return r.err;
        out.assign(buf.begin(), buf.begin() + r.out);
        return OK;
    }
    std::vector<u8> peer_der() {
        JNIEnv* e = jenv();
        if (!e || !established) return {};
        const J& j = jni(e);
        Frame f(e);
        auto arr = static_cast<jobjectArray>(e->CallObjectMethod(e->CallObjectMethod(engine, j.session), j.peer_certs));
        if (take_exception(e, j, "peer certificate", E_INTERNAL) || !arr || !e->GetArrayLength(arr)) return {};
        auto der = static_cast<jbyteArray>(e->CallObjectMethod(e->GetObjectArrayElement(arr, 0), j.encoded));
        if (take_exception(e, j, "getEncoded", E_INTERNAL) || !der) return {};
        std::vector<u8> v(static_cast<std::size_t>(e->GetArrayLength(der)));
        e->GetByteArrayRegion(der, 0, static_cast<jsize>(v.size()), reinterpret_cast<jbyte*>(v.data()));
        return v;
    }
};

// ---------------------------------------------------------------- self-test (opt-in)
// File <app external files>/urm_tls_selftest: one "<host> <ok|refuse>" per line. Real connections through the Tls
// class above, so the trust contract is measured on the device. Results are only logged.
const char* selftest_one(const std::string& host, u32& status) {
    addrinfo hint{}, *ai = nullptr;
    hint.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), "443", &hint, &ai) != 0) return "dns";
    int fd = -1;
    for (addrinfo* a = ai; a && fd < 0; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol);
        if (fd < 0) continue;
        timeval tv{10, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        if (connect(fd, a->ai_addr, a->ai_addrlen) != 0) { close(fd); fd = -1; }
    }
    freeaddrinfo(ai);
    if (fd < 0) return "connect";
    const char* where = nullptr;
    auto send_all = [&](const std::vector<u8>& v) {
        for (std::size_t o = 0; o < v.size();) {
            const ssize_t n = send(fd, v.data() + o, v.size() - o, MSG_NOSIGNAL);
            if (n <= 0) { where = "send"; return; }
            o += static_cast<std::size_t>(n);
        }
    };
    std::vector<u8> in, out, plain;
    auto more = [&] {
        u8 b[8192];
        const ssize_t n = recv(fd, b, sizeof b, 0);
        if (n <= 0) where = "recv"; else in.insert(in.end(), b, b + n);
    };
    Tls t;
    u32 used = 0;
    status = t.create(host, PROTO_TLS12 | PROTO_TLS13, {"http/1.1"});
    if (!status) status = t.handshake(nullptr, 0, used, out);
    while (!where && (status == CONTINUE_NEEDED || status == E_INCOMPLETE)) {
        send_all(out);
        out.clear();
        if (!where && (status == E_INCOMPLETE || in.empty())) more();
        if (where) break;
        status = t.handshake(in.data(), static_cast<u32>(in.size()), used, out);
        in.erase(in.begin(), in.begin() + used);
    }
    if (!where && status == OK) {
        const std::string req = "HEAD / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
        status = t.encrypt(reinterpret_cast<const u8*>(req.data()), static_cast<u32>(req.size()), out);
        if (status == OK) send_all(out);
        std::string reply;
        while (!where && status == OK && reply.size() < 12) {
            status = t.decrypt(in.data(), static_cast<u32>(in.size()), used, plain);
            in.erase(in.begin(), in.begin() + used);
            reply.append(plain.begin(), plain.end());
            if (status == E_INCOMPLETE) { status = OK; more(); }
        }
        if (!where && status == OK) log("schannel self-test: %s replied \"%s\"", host.c_str(), reply.substr(0, 12).c_str());
    }
    close(fd);
    return where;
}
void selftest() {
    char pkg[160] = {};
    if (FILE* f = std::fopen("/proc/self/cmdline", "rb")) { std::fread(pkg, 1, sizeof pkg - 1, f); std::fclose(f); }
    const std::string path = std::string("/storage/emulated/0/Android/data/") + pkg + "/files/urm_tls_selftest";
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return;
    std::vector<std::pair<std::string, std::string>> list;
    char h[200], x[20];
    while (std::fscanf(f, "%199s %19s", h, x) == 2) list.emplace_back(h, x);
    std::fclose(f);
    std::thread([list] {
        for (auto& it : list) {
            u32 status = 0;
            const char* where = selftest_one(it.first, status);
            const bool refused = (status & 0x80000000u) != 0;
            const char* verdict = where ? "NETWORK" : refused == (it.second == "refuse") ? "PASS" : "FAIL";
            log("schannel self-test: %s expected %s -> 0x%08x %s%s%s", it.first.c_str(), it.second.c_str(), status, verdict, where ? " " : "", where ? where : "");
        }
    }).detach();
}

// ---------------------------------------------------------------- SSPI handles (CredHandle / CtxtHandle = two U)
struct Cred { u32 protocols; };
std::mutex g_mu;
U g_next = 0x53430000;
std::map<U, std::shared_ptr<Cred>> g_creds;
std::map<U, std::shared_ptr<Tls>> g_ctxs;
std::shared_ptr<Cred> cred_of(U p) { std::lock_guard<std::mutex> l(g_mu); auto i = p ? g_creds.find(ld64(p)) : g_creds.end(); return i == g_creds.end() ? nullptr : i->second; }
std::shared_ptr<Tls> ctx_of(U p) { std::lock_guard<std::mutex> l(g_mu); auto i = p ? g_ctxs.find(ld64(p)) : g_ctxs.end(); return i == g_ctxs.end() ? nullptr : i->second; }
void put_handle(U p, U id) { st64(p, id); st64(p + 8, 0x4C53); }

struct Buf { U at; u32 cb, type; U pv; };
std::vector<Buf> buffers(U desc) {   // SecBufferDesc
    std::vector<Buf> v;
    if (!desc) return v;
    const u32 n = ld32(desc + 4);
    const U p = ld64(desc + 8);
    for (u32 i = 0; i < n && i < 16; ++i) v.push_back({p + 16 * i, ld32(p + 16 * i), ld32(p + 16 * i + 4) & 0x0FFFFFFFu, ld64(p + 16 * i + 8)});
    return v;
}
void set_buf(const Buf& b, u32 type, u32 cb, U pv) { st32(b.at, cb); st32(b.at + 4, type); st64(b.at + 8, pv); }

std::vector<std::string> parse_alpn(U pv, u32 cb) {   // SEC_APPLICATION_PROTOCOLS
    std::vector<std::string> out;
    if (cb < 10 || ld32(pv + 4) != 2 /*ALPN*/) return out;
    const u32 n = std::min<u32>(ld16(pv + 8), cb - 10);
    for (u32 i = 0; i < n;) {
        const u32 len = ld8(pv + 10 + i);
        if (!len || i + 1 + len > n) break;
        out.emplace_back(reinterpret_cast<const char*>(pv + 11 + i), len);
        i += 1 + len;
    }
    return out;
}

void acquire(Ctx* c, bool wide) {
    const std::string pkg = arg(c, 1) ? (wide ? w2u(arg(c, 1)) : a2u(arg(c, 1))) : std::string();
    const U auth = arg(c, 4), out = arg(c, 7), expiry = arg(c, 8);
    if (pkg != "Microsoft Unified Security Protocol Provider" && pkg != "Schannel") {
        log("AcquireCredentialsHandle(\"%s\"): no such SSPI package on Android", pkg.c_str());
        ret(c, E_NO_PACKAGE);
        return;
    }
    if (!out) { ret(c, E_INVALID_HANDLE); return; }
    if (static_cast<u32>(arg(c, 2)) != 2 /*SECPKG_CRED_OUTBOUND*/) { log("schannel: only the client role is provided"); ret(c, E_NO_CREDENTIALS); return; }
    u32 protocols = PROTO_TLS12 | PROTO_TLS13, flags = 0, certs = 0;
    const u32 version = auth ? ld32(auth) : 0;
    if (version == 4) {          // SCHANNEL_CRED
        certs = ld32(auth + 4);
        flags = ld32(auth + 0x48);
        if (const u32 m = ld32(auth + 0x38)) protocols = m & (PROTO_TLS12 | PROTO_TLS13);
    } else if (version == 5) {   // SCH_CREDENTIALS
        certs = ld32(auth + 8);
        flags = ld32(auth + 0x34);
        if (ld32(auth + 0x38) && ld64(auth + 0x40)) protocols &= ~ld32(ld64(auth + 0x40) + 0x10);
    } else if (auth) {
        log("schannel: credential structure version %u is not known", version);
        ret(c, E_UNKNOWN_CRED);
        return;
    }
    if (certs) { log("schannel: client certificates are not provided"); ret(c, E_UNKNOWN_CRED); return; }
    static std::once_flag once;
    std::call_once(once, [&] {
        log("schannel: TLS through Android SSLEngine (credential v%u, flags 0x%x, protocols 0x%x); chain and host name are always verified", version, flags, protocols);
        selftest();
    });
    U id;
    { std::lock_guard<std::mutex> l(g_mu); id = ++g_next; g_creds[id] = std::make_shared<Cred>(Cred{protocols}); }
    put_handle(out, id);
    if (expiry) st64(expiry, 0x7FFFFFFFFFFFFFFFull);
    ret(c, OK);
}

void init_context(Ctx* c, bool wide) {
    const U hctx = arg(c, 1), target = arg(c, 2), newctx = arg(c, 8), attr = arg(c, 10), expiry = arg(c, 11);
    const u32 req = static_cast<u32>(arg(c, 3));
    auto in = buffers(arg(c, 6)), outb = buffers(arg(c, 9));
    std::shared_ptr<Tls> t = ctx_of(hctx);
    u32 status, used = 0;
    std::vector<u8> out;
    const Buf *token_in = nullptr, *token_out = nullptr;
    for (auto& b : in) if (b.type == BT_TOKEN && !token_in) token_in = &b;
    for (auto& b : outb) if ((b.type == BT_TOKEN || b.type == BT_EMPTY) && !token_out) token_out = &b;
    if (!token_out) { ret(c, E_INVALID_TOKEN); return; }
    if (!hctx) {
        auto cred = cred_of(arg(c, 0));
        if (!cred || !newctx) { ret(c, E_INVALID_HANDLE); return; }
        std::vector<std::string> alpn;
        for (auto& b : in) if (b.type == BT_ALPN && b.pv) alpn = parse_alpn(b.pv, b.cb);
        t = std::make_shared<Tls>();
        status = t->create(target ? (wide ? w2u(target) : a2u(target)) : std::string(), cred->protocols, alpn);
        if (status == OK) status = t->handshake(nullptr, 0, used, out);
        if (status & 0x80000000u) { ret(c, status); return; }
        U id;
        { std::lock_guard<std::mutex> l(g_mu); id = ++g_next; g_ctxs[id] = t; }
        put_handle(newctx, id);
    } else {
        if (!t) { ret(c, E_INVALID_HANDLE); return; }
        std::lock_guard<std::mutex> l(t->mu);
        if (t->closing) status = t->close_notify(out);
        else if (t->established) { log("schannel: renegotiation is not provided"); status = E_UNSUPPORTED; }
        else status = t->handshake(token_in ? reinterpret_cast<const u8*>(token_in->pv) : nullptr, token_in ? token_in->cb : 0, used, out);
        if (newctx && newctx != hctx) put_handle(newctx, ld64(hctx));
    }
    for (auto& b : outb) if (&b != token_out) set_buf(b, b.type, 0, 0);
    if (status & 0x80000000u) {
        set_buf(*token_out, BT_TOKEN, 0, (req & 0x100) ? 0 : token_out->pv);
        ret(c, status);
        return;
    }
    if (token_in && token_in->cb > used) {   // bytes of the next records stay with the caller
        for (auto& b : in) if (b.type == BT_EMPTY) { set_buf(b, BT_EXTRA, token_in->cb - used, token_in->pv + used); break; }
    }
    const u32 n = static_cast<u32>(out.size());
    if (req & 0x100 /*ISC_REQ_ALLOCATE_MEMORY*/) {
        void* m = n ? std::malloc(n) : nullptr;   // FreeContextBuffer = free
        if (n) std::memcpy(m, out.data(), n);
        set_buf(*token_out, BT_TOKEN, n, reinterpret_cast<U>(m));
    } else {
        if (token_out->cb < n) { ret(c, E_BUFFER_TOO_SMALL); return; }
        if (n) std::memcpy(reinterpret_cast<void*>(token_out->pv), out.data(), n);
        set_buf(*token_out, BT_TOKEN, n, token_out->pv);
    }
    if (attr) st32(attr, req & (0x4 | 0x8 | 0x10 | 0x80 | 0x100 | 0x8000));   // replay, sequence, confidentiality, supplied credentials only, allocated, stream
    if (expiry) st64(expiry, 0x7FFFFFFFFFFFFFFFull);
    ret(c, status);
}

void query_attributes(Ctx* c) {
    auto t = ctx_of(arg(c, 0));
    const u32 what = static_cast<u32>(arg(c, 1));
    const U p = arg(c, 2);
    if (!t || !p) { ret(c, E_INVALID_HANDLE); return; }
    std::lock_guard<std::mutex> l(t->mu);
    if (!t->established) { ret(c, E_INVALID_HANDLE); return; }
    if (what == 4) {          // SECPKG_ATTR_STREAM_SIZES
        st32(p, HEADER); st32(p + 4, TRAILER); st32(p + 8, MAX_MESSAGE); st32(p + 12, 4); st32(p + 16, 1);
    } else if (what == 35) {  // SECPKG_ATTR_APPLICATION_PROTOCOL {status, ext, u8 size, u8 id[255]}
        std::memset(reinterpret_cast<void*>(p), 0, 264);
        if (!t->alpn.empty() && t->alpn.size() < 255) {
            st32(p, 1); st32(p + 4, 2);
            st8(p + 8, static_cast<u8>(t->alpn.size()));
            std::memcpy(reinterpret_cast<void*>(p + 9), t->alpn.data(), t->alpn.size());
        }
    } else if (what == 0x53) {  // SECPKG_ATTR_REMOTE_CERT_CONTEXT: CERT_CONTEXT with the DER (no decoded CERT_INFO)
        const auto der = t->peer_der();
        if (der.empty()) { ret(c, E_NO_CREDENTIALS); return; }
        auto* m = static_cast<u8*>(std::calloc(1, 0x28 + der.size()));
        const U a = reinterpret_cast<U>(m);
        std::memcpy(m + 0x28, der.data(), der.size());
        st32(a, 1); st64(a + 8, a + 0x28); st32(a + 0x10, static_cast<u32>(der.size()));
        st64(p, a);
    } else {
        log("schannel: QueryContextAttributes(0x%x) is not provided", what);
        ret(c, E_UNSUPPORTED);
        return;
    }
    ret(c, OK);
}

} // namespace

static constexpr const char* SECUR32 = "secur32.dll";
W32(SECUR32, "AcquireCredentialsHandleA") { acquire(c, false); }
W32(SECUR32, "AcquireCredentialsHandleW") { acquire(c, true); }
W32(SECUR32, "InitializeSecurityContextA") { init_context(c, false); }
W32(SECUR32, "InitializeSecurityContextW") { init_context(c, true); }
W32(SECUR32, "QueryContextAttributesA") { query_attributes(c); }
W32(SECUR32, "QueryContextAttributesW") { query_attributes(c); }
W32(SECUR32, "FreeCredentialsHandle") {
    const U p = arg(c, 0);
    std::lock_guard<std::mutex> l(g_mu);
    ret(c, p && g_creds.erase(ld64(p)) ? OK : E_INVALID_HANDLE);
}
W32(SECUR32, "DeleteSecurityContext") {
    std::shared_ptr<Tls> t = ctx_of(arg(c, 0));   // destroyed outside the lock (JNI)
    if (t) { std::lock_guard<std::mutex> l(g_mu); g_ctxs.erase(ld64(arg(c, 0))); }
    ret(c, t ? OK : E_INVALID_HANDLE);
}
W32(SECUR32, "ApplyControlToken") {
    auto t = ctx_of(arg(c, 0));
    auto b = buffers(arg(c, 1));
    if (!t) { ret(c, E_INVALID_HANDLE); return; }
    if (b.empty() || b[0].cb < 4 || ld32(b[0].pv) != 1 /*SCHANNEL_SHUTDOWN*/) { ret(c, E_UNSUPPORTED); return; }
    std::lock_guard<std::mutex> l(t->mu);
    t->closing = true;
    ret(c, OK);
}
W32(SECUR32, "EncryptMessage") {   // (ctx, qop, message, seq)
    auto t = ctx_of(arg(c, 0));
    auto b = buffers(arg(c, 2));
    if (!t) { ret(c, E_INVALID_HANDLE); return; }
    const Buf *h = nullptr, *d = nullptr, *tr = nullptr;
    for (auto& x : b) { if (x.type == BT_HEADER) h = &x; else if (x.type == BT_DATA) d = &x; else if (x.type == BT_TRAILER) tr = &x; }
    if (!h || !d || !tr || h->cb < HEADER || d->cb > MAX_MESSAGE) { ret(c, E_INVALID_TOKEN); return; }
    std::lock_guard<std::mutex> l(t->mu);
    std::vector<u8> out;
    const u32 s = t->encrypt(reinterpret_cast<const u8*>(d->pv), d->cb, out);
    if (s != OK) { ret(c, s); return; }
    if (out.size() < h->cb + d->cb || out.size() > h->cb + d->cb + tr->cb) {
        log("schannel: %zu encrypted bytes do not fit %u+%u+%u", out.size(), h->cb, d->cb, tr->cb);
        ret(c, E_ENCRYPT);
        return;
    }
    const u32 rest = static_cast<u32>(out.size()) - h->cb - d->cb;
    std::memcpy(reinterpret_cast<void*>(h->pv), out.data(), h->cb);
    std::memcpy(reinterpret_cast<void*>(d->pv), out.data() + h->cb, d->cb);
    std::memcpy(reinterpret_cast<void*>(tr->pv), out.data() + h->cb + d->cb, rest);
    st32(tr->at, rest);
    ret(c, OK);
}
W32(SECUR32, "DecryptMessage") {   // (ctx, message, seq, qop*)
    auto t = ctx_of(arg(c, 0));
    auto b = buffers(arg(c, 1));
    if (!t) { ret(c, E_INVALID_HANDLE); return; }
    if (b.size() < 4 || b[0].type != BT_DATA) { ret(c, E_INVALID_TOKEN); return; }
    std::lock_guard<std::mutex> l(t->mu);
    std::vector<u8> out;
    u32 used = 0;
    const Buf in = b[0];
    const u32 s = t->decrypt(reinterpret_cast<const u8*>(in.pv), in.cb, used, out);
    if (s != OK && s != CONTEXT_EXPIRED) { ret(c, s); return; }
    const u32 n = static_cast<u32>(out.size()), head = std::min(HEADER, used);
    if (head + n > used) { ret(c, E_INTERNAL); return; }   // plaintext is always shorter than its records
    if (n) std::memcpy(reinterpret_cast<void*>(in.pv + head), out.data(), n);
    set_buf(b[0], BT_HEADER, head, in.pv);
    set_buf(b[1], BT_DATA, n, in.pv + head);
    set_buf(b[2], BT_TRAILER, used - head - n, in.pv + head + n);
    if (in.cb > used) set_buf(b[3], BT_EXTRA, in.cb - used, in.pv + used); else set_buf(b[3], BT_EMPTY, 0, 0);
    if (arg(c, 3)) st32(arg(c, 3), 0);
    ret(c, s);
}

} // namespace urm
