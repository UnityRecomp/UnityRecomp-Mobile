// V20.1 — StreamingAssets as a directory (the Windows contract) on Android.
//
// The game was built for Windows, where Application.streamingAssetsPath is "<Data>/StreamingAssets", a plain
// directory read with System.IO (Unity Services: File.ReadAllText of UnityServicesProjectConfiguration.json).
// On Android the player reports "jar:file://<apk>!/assets", which System.IO cannot open
// (DirectoryNotFoundException, then the error popup).
//
// Contract: the APK carries the original StreamingAssets files byte for byte under assets/ (the Android
// location) plus assets/urm_streamingassets.txt (one "<size> <relative path>" line per file, written by
// tools/urmrc/game_apk.py). On the first Application.streamingAssetsPath call this layer copies every listed
// file through the AssetManager to <app files dir>/StreamingAssets/<relative path> when the copy is missing or
// has another size, then returns that directory. If anything fails the original value is returned and the
// failure is logged (the game's own error handling then applies). Nothing is generated: only listed files are
// copied, unchanged.
#include "urm_runtime.hpp"
#include "win32/w32.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <jni.h>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <vector>

namespace urm {
namespace {

struct AAssetManager;
struct AAsset;
using FromJava = AAssetManager* (*)(JNIEnv*, jobject);
using Open = AAsset* (*)(AAssetManager*, const char*, int);
using Read = int (*)(AAsset*, void*, size_t);
using Close = void (*)(AAsset*);
using Length = long long (*)(AAsset*);  // AAsset_getLength64

std::mutex g_mu;
bool g_done = false;
std::string g_dir;

JavaVM* vm() {
    using GetVMs = jint (*)(JavaVM**, jsize, jsize*);
    GetVMs get = nullptr;
    if (void* h = dlopen("libnativehelper.so", RTLD_NOW)) get = reinterpret_cast<GetVMs>(dlsym(h, "JNI_GetCreatedJavaVMs"));
    if (!get) get = reinterpret_cast<GetVMs>(dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs"));
    JavaVM* v = nullptr;
    jsize n = 0;
    return get && get(&v, 1, &n) == JNI_OK && n > 0 ? v : nullptr;
}

bool mkdirs(const std::string& path) {
    for (std::size_t i = 1; i <= path.size(); ++i) {
        if (i == path.size() || path[i] == '/') {
            const std::string p = path.substr(0, i);
            if (mkdir(p.c_str(), 0700) != 0 && errno != EEXIST) return false;
        }
    }
    return true;
}

std::string read_asset(AAssetManager* am, Open op, Read rd, Close cl, Length ln, const char* name, bool& ok) {
    ok = false;
    AAsset* a = op(am, name, 2 /* AASSET_MODE_STREAMING */);
    if (!a) return {};
    std::string out;
    out.resize(static_cast<std::size_t>(ln(a)));
    std::size_t got = 0;
    while (got < out.size()) {
        const int n = rd(a, &out[got], out.size() - got);
        if (n <= 0) break;
        got += static_cast<std::size_t>(n);
    }
    cl(a);
    ok = got == out.size();
    return out;
}

bool extract() {
    void* lib = dlopen("libandroid.so", RTLD_NOW);
    auto from_java = lib ? reinterpret_cast<FromJava>(dlsym(lib, "AAssetManager_fromJava")) : nullptr;
    auto op = lib ? reinterpret_cast<Open>(dlsym(lib, "AAssetManager_open")) : nullptr;
    auto rd = lib ? reinterpret_cast<Read>(dlsym(lib, "AAsset_read")) : nullptr;
    auto cl = lib ? reinterpret_cast<Close>(dlsym(lib, "AAsset_close")) : nullptr;
    auto ln = lib ? reinterpret_cast<Length>(dlsym(lib, "AAsset_getLength64")) : nullptr;
    if (!from_java || !op || !rd || !cl || !ln) { log("StreamingAssets: libandroid AssetManager API unavailable"); return false; }
    JavaVM* v = vm();
    JNIEnv* env = nullptr;
    if (!v || (v->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK && v->AttachCurrentThread(&env, nullptr) != JNI_OK)) {
        log("StreamingAssets: no JNI environment"); return false;
    }
    env->PushLocalFrame(32);
    bool ok = false;
    do {
        jclass up = env->FindClass("com/unity3d/player/UnityPlayer");
        if (env->ExceptionCheck() || !up) break;
        jobject act = env->GetStaticObjectField(up, env->GetStaticFieldID(up, "currentActivity", "Landroid/app/Activity;"));
        if (env->ExceptionCheck() || !act) break;
        jclass ac = env->GetObjectClass(act);
        jobject assets = env->CallObjectMethod(act, env->GetMethodID(ac, "getAssets", "()Landroid/content/res/AssetManager;"));
        jobject files = env->CallObjectMethod(act, env->GetMethodID(ac, "getFilesDir", "()Ljava/io/File;"));
        if (env->ExceptionCheck() || !assets || !files) break;
        auto* s = static_cast<jstring>(env->CallObjectMethod(files, env->GetMethodID(env->GetObjectClass(files), "getAbsolutePath", "()Ljava/lang/String;")));
        if (env->ExceptionCheck() || !s) break;
        const char* c = env->GetStringUTFChars(s, nullptr);
        const std::string base = std::string(c ? c : "") + "/StreamingAssets";
        env->ReleaseStringUTFChars(s, c);
        AAssetManager* am = from_java(env, assets);
        if (!am) break;
        bool got = false;
        const std::string manifest = read_asset(am, op, rd, cl, ln, "urm_streamingassets.txt", got);
        if (!got) { log("StreamingAssets: assets/urm_streamingassets.txt missing from the APK"); break; }
        int copied = 0, kept = 0;
        bool all = mkdirs(base);
        std::size_t pos = 0;
        while (all && pos < manifest.size()) {
            std::size_t eol = manifest.find('\n', pos);
            if (eol == std::string::npos) eol = manifest.size();
            const std::string line = manifest.substr(pos, eol - pos);
            pos = eol + 1;
            const std::size_t sp = line.find(' ');
            if (line.empty() || sp == std::string::npos) continue;
            const long long size = std::atoll(line.substr(0, sp).c_str());
            const std::string rel = line.substr(sp + 1);
            if (rel.find("..") != std::string::npos || rel.empty() || rel[0] == '/') { log("StreamingAssets: bad manifest entry '%s'", rel.c_str()); all = false; break; }
            const std::string dst = base + "/" + rel;
            struct stat st{};
            if (stat(dst.c_str(), &st) == 0 && st.st_size == size) { ++kept; continue; }
            bool rok = false;
            const std::string data = read_asset(am, op, rd, cl, ln, rel.c_str(), rok);
            if (!rok || static_cast<long long>(data.size()) != size) { log("StreamingAssets: asset '%s' unreadable or size differs", rel.c_str()); all = false; break; }
            const std::size_t slash = dst.rfind('/');
            if (!mkdirs(dst.substr(0, slash))) { all = false; break; }
            const std::string tmp = dst + ".tmp";
            FILE* f = std::fopen(tmp.c_str(), "wb");
            if (!f || std::fwrite(data.data(), 1, data.size(), f) != data.size()) { if (f) std::fclose(f); all = false; break; }
            std::fclose(f);
            if (std::rename(tmp.c_str(), dst.c_str()) != 0) { all = false; break; }
            ++copied;
        }
        if (!all) { log("StreamingAssets: extraction failed; keeping the player's path"); break; }
        g_dir = base;
        log("StreamingAssets: %s (%d copied, %d already present)", base.c_str(), copied, kept);
        ok = true;
    } while (false);
    if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
    env->PopLocalFrame(nullptr);
    return ok;
}

} // namespace

// Application.get_streamingAssetsPath post-hook (urm_icall.cpp): returns the extracted directory as a managed string.
U streaming_assets_path(U original) {
    std::lock_guard<std::mutex> l(g_mu);
    if (!g_done) { g_done = true; extract(); }
    if (g_dir.empty()) return original;
    U s = reinterpret_cast<U>(g_dir.c_str());
    return invoke_guest(export_addr("il2cpp_string_new"), &s, 1);
}

} // namespace urm
