#include <android/log.h>
#include <jni.h>
#include "oracle_cases.hpp"

extern "C" jint urm_probe_validate() {
    jint passed = 0;
    for (const auto& test : cases) {
        const auto actual = test.function(test.a,test.b,test.c,test.d);
        if (actual != test.result) {
            __android_log_print(ANDROID_LOG_ERROR,"URMProbe","case %d failed: %llx != %llx",
                               passed, (unsigned long long)actual, (unsigned long long)test.result);
            return -1 - passed;
        }
        ++passed;
    }
    __android_log_print(ANDROID_LOG_INFO,"URMProbe","ARM64 matched all %d Win64 vectors",passed);
    return passed;
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_unityrecomp_mobile_probe_MainActivity_validate(JNIEnv*, jclass) {
    return urm_probe_validate();
}
