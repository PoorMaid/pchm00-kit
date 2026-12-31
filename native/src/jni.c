#include "kit.h"
#include <jni.h>

static jstring out_to_java(JNIEnv *env) {
    return (*env)->NewStringUTF(env, out_take());
}

JNIEXPORT jstring JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeProbe(JNIEnv *env, jobject thiz) {
    out_init(0);
    char *argv[] = { "probe", NULL };
    cmd_probe(1, argv);
    return out_to_java(env);
}

JNIEXPORT jstring JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeTrigger(JNIEnv *env, jobject thiz, jint rounds, jint threads) {
    out_init(0);
    char rs[24];
    char ts[24];
    snprintf(rs, sizeof(rs), "%d", (int)rounds);
    snprintf(ts, sizeof(ts), "%d", (int)threads);
    char *argv[] = { "trigger", rs, ts, NULL };
    cmd_trigger(3, argv);
    return out_to_java(env);
}
