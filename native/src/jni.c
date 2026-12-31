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
Java_com_tyxy_pchm00kit_MainActivity_nativeScan(JNIEnv *env, jobject thiz) {
    out_init(0);
    char *argv[] = { "scan", NULL };
    cmd_scan(1, argv);
    return out_to_java(env);
}

JNIEXPORT jstring JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeMatrix(JNIEnv *env, jobject thiz) {
    out_init(0);
    char *argv[] = { "matrix", NULL };
    cmd_matrix(1, argv);
    return out_to_java(env);
}

JNIEXPORT jstring JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeBinder(JNIEnv *env, jobject thiz) {
    out_init(0);
    char *argv[] = { "binder", NULL };
    cmd_binder(1, argv);
    return out_to_java(env);
}

JNIEXPORT jstring JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeKgsl(JNIEnv *env, jobject thiz) {
    out_init(0);
    char *argv[] = { "kgsl", NULL };
    cmd_kgsl(1, argv);
    return out_to_java(env);
}

JNIEXPORT jstring JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeTrigger(JNIEnv *env, jobject thiz, jint rounds, jint pump, jint conn) {
    out_init(0);
    char rs[24];
    char ps[24];
    char cs[24];
    snprintf(rs, sizeof(rs), "%d", (int)rounds);
    snprintf(ps, sizeof(ps), "%d", (int)pump);
    snprintf(cs, sizeof(cs), "%d", (int)conn);
    char *argv[] = { "trigger", rs, ps, cs, NULL };
    cmd_trigger(4, argv);
    return out_to_java(env);
}

JNIEXPORT jstring JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeEnvLine(JNIEnv *env, jobject thiz) {
    char buf[320];
    env_line(buf, sizeof(buf));
    return (*env)->NewStringUTF(env, buf);
}

JNIEXPORT jstring JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeExploit(JNIEnv *env, jobject thiz, jint rounds) {
    out_init(0);
    char rs[24];
    snprintf(rs, sizeof(rs), "%d", (int)rounds);
    char *argv[] = { "exploit", rs, NULL };
    cmd_exploit(2, argv);
    return out_to_java(env);
}
