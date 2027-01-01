#include "kit.h"
#include <jni.h>
#include <time.h>

static JavaVM *g_vm = NULL;
static jobject g_cb = NULL;
static jmethodID g_onLog = NULL;

static jstring out_to_java(JNIEnv *env) {
    return (*env)->NewStringUTF(env, out_take());
}

static void java_sink(const char *s, size_t n) {
    if (!g_vm || !g_cb || !g_onLog) return;
    JNIEnv *env = NULL;
    int attached = 0;
    if ((*g_vm)->GetEnv(g_vm, &env, JNI_VERSION_1_6) != JNI_OK) {
        if ((*g_vm)->AttachCurrentThread(g_vm, (void **)&env, NULL) != JNI_OK) return;
        attached = 1;
    }
    jstring js = (*env)->NewStringUTF(env, s);
    if (js) {
        (*env)->CallVoidMethod(env, g_cb, g_onLog, js);
        (*env)->DeleteLocalRef(env, js);
    }
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    g_vm = vm;
    return JNI_VERSION_1_6;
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

JNIEXPORT void JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeStop(JNIEnv *env, jobject thiz) {
    out_abort_all();
}

JNIEXPORT jint JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeBusy(JNIEnv *env, jobject thiz) {
    return out_busy();
}

JNIEXPORT void JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeForceReset(JNIEnv *env, jobject thiz) {
    out_force_reset();
}

JNIEXPORT jstring JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeExploit(JNIEnv *env, jobject thiz, jint sec, jint threads, jint dlen, jobject cb) {
    if (g_cb) {
        (*env)->DeleteGlobalRef(env, g_cb);
        g_cb = NULL;
    }
    if (cb) {
        g_cb = (*env)->NewGlobalRef(env, cb);
        jclass cls = (*env)->GetObjectClass(env, cb);
        g_onLog = (*env)->GetMethodID(env, cls, "onLog", "(Ljava/lang/String;)V");
        (*env)->DeleteLocalRef(env, cls);
    }
    out_init(2);
    out_set_sink(java_sink);
    char rs[24];
    char ts[24];
    char ds[24];
    snprintf(rs, sizeof(rs), "%d", (int)sec);
    snprintf(ts, sizeof(ts), "%d", (int)threads);
    snprintf(ds, sizeof(ds), "%d", (int)dlen);
    char *argv[] = { "exploit", rs, ts, ds, NULL };
    cmd_exploit(4, argv);
    out_flush();
    out_set_sink(NULL);
    out_init(0);
    return out_to_java(env);
}

JNIEXPORT jstring JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeAudit(JNIEnv *env, jobject thiz) {
    out_init(0);
    char *argv[] = { "audit", NULL };
    cmd_audit(1, argv);
    return out_to_java(env);
}

JNIEXPORT jstring JNICALL
Java_com_tyxy_pchm00kit_MainActivity_nativeTry(JNIEnv *env, jobject thiz, jint sec, jobject cb) {
    if (g_cb) {
        (*env)->DeleteGlobalRef(env, g_cb);
        g_cb = NULL;
    }
    if (cb) {
        g_cb = (*env)->NewGlobalRef(env, cb);
        jclass cls = (*env)->GetObjectClass(env, cb);
        g_onLog = (*env)->GetMethodID(env, cls, "onLog", "(Ljava/lang/String;)V");
        (*env)->DeleteLocalRef(env, cls);
    }
    out_init(2);
    out_set_sink(java_sink);
    char rs[24];
    snprintf(rs, sizeof(rs), "%d", (int)sec);
    char *argv[] = { "try", rs, NULL };
    cmd_try(2, argv);
    out_flush();
    out_set_sink(NULL);
    out_init(0);
    return out_to_java(env);
}
