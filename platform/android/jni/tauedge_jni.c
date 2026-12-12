/*
 * JNI shim over tauedge.h for platform/android/java/tau/edge/TauEdge.java. Built into libtauedge.so
 * (apps/libtauedge/xmake.lua). Errors become java.lang.IllegalStateException("<status>: <message>").
 *
 * Callbacks into Java (the logger, VpnService.protect) run on libtauedge's runtime thread too; that thread is
 * attached to the VM on first use and detached when it exits.
 */
#include <pthread.h>

#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <tauedge.h>

static JavaVM* java_vm = NULL;
static pthread_key_t detach_key;

static jobject logger = NULL; /* global reference to a TauEdge.Logger */
static jmethodID logger_log = NULL;
static pthread_mutex_t logger_mutex = PTHREAD_MUTEX_INITIALIZER;
/* Serialize the reference swap and the sink installation without holding logger_mutex across a C API call. */
static pthread_mutex_t install_mutex = PTHREAD_MUTEX_INITIALIZER;

static jmethodID vpn_protect = NULL; /* android.net.VpnService.protect(int) */

/* What Java holds as a node handle. */
struct jni_node
{
    tauedge_node* node;
    jobject protector; /* global reference to the VpnService, or NULL */
};

static void detach_thread(void* unused)
{
    (void)unused;
    if (java_vm != NULL)
    {
        (*java_vm)->DetachCurrentThread(java_vm);
    }
}

/* The JNIEnv of the calling thread, attaching it if libtauedge created it. */
static JNIEnv* current_env(void)
{
    JNIEnv* env = NULL;
    if ((*java_vm)->GetEnv(java_vm, (void**)&env, JNI_VERSION_1_6) == JNI_OK)
    {
        return env;
    }
    if ((*java_vm)->AttachCurrentThread(java_vm, &env, NULL) != JNI_OK)
    {
        return NULL;
    }
    if (pthread_setspecific(detach_key, env) != 0)
    {
        (*java_vm)->DetachCurrentThread(java_vm);
        return NULL;
    }
    return env;
}

JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void* reserved)
{
    (void)reserved;
    JNIEnv* env = NULL;
    jclass vpn_service;
    java_vm = vm;
    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK)
    {
        return JNI_ERR;
    }
    if (pthread_key_create(&detach_key, detach_thread) != 0)
    {
        return JNI_ERR;
    }
    vpn_service = (*env)->FindClass(env, "android/net/VpnService");
    if (vpn_service != NULL)
    {
        vpn_protect = (*env)->GetMethodID(env, vpn_service, "protect", "(I)Z");
        (*env)->DeleteLocalRef(env, vpn_service);
    }
    (*env)->ExceptionClear(env); /* no VpnService (not Android): protection stays unavailable */
    return JNI_VERSION_1_6;
}

static void throw_status(JNIEnv* env, tauedge_status status)
{
    char message[1024];
    jclass type = (*env)->FindClass(env, "java/lang/IllegalStateException");
    snprintf(message, sizeof(message), "%s: %s", tauedge_status_string(status), tauedge_last_error());
    if (type != NULL)
    {
        (*env)->ThrowNew(env, type, message);
    }
}

static struct jni_node* from_handle(jlong handle)
{
    return (struct jni_node*)(intptr_t)handle;
}

/* The C API turns a null node into a descriptive INVALID_ARGUMENT error. */
static tauedge_node* node_from_handle(jlong handle)
{
    struct jni_node* wrapper = from_handle(handle);
    return wrapper != NULL ? wrapper->node : NULL;
}

static void forward_log(void* context, tauedge_log_level level, const char* message)
{
    JNIEnv* env;
    jstring text;
    (void)context;
    pthread_mutex_lock(&logger_mutex);
    env = logger != NULL ? current_env() : NULL;
    if (env != NULL)
    {
        text = (*env)->NewStringUTF(env, message);
        if (text != NULL)
        {
            (*env)->CallVoidMethod(env, logger, logger_log, (jint)level, text);
            (*env)->DeleteLocalRef(env, text);
        }
        (*env)->ExceptionClear(env); /* a throwing logger must not unwind into native code */
    }
    pthread_mutex_unlock(&logger_mutex);
}

static int protect_socket(void* context, int fd)
{
    struct jni_node* wrapper = (struct jni_node*)context;
    JNIEnv* env = current_env();
    jboolean protected_ok;
    if (env == NULL || wrapper->protector == NULL || vpn_protect == NULL)
    {
        return 0;
    }
    protected_ok = (*env)->CallBooleanMethod(env, wrapper->protector, vpn_protect, (jint)fd);
    if ((*env)->ExceptionCheck(env))
    {
        (*env)->ExceptionClear(env);
        return 0;
    }
    return protected_ok == JNI_TRUE;
}

JNIEXPORT jstring JNICALL Java_tau_edge_TauEdge_version(JNIEnv* env, jclass type)
{
    (void)type;
    return (*env)->NewStringUTF(env, tauedge_version());
}

JNIEXPORT void JNICALL Java_tau_edge_TauEdge_setLogger(JNIEnv* env, jclass type, jobject new_logger, jint level)
{
    jobject replacement = NULL;
    jmethodID method = NULL;
    (void)type;
    if (new_logger != NULL)
    {
        jclass logger_type = (*env)->GetObjectClass(env, new_logger);
        if (logger_type == NULL)
        {
            return;
        }
        method = (*env)->GetMethodID(env, logger_type, "log", "(ILjava/lang/String;)V");
        (*env)->DeleteLocalRef(env, logger_type);
        if (method == NULL)
        {
            return;
        }
        replacement = (*env)->NewGlobalRef(env, new_logger);
        if (replacement == NULL)
        {
            return;
        }
    }
    pthread_mutex_lock(&install_mutex);
    pthread_mutex_lock(&logger_mutex);
    if (logger != NULL)
    {
        (*env)->DeleteGlobalRef(env, logger);
    }
    logger = replacement;
    logger_log = method;
    pthread_mutex_unlock(&logger_mutex);
    tauedge_set_log_level(level);
    tauedge_set_log_callback(replacement != NULL ? forward_log : NULL, NULL);
    pthread_mutex_unlock(&install_mutex);
}

JNIEXPORT jlong JNICALL Java_tau_edge_TauEdge_create(JNIEnv* env, jclass type, jstring config)
{
    const char* text;
    tauedge_node* node = NULL;
    tauedge_status status;
    struct jni_node* wrapper;
    (void)type;
    if (config == NULL)
    {
        throw_status(env, tauedge_create(NULL, &node));
        return 0;
    }
    text = (*env)->GetStringUTFChars(env, config, NULL);
    if (text == NULL)
    {
        return 0; /* OutOfMemoryError pending */
    }
    status = tauedge_create(text, &node);
    (*env)->ReleaseStringUTFChars(env, config, text);
    if (status != TAUEDGE_OK)
    {
        throw_status(env, status);
        return 0;
    }
    wrapper = (struct jni_node*)calloc(1, sizeof(*wrapper));
    if (wrapper == NULL)
    {
        tauedge_destroy(node);
        throw_status(env, TAUEDGE_ERROR_INTERNAL);
        return 0;
    }
    wrapper->node = node;
    return (jlong)(intptr_t)wrapper;
}

JNIEXPORT void JNICALL Java_tau_edge_TauEdge_destroy(JNIEnv* env, jclass type, jlong handle)
{
    struct jni_node* wrapper = from_handle(handle);
    (void)type;
    if (wrapper == NULL)
    {
        return;
    }
    tauedge_destroy(wrapper->node); /* joins the runtime thread: no protect call is running after this */
    if (wrapper->protector != NULL)
    {
        (*env)->DeleteGlobalRef(env, wrapper->protector);
    }
    free(wrapper);
}

JNIEXPORT void JNICALL Java_tau_edge_TauEdge_start(JNIEnv* env, jclass type, jlong handle)
{
    tauedge_status status;
    (void)type;
    status = tauedge_start(node_from_handle(handle));
    if (status != TAUEDGE_OK)
    {
        throw_status(env, status);
    }
}

JNIEXPORT void JNICALL Java_tau_edge_TauEdge_stop(JNIEnv* env, jclass type, jlong handle)
{
    tauedge_status status;
    (void)type;
    status = tauedge_stop(node_from_handle(handle));
    if (status != TAUEDGE_OK)
    {
        throw_status(env, status);
    }
}

JNIEXPORT void JNICALL Java_tau_edge_TauEdge_setProtector(JNIEnv* env, jclass type, jlong handle, jobject service)
{
    struct jni_node* wrapper = from_handle(handle);
    jobject reference = service != NULL ? (*env)->NewGlobalRef(env, service) : NULL;
    tauedge_status status;
    (void)type;
    if (service != NULL && reference == NULL)
    {
        return; /* OutOfMemoryError pending; keep the previous protector. */
    }
    status = tauedge_set_protect_callback(node_from_handle(handle), reference != NULL ? protect_socket : NULL, wrapper);
    if (status != TAUEDGE_OK)
    {
        if (reference != NULL)
        {
            (*env)->DeleteGlobalRef(env, reference);
        }
        throw_status(env, status);
        return;
    }
    /* Only while stopped, so the runtime thread is not reading the old reference. */
    if (wrapper->protector != NULL)
    {
        (*env)->DeleteGlobalRef(env, wrapper->protector);
    }
    wrapper->protector = reference;
}

JNIEXPORT void JNICALL
Java_tau_edge_TauEdge_attachTun(JNIEnv* env, jclass type, jlong handle, jint fd, jint mtu, jboolean take_ownership)
{
    tauedge_status status;
    (void)type;
    status = tauedge_attach_tun(
        node_from_handle(handle),
        fd,
        (uint32_t)mtu,
        TAUEDGE_FRAMING_NONE,
        take_ownership == JNI_TRUE
    );
    if (status != TAUEDGE_OK)
    {
        throw_status(env, status);
    }
}

JNIEXPORT void JNICALL Java_tau_edge_TauEdge_detachTun(JNIEnv* env, jclass type, jlong handle)
{
    tauedge_status status;
    (void)type;
    status = tauedge_detach_tun(node_from_handle(handle));
    if (status != TAUEDGE_OK)
    {
        throw_status(env, status);
    }
}

JNIEXPORT void JNICALL
Java_tau_edge_TauEdge_networkChanged(JNIEnv* env, jclass type, jlong handle, jstring interface_name)
{
    const char* name = interface_name != NULL ? (*env)->GetStringUTFChars(env, interface_name, NULL) : NULL;
    tauedge_status status;
    (void)type;
    if (interface_name != NULL && name == NULL)
    {
        return; /* OutOfMemoryError pending */
    }
    status = tauedge_notify_network_change(node_from_handle(handle), name);
    if (name != NULL)
    {
        (*env)->ReleaseStringUTFChars(env, interface_name, name);
    }
    if (status != TAUEDGE_OK)
    {
        throw_status(env, status);
    }
}

/* The counters in the order of TauEdge.Stats' fields. */
JNIEXPORT jlongArray JNICALL Java_tau_edge_TauEdge_stats(JNIEnv* env, jclass type, jlong handle)
{
    tauedge_stats stats;
    jlong values[12];
    jlongArray result;
    tauedge_status status;
    (void)type;
    stats.size = sizeof(stats);
    status = tauedge_get_stats(node_from_handle(handle), &stats);
    if (status != TAUEDGE_OK)
    {
        throw_status(env, status);
        return NULL;
    }
    values[0] = stats.running;
    values[1] = stats.tun_attached;
    values[2] = (jlong)stats.uptime_ms;
    values[3] = (jlong)stats.tun_packets_in;
    values[4] = (jlong)stats.tun_packets_out;
    values[5] = (jlong)stats.tun_bytes_in;
    values[6] = (jlong)stats.tun_bytes_out;
    values[7] = (jlong)stats.tun_packets_dropped;
    values[8] = (jlong)stats.tcp_connections;
    values[9] = (jlong)stats.udp_sessions;
    values[10] = (jlong)stats.network_changes;
    values[11] = 0;
    result = (*env)->NewLongArray(env, 12);
    if (result != NULL)
    {
        (*env)->SetLongArrayRegion(env, result, 0, 12, values);
    }
    return result;
}
