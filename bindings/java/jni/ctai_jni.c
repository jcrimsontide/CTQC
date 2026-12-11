/**
 * @file ctai_jni.c
 * @brief Thin C99 JNI wrapper over `bindings/c/ctai.h` for Java 17 / Java 21 LTS.
 *
 * Zero duplicated cryptography: every entry point validates JNI arguments,
 * copies input arrays into transient native buffers (avoiding JVM GC pinning),
 * delegates directly to `ctai-ffi`, securely wipes transient copies via
 * `SecureZeroMemory` / `memset_s` / `explicit_bzero`, frees every `CtaiBuffer`
 * via `ctai_buffer_free`, and throws `CtqcJniBridge$StatusException` carrying
 * the exact C ABI status code on any non-zero result.
 */

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  ifndef _DEFAULT_SOURCE
#    define _DEFAULT_SOURCE
#  endif
#  ifndef __STDC_WANT_LIB_EXT1__
#    define __STDC_WANT_LIB_EXT1__ 1
#  endif
#endif

#include <jni.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "ctai.h"

static const uint8_t CTAI_EMPTY_SENTINEL = 0u;

static void ctai_secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0u) {
        return;
    }
#if defined(_WIN32)
    SecureZeroMemory(ptr, len);
#elif defined(__STDC_LIB_EXT1__)
    (void)memset_s(ptr, len, 0, len);
#elif defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
    explicit_bzero(ptr, len);
#elif defined(__OpenBSD__) || defined(__FreeBSD__) || defined(__NetBSD__)
    explicit_bzero(ptr, len);
#else
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
#endif
}

static void jni_zero_byte_array_preserving_exception(JNIEnv *env, jbyteArray arr) {
    static const jbyte zeros[256] = { 0 };
    jthrowable pending;
    jsize len;
    jsize offset = 0;

    if (arr == NULL) {
        return;
    }
    pending = (*env)->ExceptionOccurred(env);
    if (pending != NULL) {
        (*env)->ExceptionClear(env);
    }
    len = (*env)->GetArrayLength(env, arr);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        len = 0;
    }
    while (offset < len) {
        jsize chunk = len - offset;
        if (chunk > (jsize)sizeof(zeros)) {
            chunk = (jsize)sizeof(zeros);
        }
        (*env)->SetByteArrayRegion(env, arr, offset, chunk, zeros);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            break;
        }
        offset += chunk;
    }
    if (pending != NULL) {
        (void)(*env)->Throw(env, pending);
        (*env)->DeleteLocalRef(env, pending);
    }
}

typedef struct JniBytes {
    const uint8_t *ptr;
    uint8_t *heap_buf;
    size_t len;
} JniBytes;

static void jni_bytes_init(JniBytes *b) {
    b->ptr = NULL;
    b->heap_buf = NULL;
    b->len = 0u;
}

static void jni_bytes_free_zero(JniBytes *b) {
    if (b->heap_buf != NULL) {
        ctai_secure_zero(b->heap_buf, b->len);
        free(b->heap_buf);
    }
    b->ptr = NULL;
    b->heap_buf = NULL;
    b->len = 0u;
}

static void throw_status(JNIEnv *env, int32_t status, const char *op) {
    const char *native_msg = ctai_status_message(status);
    jclass ex_cls = NULL;
    jmethodID ctor = NULL;
    jstring jmsg = NULL;
    jstring jop = NULL;
    jthrowable ex = NULL;

    if ((*env)->ExceptionCheck(env)) {
        return;
    }
    if (native_msg == NULL) {
        native_msg = "unknown status";
    }
    ex_cls = (*env)->FindClass(env, "ai/crimsontide/ctai/CtqcJniBridge$StatusException");
    if (ex_cls != NULL && !(*env)->ExceptionCheck(env)) {
        ctor = (*env)->GetMethodID(env, ex_cls, "<init>", "(ILjava/lang/String;Ljava/lang/String;)V");
        if (ctor != NULL && !(*env)->ExceptionCheck(env)) {
            jmsg = (*env)->NewStringUTF(env, native_msg);
            if (jmsg != NULL && !(*env)->ExceptionCheck(env)) {
                jop = (op != NULL) ? (*env)->NewStringUTF(env, op) : NULL;
                if (!(*env)->ExceptionCheck(env)) {
                    ex = (jthrowable)(*env)->NewObject(env, ex_cls, ctor, (jint)status, jmsg, jop);
                    if (ex != NULL && !(*env)->ExceptionCheck(env)) {
                        (void)(*env)->Throw(env, ex);
                    }
                    if (ex != NULL) {
                        (*env)->DeleteLocalRef(env, ex);
                    }
                }
            }
            if (jmsg != NULL) {
                (*env)->DeleteLocalRef(env, jmsg);
            }
            if (jop != NULL) {
                (*env)->DeleteLocalRef(env, jop);
            }
        }
        (*env)->DeleteLocalRef(env, ex_cls);
    } else if (ex_cls != NULL) {
        (*env)->DeleteLocalRef(env, ex_cls);
    }
    if (!(*env)->ExceptionCheck(env)) {
        jclass rt = (*env)->FindClass(env, "java/lang/RuntimeException");
        if (rt != NULL && !(*env)->ExceptionCheck(env)) {
            (void)(*env)->ThrowNew(env, rt, native_msg);
        }
        if (rt != NULL) {
            (*env)->DeleteLocalRef(env, rt);
        }
    }
}

static int jni_copy_bytes(
    JNIEnv *env,
    jbyteArray arr,
    int non_null_when_empty,
    JniBytes *out,
    const char *op
) {
    jsize n;
    uint8_t *buf;

    jni_bytes_init(out);
    if ((*env)->ExceptionCheck(env)) {
        return 0;
    }
    if (arr == NULL) {
        return 1;
    }
    n = (*env)->GetArrayLength(env, arr);
    if ((*env)->ExceptionCheck(env)) {
        return 0;
    }
    if (n < 0) {
        throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        return 0;
    }
    if (n == 0) {
        out->ptr = non_null_when_empty ? &CTAI_EMPTY_SENTINEL : NULL;
        out->len = 0u;
        return 1;
    }
    buf = (uint8_t *)malloc((size_t)n);
    if (buf == NULL) {
        jclass oom = (*env)->FindClass(env, "java/lang/OutOfMemoryError");
        if (oom != NULL && !(*env)->ExceptionCheck(env)) {
            (void)(*env)->ThrowNew(env, oom, "Native allocation failed in ctai_jni");
        }
        if (oom != NULL) {
            (*env)->DeleteLocalRef(env, oom);
        }
        return 0;
    }
    (*env)->GetByteArrayRegion(env, arr, 0, n, (jbyte *)buf);
    if ((*env)->ExceptionCheck(env)) {
        ctai_secure_zero(buf, (size_t)n);
        free(buf);
        return 0;
    }
    out->ptr = buf;
    out->heap_buf = buf;
    out->len = (size_t)n;
    return 1;
}

static int jni_copy_seed64(JNIEnv *env, jbyteArray arr, uint8_t out_seed[64], const char *op) {
    jsize n;

    if ((*env)->ExceptionCheck(env)) {
        return 0;
    }
    if (arr == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return 0;
    }
    n = (*env)->GetArrayLength(env, arr);
    if ((*env)->ExceptionCheck(env)) {
        return 0;
    }
    if (n < 0 || (size_t)n != CTAI_SEED_BYTES) {
        throw_status(env, CTAI_ERR_INVALID_KEY_LENGTH, op);
        return 0;
    }
    (*env)->GetByteArrayRegion(env, arr, 0, (jsize)CTAI_SEED_BYTES, (jbyte *)out_seed);
    if ((*env)->ExceptionCheck(env)) {
        ctai_secure_zero(out_seed, CTAI_SEED_BYTES);
        return 0;
    }
    return 1;
}

static jbyteArray buffer_to_jbytes_free(JNIEnv *env, CtaiBuffer *buf, const char *op) {
    jbyteArray out = NULL;

    if ((*env)->ExceptionCheck(env)) {
        ctai_buffer_free(buf);
        return NULL;
    }
    if (buf->len > (size_t)INT_MAX) {
        ctai_buffer_free(buf);
        throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        return NULL;
    }
    out = (*env)->NewByteArray(env, (jsize)buf->len);
    if (out != NULL && !(*env)->ExceptionCheck(env)) {
        if (buf->len > 0u && buf->ptr != NULL) {
            (*env)->SetByteArrayRegion(env, out, 0, (jsize)buf->len, (const jbyte *)buf->ptr);
            if ((*env)->ExceptionCheck(env)) {
                (*env)->DeleteLocalRef(env, out);
                out = NULL;
            }
        }
    } else if (out != NULL) {
        (*env)->DeleteLocalRef(env, out);
        out = NULL;
    }
    ctai_buffer_free(buf);
    return out;
}

static jobjectArray make_byte_pair(JNIEnv *env, jbyteArray first, jbyteArray second) {
    jclass ba_cls;
    jobjectArray pair;

    if (first == NULL || second == NULL || (*env)->ExceptionCheck(env)) {
        return NULL;
    }
    ba_cls = (*env)->FindClass(env, "[B");
    if (ba_cls == NULL || (*env)->ExceptionCheck(env)) {
        if (ba_cls != NULL) {
            (*env)->DeleteLocalRef(env, ba_cls);
        }
        return NULL;
    }
    pair = (*env)->NewObjectArray(env, 2, ba_cls, NULL);
    (*env)->DeleteLocalRef(env, ba_cls);
    if (pair == NULL || (*env)->ExceptionCheck(env)) {
        if (pair != NULL) {
            (*env)->DeleteLocalRef(env, pair);
        }
        return NULL;
    }
    (*env)->SetObjectArrayElement(env, pair, 0, first);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->DeleteLocalRef(env, pair);
        return NULL;
    }
    (*env)->SetObjectArrayElement(env, pair, 1, second);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->DeleteLocalRef(env, pair);
        return NULL;
    }
    return pair;
}

static int check_u16(JNIEnv *env, jint val, uint16_t *out, const char *op) {
    if (val < 0 || val > 0xFFFF) {
        throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        return 0;
    }
    *out = (uint16_t)val;
    return 1;
}

static int build_policy(
    JNIEnv *env,
    jint preset,
    jint min_epoch,
    jboolean req_sig,
    CtaiPolicy *out,
    const char *op
) {
    if (preset < 0 || min_epoch < 0) {
        throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        return 0;
    }
    memset(out, 0, sizeof(*out));
    out->preset = (uint32_t)preset;
    out->min_key_epoch = (uint32_t)min_epoch;
    out->require_sender_signature = req_sig ? 1u : 0u;
    return 1;
}

static void *handle_to_ptr(jlong handle) {
    return (void *)(uintptr_t)(uint64_t)handle;
}

static jlong ptr_to_handle(const void *ptr) {
    return (jlong)(uint64_t)(uintptr_t)ptr;
}

/* --------------------------------------------------------------------------
 * Metadata & Key Lifecycle
 * -------------------------------------------------------------------------- */

JNIEXPORT jstring JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeVersion(
    JNIEnv *env, jclass cls
) {
    const char *v;
    (void)cls;
    v = ctai_version();
    return (*env)->NewStringUTF(env, v != NULL ? v : "");
}

JNIEXPORT jstring JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeStatusMessage(
    JNIEnv *env, jclass cls, jint status
) {
    const char *msg;
    (void)cls;
    msg = ctai_status_message((int32_t)status);
    return (*env)->NewStringUTF(env, msg != NULL ? msg : "");
}

static jobjectArray keygen_common(JNIEnv *env, jint suite_id, jint epoch, int is_sig) {
    const char *op = is_sig ? "ctai_sig_keygen" : "ctai_kem_keygen";
    uint16_t suite = 0u;
    uint8_t seed[64];
    CtaiBuffer out_pub = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray jseed = NULL;
    jbyteArray jpub = NULL;
    jobjectArray result = NULL;

    if (!check_u16(env, suite_id, &suite, op) || epoch < 0) {
        if (!(*env)->ExceptionCheck(env)) {
            throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        }
        return NULL;
    }
    memset(seed, 0, sizeof(seed));
    st = is_sig
        ? ctai_sig_keygen(suite, (uint32_t)epoch, seed, &out_pub)
        : ctai_kem_keygen(suite, (uint32_t)epoch, seed, &out_pub);
    if (st != CTAI_OK) {
        ctai_secure_zero(seed, sizeof(seed));
        ctai_buffer_free(&out_pub);
        throw_status(env, st, op);
        return NULL;
    }
    jseed = (*env)->NewByteArray(env, (jsize)CTAI_SEED_BYTES);
    if (jseed != NULL && !(*env)->ExceptionCheck(env)) {
        (*env)->SetByteArrayRegion(env, jseed, 0, (jsize)CTAI_SEED_BYTES, (const jbyte *)seed);
    }
    ctai_secure_zero(seed, sizeof(seed));
    if (jseed == NULL || (*env)->ExceptionCheck(env)) {
        ctai_buffer_free(&out_pub);
    } else {
        jpub = buffer_to_jbytes_free(env, &out_pub, op);
        if (jpub != NULL && !(*env)->ExceptionCheck(env)) {
            result = make_byte_pair(env, jseed, jpub);
        }
    }
    if (result == NULL && jseed != NULL) {
        jni_zero_byte_array_preserving_exception(env, jseed);
    }
    if (jseed != NULL) {
        (*env)->DeleteLocalRef(env, jseed);
    }
    if (jpub != NULL) {
        (*env)->DeleteLocalRef(env, jpub);
    }
    return result;
}

JNIEXPORT jobjectArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeKemKeygen(
    JNIEnv *env, jclass cls, jint suite_id, jint epoch
) {
    (void)cls;
    return keygen_common(env, suite_id, epoch, 0);
}

JNIEXPORT jobjectArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeSigKeygen(
    JNIEnv *env, jclass cls, jint suite_id, jint epoch
) {
    (void)cls;
    return keygen_common(env, suite_id, epoch, 1);
}

JNIEXPORT jlong JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeKemKeyExpand(
    JNIEnv *env, jclass cls, jint suite_id, jbyteArray sk_seed, jint epoch
) {
    const char *op = "ctai_kem_key_expand";
    uint16_t suite = 0u;
    uint8_t seed[64];
    CtaiExpandedKemKey *out_key = NULL;
    int32_t st;

    (void)cls;
    if (!check_u16(env, suite_id, &suite, op) || epoch < 0) {
        if (!(*env)->ExceptionCheck(env)) {
            throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        }
        return 0;
    }
    if (!jni_copy_seed64(env, sk_seed, seed, op)) {
        return 0;
    }
    st = ctai_kem_key_expand(suite, seed, (uint32_t)epoch, &out_key);
    ctai_secure_zero(seed, sizeof(seed));
    if (st != CTAI_OK) {
        throw_status(env, st, op);
        return 0;
    }
    return ptr_to_handle(out_key);
}

JNIEXPORT void JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeKemKeyFree(
    JNIEnv *env, jclass cls, jlong handle
) {
    (void)env;
    (void)cls;
    if (handle != 0) {
        ctai_kem_key_free((CtaiExpandedKemKey *)handle_to_ptr(handle));
    }
}

JNIEXPORT jlong JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeSigKeyPrepare(
    JNIEnv *env, jclass cls, jint suite_id, jbyteArray sk_seed, jint epoch
) {
    const char *op = "ctai_sig_key_prepare";
    uint16_t suite = 0u;
    uint8_t seed[64];
    CtaiPreparedSigKey *out_key = NULL;
    int32_t st;

    (void)cls;
    if (!check_u16(env, suite_id, &suite, op) || epoch < 0) {
        if (!(*env)->ExceptionCheck(env)) {
            throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        }
        return 0;
    }
    if (!jni_copy_seed64(env, sk_seed, seed, op)) {
        return 0;
    }
    st = ctai_sig_key_prepare(suite, seed, (uint32_t)epoch, &out_key);
    ctai_secure_zero(seed, sizeof(seed));
    if (st != CTAI_OK) {
        throw_status(env, st, op);
        return 0;
    }
    return ptr_to_handle(out_key);
}

JNIEXPORT void JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeSigKeyFree(
    JNIEnv *env, jclass cls, jlong handle
) {
    (void)env;
    (void)cls;
    if (handle != 0) {
        ctai_sig_key_free((CtaiPreparedSigKey *)handle_to_ptr(handle));
    }
}

/* --------------------------------------------------------------------------
 * CTAI-CTX-v1 Canonical Context & Authenticated Objects / StE Receipts
 * -------------------------------------------------------------------------- */

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeEncodeCanonicalContext(
    JNIEnv *env,
    jclass cls,
    jint schema_kind,
    jint schema_version,
    jobjectArray keys,
    jobjectArray values
) {
    const char *op = "ctai_context_encode_canonical";
    uint16_t skind = 0u;
    uint16_t sver = 0u;
    jsize count;
    jsize i;
    CtaiContextEntry *entries = NULL;
    JniBytes *key_bufs = NULL;
    JniBytes *val_bufs = NULL;
    CtaiBuffer out_aad = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    if (!check_u16(env, schema_kind, &skind, op) || !check_u16(env, schema_version, &sver, op)) {
        return NULL;
    }
    if (keys == NULL || values == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    count = (*env)->GetArrayLength(env, keys);
    if ((*env)->ExceptionCheck(env)) {
        return NULL;
    }
    {
        jsize val_count = (*env)->GetArrayLength(env, values);
        if ((*env)->ExceptionCheck(env)) {
            return NULL;
        }
        if (count != val_count || count < 0 || count > 0xFFFF) {
            throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
            return NULL;
        }
    }
    if (count > 0) {
        entries = (CtaiContextEntry *)calloc((size_t)count, sizeof(CtaiContextEntry));
        key_bufs = (JniBytes *)calloc((size_t)count, sizeof(JniBytes));
        val_bufs = (JniBytes *)calloc((size_t)count, sizeof(JniBytes));
        if (entries == NULL || key_bufs == NULL || val_bufs == NULL) {
            free(entries);
            free(key_bufs);
            free(val_bufs);
            throw_status(env, CTAI_ERR_INTERNAL_PANIC, op);
            return NULL;
        }
        for (i = 0; i < count; i++) {
            jbyteArray jk = (jbyteArray)(*env)->GetObjectArrayElement(env, keys, i);
            jbyteArray jv = NULL;
            int ok = 0;
            if (!(*env)->ExceptionCheck(env) && jk != NULL) {
                jv = (jbyteArray)(*env)->GetObjectArrayElement(env, values, i);
                if (!(*env)->ExceptionCheck(env) && jv != NULL) {
                    ok = jni_copy_bytes(env, jk, 1, &key_bufs[i], op)
                        && jni_copy_bytes(env, jv, 1, &val_bufs[i], op);
                }
            }
            if (jk != NULL) {
                (*env)->DeleteLocalRef(env, jk);
            }
            if (jv != NULL) {
                (*env)->DeleteLocalRef(env, jv);
            }
            if (!ok) {
                if (!(*env)->ExceptionCheck(env)) {
                    throw_status(env, CTAI_ERR_NULL_POINTER, op);
                }
                goto cleanup;
            }
            entries[i].key = key_bufs[i].ptr;
            entries[i].key_len = key_bufs[i].len;
            entries[i].val = val_bufs[i].ptr;
            entries[i].val_len = val_bufs[i].len;
        }
    }
    st = ctai_context_encode_canonical(skind, sver, entries, (size_t)count, &out_aad);
    if (st != CTAI_OK) {
        ctai_buffer_free(&out_aad);
        throw_status(env, st, op);
    } else {
        result = buffer_to_jbytes_free(env, &out_aad, op);
    }

cleanup:
    if (key_bufs != NULL) {
        for (i = 0; i < count; i++) {
            jni_bytes_free_zero(&key_bufs[i]);
        }
        free(key_bufs);
    }
    if (val_bufs != NULL) {
        for (i = 0; i < count; i++) {
            jni_bytes_free_zero(&val_bufs[i]);
        }
        free(val_bufs);
    }
    free(entries);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeSealAuthenticatedObjectPrepared(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray recipient_ek,
    jlong sender_key_handle,
    jbyteArray plaintext,
    jbyteArray canonical_ctx_aad
) {
    const char *op = "ctai_seal_authenticated_object_prepared";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    JniBytes ek, pt, aad;
    CtaiBuffer out_env = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    jni_bytes_init(&ek);
    jni_bytes_init(&pt);
    jni_bytes_init(&aad);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)) {
        return NULL;
    }
    if (sender_key_handle == 0 || recipient_ek == NULL || plaintext == NULL || canonical_ctx_aad == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (jni_copy_bytes(env, recipient_ek, 1, &ek, op)
        && jni_copy_bytes(env, plaintext, 0, &pt, op)
        && jni_copy_bytes(env, canonical_ctx_aad, 1, &aad, op)) {
        st = ctai_seal_authenticated_object_prepared(
            suite,
            &policy,
            ek.ptr,
            ek.len,
            (const CtaiPreparedSigKey *)handle_to_ptr(sender_key_handle),
            pt.ptr,
            pt.len,
            aad.ptr,
            aad.len,
            &out_env);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_env);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_env, op);
        }
    }
    jni_bytes_free_zero(&ek);
    jni_bytes_free_zero(&pt);
    jni_bytes_free_zero(&aad);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeOpenAuthenticatedObjectExpanded(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jlong recipient_dk_handle,
    jbyteArray expected_sender_vk,
    jbyteArray envelope,
    jbyteArray canonical_ctx_aad
) {
    const char *op = "ctai_open_authenticated_object_expanded";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    JniBytes vk, env_b, aad;
    CtaiBuffer out_pt = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    jni_bytes_init(&vk);
    jni_bytes_init(&env_b);
    jni_bytes_init(&aad);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)) {
        return NULL;
    }
    if (recipient_dk_handle == 0 || expected_sender_vk == NULL || envelope == NULL || canonical_ctx_aad == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (jni_copy_bytes(env, expected_sender_vk, 1, &vk, op)
        && jni_copy_bytes(env, envelope, 0, &env_b, op)
        && jni_copy_bytes(env, canonical_ctx_aad, 1, &aad, op)) {
        st = ctai_open_authenticated_object_expanded(
            suite,
            &policy,
            (const CtaiExpandedKemKey *)handle_to_ptr(recipient_dk_handle),
            vk.ptr,
            vk.len,
            env_b.ptr,
            env_b.len,
            aad.ptr,
            aad.len,
            &out_pt);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_pt);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_pt, op);
        }
    }
    jni_bytes_free_zero(&vk);
    jni_bytes_free_zero(&env_b);
    jni_bytes_free_zero(&aad);
    return result;
}

JNIEXPORT jobjectArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeOpenAuthenticatedObjectExpandedWithReceipt(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jlong recipient_dk_handle,
    jbyteArray expected_sender_vk,
    jbyteArray envelope,
    jbyteArray canonical_ctx_aad
) {
    const char *op = "ctai_open_authenticated_object_expanded_with_receipt";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    JniBytes vk, env_b, aad;
    CtaiBuffer out_pt = { NULL, 0u, 0u };
    CtaiBuffer out_rcpt = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray jpt = NULL;
    jbyteArray jrcpt = NULL;
    jobjectArray result = NULL;

    (void)cls;
    jni_bytes_init(&vk);
    jni_bytes_init(&env_b);
    jni_bytes_init(&aad);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)) {
        return NULL;
    }
    if (recipient_dk_handle == 0 || expected_sender_vk == NULL || envelope == NULL || canonical_ctx_aad == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (jni_copy_bytes(env, expected_sender_vk, 1, &vk, op)
        && jni_copy_bytes(env, envelope, 0, &env_b, op)
        && jni_copy_bytes(env, canonical_ctx_aad, 1, &aad, op)) {
        st = ctai_open_authenticated_object_expanded_with_receipt(
            suite,
            &policy,
            (const CtaiExpandedKemKey *)handle_to_ptr(recipient_dk_handle),
            vk.ptr,
            vk.len,
            env_b.ptr,
            env_b.len,
            aad.ptr,
            aad.len,
            &out_pt,
            &out_rcpt);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_pt);
            ctai_buffer_free(&out_rcpt);
            throw_status(env, st, op);
        } else {
            jpt = buffer_to_jbytes_free(env, &out_pt, op);
            if (jpt == NULL || (*env)->ExceptionCheck(env)) {
                ctai_buffer_free(&out_rcpt);
            } else {
                jrcpt = buffer_to_jbytes_free(env, &out_rcpt, op);
                if (jrcpt != NULL && !(*env)->ExceptionCheck(env)) {
                    result = make_byte_pair(env, jpt, jrcpt);
                }
            }
            if (result == NULL && jpt != NULL) {
                jni_zero_byte_array_preserving_exception(env, jpt);
            }
            if (jpt != NULL) {
                (*env)->DeleteLocalRef(env, jpt);
            }
            if (jrcpt != NULL) {
                (*env)->DeleteLocalRef(env, jrcpt);
            }
        }
    }
    jni_bytes_free_zero(&vk);
    jni_bytes_free_zero(&env_b);
    jni_bytes_free_zero(&aad);
    return result;
}

JNIEXPORT void JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeVerifySteReceipt(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray sender_vk,
    jbyteArray expected_recipient_ek,
    jbyteArray plaintext,
    jbyteArray canonical_ctx_aad,
    jbyteArray receipt_wire
) {
    const char *op = "ctai_verify_ste_receipt";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    JniBytes vk, recip_ek, pt, aad, rcpt;
    int32_t st;

    (void)cls;
    jni_bytes_init(&vk);
    jni_bytes_init(&recip_ek);
    jni_bytes_init(&pt);
    jni_bytes_init(&aad);
    jni_bytes_init(&rcpt);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)) {
        return;
    }
    if (sender_vk == NULL
        || expected_recipient_ek == NULL
        || plaintext == NULL
        || canonical_ctx_aad == NULL
        || receipt_wire == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return;
    }
    if (jni_copy_bytes(env, sender_vk, 1, &vk, op)
        && jni_copy_bytes(env, expected_recipient_ek, 1, &recip_ek, op)
        && jni_copy_bytes(env, plaintext, 0, &pt, op)
        && jni_copy_bytes(env, canonical_ctx_aad, 1, &aad, op)
        && jni_copy_bytes(env, receipt_wire, 1, &rcpt, op)) {
        st = ctai_verify_ste_receipt(
            suite,
            &policy,
            vk.ptr,
            vk.len,
            recip_ek.ptr,
            recip_ek.len,
            pt.ptr,
            pt.len,
            aad.ptr,
            aad.len,
            rcpt.ptr,
            rcpt.len);
        if (st != CTAI_OK) {
            throw_status(env, st, op);
        }
    }
    jni_bytes_free_zero(&vk);
    jni_bytes_free_zero(&recip_ek);
    jni_bytes_free_zero(&pt);
    jni_bytes_free_zero(&aad);
    jni_bytes_free_zero(&rcpt);
}

/* --------------------------------------------------------------------------
 * 0x04 StreamSealer & Atomic Complete-Stream Opener
 * -------------------------------------------------------------------------- */

JNIEXPORT jlong JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeStreamSealerNew(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray recipient_ek,
    jbyteArray aad_arr
) {
    const char *op = "ctai_stream_sealer_new";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    JniBytes ek, aad;
    CtaiStreamSealer *sealer = NULL;
    int32_t st;

    (void)cls;
    jni_bytes_init(&ek);
    jni_bytes_init(&aad);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)) {
        return 0;
    }
    if (recipient_ek == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return 0;
    }
    if (jni_copy_bytes(env, recipient_ek, 1, &ek, op) && jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        st = ctai_stream_sealer_new(suite, &policy, ek.ptr, ek.len, aad.ptr, aad.len, &sealer);
        if (st != CTAI_OK) {
            throw_status(env, st, op);
            sealer = NULL;
        }
    }
    jni_bytes_free_zero(&ek);
    jni_bytes_free_zero(&aad);
    return ptr_to_handle(sealer);
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeStreamSealerSealChunk(
    JNIEnv *env, jclass cls, jlong handle, jbyteArray plaintext, jboolean is_final
) {
    const char *op = "ctai_stream_sealer_seal_chunk";
    JniBytes pt;
    CtaiBuffer out_chunk = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    jni_bytes_init(&pt);
    if (handle == 0 || plaintext == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (jni_copy_bytes(env, plaintext, 0, &pt, op)) {
        st = ctai_stream_sealer_seal_chunk(
            (CtaiStreamSealer *)handle_to_ptr(handle),
            pt.ptr,
            pt.len,
            is_final ? 1u : 0u,
            &out_chunk);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_chunk);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_chunk, op);
        }
    }
    jni_bytes_free_zero(&pt);
    return result;
}

JNIEXPORT void JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeStreamSealerFree(
    JNIEnv *env, jclass cls, jlong handle
) {
    (void)env;
    (void)cls;
    if (handle != 0) {
        ctai_stream_sealer_free((CtaiStreamSealer *)handle_to_ptr(handle));
    }
}

JNIEXPORT jlong JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeAtomicStreamOpenerNewExpanded(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jlong recipient_dk_handle,
    jbyteArray canonical_ctx_aad,
    jlong max_output_bytes
) {
    const char *op = "ctai_atomic_stream_opener_new_expanded";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    JniBytes aad;
    CtaiAtomicStreamOpener *opener = NULL;
    size_t max_bytes;
    int32_t st;

    (void)cls;
    jni_bytes_init(&aad);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)) {
        return 0;
    }
    if (max_output_bytes < 0) {
        throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        return 0;
    }
    if (recipient_dk_handle == 0 || canonical_ctx_aad == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return 0;
    }
    max_bytes = ((uint64_t)max_output_bytes > (uint64_t)SIZE_MAX)
        ? SIZE_MAX
        : (size_t)max_output_bytes;
    if (jni_copy_bytes(env, canonical_ctx_aad, 1, &aad, op)) {
        st = ctai_atomic_stream_opener_new_expanded(
            suite,
            &policy,
            (const CtaiExpandedKemKey *)handle_to_ptr(recipient_dk_handle),
            aad.ptr,
            aad.len,
            max_bytes,
            &opener);
        if (st != CTAI_OK) {
            throw_status(env, st, op);
            opener = NULL;
        }
    }
    jni_bytes_free_zero(&aad);
    return ptr_to_handle(opener);
}

JNIEXPORT jboolean JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeAtomicStreamPushChunk(
    JNIEnv *env, jclass cls, jlong handle, jbyteArray chunk_arr
) {
    const char *op = "ctai_atomic_stream_push_chunk";
    JniBytes chunk;
    uint8_t is_final = 0u;
    int32_t st;

    (void)cls;
    jni_bytes_init(&chunk);
    if (handle == 0 || chunk_arr == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return JNI_FALSE;
    }
    if (jni_copy_bytes(env, chunk_arr, 0, &chunk, op)) {
        st = ctai_atomic_stream_push_chunk(
            (CtaiAtomicStreamOpener *)handle_to_ptr(handle),
            chunk.ptr,
            chunk.len,
            &is_final);
        if (st != CTAI_OK) {
            throw_status(env, st, op);
            is_final = 0u;
        }
    }
    jni_bytes_free_zero(&chunk);
    return is_final != 0u ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeAtomicStreamFinishAndCommit(
    JNIEnv *env, jclass cls, jlong handle
) {
    const char *op = "ctai_atomic_stream_finish_and_commit";
    CtaiBuffer out_pt = { NULL, 0u, 0u };
    int32_t st;

    (void)cls;
    if (handle == 0) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    st = ctai_atomic_stream_finish_and_commit(
        (CtaiAtomicStreamOpener *)handle_to_ptr(handle), &out_pt);
    if (st != CTAI_OK) {
        ctai_buffer_free(&out_pt);
        throw_status(env, st, op);
        return NULL;
    }
    return buffer_to_jbytes_free(env, &out_pt, op);
}

JNIEXPORT void JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeAtomicStreamOpenerFree(
    JNIEnv *env, jclass cls, jlong handle
) {
    (void)env;
    (void)cls;
    if (handle != 0) {
        ctai_atomic_stream_opener_free((CtaiAtomicStreamOpener *)handle_to_ptr(handle));
    }
}

/* --------------------------------------------------------------------------
 * 0x03 Signing & Fault-Hardened Verification
 * -------------------------------------------------------------------------- */

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeSign(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray sender_seed,
    jint sender_epoch,
    jbyteArray message,
    jbyteArray aad_arr,
    jboolean detached
) {
    const char *op = "ctai_sign";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    uint8_t seed[64];
    JniBytes msg, aad;
    CtaiBuffer out_env = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    jni_bytes_init(&msg);
    jni_bytes_init(&aad);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)
        || sender_epoch < 0) {
        if (!(*env)->ExceptionCheck(env)) {
            throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        }
        return NULL;
    }
    if (message == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (!jni_copy_seed64(env, sender_seed, seed, op)) {
        return NULL;
    }
    if (jni_copy_bytes(env, message, 0, &msg, op) && jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        st = ctai_sign(
            suite,
            &policy,
            seed,
            (uint32_t)sender_epoch,
            msg.ptr,
            msg.len,
            aad.ptr,
            aad.len,
            detached ? 1u : 0u,
            &out_env);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_env);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_env, op);
        }
    }
    ctai_secure_zero(seed, sizeof(seed));
    jni_bytes_free_zero(&msg);
    jni_bytes_free_zero(&aad);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeVerifyFaultHardened(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray sender_vk,
    jbyteArray envelope,
    jbyteArray detached_payload,
    jbyteArray aad_arr
) {
    const char *op = "ctai_verify_fault_hardened";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    JniBytes vk, env_b, det, aad;
    CtaiBuffer out_payload = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    jni_bytes_init(&vk);
    jni_bytes_init(&env_b);
    jni_bytes_init(&det);
    jni_bytes_init(&aad);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)) {
        return NULL;
    }
    if (sender_vk == NULL || envelope == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (jni_copy_bytes(env, sender_vk, 1, &vk, op)
        && jni_copy_bytes(env, envelope, 0, &env_b, op)
        && jni_copy_bytes(env, detached_payload, 1, &det, op)
        && jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        st = ctai_verify_fault_hardened(
            suite,
            &policy,
            vk.ptr,
            vk.len,
            env_b.ptr,
            env_b.len,
            det.ptr,
            det.len,
            aad.ptr,
            aad.len,
            &out_payload);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_payload);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_payload, op);
        }
    }
    jni_bytes_free_zero(&vk);
    jni_bytes_free_zero(&env_b);
    jni_bytes_free_zero(&det);
    jni_bytes_free_zero(&aad);
    return result;
}

/* --------------------------------------------------------------------------
 * ctqc.prod.v1 (0x01-0x04) Full Parity: Header Inspection, Single/Multi
 * Seal/Open, Prepared/Expanded Keys, Verify, and StreamOpener
 * -------------------------------------------------------------------------- */

static void jni_free_recipient_eks(CtaiByteSlice *slices, JniBytes *bufs, jsize count) {
    jsize i;
    if (bufs != NULL) {
        for (i = 0; i < count; i++) {
            jni_bytes_free_zero(&bufs[i]);
        }
        free(bufs);
    }
    free(slices);
}

static int jni_copy_recipient_eks(
    JNIEnv *env,
    jobjectArray recipient_eks,
    CtaiByteSlice **out_slices,
    JniBytes **out_bufs,
    jsize *out_count,
    const char *op
) {
    jsize count;
    jsize i;
    CtaiByteSlice *slices = NULL;
    JniBytes *bufs = NULL;

    *out_slices = NULL;
    *out_bufs = NULL;
    *out_count = 0;

    if ((*env)->ExceptionCheck(env)) {
        return 0;
    }
    if (recipient_eks == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return 0;
    }
    count = (*env)->GetArrayLength(env, recipient_eks);
    if ((*env)->ExceptionCheck(env)) {
        return 0;
    }
    if (count <= 0 || count > 64) {
        throw_status(env, CTAI_ERR_MALFORMED_HEADER, op);
        return 0;
    }
    slices = (CtaiByteSlice *)calloc((size_t)count, sizeof(CtaiByteSlice));
    bufs = (JniBytes *)calloc((size_t)count, sizeof(JniBytes));
    if (slices == NULL || bufs == NULL) {
        free(slices);
        free(bufs);
        {
            jclass oom = (*env)->FindClass(env, "java/lang/OutOfMemoryError");
            if (oom != NULL && !(*env)->ExceptionCheck(env)) {
                (void)(*env)->ThrowNew(env, oom, "Native allocation failed in ctai_jni");
            }
            if (oom != NULL) {
                (*env)->DeleteLocalRef(env, oom);
            }
        }
        return 0;
    }
    for (i = 0; i < count; i++) {
        jbyteArray jek = (jbyteArray)(*env)->GetObjectArrayElement(env, recipient_eks, i);
        int ok = 0;
        if (!(*env)->ExceptionCheck(env) && jek != NULL) {
            ok = jni_copy_bytes(env, jek, 1, &bufs[i], op);
        }
        if (jek != NULL) {
            (*env)->DeleteLocalRef(env, jek);
        }
        if (!ok) {
            if (!(*env)->ExceptionCheck(env)) {
                throw_status(env, CTAI_ERR_NULL_POINTER, op);
            }
            jni_free_recipient_eks(slices, bufs, count);
            return 0;
        }
        slices[i].ptr = bufs[i].ptr;
        slices[i].len = bufs[i].len;
    }
    *out_slices = slices;
    *out_bufs = bufs;
    *out_count = count;
    return 1;
}

JNIEXPORT jintArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeInspectHeader(
    JNIEnv *env,
    jclass cls,
    jbyteArray envelope
) {
    const char *op = "ctai_inspect_header";
    JniBytes env_b;
    CtaiHeaderInfo info;
    int32_t st;
    jint fields[4];
    jintArray result = NULL;

    (void)cls;
    jni_bytes_init(&env_b);
    memset(&info, 0, sizeof(info));
    if (envelope == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (jni_copy_bytes(env, envelope, 0, &env_b, op)) {
        st = ctai_inspect_header(env_b.ptr, env_b.len, &info);
        if (st != CTAI_OK) {
            throw_status(env, st, op);
        } else {
            result = (*env)->NewIntArray(env, 4);
            if (result != NULL && !(*env)->ExceptionCheck(env)) {
                fields[0] = (jint)(uint32_t)info.suite_id;
                fields[1] = (jint)(uint32_t)info.envelope_type;
                fields[2] = (jint)(uint32_t)info.flags;
                fields[3] = (jint)info.key_epoch;
                (*env)->SetIntArrayRegion(env, result, 0, 4, fields);
                if ((*env)->ExceptionCheck(env)) {
                    (*env)->DeleteLocalRef(env, result);
                    result = NULL;
                }
            } else if (result != NULL) {
                (*env)->DeleteLocalRef(env, result);
                result = NULL;
            }
        }
    }
    jni_bytes_free_zero(&env_b);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeSeal(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray recipient_ek,
    jbyteArray sender_seed,
    jint sender_epoch,
    jbyteArray plaintext,
    jbyteArray aad_arr
) {
    const char *op = "ctai_seal";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    uint8_t seed[64];
    const uint8_t *seed_ptr = NULL;
    JniBytes ek, pt, aad;
    CtaiBuffer out_env = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    memset(seed, 0, sizeof(seed));
    jni_bytes_init(&ek);
    jni_bytes_init(&pt);
    jni_bytes_init(&aad);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)
        || sender_epoch < 0) {
        if (!(*env)->ExceptionCheck(env)) {
            throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        }
        return NULL;
    }
    if (recipient_ek == NULL || plaintext == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (sender_seed != NULL) {
        if (!jni_copy_seed64(env, sender_seed, seed, op)) {
            return NULL;
        }
        seed_ptr = seed;
    }
    if (jni_copy_bytes(env, recipient_ek, 1, &ek, op)
        && jni_copy_bytes(env, plaintext, 0, &pt, op)
        && jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        st = ctai_seal(
            suite,
            &policy,
            ek.ptr,
            ek.len,
            seed_ptr,
            (uint32_t)sender_epoch,
            pt.ptr,
            pt.len,
            aad.ptr,
            aad.len,
            &out_env);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_env);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_env, op);
        }
    }
    ctai_secure_zero(seed, sizeof(seed));
    jni_bytes_free_zero(&ek);
    jni_bytes_free_zero(&pt);
    jni_bytes_free_zero(&aad);
    return result;
}

static jbyteArray open_seed_common(
    JNIEnv *env,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray recipient_seed,
    jint recipient_epoch,
    jbyteArray expected_sender_vk,
    jbyteArray envelope,
    jbyteArray aad_arr,
    int is_multi
) {
    const char *op = is_multi ? "ctai_multi_open" : "ctai_open";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    uint8_t seed[64];
    JniBytes vk, env_b, aad;
    CtaiBuffer out_pt = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    memset(seed, 0, sizeof(seed));
    jni_bytes_init(&vk);
    jni_bytes_init(&env_b);
    jni_bytes_init(&aad);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)
        || recipient_epoch < 0) {
        if (!(*env)->ExceptionCheck(env)) {
            throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        }
        return NULL;
    }
    if (envelope == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (!jni_copy_seed64(env, recipient_seed, seed, op)) {
        return NULL;
    }
    if (jni_copy_bytes(env, expected_sender_vk, 1, &vk, op)
        && jni_copy_bytes(env, envelope, 0, &env_b, op)
        && jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        st = is_multi
            ? ctai_multi_open(
                suite,
                &policy,
                seed,
                (uint32_t)recipient_epoch,
                vk.ptr,
                vk.len,
                env_b.ptr,
                env_b.len,
                aad.ptr,
                aad.len,
                &out_pt)
            : ctai_open(
                suite,
                &policy,
                seed,
                (uint32_t)recipient_epoch,
                vk.ptr,
                vk.len,
                env_b.ptr,
                env_b.len,
                aad.ptr,
                aad.len,
                &out_pt);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_pt);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_pt, op);
        }
    }
    ctai_secure_zero(seed, sizeof(seed));
    jni_bytes_free_zero(&vk);
    jni_bytes_free_zero(&env_b);
    jni_bytes_free_zero(&aad);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeOpen(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray recipient_seed,
    jint recipient_epoch,
    jbyteArray expected_sender_vk,
    jbyteArray envelope,
    jbyteArray aad_arr
) {
    (void)cls;
    return open_seed_common(
        env,
        suite_id,
        policy_preset,
        min_key_epoch,
        req_sig,
        recipient_seed,
        recipient_epoch,
        expected_sender_vk,
        envelope,
        aad_arr,
        0);
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeMultiOpen(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray recipient_seed,
    jint recipient_epoch,
    jbyteArray expected_sender_vk,
    jbyteArray envelope,
    jbyteArray aad_arr
) {
    (void)cls;
    return open_seed_common(
        env,
        suite_id,
        policy_preset,
        min_key_epoch,
        req_sig,
        recipient_seed,
        recipient_epoch,
        expected_sender_vk,
        envelope,
        aad_arr,
        1);
}

static jbyteArray open_expanded_common(
    JNIEnv *env,
    jlong recipient_dk_handle,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray expected_sender_vk,
    jbyteArray envelope,
    jbyteArray aad_arr,
    int is_multi
) {
    const char *op = is_multi ? "ctai_multi_open_expanded" : "ctai_open_expanded";
    CtaiPolicy policy;
    JniBytes vk, env_b, aad;
    CtaiBuffer out_pt = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    jni_bytes_init(&vk);
    jni_bytes_init(&env_b);
    jni_bytes_init(&aad);
    if (!build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)) {
        return NULL;
    }
    if (recipient_dk_handle == 0 || envelope == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (jni_copy_bytes(env, expected_sender_vk, 1, &vk, op)
        && jni_copy_bytes(env, envelope, 0, &env_b, op)
        && jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        const CtaiExpandedKemKey *key =
            (const CtaiExpandedKemKey *)handle_to_ptr(recipient_dk_handle);
        st = is_multi
            ? ctai_multi_open_expanded(
                key,
                &policy,
                vk.ptr,
                vk.len,
                env_b.ptr,
                env_b.len,
                aad.ptr,
                aad.len,
                &out_pt)
            : ctai_open_expanded(
                key,
                &policy,
                vk.ptr,
                vk.len,
                env_b.ptr,
                env_b.len,
                aad.ptr,
                aad.len,
                &out_pt);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_pt);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_pt, op);
        }
    }
    jni_bytes_free_zero(&vk);
    jni_bytes_free_zero(&env_b);
    jni_bytes_free_zero(&aad);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeOpenExpanded(
    JNIEnv *env,
    jclass cls,
    jlong recipient_dk_handle,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray expected_sender_vk,
    jbyteArray envelope,
    jbyteArray aad_arr
) {
    (void)cls;
    return open_expanded_common(
        env,
        recipient_dk_handle,
        policy_preset,
        min_key_epoch,
        req_sig,
        expected_sender_vk,
        envelope,
        aad_arr,
        0);
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeMultiOpenExpanded(
    JNIEnv *env,
    jclass cls,
    jlong recipient_dk_handle,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray expected_sender_vk,
    jbyteArray envelope,
    jbyteArray aad_arr
) {
    (void)cls;
    return open_expanded_common(
        env,
        recipient_dk_handle,
        policy_preset,
        min_key_epoch,
        req_sig,
        expected_sender_vk,
        envelope,
        aad_arr,
        1);
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeMultiSeal(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jobjectArray recipient_eks,
    jint recipient_mode,
    jbyteArray sender_seed,
    jint sender_epoch,
    jbyteArray plaintext,
    jbyteArray aad_arr
) {
    const char *op = "ctai_multi_seal";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    uint8_t seed[64];
    const uint8_t *seed_ptr = NULL;
    CtaiByteSlice *ek_slices = NULL;
    JniBytes *ek_bufs = NULL;
    jsize ek_count = 0;
    JniBytes pt, aad;
    CtaiBuffer out_env = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    memset(seed, 0, sizeof(seed));
    jni_bytes_init(&pt);
    jni_bytes_init(&aad);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)
        || recipient_mode < 0
        || sender_epoch < 0) {
        if (!(*env)->ExceptionCheck(env)) {
            throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        }
        return NULL;
    }
    if (plaintext == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (sender_seed != NULL) {
        if (!jni_copy_seed64(env, sender_seed, seed, op)) {
            return NULL;
        }
        seed_ptr = seed;
    }
    if (jni_copy_recipient_eks(env, recipient_eks, &ek_slices, &ek_bufs, &ek_count, op)
        && jni_copy_bytes(env, plaintext, 0, &pt, op)
        && jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        st = ctai_multi_seal(
            suite,
            &policy,
            ek_slices,
            (size_t)ek_count,
            (uint32_t)recipient_mode,
            seed_ptr,
            (uint32_t)sender_epoch,
            pt.ptr,
            pt.len,
            aad.ptr,
            aad.len,
            &out_env);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_env);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_env, op);
        }
    }
    ctai_secure_zero(seed, sizeof(seed));
    jni_free_recipient_eks(ek_slices, ek_bufs, ek_count);
    jni_bytes_free_zero(&pt);
    jni_bytes_free_zero(&aad);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeSealPrepared(
    JNIEnv *env,
    jclass cls,
    jlong sender_key_handle,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray recipient_ek,
    jbyteArray plaintext,
    jbyteArray aad_arr
) {
    const char *op = "ctai_seal_prepared";
    CtaiPolicy policy;
    JniBytes ek, pt, aad;
    CtaiBuffer out_env = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    jni_bytes_init(&ek);
    jni_bytes_init(&pt);
    jni_bytes_init(&aad);
    if (!build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)) {
        return NULL;
    }
    if (sender_key_handle == 0 || recipient_ek == NULL || plaintext == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (jni_copy_bytes(env, recipient_ek, 1, &ek, op)
        && jni_copy_bytes(env, plaintext, 0, &pt, op)
        && jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        st = ctai_seal_prepared(
            (const CtaiPreparedSigKey *)handle_to_ptr(sender_key_handle),
            &policy,
            ek.ptr,
            ek.len,
            pt.ptr,
            pt.len,
            aad.ptr,
            aad.len,
            &out_env);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_env);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_env, op);
        }
    }
    jni_bytes_free_zero(&ek);
    jni_bytes_free_zero(&pt);
    jni_bytes_free_zero(&aad);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeMultiSealPrepared(
    JNIEnv *env,
    jclass cls,
    jlong sender_key_handle,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jobjectArray recipient_eks,
    jint recipient_mode,
    jbyteArray plaintext,
    jbyteArray aad_arr
) {
    const char *op = "ctai_multi_seal_prepared";
    CtaiPolicy policy;
    CtaiByteSlice *ek_slices = NULL;
    JniBytes *ek_bufs = NULL;
    jsize ek_count = 0;
    JniBytes pt, aad;
    CtaiBuffer out_env = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    jni_bytes_init(&pt);
    jni_bytes_init(&aad);
    if (!build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)
        || recipient_mode < 0) {
        if (!(*env)->ExceptionCheck(env)) {
            throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        }
        return NULL;
    }
    if (sender_key_handle == 0 || plaintext == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (jni_copy_recipient_eks(env, recipient_eks, &ek_slices, &ek_bufs, &ek_count, op)
        && jni_copy_bytes(env, plaintext, 0, &pt, op)
        && jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        st = ctai_multi_seal_prepared(
            (const CtaiPreparedSigKey *)handle_to_ptr(sender_key_handle),
            &policy,
            ek_slices,
            (size_t)ek_count,
            (uint32_t)recipient_mode,
            pt.ptr,
            pt.len,
            aad.ptr,
            aad.len,
            &out_env);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_env);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_env, op);
        }
    }
    jni_free_recipient_eks(ek_slices, ek_bufs, ek_count);
    jni_bytes_free_zero(&pt);
    jni_bytes_free_zero(&aad);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeSignPrepared(
    JNIEnv *env,
    jclass cls,
    jlong sender_key_handle,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray message,
    jbyteArray aad_arr,
    jboolean detached
) {
    const char *op = "ctai_sign_prepared";
    CtaiPolicy policy;
    JniBytes msg, aad;
    CtaiBuffer out_env = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    jni_bytes_init(&msg);
    jni_bytes_init(&aad);
    if (!build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)) {
        return NULL;
    }
    if (sender_key_handle == 0 || message == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (jni_copy_bytes(env, message, 0, &msg, op)
        && jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        st = ctai_sign_prepared(
            (const CtaiPreparedSigKey *)handle_to_ptr(sender_key_handle),
            &policy,
            msg.ptr,
            msg.len,
            aad.ptr,
            aad.len,
            detached ? 1u : 0u,
            &out_env);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_env);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_env, op);
        }
    }
    jni_bytes_free_zero(&msg);
    jni_bytes_free_zero(&aad);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeVerify(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray sender_vk,
    jbyteArray envelope,
    jbyteArray detached_msg,
    jbyteArray aad_arr
) {
    const char *op = "ctai_verify";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    JniBytes vk, env_b, det, aad;
    CtaiBuffer out_msg = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    jni_bytes_init(&vk);
    jni_bytes_init(&env_b);
    jni_bytes_init(&det);
    jni_bytes_init(&aad);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)) {
        return NULL;
    }
    if (sender_vk == NULL || envelope == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (jni_copy_bytes(env, sender_vk, 1, &vk, op)
        && jni_copy_bytes(env, envelope, 0, &env_b, op)
        && jni_copy_bytes(env, detached_msg, 1, &det, op)
        && jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        st = ctai_verify(
            suite,
            &policy,
            vk.ptr,
            vk.len,
            env_b.ptr,
            env_b.len,
            det.ptr,
            det.len,
            aad.ptr,
            aad.len,
            &out_msg);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_msg);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_msg, op);
        }
    }
    jni_bytes_free_zero(&vk);
    jni_bytes_free_zero(&env_b);
    jni_bytes_free_zero(&det);
    jni_bytes_free_zero(&aad);
    return result;
}

JNIEXPORT jlong JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeStreamOpenerNew(
    JNIEnv *env,
    jclass cls,
    jint suite_id,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray recipient_seed,
    jint recipient_epoch,
    jbyteArray aad_arr
) {
    const char *op = "ctai_stream_opener_new";
    uint16_t suite = 0u;
    CtaiPolicy policy;
    uint8_t seed[64];
    JniBytes aad;
    CtaiStreamOpener *opener = NULL;
    int32_t st;

    (void)cls;
    memset(seed, 0, sizeof(seed));
    jni_bytes_init(&aad);
    if (!check_u16(env, suite_id, &suite, op)
        || !build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)
        || recipient_epoch < 0) {
        if (!(*env)->ExceptionCheck(env)) {
            throw_status(env, CTAI_ERR_INVALID_ARGUMENT, op);
        }
        return 0;
    }
    if (!jni_copy_seed64(env, recipient_seed, seed, op)) {
        return 0;
    }
    if (jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        st = ctai_stream_opener_new(
            suite,
            &policy,
            seed,
            (uint32_t)recipient_epoch,
            aad.ptr,
            aad.len,
            &opener);
        if (st != CTAI_OK) {
            throw_status(env, st, op);
            opener = NULL;
        }
    }
    ctai_secure_zero(seed, sizeof(seed));
    jni_bytes_free_zero(&aad);
    return ptr_to_handle(opener);
}

JNIEXPORT jlong JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeStreamOpenerNewExpanded(
    JNIEnv *env,
    jclass cls,
    jlong recipient_dk_handle,
    jint policy_preset,
    jint min_key_epoch,
    jboolean req_sig,
    jbyteArray aad_arr
) {
    const char *op = "ctai_stream_opener_new_expanded";
    CtaiPolicy policy;
    JniBytes aad;
    CtaiStreamOpener *opener = NULL;
    int32_t st;

    (void)cls;
    jni_bytes_init(&aad);
    if (!build_policy(env, policy_preset, min_key_epoch, req_sig, &policy, op)) {
        return 0;
    }
    if (recipient_dk_handle == 0) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return 0;
    }
    if (jni_copy_bytes(env, aad_arr, 0, &aad, op)) {
        st = ctai_stream_opener_new_expanded(
            (const CtaiExpandedKemKey *)handle_to_ptr(recipient_dk_handle),
            &policy,
            aad.ptr,
            aad.len,
            &opener);
        if (st != CTAI_OK) {
            throw_status(env, st, op);
            opener = NULL;
        }
    }
    jni_bytes_free_zero(&aad);
    return ptr_to_handle(opener);
}

JNIEXPORT jbyteArray JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeStreamOpenerOpenChunk(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jbyteArray chunk_arr
) {
    const char *op = "ctai_stream_opener_open_chunk";
    JniBytes chunk;
    CtaiBuffer out_pt = { NULL, 0u, 0u };
    int32_t st;
    jbyteArray result = NULL;

    (void)cls;
    jni_bytes_init(&chunk);
    if (handle == 0 || chunk_arr == NULL) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return NULL;
    }
    if (jni_copy_bytes(env, chunk_arr, 0, &chunk, op)) {
        st = ctai_stream_opener_open_chunk(
            (CtaiStreamOpener *)handle_to_ptr(handle),
            chunk.ptr,
            chunk.len,
            &out_pt);
        if (st != CTAI_OK) {
            ctai_buffer_free(&out_pt);
            throw_status(env, st, op);
        } else {
            result = buffer_to_jbytes_free(env, &out_pt, op);
        }
    }
    jni_bytes_free_zero(&chunk);
    return result;
}

JNIEXPORT void JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeStreamOpenerFinish(
    JNIEnv *env,
    jclass cls,
    jlong handle
) {
    const char *op = "ctai_stream_opener_finish";
    int32_t st;

    (void)cls;
    if (handle == 0) {
        throw_status(env, CTAI_ERR_NULL_POINTER, op);
        return;
    }
    st = ctai_stream_opener_finish((CtaiStreamOpener *)handle_to_ptr(handle));
    if (st != CTAI_OK) {
        throw_status(env, st, op);
    }
}

JNIEXPORT void JNICALL Java_ai_crimsontide_ctai_CtqcJniBridge_nativeStreamOpenerFree(
    JNIEnv *env,
    jclass cls,
    jlong handle
) {
    (void)env;
    (void)cls;
    if (handle != 0) {
        ctai_stream_opener_free((CtaiStreamOpener *)handle_to_ptr(handle));
    }
}
