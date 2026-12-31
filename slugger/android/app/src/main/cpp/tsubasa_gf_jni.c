/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */
#include <jni.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "CTsubasaGF.h"

#define TSUBASA_JNI_MAX_K 1024

JNIEXPORT jstring JNICALL
Java_com_theslugger_tsubasa_fec_NativeGF256_nativeKernelName(JNIEnv *env, jclass clazz) {
    (void)clazz;
    tsubasa_gf256_init();
    return (*env)->NewStringUTF(env, tsubasa_gf256_kernel_name());
}

JNIEXPORT void JNICALL
Java_com_theslugger_tsubasa_fec_NativeGF256_nativeAddMul(
    JNIEnv *env,
    jclass clazz,
    jbyteArray dst,
    jint dstOff,
    jbyteArray src,
    jint srcOff,
    jint len,
    jint c
) {
    (void)clazz;
    uint8_t coeff = (uint8_t)(c & 0xFF);
    if (coeff == 0 || len <= 0 || dst == NULL || src == NULL) {
        return;
    }
    if (dstOff < 0 || srcOff < 0) {
        return;
    }

    jsize dstLen = (*env)->GetArrayLength(env, dst);
    jsize srcLen = (*env)->GetArrayLength(env, src);
    if ((jlong)dstOff + (jlong)len > (jlong)dstLen ||
        (jlong)srcOff + (jlong)len > (jlong)srcLen) {
        return;
    }

    jboolean same = (*env)->IsSameObject(env, dst, src);
    if (same) {
        uint8_t *buf = (uint8_t *)(*env)->GetPrimitiveArrayCritical(env, dst, NULL);
        if (buf == NULL) {
            return;
        }
        if (dstOff == srcOff) {
            tsubasa_gf256_mul_slice(buf + dstOff, buf + dstOff, (size_t)len, (uint8_t)(coeff ^ 1u));
        } else {
            tsubasa_gf256_mul_add(buf + dstOff, buf + srcOff, (size_t)len, coeff);
        }
        (*env)->ReleasePrimitiveArrayCritical(env, dst, buf, 0);
        return;
    }

    uint8_t *dstPtr = (uint8_t *)(*env)->GetPrimitiveArrayCritical(env, dst, NULL);
    if (dstPtr == NULL) {
        return;
    }
    const uint8_t *srcPtr = (const uint8_t *)(*env)->GetPrimitiveArrayCritical(env, src, NULL);
    if (srcPtr == NULL) {
        (*env)->ReleasePrimitiveArrayCritical(env, dst, dstPtr, JNI_ABORT);
        return;
    }

    tsubasa_gf256_mul_add(dstPtr + dstOff, srcPtr + srcOff, (size_t)len, coeff);

    (*env)->ReleasePrimitiveArrayCritical(env, src, (void *)srcPtr, JNI_ABORT);
    (*env)->ReleasePrimitiveArrayCritical(env, dst, dstPtr, 0);
}

JNIEXPORT void JNICALL
Java_com_theslugger_tsubasa_fec_NativeGF256_nativeScale(
    JNIEnv *env,
    jclass clazz,
    jbyteArray buf,
    jint off,
    jint len,
    jint c
) {
    (void)clazz;
    uint8_t coeff = (uint8_t)(c & 0xFF);
    if (coeff == 1 || len <= 0 || buf == NULL || off < 0) {
        return;
    }

    jsize bufLen = (*env)->GetArrayLength(env, buf);
    if ((jlong)off + (jlong)len > (jlong)bufLen) {
        return;
    }

    uint8_t *ptr = (uint8_t *)(*env)->GetPrimitiveArrayCritical(env, buf, NULL);
    if (ptr == NULL) {
        return;
    }

    if (coeff == 0) {
        memset(ptr + off, 0, (size_t)len);
    } else {
        tsubasa_gf256_mul_slice(ptr + off, ptr + off, (size_t)len, coeff);
    }

    (*env)->ReleasePrimitiveArrayCritical(env, buf, ptr, 0);
}

JNIEXPORT void JNICALL
Java_com_theslugger_tsubasa_fec_NativeGF256_nativeSumFlat(
    JNIEnv *env,
    jclass clazz,
    jbyteArray dst,
    jbyteArray syms,
    jbyteArray coeffs,
    jint k,
    jint e
) {
    (void)clazz;
    if (dst == NULL || syms == NULL || coeffs == NULL ||
        k <= 0 || e <= 0 || k > TSUBASA_JNI_MAX_K) {
        return;
    }

    jsize dstLen = (*env)->GetArrayLength(env, dst);
    jsize symsLen = (*env)->GetArrayLength(env, syms);
    jsize coeffsLen = (*env)->GetArrayLength(env, coeffs);
    jlong needSyms = (jlong)k * (jlong)e;
    if ((jlong)dstLen < (jlong)e || (jlong)coeffsLen < (jlong)k || (jlong)symsLen < needSyms) {
        return;
    }

    uint8_t *dstPtr = (uint8_t *)(*env)->GetPrimitiveArrayCritical(env, dst, NULL);
    if (dstPtr == NULL) {
        return;
    }
    const uint8_t *symsPtr = (const uint8_t *)(*env)->GetPrimitiveArrayCritical(env, syms, NULL);
    if (symsPtr == NULL) {
        (*env)->ReleasePrimitiveArrayCritical(env, dst, dstPtr, JNI_ABORT);
        return;
    }
    const uint8_t *coeffsPtr = (const uint8_t *)(*env)->GetPrimitiveArrayCritical(env, coeffs, NULL);
    if (coeffsPtr == NULL) {
        (*env)->ReleasePrimitiveArrayCritical(env, syms, (void *)symsPtr, JNI_ABORT);
        (*env)->ReleasePrimitiveArrayCritical(env, dst, dstPtr, JNI_ABORT);
        return;
    }

    const uint8_t *ptrs[TSUBASA_JNI_MAX_K];
    size_t stride = (size_t)e;
    for (int j = 0; j < k; j++) {
        ptrs[j] = symsPtr + (size_t)j * stride;
    }

    tsubasa_gf256_sum_pmull(dstPtr, ptrs, NULL, coeffsPtr, (size_t)k, stride);

    (*env)->ReleasePrimitiveArrayCritical(env, coeffs, (void *)coeffsPtr, JNI_ABORT);
    (*env)->ReleasePrimitiveArrayCritical(env, syms, (void *)symsPtr, JNI_ABORT);
    (*env)->ReleasePrimitiveArrayCritical(env, dst, dstPtr, 0);
}
