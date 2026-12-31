// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.fec

/**
 * Optional JNI bridge to `libtsubasa_gf.so` (single-source-of-truth `CTsubasaGF/gf256_neon.c`
 * using baseline ARMv8-A NEON `vmull_p8` + `vqtbl1q_u8` + `veorq_u8`).
 *
 * Loads once in `init` and gracefully degrades (`isAvailable = false`) on desktop JVM unit tests
 * or local no-NDK builds without failing class initialization.
 */
object NativeGF256 {
    val isAvailable: Boolean
    val kernelName: String

    init {
        var loaded = false
        var name = "kotlin-unrolled"
        try {
            System.loadLibrary("tsubasa_gf")
            name = nativeKernelName()
            loaded = true
        } catch (_: UnsatisfiedLinkError) {
            loaded = false
        } catch (_: SecurityException) {
            loaded = false
        }
        isAvailable = loaded
        kernelName = name
    }

    @JvmStatic
    external fun nativeKernelName(): String

    @JvmStatic
    external fun nativeAddMul(dst: ByteArray, dstOff: Int, src: ByteArray, srcOff: Int, len: Int, c: Int)

    @JvmStatic
    external fun nativeScale(buf: ByteArray, off: Int, len: Int, c: Int)

    @JvmStatic
    external fun nativeSumFlat(dst: ByteArray, syms: ByteArray, coeffs: ByteArray, k: Int, e: Int)
}
