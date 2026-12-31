// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.crypto

import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Clean-room pure-Kotlin RFC 8032 Ed25519 implementation compatible with Android API 26+
 * and JVM 17+ with zero JCA API-33+ dependency, matching Go `crypto/ed25519` bit-for-bit.
 *
 * Uses constant-time 16-limb GF(2^255 - 19) field arithmetic and extended twisted Edwards
 * coordinates `(X, Y, Z, T)` for signing and key derivation, with strict canonical checks
 * on public keys, `R` encodings, and `S < L` during verification.
 */
object Ed25519 {
    const val SEED_SIZE = 32
    const val PUBLIC_KEY_SIZE = 32
    const val PRIVATE_KEY_SIZE = 64
    const val SIGNATURE_SIZE = 64

    private val rng = SecureRandom()

    // Field prime p = 2^255 - 19
    private val P_BIG: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))

    // Subgroup order L = 2^252 + 27742317777372353535851937790883648493
    private val L_BIG: BigInteger = BigInteger.ONE.shiftLeft(252)
        .add(BigInteger("27742317777372353535851937790883648493"))

    // Curve constant d = -121665 / 121666 mod p
    private val D_FE: LongArray = feFromBig(
        BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P_BIG)).mod(P_BIG)
    )
    private val D2_FE: LongArray = feFromBig(
        BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P_BIG))
            .multiply(BigInteger.TWO).mod(P_BIG)
    )
    // sqrt(-1) = 2^((p - 1) / 4) mod p
    private val SQRT_M1_FE: LongArray = feFromBig(
        BigInteger.TWO.modPow(P_BIG.subtract(BigInteger.ONE).shiftRight(2), P_BIG)
    )

    // Standard RFC 8032 base point B = (Bx, By, 1, Bx*By)
    private val BASE_POINT: ExtPoint = run {
        val by = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P_BIG)).mod(P_BIG)
        val bx = BigInteger("15112221349535400772501151409588531511454012693041857206046113283949847762202")
        val xFe = feFromBig(bx)
        val yFe = feFromBig(by)
        val zFe = feOne()
        val tFe = LongArray(16).also { feMul(it, xFe, yFe) }
        ExtPoint(xFe, yFe, zFe, tFe)
    }

    data class KeyPair(val seed: ByteArray, val publicKey: ByteArray) {
        /** 64-byte Go-compatible private key (`seed || publicKey`). */
        fun privateKey(): ByteArray = ByteArray(PRIVATE_KEY_SIZE).also {
            System.arraycopy(seed, 0, it, 0, SEED_SIZE)
            System.arraycopy(publicKey, 0, it, SEED_SIZE, PUBLIC_KEY_SIZE)
        }
    }

    /** Generates a fresh 32-byte random Ed25519 seed. */
    fun generateSeed(): ByteArray = ByteArray(SEED_SIZE).also { rng.nextBytes(it) }

    /** Generates a fresh Ed25519 key pair. */
    fun generateKeyPair(): KeyPair {
        val seed = generateSeed()
        return KeyPair(seed, publicKeyFromSeed(seed))
    }

    /** Derives the 32-byte Ed25519 public key from a 32-byte seed (RFC 8032 §5.1.5). */
    fun publicKeyFromSeed(seed: ByteArray): ByteArray {
        require(seed.size == SEED_SIZE) { "ed25519: seed must be 32 bytes" }
        val h = sha512(seed)
        val a = clampScalar(h)
        val pubPoint = scalarMultBase(a)
        h.fill(0)
        a.fill(0)
        return encodePoint(pubPoint)
    }

    /** Derives the 64-byte Go-compatible private key (`seed || publicKey`) from a 32-byte seed. */
    fun privateKeyFromSeed(seed: ByteArray): ByteArray {
        val pub = publicKeyFromSeed(seed)
        val out = ByteArray(PRIVATE_KEY_SIZE)
        System.arraycopy(seed, 0, out, 0, SEED_SIZE)
        System.arraycopy(pub, 0, out, SEED_SIZE, PUBLIC_KEY_SIZE)
        return out
    }

    /**
     * Produces a deterministic 64-byte Ed25519 signature over [message] using a 32-byte seed
     * or a 64-byte Go-style private key (`seed || publicKey`) per RFC 8032 §5.1.6.
     */
    fun sign(seedOrPrivateKey: ByteArray, message: ByteArray): ByteArray {
        require(seedOrPrivateKey.size == SEED_SIZE || seedOrPrivateKey.size == PRIVATE_KEY_SIZE) {
            "ed25519: key must be 32-byte seed or 64-byte private key"
        }
        val seed = if (seedOrPrivateKey.size == SEED_SIZE) {
            seedOrPrivateKey
        } else {
            seedOrPrivateKey.copyOf(SEED_SIZE)
        }
        val h = sha512(seed)
        val aBytes = clampScalar(h)
        val prefix = h.copyOfRange(32, 64)
        val pubKey = if (seedOrPrivateKey.size == PRIVATE_KEY_SIZE) {
            seedOrPrivateKey.copyOfRange(32, 64)
        } else {
            encodePoint(scalarMultBase(aBytes))
        }

        val rHash = sha512(prefix, message)
        val rScalar = reduceScalar64(rHash)
        val rEnc = encodePoint(scalarMultBase(rScalar))

        val kHash = sha512(rEnc, pubKey, message)
        val kScalar = reduceScalar64(kHash)

        val sBytes = scalarMulAdd(kScalar, aBytes, rScalar)

        h.fill(0)
        aBytes.fill(0)
        prefix.fill(0)
        rHash.fill(0)
        rScalar.fill(0)
        kHash.fill(0)
        kScalar.fill(0)

        val sig = ByteArray(SIGNATURE_SIZE)
        System.arraycopy(rEnc, 0, sig, 0, 32)
        System.arraycopy(sBytes, 0, sig, 32, 32)
        return sig
    }

    /**
     * Verifies a 64-byte Ed25519 signature over [message] under a 32-byte [publicKey]
     * per RFC 8032 §5.1.7 and Go `crypto/ed25519` (strict canonical `S < L`, valid `A` and `R`).
     */
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != PUBLIC_KEY_SIZE || signature.size != SIGNATURE_SIZE) {
            return false
        }
        // RFC 8032 §5.1.7: S must be strictly less than L (rejects high bits and non-canonical S)
        if ((signature[63].toInt() and 0xE0) != 0) return false
        val sBytes = signature.copyOfRange(32, 64)
        if (!isCanonicalScalar(sBytes)) return false

        val aPoint = decodePoint(publicKey) ?: return false
        val rBytes = signature.copyOfRange(0, 32)
        // Strict canonical check on R as well
        if (decodePoint(rBytes) == null) return false

        val kHash = sha512(rBytes, publicKey, message)
        val kScalar = reduceScalar64(kHash)

        // Compute R' = [S]B + [k](-A) and check R'.encode() == R_bytes
        val negA = ExtPoint(
            x = LongArray(16).also { feNeg(it, aPoint.x) },
            y = aPoint.y.copyOf(),
            z = aPoint.z.copyOf(),
            t = LongArray(16).also { feNeg(it, aPoint.t) }
        )
        val sB = scalarMultBase(sBytes)
        val kNegA = scalarMult(kScalar, negA)
        val rPrime = pointAdd(sB, kNegA)
        val rPrimeEnc = encodePoint(rPrime)

        return ctEquals(rPrimeEnc, rBytes)
    }

    // ---- Extended Twisted Edwards Point Arithmetic ----

    private class ExtPoint(
        val x: LongArray,
        val y: LongArray,
        val z: LongArray,
        val t: LongArray
    ) {
        fun copy(): ExtPoint = ExtPoint(x.copyOf(), y.copyOf(), z.copyOf(), t.copyOf())
    }

    private fun identityPoint(): ExtPoint = ExtPoint(
        x = LongArray(16),
        y = feOne(),
        z = feOne(),
        t = LongArray(16)
    )

    private fun pointAdd(p: ExtPoint, q: ExtPoint): ExtPoint {
        val ymx1 = LongArray(16); val ypx1 = LongArray(16)
        val ymx2 = LongArray(16); val ypx2 = LongArray(16)
        val a = LongArray(16); val b = LongArray(16)
        val c = LongArray(16); val d = LongArray(16)
        val e = LongArray(16); val f = LongArray(16)
        val g = LongArray(16); val h = LongArray(16)
        val tmp = LongArray(16)

        feSub(ymx1, p.y, p.x)
        feAdd(ypx1, p.y, p.x)
        feSub(ymx2, q.y, q.x)
        feAdd(ypx2, q.y, q.x)

        feMul(a, ymx1, ymx2)
        feMul(b, ypx1, ypx2)
        feMul(tmp, p.t, D2_FE)
        feMul(c, tmp, q.t)
        feMul(tmp, p.z, q.z)
        feAdd(d, tmp, tmp)

        feSub(e, b, a)
        feSub(f, d, c)
        feAdd(g, d, c)
        feAdd(h, b, a)

        val x3 = LongArray(16); val y3 = LongArray(16)
        val z3 = LongArray(16); val t3 = LongArray(16)
        feMul(x3, e, f)
        feMul(y3, g, h)
        feMul(t3, e, h)
        feMul(z3, f, g)
        return ExtPoint(x3, y3, z3, t3)
    }

    private fun pointDouble(p: ExtPoint): ExtPoint {
        val a = LongArray(16); val b = LongArray(16)
        val c = LongArray(16); val h = LongArray(16)
        val e = LongArray(16); val g = LongArray(16)
        val f = LongArray(16); val tmp = LongArray(16)

        feSq(a, p.x)
        feSq(b, p.y)
        feSq(tmp, p.z)
        feAdd(c, tmp, tmp)
        feAdd(h, a, b)

        feAdd(tmp, p.x, p.y)
        feSq(e, tmp)
        feSub(e, h, e)
        feSub(g, a, b)
        feAdd(f, c, g)

        val x3 = LongArray(16); val y3 = LongArray(16)
        val z3 = LongArray(16); val t3 = LongArray(16)
        feMul(x3, e, f)
        feMul(y3, g, h)
        feMul(t3, e, h)
        feMul(z3, f, g)
        return ExtPoint(x3, y3, z3, t3)
    }

    private fun cswapPoint(p: ExtPoint, q: ExtPoint, swap: Int) {
        feCswap(p.x, q.x, swap)
        feCswap(p.y, q.y, swap)
        feCswap(p.z, q.z, swap)
        feCswap(p.t, q.t, swap)
    }

    /** Constant-time Montgomery-style double-and-add scalar multiplication `[scalar]point`. */
    private fun scalarMult(scalar: ByteArray, point: ExtPoint): ExtPoint {
        var r0 = identityPoint()
        var r1 = point.copy()
        for (i in 255 downTo 0) {
            val bit = (scalar[i ushr 3].toInt() ushr (i and 7)) and 1
            cswapPoint(r0, r1, bit)
            val sum = pointAdd(r0, r1)
            val dbl = pointDouble(r0)
            r0 = dbl
            r1 = sum
            cswapPoint(r0, r1, bit)
        }
        return r0
    }

    private fun scalarMultBase(scalar: ByteArray): ExtPoint = scalarMult(scalar, BASE_POINT)

    private fun encodePoint(p: ExtPoint): ByteArray {
        val invZ = LongArray(16)
        feInv(invZ, p.z)
        val x = LongArray(16)
        val y = LongArray(16)
        feMul(x, p.x, invZ)
        feMul(y, p.y, invZ)
        val xBytes = ByteArray(32)
        val yBytes = ByteArray(32)
        fePack(xBytes, x)
        fePack(yBytes, y)
        yBytes[31] = ((yBytes[31].toInt() and 0x7F) or ((xBytes[0].toInt() and 1) shl 7)).toByte()
        return yBytes
    }

    private fun decodePoint(enc: ByteArray): ExtPoint? {
        if (enc.size != 32) return null
        val sign = (enc[31].toInt() ushr 7) and 1
        val yBytes = enc.copyOf()
        yBytes[31] = (yBytes[31].toInt() and 0x7F).toByte()
        // Reject non-canonical y >= p = 2^255 - 19
        val yBig = fromLittleEndianUnsigned(yBytes)
        if (yBig >= P_BIG) return null

        val y = LongArray(16)
        feUnpack(y, yBytes)

        val y2 = LongArray(16)
        feSq(y2, y)
        val one = feOne()
        val u = LongArray(16)
        feSub(u, y2, one) // u = y^2 - 1
        val v = LongArray(16)
        feMul(v, D_FE, y2)
        feAdd(v, v, one) // v = d*y^2 + 1

        // x = u * v^3 * (u * v^7)^((p - 5) / 8)
        val v2 = LongArray(16); feSq(v2, v)
        val v3 = LongArray(16); feMul(v3, v2, v)
        val v4 = LongArray(16); feSq(v4, v2)
        val v7 = LongArray(16); feMul(v7, v4, v3)
        val uv7 = LongArray(16); feMul(uv7, u, v7)
        val pow = LongArray(16)
        fePow2523(pow, uv7)
        val uv3 = LongArray(16); feMul(uv3, u, v3)
        val x = LongArray(16); feMul(x, uv3, pow)

        val vx2 = LongArray(16)
        feSq(vx2, x)
        feMul(vx2, vx2, v)
        val diff = LongArray(16)
        feSub(diff, vx2, u)
        if (!feIsZero(diff)) {
            feAdd(diff, vx2, u)
            if (!feIsZero(diff)) return null
            feMul(x, x, SQRT_M1_FE)
        }

        val xBytes = ByteArray(32)
        fePack(xBytes, x)
        var xZero = true
        for (b in xBytes) {
            if (b != 0.toByte()) {
                xZero = false
                break
            }
        }
        if (xZero && sign == 1) return null
        if ((xBytes[0].toInt() and 1) != sign) {
            feNeg(x, x)
        }
        val t = LongArray(16)
        feMul(t, x, y)
        return ExtPoint(x, y, feOne(), t)
    }

    // ---- Scalar Helpers (mod L) ----

    private fun clampScalar(h: ByteArray): ByteArray {
        val a = h.copyOf(32)
        a[0] = (a[0].toInt() and 248).toByte()
        a[31] = ((a[31].toInt() and 63) or 64).toByte()
        return a
    }

    private fun reduceScalar64(hash64: ByteArray): ByteArray {
        val v = fromLittleEndianUnsigned(hash64).mod(L_BIG)
        return toLittleEndian32(v)
    }

    private fun scalarMulAdd(k: ByteArray, a: ByteArray, r: ByteArray): ByteArray {
        val kb = fromLittleEndianUnsigned(k)
        val ab = fromLittleEndianUnsigned(a)
        val rb = fromLittleEndianUnsigned(r)
        val s = rb.add(kb.multiply(ab)).mod(L_BIG)
        return toLittleEndian32(s)
    }

    private fun isCanonicalScalar(s: ByteArray): Boolean =
        fromLittleEndianUnsigned(s) < L_BIG

    private fun fromLittleEndianUnsigned(le: ByteArray): BigInteger {
        val be = ByteArray(le.size + 1)
        for (i in le.indices) {
            be[le.size - i] = le[i]
        }
        return BigInteger(be)
    }

    private fun toLittleEndian32(v: BigInteger): ByteArray {
        val be = v.toByteArray()
        val out = ByteArray(32)
        var dst = 0
        for (i in be.lastIndex downTo 0) {
            if (dst < 32) {
                out[dst++] = be[i]
            }
        }
        return out
    }

    private fun sha512(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-512")
        for (p in parts) md.update(p)
        return md.digest()
    }

    private fun ctEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or ((a[i].toInt() xor b[i].toInt()) and 0xFF)
        }
        return diff == 0
    }

    // ---- 16-limb GF(2^255 - 19) Constant-Time Field Arithmetic ----

    private fun feOne(): LongArray = LongArray(16).apply { this[0] = 1L }

    private fun feFromBig(v: BigInteger): LongArray {
        val le = toLittleEndian32(v.mod(P_BIG))
        return LongArray(16).also { feUnpack(it, le) }
    }

    private fun feUnpack(o: LongArray, n: ByteArray) {
        for (i in 0 until 16) {
            o[i] = ((n[2 * i].toInt() and 0xFF) or ((n[2 * i + 1].toInt() and 0xFF) shl 8)).toLong()
        }
        o[15] = o[15] and 0x7FFFL
    }

    private fun feCarry(o: LongArray) {
        for (i in 0 until 16) {
            o[i] += 1L shl 16
            val c = o[i] shr 16
            val next = if (i < 15) i + 1 else 0
            o[next] += (c - 1L) * if (i == 15) 38L else 1L
            o[i] -= c shl 16
        }
    }

    private fun feCswap(p: LongArray, q: LongArray, b: Int) {
        val c = -(b.toLong())
        for (i in 0 until 16) {
            val t = c and (p[i] xor q[i])
            p[i] = p[i] xor t
            q[i] = q[i] xor t
        }
    }

    private fun fePack(o: ByteArray, n: LongArray) {
        val m = LongArray(16)
        val t = n.copyOf()
        feCarry(t)
        feCarry(t)
        feCarry(t)
        for (j in 0 until 2) {
            m[0] = t[0] - 0xFFEDL
            for (i in 1 until 15) {
                m[i] = t[i] - 0xFFFFL - ((m[i - 1] shr 16) and 1L)
                m[i - 1] = m[i - 1] and 0xFFFFL
            }
            m[15] = t[15] - 0x7FFFL - ((m[14] shr 16) and 1L)
            val b = ((m[15] shr 16) and 1L).toInt()
            m[14] = m[14] and 0xFFFFL
            feCswap(t, m, 1 - b)
        }
        for (i in 0 until 16) {
            o[2 * i] = (t[i] and 0xFFL).toByte()
            o[2 * i + 1] = ((t[i] ushr 8) and 0xFFL).toByte()
        }
    }

    private fun feIsZero(a: LongArray): Boolean {
        val b = ByteArray(32)
        fePack(b, a)
        var acc = 0
        for (x in b) acc = acc or (x.toInt() and 0xFF)
        return acc == 0
    }

    private fun feAdd(o: LongArray, a: LongArray, b: LongArray) {
        for (i in 0 until 16) o[i] = a[i] + b[i]
    }

    private fun feSub(o: LongArray, a: LongArray, b: LongArray) {
        for (i in 0 until 16) o[i] = a[i] - b[i]
    }

    private fun feNeg(o: LongArray, a: LongArray) {
        for (i in 0 until 16) o[i] = -a[i]
    }

    private fun feMul(o: LongArray, a: LongArray, b: LongArray) {
        val t = LongArray(31)
        for (i in 0 until 16) {
            for (j in 0 until 16) {
                t[i + j] += a[i] * b[j]
            }
        }
        for (i in 0 until 15) {
            t[i] += 38L * t[i + 16]
        }
        for (i in 0 until 16) o[i] = t[i]
        feCarry(o)
        feCarry(o)
    }

    private fun feSq(o: LongArray, a: LongArray) = feMul(o, a, a)

    private fun feInv(o: LongArray, i: LongArray) {
        val c = i.copyOf()
        for (a in 253 downTo 0) {
            feSq(c, c)
            if (a != 2 && a != 4) feMul(c, c, i)
        }
        System.arraycopy(c, 0, o, 0, 16)
    }

    /** Computes `o = i^((p - 5) / 8) = i^(2^252 - 3)` over GF(2^255 - 19). */
    private fun fePow2523(o: LongArray, i: LongArray) {
        val c = i.copyOf()
        for (a in 250 downTo 0) {
            feSq(c, c)
            if (a != 1) feMul(c, c, i)
        }
        System.arraycopy(c, 0, o, 0, 16)
    }
}
