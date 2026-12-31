// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh

import com.theslugger.tsubasa.crypto.Ed25519
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import java.io.ByteArrayOutputStream
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Decrypted BitTorrent DHT rendezvous entry (`mesh.Whereabouts`).
 */
data class MeshWhereabouts(
    val at: List<MeshPlace>,
    val whenMs: Long
)

/**
 * Daily rotating pairwise Ed25519 + AES-256-GCM DHT slot derivation matching Go `mesh/whereabouts.go`.
 */
object MeshWhereaboutsCodec {
    private const val DAY_MS = 24L * 3600L * 1000L
    private const val OVERLAP_MS = 2L * 3600L * 1000L
    private const val NONCE_SIZE = 12

    fun dayOf(nowMs: Long): Long = Math.floorDiv(nowMs, DAY_MS)

    /** Returns `[today]` or `[today, today - 1]` during the first 2 hours of a UTC day. */
    fun daysOf(nowMs: Long): List<Long> {
        val today = dayOf(nowMs)
        return if (dayOf(nowMs - OVERLAP_MS) != today) listOf(today, today - 1L) else listOf(today)
    }

    /**
     * Derives `(ed25519Seed[32], aes256GcmKey[32])` for peer pair on UTC [day]:
     * `HKDF-SHA256(ikm = shared, salt = senderId[8], info = "tsubasa node whereabouts 1|<day>", len = 64)`.
     */
    fun spot(shared: ByteArray, of: MeshID, day: Long): Pair<ByteArray, ByteArray> {
        val prk = TsubasaCrypto.hkdfExtractSHA256(shared, of.bytes)
        val info = "tsubasa node whereabouts 1|$day".toByteArray(Charsets.UTF_8)
        val material = TsubasaCrypto.hkdfExpandSHA256(prk, info, 64)
        prk.fill(0)
        val edSeed = material.copyOfRange(0, 32)
        val aesKey = material.copyOfRange(32, 64)
        material.fill(0)
        return edSeed to aesKey
    }

    /**
     * Seals this node's [at] places for [to] on UTC day of [nowMs].
     * Returns `(ed25519PrivateKey64, sealedWord)` or `null` if no pairwise key exists.
     */
    fun leave(map: MeshMap, to: MeshID, at: List<MeshPlace>, nowMs: Long = System.currentTimeMillis()): Pair<ByteArray, ByteArray>? {
        val shared = map.shared(to) ?: return null
        val (edSeed, aesKey) = spot(shared, map.asId(), dayOf(nowMs))
        val plain = ByteArrayOutputStream(8 + 1 + at.size * 20)
        writeBE64(plain, nowMs)
        writePlaces(plain, at)
        val nonce = TsubasaCrypto.randomBytes(NONCE_SIZE)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, nonce))
        val sealed = cipher.doFinal(plain.toByteArray())
        aesKey.fill(0)
        val word = ByteArray(NONCE_SIZE + sealed.size)
        System.arraycopy(nonce, 0, word, 0, NONCE_SIZE)
        System.arraycopy(sealed, 0, word, NONCE_SIZE, sealed.size)
        val priv64 = Ed25519.privateKeyFromSeed(edSeed)
        edSeed.fill(0)
        return priv64 to word
    }

    /** Returns the 32-byte Ed25519 DHT public key(s) where [of]'s whereabouts may reside now. */
    fun spots(map: MeshMap, of: MeshID, nowMs: Long = System.currentTimeMillis()): List<ByteArray> {
        val shared = map.shared(of) ?: return emptyList()
        return daysOf(nowMs).map { day ->
            val (edSeed, aesKey) = spot(shared, of, day)
            aesKey.fill(0)
            Ed25519.publicKeyFromSeed(edSeed).also { edSeed.fill(0) }
        }
    }

    /** Decrypts and parses a sealed [word] retrieved from one of [of]'s DHT spots. */
    fun found(map: MeshMap, of: MeshID, word: ByteArray, nowMs: Long = System.currentTimeMillis()): MeshWhereabouts? {
        val shared = map.shared(of) ?: return null
        if (word.size < NONCE_SIZE + 16) return null
        val nonce = word.copyOfRange(0, NONCE_SIZE)
        for (day in daysOf(nowMs)) {
            val (edSeed, aesKey) = spot(shared, of, day)
            edSeed.fill(0)
            val plain = try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, nonce))
                cipher.doFinal(word, NONCE_SIZE, word.size - NONCE_SIZE)
            } catch (_: Exception) {
                null
            } finally {
                aesKey.fill(0)
            }
            if (plain == null || plain.size < 9) continue
            val r = WireReader(plain)
            val hi = r.u32()
            val lo = r.u32()
            val whenMs = (hi shl 32) or lo
            val places = r.places()
            if (!r.bad) return MeshWhereabouts(places, whenMs)
        }
        return null
    }
}
