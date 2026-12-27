// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.crypto

import com.theslugger.tsubasa.fec.FECBlock
import com.theslugger.tsubasa.fec.FECEncoder
import com.theslugger.tsubasa.fec.FECRepair
import kotlin.random.Random

/**
 * 1-RTT post-quantum handshake piece splitting & GF(256) reassembly (`fieldPiece = 0x05`),
 * matching Go `tsubasa/crypto/pieces.go` bit-for-bit.
 *
 * Initiator splits the 1184B ML-KEM-768 encapsulation key into `n in [8, 10]` pieces;
 * responder uses the same `n` for the 1088B ciphertext. Pieces `0..n-1` are raw source
 * slices (`each` bytes); pieces `which >= n` are GF(256) repair symbols (`each + 2` bytes)
 * derived via `repairSeed(0, which - n)` + `genCoeffsMixed`.
 */
object HandshakePieces {
    const val PIECES_LEAST = 8
    const val PIECES_MOST = 10
    const val MAX_PIECES = 2 * PIECES_MOST // 20
    const val ANSWERED_FOR_SECONDS = 30L

    fun drawPieceCount(rng: Random = Random.Default): Int =
        PIECES_LEAST + rng.nextInt(PIECES_MOST - PIECES_LEAST + 1)

    fun eachSize(totalSize: Int, n: Int): Int = (totalSize + n - 1) / n
}

/** Encodes a blob (ML-KEM-768 ek or ct) as sequential source + GF(256) repair pieces. */
class PieceCutter(blob: ByteArray, val n: Int) {
    val each: Int = HandshakePieces.eachSize(blob.size, n)
    private val sources: List<ByteArray>
    private val block: FECBlock
    private var next: Int = 0

    init {
        require(n in 1..HandshakePieces.MAX_PIECES) { "crypto: invalid piece count $n" }
        val padded = ByteArray(n * each)
        System.arraycopy(blob, 0, padded, 0, blob.size)
        val list = ArrayList<ByteArray>(n)
        for (i in 0 until n) {
            list.add(padded.copyOfRange(i * each, (i + 1) * each))
        }
        sources = list
        block = FECBlock(list)
    }

    /** Returns the next `fieldPiece` TLV value (`n u8 | which u8 | piece[...]`). */
    fun nextTLVValue(): ByteArray {
        val which = next and 0xFF
        next += 1
        val payload = if (which < n) {
            sources[which]
        } else {
            block.repair(which - n).coded
        }
        val out = ByteArray(2 + payload.size)
        out[0] = (n and 0xFF).toByte()
        out[1] = (which and 0xFF).toByte()
        System.arraycopy(payload, 0, out, 2, payload.size)
        return out
    }
}

/** Collects up to `n` linearly independent source + GF(256) repair pieces to reconstruct a blob. */
class PieceAssembler(val totalSize: Int, val n: Int) {
    val each: Int = HandshakePieces.eachSize(totalSize, n)
    private val have = arrayOfNulls<ByteArray>(n)
    private val repairs = ArrayList<FECRepair>()
    private val had = LongArray(4) // 256-bit dedup mask for `which`
    private var gotSources = 0
    private var rebuilt: ByteArray? = null

    init {
        require(n in 1..HandshakePieces.MAX_PIECES) { "crypto: invalid piece count $n" }
    }

    enum class AddResult { ACCEPTED, DUPLICATE, INVALID }

    /** Validates and records one piece `(nIn, which, data)`. Each `which` is accepted at most once. */
    fun add(nIn: Int, which: Int, data: ByteArray): AddResult {
        if (nIn != n || which !in 0..255) return AddResult.INVALID
        val word = which ushr 6
        val bit = 1L shl (which and 63)
        if ((had[word] and bit) != 0L) return AddResult.DUPLICATE

        if (which < n) {
            if (data.size != each) return AddResult.INVALID
            had[word] = had[word] or bit
            if (have[which] == null) {
                have[which] = data.copyOf()
                gotSources += 1
            }
            return AddResult.ACCEPTED
        } else {
            if (data.size != each + 2) return AddResult.INVALID
            had[word] = had[word] or bit
            val seed = FECEncoder.repairSeed(0L, which - n)
            repairs.add(FECRepair(seed, data.copyOf()))
            return AddResult.ACCEPTED
        }
    }

    /** Returns the reconstructed `totalSize`-byte blob once `n` independent pieces are held, else `null`. */
    fun whole(): ByteArray? {
        rebuilt?.let { return it }
        if (gotSources == n) {
            val out = assembleFromHave()
            rebuilt = out
            return out
        }
        if (gotSources + repairs.size < n) return null
        val recovered = FECBlock.rebuild(have, repairs, each + 2) ?: return null
        for ((idx, sym) in recovered) {
            if (idx in 0 until n && sym.size == each && have[idx] == null) {
                have[idx] = sym
                gotSources += 1
            }
        }
        if (gotSources < n) return null
        val out = assembleFromHave()
        rebuilt = out
        return out
    }

    /** Clears held piece buffers after assembly (keeping `had` dedup mask intact). */
    fun clearBuffers() {
        have.fill(null)
        repairs.clear()
        gotSources = 0
    }

    private fun assembleFromHave(): ByteArray {
        val full = ByteArray(n * each)
        for (i in 0 until n) {
            val s = have[i] ?: continue
            System.arraycopy(s, 0, full, i * each, each)
        }
        return full.copyOf(totalSize)
    }
}
