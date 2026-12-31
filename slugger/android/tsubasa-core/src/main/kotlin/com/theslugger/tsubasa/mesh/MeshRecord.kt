// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh

import com.theslugger.tsubasa.crypto.Ed25519
import java.io.ByteArrayOutputStream
import kotlin.math.abs
import kotlin.math.floor
import kotlin.math.ln
import kotlin.math.pow

/**
 * Reachable endpoint of a node (`mesh.Place`).
 */
data class MeshPlace(
    val addr: MeshAddrPort,
    val seen: Boolean = false,
    val near: Boolean = false,
    val moves: Boolean = false
)

/**
 * Neighbor link metric (`mesh.Link`), exact coarse quantization parity with Go `record.go`.
 */
data class MeshLink(
    val to: MeshID,
    val rttMicros: Long = 0L,
    val loss: Double = 0.0,
    val rateBytesPerSec: Double = 0.0,
    val via: Boolean = false
) {
    val rttMs: Double get() = rttMicros / 1000.0

    /** Quantizes into wire units: 100us u16, loss/255 u8, 8*log2(kbps) u8. */
    fun coarse(): Triple<Int, Int, Int> {
        val rtt = (rttMicros / 100L).coerceIn(0L, 65535L).toInt()
        val lossB = goRoundNonNeg(255.0 * loss.coerceIn(0.0, 1.0)).coerceIn(0, 255)
        val kbps = rateBytesPerSec * 8.0 / 1000.0
        val rateB = if (kbps > 1.0) {
            goRoundNonNeg(8.0 * (ln(kbps) / LN2)).coerceIn(0, 255)
        } else 0
        return Triple(rtt, lossB, rateB)
    }

    /** Matches Go `Link.moved(was)`: >=5ms & >=10% RTT, >=2% loss, or >1.25x rate. */
    fun moved(was: MeshLink): Boolean {
        val d = abs(rttMicros - was.rttMicros)
        val hi = maxOf(rateBytesPerSec, was.rateBytesPerSec)
        val lo = minOf(rateBytesPerSec, was.rateBytesPerSec)
        return (d >= 5_000L && d * 10L >= was.rttMicros) ||
            abs(loss - was.loss) >= 0.02 ||
            hi > 1.25 * lo
    }

    companion object {
        private val LN2 = ln(2.0)

        private fun goRoundNonNeg(x: Double): Int = floor(x + 0.5).toInt()

        fun fine(to: MeshID, rtt100us: Int, loss255: Int, rateLog: Int, via: Boolean): MeshLink {
            val rate = if (rateLog > 0) 2.0.pow(rateLog.toDouble() / 8.0) * 1000.0 / 8.0 else 0.0
            return MeshLink(
                to = to,
                rttMicros = rtt100us.toLong() * 100L,
                loss = loss255.toDouble() / 255.0,
                rateBytesPerSec = rate,
                via = via
            )
        }
    }
}

/**
 * Self-signed node presence record (`kindRecord = 0x02`), exact wire parity with Go `mesh/record.go`.
 */
data class MeshRecord(
    val node: MeshID = MeshID.ZERO,
    val version: Long = 0L, // uint32
    val at: List<MeshPlace> = emptyList(),
    val links: List<MeshLink> = emptyList(),
    val wants: List<MeshID> = emptyList(),
    val runs: String = ""
) {
    fun sign(net: MeshNetwork, key: MeshKey): ByteArray {
        val out = ByteArrayOutputStream(256)
        out.write(MeshCert.KIND_RECORD)
        out.write(node.bytes)
        writeBE32(out, version)
        writePlaces(out, at)
        val linksN = minOf(links.size, MAX_LINKS)
        out.write(linksN)
        for (i in 0 until linksN) {
            val l = links[i]
            val (rtt, loss, rate) = l.coarse()
            out.write(l.to.bytes)
            writeBE16(out, rtt)
            out.write(loss)
            out.write(rate)
            out.write(if (l.via) 1 else 0)
        }
        val wantsN = minOf(wants.size, MAX_WANTS)
        out.write(wantsN)
        for (i in 0 until wantsN) {
            out.write(wants[i].bytes)
        }
        val runsRaw = runs.toByteArray(Charsets.UTF_8)
        val runsN = minOf(runsRaw.size, MAX_RUNS)
        out.write(runsN)
        if (runsN > 0) out.write(runsRaw, 0, runsN)
        val body = out.toByteArray()
        val sig = Ed25519.sign(key.signPrivate64, net.over(MeshCert.RECORD_LABEL, body))
        val full = ByteArray(body.size + sig.size)
        System.arraycopy(body, 0, full, 0, body.size)
        System.arraycopy(sig, 0, full, body.size, sig.size)
        return full
    }

    /** Returns `(sameTopology, sameFigures)` matching Go `Record.same(was)`. */
    fun same(was: MeshRecord): Pair<Boolean, Boolean> {
        val sameLinksTopo = links.size == was.links.size && links.indices.all { i ->
            links[i].to == was.links[i].to && links[i].via == was.links[i].via
        }
        val topology = at == was.at && wants == was.wants && runs == was.runs && sameLinksTopo
        val figures = topology && links.all { l ->
            val prev = was.links.firstOrNull { it.to == l.to }
            prev != null && !l.moved(prev)
        }
        return topology to figures
    }

    companion object {
        const val MAX_LINKS = 48
        const val MAX_WANTS = 8
        const val MAX_RUNS = 40

        fun parse(raw: ByteArray): MeshRecord {
            if (raw.size < 1 + Ed25519.SIGNATURE_SIZE || (raw[0].toInt() and 0xFF) != MeshCert.KIND_RECORD) {
                throw IllegalArgumentException("mesh: cut short")
            }
            val d = WireReader(raw, 1, raw.size - Ed25519.SIGNATURE_SIZE)
            val node = MeshID(d.take(8))
            val version = d.u32()
            val at = d.places()
            val linksCount = d.count(MAX_LINKS)
            val links = ArrayList<MeshLink>(linksCount)
            repeat(linksCount) {
                val to = MeshID(d.take(8))
                val rtt = d.u16()
                val loss = d.u8()
                val rate = d.u8()
                val flags = d.u8()
                links.add(MeshLink.fine(to, rtt, loss, rate, (flags and 1) != 0))
            }
            val wantsCount = d.count(MAX_WANTS)
            val wants = ArrayList<MeshID>(wantsCount)
            repeat(wantsCount) {
                wants.add(MeshID(d.take(8)))
            }
            val runsLen = d.u8()
            val runs = String(d.take(runsLen), Charsets.UTF_8)
            if (d.bad) {
                throw IllegalArgumentException("mesh: cut short")
            }
            return MeshRecord(node, version, at, links, wants, runs)
        }
    }
}
