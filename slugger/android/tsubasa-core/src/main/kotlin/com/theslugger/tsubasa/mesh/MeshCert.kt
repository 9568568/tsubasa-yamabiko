// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh

import com.theslugger.tsubasa.crypto.Ed25519
import java.io.ByteArrayOutputStream

/**
 * Node permission bitmask (`uint16`), exact parity with Go `mesh.Rights` (`cert.go`).
 */
object MeshRights {
    const val RELAY: Int = 1 shl 0    // 0x0001
    const val EXIT: Int = 1 shl 1     // 0x0002
    const val OPEN: Int = 1 shl 2     // 0x0004
    const val LEAVE: Int = 1 shl 3    // 0x0008
    const val MANAGE: Int = 1 shl 4   // 0x0010
    const val ADMIT: Int = 1 shl 5    // 0x0020
    const val INVITED: Int = 1 shl 14 // 0x4000
    const val REVOKED: Int = 1 shl 15 // 0x8000

    const val OWN: Int = OPEN or LEAVE or MANAGE or ADMIT // 0x003C
    const val SERVES: Int = RELAY or EXIT or LEAVE        // 0x000B
    const val ALL: Int = 0xFFFF

    private val RIGHT_NAMES = listOf(
        RELAY to "relay",
        EXIT to "exit",
        OPEN to "open",
        LEAVE to "leave",
        MANAGE to "manage",
        ADMIT to "admit",
        OWN to "own",
        SERVES to "server"
    )

    fun format(rights: Int): String {
        if ((rights and REVOKED) != 0) return "out"
        val parts = ArrayList<String>(6)
        for (i in 0 until 6) {
            val (bit, name) = RIGHT_NAMES[i]
            if ((rights and bit) != 0) parts.add(name)
        }
        return parts.joinToString(",")
    }

    fun parse(raw: String): Int {
        var r = 0
        for (tok in raw.split(',', ' ')) {
            val t = tok.trim()
            if (t.isEmpty()) continue
            val pair = RIGHT_NAMES.firstOrNull { it.second == t }
                ?: throw IllegalArgumentException("mesh: \"$t\" is no right of a machine's")
            r = r or pair.first
        }
        return r
    }
}

/**
 * Scoped guest grant (`mesh.Grant`): one target on one node.
 */
data class MeshGrant(val of: MeshID, val what: String)

/**
 * Signed node certificate (`kindCert = 0x01`), exact wire parity with Go `mesh.Cert` (`cert.go`).
 */
data class MeshCert(
    val rank: Long = 0L,   // uint32
    val serial: Long = 0L, // uint32
    val can: Int = 0,      // uint16
    val key: MeshPublic = MeshPublic.EMPTY,
    val by: MeshID = MeshID.ZERO,
    val name: String = "",
    val behind: List<MeshPrefix> = emptyList(),
    val at: List<MeshAddrPort> = emptyList(),
    val only: List<MeshGrant> = emptyList()
) {
    val isGuest: Boolean
        get() = (can and MeshRights.INVITED.inv()) == 0 && only.isNotEmpty()

    /** Expiration timestamp (epoch millis) for an invitation cert: `serial + 24h`. */
    fun untilMs(): Long = (serial * 1000L) + INVITED_FOR_MS

    fun sign(net: MeshNetwork, ed25519Key: ByteArray): ByteArray {
        if (!goodName(name)) {
            throw IllegalArgumentException("mesh: \"$name\" is no name for a machine: a to z, 0 to 9 and -, 63 at most")
        }
        if (behind.size > MAX_BEHIND || at.size > MAX_PLACES || only.size > MAX_GRANTS) {
            throw IllegalArgumentException(
                "mesh: more than $MAX_BEHIND networks behind a node, $MAX_PLACES addresses outside, or $MAX_GRANTS things it may have"
            )
        }
        val out = ByteArrayOutputStream(256)
        out.write(KIND_CERT)
        writeBE32(out, rank)
        writeBE32(out, serial)
        writeBE16(out, can)
        out.write(key.sign)
        out.write(key.agree)
        out.write(by.bytes)
        val nameBytes = name.toByteArray(Charsets.UTF_8)
        out.write(nameBytes.size)
        out.write(nameBytes)
        out.write(behind.size)
        for (p in behind) {
            if (!goodBehind(p)) {
                throw IllegalArgumentException("mesh: $p is no network to have behind a node")
            }
            writeAddr(out, p.addr)
            out.write(p.bits)
        }
        out.write(at.size)
        for (a in at) {
            writeAddr(out, a.addr)
            writeBE16(out, a.port)
        }
        out.write(only.size)
        for (g in only) {
            val wb = g.what.toByteArray(Charsets.UTF_8)
            if (wb.size > MAX_WHAT) {
                throw IllegalArgumentException("mesh: \"${g.what}\" is too long")
            }
            out.write(g.of.bytes)
            out.write(wb.size)
            out.write(wb)
        }
        val body = out.toByteArray()
        val sig = Ed25519.sign(ed25519Key, net.over(CERT_LABEL, body))
        val full = ByteArray(body.size + sig.size)
        System.arraycopy(body, 0, full, 0, body.size)
        System.arraycopy(sig, 0, full, body.size, sig.size)
        return full
    }

    companion object {
        const val KIND_CERT = 1
        const val KIND_RECORD = 2
        const val KIND_LIST = 3

        const val CERT_LABEL = "tsubasa node certificate 1|"
        const val RECORD_LABEL = "tsubasa node record 1|"
        const val ANYWHERE = "*"

        const val MAX_BEHIND = 8
        const val MAX_PLACES = 8
        const val MAX_GRANTS = 16
        const val MAX_WHAT = 64
        const val INVITED_FOR_MS = 24L * 3600L * 1000L

        fun goodName(s: String): Boolean {
            if (s.isEmpty() || s.length > 63) return false
            if (s[0] == '-' || s[s.lastIndex] == '-') return false
            for (c in s) {
                val ok = (c in 'a'..'z') || (c in '0'..'9') || c == '-'
                if (!ok) return false
            }
            return true
        }

        fun sanitizeName(raw: String): String {
            val base = raw.substringBefore('.').lowercase()
            val mapped = buildString(base.length) {
                for (c in base) {
                    append(if ((c in 'a'..'z') || (c in '0'..'9')) c else '-')
                }
            }.take(63).trim('-')
            return mapped.ifEmpty { "machine" }
        }

        fun goodBehind(p: MeshPrefix): Boolean {
            val a = p.addr
            return p.isValid && p == p.masked() && p.bits >= 8 &&
                !a.isLoopback && !a.isMulticast && !a.isLinkLocalUnicast
        }

        /** Validates a guest grant target matching Go `mesh/guest.go:goodWhat`. */
        fun goodWhat(s: String): Boolean {
            if (s == ANYWHERE) return true
            val host: String
            val portStr: String
            val hasBracket = s.contains('[')
            if (hasBracket) {
                val lastColon = s.lastIndexOf(':')
                if (lastColon < 0) return false
                host = s.substring(0, lastColon).removePrefix("udp:")
                portStr = s.substring(lastColon + 1)
            } else {
                val trimmed = s.removePrefix("udp:")
                val colon = trimmed.indexOf(':')
                if (colon < 0) return false
                host = trimmed.substring(0, colon)
                portStr = trimmed.substring(colon + 1)
            }
            val n = portStr.toIntOrNull() ?: return false
            if (n !in 1..65535 || n.toString() != portStr) return false
            if (host.isNotEmpty()) {
                val ap = MeshAddrPort.parse("$host:$portStr") ?: return false
                if (ap.toString() != "$host:$portStr") return false
            }
            return true
        }

        fun parse(raw: ByteArray): MeshCert {
            if (raw.size < 1 + Ed25519.SIGNATURE_SIZE || (raw[0].toInt() and 0xFF) != KIND_CERT) {
                throw IllegalArgumentException("mesh: cut short")
            }
            val r = WireReader(raw, 1, raw.size - Ed25519.SIGNATURE_SIZE)
            val rank = r.u32()
            val serial = r.u32()
            val can = r.u16()
            val sign = r.take(32)
            val agree = r.take(32)
            val by = MeshID(r.take(8))
            val name = String(r.take(r.u8()), Charsets.UTF_8)
            val behindCount = r.count(MAX_BEHIND)
            val behind = ArrayList<MeshPrefix>(behindCount)
            repeat(behindCount) {
                val a = r.addr()
                val bits = r.u8()
                behind.add(MeshPrefix(a, bits))
            }
            val atCount = r.count(MAX_PLACES)
            val at = ArrayList<MeshAddrPort>(atCount)
            repeat(atCount) {
                val a = r.addr()
                val port = r.u16()
                at.add(MeshAddrPort(a, port))
            }
            val onlyCount = r.count(MAX_GRANTS)
            val only = ArrayList<MeshGrant>(onlyCount)
            repeat(onlyCount) {
                val of = MeshID(r.take(8))
                val what = String(r.take(r.u8()), Charsets.UTF_8)
                only.add(MeshGrant(of, what))
            }
            if (r.bad || !goodName(name) || behind.any { !goodBehind(it) }) {
                throw IllegalArgumentException("mesh: cut short")
            }
            return MeshCert(
                rank = rank,
                serial = serial,
                can = can,
                key = MeshPublic(sign, agree),
                by = by,
                name = name,
                behind = behind,
                at = at,
                only = only
            )
        }
    }
}

// ---- Shared Binary Codec Helpers ----

internal fun writeBE16(out: ByteArrayOutputStream, v: Int) {
    out.write((v ushr 8) and 0xFF)
    out.write(v and 0xFF)
}

internal fun writeBE32(out: ByteArrayOutputStream, v: Long) {
    out.write(((v ushr 24) and 0xFF).toInt())
    out.write(((v ushr 16) and 0xFF).toInt())
    out.write(((v ushr 8) and 0xFF).toInt())
    out.write((v and 0xFF).toInt())
}

internal fun writeBE64(out: ByteArrayOutputStream, v: Long) {
    for (shift in 56 downTo 0 step 8) {
        out.write(((v ushr shift) and 0xFF).toInt())
    }
}

internal fun writeAddr(out: ByteArrayOutputStream, a: MeshAddr) {
    out.write(a.bytes.size)
    out.write(a.bytes)
}

internal fun writePlaces(out: ByteArrayOutputStream, places: List<MeshPlace>) {
    val n = minOf(places.size, MeshCert.MAX_PLACES)
    out.write(n)
    for (i in 0 until n) {
        val p = places[i]
        writeAddr(out, p.addr.addr)
        writeBE16(out, p.addr.port)
        val flags = (if (p.seen) 1 else 0) or (if (p.near) 2 else 0) or (if (p.moves) 4 else 0)
        out.write(flags)
    }
}

internal class WireReader(
    private val buf: ByteArray,
    private var pos: Int = 0,
    private val end: Int = buf.size
) {
    var bad: Boolean = false
        private set

    val remaining: Int get() = maxOf(0, end - pos)

    fun peekByte(): Int = if (pos < end) (buf[pos].toInt() and 0xFF) else -1

    fun take(n: Int): ByteArray {
        if (n < 0 || pos + n > end) {
            bad = true
            pos = end
            return ByteArray(maxOf(0, n))
        }
        val out = buf.copyOfRange(pos, pos + n)
        pos += n
        return out
    }

    fun u8(): Int = take(1)[0].toInt() and 0xFF

    fun u16(): Int {
        val b = take(2)
        return ((b[0].toInt() and 0xFF) shl 8) or (b[1].toInt() and 0xFF)
    }

    fun u32(): Long {
        val b = take(4)
        return ((b[0].toLong() and 0xFFL) shl 24) or
            ((b[1].toLong() and 0xFFL) shl 16) or
            ((b[2].toLong() and 0xFFL) shl 8) or
            (b[3].toLong() and 0xFFL)
    }

    fun count(most: Int): Int {
        val n = u8()
        if (n > most) {
            bad = true
            return 0
        }
        return n
    }

    fun addr(): MeshAddr {
        val n = u8()
        if (n != 4 && n != 16) {
            bad = true
            return MeshAddr.fromBytes(ByteArray(4))!!
        }
        val raw = take(n)
        return MeshAddr.fromBytes(raw) ?: run {
            bad = true
            MeshAddr.fromBytes(ByteArray(4))!!
        }
    }

    fun places(): List<MeshPlace> {
        val n = count(MeshCert.MAX_PLACES)
        val out = ArrayList<MeshPlace>(n)
        repeat(n) {
            val a = addr()
            val port = u16()
            val how = u8()
            // v314.03 security hardening (`mesh/whereabouts.go`): drop unroutable/port-0 places.
            if (port != 0 && (a.isGlobalUnicast || a.isLoopback)) {
                out.add(
                    MeshPlace(
                        MeshAddrPort(a, port),
                        seen = (how and 1) != 0,
                        near = (how and 2) != 0,
                        moves = (how and 4) != 0
                    )
                )
            }
        }
        return out
    }
}
