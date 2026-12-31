// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.dht

import com.theslugger.tsubasa.mesh.MeshAddr
import com.theslugger.tsubasa.mesh.MeshAddrPort
import com.theslugger.tsubasa.mesh.MeshPrefix
import java.io.ByteArrayOutputStream

/**
 * Minimal strict bencode codec + public IPv4 filter matching Go `internal/dht/bencode.go`.
 */
object Bencode {
    private val NON_PUBLIC_V4 = listOf(
        MeshPrefix.parse("0.0.0.0/8")!!,
        MeshPrefix.parse("100.64.0.0/10")!!,
        MeshPrefix.parse("198.18.0.0/15")!!,
        MeshPrefix.parse("240.0.0.0/4")!!
    )

    /** Splits [b] starting at [off] after one complete bencode value, returning `(one, nextOffset)` or `null`. */
    fun cut(b: ByteArray, off: Int = 0): Pair<ByteArray, Int>? {
        var i = off
        var deep = 0
        while (i < b.size) {
            when (b[i].toInt() and 0xFF) {
                'd'.code, 'l'.code -> {
                    deep += 1
                    i += 1
                }
                'e'.code -> {
                    deep -= 1
                    if (deep < 0) return null
                    i += 1
                }
                'i'.code -> {
                    var eIdx = -1
                    for (k in i + 1 until b.size) {
                        if (b[k] == 'e'.code.toByte()) {
                            eIdx = k
                            break
                        }
                    }
                    if (eIdx < 0) return null
                    i = eIdx + 1
                }
                else -> {
                    val h = head(b, i) ?: return null
                    i = h.second
                }
            }
            if (deep == 0) {
                return b.copyOfRange(off, i) to i
            }
        }
        return null
    }

    /** Parses a leading byte-string `<len>:<bytes>` at [off], returning `(bytes, nextOffset)` or `null`. */
    fun head(b: ByteArray, off: Int = 0): Pair<ByteArray, Int>? {
        val limit = minOf(b.size, off + 6)
        var colon = -1
        for (i in off until limit) {
            if (b[i] == ':'.code.toByte()) {
                colon = i
                break
            }
        }
        if (colon <= off) return null
        val lenStr = String(b, off, colon - off, Charsets.US_ASCII)
        val size = lenStr.toIntOrNull() ?: return null
        if (size < 0 || size > 65535) return null
        val end = colon + 1 + size
        if (end > b.size) return null
        return b.copyOfRange(colon + 1, end) to end
    }

    /** Parses [b] as an exact single bencode byte-string. */
    fun text(b: ByteArray?): ByteArray? {
        if (b == null || b.isEmpty()) return null
        val (s, next) = head(b, 0) ?: return null
        return if (next == b.size) s else null
    }

    /** Parses [b] as an exact bencode integer `i<n>e`. */
    fun number(b: ByteArray?): Long? {
        if (b == null || b.size < 3 || b[0] != 'i'.code.toByte() || b[b.lastIndex] != 'e'.code.toByte()) {
            return null
        }
        return String(b, 1, b.size - 2, Charsets.US_ASCII).toLongOrNull()
    }

    /** Parses a bencode dictionary `d...e`, keeping each entry value in raw bencoded form. */
    fun dict(b: ByteArray?): Map<String, ByteArray>? {
        if (b == null || b.isEmpty() || b[0] != 'd'.code.toByte()) return null
        val out = LinkedHashMap<String, ByteArray>()
        var pos = 1
        while (pos < b.size && b[pos] != 'e'.code.toByte()) {
            val (nameRaw, afterName) = head(b, pos) ?: return null
            val (valRaw, afterVal) = cut(b, afterName) ?: return null
            out[String(nameRaw, Charsets.UTF_8)] = valRaw
            pos = afterVal
        }
        if (pos >= b.size || b[pos] != 'e'.code.toByte()) return null
        return out
    }

    fun encodeBytes(raw: ByteArray): ByteArray {
        val prefix = "${raw.size}:".toByteArray(Charsets.US_ASCII)
        val out = ByteArray(prefix.size + raw.size)
        System.arraycopy(prefix, 0, out, 0, prefix.size)
        System.arraycopy(raw, 0, out, prefix.size, raw.size)
        return out
    }

    fun writeBytes(out: ByteArrayOutputStream, raw: ByteArray) {
        out.write("${raw.size}:".toByteArray(Charsets.US_ASCII))
        out.write(raw)
    }

    fun writeAscii(out: ByteArrayOutputStream, s: String) {
        out.write(s.toByteArray(Charsets.US_ASCII))
    }

    /** Decodes compact 6-byte BEP 5 IPv4:port. */
    fun decodeCompactAddr(b: ByteArray, off: Int = 0): MeshAddrPort {
        val ip = MeshAddr.fromBytes(b.copyOfRange(off, off + 4))!!
        val port = ((b[off + 4].toInt() and 0xFF) shl 8) or (b[off + 5].toInt() and 0xFF)
        return MeshAddrPort(ip, port)
    }

    /** Filters out RFC1918/CGNAT/reserved/non-IPv4/port-0 addresses (`internal/dht/bencode.go:public`). */
    fun isPublicIpv4(a: MeshAddrPort): Boolean {
        val ip = a.addr
        if (!ip.is4 || a.port == 0 || !ip.isGlobalUnicast || ip.isPrivate) return false
        return NON_PUBLIC_V4.none { it.contains(ip) }
    }
}
