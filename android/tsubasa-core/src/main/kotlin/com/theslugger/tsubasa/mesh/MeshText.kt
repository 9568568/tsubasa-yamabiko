// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh

import com.theslugger.tsubasa.crypto.Ed25519
import java.io.ByteArrayOutputStream

/**
 * Exact raw-base64url (`RFC 4648 §5`, unpadded) wire line codecs matching Go `mesh/text.go`.
 */
object MeshText {
    const val NET_LINE = "tsubasa-net:"
    const val OWNER_LINE = "tsubasa-owner:"
    const val INVITE_LINE = "tsubasa-join:"
    const val SHARE_LINE = "tsubasa-share:"
    const val CERT_LINE = "tsubasa-cert:"

    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    private val DECODE_TABLE = IntArray(128) { -1 }.apply {
        for (i in ALPHABET.indices) this[ALPHABET[i].code] = i
    }

    /** Encodes [data] using unpadded base64url (exact parity with Go `base64.RawURLEncoding`). */
    fun encodeBase64Url(data: ByteArray): String {
        if (data.isEmpty()) return ""
        val sb = StringBuilder(((data.size + 2) / 3) * 4)
        var i = 0
        while (i + 3 <= data.size) {
            val n = ((data[i].toInt() and 0xFF) shl 16) or
                ((data[i + 1].toInt() and 0xFF) shl 8) or
                (data[i + 2].toInt() and 0xFF)
            sb.append(ALPHABET[(n ushr 18) and 0x3F])
            sb.append(ALPHABET[(n ushr 12) and 0x3F])
            sb.append(ALPHABET[(n ushr 6) and 0x3F])
            sb.append(ALPHABET[n and 0x3F])
            i += 3
        }
        val rem = data.size - i
        if (rem == 1) {
            val n = (data[i].toInt() and 0xFF) shl 16
            sb.append(ALPHABET[(n ushr 18) and 0x3F])
            sb.append(ALPHABET[(n ushr 12) and 0x3F])
        } else if (rem == 2) {
            val n = ((data[i].toInt() and 0xFF) shl 16) or ((data[i + 1].toInt() and 0xFF) shl 8)
            sb.append(ALPHABET[(n ushr 18) and 0x3F])
            sb.append(ALPHABET[(n ushr 12) and 0x3F])
            sb.append(ALPHABET[(n ushr 6) and 0x3F])
        }
        return sb.toString()
    }

    /** Decodes unpadded base64url; rejects padding (`=`), non-alphabet chars, and truncated 1-char tails. */
    fun decodeBase64Url(s: String): ByteArray {
        val clean = s.trim()
        if (clean.isEmpty()) return ByteArray(0)
        if (clean.length % 4 == 1) {
            throw IllegalArgumentException("mesh: illegal base64url length")
        }
        val out = ByteArrayOutputStream((clean.length * 3) / 4)
        var i = 0
        while (i + 4 <= clean.length) {
            val c0 = decodeChar(clean[i])
            val c1 = decodeChar(clean[i + 1])
            val c2 = decodeChar(clean[i + 2])
            val c3 = decodeChar(clean[i + 3])
            val n = (c0 shl 18) or (c1 shl 12) or (c2 shl 6) or c3
            out.write((n ushr 16) and 0xFF)
            out.write((n ushr 8) and 0xFF)
            out.write(n and 0xFF)
            i += 4
        }
        val rem = clean.length - i
        if (rem == 2) {
            val c0 = decodeChar(clean[i])
            val c1 = decodeChar(clean[i + 1])
            val n = (c0 shl 18) or (c1 shl 12)
            out.write((n ushr 16) and 0xFF)
        } else if (rem == 3) {
            val c0 = decodeChar(clean[i])
            val c1 = decodeChar(clean[i + 1])
            val c2 = decodeChar(clean[i + 2])
            val n = (c0 shl 18) or (c1 shl 12) or (c2 shl 6)
            out.write((n ushr 16) and 0xFF)
            out.write((n ushr 8) and 0xFF)
        }
        return out.toByteArray()
    }

    private fun decodeChar(c: Char): Int {
        val code = c.code
        if (code < 0 || code >= DECODE_TABLE.size || DECODE_TABLE[code] < 0) {
            throw IllegalArgumentException("mesh: illegal base64url character '$c'")
        }
        return DECODE_TABLE[code]
    }

    fun formatLine(kind: String, raw: ByteArray): String = kind + encodeBase64Url(raw)

    fun readLine(kind: String, s: String): ByteArray {
        val trimmed = s.trim()
        if (!trimmed.startsWith(kind)) {
            throw IllegalArgumentException("mesh: a line that begins with \"$kind\" is wanted")
        }
        return decodeBase64Url(trimmed.substring(kind.length))
    }

    /**
     * Extracts a `tsubasa-join:` or `tsubasa-share:` token from raw user input, stripping CLI wrappers
     * such as `tsubasa-tun mesh join /etc/tsubasa/mesh tsubasa-join:...` or surrounding quotes.
     */
    fun extractJoinOrShare(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        val joinIdx = trimmed.indexOf(INVITE_LINE)
        val shareIdx = trimmed.indexOf(SHARE_LINE)
        val start = when {
            joinIdx >= 0 && shareIdx >= 0 -> minOf(joinIdx, shareIdx)
            joinIdx >= 0 -> joinIdx
            shareIdx >= 0 -> shareIdx
            else -> return trimmed
        }
        var end = start
        while (end < trimmed.length) {
            val c = trimmed[end]
            if (c.isWhitespace() || c == '\'' || c == '"' || c == '`' || c == ')' || c == '>' || c == ';') {
                break
            }
            end += 1
        }
        return trimmed.substring(start, end)
    }

    fun isShare(s: String): Boolean = extractJoinOrShare(s).startsWith(SHARE_LINE)
    fun isInvite(s: String): Boolean = extractJoinOrShare(s).startsWith(INVITE_LINE)
    fun isJoin(s: String): Boolean = isInvite(s)
    fun isJoinOrShare(s: String): Boolean = isInvite(s) || isShare(s)

    fun formatNetwork(net: MeshNetwork): String = formatLine(NET_LINE, net.owner)

    fun parseNetwork(s: String): MeshNetwork {
        val b = readLine(NET_LINE, s)
        if (b.size != Ed25519.PUBLIC_KEY_SIZE) {
            throw IllegalArgumentException("mesh: the network's line is cut short")
        }
        return MeshNetwork(b)
    }

    fun formatOwner(owner: MeshOwner): String = formatLine(OWNER_LINE, owner.seed)

    fun parseOwner(s: String): MeshOwner {
        val b = readLine(OWNER_LINE, s)
        if (b.size != Ed25519.SEED_SIZE) {
            throw IllegalArgumentException("mesh: the network's key is cut short")
        }
        return MeshOwner(b)
    }

    fun formatCert(raw: ByteArray): String = formatLine(CERT_LINE, raw)

    fun parseCert(s: String): ByteArray = readLine(CERT_LINE, s)
}
