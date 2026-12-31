// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh

import com.theslugger.tsubasa.crypto.Ed25519
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.X25519
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.MessageDigest

/**
 * 8-byte mesh node identifier (`SHA-256(Ed25519_Public)[:8]`), matching Go `mesh.ID`.
 */
class MeshID(bytes: ByteArray) : Comparable<MeshID> {
    val bytes: ByteArray = bytes.copyOf()

    init {
        require(this.bytes.size == SIZE) { "mesh: ID must be 8 bytes, got ${this.bytes.size}" }
    }

    val isZero: Boolean
        get() = bytes.all { it == 0.toByte() }

    fun toHex(): String = buildString(16) {
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            append(HEX[v ushr 4])
            append(HEX[v and 0x0F])
        }
    }

    override fun toString(): String = toHex()

    override fun compareTo(other: MeshID): Int = compareUnsignedBytes(bytes, other.bytes)

    override fun equals(other: Any?): Boolean =
        this === other || (other is MeshID && bytes.contentEquals(other.bytes))

    override fun hashCode(): Int = bytes.contentHashCode()

    companion object {
        const val SIZE = 8
        private const val HEX = "0123456789abcdef"

        val ZERO = MeshID(ByteArray(SIZE))
        val OF_RECORD = MeshID(ByteArray(SIZE) { 0xFF.toByte() })

        fun fromHex(hex: String): MeshID? {
            val s = hex.trim().lowercase()
            if (s.length != 16) return null
            val out = ByteArray(SIZE)
            for (i in 0 until SIZE) {
                val hi = Character.digit(s[i * 2], 16)
                val lo = Character.digit(s[i * 2 + 1], 16)
                if (hi < 0 || lo < 0) return null
                out[i] = ((hi shl 4) or lo).toByte()
            }
            return MeshID(out)
        }
    }
}

internal fun compareUnsignedBytes(a: ByteArray, b: ByteArray): Int {
    val n = minOf(a.size, b.size)
    for (i in 0 until n) {
        val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
        if (d != 0) return d
    }
    return a.size - b.size
}

/**
 * Mesh network identity: the 32-byte Ed25519 public key of the owner root key (`mesh.Network`).
 */
class MeshNetwork(owner: ByteArray) {
    val owner: ByteArray = owner.copyOf()

    init {
        require(this.owner.size == Ed25519.PUBLIC_KEY_SIZE) { "mesh: network owner key must be 32 bytes" }
    }

    fun over(label: String, body: ByteArray): ByteArray {
        val lb = label.toByteArray(Charsets.UTF_8)
        val out = ByteArray(lb.size + owner.size + body.size)
        System.arraycopy(lb, 0, out, 0, lb.size)
        System.arraycopy(owner, 0, out, lb.size, owner.size)
        System.arraycopy(body, 0, out, lb.size + owner.size, body.size)
        return out
    }

    fun signed(label: String, raw: ByteArray, publicKey: ByteArray): Boolean {
        if (publicKey.size != Ed25519.PUBLIC_KEY_SIZE || raw.size < Ed25519.SIGNATURE_SIZE) return false
        val body = raw.copyOfRange(0, raw.size - Ed25519.SIGNATURE_SIZE)
        val sig = raw.copyOfRange(raw.size - Ed25519.SIGNATURE_SIZE, raw.size)
        return Ed25519.verify(publicKey, over(label, body), sig)
    }

    override fun toString(): String = MeshText.formatNetwork(this)

    override fun equals(other: Any?): Boolean =
        this === other || (other is MeshNetwork && owner.contentEquals(other.owner))

    override fun hashCode(): Int = owner.contentHashCode()
}

/**
 * Mesh network owner root key (`mesh.Owner`). Displayed once on creation (`tsubasa-owner:...`)
 * and never persisted to disk.
 */
class MeshOwner(seed: ByteArray) {
    val seed: ByteArray = seed.copyOf()
    val publicKey: ByteArray = Ed25519.publicKeyFromSeed(this.seed)
    internal val privateKey64: ByteArray = Ed25519.privateKeyFromSeed(this.seed)

    init {
        require(this.seed.size == Ed25519.SEED_SIZE) { "mesh: owner seed must be 32 bytes" }
    }

    fun net(): MeshNetwork = MeshNetwork(publicKey)

    fun sign(cert: MeshCert): ByteArray = cert.copy(by = MeshID.ZERO).sign(net(), privateKey64)

    override fun toString(): String = MeshText.formatOwner(this)

    companion object {
        fun generate(): MeshOwner = MeshOwner(Ed25519.generateSeed())
    }
}

/**
 * Public half of a node's key (`mesh.Public`): 32B Ed25519 signing pubkey + 32B X25519 agreement pubkey.
 */
class MeshPublic(sign: ByteArray, agree: ByteArray) {
    val sign: ByteArray = sign.copyOf()
    val agree: ByteArray = agree.copyOf()

    init {
        require(this.sign.size == 32) { "mesh: public sign key must be 32 bytes" }
        require(this.agree.size == 32) { "mesh: public agree key must be 32 bytes" }
    }

    fun id(): MeshID {
        val sum = MessageDigest.getInstance("SHA-256").digest(sign)
        return MeshID(sum.copyOfRange(0, MeshID.SIZE))
    }

    override fun equals(other: Any?): Boolean =
        this === other || (other is MeshPublic && sign.contentEquals(other.sign) && agree.contentEquals(other.agree))

    override fun hashCode(): Int = 31 * sign.contentHashCode() + agree.contentHashCode()

    companion object {
        val EMPTY = MeshPublic(ByteArray(32), ByteArray(32))
    }
}

/**
 * Node's own secret key (`mesh.Key`): 32B seed deterministically expanded via HKDF-SHA256
 * into an Ed25519 signing key (`"tsubasa node sign 1"`) and X25519 agreement key (`"tsubasa node agree 1"`).
 */
class MeshKey private constructor(
    private val seedBytes: ByteArray,
    internal val signPrivate64: ByteArray,
    internal val agreePrivate32: ByteArray,
    val public: MeshPublic
) {
    fun seed(): ByteArray = seedBytes.copyOf()

    fun id(): MeshID = public.id()

    /**
     * Derives the 32-byte pairwise session PSK with [peer] under [net] matching Go `mesh.Key.Shared`.
     */
    fun shared(net: MeshNetwork, peer: MeshPublic): ByteArray = shared(net, peer.id(), peer.agree)

    fun shared(net: MeshNetwork, peerId: MeshID, peerAgree: ByteArray): ByteArray =
        TsubasaCrypto.derivePairwisePSK(
            myX25519Priv = agreePrivate32,
            peerX25519Pub = peerAgree,
            myNodeId = public.id().bytes,
            peerNodeId = peerId.bytes,
            ownerEd25519Pub = net.owner
        )

    companion object {
        private val ZERO_SALT = ByteArray(32)

        fun generate(): MeshKey = fromSeed(TsubasaCrypto.randomBytes(32))

        fun fromSeed(seed: ByteArray): MeshKey {
            require(seed.size == 32) { "mesh: a node's key is 32 bytes" }
            val prk = TsubasaCrypto.hkdfExtractSHA256(seed, ZERO_SALT)
            val signSeed = TsubasaCrypto.hkdfExpandSHA256(prk, "tsubasa node sign 1".toByteArray(Charsets.UTF_8), 32)
            val dhPriv = TsubasaCrypto.hkdfExpandSHA256(prk, "tsubasa node agree 1".toByteArray(Charsets.UTF_8), 32)
            prk.fill(0)
            val signPriv64 = Ed25519.privateKeyFromSeed(signSeed)
            val signPub = signPriv64.copyOfRange(32, 64)
            signSeed.fill(0)
            val agreePub = X25519.publicFromPrivate(dhPriv)
            return MeshKey(seed.copyOf(), signPriv64, dhPriv, MeshPublic(signPub, agreePub))
        }
    }
}

/**
 * Pure-Kotlin IPv4/IPv6 address matching Go `netip.Addr` unmapped semantics.
 */
class MeshAddr private constructor(val bytes: ByteArray) : Comparable<MeshAddr> {
    val is4: Boolean get() = bytes.size == 4
    val is6: Boolean get() = bytes.size == 16

    fun toInetAddress(): InetAddress = InetAddress.getByAddress(bytes)

    fun toIPv4Long(): Long? {
        if (!is4) return null
        return ((bytes[0].toLong() and 0xFFL) shl 24) or
            ((bytes[1].toLong() and 0xFFL) shl 16) or
            ((bytes[2].toLong() and 0xFFL) shl 8) or
            (bytes[3].toLong() and 0xFFL)
    }

    val isLoopback: Boolean
        get() = if (is4) (bytes[0].toInt() and 0xFF) == 127
        else bytes.take(15).all { it == 0.toByte() } && bytes[15] == 1.toByte()

    val isMulticast: Boolean
        get() = if (is4) (bytes[0].toInt() and 0xF0) == 0xE0
        else (bytes[0].toInt() and 0xFF) == 0xFF

    val isLinkLocalUnicast: Boolean
        get() = if (is4) (bytes[0].toInt() and 0xFF) == 169 && (bytes[1].toInt() and 0xFF) == 254
        else (bytes[0].toInt() and 0xFF) == 0xFE && (bytes[1].toInt() and 0xC0) == 0x80

    val isUnspecified: Boolean
        get() = bytes.all { it == 0.toByte() }

    val isPrivate: Boolean
        get() = if (is4) {
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            b0 == 10 || (b0 == 172 && b1 in 16..31) || (b0 == 192 && b1 == 168)
        } else {
            (bytes[0].toInt() and 0xFE) == 0xFC
        }

    val isGlobalUnicast: Boolean
        get() {
            if (isUnspecified || isLoopback || isMulticast || isLinkLocalUnicast) return false
            if (is4 && bytes.all { it == 0xFF.toByte() }) return false
            return true
        }

    /** Matches Go `relay/forhost.go:hostsOwn(a)` (v314.03 cloud metadata / IMDS addresses). */
    val isHostsOwn: Boolean
        get() = if (is4) {
            val ip = toIPv4Long() ?: 0L
            isHostsOwnIPv4(ip)
        } else {
            HOSTS_OWN_V6.any { it.contentEquals(bytes) }
        }

    /** Matches Go `relay/mesh.go:open(a)` (v314.03: public unicast, excluding private, CGNAT, and cloud metadata). */
    val isPublicOpen: Boolean
        get() {
            if (!isGlobalUnicast || isPrivate || isHostsOwn) return false
            if (is4) {
                val b0 = bytes[0].toInt() and 0xFF
                val b1 = bytes[1].toInt() and 0xFF
                if (b0 == 100 && (b1 and 0xC0) == 64) return false // 100.64.0.0/10
            }
            return true
        }

    override fun toString(): String {
        if (is4) {
            return "${bytes[0].toInt() and 0xFF}.${bytes[1].toInt() and 0xFF}.${bytes[2].toInt() and 0xFF}.${bytes[3].toInt() and 0xFF}"
        }
        return formatIPv6(bytes)
    }

    override fun compareTo(other: MeshAddr): Int {
        if (bytes.size != other.bytes.size) return bytes.size.compareTo(other.bytes.size)
        return compareUnsignedBytes(bytes, other.bytes)
    }

    override fun equals(other: Any?): Boolean =
        this === other || (other is MeshAddr && bytes.contentEquals(other.bytes))

    override fun hashCode(): Int = bytes.contentHashCode()

    companion object {
        // Cloud metadata / host-local IMDS IPv6 endpoints (`relay/forhost.go:hostsOwn6`, v314.03).
        private val HOSTS_OWN_V6: List<ByteArray> = listOf(
            "fd00:ec2::254",      // AWS IMDS
            "fd00:ec2::23",       // AWS Time/DNS
            "fd20:ce::254",       // GCP metadata
            "fd00:a9fe:a9fe::1"   // Akamai / Linode metadata
        ).mapNotNull { parseIPv6(it) }

        /** Matches Go `relay/forhost.go:hostsOwn4` (v314.03 cloud metadata IPv4 endpoints). */
        fun isHostsOwnIPv4(ip: Long): Boolean = when (ip and 0xFFFF_FFFFL) {
            (169L shl 24) or (254L shl 16) or (169L shl 8) or 254L, // 169.254.169.254 (AWS/GCP/Azure/etc.)
            (169L shl 24) or (254L shl 16) or (170L shl 8) or 2L,   // 169.254.170.2 (AWS ECS)
            (169L shl 24) or (254L shl 16) or (170L shl 8) or 23L,  // 169.254.170.23 (AWS EKS)
            (169L shl 24) or (254L shl 16) or (0L shl 8) or 23L,    // 169.254.0.23 (Tencent)
            (100L shl 24) or (100L shl 16) or (100L shl 8) or 200L, // 100.100.100.200 (Alibaba)
            (168L shl 24) or (63L shl 16) or (129L shl 8) or 16L,   // 168.63.129.16 (Azure WireServer)
            (192L shl 24) or (0L shl 16) or (0L shl 8) or 192L      // 192.0.0.192 (Oracle)
            -> true
            else -> false
        }

        /** Matches Go `relay/forhost.go:forHost(pkt)` for raw IPv4/IPv6 packets. */
        fun isForHostPacket(pkt: ByteArray): Boolean {
            if (pkt.size >= 20 && ((pkt[0].toInt() ushr 4) and 0x0F) == 4) {
                val dst = ((pkt[16].toLong() and 0xFFL) shl 24) or
                    ((pkt[17].toLong() and 0xFFL) shl 16) or
                    ((pkt[18].toLong() and 0xFFL) shl 8) or
                    (pkt[19].toLong() and 0xFFL)
                return isHostsOwnIPv4(dst)
            }
            if (pkt.size >= 40 && ((pkt[0].toInt() ushr 4) and 0x0F) == 6 && (pkt[24].toInt() and 0xFF) == 0xFD) {
                val dst = pkt.copyOfRange(24, 40)
                return HOSTS_OWN_V6.any { it.contentEquals(dst) }
            }
            return false
        }

        fun fromBytes(raw: ByteArray): MeshAddr? {
            if (raw.size == 4) return MeshAddr(raw.copyOf())
            if (raw.size == 16) {
                // Unmap ::ffff:a.b.c.d to IPv4 just like Go netip.Addr.Unmap()
                var mapped = true
                for (i in 0 until 10) if (raw[i] != 0.toByte()) { mapped = false; break }
                if (mapped && raw[10] == 0xFF.toByte() && raw[11] == 0xFF.toByte()) {
                    return MeshAddr(raw.copyOfRange(12, 16))
                }
                return MeshAddr(raw.copyOf())
            }
            return null
        }

        fun fromIPv4Long(ip: Long): MeshAddr = MeshAddr(
            byteArrayOf(
                ((ip ushr 24) and 0xFF).toByte(),
                ((ip ushr 16) and 0xFF).toByte(),
                ((ip ushr 8) and 0xFF).toByte(),
                (ip and 0xFF).toByte()
            )
        )

        fun fromInetAddress(addr: InetAddress): MeshAddr =
            fromBytes(addr.address) ?: throw IllegalArgumentException("Invalid InetAddress: $addr")

        fun parse(raw: String): MeshAddr? {
            val s = raw.trim()
            if (s.isEmpty()) return null
            parseIPv4(s)?.let { return MeshAddr(it) }
            if (s.contains(':')) {
                parseIPv6(s)?.let { return fromBytes(it) }
            }
            return null
        }

        private fun parseIPv4(s: String): ByteArray? {
            val parts = s.split('.')
            if (parts.size != 4) return null
            val out = ByteArray(4)
            for (i in 0 until 4) {
                val p = parts[i]
                if (p.isEmpty() || (p.length > 1 && p[0] == '0')) return null
                val n = p.toIntOrNull() ?: return null
                if (n !in 0..255) return null
                out[i] = n.toByte()
            }
            return out
        }

        private fun parseIPv6(raw: String): ByteArray? {
            if (raw.contains('%')) return null // reject zone IDs
            val s = raw.lowercase()
            val parts = s.split("::")
            if (parts.size > 2) return null
            val groups = IntArray(8)
            val leftParts = if (parts[0].isEmpty()) emptyList() else parts[0].split(':')
            val rightParts = if (parts.size == 2 && parts[1].isNotEmpty()) parts[1].split(':') else emptyList()

            fun parseGroupList(list: List<String>): List<Int>? {
                val res = ArrayList<Int>(list.size + 1)
                for (i in list.indices) {
                    val tok = list[i]
                    if (tok.contains('.')) {
                        if (i != list.lastIndex) return null
                        val v4 = parseIPv4(tok) ?: return null
                        res.add(((v4[0].toInt() and 0xFF) shl 8) or (v4[1].toInt() and 0xFF))
                        res.add(((v4[2].toInt() and 0xFF) shl 8) or (v4[3].toInt() and 0xFF))
                    } else {
                        if (tok.isEmpty() || tok.length > 4) return null
                        val v = tok.toIntOrNull(16) ?: return null
                        if (v !in 0..0xFFFF) return null
                        res.add(v)
                    }
                }
                return res
            }

            val left = parseGroupList(leftParts) ?: return null
            val right = parseGroupList(rightParts) ?: return null
            if (parts.size == 1) {
                if (left.size != 8) return null
                for (i in 0 until 8) groups[i] = left[i]
            } else {
                if (left.size + right.size >= 8) return null
                for (i in left.indices) groups[i] = left[i]
                val rStart = 8 - right.size
                for (i in right.indices) groups[rStart + i] = right[i]
            }
            val out = ByteArray(16)
            for (i in 0 until 8) {
                out[i * 2] = (groups[i] ushr 8).toByte()
                out[i * 2 + 1] = groups[i].toByte()
            }
            return out
        }

        /** RFC 5952 canonical IPv6 formatter matching Go `netip.Addr.String()`. */
        private fun formatIPv6(b: ByteArray): String {
            val g = IntArray(8) { i -> ((b[i * 2].toInt() and 0xFF) shl 8) or (b[i * 2 + 1].toInt() and 0xFF) }
            var bestStart = -1
            var bestLen = 0
            var curStart = -1
            var curLen = 0
            for (i in 0 until 8) {
                if (g[i] == 0) {
                    if (curStart == -1) curStart = i
                    curLen++
                    if (curLen > bestLen) {
                        bestStart = curStart
                        bestLen = curLen
                    }
                } else {
                    curStart = -1
                    curLen = 0
                }
            }
            if (bestLen < 2) {
                bestStart = -1
                bestLen = 0
            }
            return buildString {
                var i = 0
                while (i < 8) {
                    if (i == bestStart) {
                        append("::")
                        i += bestLen
                        continue
                    }
                    if (i > 0 && i != bestStart + bestLen) append(':')
                    append(g[i].toString(16))
                    i++
                }
            }
        }
    }
}

/**
 * IP + port pair matching Go `netip.AddrPort`.
 */
data class MeshAddrPort(val addr: MeshAddr, val port: Int) : Comparable<MeshAddrPort> {
    init {
        require(port in 0..65535) { "mesh: port out of range: $port" }
    }

    fun toInetSocketAddress(): InetSocketAddress = InetSocketAddress(addr.toInetAddress(), port)

    override fun toString(): String =
        if (addr.is6) "[${addr}]:$port" else "$addr:$port"

    override fun compareTo(other: MeshAddrPort): Int {
        val c = addr.compareTo(other.addr)
        return if (c != 0) c else port.compareTo(other.port)
    }

    companion object {
        fun fromSocketAddress(sa: InetSocketAddress): MeshAddrPort? {
            val a = sa.address ?: return null
            return MeshAddrPort(MeshAddr.fromInetAddress(a), sa.port)
        }

        fun parse(raw: String): MeshAddrPort? {
            val s = raw.trim()
            if (s.isEmpty()) return null
            val host: String
            val portStr: String
            if (s.startsWith("[")) {
                val close = s.indexOf(']')
                if (close <= 1 || close + 1 >= s.length || s[close + 1] != ':') return null
                host = s.substring(1, close)
                portStr = s.substring(close + 2)
            } else {
                val colon = s.lastIndexOf(':')
                if (colon <= 0) return null
                host = s.substring(0, colon)
                if (host.contains(':')) return null
                portStr = s.substring(colon + 1)
            }
            if (portStr.isEmpty() || (portStr.length > 1 && portStr[0] == '0')) return null
            val port = portStr.toIntOrNull() ?: return null
            if (port !in 0..65535) return null
            val addr = MeshAddr.parse(host) ?: return null
            return MeshAddrPort(addr, port)
        }
    }
}

/**
 * IP prefix / CIDR matching Go `netip.Prefix`.
 */
data class MeshPrefix(val addr: MeshAddr, val bits: Int) : Comparable<MeshPrefix> {
    val maxBits: Int get() = addr.bytes.size * 8
    val isValid: Boolean get() = bits in 0..maxBits

    fun masked(): MeshPrefix {
        if (!isValid) return this
        val out = addr.bytes.copyOf()
        val fullBytes = bits / 8
        val remBits = bits % 8
        if (fullBytes < out.size) {
            if (remBits > 0) {
                val mask = (0xFF shl (8 - remBits)) and 0xFF
                out[fullBytes] = (out[fullBytes].toInt() and mask).toByte()
                for (i in fullBytes + 1 until out.size) out[i] = 0
            } else {
                for (i in fullBytes until out.size) out[i] = 0
            }
        }
        return MeshPrefix(MeshAddr.fromBytes(out)!!, bits)
    }

    fun contains(target: MeshAddr): Boolean {
        if (!isValid || target.bytes.size != addr.bytes.size) return false
        val fullBytes = bits / 8
        val remBits = bits % 8
        for (i in 0 until fullBytes) {
            if (addr.bytes[i] != target.bytes[i]) return false
        }
        if (remBits > 0) {
            val mask = (0xFF shl (8 - remBits)) and 0xFF
            if ((addr.bytes[fullBytes].toInt() and mask) != (target.bytes[fullBytes].toInt() and mask)) {
                return false
            }
        }
        return true
    }

    override fun toString(): String = "$addr/$bits"

    override fun compareTo(other: MeshPrefix): Int {
        val c = addr.compareTo(other.addr)
        return if (c != 0) c else bits.compareTo(other.bits)
    }

    companion object {
        fun parse(raw: String): MeshPrefix? {
            val s = raw.trim()
            val slash = s.indexOf('/')
            if (slash <= 0 || slash == s.lastIndex) return null
            val addr = MeshAddr.parse(s.substring(0, slash)) ?: return null
            val bitsStr = s.substring(slash + 1)
            if (bitsStr.length > 1 && bitsStr[0] == '0') return null
            val bits = bitsStr.toIntOrNull() ?: return null
            val maxB = addr.bytes.size * 8
            if (bits !in 0..maxB) return null
            return MeshPrefix(addr, bits)
        }
    }
}
