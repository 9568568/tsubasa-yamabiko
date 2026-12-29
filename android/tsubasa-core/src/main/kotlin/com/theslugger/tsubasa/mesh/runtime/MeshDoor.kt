// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh.runtime

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.mesh.MeshAddr
import com.theslugger.tsubasa.mesh.MeshAddrPort
import com.theslugger.tsubasa.mesh.MeshID
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.random.Random

/**
 * Single lazy UDP door socket matching Go `third_party/tsubasa/relay/door.go`:
 * - Does not bind a socket until needed (`ensureOpen()`).
 * - Always invokes [udpProtector] (Android `VpnService.protect`) so mesh control packets
 *   and DHT queries never loop back into the VPN TUN.
 * - Sends 8–16 byte random UDP `knock()` packets every 10s for simultaneous NAT hole-punching.
 * - Computes reflexive NAT address consensus via [agreed].
 */
class MeshDoor(
    private val udpProtector: ((DatagramSocket) -> Boolean)? = null,
    private val log: ((String) -> Unit)? = null
) {
    companion object {
        const val OPEN_EVERY_MS = 10_000L
        const val KNOCK_MIN_BYTES = 8
        const val KNOCK_MAX_BYTES = 16
        private const val SOCK_BUF_BYTES = 2 * 1024 * 1024

        /**
         * Reflexive NAT consensus matching Go `relay/door.go:agreed`.
         * Ignores LAN/private observers if any public observer exists; requires >=2 agreeing
         * votes or a sole observer.
         */
        fun agreed(seen: Map<MeshID, MeshAddrPort>): MeshAddrPort? {
            if (seen.isEmpty()) return null
            val hasPublic = seen.values.any { it.addr.isPublicOpen }
            val tally = HashMap<MeshAddrPort, Int>()
            for (ap in seen.values) {
                if (ap.addr.isPublicOpen || !hasPublic) {
                    tally[ap] = (tally[ap] ?: 0) + 1
                }
            }
            var best: MeshAddrPort? = null
            var bestCount = 0
            for ((ap, count) in tally) {
                if (count > bestCount || (count == bestCount && best != null && ap < best)) {
                    best = ap
                    bestCount = count
                }
            }
            return if (best != null && (bestCount > 1 || tally.size == 1)) best else null
        }

        /** Discovers non-loopback local LAN IPv4 and global IPv6 addresses on active interfaces. */
        fun localAddresses(): Pair<MeshAddr?, MeshAddr?> {
            var lanV4: MeshAddr? = null
            var globalV6: MeshAddr? = null
            try {
                val ifaces = NetworkInterface.getNetworkInterfaces() ?: return null to null
                while (ifaces.hasMoreElements()) {
                    val nif = ifaces.nextElement()
                    if (!nif.isUp || nif.isLoopback || nif.isVirtual) continue
                    val name = nif.name.lowercase()
                    if (name.startsWith("tun") || name.startsWith("utun") || name.startsWith("ppp")) continue
                    val addrs = nif.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val ia = addrs.nextElement()
                        if (ia.isLoopbackAddress || ia.isLinkLocalAddress || ia.isMulticastAddress) continue
                        if (ia is Inet4Address && lanV4 == null) {
                            lanV4 = MeshAddr.fromInetAddress(ia)
                        } else if (ia is Inet6Address && globalV6 == null) {
                            val m = MeshAddr.fromInetAddress(ia)
                            if (m.is6 && m.isPublicOpen) globalV6 = m
                        }
                    }
                }
            } catch (_: Exception) {}
            return lanV4 to globalV6
        }

        /** Discovers active non-loopback local IPv4 `(addr, prefixLen)` interface subnets (fallback `/24`). */
        fun localIPv4Subnets(): List<Pair<MeshAddr, Int>> {
            val out = ArrayList<Pair<MeshAddr, Int>>()
            try {
                val ifaces = NetworkInterface.getNetworkInterfaces() ?: return out
                while (ifaces.hasMoreElements()) {
                    val nif = ifaces.nextElement()
                    if (!nif.isUp || nif.isLoopback || nif.isVirtual) continue
                    val name = nif.name.lowercase()
                    if (name.startsWith("tun") || name.startsWith("utun") || name.startsWith("ppp")) continue
                    for (ifa in nif.interfaceAddresses) {
                        val ia = ifa.address
                        if (ia !is Inet4Address) continue
                        if (ia.isLoopbackAddress || ia.isLinkLocalAddress || ia.isMulticastAddress) continue
                        val prefix = ifa.networkPrefixLength.toInt().let { if (it in 8..30) it else 24 }
                        out.add(MeshAddr.fromInetAddress(ia) to prefix)
                    }
                }
            } catch (_: Exception) {}
            return out
        }

        /** Returns true if IPv4 [ip] belongs to any local LAN interface subnet (or `/24` of local LAN IPv4). */
        fun isOnSameLanSubnet(ip: MeshAddr, localSubnets: List<Pair<MeshAddr, Int>> = localIPv4Subnets()): Boolean {
            if (!ip.is4 || ip.isLoopback) return false
            val target = ip.toIPv4Long() ?: return false
            for ((localAddr, prefixLen) in localSubnets) {
                val local = localAddr.toIPv4Long() ?: continue
                val bits = prefixLen.coerceIn(8, 30)
                val mask = (-1L shl (32 - bits)) and 0xFFFF_FFFFL
                if ((target and mask) == (local and mask)) return true
            }
            if (localSubnets.isEmpty()) {
                val lanV4 = localAddresses().first?.toIPv4Long() ?: return false
                if ((target and 0xFFFF_FF00L) == (lanV4 and 0xFFFF_FF00L)) return true
            }
            return false
        }
    }

    private val lock = ReentrantLock()
    @Volatile private var socket: DatagramSocket? = null
    @Volatile private var boundPort: Int = 0
    private val closed = AtomicBoolean(false)
    private var readerThread: Thread? = null
    @Volatile var onPacket: ((MeshAddrPort, ByteArray) -> Unit)? = null

    val localPort: Int get() = socket?.localPort ?: 0
    val isOpen: Boolean get() = socket?.let { !it.isClosed } == true

    /** Lazily binds the single UDP door socket (or rebinds if [requestedPort] changed). */
    fun ensureOpen(requestedPort: Int = 0): DatagramSocket {
        if (closed.get()) throw IllegalStateException("mesh door closed")
        val existing = socket
        if (existing != null && !existing.isClosed && (requestedPort == 0 || requestedPort == boundPort)) {
            return existing
        }
        return lock.withLock {
            if (closed.get()) throw IllegalStateException("mesh door closed")
            val cur = socket
            if (cur != null && !cur.isClosed && (requestedPort == 0 || requestedPort == boundPort)) {
                return@withLock cur
            }
            val next = if (requestedPort > 0) {
                DatagramSocket(InetSocketAddress(requestedPort))
            } else {
                DatagramSocket(0)
            }
            next.reuseAddress = true
            try { next.receiveBufferSize = SOCK_BUF_BYTES } catch (_: Exception) {}
            try { next.sendBufferSize = SOCK_BUF_BYTES } catch (_: Exception) {}
            next.soTimeout = 400
            udpProtector?.invoke(next)
            socket = next
            boundPort = next.localPort
            try { cur?.close() } catch (_: Exception) {}
            startReaderLocked()
            log?.invoke("mesh door opened on UDP :$boundPort")
            next
        }
    }

    /** Rebinds the door socket on network handoff (Wi-Fi <-> cellular) and protects the new fd. */
    fun rebind(requestedPort: Int = 0) {
        if (closed.get()) return
        lock.withLock {
            val cur = socket ?: return@withLock
            val port = if (requestedPort > 0) requestedPort else 0
            try {
                val fresh = if (port > 0) DatagramSocket(InetSocketAddress(port)) else DatagramSocket(0)
                fresh.reuseAddress = true
                try { fresh.receiveBufferSize = SOCK_BUF_BYTES } catch (_: Exception) {}
                try { fresh.sendBufferSize = SOCK_BUF_BYTES } catch (_: Exception) {}
                fresh.soTimeout = 400
                udpProtector?.invoke(fresh)
                socket = fresh
                boundPort = fresh.localPort
                try { cur.close() } catch (_: Exception) {}
                log?.invoke("mesh door rebound to UDP :$boundPort")
            } catch (e: Exception) {
                log?.invoke("mesh door rebind failed: ${e.message}")
            }
        }
    }

    /** Re-protects the live socket when VpnService starts/restarts. */
    fun protectLiveSocket(protector: (DatagramSocket) -> Boolean) {
        val s = socket ?: return
        if (!s.isClosed) {
            try { protector(s) } catch (_: Exception) {}
        }
    }

    fun send(to: MeshAddrPort, data: ByteArray): Boolean {
        if (closed.get()) return false
        return try {
            val s = ensureOpen()
            val pkt = DatagramPacket(data, data.size, to.addr.toInetAddress(), to.port)
            s.send(pkt)
            true
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Sends an 8–16 byte cryptographically random knock packet to open a stateful NAT pinhole
     * (`relay/door.go:knock`).
     */
    fun knock(to: MeshAddrPort): Boolean {
        val len = KNOCK_MIN_BYTES + Random.nextInt(KNOCK_MAX_BYTES - KNOCK_MIN_BYTES + 1)
        return send(to, TsubasaCrypto.randomBytes(len))
    }

    private fun startReaderLocked() {
        val existing = readerThread
        if (existing != null && existing.isAlive) return
        val t = Thread({
            val buf = ByteArray(2048)
            val dp = DatagramPacket(buf, buf.size)
            while (!closed.get()) {
                val s = socket
                if (s == null || s.isClosed) {
                    try { Thread.sleep(50) } catch (_: InterruptedException) { break }
                    continue
                }
                try {
                    dp.setData(buf, 0, buf.size)
                    s.receive(dp)
                    val n = dp.length
                    if (n <= 0) continue
                    val fromIp = dp.address ?: continue
                    val from = MeshAddrPort(MeshAddr.fromInetAddress(fromIp), dp.port)
                    val copy = buf.copyOf(n)
                    onPacket?.invoke(from, copy)
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (_: Exception) {
                    if (closed.get()) break
                    try { Thread.sleep(20) } catch (_: InterruptedException) { break }
                }
            }
        }, "tsubasa-mesh-door").apply {
            isDaemon = true
            start()
        }
        readerThread = t
    }

    fun close() {
        if (!closed.compareAndSet(false, true)) return
        lock.withLock {
            try { socket?.close() } catch (_: Exception) {}
            socket = null
        }
        readerThread?.interrupt()
        readerThread = null
    }
}
