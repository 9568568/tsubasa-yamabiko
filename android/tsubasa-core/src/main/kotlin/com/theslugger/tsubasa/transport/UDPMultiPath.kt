// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.transport

import com.theslugger.tsubasa.crypto.PathJoin
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaSession
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.ReachProber
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.mimic.MimicClientHandshake
import com.theslugger.tsubasa.mimic.MimicDataShaper
import com.theslugger.tsubasa.mimic.WireShaper
import com.theslugger.tsubasa.obfs.ObfsMode
import com.theslugger.tsubasa.obfs.Obfuscator
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.PortUnreachableException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.channels.ClosedChannelException
import java.nio.channels.ClosedSelectorException
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.roundToInt
import kotlin.random.Random

/** Abstraction for a single UDP path slot (standard socket or `CapBack` browser-lifecycle flow). */
internal interface UDPPathSlot {
    val pathIndex: Int
    val port: Int
    fun send(sealed: ByteArray): Boolean
    fun sendBatch(sealedList: List<ByteArray>): Boolean {
        var allOk = true
        for (i in sealedList.indices) {
            if (!send(sealedList[i])) allOk = false
        }
        return allOk
    }
    fun close()
    fun setSleeping(sleeping: Boolean) {}
    fun isOver(): Boolean = false
    fun isWaitingHello(): Boolean = false
    fun leftMs(): Long = Long.MAX_VALUE
    fun bornWallMs(): Long = 0L
    fun endFlow() {}
    fun wake() {}
    fun renew(): Boolean = false
}

/**
 * Connected reader-thread UDP socket slot with optional `VpnService.protect` hook
 * and pluggable [WireShaper] (`Obfuscator` 17B, `ObfuscatorShort` 0B/5B, or Chrome 158 `MimicDataShaper` 9B/1B).
 *
 * Uses `DatagramChannel` + per-slot `Selector` when available:
 * - Idle: blocks in kernel `epoll_wait` (`selector.select()`) at **0 Hz / 0% CPU**.
 * - Active: drains up to **64 datagrams** per wake in a non-blocking `channel.read(bb)` burst
 *   and dispatches [onDatagramBatch] ONCE per burst.
 * - Cleanly falls back to blocking `DatagramSocket.receive()` if plain `DatagramSocket` was used.
 */
internal class UDPSocketSlot(
    val socket: DatagramSocket,
    override val port: Int,
    override val pathIndex: Int,
    private val shaper: WireShaper?,
    private val onDatagramBatch: (List<ByteArray>) -> Unit
) : UDPPathSlot {
    private val closed = AtomicBoolean(false)
    private val remoteAddr: InetAddress? = socket.inetAddress
    private val remotePort: Int = socket.port
    private val channel: DatagramChannel? = socket.channel
    private val selector: Selector? = if (channel != null) {
        try {
            channel.configureBlocking(false)
            Selector.open()
        } catch (_: Exception) {
            try { channel.configureBlocking(true) } catch (_: Exception) {}
            null
        }
    } else null
    private val readerThread = Thread({ readLoop() }, "yamabiko-udp-rx-$pathIndex-$port").apply {
        isDaemon = true
        priority = Thread.MAX_PRIORITY - 1
    }

    init {
        readerThread.start()
    }

    private fun readLoop() {
        val ch = channel
        val sel = selector
        if (ch != null && sel != null) {
            try {
                ch.register(sel, SelectionKey.OP_READ)
                val rxBuf = ByteBuffer.allocate(4096)
                val rxArr = rxBuf.array()
                val batch = ArrayList<ByteArray>(RX_BURST_CAP)
                while (!closed.get()) {
                    try {
                        val ready = sel.select()
                        if (closed.get()) break
                        if (ready > 0) sel.selectedKeys().clear()
                        while (batch.size < RX_BURST_CAP && !closed.get()) {
                            rxBuf.clear()
                            val len = try {
                                ch.read(rxBuf)
                            } catch (_: PortUnreachableException) {
                                continue
                            }
                            if (len <= 0) break
                            val inner = if (shaper != null) {
                                shaper.unwrap(rxArr, 0, len) ?: continue
                            } else {
                                rxArr.copyOf(len)
                            }
                            batch.add(inner)
                        }
                        if (batch.isNotEmpty()) {
                            onDatagramBatch(batch)
                            batch.clear()
                        }
                    } catch (_: ClosedChannelException) {
                        break
                    } catch (_: ClosedSelectorException) {
                        break
                    } catch (e: Exception) {
                        if (closed.get()) break
                        if (isMessageTooLong(e)) continue
                    }
                }
                return
            } catch (_: Exception) {
                if (closed.get()) return
                try { ch.configureBlocking(true) } catch (_: Exception) {}
            } finally {
                try { sel.close() } catch (_: Exception) {}
            }
        }

        // Plain DatagramSocket blocking fallback
        val buf = ByteArray(4096)
        val pkt = DatagramPacket(buf, buf.size)
        val single = ArrayList<ByteArray>(1)
        try {
            socket.soTimeout = 0
        } catch (_: Exception) {}
        while (!closed.get()) {
            try {
                pkt.length = buf.size
                socket.receive(pkt)
                val len = pkt.length
                if (len <= 0) continue
                val inner = if (shaper != null) {
                    shaper.unwrap(buf, 0, len) ?: continue
                } else {
                    buf.copyOf(len)
                }
                single.clear()
                single.add(inner)
                onDatagramBatch(single)
                single.clear()
            } catch (_: SocketTimeoutException) {
                continue
            } catch (e: Exception) {
                if (closed.get()) break
                if (isMessageTooLong(e)) continue
            }
        }
    }

    private fun writeWire(wire: ByteArray): Boolean {
        val ch = channel
        if (ch != null) {
            val bb = ByteBuffer.wrap(wire)
            for (attempt in 0 until 4) {
                try {
                    bb.rewind()
                    val written = ch.write(bb)
                    if (written > 0) return true
                    if (attempt < 3) Thread.yield()
                } catch (e: Exception) {
                    if (isMessageTooLong(e) && attempt < 3) continue
                    return false
                }
            }
            return false
        }
        val pkt = txPacketTL.get()
        pkt.setData(wire, 0, wire.size)
        if (remoteAddr != null && remotePort >= 0) {
            pkt.address = remoteAddr
            pkt.port = remotePort
        }
        for (attempt in 0 until 4) {
            try {
                socket.send(pkt)
                return true
            } catch (e: Exception) {
                if (isMessageTooLong(e) && attempt < 3) continue
                return false
            }
        }
        return false
    }

    override fun send(sealed: ByteArray): Boolean {
        if (closed.get()) return false
        val wire = shaper?.wrap(sealed) ?: sealed
        return writeWire(wire)
    }

    override fun sendBatch(sealedList: List<ByteArray>): Boolean {
        if (closed.get()) return false
        val ch = channel
        if (ch != null) {
            var allOk = true
            for (i in sealedList.indices) {
                if (closed.get()) return false
                val wire = shaper?.wrap(sealedList[i]) ?: sealedList[i]
                if (!writeWire(wire)) allOk = false
            }
            return allOk
        }
        val pkt = txPacketTL.get()
        if (remoteAddr != null && remotePort >= 0) {
            pkt.address = remoteAddr
            pkt.port = remotePort
        }
        var allOk = true
        for (i in sealedList.indices) {
            if (closed.get()) return false
            val wire = shaper?.wrap(sealedList[i]) ?: sealedList[i]
            pkt.setData(wire, 0, wire.size)
            var sent = false
            for (attempt in 0 until 4) {
                try {
                    socket.send(pkt)
                    sent = true
                    break
                } catch (e: Exception) {
                    if (isMessageTooLong(e) && attempt < 3) continue
                    break
                }
            }
            if (!sent) allOk = false
        }
        return allOk
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            try {
                socket.close()
            } catch (_: Exception) {}
            try {
                selector?.wakeup()
            } catch (_: Exception) {}
        }
    }

    companion object {
        internal const val RX_BURST_CAP = 64
        private val EMPTY_TX_BUF = ByteArray(0)
        internal val txPacketTL: ThreadLocal<DatagramPacket> =
            ThreadLocal.withInitial { DatagramPacket(EMPTY_TX_BUF, 0) }
        internal fun isMessageTooLong(e: Throwable): Boolean {
            val m = e.message?.lowercase() ?: return false
            return m.contains("message too long") || m.contains("emsgsize") || m.contains("wsaemsgsize")
        }

        internal fun routeMTU(sock: DatagramSocket): Int {
            return try {
                val local = sock.localAddress ?: return 0
                val ni = NetworkInterface.getByInetAddress(local) ?: return 0
                val mtu = ni.mtu
                if (mtu >= 576) mtu else 0
            } catch (_: Exception) {
                0
            }
        }

        private fun configureUdpBuffers(sock: DatagramSocket) {
            for (sz in intArrayOf(4 shl 20, 2 shl 20, 1 shl 20, 512 shl 10)) {
                try {
                    sock.receiveBufferSize = sz
                    break
                } catch (_: Exception) {}
            }
            for (sz in intArrayOf(4 shl 20, 2 shl 20, 1 shl 20, 512 shl 10)) {
                try {
                    sock.sendBufferSize = sz
                    break
                } catch (_: Exception) {}
            }
        }

        fun dialRaw(
            addr: InetAddress,
            port: Int,
            protector: ((DatagramSocket) -> Boolean)?
        ): DatagramSocket {
            // Prefer DatagramChannel so slots can use Selector + 64-packet non-blocking RX burst draining
            // while keeping 0 Hz kernel epoll_wait idle sleep. Fall back cleanly to plain DatagramSocket
            // if DatagramChannel creation or VpnService.protect(channel.socket()) returns false or throws.
            var ch: DatagramChannel? = null
            try {
                ch = DatagramChannel.open()
                val sock = ch.socket()
                val protectedOk = if (protector != null) {
                    try {
                        protector.invoke(sock)
                    } catch (_: Throwable) {
                        false
                    }
                } else true
                if (!protectedOk) {
                    try { ch.close() } catch (_: Exception) {}
                    ch = null
                } else {
                    configureUdpBuffers(sock)
                    ch.connect(InetSocketAddress(addr, port))
                    return sock
                }
            } catch (_: Throwable) {
                try { ch?.close() } catch (_: Exception) {}
                ch = null
            }

            val sock = DatagramSocket()
            try {
                protector?.invoke(sock)
                configureUdpBuffers(sock)
                sock.connect(InetSocketAddress(addr, port))
                return sock
            } catch (e: Exception) {
                try { sock.close() } catch (_: Exception) {}
                throw TsubasaEngineException("UDP 套接字连接失败: ${e.message}", e)
            }
        }
    }
}

/**
 * Browser-lifecycle QUIC mimicry flow slot (`CapBack`, bit 12) matching `relay/lookflow.go` + `relay/rest.go`:
 * - Silent idle flow retirement after `flowOverMs` (`29s` default, 0 packets sent while resting).
 * - On next outbound traffic after retirement, dials a fresh UDP source port, sends a Chrome 158
 *   QUIC returning ClientHello (`PathJoin(sid, path, back=true)` + `pre_shared_key` + `early_data`),
 *   derives per-flow CID shaper (`hs.shaper(short)`), and immediately transmits packets as `0xd0`
 *   0-RTT early-data behind the hello!
 * - Reads `fieldHere` from the server's handshake reply; if `gone == true` (server dropped session),
 *   invokes [onSessionGone] to establish a fresh session cleanly.
 */
internal class LookFlowSlot(
    private val remoteAddr: InetAddress,
    initialPort: Int,
    override val pathIndex: Int,
    private val psk: ByteArray,
    private val givenLookName: String,
    private val canonicalServer: String,
    private val serverKey: String,
    private val hello: String,
    private val caps: Long,
    private val session: TsubasaSession,
    private val link: TsubasaLink,
    private val flowOverMs: Long,
    private val sites: Sites,
    private val dialNth: Int,
    private val peerElsewhere: Boolean,
    private val serverPorts: List<Int> = emptyList(),
    private val protector: ((DatagramSocket) -> Boolean)?,
    private val scheduler: ScheduledExecutorService,
    private val onDatagramBatch: (List<ByteArray>) -> Unit,
    private val onSessionGone: ((TsubasaLink) -> Unit)?,
    private val onFlowBack: (() -> Unit)?,
    initialSocket: DatagramSocket?,
    initialShaper: MimicDataShaper?,
    initialSite: String = ""
) : UDPPathSlot {
    @Volatile override var port: Int = initialPort
        private set
    private var portTurn: Int = maxOf(0, serverPorts.indexOf(initialPort))
    companion object {
        private const val MAX_HELD = 64
        private const val LOOK_RESEND_MS = 300L
    }

    private class LookConnState(
        val socket: DatagramSocket,
        val shaper: MimicDataShaper,
        val siteName: String,
        val targetPort: Int,
        var hello: MimicClientHandshake? = null,
        var tries: Int = 0,
        val held: ArrayDeque<ByteArray> = ArrayDeque()
    ) {
        val channel: DatagramChannel? = socket.channel
        @Volatile var ready: Boolean = (hello == null)
        @Volatile var nonBlocking: Boolean = false

        fun ensureNonBlocking(): Boolean {
            val ch = channel ?: return false
            if (nonBlocking) return true
            return try {
                ch.configureBlocking(false)
                nonBlocking = true
                true
            } catch (_: Exception) {
                false
            }
        }
    }

    private val lock = ReentrantLock()
    private val closed = AtomicBoolean(false)
    private var sleeping = false
    private var resendFuture: ScheduledFuture<*>? = null
    private val cur = AtomicReference<LookConnState?>(null)
    private val selector: Selector? = try { Selector.open() } catch (_: Exception) { null }
    private val lastWallMs = AtomicLong(0L)
    private val bornWallMs = AtomicLong(0L)
    private val waitingHello = AtomicBoolean(false)
    @Volatile private var currentSite: String = initialSite
    private val targetAddrPort: String get() = Sites.formatAddrPort(remoteAddr, port)

    private val readerThread = Thread({ readLoop() }, "yamabiko-lookflow-rx-$pathIndex-$port").apply {
        isDaemon = true
        priority = Thread.MAX_PRIORITY - 1
    }

    init {
        if (initialSocket != null && initialShaper != null) {
            val nowMs = System.currentTimeMillis()
            val resolved = initialSite.ifEmpty {
                sites.siteOf(givenLookName, psk, canonicalServer, peerElsewhere, pathIndex, dialNth)
            }
            currentSite = resolved
            val st = LookConnState(initialSocket, initialShaper, resolved, targetPort = initialPort)
            st.ensureNonBlocking()
            cur.set(st)
            lastWallMs.set(nowMs)
            bornWallMs.set(nowMs)
        } else {
            lock.withLock {
                beginLocked()
            }
        }
        readerThread.start()
    }

    override fun leftMs(): Long {
        val last = lastWallMs.get()
        if (last == 0L) return 0L
        val silent = System.currentTimeMillis() - last
        if (silent < -1000L) return 0L
        return flowOverMs - silent
    }

    override fun isOver(): Boolean = leftMs() <= 0L

    override fun isWaitingHello(): Boolean = waitingHello.get()

    override fun bornWallMs(): Long = bornWallMs.get()

    override fun endFlow() {
        lastWallMs.set(0L)
    }

    private fun crossed(): Boolean {
        if (isOver()) return false
        lastWallMs.set(System.currentTimeMillis())
        return true
    }

    private fun sendDatagram(state: LookConnState, data: ByteArray): Boolean {
        val ch = state.channel
        if (ch != null) {
            val bb = ByteBuffer.wrap(data)
            for (attempt in 0 until 4) {
                try {
                    bb.rewind()
                    val written = ch.write(bb)
                    if (written > 0) return true
                    if (attempt < 3) Thread.yield()
                } catch (e: Exception) {
                    if (UDPSocketSlot.isMessageTooLong(e) && attempt < 3) continue
                    return false
                }
            }
            return false
        }
        val pkt = UDPSocketSlot.txPacketTL.get()
        pkt.setData(data, 0, data.size)
        pkt.address = remoteAddr
        pkt.port = state.targetPort
        return try {
            state.socket.send(pkt)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun writeAll(state: LookConnState, datagrams: List<ByteArray>): Boolean {
        for (d in datagrams) {
            if (!sendDatagram(state, d)) return false
        }
        return true
    }

    private fun beginLocked(rotatePort: Boolean = false): Boolean {
        // v314.03 look storm limiter: cap new look flow openings (~12/sec) so a silent low-latency server is never flooded.
        if (!sites.lookRateLimiter.tryAcquire()) {
            return false
        }
        if (rotatePort && serverPorts.size > 1) {
            portTurn = (portTurn + 1) % serverPorts.size
            port = serverPorts[portTurn]
        }
        val activePort = port
        val sock = try {
            UDPSocketSlot.dialRaw(remoteAddr, activePort, protector)
        } catch (_: Exception) {
            return false
        }
        val candidates = sites.namesForPort("quic", givenLookName, psk, canonicalServer, activePort, 0)
        val site = if (currentSite.isNotEmpty() && candidates.contains(currentSite)) {
            currentSite
        } else {
            val effectivePath = if (peerElsewhere) maxOf(0, pathIndex) else 0
            candidates[Math.floorMod(dialNth + effectivePath, candidates.size)]
        }
        currentSite = site
        val oneKey = HelloCache.shouldUseOneKey(serverKey, hello)
        val (hs, flight) = try {
            MimicClientHandshake.start(
                psk = psk,
                serverName = site,
                caps = caps,
                pathJoin = PathJoin(session.id, pathIndex, back = true),
                returns = true,
                oneKey = oneKey
            )
        } catch (_: Exception) {
            try { sock.close() } catch (_: Exception) {}
            return false
        }
        val flowShaper = hs.shaper(short = session.hasCapability(TsubasaCrypto.CAP_312))
        val nextState = LookConnState(sock, flowShaper, siteName = site, targetPort = activePort, hello = hs)
        sites.went(targetAddrPort, site)
        if (!writeAll(nextState, flight)) {
            hs.destroy()
            try { sock.close() } catch (_: Exception) {}
            return false
        }
        nextState.ensureNonBlocking()
        val prev = cur.getAndSet(nextState)
        if (prev != null) {
            prev.hello?.destroy()
            try { prev.socket.close() } catch (_: Exception) {}
        }
        try { selector?.wakeup() } catch (_: Exception) {}
        val nowMs = System.currentTimeMillis()
        waitingHello.set(true)
        bornWallMs.set(nowMs)
        lastWallMs.set(nowMs)
        scheduleResendLocked(nextState)
        onFlowBack?.invoke()
        return true
    }

    private fun scheduleResendLocked(state: LookConnState) {
        resendFuture?.cancel(false)
        resendFuture = null
        if (closed.get() || sleeping) return
        val delayMs = LOOK_RESEND_MS shl minOf(state.tries, 4)
        resendFuture = try {
            scheduler.schedule({
                lock.withLock {
                    if (closed.get() || sleeping || cur.get() !== state) return@withLock
                    val hs = state.hello ?: return@withLock
                    state.tries += 1
                    if (state.tries > 3) {
                        answeredLocked(state)
                        return@withLock
                    }
                    try {
                        writeAll(state, hs.resend())
                    } catch (_: Exception) {}
                    scheduleResendLocked(state)
                }
            }, delayMs, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
            null
        }
    }

    private fun answeredLocked(state: LookConnState) {
        resendFuture?.cancel(false)
        resendFuture = null
        state.hello?.destroy()
        state.hello = null
        waitingHello.set(false)
        while (state.held.isNotEmpty()) {
            val pkt = state.held.removeFirst()
            try {
                val wire = state.shaper.wrap(pkt)
                sendDatagram(state, wire)
            } catch (_: Exception) {}
        }
        state.ready = true
    }

    override fun setSleeping(sleeping: Boolean) {
        lock.withLock {
            if (closed.get() || this.sleeping == sleeping) return
            this.sleeping = sleeping
            if (sleeping) {
                resendFuture?.cancel(false)
                resendFuture = null
            } else {
                val st = cur.get()
                if (st != null && st.hello != null) {
                    scheduleResendLocked(st)
                }
            }
        }
    }

    private fun comeBackLocked(rotatePort: Boolean = false): Boolean {
        if (!beginLocked(rotatePort)) return false
        link.pathBack(pathIndex)
        link.flowBegins(pathIndex)
        val ka = try {
            link.keepaliveOn(pathIndex)
        } catch (_: Exception) {
            return true
        }
        return putLocked(ka)
    }

    override fun wake() {
        lock.withLock {
            if (!closed.get() && isOver()) {
                comeBackLocked(rotatePort = false)
            }
        }
    }

    override fun renew(): Boolean {
        return lock.withLock {
            if (closed.get()) return@withLock false
            comeBackLocked(rotatePort = serverPorts.size > 1)
        }
    }

    override fun send(sealed: ByteArray): Boolean {
        // Lock-free steady-state fast path: skips LookFlowSlot.lock across shaper.wrap + channel.write!
        val fast = cur.get()
        if (fast != null && fast.ready && !closed.get() && !isOver()) {
            lastWallMs.set(System.currentTimeMillis())
            val wire = try {
                fast.shaper.wrap(sealed)
            } catch (_: Exception) {
                return false
            }
            if (sendDatagram(fast, wire)) return true
            if (closed.get() || cur.get() === fast) return false
        }
        return lock.withLock {
            if (closed.get()) return@withLock false
            if (!crossed()) {
                if (!comeBackLocked()) return@withLock false
            }
            putLocked(sealed)
        }
    }

    override fun sendBatch(sealedList: List<ByteArray>): Boolean {
        if (sealedList.isEmpty()) return true
        // Lock-free steady-state fast path: touches lastWallMs ONCE per burst & avoids RX/TX lock contention!
        val fast = cur.get()
        if (fast != null && fast.ready && !closed.get() && !isOver()) {
            lastWallMs.set(System.currentTimeMillis())
            var allOk = true
            for (i in sealedList.indices) {
                if (closed.get()) return false
                val wire = try {
                    fast.shaper.wrap(sealedList[i])
                } catch (_: Exception) {
                    allOk = false
                    continue
                }
                if (!sendDatagram(fast, wire)) {
                    if (cur.get() !== fast && !closed.get()) {
                        return sendBatchLockedFrom(sealedList, i) && allOk
                    }
                    allOk = false
                }
            }
            return allOk
        }
        return sendBatchLockedFrom(sealedList, 0)
    }

    private fun sendBatchLockedFrom(sealedList: List<ByteArray>, startIdx: Int): Boolean {
        return lock.withLock {
            if (closed.get()) return@withLock false
            if (!crossed()) {
                if (!comeBackLocked()) return@withLock false
            }
            var allOk = true
            for (i in startIdx until sealedList.size) {
                if (!putLocked(sealedList[i])) allOk = false
            }
            allOk
        }
    }

    private fun putLocked(p: ByteArray): Boolean {
        val c = cur.get() ?: return false
        val hs = c.hello
        return when {
            hs == null -> {
                try {
                    val wire = c.shaper.wrap(p)
                    sendDatagram(c, wire)
                } catch (_: Exception) {
                    false
                }
            }
            p.size + MimicDataShaper.DATA_OVERHEAD_CLIENT + MimicDataShaper.EARLY_OVERHEAD <= MimicClientHandshake.DEFAULT_DATAGRAM_SIZE -> {
                try {
                    val early = hs.early(c.shaper, p)
                    sendDatagram(c, early)
                } catch (_: Exception) {
                    false
                }
            }
            c.held.size < MAX_HELD -> {
                c.held.addLast(p.copyOf())
                true
            }
            else -> false
        }
    }

    private fun hear(state: LookConnState, raw: ByteArray) {
        var sessionGone = false
        lock.withLock {
            if (closed.get() || cur.get() !== state) return
            val hs = state.hello ?: return
            var err = false
            val sess = try {
                hs.receive(raw)
            } catch (_: Exception) {
                err = true
                null
            }
            if (sess == null && !err) return
            if (!err) {
                sites.answered(targetAddrPort, state.siteName)
                try {
                    val second = hs.secondFlight()
                    if (second.isNotEmpty()) writeAll(state, second)
                } catch (_: Exception) {}
            }
            sessionGone = err || hs.gone
            answeredLocked(state)
        }
        if (sessionGone) {
            onSessionGone?.let { cb ->
                Thread({ cb(link) }, "yamabiko-capback-gone").apply {
                    isDaemon = true
                    start()
                }
            }
        }
    }

    private fun readLoop() {
        val sel = selector
        val rxBuf = ByteBuffer.allocate(4096)
        val rxArr = rxBuf.array()
        val pkt = DatagramPacket(rxArr, rxArr.size)
        val batch = ArrayList<ByteArray>(UDPSocketSlot.RX_BURST_CAP)
        var registeredState: LookConnState? = null
        var registeredKey: SelectionKey? = null
        var configuredBlockingSock: DatagramSocket? = null

        try {
            while (!closed.get()) {
                val c = cur.get()
                if (c == null) {
                    if (registeredKey != null) {
                        try { registeredKey.cancel() } catch (_: Exception) {}
                        registeredKey = null
                        registeredState = null
                        try { sel?.selectNow() } catch (_: Exception) {}
                    }
                    if (sel != null) {
                        try { sel.select() } catch (_: Exception) { break }
                    } else {
                        try { Thread.sleep(20L) } catch (_: InterruptedException) { break }
                    }
                    continue
                }

                val ch = c.channel
                if (sel != null && ch != null && c.ensureNonBlocking()) {
                    if (registeredState !== c) {
                        if (registeredKey != null) {
                            try { registeredKey.cancel() } catch (_: Exception) {}
                            registeredKey = null
                            try { sel.selectNow() } catch (_: Exception) {}
                        }
                        registeredKey = try {
                            ch.register(sel, SelectionKey.OP_READ)
                        } catch (_: ClosedChannelException) {
                            registeredState = null
                            continue
                        } catch (_: Exception) {
                            registeredState = null
                            null
                        }
                        registeredState = if (registeredKey != null) c else null
                    }
                    if (registeredKey != null) {
                        try {
                            val ready = sel.select()
                            if (closed.get()) break
                            if (ready > 0) sel.selectedKeys().clear()
                            if (cur.get() !== c) continue

                            var sawAny = false
                            while (batch.size < UDPSocketSlot.RX_BURST_CAP && !closed.get()) {
                                rxBuf.clear()
                                val len = try {
                                    ch.read(rxBuf)
                                } catch (_: PortUnreachableException) {
                                    continue
                                }
                                if (len <= 0) break
                                sawAny = true
                                if ((rxArr[0].toInt() and 0x80) != 0) {
                                    if (batch.isNotEmpty()) {
                                        crossed()
                                        onDatagramBatch(batch)
                                        batch.clear()
                                    }
                                    hear(c, rxArr.copyOf(len))
                                    continue
                                }
                                val inner = c.shaper.unwrap(rxArr, 0, len) ?: continue
                                batch.add(inner)
                            }
                            if (sawAny) crossed()
                            if (batch.isNotEmpty()) {
                                onDatagramBatch(batch)
                                batch.clear()
                            }
                        } catch (_: ClosedChannelException) {
                            registeredKey = null
                            registeredState = null
                        } catch (_: ClosedSelectorException) {
                            break
                        } catch (_: Exception) {
                            if (closed.get()) break
                            if (cur.get() !== c) continue
                        }
                        continue
                    }
                }

                // Plain DatagramSocket fallback (sets soTimeout = 0 ONCE per socket, never per packet!)
                try {
                    if (configuredBlockingSock !== c.socket) {
                        try { c.socket.soTimeout = 0 } catch (_: Exception) {}
                        configuredBlockingSock = c.socket
                    }
                    pkt.length = rxArr.size
                    c.socket.receive(pkt)
                    val len = pkt.length
                    if (len <= 0) continue
                    crossed()
                    if ((rxArr[0].toInt() and 0x80) != 0) {
                        hear(c, rxArr.copyOf(len))
                        continue
                    }
                    val inner = c.shaper.unwrap(rxArr, 0, len) ?: continue
                    batch.clear()
                    batch.add(inner)
                    onDatagramBatch(batch)
                    batch.clear()
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (_: Exception) {
                    if (closed.get()) break
                    if (cur.get() !== c) continue
                }
            }
        } finally {
            try { sel?.close() } catch (_: Exception) {}
        }
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            val c = lock.withLock {
                resendFuture?.cancel(false)
                resendFuture = null
                val old = cur.getAndSet(null)
                old?.hello?.destroy()
                old?.held?.clear()
                old
            }
            try { c?.socket?.close() } catch (_: Exception) {}
            try { selector?.wakeup() } catch (_: Exception) {}
        }
    }
}

/**
 * Multi-path UDP wire with:
 * - `Cap312` 8-byte short-header + `obfs.Short` (0B/5B) & `MimicDataShaper.short()` (9B) support
 * - `CapBack` browser-lifecycle QUIC flows (29s silent idle retirement + 0-RTT `0xd0` early-data resume)
 * - `also=` multi-address path dialing (`CarryFew`)
 * - Zero-drop make-before-break background port hopping (default 15m under `look`, `"0"` disables)
 * - Synchronous path-0 two-step `CapPQ` upgrade
 */
internal class UDPMultiPath private constructor(
    private val baseAddr: InetAddress,
    private val hopRange: IntRange?,
    private val hopIntervalSeconds: Double,
    private val shaper: WireShaper?,
    private val lookQuic: Boolean,
    private val capBack: Boolean,
    private val psk: ByteArray,
    private val lookName: String,
    private val canonicalServer: String,
    private val serverKey: String,
    private val hello: String,
    private val session: TsubasaSession,
    private val link: TsubasaLink,
    private val caps: Long,
    private val flowOverMs: Long,
    private val sites: Sites,
    private val dialNth: Int,
    private val peerElsewhere: Boolean,
    private val serverPorts: List<Int>,
    private val initialRttNanos: Long,
    private val protector: ((DatagramSocket) -> Boolean)?,
    private val scheduler: ScheduledExecutorService,
    private val logger: RingLogger,
    private val onDatagramBatch: (List<ByteArray>) -> Unit,
    private val onSessionGone: ((TsubasaLink) -> Unit)?,
    private val onFlowBack: (() -> Unit)?,
    val hasAlso: Boolean,
    initialSlots: MutableList<UDPPathSlot>
) {
    private val lock = ReentrantLock()
    private val slots: MutableList<UDPPathSlot> = initialSlots
    private val draining = ArrayList<UDPPathSlot>()
    private var closed = false
    private var idle = false
    private var sleeping = false
    private var lastHopNanos = System.nanoTime()
    private var hopFuture: ScheduledFuture<*>? = null
    private var nextHopPath = 0

    init {
        if (hopRange != null && hopIntervalSeconds > 0.0) {
            scheduleNextHop()
        }
    }

    val pathCount: Int get() = lock.withLock { slots.size }
    val hasLookFlows: Boolean get() = capBack

    fun behindHello(): Boolean {
        if (!capBack) return false
        return lock.withLock {
            if (slots.isEmpty()) return@withLock false
            var overCount = 0
            for (s in slots) {
                if (s.isWaitingHello()) return@withLock true
                if (s.isOver()) overCount += 1
            }
            overCount > 0 && overCount == slots.size
        }
    }

    fun isResting(): Boolean {
        if (!capBack) return false
        return lock.withLock {
            slots.isNotEmpty() && slots.all { it.isOver() }
        }
    }

    fun pathOver(path: Int): Boolean {
        if (!capBack) return false
        return lock.withLock {
            path in slots.indices && slots[path].isOver()
        }
    }

    fun endFlows(): Boolean {
        if (!capBack) return false
        lock.withLock {
            if (slots.isEmpty()) return false
            for (s in slots) s.endFlow()
            return true
        }
    }

    /** Proactively rotates `path`'s `CapBack` QUIC look flow before firewall flow-cut (`renewFlows`). */
    fun renewFlow(path: Int): Boolean {
        if (!capBack) return false
        val slot = lock.withLock {
            if (closed || path !in slots.indices) return@withLock null
            slots[path]
        } ?: return false
        return slot.renew()
    }

    fun newFlowWithin(windowMs: Long): Boolean {
        if (!capBack) return false
        val nowMs = System.currentTimeMillis()
        return lock.withLock {
            if (slots.isEmpty()) return@withLock false
            if (slots.all { it.isOver() }) return@withLock true
            slots.any { it.bornWallMs() != 0L && (nowMs - it.bornWallMs()) < windowMs }
        }
    }

    private fun pathIndexOf(sealed: ByteArray, slotCount: Int): Int {
        if (sealed.size >= 8) {
            val nonZero = (sealed[0].toInt() or sealed[1].toInt() or sealed[2].toInt() or sealed[3].toInt()) != 0
            if (nonZero) {
                val p = sealed[4].toInt() and 0x7F
                if (p < slotCount) return p
            }
        }
        return 0
    }

    fun send(sealed: ByteArray): Boolean {
        val slot = lock.withLock {
            if (closed || slots.isEmpty()) return false
            slots[pathIndexOf(sealed, slots.size)]
        }
        return slot.send(sealed)
    }

    fun sendBatch(sealedList: List<ByteArray>): Boolean {
        if (sealedList.isEmpty()) return true
        val slotSnapshot: List<UDPPathSlot> = lock.withLock {
            if (closed || slots.isEmpty()) return false
            val n = slots.size
            val firstPath = pathIndexOf(sealedList[0], n)
            var uniform = true
            for (i in 1 until sealedList.size) {
                if (pathIndexOf(sealedList[i], n) != firstPath) {
                    uniform = false
                    break
                }
            }
            if (uniform) {
                val singleSlot = slots[firstPath]
                return@withLock listOf(singleSlot)
            }
            ArrayList(slots)
        }
        if (slotSnapshot.size == 1) {
            return slotSnapshot[0].sendBatch(sealedList)
        }
        var allOk = true
        val n = slotSnapshot.size
        for (i in sealedList.indices) {
            if (!slotSnapshot[pathIndexOf(sealedList[i], n)].send(sealedList[i])) allOk = false
        }
        return allOk
    }

    fun close() {
        val toClose: List<UDPPathSlot>
        val fut: ScheduledFuture<*>?
        lock.withLock {
            closed = true
            toClose = ArrayList<UDPPathSlot>(slots.size + draining.size).apply {
                addAll(slots)
                addAll(draining)
            }
            slots.clear()
            draining.clear()
            fut = hopFuture
            hopFuture = null
        }
        fut?.cancel(false)
        for (s in toClose) s.close()
    }

    fun setIdle(nowIdle: Boolean) {
        var toCancel: ScheduledFuture<*>? = null
        var needSchedule = false
        lock.withLock {
            if (closed || idle == nowIdle) return
            idle = nowIdle
            if (idle) {
                toCancel = hopFuture
                hopFuture = null
            } else if (!sleeping && hopFuture == null && hopRange != null && hopIntervalSeconds > 0.0) {
                needSchedule = true
            }
        }
        toCancel?.cancel(false)
        if (needSchedule) scheduleNextHop()
    }

    fun setSleeping(nowSleeping: Boolean) {
        var toCancel: ScheduledFuture<*>? = null
        var needSchedule = false
        val slotSnap: List<UDPPathSlot>
        lock.withLock {
            if (closed || sleeping == nowSleeping) return
            sleeping = nowSleeping
            slotSnap = ArrayList(slots)
            if (sleeping) {
                toCancel = hopFuture
                hopFuture = null
            } else if (!idle && hopFuture == null && hopRange != null && hopIntervalSeconds > 0.0) {
                needSchedule = true
            }
        }
        toCancel?.cancel(false)
        for (s in slotSnap) s.setSleeping(nowSleeping)
        if (needSchedule) scheduleNextHop()
    }

    private fun scheduleNextHop() {
        val range = hopRange ?: return
        val jitter = Random.nextDouble(0.75, 1.25)
        val targetMs = maxOf(5000L, (hopIntervalSeconds * jitter * 1000.0).toLong())
        val elapsedMs = lock.withLock { (System.nanoTime() - lastHopNanos) / 1_000_000L }
        val waitMs = maxOf(5000L, targetMs - minOf(elapsedMs, targetMs - 5000L))
        lock.withLock {
            if (closed || idle || sleeping) return
            hopFuture?.cancel(false)
            hopFuture = scheduler.schedule({ performHop(range) }, waitMs, TimeUnit.MILLISECONDS)
        }
    }

    private fun performHop(range: IntRange) {
        val targetPath = lock.withLock {
            if (closed || idle || sleeping || slots.isEmpty()) return
            nextHopPath % slots.size
        }
        val newPort = randomPort(range)
        var sock: DatagramSocket? = null
        try {
            val newSlot: UDPPathSlot = if (capBack && lookQuic) {
                LookFlowSlot(
                    remoteAddr = baseAddr,
                    initialPort = newPort,
                    pathIndex = targetPath,
                    psk = psk,
                    givenLookName = lookName,
                    canonicalServer = canonicalServer,
                    serverKey = serverKey,
                    hello = hello,
                    caps = caps,
                    session = session,
                    link = link,
                    flowOverMs = flowOverMs,
                    sites = sites,
                    dialNth = dialNth,
                    peerElsewhere = peerElsewhere,
                    serverPorts = serverPorts,
                    protector = protector,
                    scheduler = scheduler,
                    onDatagramBatch = onDatagramBatch,
                    onSessionGone = onSessionGone,
                    onFlowBack = onFlowBack,
                    initialSocket = null,
                    initialShaper = null
                )
            } else {
                sock = UDPSocketSlot.dialRaw(baseAddr, newPort, protector)
                if (lookQuic) {
                    val hopSite = sites.siteOf(lookName, psk, canonicalServer, peerElsewhere, targetPath, dialNth)
                    val withinSec = maxOf(0.3, (2.0 * initialRttNanos * 1e-9) + 0.3)
                    try {
                        performMimicHandshake(
                            sock = sock,
                            psk = psk,
                            serverName = hopSite,
                            targetAddrPort = Sites.formatAddrPort(baseAddr, newPort),
                            sites = sites,
                            serverKey = serverKey,
                            hello = hello,
                            caps = caps,
                            timeoutSeconds = withinSec,
                            isCancelled = { lock.withLock { closed } },
                            pathJoin = PathJoin(session.id, targetPath)
                        )
                    } catch (_: Exception) {}
                    try { sock.soTimeout = 0 } catch (_: Exception) {}
                }
                val s = UDPSocketSlot(sock, newPort, targetPath, shaper, onDatagramBatch)
                sock = null
                s
            }
            val swapped = lock.withLock {
                if (closed || slots.isEmpty()) return@withLock null
                val idx = targetPath % slots.size
                nextHopPath += 1
                lastHopNanos = System.nanoTime()
                val old = slots[idx]
                slots[idx] = newSlot
                draining.add(old)
                old to idx
            }
            if (swapped != null) {
                logger.log("port-hop: path ${swapped.second} -> :$newPort")
                scheduler.schedule({
                    swapped.first.close()
                    lock.withLock { draining.remove(swapped.first) }
                }, 2000L, TimeUnit.MILLISECONDS)
            } else {
                newSlot.close()
                return
            }
        } catch (_: Exception) {
            try { sock?.close() } catch (_: Exception) {}
        }
        scheduleNextHop()
    }

    companion object {
        const val FLOW_SAYS_MS = 27_000L
        const val FLOW_OVER_MS = 29_000L
        const val KEYS_FOR_MS = 24L * 3600_000L
        const val ASKS_FROM = 4
        const val ASKS_MOST = 8
        const val ASK_GAP_MS = 4L
        private const val PQ_TIMEOUT_NANOS = 8_000_000_000L
        private const val LOOK_RESEND_MS = 300L

        data class DialResult(
            val session: TsubasaSession,
            val link: TsubasaLink,
            val wire: UDPMultiPath,
            val activeShaper: WireShaper?,
            val rttMs: Int,
            val rttNanos: Long,
            val canonicalServer: String = "",
            val activePort: Int = 0,
            val activeTargetAddrPort: String = "",
            val activeSite: String = "",
            val usedSparePort: Boolean = false
        )

        private fun resolveCandidates(
            host: String,
            preResolved: List<InetAddress> = emptyList(),
            dnsResolver: ((String) -> List<InetAddress>)? = null,
            ipCache: MutableMap<String, List<InetAddress>>? = null
        ): List<InetAddress> = HostResolver.resolve(
            host = host,
            preResolved = preResolved,
            dnsResolver = dnsResolver,
            ipCache = ipCache
        )

        /**
         * Selects the first reachable address family for `host` (IPv4 preferred, automatic IPv6 fallback
         * when IPv4 fails with ENETUNREACH on IPv6-only mobile networks).
         */
        private fun resolveReachableAddr(
            host: String,
            port: Int,
            protector: ((DatagramSocket) -> Boolean)?,
            preResolved: List<InetAddress> = emptyList(),
            dnsResolver: ((String) -> List<InetAddress>)? = null,
            ipCache: MutableMap<String, List<InetAddress>>? = null
        ): InetAddress {
            val candidates = resolveCandidates(host, preResolved, dnsResolver, ipCache)
            if (candidates.size <= 1) return candidates.first()
            for (cand in candidates) {
                var probe: DatagramSocket? = null
                try {
                    probe = UDPSocketSlot.dialRaw(cand, port, protector)
                    return cand
                } catch (_: Exception) {
                } finally {
                    try { probe?.close() } catch (_: Exception) {}
                }
            }
            return candidates.first()
        }

        private fun resolvePreferIPv4(host: String): InetAddress = resolveCandidates(host).first()

        private fun randomPort(range: IntRange): Int =
            if (range.last > range.first) Random.nextInt(range.first, range.last + 1) else range.first

        fun dialAndHandshake(
            endpoint: ServerEndpoint,
            psk: ByteArray,
            paths: Int,
            shaper: WireShaper?,
            look: String = "",
            lookName: String = "",
            hello: String = "",
            pqEnabled: Boolean = true,
            fecEnabled: Boolean = true,
            allowCapBack: Boolean = true,
            flowOverMs: Long = FLOW_OVER_MS,
            extraEndpoints: List<ServerEndpoint> = emptyList(),
            serverPorts: List<Int> = emptyList(),
            preResolvedIps: List<InetAddress> = emptyList(),
            preResolvedAlsoIps: Map<String, List<InetAddress>> = emptyMap(),
            dnsResolver: ((String) -> List<InetAddress>)? = null,
            ipCache: MutableMap<String, List<InetAddress>>? = null,
            hopRange: IntRange?,
            hopIntervalSeconds: Double,
            timeoutSeconds: Double,
            isCancelled: () -> Boolean,
            protector: ((DatagramSocket) -> Boolean)?,
            scheduler: ScheduledExecutorService,
            logger: RingLogger,
            makeLink: (TsubasaSession, Long, WireShaper?) -> TsubasaLink,
            onDatagram: (ByteArray) -> Unit,
            onDatagramBatch: ((List<ByteArray>) -> Unit)? = null,
            onSessionGone: ((TsubasaLink) -> Unit)? = null,
            onFlowBack: (() -> Unit)? = null,
            sites: Sites = Sites.default,
            dialNth: Int = 0,
            unansweredLookHellos: Int = 0,
            preferredPort: Int? = null,
            besidePort: Int? = null,
            onRaceResolved: ((primaryFailedAfterSpareWin: Boolean) -> Unit)? = null
        ): DialResult {
            val effectiveBatch: (List<ByteArray>) -> Unit = onDatagramBatch ?: { batch ->
                for (i in batch.indices) onDatagram(batch[i])
            }
            val configuredPorts = serverPorts.filter { it in 1..65535 }.distinct().take(ConfigParsers.MAX_SERVER_PORTS)
            val effectiveHopRange = if (configuredPorts.isNotEmpty()) null else hopRange
            val probePort = configuredPorts.firstOrNull() ?: endpoint.port
            val baseAddr = resolveReachableAddr(
                host = endpoint.host,
                port = probePort,
                protector = protector,
                preResolved = preResolvedIps,
                dnsResolver = dnsResolver,
                ipCache = ipCache
            )
            val canonicalServer = Sites.formatAddrPort(baseAddr, endpoint.port)
            val serverKey = "${endpoint.host}:${endpoint.port}"
            val isLookQuic = look.equals("quic", ignoreCase = true)
            val trimmedLookName = lookName.trim()

            // Resolve `also=` extra server addresses upfront so 4-port racing & multipath share them.
            val resolvedAlso = ArrayList<Pair<InetAddress, Int>>()
            for (extra in extraEndpoints) {
                try {
                    val preAlso = preResolvedAlsoIps[extra.host.trim().lowercase()].orEmpty()
                    val addr = resolveReachableAddr(
                        host = extra.host,
                        port = extra.port,
                        protector = protector,
                        preResolved = preAlso,
                        dnsResolver = dnsResolver,
                        ipCache = ipCache
                    )
                    if (addr == baseAddr && extra.port == endpoint.port) continue
                    if (resolvedAlso.none { it.first == addr && it.second == extra.port }) {
                        resolvedAlso.add(addr to extra.port)
                    }
                } catch (_: Exception) {}
            }

            // CRITICAL: obfs.Short supports ModePlain (0B) and ModeTLS (5B) ONLY.
            // Withhold Cap312 when legacy obfs=quic/dtls is active so v312.25 server keeps legacy Obfuscator!
            val allowCap312 = isLookQuic || shaper == null ||
                (shaper is Obfuscator && (shaper.mode == ObfsMode.PLAIN || shaper.mode == ObfsMode.TLS))

            var announcedCaps = (if (pqEnabled) TsubasaCrypto.CAP_PQ else 0L) or
                TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM or TsubasaCrypto.CAP_310 or
                TsubasaCrypto.CAP_TWO_KEYS or TsubasaCrypto.CAP_WAITS or
                TsubasaCrypto.CAP_DATAGRAM_PACKET or TsubasaCrypto.CAP_ANY_CUT or
                TsubasaCrypto.CAP_PROBED or TsubasaCrypto.CAP_ELSEWHERE or
                TsubasaCrypto.CAP_CREDIT
            if (fecEnabled) announcedCaps = announcedCaps or TsubasaCrypto.CAP_ALONG
            if (allowCap312) announcedCaps = announcedCaps or TsubasaCrypto.CAP_312
            if (isLookQuic && allowCapBack) announcedCaps = announcedCaps or TsubasaCrypto.CAP_BACK

            val requestedPaths = maxOf(1, minOf(paths, TsubasaCrypto.MAX_PATHS))
            val heldTargets = maxOf(1, configuredPorts.size) + resolvedAlso.size
            val totalPaths = maxOf(requestedPaths, minOf(heldTargets, TsubasaCrypto.MAX_PATHS))

            var winAddr: InetAddress = baseAddr
            var firstSock: DatagramSocket? = null
            var firstPort: Int
            var chosenSite = trimmedLookName
            var chosenNth = dialNth
            var usedSparePort = false
            var promotedRunners = ArrayList<Pair<DatagramSocket, Int>>()
            var session: TsubasaSession
            var rttNanos: Long

            try {
                if (isLookQuic) {
                    if (!sites.lookRateLimiter.acquireBlocking(isCancelled)) {
                        throw TsubasaEngineException("连接已取消")
                    }
                    if (configuredPorts.size > 1) {
                        val targets = configuredPorts.mapIndexed { idx, p ->
                            val portNames = sites.namesForPort("quic", trimmedLookName, psk, canonicalServer, p, unansweredLookHellos)
                            Triple(p, portNames[Math.floorMod(dialNth + idx, portNames.size)], idx > 0)
                        }
                        val race = raceLookPorts(
                            baseAddr = baseAddr,
                            targets = targets,
                            psk = psk,
                            sites = sites,
                            serverKey = serverKey,
                            hello = hello,
                            caps = announcedCaps,
                            timeoutSeconds = timeoutSeconds,
                            isCancelled = isCancelled,
                            protector = protector,
                            onRaceResolved = onRaceResolved
                        )
                        firstSock = race.socket
                        firstPort = race.port
                        chosenSite = race.site
                        chosenNth = dialNth + race.targetIndex
                        usedSparePort = race.isSpare
                        session = race.session
                        rttNanos = race.rttNanos
                    } else {
                        val primaryPort = configuredPorts.firstOrNull()
                            ?: preferredPort?.takeIf { it in 1..65535 }
                            ?: effectiveHopRange?.let { randomPort(it) }
                            ?: endpoint.port
                        val candidateNames = sites.namesForPort("quic", trimmedLookName, psk, canonicalServer, primaryPort, unansweredLookHellos)
                        val primarySite = candidateNames[Math.floorMod(dialNth, candidateNames.size)]
                        val altPort = if (configuredPorts.isEmpty()) besidePort?.takeIf { it in 1..65535 && it != primaryPort } else null

                        if (altPort != null) {
                            val altNames = sites.namesForPort("quic", trimmedLookName, psk, canonicalServer, altPort, unansweredLookHellos)
                            val altSite = altNames[Math.floorMod(dialNth + 1, altNames.size)]
                            val race = raceLookPorts(
                                baseAddr = baseAddr,
                                targets = listOf(Triple(primaryPort, primarySite, false), Triple(altPort, altSite, true)),
                                psk = psk,
                                sites = sites,
                                serverKey = serverKey,
                                hello = hello,
                                caps = announcedCaps,
                                timeoutSeconds = timeoutSeconds,
                                isCancelled = isCancelled,
                                protector = protector,
                                onRaceResolved = onRaceResolved
                            )
                            firstSock = race.socket
                            firstPort = race.port
                            chosenSite = race.site
                            chosenNth = if (race.isSpare) dialNth + 1 else dialNth
                            usedSparePort = race.isSpare
                            session = race.session
                            rttNanos = race.rttNanos
                        } else {
                            firstPort = primaryPort
                            chosenSite = primarySite
                            val sock = UDPSocketSlot.dialRaw(baseAddr, firstPort, protector)
                            firstSock = sock
                            val res = performMimicHandshake(
                                sock = sock,
                                psk = psk,
                                serverName = primarySite,
                                targetAddrPort = Sites.formatAddrPort(baseAddr, firstPort),
                                sites = sites,
                                serverKey = serverKey,
                                hello = hello,
                                caps = announcedCaps,
                                timeoutSeconds = timeoutSeconds,
                                isCancelled = isCancelled,
                                pathJoin = null
                            )
                            session = res.first
                            rttNanos = res.second
                        }
                    }
                } else if (pqEnabled && allowCap312) {
                    // v313.05 1-RTT PQ InPieces + 4-port racing (asksFrom=4, asksMost=8, askGap=4ms)
                    // with automatic runner-up promotion and clean 2-RTT fallback for <=312.25 servers.
                    val race = performRacedPiecesHandshake(
                        baseAddr = baseAddr,
                        basePort = endpoint.port,
                        serverPorts = configuredPorts,
                        resolvedAlso = resolvedAlso,
                        hopRange = effectiveHopRange,
                        psk = psk,
                        shaper = shaper,
                        caps = announcedCaps,
                        keepPaths = totalPaths,
                        timeoutSeconds = timeoutSeconds,
                        isCancelled = isCancelled,
                        protector = protector
                    )
                    session = race.session
                    rttNanos = race.rttNanos
                    winAddr = race.winAddr
                    firstSock = race.winSocket
                    firstPort = race.winPort
                    promotedRunners = race.runners
                } else {
                    val tryPorts = if (configuredPorts.isNotEmpty()) {
                        configuredPorts
                    } else {
                        listOf(effectiveHopRange?.let { randomPort(it) } ?: endpoint.port)
                    }
                    var lastErr: Exception? = null
                    var connectedSock: DatagramSocket? = null
                    var connectedPort = tryPorts.first()
                    var connectedRes: Pair<TsubasaSession, Long>? = null
                    val perPortTimeout = if (tryPorts.size > 1) maxOf(1.5, timeoutSeconds / tryPorts.size) else timeoutSeconds
                    for (p in tryPorts) {
                        var s: DatagramSocket? = null
                        try {
                            s = UDPSocketSlot.dialRaw(baseAddr, p, protector)
                            val r = performHandshake(
                                sock = s,
                                psk = psk,
                                shaper = shaper,
                                caps = announcedCaps,
                                timeoutSeconds = perPortTimeout,
                                isCancelled = isCancelled
                            )
                            connectedSock = s
                            connectedPort = p
                            connectedRes = r
                            break
                        } catch (e: Exception) {
                            try { s?.close() } catch (_: Exception) {}
                            lastErr = e
                        }
                    }
                    val res = connectedRes ?: throw (lastErr ?: TsubasaEngineException("握手超时，服务器无响应"))
                    firstPort = connectedPort
                    firstSock = connectedSock
                    session = res.first
                    rttNanos = res.second
                }

                val winSock = firstSock!!
                val rttMs = maxOf(1, (rttNanos * 1e-6).roundToInt())

                val isShort = session.hasCapability(TsubasaCrypto.CAP_312)
                val activeShaper: WireShaper? = when {
                    isLookQuic -> {
                        val ds = (shaper as? MimicDataShaper) ?: MimicDataShaper(psk, client = true)
                        if (isShort) ds.short() else ds
                    }
                    shaper is Obfuscator -> if (isShort) shaper.short() else shaper
                    else -> shaper
                }

                val link = makeLink(session, rttNanos, activeShaper)

                // Layer 1 Short-MTU: query local interface MTU and apply link.fits() before sending.
                val localMtu = UDPSocketSlot.routeMTU(winSock)
                if (localMtu >= 576) {
                    val ipOverhead = if (winAddr is Inet6Address) 48 else 28
                    val wireCap = localMtu - ipOverhead
                    if (wireCap >= ReachProber.REACH_MIN) {
                        link.fits(wireCap)
                    }
                }

                if (link.pqPending) {
                    // Fallback 2-RTT PQ upgrade (for <=312.25 servers or non-pieces handshakes).
                    upgradeLinkUDP(winSock, activeShaper, link, rttNanos, isCancelled)
                } else if (!isLookQuic && session.isUpgraded) {
                    // v313.05 post-1-RTT-PQ confirmation (`link.Here(true)`): informs responder of winning
                    // port and seeds RTT estimate under PQ phase-1 keys.
                    try {
                        val herePkt = link.here(want = true)
                        val wireHere = activeShaper?.wrap(herePkt) ?: herePkt
                        winSock.send(DatagramPacket(wireHere, wireHere.size))
                    } catch (_: Exception) {}
                }

                val useCapBack = isLookQuic && allowCapBack && session.hasCapability(TsubasaCrypto.CAP_BACK)
                val peerElsewhere = session.peerAnnounced(TsubasaCrypto.CAP_ELSEWHERE)
                val slots = ArrayList<UDPPathSlot>(totalPaths)

                if (useCapBack) {
                    for ((s, _) in promotedRunners) {
                        try { s.close() } catch (_: Exception) {}
                    }
                    promotedRunners.clear()
                    val extraTargets = ArrayList<Pair<InetAddress, Int>>(maxOf(0, totalPaths - 1))
                    for (p in configuredPorts) {
                        if (p == firstPort) continue
                        if (extraTargets.size >= totalPaths - 1) break
                        extraTargets.add(baseAddr to p)
                    }
                    for (target in resolvedAlso) {
                        if (extraTargets.size >= totalPaths - 1) break
                        extraTargets.add(target)
                    }
                    var portIdx = 0
                    while (extraTargets.size < totalPaths - 1) {
                        val p = when {
                            configuredPorts.isNotEmpty() -> configuredPorts[portIdx++ % configuredPorts.size]
                            effectiveHopRange != null -> randomPort(effectiveHopRange)
                            else -> firstPort
                        }
                        extraTargets.add(baseAddr to p)
                    }
                    val path0Shaper = (activeShaper as? MimicDataShaper)
                        ?: MimicDataShaper(psk, client = true).let { if (isShort) it.short() else it }
                    slots.add(
                        LookFlowSlot(
                            remoteAddr = baseAddr,
                            initialPort = firstPort,
                            pathIndex = 0,
                            psk = psk.copyOf(),
                            givenLookName = trimmedLookName,
                            canonicalServer = canonicalServer,
                            serverKey = serverKey,
                            hello = hello,
                            caps = announcedCaps,
                            session = session,
                            link = link,
                            flowOverMs = flowOverMs,
                            sites = sites,
                            dialNth = chosenNth,
                            peerElsewhere = peerElsewhere,
                            serverPorts = configuredPorts,
                            protector = protector,
                            scheduler = scheduler,
                            onDatagramBatch = effectiveBatch,
                            onSessionGone = onSessionGone,
                            onFlowBack = onFlowBack,
                            initialSocket = winSock,
                            initialShaper = path0Shaper,
                            initialSite = chosenSite
                        )
                    )
                    for (idx in extraTargets.indices) {
                        val (targetAddr, targetPort) = extraTargets[idx]
                        val pathIdx = idx + 1
                        try {
                            slots.add(
                                LookFlowSlot(
                                    remoteAddr = targetAddr,
                                    initialPort = targetPort,
                                    pathIndex = pathIdx,
                                    psk = psk.copyOf(),
                                    givenLookName = trimmedLookName,
                                    canonicalServer = canonicalServer,
                                    serverKey = serverKey,
                                    hello = hello,
                                    caps = announcedCaps,
                                    session = session,
                                    link = link,
                                    flowOverMs = flowOverMs,
                                    sites = sites,
                                    dialNth = chosenNth,
                                    peerElsewhere = peerElsewhere,
                                    serverPorts = if (targetAddr == baseAddr) configuredPorts else emptyList(),
                                    protector = protector,
                                    scheduler = scheduler,
                                    onDatagramBatch = effectiveBatch,
                                    onSessionGone = onSessionGone,
                                    onFlowBack = onFlowBack,
                                    initialSocket = null,
                                    initialShaper = null
                                )
                            )
                        } catch (_: Exception) {
                            break
                        }
                    }
                } else {
                    val extraSocks = ArrayList<Triple<DatagramSocket, Int, Int>>(maxOf(0, totalPaths - 1))
                    var nextPathIdx = 1
                    // Promote winning-host runner-up sockets directly as paths 1..k (0-RTT promotion).
                    for ((rs, rp) in promotedRunners) {
                        if (extraSocks.size >= totalPaths - 1) {
                            try { rs.close() } catch (_: Exception) {}
                        } else {
                            extraSocks.add(Triple(rs, rp, nextPathIdx))
                            nextPathIdx += 1
                        }
                    }
                    promotedRunners.clear()

                    // Hold each remaining explicit `serverPorts` port from the start (`v313.91`).
                    for (p in configuredPorts) {
                        if (extraSocks.size >= totalPaths - 1) break
                        if (p == firstPort || extraSocks.any { it.second == p }) continue
                        try {
                            val s = UDPSocketSlot.dialRaw(baseAddr, p, protector)
                            extraSocks.add(Triple(s, p, nextPathIdx))
                            nextPathIdx += 1
                        } catch (_: Exception) {}
                    }

                    // Dial any remaining paths (e.g. `also=` addresses or remaining requested paths).
                    for (target in resolvedAlso) {
                        if (extraSocks.size >= totalPaths - 1) break
                        if (target.first == winAddr && extraSocks.isNotEmpty()) continue
                        try {
                            val s = UDPSocketSlot.dialRaw(target.first, target.second, protector)
                            extraSocks.add(Triple(s, target.second, nextPathIdx))
                            nextPathIdx += 1
                        } catch (_: Exception) {}
                    }
                    var portIdx = 0
                    while (extraSocks.size < totalPaths - 1) {
                        val p = when {
                            configuredPorts.isNotEmpty() -> configuredPorts[portIdx++ % configuredPorts.size]
                            effectiveHopRange != null -> randomPort(effectiveHopRange)
                            else -> firstPort
                        }
                        try {
                            val s = UDPSocketSlot.dialRaw(winAddr, p, protector)
                            extraSocks.add(Triple(s, p, nextPathIdx))
                            nextPathIdx += 1
                        } catch (_: Exception) {
                            break
                        }
                    }

                    if (isLookQuic && extraSocks.isNotEmpty()) {
                        val withinSec = maxOf(0.3, (2.0 * rttNanos * 1e-9) + 0.3)
                        val latch = CountDownLatch(extraSocks.size)
                        for ((extraSock, extraPort, pathIdx) in extraSocks) {
                            val pathSite = sites.siteOf(
                                given = trimmedLookName,
                                psk = psk,
                                server = canonicalServer,
                                peerElsewhere = peerElsewhere,
                                path = pathIdx,
                                nth = chosenNth
                            )
                            val extraAddrPort = Sites.formatAddrPort(extraSock.inetAddress ?: winAddr, extraPort)
                            Thread({
                                try {
                                    performMimicHandshake(
                                        sock = extraSock,
                                        psk = psk,
                                        serverName = pathSite,
                                        targetAddrPort = extraAddrPort,
                                        sites = sites,
                                        serverKey = serverKey,
                                        hello = hello,
                                        caps = announcedCaps,
                                        timeoutSeconds = withinSec,
                                        isCancelled = isCancelled,
                                        pathJoin = PathJoin(session.id, pathIdx)
                                    )
                                } catch (_: Exception) {
                                } finally {
                                    try { extraSock.soTimeout = 0 } catch (_: Exception) {}
                                    latch.countDown()
                                }
                            }, "yamabiko-pathjoin-$pathIdx").apply {
                                isDaemon = true
                                start()
                            }
                        }
                        latch.await((withinSec * 1000.0).toLong() + 500L, TimeUnit.MILLISECONDS)
                    }

                    slots.add(UDPSocketSlot(winSock, firstPort, 0, activeShaper, effectiveBatch))
                    for ((s, p, pathIdx) in extraSocks) {
                        slots.add(UDPSocketSlot(s, p, pathIdx, activeShaper, effectiveBatch))
                    }
                }

                val wire = UDPMultiPath(
                    baseAddr = winAddr,
                    hopRange = effectiveHopRange,
                    hopIntervalSeconds = hopIntervalSeconds,
                    shaper = activeShaper,
                    lookQuic = isLookQuic,
                    capBack = useCapBack,
                    psk = psk.copyOf(),
                    lookName = trimmedLookName,
                    canonicalServer = canonicalServer,
                    serverKey = serverKey,
                    hello = hello,
                    session = session,
                    link = link,
                    caps = announcedCaps,
                    flowOverMs = flowOverMs,
                    sites = sites,
                    dialNth = chosenNth,
                    peerElsewhere = peerElsewhere,
                    serverPorts = configuredPorts,
                    initialRttNanos = rttNanos,
                    protector = protector,
                    scheduler = scheduler,
                    logger = logger,
                    onDatagramBatch = effectiveBatch,
                    onSessionGone = onSessionGone,
                    onFlowBack = onFlowBack,
                    hasAlso = resolvedAlso.isNotEmpty() || configuredPorts.size > 1,
                    initialSlots = slots
                )
                return DialResult(
                    session = session,
                    link = link,
                    wire = wire,
                    activeShaper = activeShaper,
                    rttMs = rttMs,
                    rttNanos = rttNanos,
                    canonicalServer = canonicalServer,
                    activePort = firstPort,
                    activeTargetAddrPort = Sites.formatAddrPort(winAddr, firstPort),
                    activeSite = chosenSite,
                    usedSparePort = usedSparePort
                )
            } catch (e: Exception) {
                try { firstSock?.close() } catch (_: Exception) {}
                for ((rs, _) in promotedRunners) {
                    try { rs.close() } catch (_: Exception) {}
                }
                throw e
            }
        }

        private class RaceResult(
            val session: TsubasaSession,
            val rttNanos: Long,
            val winAddr: InetAddress,
            val winSocket: DatagramSocket,
            val winPort: Int,
            val runners: ArrayList<Pair<DatagramSocket, Int>>
        )

        private class AskSlot(
            val askIdx: Int,
            val hostIdx: Int,
            val addr: InetAddress,
            val port: Int,
            val socket: DatagramSocket
        ) {
            val heard = AtomicInteger(0)
            var reader: Thread? = null
        }

        private class HostRaceState(
            val hostIdx: Int,
            val addr: InetAddress,
            val slots: MutableList<AskSlot> = ArrayList(),
            val attempts: MutableList<Pair<TsubasaInitiator, Long>> = ArrayList(),
            var partInit: TsubasaInitiator? = null,
            var partRttNanos: Long = 0L,
            var partNextAtNanos: Long = 0L,
            var partDeadlineNanos: Long = 0L
        ) {
            fun bestSlot(): AskSlot {
                var best = slots[0]
                for (i in 1 until slots.size) {
                    val s = slots[i]
                    val sh = s.heard.get()
                    val bh = best.heard.get()
                    if (sh > bh || (sh == bh && s.askIdx < best.askIdx)) {
                        best = s
                    }
                }
                return best
            }
        }

        /**
         * 1-RTT PQ `InPieces` + 4-port racing (`asksFrom=4`, `asksMost=8`, `askGap=4ms`) matching
         * Go `relay/askports.go` + `relay/relay.go:2852-3095` (v313.05).
         */
        private fun performRacedPiecesHandshake(
            baseAddr: InetAddress,
            basePort: Int,
            serverPorts: List<Int>,
            resolvedAlso: List<Pair<InetAddress, Int>>,
            hopRange: IntRange?,
            psk: ByteArray,
            shaper: WireShaper?,
            caps: Long,
            keepPaths: Int,
            timeoutSeconds: Double,
            isCancelled: () -> Boolean,
            protector: ((DatagramSocket) -> Boolean)?
        ): RaceResult {
            val places = ArrayList<Pair<InetAddress, Int>>()
            if (serverPorts.isNotEmpty()) {
                for (p in serverPorts) places.add(baseAddr to p)
            } else {
                places.add(baseAddr to basePort)
            }
            for (p in resolvedAlso) {
                if (places.none { it.first == p.first && it.second == p.second }) {
                    places.add(p)
                }
            }
            val uniqueHosts = ArrayList<InetAddress>()
            for ((a, _) in places) {
                if (uniqueHosts.none { it == a }) uniqueHosts.add(a)
            }
            val hostStates = Array(uniqueHosts.size) { idx -> HostRaceState(idx, uniqueHosts[idx]) }
            val askCount = maxOf(minOf(ASKS_FROM * uniqueHosts.size, ASKS_MOST), minOf(places.size, ASKS_MOST))
            val allSlots = ArrayList<AskSlot>(askCount)
            val stopReaders = AtomicBoolean(false)
            val rxQueue = LinkedBlockingQueue<Pair<Int, ByteArray>>()
            val anyHeard = AtomicBoolean(false)

            var success = false
            try {
                for (i in 0 until askCount) {
                    val place = places[i % places.size]
                    val targetPort = if (place.first == baseAddr && hopRange != null) randomPort(hopRange) else place.second
                    val sock = try {
                        UDPSocketSlot.dialRaw(place.first, targetPort, protector)
                    } catch (e: Exception) {
                        if (allSlots.isEmpty()) throw e
                        continue
                    }
                    try { sock.soTimeout = 15 } catch (_: Exception) {}
                    val hIdx = uniqueHosts.indexOfFirst { it == place.first }.coerceAtLeast(0)
                    val slot = AskSlot(i, hIdx, place.first, targetPort, sock)
                    allSlots.add(slot)
                    hostStates[hIdx].slots.add(slot)
                }

                for (slot in allSlots) {
                    val t = Thread({
                        val buf = ByteArray(2048)
                        val pkt = DatagramPacket(buf, buf.size)
                        while (!stopReaders.get()) {
                            try {
                                pkt.length = buf.size
                                slot.socket.receive(pkt)
                                val len = pkt.length
                                if (len <= 0) continue
                                val resp = if (shaper != null) {
                                    shaper.unwrap(buf, 0, len) ?: continue
                                } else {
                                    buf.copyOf(len)
                                }
                                anyHeard.set(true)
                                rxQueue.offer(slot.askIdx to resp)
                            } catch (_: SocketTimeoutException) {
                                continue
                            } catch (_: Exception) {
                                if (stopReaders.get()) break
                            }
                        }
                    }, "yamabiko-race-rx-${slot.askIdx}").apply {
                        isDaemon = true
                        start()
                    }
                    slot.reader = t
                }

                fun sendPiecesOn(slot: AskSlot, init: TsubasaInitiator, count: Int) {
                    for (k in 0 until count) {
                        val hello = init.makeHello()
                        val wire = shaper?.wrap(hello) ?: hello
                        try {
                            slot.socket.send(DatagramPacket(wire, wire.size))
                        } catch (_: Exception) {}
                    }
                }

                val deadlineNanos = System.nanoTime() + (timeoutSeconds * 1_000_000_000.0).toLong()
                var retryWaitMs = 250L
                var nextRetryNanos = 0L

                while (System.nanoTime() < deadlineNanos) {
                    if (isCancelled()) throw TsubasaEngineException("连接已取消")
                    val now = System.nanoTime()

                    // Handle partial NeedMore retransmissions first (`pqWait(rtt)`).
                    var anyPartialActive = false
                    for (hs in hostStates) {
                        val pInit = hs.partInit
                        if (pInit != null) {
                            if (now >= hs.partDeadlineNanos) {
                                hs.partInit = null
                            } else {
                                anyPartialActive = true
                                if (now >= hs.partNextAtNanos && hs.slots.isNotEmpty()) {
                                    sendPiecesOn(hs.bestSlot(), pInit, pInit.piecesCount)
                                    hs.partNextAtNanos = now + TsubasaLink.pqWaitNanos(hs.partRttNanos)
                                }
                            }
                        }
                    }

                    // Launch initial or retry wave across all racing sockets when no partial response is pending.
                    if (!anyPartialActive && now >= nextRetryNanos) {
                        val waveInits = Array(hostStates.size) { hIdx ->
                            if (hostStates[hIdx].slots.isEmpty()) null
                            else TsubasaInitiator(psk, caps = caps).inPieces()
                        }
                        val sentAt = System.nanoTime()
                        for (hIdx in hostStates.indices) {
                            val init = waveInits[hIdx] ?: continue
                            val hs = hostStates[hIdx]
                            hs.attempts.add(init to sentAt)
                            while (hs.attempts.size > 16) {
                                val evicted = hs.attempts.removeAt(0)
                                evicted.first.destroy()
                            }
                        }
                        for (sIdx in allSlots.indices) {
                            if (sIdx > 0 && anyHeard.get()) break
                            val slot = allSlots[sIdx]
                            val init = waveInits[slot.hostIdx] ?: continue
                            sendPiecesOn(slot, init, init.piecesCount)
                            if (sIdx + 1 < allSlots.size && !anyHeard.get()) {
                                val stagger = Random.nextLong(0L, ASK_GAP_MS + 1L)
                                if (stagger > 0L) {
                                    try { Thread.sleep(stagger) } catch (_: InterruptedException) { break }
                                }
                            }
                        }
                        nextRetryNanos = minOf(deadlineNanos, System.nanoTime() + retryWaitMs * 1_000_000L)
                        retryWaitMs = minOf(retryWaitMs * 2L, 2000L)
                    }

                    var waitUntil = deadlineNanos
                    if (!anyPartialActive) waitUntil = minOf(waitUntil, nextRetryNanos)
                    for (hs in hostStates) {
                        if (hs.partInit != null) {
                            waitUntil = minOf(waitUntil, hs.partNextAtNanos, hs.partDeadlineNanos)
                        }
                    }
                    val pollMs = maxOf(1L, minOf(25L, (waitUntil - System.nanoTime()) / 1_000_000L))
                    val item = rxQueue.poll(pollMs, TimeUnit.MILLISECONDS) ?: continue

                    val slot = allSlots.firstOrNull { it.askIdx == item.first } ?: continue
                    val hs = hostStates[slot.hostIdx]
                    val resp = item.second
                    val recvNow = System.nanoTime()

                    for (i in hs.attempts.indices.reversed()) {
                        val (att, attSentAt) = hs.attempts[i]
                        try {
                            val sess = att.finish(resp)
                            slot.heard.incrementAndGet()
                            val rtt = maxOf(1_000L, recvNow - attSentAt)

                            // Stop racing readers cleanly before handing promoted sockets to UDPSocketSlot.
                            stopReaders.set(true)
                            // Choose promoted runner-ups of winning host (sorted by heard DESC, askIdx ASC).
                            val keepRunners = if (sess.isUpgraded) maxOf(0, keepPaths - 1) else 0
                            val candidates = hs.slots.filter { it !== slot }
                                .sortedWith(compareByDescending<AskSlot> { it.heard.get() }.thenBy { it.askIdx })
                            val promoted = candidates.take(keepRunners)
                            val promotedSet = HashSet<AskSlot>(1 + promoted.size).apply {
                                add(slot)
                                addAll(promoted)
                            }
                            for (other in allSlots) {
                                if (!promotedSet.contains(other)) {
                                    try { other.socket.close() } catch (_: Exception) {}
                                }
                            }
                            for (kept in promotedSet) {
                                try { kept.reader?.join(200L) } catch (_: InterruptedException) {}
                                try { kept.socket.soTimeout = 0 } catch (_: Exception) {}
                            }
                            for (h in hostStates) {
                                for ((a, _) in h.attempts) {
                                    if (a !== att) a.destroy()
                                }
                            }
                            val runnerList = ArrayList<Pair<DatagramSocket, Int>>(promoted.size)
                            for (p in promoted) runnerList.add(p.socket to p.port)
                            success = true
                            return RaceResult(sess, rtt, slot.addr, slot.socket, slot.port, runnerList)
                        } catch (_: TsubasaCryptoException.NeedMore) {
                            slot.heard.incrementAndGet()
                            if (hs.partInit == null) {
                                val rtt = maxOf(1_000L, recvNow - attSentAt)
                                hs.partInit = att
                                hs.partRttNanos = rtt
                                hs.partNextAtNanos = recvNow + TsubasaLink.pqWaitNanos(rtt)
                                hs.partDeadlineNanos = recvNow + PQ_TIMEOUT_NANOS
                            }
                            break
                        } catch (_: TsubasaCryptoException.AuthFailed) {
                            continue
                        } catch (_: TsubasaCryptoException.ShortPacket) {
                            continue
                        } catch (u: TsubasaCryptoException.UnsupportedVersion) {
                            throw TsubasaEngineException(
                                "协议版本不兼容：服务端支持 v${u.peerMin}..v${u.peerMax}，客户端需要 Wire v2（请同步更新服务端或客户端）",
                                u
                            )
                        } catch (e: Exception) {
                            throw TsubasaEngineException("握手失败: ${e.message}", e)
                        }
                    }
                }
                throw TsubasaEngineException("握手超时，服务器无响应")
            } finally {
                if (!success) {
                    stopReaders.set(true)
                    for (slot in allSlots) {
                        try { slot.socket.close() } catch (_: Exception) {}
                    }
                    for (hs in hostStates) {
                        for ((att, _) in hs.attempts) att.destroy()
                    }
                }
            }
        }

        private fun upgradeLinkUDP(
            sock: DatagramSocket,
            shaper: WireShaper?,
            link: TsubasaLink,
            rttNanos: Long,
            isCancelled: () -> Boolean
        ) {
            val first = link.pqInitiate()
            if (!link.pqPending) return

            fun sendAll(wires: List<ByteArray>) {
                for (w in wires) {
                    val out = shaper?.wrap(w) ?: w
                    try {
                        sock.send(DatagramPacket(out, out.size))
                    } catch (e: Exception) {
                        throw TsubasaEngineException("后量子交换 UDP 发送失败: ${e.message}", e)
                    }
                }
            }

            sendAll(first)

            val waitNanos = TsubasaLink.pqWaitNanos(rttNanos)
            val start = System.nanoTime()
            val endNanos = start + PQ_TIMEOUT_NANOS
            var nextTickNanos = start + waitNanos
            val recvBuf = ByteArray(2048)
            val rxPkt = DatagramPacket(recvBuf, recvBuf.size)

            while (link.pqPending) {
                if (isCancelled()) throw TsubasaEngineException("连接已取消")
                link.pqErr()?.let { err ->
                    throw TsubasaEngineException("后量子密钥交换失败: ${err.message}", err)
                }
                val now = System.nanoTime()
                if (now >= endNanos) {
                    throw TsubasaEngineException("后量子密钥交换超时（未在 8s 内收到完整密文）")
                }
                if (now >= nextTickNanos) {
                    sendAll(link.pqTick())
                    nextTickNanos = now + waitNanos
                }
                val untilNanos = minOf(nextTickNanos, endNanos)
                val remMs = maxOf(1, minOf(60, ((untilNanos - System.nanoTime()) / 1_000_000L).toInt()))
                try {
                    sock.soTimeout = remMs
                    rxPkt.length = recvBuf.size
                    sock.receive(rxPkt)
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (e: Exception) {
                    throw TsubasaEngineException("后量子交换 UDP 接收失败: ${e.message}", e)
                }
                val len = rxPkt.length
                if (len <= 0) continue
                val inner = if (shaper != null) {
                    shaper.unwrap(recvBuf, 0, len) ?: continue
                } else {
                    recvBuf.copyOf(len)
                }
                val evs = try {
                    link.decode(inner)
                } catch (_: Exception) {
                    continue
                }
                for (ev in evs) {
                    if (ev is LinkEvent.Reply) {
                        sendAll(ev.wires)
                    }
                }
            }
        }

        private class LookRaceOutcome(
            val socket: DatagramSocket,
            val port: Int,
            val site: String,
            val isSpare: Boolean,
            val targetIndex: Int,
            val session: TsubasaSession,
            val rttNanos: Long
        )

        /**
         * Races 2..N UDP ports in parallel with distinct cover SNIs (`relay/relay.go:dialServer`,
         * `v313.91` multi-port `ports=` + `CapElsewhere`). First port to answer wins immediately;
         * remaining attempts drain in background and close cleanly.
         */
        private fun raceLookPorts(
            baseAddr: InetAddress,
            targets: List<Triple<Int, String, Boolean>>,
            psk: ByteArray,
            sites: Sites,
            serverKey: String,
            hello: String,
            caps: Long,
            timeoutSeconds: Double,
            isCancelled: () -> Boolean,
            protector: ((DatagramSocket) -> Boolean)?,
            onRaceResolved: ((primaryFailedAfterSpareWin: Boolean) -> Unit)?
        ): LookRaceOutcome {
            val n = targets.size
            val results = LinkedBlockingQueue<Result<LookRaceOutcome>>(n)
            val stopNonPrimary = AtomicBoolean(false)

            for ((idx, triple) in targets.withIndex()) {
                val (port, site, isSpare) = triple
                Thread({
                    var sock: DatagramSocket? = null
                    try {
                        sock = UDPSocketSlot.dialRaw(baseAddr, port, protector)
                        val (sess, rtt) = performMimicHandshake(
                            sock = sock,
                            psk = psk,
                            serverName = site,
                            targetAddrPort = Sites.formatAddrPort(baseAddr, port),
                            sites = sites,
                            serverKey = serverKey,
                            hello = hello,
                            caps = caps,
                            timeoutSeconds = timeoutSeconds,
                            isCancelled = { isCancelled() || (isSpare && stopNonPrimary.get()) },
                            pathJoin = null
                        )
                        results.put(Result.success(LookRaceOutcome(sock, port, site, isSpare, idx, sess, rtt)))
                    } catch (e: Exception) {
                        try { sock?.close() } catch (_: Exception) {}
                        results.put(Result.failure(e))
                    }
                }, "yamabiko-look-race-$port").apply {
                    isDaemon = true
                    start()
                }
            }

            var firstErr: Throwable? = null
            var primaryFailed = false
            for (received in 0 until n) {
                val r = results.take()
                if (r.isSuccess) {
                    val winner = r.getOrThrow()
                    val remaining = n - received - 1
                    if (!winner.isSpare) {
                        stopNonPrimary.set(true)
                    }
                    if (remaining > 0) {
                        val alreadyPrimaryFailed = primaryFailed
                        Thread({
                            var anyPrimaryFailed = alreadyPrimaryFailed
                            try {
                                for (k in 0 until remaining) {
                                    val other = results.take()
                                    val loser = other.getOrNull()
                                    if (loser != null) {
                                        try { loser.socket.close() } catch (_: Exception) {}
                                    } else if (winner.isSpare) {
                                        anyPrimaryFailed = true
                                    }
                                }
                            } catch (_: Exception) {
                            } finally {
                                onRaceResolved?.invoke(winner.isSpare && anyPrimaryFailed)
                            }
                        }, "yamabiko-look-race-drain").apply {
                            isDaemon = true
                            start()
                        }
                    } else {
                        onRaceResolved?.invoke(winner.isSpare)
                    }
                    return winner
                } else {
                    if (firstErr == null) firstErr = r.exceptionOrNull()
                    primaryFailed = true
                }
            }
            onRaceResolved?.invoke(false)
            throw (firstErr ?: TsubasaEngineException("QUIC 拟态握手超时，服务器无响应"))
        }

        private fun performMimicHandshake(
            sock: DatagramSocket,
            psk: ByteArray,
            serverName: String,
            targetAddrPort: String = "",
            sites: Sites? = null,
            serverKey: String = "",
            hello: String = "",
            caps: Long,
            timeoutSeconds: Double,
            isCancelled: () -> Boolean,
            pathJoin: PathJoin?
        ): Pair<TsubasaSession, Long> {
            val oneKey = HelloCache.shouldUseOneKey(serverKey, hello)
            val (hs, initialFlight) = MimicClientHandshake.start(
                psk = psk,
                serverName = serverName,
                caps = caps,
                pathJoin = pathJoin,
                oneKey = oneKey
            )
            try {
                fun sendFlight(ds: List<ByteArray>) {
                    for (d in ds) {
                        try {
                            sock.send(DatagramPacket(d, d.size))
                        } catch (e: Exception) {
                            throw TsubasaEngineException("QUIC 拟态握手发送失败: ${e.message}", e)
                        }
                    }
                }

                val startNanos = System.nanoTime()
                val endNanos = startNanos + (timeoutSeconds * 1_000_000_000.0).toLong()
                if (sites != null && targetAddrPort.isNotEmpty()) {
                    sites.went(targetAddrPort, serverName)
                }
                sendFlight(initialFlight)

                var waitMs = LOOK_RESEND_MS
                var nextRetryNanos = startNanos + waitMs * 1_000_000L
                val recvBuf = ByteArray(2048)
                val rxPkt = DatagramPacket(recvBuf, recvBuf.size)

                while (true) {
                    if (isCancelled()) throw TsubasaEngineException("连接已取消")
                    val now = System.nanoTime()
                    if (now >= endNanos) {
                        if (pathJoin == null && serverKey.isNotEmpty()) {
                            HelloCache.recordUnanswered(serverKey)
                        }
                        throw TsubasaEngineException("QUIC 拟态握手超时，服务器无响应")
                    }
                    if (now >= nextRetryNanos) {
                        sendFlight(hs.resend())
                        waitMs *= 2L
                        nextRetryNanos = System.nanoTime() + waitMs * 1_000_000L
                    }
                    val targetNanos = minOf(nextRetryNanos, endNanos)
                    val remMs = maxOf(1, minOf(60, ((targetNanos - System.nanoTime()) / 1_000_000L).toInt()))
                    try {
                        sock.soTimeout = remMs
                        rxPkt.length = recvBuf.size
                        sock.receive(rxPkt)
                    } catch (_: SocketTimeoutException) {
                        continue
                    } catch (e: Exception) {
                        throw TsubasaEngineException("QUIC 拟态握手接收失败: ${e.message}", e)
                    }
                    val len = rxPkt.length
                    if (len <= 0) continue
                    val sess = try {
                        hs.receive(recvBuf.copyOf(len))
                    } catch (u: TsubasaCryptoException.UnsupportedVersion) {
                        throw TsubasaEngineException(
                            "协议版本不兼容：服务端支持 v${u.peerMin}..v${u.peerMax}，客户端需要 Wire v2（请同步更新服务端或客户端）",
                            u
                        )
                    } catch (e: Exception) {
                        throw TsubasaEngineException("QUIC 拟态握手失败: ${e.message}", e)
                    }
                    if (sess != null) {
                        val rttNanos = maxOf(1_000L, System.nanoTime() - startNanos)
                        if (sites != null && targetAddrPort.isNotEmpty()) {
                            sites.answered(targetAddrPort, serverName)
                        }
                        if (pathJoin == null && serverKey.isNotEmpty()) {
                            HelloCache.recordSuccess(serverKey, sess.peerAnnounced(TsubasaCrypto.CAP_TWO_KEYS))
                        }
                        try {
                            val second = hs.secondFlight()
                            if (second.isNotEmpty()) sendFlight(second)
                        } catch (_: Exception) {}
                        return sess to rttNanos
                    }
                }
            } finally {
                hs.destroy()
            }
        }

        private fun performHandshake(
            sock: DatagramSocket,
            psk: ByteArray,
            shaper: WireShaper?,
            caps: Long,
            timeoutSeconds: Double,
            isCancelled: () -> Boolean
        ): Pair<TsubasaSession, Long> {
            val deadlineNanos = System.nanoTime() + (timeoutSeconds * 1_000_000_000.0).toLong()
            var retryWaitMs = 250L
            val attempts = ArrayList<Pair<TsubasaInitiator, Long>>()
            val recvBuf = ByteArray(2048)
            val rxPkt = DatagramPacket(recvBuf, recvBuf.size)

            while (System.nanoTime() < deadlineNanos) {
                if (isCancelled()) throw TsubasaEngineException("连接已取消")
                val initiator = TsubasaInitiator(psk, caps = caps)
                val hello = initiator.makeHello()
                val wireHello = shaper?.wrap(hello) ?: hello
                try {
                    sock.send(DatagramPacket(wireHello, wireHello.size))
                } catch (e: Exception) {
                    throw TsubasaEngineException("UDP 发送失败: ${e.message}", e)
                }
                val sentAt = System.nanoTime()
                attempts.add(initiator to sentAt)

                val nextRetryNanos = minOf(deadlineNanos, sentAt + retryWaitMs * 1_000_000L)
                retryWaitMs = minOf(retryWaitMs * 2L, 2000L)

                while (System.nanoTime() < nextRetryNanos) {
                    if (isCancelled()) throw TsubasaEngineException("连接已取消")
                    val remMs = maxOf(1, minOf(60, ((nextRetryNanos - System.nanoTime()) / 1_000_000L).toInt()))
                    try {
                        sock.soTimeout = remMs
                        rxPkt.length = recvBuf.size
                        sock.receive(rxPkt)
                    } catch (_: SocketTimeoutException) {
                        continue
                    } catch (e: Exception) {
                        throw TsubasaEngineException("UDP 接收失败: ${e.message}", e)
                    }
                    val len = rxPkt.length
                    if (len <= 0) continue
                    val resp = if (shaper != null) {
                        shaper.unwrap(recvBuf, 0, len) ?: continue
                    } else {
                        recvBuf.copyOf(len)
                    }

                    for (i in attempts.indices.reversed()) {
                        val (att, attSentAt) = attempts[i]
                        try {
                            val sess = att.finish(resp)
                            val rttNanos = maxOf(1_000L, System.nanoTime() - attSentAt)
                            return sess to rttNanos
                        } catch (_: TsubasaCryptoException.AuthFailed) {
                            continue
                        } catch (_: TsubasaCryptoException.ShortPacket) {
                            continue
                        } catch (u: TsubasaCryptoException.UnsupportedVersion) {
                            throw TsubasaEngineException(
                                "协议版本不兼容：服务端支持 v${u.peerMin}..v${u.peerMax}，客户端需要 Wire v2（请同步更新服务端或客户端）",
                                u
                            )
                        } catch (e: Exception) {
                            throw TsubasaEngineException("握手失败: ${e.message}", e)
                        }
                    }
                }
            }
            throw TsubasaEngineException("握手超时，服务器无响应")
        }
    }
}
