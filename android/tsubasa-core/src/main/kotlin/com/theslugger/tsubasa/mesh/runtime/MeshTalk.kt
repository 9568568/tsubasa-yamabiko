// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh.runtime

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.mesh.MeshAddrPort
import com.theslugger.tsubasa.mesh.MeshID
import com.theslugger.tsubasa.mesh.MeshKind
import com.theslugger.tsubasa.mesh.MeshMap
import com.theslugger.tsubasa.stream.StreamConfig
import com.theslugger.tsubasa.stream.StreamConn
import com.theslugger.tsubasa.stream.StreamWireCodec
import com.theslugger.tsubasa.stream.TsubasaStream
import com.theslugger.tsubasa.wire.FrameCodec
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Talk stream token agreement & exit specification helpers matching Go `relay/talk.go` & `meshexit.go`.
 */
object MeshTalkTokens {
    const val A_TALK: Long = 1L shl 31
    const val BESIDE_IT: Long = 1L shl 30
    const val RESET_NOT_GIVEN: Int = StreamConn.RESET_NOT_GIVEN // 5

    const val TARGET_KEEPER = "tsubasa:"
    const val TARGET_THINGS = ":"
    const val TARGET_WHOLE = "ip:"
    const val UDP_PREFIX = "udp:"

    /** Exact Go `relay/talk.go:tokenOf`: sets bit 31, clears bit 30, maps low byte into `1..255`. */
    fun tokenOf(bits: Long): Long {
        val u = bits and 0xFFFF_FFFFL
        val mid = u and (A_TALK or BESIDE_IT or 0xFFL).inv()
        val low = 1L + ((u and 0xFFL) % 255L)
        return (A_TALK or mid or low) and 0xFFFF_FFFFL
    }

    /** Exact Go `relay/talk.go:named(lower, higher)`: main talk token from both peers' `FieldHave` halves. */
    fun named(lowerHalf: Long, higherHalf: Long): Long {
        val buf = ByteArray(8)
        FrameCodec.putBE32(buf, 0, lowerHalf and 0xFFFF_FFFFL)
        FrameCodec.putBE32(buf, 4, higherHalf and 0xFFFF_FFFFL)
        val h = MessageDigest.getInstance("SHA-256").digest(buf)
        val first32 = FrameCodec.readBE32(h, 0)
        return tokenOf(first32)
    }

    /** Computes main talk token symmetrically given both peers' IDs and halves. */
    fun mainToken(myId: MeshID, myHalf: Long, peerId: MeshID, peerHalf: Long): Long =
        if (myId < peerId) named(myHalf, peerHalf) else named(peerHalf, myHalf)

    /** Exact Go `relay/talk.go:besideOf(half)`: dedicated token for `BY>NAME.internal` forced-relay exits. */
    fun besideOf(half: Long, randomBits: Long = drawHalf()): Long {
        val raw = (((half and 0x3FFFL) shl 16) or (randomBits and 0xFFFFL))
        return (tokenOf(raw) or BESIDE_IT) and 0xFFFF_FFFFL
    }

    /** Exact Go `relay/talk.go:isOf(token, half)`. */
    fun isOf(token: Long, half: Long): Boolean =
        ((token ushr 16) and 0x3FFFL) == (half and 0x3FFFL)

    fun isBeside(token: Long): Boolean = (token and BESIDE_IT) != 0L

    fun drawHalf(): Long {
        val b = TsubasaCrypto.randomBytes(4)
        return FrameCodec.readBE32(b, 0)
    }
}

/**
 * Parsed mesh exit selector (`Direct`, `NAME.internal`, or `BY>NAME.internal`).
 */
data class MeshExitSpec(
    val exitName: String,
    val viaRelayName: String? = null
) {
    val wireString: String
        get() = if (viaRelayName.isNullOrBlank()) "$exitName.internal" else "$viaRelayName>$exitName.internal"

    val displayName: String
        get() = if (viaRelayName.isNullOrBlank()) "$exitName.internal" else "$viaRelayName > $exitName.internal"

    companion object {
        const val SUFFIX = ".internal"

        /** Parses `NAME.internal` or `BY>NAME.internal`; returns `null` if not a mesh exit. */
        fun parse(raw: String): MeshExitSpec? {
            val s = raw.trim().lowercase()
            if (!s.endsWith(SUFFIX)) return null
            val body = s.removeSuffix(SUFFIX)
            if (body.isEmpty()) return null
            val gt = body.indexOf('>')
            return if (gt > 0 && gt < body.lastIndex) {
                val by = body.substring(0, gt).trim()
                val exit = body.substring(gt + 1).trim()
                if (by.isEmpty() || exit.isEmpty()) null else MeshExitSpec(exit, by)
            } else if (gt < 0) {
                MeshExitSpec(body, null)
            } else null
        }
    }
}

/**
 * Parsed inbound mesh stream target classification (`relay/asked.go`).
 */
sealed class MeshStreamTarget {
    data class LocalPort(val port: Int, val udp: Boolean) : MeshStreamTarget()
    object Things : MeshStreamTarget()
    object Keeper : MeshStreamTarget()
    object WholeIP : MeshStreamTarget()
    data class RemoteHost(val host: String, val port: Int, val udp: Boolean) : MeshStreamTarget()
    data class Invalid(val raw: String) : MeshStreamTarget()

    companion object {
        fun parse(raw: String): MeshStreamTarget {
            when (raw) {
                MeshTalkTokens.TARGET_KEEPER -> return Keeper
                MeshTalkTokens.TARGET_THINGS -> return Things
                MeshTalkTokens.TARGET_WHOLE -> return WholeIP
            }
            val udp = raw.startsWith(MeshTalkTokens.UDP_PREFIX)
            val addr = if (udp) raw.removePrefix(MeshTalkTokens.UDP_PREFIX) else raw
            val host: String
            val portStr: String
            if (addr.startsWith("[")) {
                val close = addr.indexOf(']')
                if (close <= 0 || close + 1 >= addr.length || addr[close + 1] != ':') return Invalid(raw)
                host = addr.substring(1, close)
                portStr = addr.substring(close + 2)
            } else {
                val colon = addr.lastIndexOf(':')
                if (colon < 0) return Invalid(raw)
                host = addr.substring(0, colon)
                if (host.contains(':')) return Invalid(raw)
                portStr = addr.substring(colon + 1)
            }
            val port = portStr.toIntOrNull() ?: return Invalid(raw)
            if (port !in 1..65535) return Invalid(raw)
            return if (host.isEmpty()) LocalPort(port, udp) else RemoteHost(host, port, udp)
        }
    }
}

/**
 * Evaluates incoming stream target permissions against a [MeshMap] matching `relay/asked.go`.
 */
object MeshStreamAcl {
    fun authorize(map: MeshMap, from: MeshID, rawAddr: String): Boolean {
        return when (val t = MeshStreamTarget.parse(rawAddr)) {
            is MeshStreamTarget.Keeper -> map.may(from, MeshKind.ITS_KEEPER, rawAddr)
            is MeshStreamTarget.Things -> true // filtered per-port
            is MeshStreamTarget.WholeIP -> map.may(from, MeshKind.ITS_OWN, rawAddr) ||
                map.may(from, MeshKind.BEHIND_IT, rawAddr) ||
                map.may(from, MeshKind.OUT_OF_IT, rawAddr)
            is MeshStreamTarget.LocalPort -> map.may(from, MeshKind.ITS_OWN, rawAddr)
            is MeshStreamTarget.RemoteHost -> {
                val ap = MeshAddrPort.parse("${t.host}:${t.port}")
                val selfBehind = map.node(map.self).cert.behind
                val isBehind = ap != null && selfBehind.any { it.contains(ap.addr) }
                if (isBehind) {
                    map.may(from, MeshKind.BEHIND_IT, rawAddr)
                } else {
                    if (ap != null && !ap.addr.isPublicOpen) false
                    else map.may(from, MeshKind.OUT_OF_IT, rawAddr)
                }
            }
            is MeshStreamTarget.Invalid -> false
        }
    }
}

/**
 * Bidirectional stream talk between this node and [peerId] (`relay/talk.go`).
 * Survives session failovers (`goOn`) and supports both `open()` and `accept()` concurrently.
 */
class MeshTalk(
    val peerId: MeshID,
    val token: Long,
    val isClient: Boolean,
    val isBeside: Boolean = MeshTalkTokens.isBeside(token),
    var peerHalf: Long = 0L,
    sendPacket: (ByteArray, Boolean) -> Boolean,
    maxPacket: () -> Int,
    owedBytes: () -> Int = { 0 },
    streamWindow: Long = NON_EXIT_STREAM_WINDOW,
    connWindow: Long = NON_EXIT_CONN_WINDOW,
    sendBuffer: Int = NON_EXIT_SEND_BUFFER,
    onAccept: ((MeshID, TsubasaStream) -> Unit)? = null,
    log: ((String) -> Unit)? = null
) {
    companion object {
        const val NON_EXIT_STREAM_WINDOW: Long = 1L shl 20
        const val NON_EXIT_CONN_WINDOW: Long = 2L shl 20
        const val NON_EXIT_SEND_BUFFER: Int = 1 shl 20
        const val EXIT_STREAM_WINDOW: Long = 4L shl 20
        const val EXIT_CONN_WINDOW: Long = 16L shl 20
        const val EXIT_SEND_BUFFER: Int = 4 shl 20
    }

    val bytesUp = AtomicLong(0L)
    val bytesDown = AtomicLong(0L)
    private val closed = AtomicBoolean(false)
    private val sendFnRef = AtomicReference(sendPacket)
    private val maxPktRef = AtomicReference(maxPacket)
    private val owedRef = AtomicReference(owedBytes)
    private var acceptThread: Thread? = null

    val conn: StreamConn = StreamConn(
        StreamConfig(
            send = { pkt ->
                bytesUp.addAndGet(pkt.size.toLong())
                sendFnRef.get().invoke(pkt, false)
            },
            sendWithFiller = { pkt, filler ->
                if (!filler) bytesUp.addAndGet(pkt.size.toLong())
                sendFnRef.get().invoke(pkt, filler)
            },
            maxPacket = { maxPktRef.get().invoke() },
            owedBytes = { owedRef.get().invoke() },
            reads312 = { true },
            reads310 = { true },
            streamWindow = streamWindow,
            connWindow = connWindow,
            sendBuffer = sendBuffer,
            idleTimeoutSeconds = if (isBeside && !isClient) 120.0 else 0.0,
            keepaliveSeconds = 0.0,
            isClient = isClient,
            acceptPeerStreams = true,
            log = log
        )
    )

    init {
        if (onAccept != null) {
            acceptThread = Thread({
                while (!closed.get()) {
                    val st = try {
                        conn.accept(timeoutSeconds = 2.0)
                    } catch (_: Exception) {
                        if (closed.get() || conn.isClosed) break
                        continue
                    }
                    try {
                        onAccept(peerId, st)
                    } catch (_: Exception) {
                        st.reset(MeshTalkTokens.RESET_NOT_GIVEN)
                    }
                }
            }, "tsubasa-talk-${peerId.toHex().take(8)}").apply {
                isDaemon = true
                start()
            }
        }
    }

    /** Migrates this talk onto a new underlying peer session (`talk.goOn`). */
    fun migrateSession(
        sendPacket: (ByteArray, Boolean) -> Boolean,
        maxPacket: () -> Int,
        owedBytes: () -> Int = { 0 }
    ) {
        sendFnRef.set(sendPacket)
        maxPktRef.set(maxPacket)
        owedRef.set(owedBytes)
        conn.signal()
    }

    fun receive(packet: ByteArray) {
        bytesDown.addAndGet(packet.size.toLong())
        conn.receive(packet)
    }

    fun open(addr: String): TsubasaStream = conn.open(addr)

    fun close() {
        if (!closed.compareAndSet(false, true)) return
        conn.close()
        acceptThread?.interrupt()
        acceptThread = null
    }
}

/**
 * Framed UDP / `ip:` datagram pipe over a [TsubasaStream] using `StreamWireCodec.MeshDatagrams`
 * (`[0x00] || p` whole, `[seq][idx][count] || slice` fragmented).
 */
class MeshDatagramPipe(val stream: TsubasaStream, private val maxDatagramProvider: () -> Int) {
    private val seq = AtomicInteger(0)
    private val reasm = StreamWireCodec.MeshDatagrams.Reassembler()

    fun send(payload: ByteArray) {
        val frames = StreamWireCodec.MeshDatagrams.encode(payload, maxDatagramProvider()) {
            seq.incrementAndGet()
        }
        for (f in frames) {
            stream.sendDatagram(f)
        }
    }

    fun receive(timeoutSeconds: Double? = null): ByteArray {
        while (true) {
            val raw = stream.readDatagram(timeoutSeconds)
            if (raw.isEmpty()) return raw
            val assembled = reasm.feed(raw)
            if (assembled != null) return assembled
        }
    }

    fun close() = stream.close()
}
