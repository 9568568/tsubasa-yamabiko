// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.transport

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.fec.FECConstants
import com.theslugger.tsubasa.fec.FECMath
import com.theslugger.tsubasa.link.HARQConfig
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.LinkFields
import com.theslugger.tsubasa.link.PathEstimator
import com.theslugger.tsubasa.link.ReorderBuffer
import com.theslugger.tsubasa.link.SizeWindowCalibrator
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.mimic.MimicDataShaper
import com.theslugger.tsubasa.mimic.WireShaper
import com.theslugger.tsubasa.obfs.ObfsMode
import com.theslugger.tsubasa.obfs.Obfuscator
import com.theslugger.tsubasa.routing.LinkOnlyFilter
import com.theslugger.tsubasa.routing.NoHTTP3
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.stream.LocalTCPBridge
import com.theslugger.tsubasa.stream.StreamConfig
import com.theslugger.tsubasa.stream.StreamConn
import com.theslugger.tsubasa.stream.StreamException
import com.theslugger.tsubasa.stream.StreamPathDescriptor
import com.theslugger.tsubasa.stream.StreamStats
import com.theslugger.tsubasa.stream.StreamWireCodec
import com.theslugger.tsubasa.stream.StreamWireConstants
import com.theslugger.tsubasa.stream.TsubasaStream
import com.theslugger.tsubasa.wire.DropWindow
import com.theslugger.tsubasa.wire.FrameCodec
import com.theslugger.tsubasa.wire.ProbeSpec
import com.theslugger.tsubasa.wire.SizingParams
import com.theslugger.tsubasa.wire.SizingPolicy
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.random.Random

/**
 * Pure Kotlin `tsubasa-stealth` (**Wire Protocol v2**, upstream `v310.29`) VPN Tunnel Engine
 * for Android `VpnService` & JVM.
 *
 * - Hard-cut Wire v2 (`Version = 2`, `MinVersion = 2`) with clear `UnsupportedVersion` surfacing
 * - Piggybacked TLV `LinkFields` (`FieldReport`, `FieldSeen`, `FieldFEC`, `FieldShape`, `FieldEvery`, etc.)
 * - Unified per-path `PathEstimator` (receiver-clock delivery rate, OWD queue, BBR + Careful Resume)
 * - 4 Stream <-> Link contracts (`wantReports(250ms)`, `reportNow`, `wake=false` on STREAM, `filler=true`)
 * - 256-slot power-of-2 `ReorderBuffer` + statistical `10^-6` failover + strict **0 Hz** idle silence
 * - Async TCP/TLS `streamPulse` (`setLossless(5s)` + immediate reconnect when `sessionAge >= 200ms`)
 * - QUIC / DTLS / TLS / Plain AES-256-CTR obfuscation + make-before-break port hopping + Android Doze support
 */
class TsubasaEngine(
    logSink: ((String) -> Unit)? = null,
    private val udpProtector: ((DatagramSocket) -> Boolean)? = null,
    private val tcpProtector: ((Socket) -> Boolean)? = null,
    private val sites: Sites = Sites.default,
    private val dnsResolver: ((String) -> List<InetAddress>)? = null
) {
    companion object {
        const val ENGINE_VERSION = "3.5.8-kotlin+314.67"
        const val LOOK_QUIC_MAX_WIRE = 1250
        internal const val PASSTHROUGH_RAW_MAX_IP = 1280
        private const val MAX_IN_FLIGHT_TX_BATCHES = 4
        private const val IDLE_QUIET_SECONDS = 5.5
        private const val STREAM_IDLE_SECONDS = 120.0
        private const val STREAM_IDLE_WAITS_SECONDS = 24.0 * 3600.0 // 24h under CapWaits (bit 18)
        private const val STREAM_KEEPALIVE_SECONDS = 20.0
        private const val LOOK_HOP_DEFAULT_SECONDS = 900.0 // 15m default under look (`relay.go:3682`)
        private const val PACKETS_OPEN_NANOS = 120_000_000_000L // 2m (`rest.go:93`)
        // Desktop-parity Android StreamConn flow-control bounds:
        // 8 MiB streamWindow matches PROTOCOL_INITIAL_STREAM_WINDOW so streamTop scales to connWindow/2 (16 MiB),
        // unlocking >600 Mbps single-stream & >1 Gbps multi-stream BDP @ 200ms RTT.
        internal const val ANDROID_STREAM_WINDOW: Long = 8L shl 20   // 8 MiB (streamTop = 16 MiB)
        internal const val ANDROID_CONN_WINDOW: Long = 32L shl 20    // 32 MiB
        internal const val ANDROID_SEND_BUFFER: Int = 8 shl 20       // 8 MiB

        internal fun isIPv4PacketBlockedByCustomRules(pkt: ByteArray): Boolean {
            if (pkt.size < 20 || ((pkt[0].toInt() ushr 4) and 0x0F) != 4) return false
            val ihl = (pkt[0].toInt() and 0x0F) * 4
            if (ihl < 20 || pkt.size < ihl) return false
            val dstIP = ((pkt[16].toLong() and 0xFFL) shl 24) or
                ((pkt[17].toLong() and 0xFFL) shl 16) or
                ((pkt[18].toLong() and 0xFFL) shl 8) or
                (pkt[19].toLong() and 0xFFL)
            val proto = pkt[9].toInt() and 0xFF
            val dstPort = if ((proto == 6 || proto == 17) && pkt.size >= ihl + 4) {
                ((pkt[ihl + 2].toInt() and 0xFF) shl 8) or (pkt[ihl + 3].toInt() and 0xFF)
            } else {
                0
            }
            return SplitRules.isBlockedIPv4(dstIP, dstPort)
        }

        /**
         * Clamps the MSS option on non-bridged passthrough TCP SYN packets (e.g. during TCP/TLS
         * fallback when local TUN MTU is 4064) so the remote peer stays `<= 1280B` and never
         * exceeds server `tun0` MTU. Uses RFC 1624 incremental TCP checksum update.
         */
        internal fun clampPassthroughTCPSynMSS(pkt: ByteArray, maxMSS: Int = PASSTHROUGH_RAW_MAX_IP - 40): ByteArray {
            if (pkt.size < 44) return pkt
            if (((pkt[0].toInt() ushr 4) and 0x0F) != 4 || (pkt[9].toInt() and 0xFF) != 6) return pkt
            val ihl = (pkt[0].toInt() and 0x0F) * 4
            if (ihl < 20 || pkt.size < ihl + 24) return pkt
            val flags = pkt[ihl + 13].toInt() and 0xFF
            if ((flags and 0x02) == 0) return pkt // SYN only
            val tcpHdrLen = ((pkt[ihl + 12].toInt() ushr 4) and 0x0F) * 4
            if (tcpHdrLen <= 20 || ihl + tcpHdrLen > pkt.size) return pkt

            var oi = ihl + 20
            val optEnd = ihl + tcpHdrLen
            var mssOff = -1
            var curMSS = 0
            while (oi < optEnd) {
                val kind = pkt[oi].toInt() and 0xFF
                if (kind == 0) break
                if (kind == 1) {
                    oi += 1
                    continue
                }
                if (oi + 1 >= optEnd) break
                val len = pkt[oi + 1].toInt() and 0xFF
                if (len < 2 || oi + len > optEnd) break
                if (kind == 2 && len == 4) {
                    curMSS = ((pkt[oi + 2].toInt() and 0xFF) shl 8) or (pkt[oi + 3].toInt() and 0xFF)
                    mssOff = oi + 2
                    break
                }
                oi += len
            }
            if (mssOff < 0 || curMSS <= maxMSS) return pkt
            val copy = pkt.copyOf()
            val oldVal = curMSS and 0xFFFF
            val newVal = maxMSS and 0xFFFF
            copy[mssOff] = ((newVal ushr 8) and 0xFF).toByte()
            copy[mssOff + 1] = (newVal and 0xFF).toByte()

            // RFC 1624 incremental 1's-complement TCP checksum update.
            val csOff = ihl + 16
            val oldCS = ((copy[csOff].toInt() and 0xFF) shl 8) or (copy[csOff + 1].toInt() and 0xFF)
            var sum = (oldCS.inv() and 0xFFFF) + (oldVal.inv() and 0xFFFF) + newVal
            sum = (sum and 0xFFFF) + (sum ushr 16)
            sum = (sum and 0xFFFF) + (sum ushr 16)
            val newCS = sum.inv() and 0xFFFF
            copy[csOff] = ((newCS ushr 8) and 0xFF).toByte()
            copy[csOff + 1] = (newCS and 0xFF).toByte()
            return copy
        }

        /**
         * Synthesizes an RFC 1191 ICMPv4 Type 3 Code 4 ("Fragmentation Needed", Next-Hop MTU = [nextHopMTU])
         * reply when an oversized (`> 1280B`) DF=1 non-ICMP IPv4 packet hits a 4064-MTU local TUN interface.
         */
        internal fun buildICMPv4FragNeeded(pkt: ByteArray, nextHopMTU: Int = PASSTHROUGH_RAW_MAX_IP): ByteArray? {
            if (pkt.size < 28) return null
            if (((pkt[0].toInt() ushr 4) and 0x0F) != 4) return null
            val proto = pkt[9].toInt() and 0xFF
            if (proto == 1) return null // Never send ICMP errors in response to ICMP
            val df = (pkt[6].toInt() and 0x40) != 0
            if (!df) return null
            val ihl = (pkt[0].toInt() and 0x0F) * 4
            if (ihl < 20 || pkt.size < ihl + 8) return null
            val quoteLen = minOf(pkt.size, ihl + 8)
            val icmpLen = 8 + quoteLen
            val totalLen = 20 + icmpLen
            val out = ByteArray(totalLen)

            // IPv4 header (20 B)
            out[0] = 0x45
            out[2] = ((totalLen ushr 8) and 0xFF).toByte()
            out[3] = (totalLen and 0xFF).toByte()
            out[6] = 0x40 // DF
            out[8] = 64   // TTL
            out[9] = 1    // ICMPv4
            // Src = original dst (router-like local reply), Dst = original src
            for (i in 0 until 4) {
                out[12 + i] = pkt[16 + i]
                out[16 + i] = pkt[12 + i]
            }
            var ipSum = 0
            var i = 0
            while (i < 20) {
                ipSum += ((out[i].toInt() and 0xFF) shl 8) or (out[i + 1].toInt() and 0xFF)
                i += 2
            }
            while ((ipSum ushr 16) != 0) {
                ipSum = (ipSum and 0xFFFF) + (ipSum ushr 16)
            }
            val ipCS = ipSum.inv() and 0xFFFF
            out[10] = ((ipCS ushr 8) and 0xFF).toByte()
            out[11] = (ipCS and 0xFF).toByte()

            // ICMP Type 3 (Dest Unreachable), Code 4 (Fragmentation Needed & DF Set), Next-Hop MTU
            out[20] = 3
            out[21] = 4
            out[26] = ((nextHopMTU ushr 8) and 0xFF).toByte()
            out[27] = (nextHopMTU and 0xFF).toByte()
            System.arraycopy(pkt, 0, out, 28, quoteLen)

            var icmpSum = 0
            var idx = 20
            while (idx + 1 < totalLen) {
                icmpSum += ((out[idx].toInt() and 0xFF) shl 8) or (out[idx + 1].toInt() and 0xFF)
                idx += 2
            }
            if (idx < totalLen) {
                icmpSum += (out[idx].toInt() and 0xFF) shl 8
            }
            while ((icmpSum ushr 16) != 0) {
                icmpSum = (icmpSum and 0xFFFF) + (icmpSum ushr 16)
            }
            val icmpCS = icmpSum.inv() and 0xFFFF
            out[22] = ((icmpCS ushr 8) and 0xFF).toByte()
            out[23] = (icmpCS and 0xFF).toByte()
            return out
        }

        internal fun findUnsupportedVersion(t: Throwable?): TsubasaCryptoException.UnsupportedVersion? {
            var cur = t
            while (cur != null) {
                if (cur is TsubasaCryptoException.UnsupportedVersion) return cur
                cur = cur.cause
            }
            return null
        }

        internal fun formatVersionMismatch(u: TsubasaCryptoException.UnsupportedVersion): String =
            "协议版本不兼容：服务端支持 v${u.peerMin}..v${u.peerMax}，客户端需要 Wire v2（请同步更新服务端或客户端）"
    }

    private sealed class ActiveTransport(val wireName: String) {
        object None : ActiveTransport("none")
        class Udp(val wire: UDPMultiPath) : ActiveTransport("udp")
        class Stream(val stream: TCPTLSStream) : ActiveTransport("tcp/tls")
    }

    private val stateLock = ReentrantLock()
    private val reorderLock = ReentrantLock()
    private val deliverRef = AtomicReference<((List<ByteArray>) -> Unit)?>(null)
    private val fallbackEstimator = PathEstimator()

    private var scheduler: ScheduledExecutorService? = null
    private var txExec: ExecutorService? = null
    private val txInFlight = AtomicInteger(0)
    private val reconnectExec = Executors.newSingleThreadExecutor { r ->
        Thread(r, "yamabiko-reconnect").apply { isDaemon = true }
    }
    private val logger = RingLogger(RingLogger.DEFAULT_CAPACITY, logSink)

    // Core mutable state guarded by stateLock
    private var running = false
    private var stopping = false
    private var sleeping = false
    private var config: TunnelConfig? = null
    private var endpoint: ServerEndpoint? = null
    private var psk: ByteArray? = null
    private var shaper: WireShaper? = null
    private var extraEndpoints: List<ServerEndpoint> = emptyList()
    private var hopRange: IntRange? = null
    private var hopIntervalSec = 120.0
    private var keepaliveSec = 15.0
    private var lastRawPacketNanos = 0L
    internal var flowOverMsOverride: Long = UDPMultiPath.FLOW_OVER_MS

    private var transport: ActiveTransport = ActiveTransport.None
    private var link: TsubasaLink? = null
    private var reorder: ReorderBuffer? = null
    private var calibrator: SizeWindowCalibrator? = null

    // Single StreamConn per tunnel session (`relay/streams.go`)
    private var streamConn: StreamConn? = null
    private var streamToken: Long = 0L
    private var streamServer: String = ""
    private var tcpBridge: LocalTCPBridge? = null
    private var linkOnlyFilter: LinkOnlyFilter? = null
    private var allowHTTP3: Boolean = false

    // TCP/TLS lossless lateness memory across reconnects
    private var streamLate: Long = 0L
    private var streamAnswers: Long = 0L

    private var haveCalib = false
    private var calibWin = DropWindow()
    private var calibMaxWire = 1360
    private var startedAtMs = 0L
    private var lastRXNanos = 0L
    private var lastProgressRXNanos = 0L
    private var lastTXNanos: Long? = null
    private var txUnansweredSinceNanos: Long? = null
    private var lastHSNanos = 0L
    private var allDeadSinceNanos: Long? = null
    private var consecutiveDeadUDPs = 0
    private var reconnecting = false
    private var pendingPathChange = false
    private var pathGeneration = 0L
    private var announcedHARQLinkID = -1L

    // v313.33 CapElsewhere 16-site rotation & spare-port failover state
    private var canonicalServer: String = ""
    private var activePort: Int = 0
    private var activeTargetAddrPort: String = ""
    private var activeSite: String = ""
    private var activeFlowBegunWallMs: Long = 0L
    private var sparePorts: List<Int> = emptyList()
    private var spareTurn: Int = 0
    private var dialNth: Int = 0
    private var failedLookHellos: Int = 0
    private val resolvedIpCache = ConcurrentHashMap<String, List<InetAddress>>()
    private var usePreResolvedOnNextDial: Boolean = false

    private var bytesUp = 0L
    private var bytesDown = 0L

    private var fastFuture: ScheduledFuture<*>? = null
    private var keepaliveFuture: ScheduledFuture<*>? = null
    private var keepaliveGen: Long = 0L
    private var fastTickCount = 0
    private var lastDataActivityNanos = 0L
    private var lastDataActivityReason = "init"
    private var lastFecAdaptDataNanos = -1L
    private var fecAdaptRounds = 0
    private var fecLastR = 0
    private var fecLogLinkID = -1L
    private var fecLogGens = 0L
    private var fecLogSources = 0L
    private var fecLogRepairs = 0L
    private var lastPathsDesc = ""

    fun start(rawConfig: TunnelConfig, deliverPackets: (List<ByteArray>) -> Unit) {
        stop()

        val cfg = normalized(rawConfig)
        val ep = ServerEndpoint.parse(cfg.server)
            ?: throw TsubasaEngineException("服务器地址无效: ${cfg.server}")
        val key = ConfigParsers.decodeHex(cfg.pskHex)
            ?: throw TsubasaEngineException("psk_hex 格式无效")
        if (key.size != TsubasaCrypto.PSK_SIZE) {
            throw TsubasaEngineException("psk_hex 必须为 32 字节十六进制字符串")
        }
        val lookMode = cfg.look.trim().lowercase()
        val effectiveLookName = cfg.lookName.trim().ifEmpty { cfg.tcpSNI.trim() }
        if (lookMode.isNotEmpty() && lookMode != "quic" && lookMode != "tls") {
            throw TsubasaEngineException("不支持的拟态模式: $lookMode")
        }
        val hr = if (cfg.serverPorts.isNotEmpty()) null else ConfigParsers.parsePortRange(cfg.portHop)
        val rawHopInterval = cfg.portHopInterval.trim()
        val hi = when {
            rawHopInterval == "0" || rawHopInterval.equals("0s", ignoreCase = true) -> 0.0
            rawHopInterval.isEmpty() && lookMode.isNotEmpty() -> LOOK_HOP_DEFAULT_SECONDS
            else -> ConfigParsers.parseDurationSeconds(
                rawHopInterval,
                if (lookMode.isNotEmpty()) LOOK_HOP_DEFAULT_SECONDS else 120.0
            )
        }
        val rawKa = ConfigParsers.parseDurationSeconds(cfg.keepalive, 15.0)
        val ka = when {
            rawKa <= 0.0 -> 0.0
            lookMode == "quic" && rawKa >= 15.0 -> UDPMultiPath.FLOW_SAYS_MS / 1000.0 // 27s under CapBack
            else -> maxOf(25.0, rawKa)
        }
        val parsedAlso = cfg.also.mapNotNull { ServerEndpoint.parseWithDefaultPort(it, ep.port) }
            .filter { it != ep }
            .distinct()
        val rawMode = cfg.transport.lowercase()
        val mode = when (rawMode) {
            "faketcp" -> {
                logger.log("notice: non-root Android VpnService lacks CAP_NET_RAW for Fake-TCP -> falling back to TCP/TLS${if (lookMode.isNotEmpty()) " (-look tls)" else ""}")
                "tcp"
            }
            "faketcp-auto" -> {
                logger.log("notice: non-root Android VpnService lacks CAP_NET_RAW for Fake-TCP -> falling back to auto (UDP + TCP/TLS)")
                "auto"
            }
            else -> rawMode
        }
        val wireShaper: WireShaper? = when {
            lookMode == "quic" -> MimicDataShaper(key, client = true)
            lookMode == "tls" -> null
            cfg.obfsEnabled -> {
                val resolvedMode = ObfsMode.wireAdaptive(cfg.obfsPrefix, "udp")
                if (cfg.obfsPrefix.equals("tls", ignoreCase = true) && (mode == "udp" || mode == "auto")) {
                    logger.log("obfs: wire-adaptive mode mapping obfs=tls to plain random stream over UDP")
                }
                Obfuscator(key, resolvedMode)
            }
            else -> null
        }

        val sched = Executors.newScheduledThreadPool(2) { r ->
            Thread(r, "yamabiko-timer").apply { isDaemon = true }
        }
        val txPool = Executors.newSingleThreadExecutor { r ->
            Thread(r, "yamabiko-tx").apply {
                isDaemon = true
                priority = Thread.MAX_PRIORITY - 1
            }
        }
        deliverRef.set(deliverPackets)
        val nowNanos = System.nanoTime()
        txInFlight.set(0)
        stateLock.withLock {
            scheduler = sched
            txExec = txPool
            config = cfg
            endpoint = ep
            psk = key
            shaper = wireShaper
            extraEndpoints = parsedAlso
            linkOnlyFilter = LinkOnlyFilter(cfg.tunAddr)
            allowHTTP3 = cfg.allowHTTP3
            hopRange = hr
            hopIntervalSec = hi
            keepaliveSec = ka
            lastRawPacketNanos = 0L
            running = true
            stopping = false
            sleeping = false
            keepaliveGen = 0L
            bytesUp = 0L
            bytesDown = 0L
            startedAtMs = System.currentTimeMillis()
            lastRXNanos = nowNanos
            lastProgressRXNanos = nowNanos
            lastDataActivityNanos = nowNanos
            lastFecAdaptDataNanos = -1L
            lastTXNanos = null
            txUnansweredSinceNanos = null
            lastHSNanos = nowNanos
            allDeadSinceNanos = null
            consecutiveDeadUDPs = 0
            haveCalib = false
            calibWin = DropWindow()
            calibMaxWire = cfg.maxWire
            reconnecting = false
            announcedHARQLinkID = -1L
            fastTickCount = 0
            fecAdaptRounds = 0
            fecLastR = 0
            lastPathsDesc = ""
            streamLate = 0L
            streamAnswers = 0L
            canonicalServer = ""
            activePort = cfg.serverPorts.firstOrNull() ?: ep.port
            activeTargetAddrPort = ""
            activeSite = ""
            activeFlowBegunWallMs = System.currentTimeMillis()
            sparePorts = emptyList()
            spareTurn = 0
            dialNth = 0
            failedLookHellos = 0
            resolvedIpCache.clear()
            val seedPrimary = HostResolver.parseIpStrings(cfg.resolvedServerIps)
            if (seedPrimary.isNotEmpty()) {
                resolvedIpCache[ep.host.trim().lowercase()] = seedPrimary
            }
            for ((h, ips) in cfg.resolvedAlsoIps) {
                val parsed = HostResolver.parseIpStrings(ips)
                if (parsed.isNotEmpty()) {
                    resolvedIpCache[h.trim().lowercase()] = parsed
                }
            }
            usePreResolvedOnNextDial = cfg.resolvedServerIps.isNotEmpty() || cfg.resolvedAlsoIps.isNotEmpty()
        }

        if (lookMode == "tls" && mode == "udp") {
            throw TsubasaEngineException("look=tls 仅适用于 TCP 流传输；UDP 请使用 look=quic")
        }
        val disguiseDesc = if (lookMode.isNotEmpty()) {
            val givenCount = Sites.givenNames(effectiveLookName).size
            val label = if (givenCount > 0) "<given:$givenCount>" else "auto-29"
            "look=$lookMode($label)"
        } else {
            "obfs=${if (cfg.obfsEnabled) cfg.obfsPrefix.ifEmpty { "auto" } else "off"}"
        }
        logger.log("--- connecting ${cfg.server} (transport=$mode $disguiseDesc pq=${cfg.pqEnabled} hop=${cfg.portHop} paths=${cfg.paths} mtu=${cfg.tunMTU} engine=$ENGINE_VERSION wire=v2) ---")

        try {
            when {
                mode == "tcp" || lookMode == "tls" -> establishStream(ep, key, cfg, sched)
                mode == "udp" -> establishUDP(ep, key, cfg, wireShaper, hr, hi, 6.0, sched)
                else -> {
                    try {
                        establishUDP(ep, key, cfg, wireShaper, hr, hi, 6.0, sched)
                    } catch (e: Exception) {
                        if (isStopped()) throw e
                        findUnsupportedVersion(e)?.let { u ->
                            logger.log("Wire v2 handshake rejected: ${formatVersionMismatch(u)}")
                            throw TsubasaEngineException(formatVersionMismatch(u), u)
                        }
                        logger.log("auto -> UDP failed (${e.message}), falling back to TCP/TLS")
                        establishStream(ep, key, cfg, sched)
                    }
                }
            }
            installTimers(sched)
        } catch (e: Exception) {
            stop()
            throw e
        }
    }

    fun stop() {
        val oldTransport: ActiveTransport
        val oldCalib: SizeWindowCalibrator?
        val oldStreamConn: StreamConn?
        val oldBridge: LocalTCPBridge?
        val oldSched: ScheduledExecutorService?
        val oldTxExec: ExecutorService?
        val oldFast: ScheduledFuture<*>?
        val oldKA: ScheduledFuture<*>?
        stateLock.withLock {
            stopping = true
            running = false
            sleeping = false
            reconnecting = false
            keepaliveGen += 1L
            oldTransport = transport
            oldCalib = calibrator
            oldStreamConn = streamConn
            oldBridge = tcpBridge
            oldSched = scheduler
            oldTxExec = txExec
            oldFast = fastFuture
            oldKA = keepaliveFuture
            transport = ActiveTransport.None
            link = null
            calibrator = null
            streamConn = null
            streamToken = 0L
            streamServer = ""
            tcpBridge = null
            scheduler = null
            txExec = null
            fastFuture = null
            keepaliveFuture = null
        }
        oldBridge?.stop()
        oldStreamConn?.close()
        oldCalib?.stop()
        reorderLock.withLock { reorder = null }
        deliverRef.set(null)
        oldFast?.cancel(false)
        oldKA?.cancel(false)
        oldTxExec?.shutdownNow()
        txInFlight.set(0)
        oldSched?.shutdownNow()
        when (oldTransport) {
            is ActiveTransport.Udp -> oldTransport.wire.close()
            is ActiveTransport.Stream -> oldTransport.stream.close()
            ActiveTransport.None -> {}
        }
    }

    /** Reports whether the active UDP session negotiated `CAP_STREAM` (`1 << 3`). */
    val streamsAvailable: Boolean
        get() = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) return@withLock false
            val lk = link ?: return@withLock false
            lk.hasCapability(TsubasaCrypto.CAP_STREAM)
        }

    /** Reports whether the active session is encrypted under post-quantum ML-KEM-768 phase-1 keys. */
    val pqSecured: Boolean
        get() = stateLock.withLock {
            if (!running || stopping) return@withLock false
            link?.secured == true
        }

    /** Reports whether the active session negotiated `Cap312` (bit 15). */
    val cap312Negotiated: Boolean
        get() = stateLock.withLock {
            if (!running || stopping) return@withLock false
            link?.hasCapability(TsubasaCrypto.CAP_312) == true
        }

    /** Reports whether the active session negotiated `CapBack` (bit 12). */
    val capBackNegotiated: Boolean
        get() = stateLock.withLock {
            if (!running || stopping) return@withLock false
            link?.hasCapability(TsubasaCrypto.CAP_BACK) == true
        }

    /** Reports whether the active session negotiated `CapAlong` streaming FEC (bit 17). */
    val capAlongNegotiated: Boolean
        get() = stateLock.withLock {
            if (!running || stopping) return@withLock false
            link?.usesAlong == true
        }

    /** Reports whether the active session negotiated `CapWaits` 24h sleep persistence (bit 18). */
    val capWaitsNegotiated: Boolean
        get() = stateLock.withLock {
            if (!running || stopping) return@withLock false
            link?.hasCapability(TsubasaCrypto.CAP_WAITS) == true
        }

    /** Reports whether the active session negotiated `CapDatagramPacket` (bit 19). */
    val capDatagramPacketNegotiated: Boolean
        get() = stateLock.withLock {
            if (!running || stopping) return@withLock false
            link?.hasCapability(TsubasaCrypto.CAP_DATAGRAM_PACKET) == true
        }

    /** Reports whether the active session negotiated `CapProbed` PMTU discovery (bit 21). */
    val capProbedNegotiated: Boolean
        get() = stateLock.withLock {
            if (!running || stopping) return@withLock false
            link?.hasCapability(TsubasaCrypto.CAP_PROBED) == true
        }

    /** Reports whether the active session negotiated `CapElsewhere` SNI/spare-port rotation (bit 22). */
    val capElsewhereNegotiated: Boolean
        get() = stateLock.withLock {
            if (!running || stopping) return@withLock false
            link?.hasCapability(TsubasaCrypto.CAP_ELSEWHERE) == true
        }

    /** Reports whether the active session negotiated `CapCredit` flow renewal credit (bit 28). */
    val capCreditNegotiated: Boolean
        get() = stateLock.withLock {
            if (!running || stopping) return@withLock false
            link?.hasCapability(TsubasaCrypto.CAP_CREDIT) == true
        }

    /** Returns the active cover SNI selected for `-look quic` / `-look tls`, or `""` when not looking. */
    val activeCoverSite: String
        get() = stateLock.withLock { activeSite }

    /** Returns learned spare UDP ports (`FIELD_SPARE` / `FieldPorts`) for the active server. */
    val learnedSparePorts: List<Int>
        get() = stateLock.withLock { sparePorts.toList() }

    /** Forces all `CapBack` flows into retired/resting state immediately (for testing 0-RTT resume). */
    internal fun endFlowsForTest(): Boolean {
        val wire = stateLock.withLock { (transport as? ActiveTransport.Udp)?.wire } ?: return false
        return wire.endFlows()
    }

    internal fun activeSessionID(): Long = stateLock.withLock { link?.id ?: 0L }

    internal fun hasActiveStreamConn(): Boolean {
        val sc = stateLock.withLock { streamConn }
        return sc != null && !sc.isClosed
    }

    internal fun activeStreamToken(): Long = stateLock.withLock {
        val sc = streamConn
        if (sc != null && !sc.isClosed) streamToken else 0L
    }

    internal val isFastTimerArmed: Boolean
        get() = stateLock.withLock { fastFuture != null }

    internal val isKeepaliveTimerArmed: Boolean
        get() = stateLock.withLock { keepaliveFuture != null }

    internal val isSleepingForTest: Boolean
        get() = stateLock.withLock { sleeping }

    internal fun fastTimerDebugState(): String {
        val now = System.nanoTime()
        return stateLock.withLock {
            val lk = link
            val dataAge = (now - lastDataActivityNanos) * 1e-9
            val hsAge = (now - lastHSNanos) * 1e-9
            val rbPending = reorderLock.withLock { reorder?.pendingCount ?: 0 }
            val dueStr = if (lk != null) {
                val owed = lk.ctl.owed.get()
                val due = lk.ctl.due.get()
                val dueFrom = lk.pathSet.send.mapIndexedNotNull { i, s ->
                    val d = s.dueFromNanos.get()
                    val a = s.asked
                    if (d != 0L || a > 0) "p$i(due=${if (d != 0L) "%.2fs".format((now - d) * 1e-9) else "0"},asked=$a,dead=${s.dead})" else null
                }
                "isDue=${lk.isDue}(owed=$owed,due=$due) isAsking=${lk.isAsking}$dueFrom hasPending=${lk.hasPendingFastWork()}"
            } else "no-link"
            "armed=${fastFuture != null} dataAge=${"%.2f".format(dataAge)}s($lastDataActivityReason) hsAge=${"%.2f".format(hsAge)}s rb=$rbPending $dueStr"
        }
    }

    fun openStream(addr: String): TsubasaStream {
        val conn = ensureStreamConn() ?: throw StreamException.Unavailable()
        return try {
            conn.open(addr)
        } catch (_: StreamException.Closed) {
            val fresh = ensureStreamConn() ?: throw StreamException.Unavailable()
            fresh.open(addr)
        }
    }

    /**
     * Opens a stream that goes after all others (314.67 cap32 `last/`), when the peer
     * negotiated CAP_LAST; otherwise a plain stream. For updates/backups nobody waits for.
     */
    fun openLastStream(addr: String): TsubasaStream =
        if (currentLinkHasCap(TsubasaCrypto.CAP_LAST)) openStream("last/$addr") else openStream(addr)

    /** What the server measured the way to us carries (314.67), bytes/sec, 0 if unsaid. */
    fun carriesBps(): Double {
        val cfg = stateLock.withLock { config } ?: return 0.0
        val lk = stateLock.withLock { link }
        val r = lk?.lineResume ?: LineMemory.recall(cfg.server, underTcp = false)
        return if (r == null) 0.0 else maxOf(r.all, r.bandwidth)
    }

    fun streamStats(): StreamStats? {
        val sc = stateLock.withLock { streamConn } ?: return null
        return if (sc.isClosed) null else sc.stats
    }

    private fun wakeStreamConn() {
        val sc = stateLock.withLock { if (running && !stopping) streamConn else null }
        if (sc != null && !sc.isClosed) {
            sc.wake()
        }
    }

    private fun currentSteadyEstimator(): PathEstimator {
        val lk = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) null else link
        }
        return lk?.steadyEstimator() ?: fallbackEstimator
    }

    private fun currentStreamPaths(): Pair<List<StreamPathDescriptor>, Int> {
        val lk = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) null else link
        } ?: return listOf(StreamPathDescriptor(0, fallbackEstimator, false)) to 1
        val (paths, maxSpread) = lk.streamPaths()
        if (paths.isEmpty()) return listOf(StreamPathDescriptor(0, lk.steadyEstimator(), false)) to 1
        val list = ArrayList<StreamPathDescriptor>(paths.size)
        for ((pathIdx, est) in paths) {
            list.add(StreamPathDescriptor(pathIdx, est, doubt = false))
        }
        return list to maxSpread
    }

    private fun currentLinkHasCap(cap: Long): Boolean = stateLock.withLock {
        if (!running || stopping) false else (link?.hasCapability(cap) == true)
    }

    private fun currentLinkOwedBytes(): Int = stateLock.withLock {
        if (!running || stopping || transport !is ActiveTransport.Udp) 0
        else link?.owedBytes() ?: 0
    }

    private fun currentLinkReportNow(path: Int, again: Boolean) {
        val lk = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) null else link
        }
        lk?.reportNow(path, again)
    }

    /**
     * Refuses to create new [StreamConn] instances once [stopping] or `!running`.
     */
    private fun ensureStreamConn(): StreamConn? {
        val fast = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) return@withLock null
            val lk = link ?: return@withLock null
            if (!lk.hasCapability(TsubasaCrypto.CAP_STREAM)) return@withLock null
            val server = config?.server ?: return@withLock null
            val cur = if (streamServer == server) streamConn else null
            Triple(lk, server, cur to streamToken)
        } ?: return null

        val fastCur = fast.third.first
        if (fastCur != null && !fastCur.isClosed) {
            return fastCur
        }

        val lk = fast.first
        val server = fast.second
        val prevToken = fast.third.second
        val rawRttSec = lk.minRTTSeconds().takeIf { it > 0.0 } ?: (lk.handshakeRTTNanos() * 1e-9)
        val initRTT = if (rawRttSec > 0.0) rawRttSec.coerceIn(0.020, 0.300) else 0.300
        val initMSS = lk.maxStreamPayload()
        var token = Random.nextLong(1L, 0x1_0000_0000L)
        if (token == 0L || token == prevToken) {
            token = ((token + 1L) and 0xFFFF_FFFFL).let { if (it == 0L) 1L else it }
        }
        val streamKaSec = if (keepaliveSec > 0.0 && lk.peerAnnounced(TsubasaCrypto.CAP_BACK)) {
            0.0 // Session keepalives handle liveness on v312+ servers announcing CapBack (`rest.go:115`)
        } else {
            STREAM_KEEPALIVE_SECONDS
        }
        val idleSec = if (lk.hasCapability(TsubasaCrypto.CAP_WAITS)) {
            STREAM_IDLE_WAITS_SECONDS
        } else {
            STREAM_IDLE_SECONDS
        }
        val directDgSender: ((Long, ByteArray) -> Boolean)? =
            if (lk.hasCapability(TsubasaCrypto.CAP_DATAGRAM_PACKET)) {
                { sid, payload -> sendTunnelDatagramPacket(token, sid, payload) }
            } else {
                null
            }
        val candidate = StreamConn(
            StreamConfig(
                sendOnPath = { pathId, pkt, filler -> sendStreamPacket(token, pathId, pkt, filler) },
                sendBatchOnPath = { pathId, pkts, fillers -> sendStreamBatch(token, pathId, pkts, fillers) },
                maxPacket = { maxStreamPacket() },
                pathProvider = { currentSteadyEstimator() },
                pathsProvider = { currentStreamPaths() },
                reportingOnPath = { pathId, again -> currentLinkReportNow(pathId, again) },
                reads312 = { currentLinkHasCap(TsubasaCrypto.CAP_312) },
                reads310 = { currentLinkHasCap(TsubasaCrypto.CAP_310) },
                owedBytes = { currentLinkOwedBytes() },
                sendDatagramPacket = directDgSender,
                overhead = lk.streamOverhead(),
                streamWindow = ANDROID_STREAM_WINDOW,
                connWindow = ANDROID_CONN_WINDOW,
                sendBuffer = ANDROID_SEND_BUFFER,
                initialRTTSeconds = initRTT,
                initialMSS = if (initMSS > 0) initMSS else 1200,
                idleTimeoutSeconds = idleSec,
                keepaliveSeconds = streamKaSec,
                acceptPeerStreams = false,
                log = { msg -> logger.log(msg) }
            )
        )

        var chosen: StreamConn? = null
        var staleToClose: StreamConn? = null
        stateLock.withLock {
            val curLink = link
            if (!running || stopping || transport !is ActiveTransport.Udp || curLink == null ||
                !curLink.hasCapability(TsubasaCrypto.CAP_STREAM) || config?.server != server
            ) {
                staleToClose = candidate
                return@withLock
            }
            val existing = streamConn
            if (streamServer == server && existing != null && existing !== fastCur && !existing.isClosed) {
                chosen = existing
                staleToClose = candidate
                return@withLock
            }
            if (existing != null) {
                staleToClose = existing
            }
            streamConn = candidate
            streamToken = token
            streamServer = server
            chosen = candidate
        }
        staleToClose?.close()
        return chosen
    }

    private fun maxStreamPacket(): Int {
        val (lk, udpWire) = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) null to null
            else link to (transport as ActiveTransport.Udp).wire
        }
        val base = lk?.maxStreamPayload() ?: return 0
        val earlyMargin = if (udpWire != null && udpWire.behindHello()) MimicDataShaper.EARLY_OVERHEAD else 0
        return maxOf(0, base - earlyMargin)
    }

    private fun noteOutboundTXLocked(now: Long, byteCount: Long): UDPMultiPath? {
        val prevTX = lastTXNanos
        if (txUnansweredSinceNanos == null || (prevTX != null && (now - prevTX) * 1e-9 >= 5.0)) {
            txUnansweredSinceNanos = now
        }
        lastTXNanos = now
        lastDataActivityNanos = now
        lastDataActivityReason = "tx-bytes=$byteCount"
        bytesUp += byteCount
        return wakeFastTimerLocked(resumePortHop = true)
    }

    private fun sendStreamPacket(token: Long, pathId: Int, pkt: ByteArray, filler: Boolean): Boolean {
        val now = System.nanoTime()
        val existingConn = if (filler) stateLock.withLock { streamConn } else null
        val noOpenStreams = filler && (existingConn == null || existingConn.openStreamCount == 0)
        val snap = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) return@withLock null
            val lk = link ?: return@withLock null
            val wakeWire = if (noOpenStreams && fastFuture == null) {
                // Pure stream-layer housekeeping (e.g. ACK to peer's idle ACK_FREQ) while zero
                // streams are open and the engine is in 0 Hz idle mode: transmit normally without
                // re-arming the 40 Hz UDP fast timer or resetting idle quiet age.
                bytesUp += pkt.size.toLong()
                null
            } else {
                noteOutboundTXLocked(now, pkt.size.toLong())
            }
            Triple(lk, transport as ActiveTransport.Udp, wakeWire)
        } ?: return false
        snap.third?.setIdle(false)
        val sealed = try {
            snap.first.encodeStream(token, pkt, filler = filler, path = pathId)
        } catch (_: Exception) {
            return false
        }
        return snap.second.wire.send(sealed)
    }

    private fun tryAcquireTxSlot(): Boolean {
        while (true) {
            val cur = txInFlight.get()
            if (cur >= MAX_IN_FLIGHT_TX_BATCHES) return false
            if (txInFlight.compareAndSet(cur, cur + 1)) return true
        }
    }

    private fun sendStreamBatch(token: Long, pathId: Int, pkts: List<ByteArray>, fillers: BooleanArray): Boolean {
        if (pkts.isEmpty()) return true
        var totalPayload = 0L
        var allFiller = true
        for (i in pkts.indices) {
            totalPayload += pkts[i].size.toLong()
            if (i >= fillers.size || !fillers[i]) allFiller = false
        }
        val now = System.nanoTime()
        val existingConn = if (allFiller) stateLock.withLock { streamConn } else null
        val noOpenStreams = allFiller && (existingConn == null || existingConn.openStreamCount == 0)
        val snap = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) return@withLock null
            val lk = link ?: return@withLock null
            val wakeWire = if (noOpenStreams && fastFuture == null) {
                bytesUp += totalPayload
                null
            } else {
                noteOutboundTXLocked(now, totalPayload)
            }
            Quad(lk, transport as ActiveTransport.Udp, wakeWire, txExec)
        } ?: return false
        snap.third?.setIdle(false)
        val lk = snap.first
        val wire = snap.second.wire
        val exec = snap.fourth
        val sealed = try {
            lk.encodeStreamBatch(token, pkts, fillers, path = pathId)
        } catch (_: Exception) {
            return false
        }
        if (sealed.isEmpty()) return false
        val encodedAll = sealed.size == pkts.size
        // Bounded 2-core async TX pipeline (matching iOS `txQueue`, <= 4 batches in flight):
        // runs outer WireShaper.wrap + DatagramSocket.send off the StreamConn thread so
        // batch assembly and ACK processing run concurrently on another ARM64 core.
        if (exec != null && tryAcquireTxSlot()) {
            try {
                exec.execute {
                    try {
                        wire.sendBatch(sealed)
                    } catch (_: Exception) {
                    } finally {
                        txInFlight.decrementAndGet()
                    }
                }
                return encodedAll
            } catch (_: RejectedExecutionException) {
                txInFlight.decrementAndGet()
                return false
            }
        }
        return wire.sendBatch(sealed) && encodedAll
    }

    /**
     * `CapDatagramPacket` (bit 19) fast-path sender (`v313_proto_spec.md` §5.2):
     * sends `0x01 | token u32 BE | stream_id uvarint | payload` as an ordinary tunnel DATA/FRAG/SOURCE
     * packet bypassing stream congestion window, silently dropping oversized QUIC PMTU probes (>1200B).
     */
    private fun sendTunnelDatagramPacket(token: Long, streamId: Long, payload: ByteArray): Boolean {
        val now = System.nanoTime()
        val snap = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) return@withLock null
            val lk = link ?: return@withLock null
            val wakeWire = noteOutboundTXLocked(now, payload.size.toLong())
            Triple(lk, transport as ActiveTransport.Udp, wakeWire)
        } ?: return false
        snap.third?.setIdle(false)
        val lk = snap.first
        if (StreamWireCodec.isQuicTooLong(payload) { lk.whole(it) }) {
            // Drop oversized QUIC PMTU probes silently so the app shrinks its probe instead of fragmenting.
            return true
        }
        val encoded = StreamWireCodec.encodeDatagramPacket(token, streamId, payload)
        val wires = try {
            lk.encode(encoded)
        } catch (_: Exception) {
            return false
        }
        var ok = true
        for (w in wires) {
            if (!snap.second.wire.send(w)) ok = false
        }
        return ok
    }

    fun pushPacket(pkt: ByteArray) {
        if (pkt.isEmpty() || pkt.size > 4096 || ((pkt[0].toInt() ushr 4) and 0x0F) != 4) return
        val (bridge, streamsAvail, filter, h3Allowed, isRuleMode) = stateLock.withLock {
            if (!running || stopping) return
            val lk = link
            val avail = transport is ActiveTransport.Udp && lk != null && lk.hasCapability(TsubasaCrypto.CAP_STREAM)
            PushSnap(tcpBridge, avail, linkOnlyFilter, allowHTTP3, config?.isRuleMode ?: true)
        }
        if (filter != null && !filter.allowOutbound(pkt)) {
            return
        }
        if (bridge != null && bridge.interceptOutboundSingle(pkt, allowNewStreams = streamsAvail, enforceBlockRules = isRuleMode)) {
            return
        }
        if (streamsAvail && !h3Allowed) {
            NoHTTP3.refuse(pkt)?.let { reply ->
                deliverFromBridge(listOf(reply))
                return
            }
        }
        if (isRuleMode && SplitRules.hasIPOrPortBlockRules && isIPv4PacketBlockedByCustomRules(pkt)) {
            return
        }

        val clamped = clampPassthroughTCPSynMSS(pkt, PASSTHROUGH_RAW_MAX_IP - 40)
        if (clamped.size > PASSTHROUGH_RAW_MAX_IP) {
            val ptb = buildICMPv4FragNeeded(clamped, PASSTHROUGH_RAW_MAX_IP)
            if (ptb != null) {
                deliverFromBridge(listOf(ptb))
                return
            }
        }

        val now = System.nanoTime()
        val lk: TsubasaLink
        val tr: ActiveTransport
        val wakeWire: UDPMultiPath?
        stateLock.withLock {
            if (!running || stopping) return
            lk = link ?: return
            tr = transport
            lastRawPacketNanos = now
            wakeWire = noteOutboundTXLocked(now, clamped.size.toLong())
        }
        wakeWire?.setIdle(false)
        val wires = try {
            lk.encode(clamped)
        } catch (_: Exception) {
            return
        }
        for (w in wires) sendWire(w, tr)
    }

    fun pushPackets(packets: List<ByteArray>) {
        if (packets.isEmpty()) return
        val (bridge, streamsAvail, filter, h3Allowed, isRuleMode) = stateLock.withLock {
            if (!running || stopping) return
            val lk = link
            val avail = transport is ActiveTransport.Udp && lk != null && lk.hasCapability(TsubasaCrypto.CAP_STREAM)
            PushSnap(tcpBridge, avail, linkOnlyFilter, allowHTTP3, config?.isRuleMode ?: true)
        }
        val filtered = if (filter != null) {
            val kept = ArrayList<ByteArray>(packets.size)
            for (p in packets) {
                if (filter.allowOutbound(p)) kept.add(p)
            }
            if (kept.isEmpty()) return
            kept
        } else {
            packets
        }
        val afterBridge = if (bridge != null) {
            val rest = bridge.interceptOutbound(filtered, allowNewStreams = streamsAvail, enforceBlockRules = isRuleMode)
            if (rest.isEmpty()) return
            rest
        } else {
            filtered
        }
        val afterH3 = if (streamsAvail && !h3Allowed) {
            val kept = ArrayList<ByteArray>(afterBridge.size)
            var h3Replies: ArrayList<ByteArray>? = null
            for (p in afterBridge) {
                val reply = NoHTTP3.refuse(p)
                if (reply != null) {
                    val list = h3Replies ?: ArrayList<ByteArray>(2).also { h3Replies = it }
                    list.add(reply)
                } else {
                    kept.add(p)
                }
            }
            h3Replies?.let { deliverFromBridge(it) }
            if (kept.isEmpty()) return
            kept
        } else {
            afterBridge
        }
        val forward = if (isRuleMode && SplitRules.hasIPOrPortBlockRules) {
            val kept = ArrayList<ByteArray>(afterH3.size)
            for (p in afterH3) {
                if (!isIPv4PacketBlockedByCustomRules(p)) kept.add(p)
            }
            if (kept.isEmpty()) return
            kept
        } else {
            afterH3
        }

        val now = System.nanoTime()
        val lk: TsubasaLink
        val tr: ActiveTransport
        val wakeWire: UDPMultiPath?
        stateLock.withLock {
            if (!running || stopping) return
            lk = link ?: return
            tr = transport
            lastRawPacketNanos = now
            wakeWire = noteOutboundTXLocked(now, 0L)
        }
        wakeWire?.setIdle(false)
        var totalBytes = 0L
        var ptbReplies: ArrayList<ByteArray>? = null
        for (rawPkt in forward) {
            if (rawPkt.isEmpty() || rawPkt.size > 4096 || ((rawPkt[0].toInt() ushr 4) and 0x0F) != 4) continue
            val pkt = clampPassthroughTCPSynMSS(rawPkt, PASSTHROUGH_RAW_MAX_IP - 40)
            if (pkt.size > PASSTHROUGH_RAW_MAX_IP) {
                val ptb = buildICMPv4FragNeeded(pkt, PASSTHROUGH_RAW_MAX_IP)
                if (ptb != null) {
                    val list = ptbReplies ?: ArrayList<ByteArray>(2).also { ptbReplies = it }
                    list.add(ptb)
                    continue
                }
            }
            totalBytes += pkt.size.toLong()
            val wires = try {
                lk.encode(pkt)
            } catch (_: Exception) {
                continue
            }
            for (w in wires) sendWire(w, tr)
        }
        ptbReplies?.let { deliverFromBridge(it) }
        if (totalBytes > 0L) {
            stateLock.withLock { bytesUp += totalBytes }
        }
    }

    /** Returns cached resolved IP addresses for [host] (for diagnostics and testing). */
    internal fun cachedResolvedIps(host: String): List<InetAddress> =
        resolvedIpCache[host.trim().lowercase()].orEmpty()

    /**
     * Pushes newly resolved server IP(s) from the active physical `Network` (e.g. after Wi-Fi <-> 5G
     * handoff) into this engine's config & last-known-good IP cache before reconnecting.
     */
    fun updateResolvedServerIps(primaryIps: List<String>, alsoIps: Map<String, List<String>> = emptyMap()) {
        val parsedPrimary = HostResolver.parseIpStrings(primaryIps)
        stateLock.withLock {
            val ep = endpoint
            val cfg = config
            if (ep != null && parsedPrimary.isNotEmpty()) {
                resolvedIpCache[ep.host.trim().lowercase()] = parsedPrimary
            }
            for ((h, ips) in alsoIps) {
                val parsed = HostResolver.parseIpStrings(ips)
                if (parsed.isNotEmpty()) {
                    resolvedIpCache[h.trim().lowercase()] = parsed
                }
            }
            if (cfg != null) {
                config = cfg.copy(
                    resolvedServerIps = if (primaryIps.isNotEmpty()) primaryIps else cfg.resolvedServerIps,
                    resolvedAlsoIps = if (alsoIps.isNotEmpty()) alsoIps else cfg.resolvedAlsoIps
                )
            }
            if (parsedPrimary.isNotEmpty() || alsoIps.isNotEmpty()) {
                usePreResolvedOnNextDial = true
            }
        }
    }

    /** Called by Android `ConnectivityManager` on Wi-Fi <-> 5G transition. */
    fun handleNetworkPathChange() {
        val shouldStart = stateLock.withLock {
            if (!running || stopping || sleeping) return@withLock false
            pathGeneration += 1L
            if (reconnecting) {
                pendingPathChange = true
                return@withLock false
            }
            true
        }
        if (!shouldStart) {
            logger.log("network path changed during reconnect -> interrupting stale attempt")
            return
        }
        logger.log("network path changed -> make-before-break reconnect")
        triggerReconnect("network path transition", preferStream = false, settleMs = 250L)
    }

    /**
     * Android Doze sleep hook (iOS `NEPacketTunnelProvider.sleep` parity):
     * cancels fast & keepalive timers, pauses calibrator, TCP bridge, and UDP port-hop/resend
     * timers so background CPU wakeups drop strictly to **0.00 Hz**.
     */
    fun handleSleep() {
        val oldFast: ScheduledFuture<*>?
        val oldKA: ScheduledFuture<*>?
        val tr: ActiveTransport
        val cal: SizeWindowCalibrator?
        val bridge: LocalTCPBridge?
        stateLock.withLock {
            if (!running || stopping || sleeping) return
            sleeping = true
            keepaliveGen += 1L
            oldFast = fastFuture
            oldKA = keepaliveFuture
            fastFuture = null
            keepaliveFuture = null
            tr = transport
            cal = calibrator
            bridge = tcpBridge
        }
        oldFast?.cancel(false)
        oldKA?.cancel(false)
        cal?.setPaused(true)
        bridge?.setSleeping(true)
        if (tr is ActiveTransport.Udp) {
            tr.wire.setSleeping(true)
        }
        logger.log("device entering Doze sleep -> paused timers, bridge, calibrator & port-hop (0 Hz)")
    }

    /**
     * Android Doze wake hook (iOS `NEPacketTunnelProvider.wake` parity):
     * resets silence clocks, resumes calibrator, TCP bridge, and UDP wire, re-installs timers,
     * calls `streamConn.astray()`, and emits 1 immediate keepalive probe.
     */
    fun handleWake() {
        val sched: ScheduledExecutorService?
        val lk: TsubasaLink?
        val tr: ActiveTransport
        val cal: SizeWindowCalibrator?
        val bridge: LocalTCPBridge?
        val sc: StreamConn?
        stateLock.withLock {
            if (!running || stopping || !sleeping) return
            sleeping = false
            val now = System.nanoTime()
            lastRXNanos = now
            lastProgressRXNanos = now
            lastDataActivityNanos = now
            txUnansweredSinceNanos = null
            allDeadSinceNanos = null
            sched = scheduler
            lk = link
            tr = transport
            cal = calibrator
            bridge = tcpBridge
            sc = streamConn
        }
        cal?.setPaused(false)
        bridge?.setSleeping(false)
        if (tr is ActiveTransport.Udp) {
            tr.wire.setSleeping(false)
            tr.wire.setIdle(false)
        }
        logger.log("device woke from Doze -> resuming timers")
        sched?.let { installTimers(it) }
        sc?.astray()
        if (lk != null) {
            sendWire(lk.keepalive(), tr)
        }
    }

    fun telemetrySnapshot(): TelemetrySnapshot {
        val (logCount, logSeq, logCap) = logger.meta()
        val snap = stateLock.withLock {
            val lk = link
            if (!running || lk == null) return@withLock null
            val up = maxOf(0, ((System.currentTimeMillis() - startedAtMs) / 1000L).toInt())
            val trName = if (transport is ActiveTransport.Udp && lk.hasCapability(TsubasaCrypto.CAP_STREAM)) {
                "udp+bbr"
            } else {
                transport.wireName
            }
            TelemetryStateSnap(config?.name ?: "", trName, up, lk, bytesUp, bytesDown, streamConn)
        } ?: return TelemetrySnapshot(
            running = false,
            logSeq = logSeq,
            logCount = logCount,
            logCap = logCap
        )

        val lk = snap.link
        val (del, rec) = lk.deliveryStats()
        val rep = lk.repairStats()
        val sc = snap.streamConn
        val sStats = if (sc != null && !sc.isClosed) sc.stats else null
        val linkRttMs = lk.lastRTTSeconds() * 1000.0
        val linkMinRttMs = lk.minRTTSeconds() * 1000.0
        val linkBwMbps = lk.btlBwBytesPerSec() * 8.0 / 1_000_000.0
        val streamBwMbps = (sStats?.bandwidthBps ?: 0.0) * 8.0 / 1_000_000.0
        val rttMs = if (linkRttMs > 0.0) linkRttMs else (sStats?.srttMs ?: 0.0)
        val minRttMs = if (linkMinRttMs > 0.0) linkMinRttMs else (sStats?.minRttMs ?: 0.0)
        val btlBwMbps = maxOf(linkBwMbps, streamBwMbps)
        val linkLossPct = lk.inboundLoss() * 100.0
        val streamLossPct = if (sStats != null && sStats.lossRate >= 0.0) sStats.lossRate * 100.0 else 0.0
        val lossPct = if (linkLossPct > 0.0) linkLossPct else streamLossPct
        val stats = TunnelStatsSnapshot(
            rttMs = rttMs,
            minRttMs = minRttMs,
            btlBwMbps = btlBwMbps,
            lossPct = lossPct,
            maxWire = lk.currentParams().maxWire,
            delivered = del,
            recovered = rec + (sStats?.tailRebuilt ?: 0L),
            bytesUp = snap.bytesUp,
            bytesDown = snap.bytesDown,
            harqNacks = lk.nackCount(),
            harqAnswered = rep.answered
        )
        return TelemetrySnapshot(
            running = true,
            active = snap.active,
            transport = snap.transport,
            pqSecured = lk.secured,
            uptimeSeconds = snap.uptimeSeconds,
            engineVersion = ENGINE_VERSION,
            stats = stats,
            paths = lk.pathsSnapshot(),
            logSeq = logSeq,
            logCount = logCount,
            logCap = logCap
        )
    }

    fun logsSnapshot(): LogsSnapshot = logger.snapshot()
    fun clearLogs() = logger.clear()

    private fun establishUDP(
        ep: ServerEndpoint,
        key: ByteArray,
        cfg: TunnelConfig,
        wireShaper: WireShaper?,
        hr: IntRange?,
        hi: Double,
        timeoutSec: Double,
        sched: ScheduledExecutorService,
        cancelCheck: (() -> Boolean)? = null,
        besidePort: Int? = null,
        onRaceResolved: ((Boolean) -> Unit)? = null
    ) {
        val effectiveCancel: () -> Boolean = cancelCheck ?: { isStopped() }
        val (savedWin, savedMaxWire, prevLink, extras) = stateLock.withLock {
            val win = if (haveCalib) calibWin else DropWindow()
            val mw = if (haveCalib) calibMaxWire else cfg.maxWire
            Quad(win, mw, link, extraEndpoints)
        }
        val (curNth, curFailed, curPreferredPort, consumePreResolved) = stateLock.withLock {
            val pref = if (cfg.look.equals("quic", ignoreCase = true) && cfg.serverPorts.isEmpty() && activePort in 1..65535 && activePort != ep.port) {
                activePort
            } else {
                null
            }
            val usePre = usePreResolvedOnNextDial
            usePreResolvedOnNextDial = false
            Quad(dialNth, failedLookHellos, pref, usePre)
        }
        val prePrimary = if (consumePreResolved) HostResolver.parseIpStrings(cfg.resolvedServerIps) else emptyList()
        val preAlso = if (consumePreResolved && cfg.resolvedAlsoIps.isNotEmpty()) {
            cfg.resolvedAlsoIps.entries.associate { (k, v) -> k.trim().lowercase() to HostResolver.parseIpStrings(v) }
        } else {
            emptyMap()
        }
        val effectiveLookName = cfg.lookName.trim().ifEmpty { cfg.tcpSNI.trim() }

        val res = try {
            UDPMultiPath.dialAndHandshake(
                endpoint = ep,
                psk = key,
                paths = cfg.paths,
                shaper = wireShaper,
                look = cfg.look,
                lookName = effectiveLookName,
                hello = cfg.hello,
                pqEnabled = cfg.pqEnabled,
                fecEnabled = cfg.fecEnabled,
                allowCapBack = true,
                flowOverMs = flowOverMsOverride,
                extraEndpoints = extras,
                serverPorts = cfg.serverPorts,
                preResolvedIps = prePrimary,
                preResolvedAlsoIps = preAlso,
                dnsResolver = dnsResolver,
                ipCache = resolvedIpCache,
                hopRange = hr,
                hopIntervalSeconds = hi,
                timeoutSeconds = timeoutSec,
                isCancelled = effectiveCancel,
                protector = udpProtector,
                scheduler = sched,
                logger = logger,
                makeLink = { sess, rttNanos, activeShaper ->
                    TsubasaLink(sess, savedWin, savedMaxWire, SizingPolicy.AUTO).apply {
                        setHandshakeRTT(rttNanos)
                        if (activeShaper != null) enableObfs(activeShaper.overhead)
                        if (cfg.look.equals("quic", ignoreCase = true)) short(LOOK_QUIC_MAX_WIRE)
                    }
                },
                onDatagram = { wire -> handleInboundDatagramBatch(listOf(wire), isStream = false) },
                onDatagramBatch = { batch -> handleInboundDatagramBatch(batch, isStream = false) },
                onSessionGone = { goneLink -> handleSessionGone(goneLink) },
                sites = sites,
                dialNth = curNth,
                unansweredLookHellos = curFailed,
                preferredPort = curPreferredPort,
                besidePort = besidePort,
                onRaceResolved = onRaceResolved
            )
        } catch (e: Exception) {
            if (cfg.look.equals("quic", ignoreCase = true) && findUnsupportedVersion(e) == null) {
                stateLock.withLock {
                    failedLookHellos += 1
                    dialNth += 1
                    if (cfg.serverPorts.isEmpty() && sparePorts.isNotEmpty()) {
                        val all = listOf(ep.port) + sparePorts
                        activePort = all[Math.floorMod(dialNth, all.size)]
                    }
                }
            }
            throw e
        }

        if (cfg.look.equals("quic", ignoreCase = true)) {
            val givenSites = Sites.givenNames(effectiveLookName)
            if (givenSites.isNotEmpty() && !givenSites.any { it.equals(res.activeSite, ignoreCase = true) } && curFailed >= Sites.SITE_TRIES) {
                for (g in givenSites) sites.refuse(g)
                logger.log("look: nothing arrived behind ${Sites.said(givenSites.first(), effectiveLookName)} -> refused for 24h, now using ${Sites.said(res.activeSite, effectiveLookName)}")
            }
            val learnedSpare = if (cfg.serverPorts.isEmpty()) {
                res.session.sparePorts.filter { it in 1..65535 && it != ep.port }.distinct()
            } else {
                emptyList()
            }
            val cachedPorts = if (cfg.serverPorts.isEmpty() && learnedSpare.isEmpty() && res.canonicalServer.isNotEmpty()) {
                sites.ports(res.canonicalServer).filter { it in 1..65535 && it != ep.port }
            } else {
                learnedSpare
            }
            stateLock.withLock {
                failedLookHellos = 0
                canonicalServer = res.canonicalServer
                activePort = res.activePort
                activeTargetAddrPort = res.activeTargetAddrPort
                activeSite = res.activeSite
                activeFlowBegunWallMs = System.currentTimeMillis()
                if (cachedPorts.isNotEmpty()) {
                    sparePorts = cachedPorts
                    val keep = (listOf(res.activePort, ep.port) + cachedPorts).distinct().toIntArray()
                    sites.keepPorts(res.canonicalServer, keep)
                }
            }
            if (res.usedSparePort) {
                logger.log("look: switched to spare port :${res.activePort} (site=${Sites.said(res.activeSite, effectiveLookName)})")
            }
        }

        val lk = res.link
        if (cfg.look.equals("quic", ignoreCase = true)) {
            lk.asOne()
            // v313.90 renewFlows: zero-overhead noop when sites.far("quic") == 0 (healthy lines).
            if (cfg.renewFlows) {
                val limit = sites.far("quic")
                for (p in 0 until res.wire.pathCount) {
                    lk.flowBegins(p)
                    if (limit > 0) {
                        lk.setCredit(p, limit)
                    }
                }
            }
        }
        val activeShaper = res.activeShaper
        if (cfg.fecEnabled) {
            lk.enableFEC(cfg.fecGen, cfg.fecMin)
            if (cfg.fecHARQ) lk.enableHARQ(HARQConfig())
            if (prevLink != null) lk.inheritFEC(prevLink)
        }
        if (res.wire.pathCount > 1) lk.openPaths(res.wire.pathCount)
        if (res.wire.hasAlso) {
            lk.sayCarry(res.wire.pathCount or FrameCodec.CARRY_FEW)
        }
        // Contract #1 & #3: declare FieldEvery(250ms) and wire non-STREAM FieldReport wakeup.
        lk.wantReports(TsubasaLink.REPORT_EVERY_NANOS)
        // 314.67: say back what this server measured of the way to us last time.
        LineMemory.recall(cfg.server, underTcp = false)?.let { lk.sayLine(it) }
        lk.onReport { wakeStreamConn() }
        if (prevLink != null) {
            lk.inheritRate(prevLink)
            lk.inheritReach(prevLink)
        }
        if (cfg.tunAddr.isNotBlank()) {
            lk.sayAddrs(listOf(cfg.tunAddr))
        }
        if (prevLink != null) {
            lk.sayInPlaceOf(prevLink)
        }

        val needReorder = cfg.reorder || res.wire.pathCount > 1
        val rb = if (needReorder) {
            ReorderBuffer(0L, 256, 40L).apply { acceptLate(1000L) }
        } else null

        val cal = SizeWindowCalibrator(
            maxWireInit = cfg.maxWire,
            sendReq = { g, specs -> sendCalibrationProbeReq(g, specs) },
            onResult = { w, mw -> applyCalibration(w, mw) },
            shouldRunPeriodic = { isActiveForPeriodicWork() },
            watched = { currentLinkHasCap(TsubasaCrypto.CAP_312) },
            log = { msg -> logger.log(msg) }
        )

        val hasStreams = lk.hasCapability(TsubasaCrypto.CAP_STREAM)
        val vdnsIP = if (cfg.isRuleMode) {
            SplitRules.parseIPv4HostOrder(SplitRules.virtualDNSIP(cfg.tunAddr)) ?: 0L
        } else 0L
        val remoteDNSIP = SplitRules.parseIPv4HostOrder(cfg.dns.firstOrNull() ?: "1.1.1.1") ?: 0x0101_0101L

        var streamToPing: StreamConn? = null
        var streamToClose: StreamConn? = null
        var bridgeToStop: LocalTCPBridge? = null
        val (oldTr, oldCal) = stateLock.withLock {
            val prev = transport
            val prevC = calibrator
            val now = System.nanoTime()
            transport = ActiveTransport.Udp(res.wire)
            link = lk
            calibrator = cal
            lastHSNanos = now
            lastRXNanos = now
            lastProgressRXNanos = now
            txUnansweredSinceNanos = null
            lastDataActivityNanos = now
            lastFecAdaptDataNanos = -1L
            allDeadSinceNanos = null
            announcedHARQLinkID = -1L
            fastTickCount = 0
            wakeFastTimerLocked(resumePortHop = true)

            if (hasStreams) {
                if (tcpBridge == null) {
                    tcpBridge = LocalTCPBridge(
                        tunMTU = cfg.tunMTU,
                        virtualDNSIP = vdnsIP,
                        remoteDNSIP = remoteDNSIP,
                        openStream = { addr -> openStream(addr) },
                        deliverToTUN = { pkts -> deliverFromBridge(pkts) }
                    )
                }
                val cur = streamConn
                if (cur != null) {
                    if (streamServer == cfg.server && !cur.isClosed) {
                        streamToPing = cur
                    } else {
                        streamToClose = cur
                        streamConn = null
                        streamToken = 0L
                        streamServer = cfg.server
                    }
                } else {
                    streamServer = cfg.server
                }
            } else {
                bridgeToStop = tcpBridge
                tcpBridge = null
                streamToClose = streamConn
                streamConn = null
                streamToken = 0L
                streamServer = ""
            }
            prev to prevC
        }
        bridgeToStop?.stop()
        oldCal?.stop()
        streamToClose?.close()
        reorderLock.withLock { reorder = rb }
        retireOldTransport(oldTr, sched)

        val streamDesc = if (hasStreams) "on(v2)" else "off(ip-over-udp)"
        val pqDesc = if (lk.secured) "mlkem768" else "off"
        val c312 = if (lk.hasCapability(TsubasaCrypto.CAP_312)) "on" else "off"
        val cBack = if (lk.hasCapability(TsubasaCrypto.CAP_BACK)) "on" else "off"
        val cAlong = if (lk.usesAlong) "on" else "off"
        val cWaits = if (lk.hasCapability(TsubasaCrypto.CAP_WAITS)) "on" else "off"
        val cProbed = if (lk.hasCapability(TsubasaCrypto.CAP_PROBED)) "on" else "off"
        val cElsewhere = if (lk.hasCapability(TsubasaCrypto.CAP_ELSEWHERE)) "on" else "off"
        val cCredit = if (lk.hasCapability(TsubasaCrypto.CAP_CREDIT)) "on" else "off"
        val disguiseLabel = if (cfg.look.isNotBlank()) {
            val siteDisplay = Sites.said(res.activeSite, effectiveLookName)
            val siteTag = if (siteDisplay.isNotEmpty()) ",site=$siteDisplay" else ""
            "look=${cfg.look}(ov=${activeShaper?.overhead ?: 0}B$siteTag)"
        } else {
            "obfs=${if (wireShaper != null) "${cfg.obfsPrefix.ifEmpty { "auto" }}(ov=${activeShaper?.overhead ?: 0}B)" else "off"}"
        }
        logger.log("UDP connected v${res.session.version} session=${lk.id} rtt=${res.rttMs}ms paths=${res.wire.pathCount} $disguiseLabel pq=$pqDesc cap312=$c312 capBack=$cBack capAlong=$cAlong capWaits=$cWaits capProbed=$cProbed capElsewhere=$cElsewhere capCredit=$cCredit maxWire=${lk.outgoingMaxWire} streams=$streamDesc")
        lk.encodeShapeCfg(savedWin, savedMaxWire)?.let { res.wire.send(it) }
        if (cfg.fecEnabled && cfg.fecHARQ && !lk.usesAlong) {
            val initFecCfg = if (prevLink != null) {
                lk.encodeFecKeep(cfg.fecMin, prevLink.isWide)
            } else {
                lk.encodeFecCfg(cfg.fecMin, 0)
            }
            initFecCfg?.let { res.wire.send(it) }
            stateLock.withLock { announcedHARQLinkID = lk.id }
        } else if (lk.usesAlong) {
            stateLock.withLock { announcedHARQLinkID = lk.id }
        }
        if (prevLink != null) {
            res.wire.send(lk.keepalive())
        }
        // Flush any pending declarations (e.g. FieldEvery, FieldAddrs4, FieldPlace) right away.
        for (w in lk.tell()) res.wire.send(w)
        streamToPing?.ping()
        cal.start()
    }

    private fun establishStream(
        ep: ServerEndpoint,
        key: ByteArray,
        cfg: TunnelConfig,
        sched: ScheduledExecutorService
    ) {
        val streamHolder = AtomicReference<TCPTLSStream?>(null)
        val linkHolder = AtomicReference<TsubasaLink?>(null)
        val (savedLate, savedAnswers, consumePreResolved) = stateLock.withLock {
            val usePre = usePreResolvedOnNextDial
            usePreResolvedOnNextDial = false
            Triple(streamLate, streamAnswers, usePre)
        }
        val prePrimary = if (consumePreResolved) HostResolver.parseIpStrings(cfg.resolvedServerIps) else emptyList()
        val effectiveLookName = cfg.lookName.trim().ifEmpty { cfg.tcpSNI.trim() }
        val streamBegunMs = System.currentTimeMillis()
        val res = TCPTLSStream.dialAndHandshake(
            endpoint = ep,
            psk = key,
            sni = cfg.tcpSNI,
            insecure = cfg.tcpInsecure,
            look = cfg.look,
            lookName = effectiveLookName,
            hello = cfg.hello,
            pqEnabled = cfg.pqEnabled,
            protector = tcpProtector,
            makeLink = { sess, rttNanos ->
                TsubasaLink(sess, DropWindow(), SizingParams.MAX_UDP_PAYLOAD, SizingPolicy.AUTO).apply {
                    setHandshakeRTT(rttNanos)
                    setLossless(TCPTLSStream.STREAM_BEAT_NANOS)
                    wantReports(TsubasaLink.REPORT_EVERY_NANOS)
                    seedLateness(savedLate, savedAnswers)
                }
            },
            onMessage = { msg -> handleInboundDatagramBatch(listOf(msg), isStream = true) },
            onDisconnect = { reason ->
                val curStream = streamHolder.get()
                val curLink = linkHolder.get()
                val ageNanos = curStream?.sessionAgeNanos ?: 0L
                if (curLink != null) {
                    val (late, ans) = curLink.lateness()
                    stateLock.withLock {
                        streamLate = late
                        streamAnswers = ans
                    }
                    if (cfg.renewFlows && cfg.look.equals("tls", ignoreCase = true)) {
                        val carried = curLink.carried(0)
                        val tlsSite = stateLock.withLock { activeSite }
                        if (carried >= Sites.FLOW_GOES_ON) {
                            sites.goesOn("tls", carried.toInt())
                            if (tlsSite.isNotEmpty()) sites.goesOn("tls", tlsSite, ep.port)
                        } else if (carried >= Sites.FLOW_LEAST) {
                            sites.cut("tls", carried.toInt())
                            if (tlsSite.isNotEmpty()) sites.cut("tls", tlsSite, ep.port, carried.toInt(), streamBegunMs, System.currentTimeMillis())
                        }
                    }
                }
                val immediate = ageNanos >= TCPTLSStream.RECONNECT_IMMEDIATE_THRESHOLD_NANOS
                logger.log("TCP/TLS disconnected ($reason, age=${ageNanos / 1_000_000L}ms, immediate=$immediate)")
                triggerReconnect(reason, preferStream = false, settleMs = if (immediate) 0L else 200L)
            },
            sites = sites,
            preResolvedIps = prePrimary,
            dnsResolver = dnsResolver,
            ipCache = resolvedIpCache
        )
        streamHolder.set(res.stream)

        val lk = res.link
        if (cfg.tunAddr.isNotBlank()) {
            lk.sayAddrs(listOf(cfg.tunAddr))
        }
        if (cfg.renewFlows && cfg.look.equals("tls", ignoreCase = true)) {
            lk.flowBegins(0)
            val limit = sites.far("tls")
            if (limit > 0) lk.setCredit(0, limit)
        }
        linkHolder.set(lk)

        var oldStreamConn: StreamConn? = null
        var oldBridge: LocalTCPBridge? = null
        val (oldTr, oldCal) = stateLock.withLock {
            val prev = transport
            val prevC = calibrator
            oldStreamConn = streamConn
            oldBridge = tcpBridge
            val now = System.nanoTime()
            transport = ActiveTransport.Stream(res.stream)
            link = lk
            calibrator = null
            streamConn = null
            streamToken = 0L
            streamServer = ""
            tcpBridge = null
            lastHSNanos = now
            lastRXNanos = now
            lastProgressRXNanos = now
            txUnansweredSinceNanos = null
            allDeadSinceNanos = null
            consecutiveDeadUDPs = 0
            prev to prevC
        }
        oldBridge?.stop()
        oldStreamConn?.close()
        oldCal?.stop()
        reorderLock.withLock { reorder = null }
        retireOldTransport(oldTr, sched)

        res.stream.startPulse(lk, TCPTLSStream.STREAM_BEAT_MS)
        res.stream.signalPulse()
        val pqDesc = if (lk.secured) "mlkem768" else "off"
        val modeLabel = if (cfg.look.isNotBlank()) {
            val givenCount = Sites.givenNames(effectiveLookName).size
            "look=${cfg.look}(${if (givenCount > 0) "<given:$givenCount>" else "auto-29"})"
        } else {
            "sni=${cfg.tcpSNI.ifEmpty { "none" }}"
        }
        logger.log("TCP/TLS connected v${res.session.version} session=${lk.id} $modeLabel pq=$pqDesc")
    }

    private fun retireOldTransport(old: ActiveTransport, sched: ScheduledExecutorService) {
        when (old) {
            ActiveTransport.None -> {}
            is ActiveTransport.Udp -> {
                try {
                    sched.schedule({ old.wire.close() }, 2000L, TimeUnit.MILLISECONDS)
                } catch (_: Exception) {
                    old.wire.close()
                }
            }
            is ActiveTransport.Stream -> old.stream.close()
        }
    }

    private fun sendCalibrationProbeReq(gen: Long, specs: List<ProbeSpec>): Boolean {
        val (lk, tr, run) = stateLock.withLock { Triple(link, transport, running) }
        if (!run || lk == null || tr !is ActiveTransport.Udp) return false
        return try {
            tr.wire.send(lk.encodeProbeReq(gen, specs))
        } catch (_: Exception) {
            false
        }
    }

    private fun applyCalibration(win: DropWindow, maxWire: Int) {
        val (lk, tr) = stateLock.withLock {
            haveCalib = true
            calibWin = win
            calibMaxWire = maxWire
            link to transport
        }
        if (lk == null) return
        try { lk.setWindow(win, maxWire) } catch (_: Exception) {}
        if (tr is ActiveTransport.Udp) {
            lk.encodeShapeCfg(win, maxWire)?.let { tr.wire.send(it) }
        }
        logger.log("calibrated: shaping wire [${win.lo},${win.hi}] maxWire=$maxWire")
    }

    private fun handleInboundDatagram(wire: ByteArray, isStream: Boolean) {
        handleInboundDatagramBatch(listOf(wire), isStream)
    }

    /**
     * Burst-batched inbound datagram pipeline (`v3.5.8` hot-path speedup):
     * acquires `stateLock` ONCE at batch entry and ONCE at batch exit (instead of 3× per packet),
     * decodes all datagrams in the burst, coalesces all stream packets into a single `receiveBatchOn`,
     * and preserves strict 0 Hz idle disarm behavior.
     */
    private fun handleInboundDatagramBatch(wires: List<ByteArray>, isStream: Boolean) {
        if (wires.isEmpty()) return
        val snap = stateLock.withLock {
            if (!running) return
            val lk = link ?: return
            InboundSnap(lk, transport, calibrator, streamConn)
        }
        val lk = snap.link
        val tr = snap.transport
        val cal = snap.calibrator
        val snapSc = snap.streamConn

        val now = System.nanoTime()
        var decodedAny = false
        var sawProgress = false
        var sawData = false
        var singleStreamPath = -1
        var singleStreamToken = 0L
        var singleStreamData: ByteArray? = null
        var streamPackets: ArrayList<Triple<Long, Int, ByteArray>>? = null
        var datagramPackets: ArrayList<StreamWireCodec.DecodedDatagramPacket>? = null
        var toDeliver: ArrayList<ByteArray>? = null
        var newSpareList: ArrayList<Int>? = null
        var tcpEvents: ArrayList<LinkEvent>? = null

        for (wi in wires.indices) {
            val events = try {
                lk.decode(wires[wi])
            } catch (_: Exception) {
                continue
            }
            decodedAny = true
            if (isStream && tr is ActiveTransport.Stream && events.isNotEmpty()) {
                val list = tcpEvents ?: ArrayList<LinkEvent>(events.size).also { tcpEvents = it }
                list.addAll(events)
            }

            for (ei in events.indices) {
                when (val ev = events[ei]) {
                    is LinkEvent.Data -> {
                        sawProgress = true
                        sawData = true
                        if (!isStream && ev.payload.isNotEmpty() && ev.payload[0] == StreamWireConstants.DATAGRAM_PACKET_TAG) {
                            val decoded = StreamWireCodec.decodeDatagramPacket(ev.payload)
                            if (decoded != null) {
                                val list = datagramPackets ?: ArrayList<StreamWireCodec.DecodedDatagramPacket>(1).also { datagramPackets = it }
                                list.add(decoded)
                            }
                        } else if (!isStream && ev.ordered) {
                            val ready = reorderLock.withLock {
                                val rb = reorder ?: return@withLock listOf(ev.payload)
                                val list = ArrayList<ByteArray>()
                                list.addAll(rb.push(ev.seq, ev.payload, now))
                                list.addAll(rb.release(now))
                                list
                            }
                            if (ready.isNotEmpty()) {
                                val out = toDeliver ?: ArrayList<ByteArray>(ready.size).also { toDeliver = it }
                                out.addAll(ready)
                            }
                        } else {
                            val out = toDeliver ?: ArrayList<ByteArray>(2).also { toDeliver = it }
                            out.add(ev.payload)
                        }
                    }
                    is LinkEvent.Stream -> {
                        sawProgress = true
                        if (singleStreamData == null && streamPackets == null) {
                            singleStreamToken = ev.token
                            singleStreamPath = ev.path
                            singleStreamData = ev.data
                        } else {
                            val list = streamPackets ?: ArrayList<Triple<Long, Int, ByteArray>>(maxOf(4, wires.size)).also {
                                streamPackets = it
                                singleStreamData?.let { first ->
                                    it.add(Triple(singleStreamToken, singleStreamPath, first))
                                    singleStreamData = null
                                }
                            }
                            list.add(Triple(ev.token, ev.path, ev.data))
                        }
                    }
                    is LinkEvent.FecCfg -> {
                        lk.setRedundancy(ev.redundancy)
                        lk.setEgressLoss(ev.lossPPM)
                    }
                    is LinkEvent.Nack -> {
                        sawProgress = true
                        if (!isStream) {
                            for (w in lk.answerNack(ev.entries)) sendWire(w, tr)
                        }
                    }
                    is LinkEvent.ProbeReq -> {
                        sawProgress = true
                        if (!isStream) {
                            for (sp in ev.specs) {
                                for (i in 0 until sp.count) {
                                    lk.encodeProbe(ev.gen, sp.size)?.let { sendWire(it, tr) }
                                }
                            }
                        }
                    }
                    is LinkEvent.ShapeCfg -> {
                        sawProgress = true
                        try { lk.setWindow(ev.win, ev.maxWire) } catch (_: Exception) {}
                    }
                    is LinkEvent.Reported -> {
                        sawProgress = true
                    }
                    is LinkEvent.Answer -> {
                        // UDP: answer FlagWant / fresh declarations immediately;
                        // TCP/TLS stream: NEVER write inside readLoop — async pulse handles via heard(events)!
                        if (!isStream) {
                            lk.tellOn(ev.path)?.let { sendWire(it, tr) }
                        }
                    }
                    is LinkEvent.Keepalive -> {
                        if (ev.over) {
                            val mode = if (ev.anew) "reload (anew=1)" else "shutdown (anew=0)"
                            logger.log("keepover: server signaled $mode -> reconnecting immediately")
                            triggerReconnect("keepover ($mode)", preferStream = false, settleMs = 0L)
                            snapSc?.astray()
                        }
                    }
                    is LinkEvent.Probe -> {
                        sawProgress = true
                        if (ev.gen == 0L) {
                            cal?.look()
                        } else {
                            cal?.onProbe(ev.gen, ev.size)
                        }
                    }
                    is LinkEvent.Reply -> {
                        for (w in ev.wires) sendWire(w, tr)
                    }
                    is LinkEvent.Ports -> {
                        sawProgress = true
                        val (_, newSpare) = Sites.splitPorts(ev.ports)
                        if (newSpare.isNotEmpty()) {
                            val acc = newSpareList ?: ArrayList<Int>(newSpare.size).also { newSpareList = it }
                            for (p in newSpare) acc.add(p)
                        }
                    }
                    is LinkEvent.Line -> {
                        sawProgress = true
                        stateLock.withLock { config }?.let { cfg ->
                            LineMemory.remember(cfg.server, underTcp = false, ev.resume)
                        }
                        logger.log(
                            "line: server measured %.1f Mbps (all %.1f) rtt %dms loss %.2f%%".format(
                                ev.resume.bandwidth * 8 / 1e6, ev.resume.all * 8 / 1e6,
                                ev.resume.minRttNanos / 1_000_000, ev.resume.seen * 100
                            )
                        )
                    }
                    is LinkEvent.Knocked -> { sawProgress = true }
                    is LinkEvent.Carry, is LinkEvent.Addrs, is LinkEvent.Hops, is LinkEvent.Place,
                    is LinkEvent.MapData, is LinkEvent.Via, is LinkEvent.Have, is LinkEvent.From,
                    is LinkEvent.Credit -> {
                        sawProgress = true
                    }
                }
            }
        }

        if (!decodedAny) return

        // CapProbed: emit any immediately triggered PMTU probe bursts right after FieldReport decode.
        if (!isStream && lk.hasCapability(TsubasaCrypto.CAP_PROBED)) {
            for (w in lk.reachProbes(now)) sendWire(w, tr)
        }

        // Strict 0 Hz idle preservation: flush standalone owed reports directly when fast timer is disarmed.
        val hasStreamEvents = singleStreamData != null || streamPackets != null
        val hasOpenStreams = hasStreamEvents && snapSc != null && snapSc.openStreamCount > 0
        if (!isStream && !sawData && !hasOpenStreams && lk.isDue && !isFastTimerArmed) {
            for (w in lk.tell()) sendWire(w, tr)
        }

        val stillDue = !isStream && lk.isDue
        var targetConn: StreamConn? = null
        var matchedSinglePath = -1
        var matchedSingleData: ByteArray? = null
        var matchedStreamPackets: ArrayList<Pair<Int, ByteArray>>? = null
        var matchedDatagrams: ArrayList<Pair<Long, ByteArray>>? = null
        val wakeWire: UDPMultiPath? = stateLock.withLock {
            lastRXNanos = now
            val spares = newSpareList
            if (spares != null) {
                val epPort = endpoint?.port ?: 0
                val merged = (sparePorts + spares).filter { it in 1..65535 && it != epPort }.distinct()
                if (merged.isNotEmpty()) {
                    sparePorts = merged
                    if (canonicalServer.isNotEmpty()) {
                        sites.keepPorts(canonicalServer, (listOf(activePort, epPort) + merged).distinct().toIntArray())
                    }
                }
            }
            val sp = streamPackets
            val sSingle = singleStreamData
            val dp = datagramPackets
            val sc = streamConn
            if (sSingle != null && sc != null) {
                if (singleStreamToken == streamToken) {
                    targetConn = sc
                    matchedSinglePath = singleStreamPath
                    matchedSingleData = sSingle
                    bytesDown += sSingle.size.toLong()
                }
            } else if (sp != null && sc != null) {
                val tok = streamToken
                var validBytes = 0L
                for (i in sp.indices) {
                    val item = sp[i]
                    if (item.first == tok) {
                        val out = matchedStreamPackets ?: ArrayList<Pair<Int, ByteArray>>(sp.size).also { matchedStreamPackets = it }
                        out.add(item.second to item.third)
                        validBytes += item.third.size.toLong()
                    }
                }
                if (matchedStreamPackets != null) {
                    targetConn = sc
                    bytesDown += validBytes
                }
            }
            if (dp != null && sc != null) {
                val tok = streamToken
                var validDgBytes = 0L
                for (i in dp.indices) {
                    val item = dp[i]
                    if (item.token == tok) {
                        val out = matchedDatagrams ?: ArrayList<Pair<Long, ByteArray>>(dp.size).also { matchedDatagrams = it }
                        out.add(item.streamId to item.payload)
                        validDgBytes += item.payload.size.toLong()
                    }
                }
                if (matchedDatagrams != null) {
                    targetConn = sc
                    bytesDown += validDgBytes
                }
            }
            if (sawProgress) {
                lastProgressRXNanos = now
                txUnansweredSinceNanos = null
                allDeadSinceNanos = null
            }
            val matchedAnyStream = matchedSingleData != null || matchedStreamPackets != null
            val activeStreamRx = matchedAnyStream && (hasOpenStreams || fastFuture != null)
            if (sawData || activeStreamRx) {
                consecutiveDeadUDPs = 0
                lastDataActivityNanos = now
                lastDataActivityReason = "rx-stream=${if (sSingle != null) 1 else (sp?.size ?: 0)}-data=${toDeliver?.size ?: 0}"
                wakeFastTimerLocked(resumePortHop = true)
            } else if (stillDue) {
                wakeFastTimerLocked(resumePortHop = false)
                null
            } else {
                null
            }
        }
        wakeWire?.setIdle(false)
        val tc = targetConn
        val ms = matchedSingleData
        if (tc != null && ms != null) {
            tc.receiveOn(matchedSinglePath, ms)
        } else {
            val mp = matchedStreamPackets
            if (tc != null && mp != null && mp.isNotEmpty()) {
                tc.receiveBatchOn(mp)
            }
        }
        val md = matchedDatagrams
        if (tc != null && md != null && md.isNotEmpty()) {
            for (i in md.indices) {
                tc.deliverDatagram(md[i].first, md[i].second)
            }
        }
        if (isStream && tr is ActiveTransport.Stream) {
            tr.stream.heard(tcpEvents ?: emptyList())
        }
        val td = toDeliver
        if (td != null && td.isNotEmpty()) deliverDown(td)
    }

    private fun deliverDown(packets: List<ByteArray>) {
        val valid = ArrayList<ByteArray>(packets.size)
        var bytes = 0L
        for (p in packets) {
            if (p.isEmpty() || p.size > 4096 || ((p[0].toInt() ushr 4) and 0x0F) != 4) continue
            valid.add(p)
            bytes += p.size.toLong()
        }
        if (valid.isEmpty()) return
        stateLock.withLock { bytesDown += bytes }
        deliverRef.get()?.invoke(valid)
    }

    private fun deliverFromBridge(packets: List<ByteArray>) {
        if (packets.isEmpty()) return
        deliverRef.get()?.invoke(packets)
    }

    private fun sendWire(wire: ByteArray, tr: ActiveTransport) {
        when (tr) {
            is ActiveTransport.Udp -> tr.wire.send(wire)
            is ActiveTransport.Stream -> tr.stream.send(wire)
            ActiveTransport.None -> {}
        }
    }

    private fun wakeFastTimerLocked(resumePortHop: Boolean): UDPMultiPath? {
        if (!running || stopping || sleeping) return null
        val sched = scheduler ?: return null
        // Re-arm disarmed CapBack keepalive timer when real traffic resumes.
        if (resumePortHop && keepaliveFuture == null && keepaliveSec > 0.0) {
            keepaliveFuture = scheduleNextKeepaliveLocked(sched, keepaliveSec)
        }
        if (fastFuture != null) return null
        fastFuture = try {
            sched.scheduleAtFixedRate({ safeRun { onConsolidatedFastTick() } }, 25, 25, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
            null
        }
        return if (resumePortHop && transport is ActiveTransport.Udp) {
            (transport as ActiveTransport.Udp).wire
        } else null
    }

    private fun isActiveForPeriodicWork(): Boolean {
        val now = System.nanoTime()
        return stateLock.withLock {
            running && !sleeping && fastFuture != null && (now - lastDataActivityNanos) * 1e-9 < 30.0
        }
    }

    internal fun jitteredKeepaliveDelayMs(baseSec: Double): Long =
        maxOf(1000L, (baseSec * 1000.0 * Random.nextDouble(0.7, 1.3)).toLong())

    private fun scheduleNextKeepaliveLocked(sched: ScheduledExecutorService, kaSec: Double): ScheduledFuture<*>? {
        if (kaSec <= 0.0 || !running || stopping || sleeping) return null
        val delayMs = jitteredKeepaliveDelayMs(kaSec)
        keepaliveGen += 1L
        val myGen = keepaliveGen
        return try {
            sched.schedule({
                safeRun { onKeepaliveTick(sched, myGen) }
            }, delayMs, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
            null
        }
    }

    private fun installTimers(sched: ScheduledExecutorService) {
        var oldFast: ScheduledFuture<*>? = null
        var oldKA: ScheduledFuture<*>? = null
        stateLock.withLock {
            if (!running || stopping || sleeping || config == null) return@withLock
            oldFast = fastFuture
            oldKA = keepaliveFuture
            fastFuture = try {
                sched.scheduleAtFixedRate({ safeRun { onConsolidatedFastTick() } }, 25, 25, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                null
            }
            keepaliveFuture = scheduleNextKeepaliveLocked(sched, keepaliveSec)
            fastTickCount = 0
        }
        oldFast?.cancel(false)
        oldKA?.cancel(false)
    }

    private fun safeRun(block: () -> Unit) {
        try {
            block()
        } catch (_: Exception) {}
    }

    private fun onConsolidatedFastTick() {
        val now = System.nanoTime()
        val snap = stateLock.withLock {
            if (!running || sleeping) return
            fastTickCount += 1
            FastTickSnap(link, transport, config, announcedHARQLinkID, fastTickCount, lastDataActivityNanos, lastHSNanos)
        }
        val lk = snap.link ?: return
        val cfg = snap.cfg ?: return
        val tr = snap.transport as? ActiveTransport.Udp ?: return
        val tick = snap.tick

        // 1. FEC flush + HARQ announce + HARQ NACK scan (25ms; CapAlong skips legacy FieldFEC)
        if (cfg.fecEnabled) {
            for (w in lk.flush()) tr.wire.send(w)
            if (!lk.usesAlong && cfg.fecHARQ && snap.announcedID != lk.id) {
                lk.encodeFecCfg(cfg.fecMin, 0)?.let { tr.wire.send(it) }
                stateLock.withLock { announcedHARQLinkID = lk.id }
            }
            for (w in lk.nackScan()) tr.wire.send(w)
        }

        // 2. Reorder buffer hold release (25ms, exact deadline checked)
        val (flushed, reorderPending) = reorderLock.withLock {
            val rb = reorder ?: return@withLock emptyList<ByteArray>() to 0
            val out = rb.release(now)
            out to rb.pendingCount
        }
        if (flushed.isNotEmpty()) deliverDown(flushed)

        // 3. Wire v2 standalone TLV fields + active-probe failover + CapProbed PMTU probes
        if (lk.isDue) {
            for (w in lk.tell()) tr.wire.send(w)
        }
        for (w in lk.pathProbes(now)) tr.wire.send(w)
        if (lk.hasCapability(TsubasaCrypto.CAP_PROBED)) {
            for (w in lk.reachProbes(now)) tr.wire.send(w)
        }

        // 3b. Passive length-drop detector (`lengths`, Cap312): trigger on-demand calibration
        val vanishedBytes = lk.vanished()
        if (vanishedBytes > 0) {
            logger.log("lengths: passive length-drop detected above ${vanishedBytes}B -> triggering calibration")
            stateLock.withLock { calibrator }?.look()
        }

        // 4. Failover watchdog & renewFlows check every 40 ticks (~1.0s; noop when flowCredit == 0)
        if (tick % 40 == 0) {
            if (cfg.renewFlows && cfg.look.equals("quic", ignoreCase = true) && tr.wire.hasLookFlows) {
                checkRenewFlows(lk, tr.wire)
            }
            onFailoverTick()
        }

        // 5. Legacy Adaptive FEC feedback every 80 ticks (~2.0s; disabled under CapAlong)
        val dataAge = (now - snap.lastDataNanos) * 1e-9
        val hsAge = (now - snap.lastHSNanos) * 1e-9
        if (cfg.fecEnabled && !lk.usesAlong && tick % 80 == 0) {
            onFECAdaptTick(lk, tr.wire, cfg, dataAge, snap.lastDataNanos)
        }

        // 6. Path summary log every 400 ticks (~10s)
        if (lk.isMultipath && tick % 400 == 0) {
            val desc = lk.pathsSnapshot().joinToString(" | ") { p ->
                val star = if (p.active) "*" else ""
                when {
                    p.dead -> "${p.id}$star dead"
                    p.loss != null -> "%d%s %.1f%% %dms".format(p.id, star, p.loss * 100.0, p.rttMs)
                    else -> "${p.id}$star measuring"
                }
            }
            val changed = stateLock.withLock {
                if (lastPathsDesc == desc) false
                else {
                    lastPathsDesc = desc
                    true
                }
            }
            if (changed) logger.log("paths: $desc")
        }

        // 7. Auto-shift to strict 0 Hz IDLE gear once quiet >= 5.5s & queues/fields/asks drained
        if (dataAge >= IDLE_QUIET_SECONDS &&
            hsAge >= IDLE_QUIET_SECONDS &&
            reorderPending == 0 &&
            !lk.hasPendingFastWork() &&
            !lk.isDue &&
            !lk.isAsking &&
            (!cfg.fecEnabled || !cfg.fecHARQ || snap.announcedID == lk.id)
        ) {
            var toCancel: ScheduledFuture<*>? = null
            var kaToCancel: ScheduledFuture<*>? = null
            var idleWire: UDPMultiPath? = null
            stateLock.withLock {
                if (!running || sleeping || fastFuture == null) return@withLock
                val checkNow = System.nanoTime()
                val freshAge = (checkNow - lastDataActivityNanos) * 1e-9
                if (freshAge < IDLE_QUIET_SECONDS || lk.isDue || lk.isAsking) return@withLock
                toCancel = fastFuture
                fastFuture = null
                if (transport is ActiveTransport.Udp) {
                    val udp = (transport as ActiveTransport.Udp).wire
                    idleWire = udp
                    // Under CapBack + 0 open streams (mayRest), disarm keepaliveFuture too for
                    // true 0.00 Hz local CPU wakeups (re-armed by wakeFastTimerLocked on next packet).
                    if (mayRestLocked(checkNow, lk, udp)) {
                        keepaliveGen += 1L
                        kaToCancel = keepaliveFuture
                        keepaliveFuture = null
                    }
                }
            }
            toCancel?.cancel(false)
            kaToCancel?.cancel(false)
            idleWire?.setIdle(true)
            if (toCancel != null) {
                lk.rest(now)
            }
        }
    }

    private fun onFECAdaptTick(
        lk: TsubasaLink,
        wire: UDPMultiPath,
        cfg: TunnelConfig,
        dataAge: Double,
        lastDataNanos: Long
    ) {
        val (loss, symbols) = lk.inboundLossSample()
        val peerK = (lk.peerGenerationSize() + 0.5).toInt()
        val k = if (peerK >= 1) minOf(peerK, FECConstants.MAX_GEN_K) else cfg.fecGen

        val r = when {
            symbols < 8 -> cfg.fecMin
            symbols < 32 -> FECMath.repairsFor(loss, k, cfg.fecTarget, cfg.fecMin, minOf(2, cfg.fecMax))
            else -> {
                val p = FECMath.wilsonUpper(loss, symbols, 1.645)
                FECMath.repairsFor(p, k, cfg.fecTarget, cfg.fecMin, cfg.fecMax)
            }
        }
        val shouldSend = stateLock.withLock {
            if (dataAge >= 5.0 && fecLastR == r && lastFecAdaptDataNanos == lastDataNanos) {
                false
            } else {
                lastFecAdaptDataNanos = lastDataNanos
                true
            }
        }
        if (!shouldSend) return

        val cfgFrame = if (symbols >= 128 && loss == 0.0) {
            lk.encodeFecWide(r, 0)
        } else {
            lk.encodeFecCfg(r, (loss * 1_000_000.0).toInt())
        }
        cfgFrame?.let { wire.send(it) }

        val logLine = stateLock.withLock {
            fecAdaptRounds += 1
            if (r == fecLastR && fecAdaptRounds < 10) return@withLock null
            fecLastR = r
            fecAdaptRounds = 0
            if (fecLogLinkID != lk.id) {
                fecLogLinkID = lk.id
                fecLogGens = 0L; fecLogSources = 0L; fecLogRepairs = 0L
            }
            val rep = lk.repairStats()
            val ds = rep.sources - fecLogSources
            val dr = rep.repairs - fecLogRepairs
            fecLogGens = rep.gens; fecLogSources = rep.sources; fecLogRepairs = rep.repairs
            val overhead = if (ds > 0L) 100.0 * dr.toDouble() / ds.toDouble() else 0.0
            "fec: inbound %.2f%% (%d syms, ~%d/gen) -> ask %d/gen | egress overhead %.1f%% (peer asks %d) | harq: %d nacks, %d ans"
                .format(loss * 100.0, symbols, k, r, overhead, rep.redundancy, lk.nackCount(), rep.answered)
        }
        if (logLine != null) logger.log(logLine)
    }

    private fun mayRestLocked(nowNanos: Long, lk: TsubasaLink, wire: UDPMultiPath): Boolean {
        if (!wire.hasLookFlows) return false
        if (!lk.hasCapability(TsubasaCrypto.CAP_BACK or TsubasaCrypto.CAP_STREAM)) return false
        if (lastRawPacketNanos != 0L && (nowNanos - lastRawPacketNanos) < PACKETS_OPEN_NANOS) return false
        val sc = streamConn
        return sc == null || sc.isClosed || sc.openStreamCount == 0
    }

    private fun handleSessionGone(goneLink: TsubasaLink) {
        val shouldReconnect = stateLock.withLock {
            running && !stopping && link === goneLink
        }
        if (!shouldReconnect) return
        logger.log("capBack: server no longer holds session ${goneLink.id} (fieldHere=0) -> reconnecting")
        triggerReconnect("session gone (fieldHere=0)", preferStream = false, settleMs = 0L)
        stateLock.withLock { streamConn }?.astray()
    }

    private fun onKeepaliveTick(sched: ScheduledExecutorService, myGen: Long) {
        val now = System.nanoTime()
        val pair = stateLock.withLock {
            if (!running || stopping || sleeping || scheduler !== sched || keepaliveGen != myGen) {
                return@withLock null
            }
            val lk = link ?: run {
                keepaliveFuture = null
                return@withLock null
            }
            val tr = transport as? ActiveTransport.Udp ?: run {
                keepaliveFuture = if (keepaliveSec > 0.0) scheduleNextKeepaliveLocked(sched, keepaliveSec) else null
                return@withLock null
            }
            // Under CapBack, when nothing is open (0 open streams & no recent raw packets),
            // disarm keepaliveFuture completely (strict 0.00 Hz idle; re-armed on next outbound traffic).
            if (mayRestLocked(now, lk, tr.wire)) {
                keepaliveFuture = null
                return@withLock null
            }
            keepaliveFuture = if (keepaliveSec > 0.0) scheduleNextKeepaliveLocked(sched, keepaliveSec) else null
            if (keepaliveSec > 0.0 && (now - lastDataActivityNanos) * 1e-9 < keepaliveSec * 0.6) {
                return@withLock null
            }
            lk to tr
        } ?: return
        val lk = pair.first
        val tr = pair.second
        tr.wire.send(lk.keepalive())
        // Do NOT blindly wake the 40 Hz fast timer on every idle keepalive (prevents 220 CPU wakeups
        // per 25s while idle); only wake if outbound TX is unanswered or a TLV report is owed.
        stateLock.withLock {
            if (running && !stopping && !sleeping && (txUnansweredSinceNanos != null || lk.isDue)) {
                wakeFastTimerLocked(resumePortHop = false)
            }
        }
    }

    private data class FailoverAction(
        val reason: String,
        val escalate: Boolean,
        val besidePort: Int? = null,
        val doubtSite: String = "",
        val doubtAnswered: Boolean = false
    )

    /**
     * Proactive QUIC look flow renewal when a firewall cut limit has been learned (`renewFlows`, v313.90).
     * Zero-overhead noop on healthy lines where `sites.far("quic") == 0` and `lk.credit(p) == 0`.
     */
    private fun checkRenewFlows(lk: TsubasaLink, wire: UDPMultiPath) {
        val farLimit = sites.far("quic")
        val (siteNow, portNow) = stateLock.withLock { activeSite to activePort }
        val nPaths = wire.pathCount
        for (p in 0 until nPaths) {
            val curCredit = lk.credit(p)
            if (curCredit == 0 && farLimit == 0) continue
            val carried = lk.carried(p)
            if (carried >= Sites.FLOW_GOES_ON) {
                sites.goesOn("quic", carried.toInt())
                if (siteNow.isNotEmpty() && portNow > 0) {
                    sites.goesOn("quic", siteNow, portNow)
                }
                if (curCredit > 0) {
                    lk.setCredit(p, 0)
                }
                continue
            }
            if (curCredit == 0 && farLimit > 0) {
                lk.setCredit(p, farLimit)
                continue
            }
            val limit = if (curCredit > 0) curCredit else farLimit
            val budget = LinkFields.spends(limit).toLong()
            if (carried >= budget && wire.renewFlow(p)) {
                logger.log("renewFlows: proactively rotated QUIC flow path=$p after $carried/$limit pkts")
            }
        }
    }

    private fun onFailoverTick() {
        val now = System.nanoTime()
        val action: FailoverAction? = stateLock.withLock {
            if (!running || sleeping || reconnecting) return@withLock null
            val tr = transport as? ActiveTransport.Udp ?: return@withLock null
            val lk = link ?: return@withLock null
            val cfg = config ?: return@withLock null
            val ep = endpoint ?: return@withLock null
            // Intentionally resting CapBack flows are not dead: next outbound traffic resumes 0-RTT!
            if (tr.wire.isResting()) return@withLock null

            // v313.33 CapElsewhere / v313.91 explicit serverPorts fast blocked-SNI & closed-port failover:
            // when unheard on a look=quic session that has configured serverPorts or spare ports, probe immediately.
            val isLookQuic = cfg.look.equals("quic", ignoreCase = true)
            val altPorts = if (isLookQuic) {
                val pool = if (cfg.serverPorts.isNotEmpty()) cfg.serverPorts else (listOf(ep.port) + sparePorts)
                pool.filter { it in 1..65535 && it != activePort }.distinct()
            } else {
                emptyList()
            }
            val unheardSince = if (isLookQuic && altPorts.isNotEmpty()) lk.unheard(now) else null
            if (unheardSince != null) {
                val wallNow = System.currentTimeMillis()
                if (cfg.renewFlows) {
                    val carried = lk.carried(0)
                    if (carried >= Sites.FLOW_LEAST && carried < Sites.FLOW_GOES_ON) {
                        sites.cut("quic", carried.toInt())
                        if (activeSite.isNotEmpty() && activePort > 0) {
                            sites.cut("quic", activeSite, activePort, carried.toInt(), activeFlowBegunWallMs, wallNow)
                        }
                    }
                }
                val sinceWallMs = wallNow - maxOf(0L, (now - unheardSince) / 1_000_000L)
                val arrivedNanos = lk.arrivedAtNanos()
                val arrivedWallMs = if (arrivedNanos > 0L) {
                    wallNow - maxOf(0L, (now - arrivedNanos) / 1_000_000L)
                } else 0L
                val (suspectedSite, wasAnswered) = sites.behind(activeTargetAddrPort, arrivedWallMs, sinceWallMs)
                val nextSpare = altPorts[Math.floorMod(spareTurn, altPorts.size)]
                spareTurn += 1
                return@withLock FailoverAction(
                    reason = "QUIC look unheard on :$activePort (probing :$nextSpare)",
                    escalate = false,
                    besidePort = nextSpare,
                    doubtSite = suspectedSite,
                    doubtAnswered = wasAnswered
                )
            }

            var reason: String? = null
            if (lk.isSilent(now)) {
                if (isLookQuic && cfg.renewFlows) {
                    val carried = lk.carried(0)
                    if (carried >= Sites.FLOW_LEAST && carried < Sites.FLOW_GOES_ON) {
                        sites.cut("quic", carried.toInt())
                        if (activeSite.isNotEmpty() && activePort > 0) {
                            sites.cut("quic", activeSite, activePort, carried.toInt(), activeFlowBegunWallMs, System.currentTimeMillis())
                        }
                    }
                }
                if (allDeadSinceNanos == null) allDeadSinceNanos = now
                val since = allDeadSinceNanos!!
                if ((now - since) * 1e-9 >= 4.0 || !lk.isMultipath) {
                    reason = if (lk.isMultipath) "all UDP paths silent >= 4s" else "UDP path silent (10^-6 failover)"
                }
            } else {
                allDeadSinceNanos = null
            }

            val tx = lastTXNanos
            if (reason == null && tx != null && (now - tx) * 1e-9 < 5.0) {
                val unansweredSince = txUnansweredSinceNanos
                val unansweredFor = if (unansweredSince != null) (now - unansweredSince) * 1e-9 else 0.0
                val progressSilent = (now - lastProgressRXNanos) * 1e-9
                if (unansweredFor > 8.0 && progressSilent > 8.0) {
                    reason = "UDP uplink silent %.1fs (ignoring keepalives)".format(unansweredFor)
                }
            }

            if (reason == null) return@withLock null

            consecutiveDeadUDPs = if ((now - lastHSNanos) * 1e-9 > 30.0) 1 else consecutiveDeadUDPs + 1
            allDeadSinceNanos = null
            val escalate = cfg.transport.equals("auto", ignoreCase = true) && consecutiveDeadUDPs >= 2
            FailoverAction(reason, escalate)
        }

        if (action != null) {
            if (action.escalate) {
                logger.log("${action.reason} (repeat in auto mode) -> escalating to TCP/TLS")
                triggerReconnect(action.reason, preferStream = true)
            } else {
                logger.log("${action.reason} -> make-before-break UDP reconnect")
                triggerReconnect(
                    reason = action.reason,
                    preferStream = false,
                    besidePort = action.besidePort,
                    doubtSite = action.doubtSite,
                    doubtAnswered = action.doubtAnswered
                )
            }
        }
    }

    private fun triggerReconnect(
        reason: String,
        preferStream: Boolean,
        settleMs: Long = 0L,
        besidePort: Int? = null,
        doubtSite: String = "",
        doubtAnswered: Boolean = false
    ) {
        val snap = stateLock.withLock {
            if (!running || stopping || reconnecting) return@withLock null
            val cfg = config ?: return@withLock null
            val ep = endpoint ?: return@withLock null
            val key = psk ?: return@withLock null
            val sched = scheduler ?: return@withLock null
            reconnecting = true
            pendingPathChange = false
            ReconnectSnap(cfg, ep, key, shaper, hopRange, hopIntervalSec, sched, pathGeneration)
        } ?: return

        reconnectExec.execute {
            if (doubtSite.isNotEmpty()) {
                sites.doubts(doubtSite)
            }
            var doubtClearedAsync = false
            try {
                if (settleMs > 0L) {
                    try { Thread.sleep(settleMs) } catch (_: InterruptedException) { return@execute }
                }
                var curGen = snap.initialGen
                var backoffMs = 200L
                val lookMode = snap.cfg.look.trim().lowercase()
                val rawMode = snap.cfg.transport.lowercase()
                val mode = when (rawMode) {
                    "faketcp" -> "tcp"
                    "faketcp-auto" -> "auto"
                    else -> rawMode
                }
                var tryStreamFirst = preferStream && mode == "auto"
                var udpFails = 0
                val onRaceDone: ((Boolean) -> Unit)? = if (doubtSite.isNotEmpty()) {
                    { primaryFailedAfterSpareWin ->
                        if (primaryFailedAfterSpareWin && (doubtAnswered || sites.again(doubtSite))) {
                            sites.refuse(doubtSite)
                            val effGiven = snap.cfg.lookName.trim().ifEmpty { snap.cfg.tcpSNI.trim() }
                            logger.log("look: nothing arrives behind hello for ${Sites.said(doubtSite, effGiven)} -> refused for 24h")
                        }
                        sites.doubts("")
                    }
                } else null

                while (!isStopped()) {
                    val latestGen = stateLock.withLock {
                        pendingPathChange = false
                        pathGeneration
                    }
                    if (latestGen != curGen) {
                        curGen = latestGen
                        backoffMs = 200L
                        udpFails = 0
                        tryStreamFirst = false
                        try { Thread.sleep(250L) } catch (_: InterruptedException) { return@execute }
                    }

                    val attemptGen = curGen
                    val cancelled: () -> Boolean = {
                        stateLock.withLock { !running || stopping || pathGeneration != attemptGen }
                    }

                    val liveCfg = stateLock.withLock { config ?: snap.cfg }
                    val liveHr = if (liveCfg.serverPorts.isNotEmpty()) null else snap.hr
                    try {
                        when {
                            mode == "tcp" || lookMode == "tls" -> establishStream(snap.ep, snap.key, liveCfg, snap.sched)
                            mode == "udp" -> {
                                establishUDP(
                                    snap.ep, snap.key, liveCfg, snap.shaper, liveHr, snap.hi, 3.5, snap.sched, cancelled,
                                    besidePort = besidePort,
                                    onRaceResolved = onRaceDone
                                )
                                if (besidePort != null && onRaceDone != null) doubtClearedAsync = true
                            }
                            else -> {
                                if (tryStreamFirst) {
                                    try {
                                        establishStream(snap.ep, snap.key, liveCfg, snap.sched)
                                    } catch (e: Exception) {
                                        if (isStopped()) return@execute
                                        if (findUnsupportedVersion(e) != null) throw e
                                        logger.log("reconnect: TCP/TLS escalation failed (${e.message}), retrying UDP")
                                        tryStreamFirst = false
                                        establishUDP(
                                            snap.ep, snap.key, liveCfg, snap.shaper, liveHr, snap.hi, 3.5, snap.sched, cancelled,
                                            besidePort = besidePort,
                                            onRaceResolved = onRaceDone
                                        )
                                        if (besidePort != null && onRaceDone != null) doubtClearedAsync = true
                                    }
                                } else {
                                    try {
                                        establishUDP(
                                            snap.ep, snap.key, liveCfg, snap.shaper, liveHr, snap.hi, 3.5, snap.sched, cancelled,
                                            besidePort = besidePort,
                                            onRaceResolved = onRaceDone
                                        )
                                        if (besidePort != null && onRaceDone != null) doubtClearedAsync = true
                                    } catch (e: Exception) {
                                        if (isStopped()) return@execute
                                        if (findUnsupportedVersion(e) != null) throw e
                                        if (cancelled()) continue
                                        udpFails += 1
                                        if (udpFails >= 2 && (liveCfg.tcpSNI.isNotBlank() || liveCfg.look.isNotBlank())) {
                                            logger.log("reconnect: UDP failed (${e.message}), trying TCP/TLS")
                                            establishStream(snap.ep, snap.key, liveCfg, snap.sched)
                                        } else {
                                            throw e
                                        }
                                    }
                                }
                            }
                        }
                        val needsAnotherPass = stateLock.withLock { pendingPathChange || pathGeneration != attemptGen }
                        if (needsAnotherPass) {
                            logger.log("path changed during handshake -> refreshing on newest interface")
                            continue
                        }
                        logger.log("reconnected ($reason)")
                        return@execute
                    } catch (e: Exception) {
                        if (isStopped()) return@execute
                        findUnsupportedVersion(e)?.let { u ->
                            logger.log("reconnect aborted (Wire v2 version mismatch): ${formatVersionMismatch(u)}")
                            return@execute
                        }
                        if (cancelled()) {
                            backoffMs = 200L
                            continue
                        }
                        logger.log("reconnect retry failed: ${e.message}")
                        var rem = backoffMs
                        while (rem > 0L && !isStopped() && !cancelled()) {
                            val step = minOf(100L, rem)
                            try { Thread.sleep(step) } catch (_: InterruptedException) { return@execute }
                            rem -= step
                        }
                        backoffMs = minOf(backoffMs * 2L, 2000L)
                    }
                }
            } finally {
                if (doubtSite.isNotEmpty() && !doubtClearedAsync) {
                    sites.doubts("")
                }
                stateLock.withLock {
                    reconnecting = false
                    pendingPathChange = false
                }
            }
        }
    }

    private fun isStopped(): Boolean = stateLock.withLock { !running || stopping }

    private fun normalized(raw: TunnelConfig): TunnelConfig {
        val server = raw.server.trim()
        val name = raw.name.trim().ifEmpty { server }
        val paths = if (raw.paths in 1..TsubasaCrypto.MAX_PATHS) raw.paths else 4
        val fecGen = if (raw.fecGen > 0) raw.fecGen else 16
        val fecMin = maxOf(0, raw.fecMin)
        val fecMax = if (raw.fecMax in 1..fecGen) raw.fecMax else minOf(4, fecGen)
        val fecTarget = if (raw.fecTarget > 0.0) raw.fecTarget else 0.001
        val obfsPrefix = raw.obfsPrefix.trim().lowercase()
        val look = raw.look.trim().lowercase()
        val lookName = raw.lookName.trim()
        val hello = raw.hello.trim().lowercase()
        val transport = raw.transport.ifEmpty { "auto" }
        val maxWire = if (raw.maxWire > 0) raw.maxWire else 1360
        return raw.copy(
            name = name,
            server = server,
            paths = paths,
            fecGen = fecGen,
            fecMin = fecMin,
            fecMax = fecMax,
            fecTarget = fecTarget,
            obfsEnabled = if (look.isNotEmpty()) false else raw.obfsEnabled,
            obfsPrefix = obfsPrefix,
            look = look,
            lookName = lookName,
            hello = hello,
            transport = transport,
            maxWire = maxWire
        )
    }

    private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

    private data class PushSnap(
        val bridge: LocalTCPBridge?,
        val streamsAvail: Boolean,
        val filter: LinkOnlyFilter?,
        val allowHTTP3: Boolean,
        val isRuleMode: Boolean
    )

    private class TelemetryStateSnap(
        val active: String,
        val transport: String,
        val uptimeSeconds: Int,
        val link: TsubasaLink,
        val bytesUp: Long,
        val bytesDown: Long,
        val streamConn: StreamConn?
    )

    private class InboundSnap(
        val link: TsubasaLink,
        val transport: ActiveTransport,
        val calibrator: SizeWindowCalibrator?,
        val streamConn: StreamConn?
    )

    private data class FastTickSnap(
        val link: TsubasaLink?,
        val transport: ActiveTransport,
        val cfg: TunnelConfig?,
        val announcedID: Long,
        val tick: Int,
        val lastDataNanos: Long,
        val lastHSNanos: Long
    )

    private data class ReconnectSnap(
        val cfg: TunnelConfig,
        val ep: ServerEndpoint,
        val key: ByteArray,
        val shaper: WireShaper?,
        val hr: IntRange?,
        val hi: Double,
        val sched: ScheduledExecutorService,
        val initialGen: Long
    )
}
