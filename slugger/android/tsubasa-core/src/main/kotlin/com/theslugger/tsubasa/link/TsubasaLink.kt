// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.link

import com.theslugger.tsubasa.crypto.MLKEM768
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaPacketHeader
import com.theslugger.tsubasa.crypto.TsubasaSession
import com.theslugger.tsubasa.fec.AlongCame
import com.theslugger.tsubasa.fec.AlongHow
import com.theslugger.tsubasa.fec.AlongSent
import com.theslugger.tsubasa.fec.FECConstants
import com.theslugger.tsubasa.fec.FECDecoder
import com.theslugger.tsubasa.fec.FECEncoder
import com.theslugger.tsubasa.fec.FECMath
import com.theslugger.tsubasa.fec.RepairMeta
import com.theslugger.tsubasa.stream.CCResume
import com.theslugger.tsubasa.wire.AckPayload
import com.theslugger.tsubasa.wire.DropWindow
import com.theslugger.tsubasa.wire.FrameCodec
import com.theslugger.tsubasa.wire.FrameException
import com.theslugger.tsubasa.wire.FrameType
import com.theslugger.tsubasa.wire.NackEntry
import com.theslugger.tsubasa.wire.ParsedFrame
import com.theslugger.tsubasa.wire.ProbeSpec
import com.theslugger.tsubasa.wire.Reassembler
import com.theslugger.tsubasa.wire.SizingParams
import com.theslugger.tsubasa.wire.SizingPolicy
import com.theslugger.tsubasa.wire.UnknownFrameTypeException
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.random.Random

/** Application data offered before the post-quantum exchange finishes (`link.ErrNotReady`). */
class LinkNotReadyException : Exception("link: the post-quantum exchange has not finished")

/** Frame arrived under the wrong key phase on a CapPQ session (`link.ErrFirstKeys`). */
class LinkFirstKeysException : Exception("link: frame under the wrong keys for a post-quantum session")

sealed class LinkEvent {
    class Data(val payload: ByteArray, val seq: Long, val ordered: Boolean) : LinkEvent()
    class Stream(val token: Long, val data: ByteArray, val path: Int = 0) : LinkEvent()
    class ProbeReq(val gen: Long, val specs: List<ProbeSpec>) : LinkEvent()
    class Probe(val gen: Long, val size: Int) : LinkEvent()
    class ShapeCfg(val win: DropWindow, val maxWire: Int) : LinkEvent()
    class FecCfg(val redundancy: Int, val lossPPM: Int) : LinkEvent()
    class Nack(val entries: List<NackEntry>) : LinkEvent()
    class Reply(val wires: List<ByteArray>) : LinkEvent()
    class Carry(val carry: Int, val alone: Boolean = false, val few: Boolean = false) : LinkEvent()
    class Ports(val ports: IntArray) : LinkEvent()
    class Addrs(val addrs: List<String>, val six: Boolean) : LinkEvent()
    class Answer(val path: Int) : LinkEvent()
    class Reported(val path: Int) : LinkEvent()
    class Hops(val hops: List<HopStatus>) : LinkEvent()
    class Place(val inPlaceOf: ByteArray) : LinkEvent()
    class Keepalive(val token: Long = 0L, val over: Boolean = false, val anew: Boolean = false) : LinkEvent()
    class MapData(val messages: List<ByteArray>) : LinkEvent()
    class Via(val nodeId: ByteArray, val how: Int, val datagram: ByteArray) : LinkEvent()
    class Have(val digest: ByteArray, val half: Long) : LinkEvent()
    class From(val addr: ByteArray, val port: Int) : LinkEvent()
    class Credit(val credits: List<PathCredit>) : LinkEvent()
    class Line(val resume: CCResume) : LinkEvent()
    class Knocked(val knocks: List<KnockEntry>) : LinkEvent()
}

data class HARQConfig(
    val deadlineMs: Long = 400L,
    val settleMs: Long = 50L,
    val tries: Int = 3,
    val keepBytes: Int = 4 * 1024 * 1024,
    val decodeMaxBytes: Int = 8 * 1024 * 1024,
    val share: Double = 0.5
)

/**
 * Thread-safe Wire Protocol v2 link binding sizing, framing, piggybacked TLV [LinkFields],
 * GF(256) FEC + HARQ (always emitting `0x08` repairs, never v1 `0x0C`), unified per-path
 * [PathEstimator], statistical `10^-6` failover, and AES-256-GCM AEAD session.
 */
class TsubasaLink(
    val session: TsubasaSession,
    win: DropWindow = DropWindow(),
    maxWire: Int = 1360,
    policy: SizingPolicy = SizingPolicy.AUTO
) {
    companion object {
        private const val FEC_MTU_RESERVE = (FrameCodec.FEC_REPAIR_HDR - FrameCodec.FEC_DATA_HDR) + FECConstants.SYM_OVERHEAD // 8
        private const val ALONG_FEC_MTU_RESERVE = (FrameCodec.REPAIR_HDR - FrameCodec.SOURCE_HDR) + FECConstants.SYM_OVERHEAD // 3
        private const val HARQ_KEEP_GENS = 512
        private const val HARQ_BURST = 256.0
        private const val HARQ_SPARE_PPM = 30000
        private const val HARQ_COPY_GAP_NANOS = 20_000_000L
        private const val HARQ_MIN_WAIT_SEC = 0.060
        private const val NACK_SCAN_MAX = 64
        private const val NACK_PER_FRAME = 32
        private const val WIDE_GEN = 128
        private const val BUSY_AT = 16.0
        private const val BUSY_FOR_NANOS = 2_000_000_000L
        const val REPORT_EVERY_NANOS = PathSet.REPORT_EVERY_NANOS // 250ms
        const val WORTH_TELLING_BYTES = 3200L // PROTOCOL.md §5.3: defer <250ms reports under 3200 wire bytes
        const val WAY_ROOM = 80

        /**
         * Matches upstream `link/fields.go:worthTelling` (`PROTOCOL.md` §5.3):
         * when path report interval < 250ms and < 3200 wire bytes arrived since last report on
         * that path, defer report until either 3200 bytes arrive or 250ms has elapsed.
         */
        fun worthTelling(sinceNanos: Long, everyNanos: Long, cameBytes: Long): Boolean =
            everyNanos > 0L && sinceNanos >= everyNanos &&
                (cameBytes >= WORTH_TELLING_BYTES || sinceNanos >= REPORT_EVERY_NANOS)

        // CapAlong streaming UDP FEC constants (`v313_proto_spec.md` §2.3-2.4)
        const val ALONG_REPORTS_NANOS = 20_000_000L     // 20ms report cadence
        const val ALONG_QUIET_NANOS = 2_000_000L        // 2ms run-end tail flush
        const val ALONG_SOON_NANOS = 8_000_000L         // 8ms fast recovery horizon
        const val ALONG_SURE_NANOS = 40_000_000L        // 40ms reorder-buffer horizon
        const val ALONG_WINDOW_NANOS = 60_000_000L      // 60ms sliding repair window
        const val ALONG_LATER_NANOS = 25_000_000L       // 25ms delayed burst repair
        const val ALONG_ASKS_NANOS = 12_000_000L        // 12ms NACK cadence
        const val ALONG_KEEP_NANOS = 400_000_000L       // 400ms ring retention
        const val ALONG_LOT = 16
        const val ALONG_LONG = 256
        const val ALONG_AT_ONCE = 16
        const val ALONG_READS = 32
        const val ALONG_FEW = 16

        // Two-step post-quantum KEM exchange constants (`link/pq.go`)
        private const val PQ_FRAME = TsubasaCrypto.HS_PAD_MIN - TsubasaCrypto.OVERHEAD // 100
        private const val PQ_FRAME_MAX = TsubasaCrypto.HS_PAD_MAX - TsubasaCrypto.OVERHEAD // 252
        private const val PQ_SYMBOL = PQ_FRAME - FrameCodec.KEM_HDR - 2 // 89
        private const val PQ_EXTRA = 8

        private fun pqPad(): Int = PQ_FRAME + Random.nextInt(PQ_FRAME_MAX - PQ_FRAME + 1)

        /** Matches Go `relay.pqWait(rtt)`: `clamp(rtt + rtt/4 + 20ms, 60ms, 1000ms)`. */
        fun pqWaitNanos(rttNanos: Long): Long {
            val raw = rttNanos + rttNanos / 4L + 20_000_000L
            return raw.coerceIn(60_000_000L, 1_000_000_000L)
        }

        private fun lossPPMToQ16(ppm: Int): Int {
            if (ppm <= 0) return 0
            if (ppm >= 1_000_000) return 0xFFFF
            return ((ppm.toLong() * 0xFFFFL + 500_000L) / 1_000_000L).toInt()
        }

        private fun lossQ16ToPPM(q16: Int): Int =
            ((q16.toLong() * 1_000_000L + 0x7FFFL) / 0xFFFFL).toInt()
    }

    private class RepairItem(
        val gen: Long,
        val k: Int,
        val e: Int,
        val seed: Long,
        val coded: ByteArray,
        val r: Int = 0
    )

    /** Last 8 stream tokens seen/sent (`link/link.go:tokens`). */
    private class TokenRing {
        private val lock = ReentrantLock()
        private val ring = LongArray(8)
        private var count = 0

        fun has(token: Long): Boolean = lock.withLock {
            for (i in 0 until count) {
                if (ring[i] == token) return@withLock true
            }
            false
        }

        fun add(token: Long) = lock.withLock {
            for (i in 0 until count) {
                if (ring[i] == token) return@withLock
            }
            val limit = minOf(count, ring.size - 1)
            for (i in limit downTo 1) {
                ring[i] = ring[i - 1]
            }
            ring[0] = token
            if (count < ring.size) count += 1
        }

        fun ending(lastByte: Int): Long? = lock.withLock {
            val target = lastByte and 0xFF
            for (i in 0 until count) {
                if ((ring[i].toInt() and 0xFF) == target) return@withLock ring[i]
            }
            null
        }
    }

    private class NackState {
        var tryNum = 0
        var sent = 0
        var lastNanos = System.nanoTime()
    }

    private class PathRecv {
        var high = 0L
        var highAtNanos = 0L
        var pkts = 0L
        var bytes = 0L
        var toldAtNanos = 0L
        var toldPkts = 0L
        var toldBytes = 0L
        var dataAtNanos = 0L
        var came0 = 0L
        var came1 = 0L
        var coded = false
        var lastRecvWallMs = 0L
        val inTally = InboundTally()

        fun noteCame(num: Long, prevHighNum: Long, isFirst: Boolean) {
            if (isFirst) {
                came0 = 1L
                came1 = 0L
                return
            }
            if (num > prevHighNum) {
                val shift = num - prevHighNum
                when {
                    shift >= 128L -> {
                        came0 = 1L
                        came1 = 0L
                    }
                    shift >= 64L -> {
                        val s = (shift - 64L).toInt()
                        came1 = came0 shl s
                        came0 = 1L
                    }
                    else -> {
                        val s = shift.toInt()
                        came1 = (came1 shl s) or (came0 ushr (64 - s))
                        came0 = (came0 shl s) or 1L
                    }
                }
            } else {
                val d = (prevHighNum - num).toInt()
                if (d in 0..63) {
                    came0 = came0 or (1L shl d)
                } else if (d in 64..127) {
                    came1 = came1 or (1L shl (d - 64))
                }
            }
        }
    }

    private data class ParamsSnapshot(
        val params: SizingParams,
        val baseMaxWire: Int,
        val fecOn: Boolean,
        val obfsOverhead: Int
    )

    private val epochNanos = System.nanoTime()
    internal val estimators = Array(TsubasaCrypto.MAX_PATHS) { PathEstimator(epochNanosInit = epochNanos) }
    internal val pathSet = PathSet()
    internal val ctl = LinkFields()

    private val timed = AtomicBoolean(false)
    private val hsRttNanos = AtomicLong(0L)
    private val goneFlag = AtomicBoolean(false)
    private val anewFlag = AtomicBoolean(false)
    private val onReportCallbacks = CopyOnWriteArrayList<() -> Unit>()
    @Volatile var onMapCallback: ((List<ByteArray>) -> Unit)? = null
    @Volatile var onViaCallback: ((ByteArray, Int, ByteArray) -> Unit)? = null
    @Volatile var onHaveCallback: ((ByteArray, Long) -> Unit)? = null
    @Volatile var onFromCallback: ((ByteArray, Int) -> Unit)? = null
    internal val shortFrames: Boolean =
        session.hasCapability(TsubasaCrypto.CAP_312) && !session.hasCapability(TsubasaCrypto.CAP_CARRY)
    val usesAlong: Boolean get() = paramsLock.withLock { fecOn } && session.hasCapability(TsubasaCrypto.CAP_ALONG)
    val isGone: Boolean get() = goneFlag.get()
    val isAnew: Boolean get() = anewFlag.get()
    private val saidTokens = TokenRing()
    private val heardTokens = TokenRing()
    private val peerSentSeq = AtomicLong(0L)
    private val vanishedLen = AtomicInteger(0)

    // CapAlong streaming FEC + Fates weather estimator + CapProbed PMTU prober
    internal val fates = FatesEstimator()
    internal val reachProber = ReachProber()
    private val reachLock = ReentrantLock()
    private val pendingProbes = ArrayList<ReachProber.ProbeTask>()

    private class AlongState {
        val sent = AlongSent()
        val came = AlongCame()
        var share: Double = 0.0
        var reads: Int = ALONG_READS
        var credit: Double = 0.0
        var sizedFor: Int = 0
        var lastSizedNanos: Long = 0L
        var lastSendNanos: Long = 0L
        var gapEmaNanos: Long = 0L
        var openTail: Boolean = false
        var laterAtNanos: Long = 0L
        var lotSeq: Int = 0
        var prevLots: List<NackEntry> = emptyList()
        var askedTo: Long = 0L
        var lastAskNanos: Long = 0L
        var roundStartNanos: Long = 0L
        var lateMaxNanos: Long = 0L
        var symsSinceAsk: Int = 0
        var answeredLot: Int = 0
        var hasAnsweredLot: Boolean = false
        var harqTokens: Double = HARQ_BURST
        var lastRepairAtNanos: Long = 0L
    }

    private var along: AlongState? = null

    private val paramsLock = ReentrantLock()
    private var params: SizingParams
    private var baseMaxWire = maxWire
    private var origMaxWire = maxWire
    private var shortCap = 0
    private var fecOn = false
    private var obfsOverhead = 0

    // v313.90 per-path flow credit state (`CapCredit`, bit 28; `FieldCredit = 0x1a`)
    private val creditLock = ReentrantLock()
    private val localCredit = IntArray(TsubasaCrypto.MAX_PATHS)
    private val peerCredit = IntArray(TsubasaCrypto.MAX_PATHS)
    private val flowSentFrom = LongArray(TsubasaCrypto.MAX_PATHS)
    private val flowRecvFrom = LongArray(TsubasaCrypto.MAX_PATHS)
    private val flowHeard = BooleanArray(TsubasaCrypto.MAX_PATHS)

    private val sendLock = ReentrantLock()
    private var nextMsgID = 0
    private var sendSeq = 0L
    private var enc: FECEncoder? = null
    private var maxGen = 16
    private var redundancy = 1
    private var egressPPM = 0
    private var harqOn = false
    private var harq = HARQConfig()
    private val answered = HashMap<Long, Int>()
    private var harqTokens = 0.0
    private var nGensSealed = 0L
    private var nSourcesSealed = 0L
    private var nRepairsMade = 0L
    private var nAnswered = 0L
    private var sinceFlush = 0
    private var perFlush = 0.0
    @Volatile private var rest = false
    @Volatile private var wide = false

    private val decodeLock = ReentrantLock()
    private val reassembler = Reassembler()
    private var dec: FECDecoder? = null
    private val nacks = HashMap<Long, NackState>()

    private val recvLock = ReentrantLock()
    private val recvPaths = Array(TsubasaCrypto.MAX_PATHS) { PathRecv() }
    private var retoldMask = 0
    private var useGot = 0L
    private var useOf = 0L

    private class PQSender(blob: ByteArray, sourceKind: Int, repairKind: Int) {
        val n: Int = (blob.size + PQ_SYMBOL - 1) / PQ_SYMBOL
        private val frames: List<ByteArray>
        private var next = 0

        init {
            val padded = ByteArray(n * PQ_SYMBOL)
            System.arraycopy(blob, 0, padded, 0, blob.size)
            val enc = FECEncoder() // mixed = false, gen = 0
            val built = ArrayList<ByteArray>(2 * n + PQ_EXTRA)
            for (i in 0 until n) {
                val src = padded.copyOfRange(i * PQ_SYMBOL, (i + 1) * PQ_SYMBOL)
                enc.addSource(src)
                built.add(FrameCodec.buildKEM(sourceKind, n, i, 0L, src, pqPad()))
            }
            val sealed = enc.seal(n + PQ_EXTRA)
            for (i in sealed.metas.indices) {
                val m = sealed.metas[i]
                built.add(FrameCodec.buildKEM(repairKind, n, 0, m.seed, sealed.coded[i], pqPad()))
            }
            frames = built
        }

        fun take(count: Int): List<ByteArray> {
            val out = ArrayList<ByteArray>(count)
            for (k in 0 until count) {
                out.add(frames[next % frames.size])
                next += 1
            }
            return out
        }
    }

    private class PQReceiver(
        private val size: Int,
        private val sourceKind: Int,
        private val repairKind: Int
    ) {
        val n: Int = (size + PQ_SYMBOL - 1) / PQ_SYMBOL
        private val dec = FECDecoder(maxGensInit = 1)
        private val got = HashMap<Int, ByteArray>()
        private val seen = HashSet<Long>()

        fun add(f: ParsedFrame): Boolean {
            if (f.kemN != n || got.size == n) return got.size == n
            val recovered = when (f.kemKind) {
                sourceKind -> {
                    if (f.data.size != PQ_SYMBOL || f.kemIdx >= n || got.containsKey(f.kemIdx)) {
                        return false
                    }
                    dec.addSource(0L, f.kemIdx, f.data)
                }
                repairKind -> {
                    if (f.data.size != PQ_SYMBOL + 2) return false
                    seen.add(f.kemSeed)
                    dec.addRepair(RepairMeta(0L, n, f.data.size, f.kemSeed, mixed = false), f.data)
                }
                else -> emptyList()
            }
            for (rec in recovered) {
                if (rec.idx < n && rec.payload.size == PQ_SYMBOL) {
                    got[rec.idx] = rec.payload
                }
            }
            return got.size == n
        }

        fun held(): Int = if (got.size == n) n else minOf(got.size + seen.size, n - 1)

        fun blob(): ByteArray {
            val b = ByteArray(n * PQ_SYMBOL)
            for (i in 0 until n) {
                val sym = got[i] ?: continue
                System.arraycopy(sym, 0, b, i * PQ_SYMBOL, PQ_SYMBOL)
            }
            return b.copyOf(size)
        }
    }

    private class PQState {
        val lock = ReentrantLock()
        var initiator = false
        var dk: MLKEM768.DecapsulationKey? = null
        var key: ByteArray? = null
        var tryNum = 0
        var outSender: PQSender? = null
        var inRecv: PQReceiver? = null
        val done = AtomicBoolean(false)
        val confirmed = AtomicBoolean(false)
        var answered: HashSet<Int>? = null
        var failed: Throwable? = null
        @Volatile var lossless = false

        fun flight(): Int {
            val s = outSender ?: return 0
            return if (lossless) s.n else 2 * s.n + Random.nextInt(PQ_EXTRA / 2 + 1)
        }

        fun confirm() {
            if (confirmed.get()) return
            lock.withLock {
                if (done.get()) {
                    outSender = null
                    answered = null
                    confirmed.set(true)
                }
            }
        }
    }

    private val pq: PQState? = if (session.hasCapability(TsubasaCrypto.CAP_PQ) && !session.isUpgraded) PQState() else null

    private val counterLock = ReentrantLock()
    private var peerHARQ = false
    private var nDelivered = 0L
    private var nRecovered = 0L
    private var nRebuilt = 0L
    private var nNacks = 0L
    private var symbolsIn = 0L

    init {
        val p = SizingParams(
            overhead = session.overhead,
            dataHdr = FrameCodec.DATA_HDR,
            fragHdr = FrameCodec.FRAG_HDR,
            maxWire = maxWire,
            win = win,
            policy = policy
        )
        p.validate()
        this.params = p
        for (est in estimators) {
            est.sizes(maxWire)
        }
    }

    /** Returns a datagram length detected as passively vanished (`cc/lengths.go`), clearing it. */
    fun vanished(): Int = vanishedLen.getAndSet(0)

    fun pathBack(path: Int) {
        pathSet.pathBack(path)
    }

    /** Paths and `most` count eligible for multi-path stream striping (`StreamConn` v312). */
    fun streamPaths(): Pair<List<Pair<Int, PathEstimator>>, Int> {
        val (ids, most) = pathSet.streamPaths(session.hasCapability(TsubasaCrypto.CAP_312))
        val out = ArrayList<Pair<Int, PathEstimator>>(ids.size)
        for (id in ids) {
            out.add(id to estimators[id])
        }
        return out to most
    }

    val id: Long get() = session.id
    val isMultipath: Boolean get() = pathSet.isMultipath
    val isResting: Boolean get() = rest
    val isWide: Boolean get() = wide
    val isDue: Boolean get() = ctl.isDue
    val isAsking: Boolean get() = pathSet.isAsking(timed.get())
    val reportsEveryNanos: Long get() = ctl.reportsEveryNanos
    val secured: Boolean get() = session.isUpgraded
    val pqPending: Boolean get() = pq != null && !pq.done.get()

    fun pqErr(): Throwable? {
        val p = pq ?: return null
        return p.lock.withLock { p.failed }
    }

    /** Begins the two-step post-quantum exchange as initiator (`link.PQInitiate`). */
    fun pqInitiate(): List<ByteArray> {
        val p = pq ?: return emptyList()
        val frames = p.lock.withLock {
            if (p.initiator) {
                throw IllegalStateException("link: the post-quantum exchange was begun already")
            }
            val dk = MLKEM768.generateKey()
            val ek = dk.encapsulationKey().bytes()
            p.initiator = true
            p.dk = dk
            p.key = ek
            val sender = PQSender(ek, FrameCodec.KEM_KEY_SOURCE, FrameCodec.KEM_KEY_REPAIR)
            p.outSender = sender
            p.inRecv = PQReceiver(MLKEM768.CIPHERTEXT_SIZE, FrameCodec.KEM_CIPHER_SOURCE, FrameCodec.KEM_CIPHER_REPAIR)
            sender.take(p.flight())
        }
        return sealInitialFrames(frames)
    }

    /** Initiator retry timer tick (`link.PQTick`). */
    fun pqTick(): List<ByteArray> {
        val p = pq ?: return emptyList()
        val frames = p.lock.withLock {
            if (!p.initiator || p.done.get()) return emptyList()
            val list = ArrayList<ByteArray>()
            val held = p.inRecv?.held() ?: 0
            if (held == 0) {
                val out = p.outSender
                if (out != null) {
                    list.addAll(out.take((out.n + 1) / 2))
                }
            }
            p.tryNum = (p.tryNum + 1) and 0xFF
            list.add(FrameCodec.buildKEM(FrameCodec.KEM_HAVE, held, p.tryNum, 0L, ByteArray(0), pqPad()))
            list
        }
        return sealInitialFrames(frames)
    }

    private fun sealInitialFrames(frames: List<ByteArray>): List<ByteArray> =
        frames.map { session.sealInitial(it) }

    private fun pqHandle(f: ParsedFrame): List<ByteArray> {
        val p = pq ?: return emptyList()
        return p.lock.withLock {
            if (p.failed != null) return emptyList()
            when (f.kemKind) {
                FrameCodec.KEM_KEY_SOURCE, FrameCodec.KEM_KEY_REPAIR -> {
                    if (p.initiator || p.done.get()) return emptyList()
                    val recv = p.inRecv ?: PQReceiver(
                        MLKEM768.ENCAPSULATION_KEY_SIZE,
                        FrameCodec.KEM_KEY_SOURCE,
                        FrameCodec.KEM_KEY_REPAIR
                    ).also { p.inRecv = it }
                    if (!recv.add(f)) return emptyList()
                    val keyBytes = recv.blob()
                    val ek = try {
                        MLKEM768.EncapsulationKey.parse(keyBytes)
                    } catch (e: Throwable) {
                        p.failed = e
                        return emptyList()
                    }
                    val (shared, ct) = ek.encapsulate()
                    try {
                        session.upgrade(shared, keyBytes + ct)
                    } catch (e: Throwable) {
                        p.failed = e
                        return emptyList()
                    } finally {
                        shared.fill(0)
                    }
                    val sender = PQSender(ct, FrameCodec.KEM_CIPHER_SOURCE, FrameCodec.KEM_CIPHER_REPAIR)
                    p.outSender = sender
                    p.inRecv = null
                    p.answered = HashSet()
                    p.done.set(true)
                    sealInitialFrames(sender.take(p.flight()))
                }
                FrameCodec.KEM_HAVE -> {
                    val sender = p.outSender
                    val ans = p.answered
                    if (p.initiator || !p.done.get() || sender == null || ans == null || !ans.add(f.kemIdx)) {
                        return emptyList()
                    }
                    val missing = sender.n - f.kemN
                    if (missing <= 0) return emptyList()
                    sealInitialFrames(sender.take(missing + 2))
                }
                FrameCodec.KEM_CIPHER_SOURCE, FrameCodec.KEM_CIPHER_REPAIR -> {
                    val recv = p.inRecv
                    val dk = p.dk
                    val keyBytes = p.key
                    if (!p.initiator || p.done.get() || recv == null || dk == null || keyBytes == null) {
                        return emptyList()
                    }
                    if (!recv.add(f)) return emptyList()
                    val ct = recv.blob()
                    val shared = try {
                        dk.decapsulate(ct)
                    } catch (e: Throwable) {
                        p.failed = e
                        return emptyList()
                    }
                    try {
                        session.upgrade(shared, keyBytes + ct)
                    } catch (e: Throwable) {
                        p.failed = e
                        return emptyList()
                    } finally {
                        shared.fill(0)
                    }
                    dk.destroy()
                    p.dk = null
                    p.outSender = null
                    p.inRecv = null
                    p.done.set(true)
                    listOf(sealWith(pathSet.pick(), FrameCodec.buildNone(1), flags = 0, traffic = false))
                }
                else -> emptyList()
            }
        }
    }

    fun hasCapability(cap: Long): Boolean = session.hasCapability(cap)
    fun peerAnnounced(cap: Long): Boolean = session.peerAnnounced(cap)
    fun sparePorts(): IntArray = session.sparePorts.copyOf()
    fun asOne() = pathSet.setAsOne()
    fun unheard(nowNanos: Long = System.nanoTime()): Long? = pathSet.unheard(nowNanos)
    fun arrivedAtNanos(): Long = pathSet.arrivedAtNanos.get()

    fun arrived(): Pair<Long, Long> {
        if (pathSet.isWatched) {
            return recvLock.withLock { useGot to useOf }
        }
        return session.arrived()
    }

    fun setHandshakeRTT(rttNanos: Long) {
        if (rttNanos <= 0L) return
        hsRttNanos.set(rttNanos)
        estimators[0].seed(rttNanos)
    }

    fun handshakeRTTNanos(): Long = hsRttNanos.get()

    fun setLossless(waitMostNanos: Long) {
        pq?.lossless = true
        pathSet.setLossless(waitMostNanos)
    }

    fun lateness(): Pair<Long, Long> = pathSet.lateness()

    fun seedLateness(late: Long, answers: Long) = pathSet.seedLateness(late, answers)

    /** Declares `FieldEvery` and enables sender-side timing & estimator accounting. */
    fun wantReports(everyNanos: Long = REPORT_EVERY_NANOS) {
        val changed = ctl.wantReports(everyNanos)
        if (changed != null) {
            pathSet.everyNanos.set(changed)
        }
        timed.set(true)
    }

    /** Registers a callback invoked when a non-STREAM-piggybacked `FieldReport` is processed. */
    fun onReport(callback: () -> Unit) {
        onReportCallbacks.add(callback)
    }

    fun reportNow(again: Boolean) {
        reportNow(path = -1, again = again)
    }

    /**
     * Marks paths with new arrivals since their last report (or repeats `retoldMask` when `again == true`)
     * so the next datagram carries `FieldReport` alongside the stream ACK.
     */
    fun reportNow(path: Int, again: Boolean) {
        if (ctl.reportsEveryNanos == 0L) return
        val news = recvLock.withLock {
            var mask = 0
            for (i in recvPaths.indices) {
                val rp = recvPaths[i]
                if (rp.pkts != rp.toldPkts) {
                    mask = mask or (1 shl i)
                }
            }
            if (again) {
                mask = mask or retoldMask
            } else {
                retoldMask = mask
            }
            mask
        }
        if (news != 0) {
            ctl.markOwed(news)
        }
    }

    /** Returns the [PathEstimator] for the steady path dedicated to `StreamConn`. */
    fun steadyEstimator(): PathEstimator = estimators[pathSet.pickSteady()]

    fun estimator(path: Int): PathEstimator = estimators[path]

    fun inheritRate(old: TsubasaLink) {
        var best: CCResume? = null
        for (est in old.estimators) {
            val r = est.retained()
            if (r != null && (best == null || r.bandwidth > best.bandwidth)) {
                best = r
            }
        }
        if (best != null) {
            steadyEstimator().resume(best)
        }
    }

    private fun streamHdr(token: Long): Int =
        if (shortFrames && token != 0L && heardTokens.has(token)) FrameCodec.STREAM_SHORT_HDR else FrameCodec.STREAM_HDR

    fun streamOverhead(token: Long = 0L): Int {
        val p = streamParams()
        return p.overhead + streamHdr(token)
    }

    private fun streamParams(): SizingParams = paramsLock.withLock {
        params.copy(
            maxWire = baseMaxWire,
            overhead = session.overhead + obfsOverhead,
            dataHdr = FrameCodec.STREAM_HDR
        )
    }

    /**
     * Largest stream-layer packet fitting one datagram (`v313.05`: does NOT subtract `Owed()` here,
     * keeping `MaxPacket()` / `MaxDatagram()` full-size; `StreamConn` reserves [owedBytes] only on
     * the first cuttable data packet of a send turn).
     */
    fun maxStreamPayload(token: Long = 0L): Int {
        val p = streamParams()
        var top = p.maxWire
        if (p.win.isActive && p.win.hi >= top) {
            top = p.win.lo - 1
        }
        return maxOf(0, top - p.overhead - streamHdr(token))
    }

    /** Bytes owed for pending `FieldReport`s (`link.Owed()`), including +16B `Came` when `CapAlong` or `CapProbed`. */
    fun owedBytes(): Int {
        val withCame = usesAlong || session.hasCapability(TsubasaCrypto.CAP_PROBED)
        return ctl.owedReportBytes(withCame)
    }

    /** Returns true if an application payload of `appBytes` fits in one unfragmented tunnel datagram (`l.Whole`). */
    fun whole(appBytes: Int): Boolean {
        val ps = paramsSnap()
        val dataShortHdr = if (shortFrames) FrameCodec.DATA_SHORT_HDR else FrameCodec.DATA_HDR
        val (chunks, _) = planned(ps.params, dataShortHdr, appBytes)
        return chunks.size == 1 && !chunks[0].isFrag
    }

    /** Post-1-RTT-PQ confirmation `TypeNone` packet with `FLAG_WANT` (`link.Here(want)`). */
    fun here(want: Boolean = true): ByteArray =
        sealWith(
            pathSet.pick(),
            FrameCodec.buildNone(1),
            flags = if (want) FrameCodec.FLAG_WANT else 0,
            traffic = false
        )

    /** Reclaims idle CC estimator rings and idle `CapAlong` send buffer (`link.Rest(now)`). */
    fun rest(nowNanos: Long = System.nanoTime()) {
        for (est in estimators) {
            est.rest(nowNanos)
        }
        sendLock.withLock {
            val a = along
            if (a != null && a.lastSendNanos != 0L && (nowNanos - a.lastSendNanos) >= ALONG_KEEP_NANOS) {
                a.sent.forget()
            }
        }
    }

    /** Caps outgoing datagram size to [maxBytes] permanently (`link.Short`, e.g. 1250B for `look == "quic"`). */
    fun short(maxBytes: Int) {
        if (maxBytes < ReachProber.REACH_MIN) return
        paramsLock.withLock {
            shortCap = if (shortCap > 0) minOf(shortCap, maxBytes) else maxBytes
            if (origMaxWire > shortCap) origMaxWire = shortCap
            if (baseMaxWire > shortCap) {
                val reserve = if (!fecOn) 0 else if (session.hasCapability(TsubasaCrypto.CAP_ALONG)) ALONG_FEC_MTU_RESERVE else FEC_MTU_RESERVE
                val np = params.copy(maxWire = shortCap - reserve)
                np.validate()
                baseMaxWire = shortCap
                params = np
                for (est in estimators) est.sizes(shortCap)
            }
        }
    }

    /** Current outgoing wire payload ceiling (reflects [short], [fits], [setWindow], and [betweenNodes]). */
    val outgoingMaxWire: Int
        get() = paramsLock.withLock { baseMaxWire }

    /** Pre-shrink configured wire ceiling (`link.longest()`), used by [encodeStream] fallback. */
    fun longest(): Int = paramsLock.withLock {
        val top = maxOf(baseMaxWire, origMaxWire)
        if (shortCap > 0) minOf(top, shortCap) else top
    }

    // --- v313.90 Per-Path Flow Credit (`CapCredit`, bit 28 / `FieldCredit = 0x1a`) ---

    private fun effectiveCreditLocked(path: Int): Int {
        val loc = localCredit[path]
        val peer = peerCredit[path]
        return when {
            loc > 0 && peer > 0 -> minOf(loc, peer)
            loc > 0 -> loc
            else -> peer
        }
    }

    private fun applyLendLocked(path: Int) {
        val eff = effectiveCreditLocked(path)
        val allow = if (eff > 0) LinkFields.spends(eff) else 0
        estimators[path].lend(flowSentFrom[path], allow)
    }

    /** Active packet credit limit on `path` (`0` = unlimited / normal line -> `scarce == false`). */
    fun credit(path: Int): Int {
        if (path !in 0 until TsubasaCrypto.MAX_PATHS) return 0
        return creditLock.withLock { effectiveCreditLocked(path) }
    }

    /** Marks the start of a new underlying transport flow on `path`, resetting `carried` & lending credit. */
    fun flowBegins(path: Int) {
        if (path !in 0 until TsubasaCrypto.MAX_PATHS) return
        val sentStart = session.nextSendNumber(path)
        val recvStart = recvLock.withLock { recvPaths[path].pkts }
        creditLock.withLock {
            flowSentFrom[path] = sentStart
            flowRecvFrom[path] = recvStart
            flowHeard[path] = false
            applyLendLocked(path)
        }
    }

    /**
     * Sets the local packet credit limit for `path` (`0` = unlimited) and declares `FieldCredit (0x1a)`
     * when `CAP_CREDIT` is negotiated. Returns `true` if the declaration changed.
     */
    fun setCredit(path: Int, packets: Int): Boolean {
        if (path !in 0 until TsubasaCrypto.MAX_PATHS) return false
        val clamped = packets.coerceIn(0, 0xFFFF)
        val entries = creditLock.withLock {
            localCredit[path] = clamped
            applyLendLocked(path)
            val list = ArrayList<PathCredit>()
            for (i in localCredit.indices) {
                if (localCredit[i] > 0) list.add(PathCredit(i, localCredit[i]))
            }
            list
        }
        if (!session.hasCapability(TsubasaCrypto.CAP_CREDIT)) return false
        return ctl.declare(FrameCodec.FIELD_CREDIT, LinkFields.encodeCredit(entries))
    }

    /** Handles an incoming `FieldCredit (0x1a)` declaration from the peer. */
    internal fun onFieldCredit(body: ByteArray): List<LinkEvent> {
        val entries = LinkFields.parseCredit(body)
        creditLock.withLock {
            peerCredit.fill(0)
            for (e in entries) {
                if (e.path in 0 until TsubasaCrypto.MAX_PATHS) {
                    peerCredit[e.path] = e.packets.coerceIn(0, 0xFFFF)
                }
            }
            for (i in peerCredit.indices) {
                applyLendLocked(i)
            }
        }
        return listOf(LinkEvent.Credit(entries))
    }

    /** What the peer last declared the way to us carries (314.67 `FieldLine`), null before it has. */
    @Volatile var lineResume: CCResume? = null
        private set

    /**
     * Tells the server what it measured of the way to us in an earlier session (314.67 `SayLine`),
     * so it can begin at that speed. No-op unless CAP_LINE was negotiated.
     */
    fun sayLine(r: CCResume): Boolean {
        if (!session.hasCapability(TsubasaCrypto.CAP_LINE)) return false
        return ctl.declare(FrameCodec.FIELD_LINE, LinkFields.encodeLine(r))
    }

    /** Returns true once a peer `FieldReport` has acknowledged packets from the current flow on `path`. */
    fun flowTold(path: Int): Boolean {
        if (path !in 0 until TsubasaCrypto.MAX_PATHS) return false
        return creditLock.withLock { flowHeard[path] }
    }

    /** Total packets carried (sent + received) by the current flow on `path` since [flowBegins]. */
    fun carried(path: Int): Long {
        if (path !in 0 until TsubasaCrypto.MAX_PATHS) return 0L
        val curSent = session.nextSendNumber(path)
        val curRecv = recvLock.withLock { recvPaths[path].pkts }
        return creditLock.withLock {
            maxOf(0L, curSent - flowSentFrom[path]) + maxOf(0L, curRecv - flowRecvFrom[path])
        }
    }

    /** Caps link `maxWire` to discovered path MTU `maxWireNew`, updating estimators & `FieldShape` (`link.Fits`). */
    fun fits(maxWireNew: Int): Boolean {
        if (maxWireNew < ReachProber.REACH_MIN) return false
        val changed = paramsLock.withLock {
            if (maxWireNew >= baseMaxWire) return@withLock false
            val reserve = if (!fecOn) 0 else if (session.hasCapability(TsubasaCrypto.CAP_ALONG)) ALONG_FEC_MTU_RESERVE else FEC_MTU_RESERVE
            val np = params.copy(maxWire = maxWireNew - reserve)
            np.validate()
            baseMaxWire = maxWireNew
            params = np
            for (est in estimators) {
                est.sizes(maxWireNew)
                est.longest(maxWireNew)
            }
            true
        }
        if (changed) {
            val curWin = paramsLock.withLock { params.win }
            askShape(curWin, maxWireNew)
        }
        return changed
    }

    /** Carries discovered path MTU ceiling from a prior session (`link.InheritReach`). */
    fun inheritReach(old: TsubasaLink, nowNanos: Long = System.nanoTime()) {
        reachLock.withLock {
            reachProber.inheritFrom(old.reachProber, nowNanos)
        }
        val c = reachProber.minCeiling()
        if (c > 0) fits(c)
    }

    /** Reserves `WAY_ROOM` (80B) so mesh packets switch seamlessly between direct and `TypeVia` paths. */
    fun betweenNodes() {
        paramsLock.withLock {
            val nextBase = maxOf(ReachProber.REACH_MIN, baseMaxWire - WAY_ROOM)
            val reserve = if (!fecOn) 0 else if (session.hasCapability(TsubasaCrypto.CAP_ALONG)) ALONG_FEC_MTU_RESERVE else FEC_MTU_RESERVE
            val np = params.copy(maxWire = nextBase - reserve)
            np.validate()
            baseMaxWire = nextBase
            params = np
            for (est in estimators) est.sizes(nextBase)
        }
    }

    fun setPathRelayed(path: Int, relayed: Boolean) = pathSet.setRelayed(path, relayed)

    /** Seals a mesh `TypeMap (0x11)` gossip frame. */
    fun encodeMap(messages: List<ByteArray>): ByteArray {
        if (pqPending) throw LinkNotReadyException()
        return sealWith(pathSet.pick(), FrameCodec.buildMap(messages), flags = 0, traffic = true)
    }

    /** Seals a mesh `TypeVia (0x12)` blind-relay frame on a direct (non-relayed) path; `null` if no direct path. */
    fun encodeVia(nodeId: ByteArray, how: Int, datagram: ByteArray): ByteArray? {
        if (pqPending) throw LinkNotReadyException()
        val direct = pathSet.pickDirect() ?: return null
        return sealWith(direct, FrameCodec.buildVia(nodeId, how, datagram), flags = 0, traffic = true)
    }

    /** Declares mesh `FieldHave (0x18)`: `digest[8] | half u32 BE`. */
    fun sayHave(digest: ByteArray, half: Long): Boolean {
        require(digest.size == 8) { "link: FieldHave digest must be 8 bytes" }
        val v = ByteArray(12)
        System.arraycopy(digest, 0, v, 0, 8)
        FrameCodec.putBE32(v, 8, half)
        return ctl.declare(FrameCodec.FIELD_HAVE, v)
    }

    /** Declares mesh `FieldFrom (0x19)`: `addrLen u8 (4|16) | ip[addrLen] | port u16 BE`. */
    fun sayFrom(ip: ByteArray, port: Int): Boolean {
        require(ip.size == 4 || ip.size == 16) { "link: FieldFrom IP must be 4 or 16 bytes" }
        val v = ByteArray(1 + ip.size + 2)
        v[0] = ip.size.toByte()
        System.arraycopy(ip, 0, v, 1, ip.size)
        FrameCodec.putBE16(v, 1 + ip.size, port and 0xFFFF)
        return ctl.declare(FrameCodec.FIELD_FROM, v)
    }

    /** Emits any queued `CapProbed` PMTU probe bursts (triggered by `Suspect`/`Drops` or periodic re-probe). */
    fun reachProbes(nowNanos: Long = System.nanoTime()): List<ByteArray> {
        if (!session.hasCapability(TsubasaCrypto.CAP_PROBED)) return emptyList()
        val tasks = reachLock.withLock {
            val out = ArrayList<ReachProber.ProbeTask>()
            if (pendingProbes.isNotEmpty()) {
                out.addAll(pendingProbes)
                pendingProbes.clear()
            }
            val baseMW = paramsLock.withLock { baseMaxWire }
            out.addAll(reachProber.dueReprobes(baseMW, nowNanos))
            out
        }
        if (tasks.isEmpty()) return emptyList()
        return sealReachProbeTasks(tasks)
    }

    private fun sealReachProbeTasks(tasks: List<ReachProber.ProbeTask>): List<ByteArray> {
        val ps = paramsSnap()
        val ov = session.overhead + ps.obfsOverhead
        val byPath = LinkedHashMap<Int, Pair<ArrayList<Long>, ArrayList<Int>>>()
        val wires = ArrayList<ByteArray>(tasks.size)
        for (t in tasks) {
            val plainLen = maxOf(FrameCodec.PROBE_HDR, t.size - ov)
            val body = FrameCodec.buildProbe(ReachProber.REACH_RUN, t.size, plainLen)
            val flags = if (t.wantReport) FrameCodec.FLAG_WANT else 0
            val (wire, ctr) = sealAsWithCtr(t.path, body, flags = flags, traffic = false, kind = PathEstimator.SendKind.FILLER)
            wires.add(wire)
            val num = TsubasaPacketHeader.parse(ctr).number
            val entry = byPath.getOrPut(t.path) { ArrayList<Long>() to ArrayList<Int>() }
            entry.first.add(num)
            entry.second.add(t.size)
        }
        reachLock.withLock {
            for ((path, lists) in byPath) {
                val nums = lists.first.toLongArray()
                reachProber.recordSent(path, nums, lists.second.toIntArray())
                // PR #76/#78: advance Fates.judged past emitted PMTU probes so oversize probes
                // never poison weather loss estimates.
                if (nums.isNotEmpty()) {
                    fates.pass(path, nums.last())
                }
            }
        }
        return wires
    }

    private fun planned(p: SizingParams, shortHdr: Int, n: Int): Pair<List<com.theslugger.tsubasa.wire.SizingChunk>, Boolean> {
        val longHdr = p.dataHdr
        if (shortHdr < longHdr) {
            val sp = p.copy(dataHdr = shortHdr)
            val chunks = sp.plan(n)
            if (chunks.size != 1 || chunks[0].isFrag || chunks[0].padTo == shortHdr + n) {
                return chunks to true
            }
        }
        return p.plan(n) to false
    }

    /**
     * Seals a stream-layer packet onto `path` (defaults to `pickSteady()`), using `TypeStreamShort`
     * (`0x13`) once `Cap312` is active and the peer has used `token`, respecting the drop window
     * and piggybacking any owed `FieldReport` / declarations.
     */
    fun encodeStream(token: Long, packet: ByteArray, filler: Boolean = false, path: Int = pathSet.pickSteady()): ByteArray {
        if (pqPending) throw LinkNotReadyException()
        val p = streamParams()
        var (chunks, useShort) = planned(p, streamHdr(token), packet.size)
        if (chunks.size != 1 || chunks[0].isFrag) {
            // v313.90: if a pre-cut stream packet overflows a freshly shrunken baseMaxWire
            // (e.g. during a false 508B probe), retry planning against `longest()` so streams never stall.
            val fallbackMax = longest()
            if (fallbackMax > p.maxWire) {
                val retry = planned(p.copy(maxWire = fallbackMax), streamHdr(token), packet.size)
                chunks = retry.first
                useShort = retry.second
            }
            if (chunks.size != 1 || chunks[0].isFrag) {
                throw FrameException("frame: stream packet of ${packet.size} B does not fit one datagram")
            }
        }
        saidTokens.add(token)
        val plain = if (useShort) {
            FrameCodec.buildStreamShort(token, packet)
        } else {
            FrameCodec.buildStream(token, packet, chunks[0].padTo)
        }
        if (!filler && pathSet.isWatched) {
            pathSet.noteDataActivity()
        }
        return sealAs(path, plain, flags = 0, traffic = true, filler = filler)
    }

    /**
     * High-throughput batch stream encoder (`v3.5.8` hot-path speedup):
     * - Snapshots `streamParams()` and `streamHdr(token)` ONCE.
     * - Reserves `N` sequential AES-GCM counters under ONE `session.lock` acquisition.
     * - Encrypts `[2B STREAM_SHORT or 7B STREAM prefix] + packet` directly into the wire buffer
     *   with ZERO intermediate 1.3 KB `FrameCodec.buildStreamShort` copy whenever unpadded.
     * - Calls `estimators[path].onSendBatch(...)` and `pathSet.noteSend(...)` ONCE per burst.
     */
    fun encodeStreamBatch(
        token: Long,
        packets: List<ByteArray>,
        fillers: BooleanArray,
        path: Int = pathSet.pickSteady()
    ): List<ByteArray> {
        if (pqPending) throw LinkNotReadyException()
        val n = packets.size
        if (n == 0) return emptyList()

        val p = streamParams()
        val sHdr = streamHdr(token)
        val useShorts = BooleanArray(n)
        val padTos = IntArray(n)
        var fallbackParams: SizingParams? = null
        var validCount = 0
        var anyNonFiller = false
        for (i in 0 until n) {
            val pkt = packets[i]
            var (chunks, useShort) = planned(p, sHdr, pkt.size)
            if (chunks.size != 1 || chunks[0].isFrag) {
                val fp = fallbackParams ?: run {
                    val fbMax = longest()
                    if (fbMax > p.maxWire) p.copy(maxWire = fbMax) else p
                }.also { fallbackParams = it }
                if (fp !== p) {
                    val retry = planned(fp, sHdr, pkt.size)
                    chunks = retry.first
                    useShort = retry.second
                }
                if (chunks.size != 1 || chunks[0].isFrag) break
            }
            useShorts[validCount] = useShort
            padTos[validCount] = chunks[0].padTo
            if (i >= fillers.size || !fillers[i]) anyNonFiller = true
            validCount += 1
        }
        if (validCount == 0) return emptyList()

        saidTokens.add(token)
        if (anyNonFiller && pathSet.isWatched) {
            pathSet.noteDataActivity()
        }

        val reserved = session.reserveSendCounters(path, validCount)
        val isTimed = timed.get()
        val now = if (isTimed) System.nanoTime() else 0L
        val out = ArrayList<ByteArray>(validCount)
        val ctrs = if (isTimed) LongArray(validCount) else null
        val sizes = if (isTimed) IntArray(validCount) else null
        val prefixBuf = ByteArray(FrameCodec.STREAM_HDR)
        val emptyPayload = ByteArray(0)
        val baseOv = p.overhead
        val win = p.win
        val baseMax = p.maxWire

        for (i in 0 until validCount) {
            val pkt = packets[i]
            val useShort = useShorts[i]
            val padTo = padTos[i]
            val plainLen = if (useShort) FrameCodec.STREAM_SHORT_HDR + pkt.size else maxOf(padTo, FrameCodec.STREAM_HDR + pkt.size)

            var fields: ByteArray? = null
            if ((ctl.owed.get() != 0 || ctl.due.get() != 0) && !pqPending) {
                val at = if (isTimed) now else System.nanoTime()
                var room = baseMax - baseOv - plainLen - 2
                if (win.isActive && baseOv + plainLen < win.lo) {
                    room = minOf(room, win.lo - 1 - baseOv - plainLen - 2)
                }
                if (room > 0) {
                    val gathered = ctl.gather(path, at, room, alone = false, hsRttNanos = hsRttNanos.get()) { rp, avail ->
                        claimReportForPath(rp, avail)
                    }
                    if (gathered.isNotEmpty()) fields = gathered
                }
            }

            val num = reserved.firstNum + i.toLong()
            val (wire, ctr) = if (useShort) {
                val code = FrameType.STREAM_SHORT.code.toInt() and 0xFF
                prefixBuf[0] = (if (fields != null) code or FrameCodec.FLAG_FIELDS else code).toByte()
                prefixBuf[1] = (token and 0xFFL).toByte()
                session.sealChunkedPreReserved(
                    path = path,
                    ph = reserved.ph,
                    k = reserved.keys,
                    num = num,
                    prefix = prefixBuf,
                    prefixLen = FrameCodec.STREAM_SHORT_HDR,
                    payload = pkt,
                    trailingFields = fields
                )
            } else if (plainLen == FrameCodec.STREAM_HDR + pkt.size) {
                val code = FrameType.STREAM.code.toInt() and 0xFF
                prefixBuf[0] = (if (fields != null) code or FrameCodec.FLAG_FIELDS else code).toByte()
                FrameCodec.putBE16(prefixBuf, 1, pkt.size)
                FrameCodec.putBE32(prefixBuf, 3, token)
                session.sealChunkedPreReserved(
                    path = path,
                    ph = reserved.ph,
                    k = reserved.keys,
                    num = num,
                    prefix = prefixBuf,
                    prefixLen = FrameCodec.STREAM_HDR,
                    payload = pkt,
                    trailingFields = fields
                )
            } else {
                val padded = FrameCodec.buildStream(token, pkt, padTo)
                if (fields != null) {
                    padded[0] = ((padded[0].toInt() and 0xFF) or FrameCodec.FLAG_FIELDS).toByte()
                }
                session.sealChunkedPreReserved(
                    path = path,
                    ph = reserved.ph,
                    k = reserved.keys,
                    num = num,
                    prefix = padded,
                    prefixLen = padded.size,
                    payload = emptyPayload,
                    trailingFields = fields
                )
            }
            out.add(wire)
            if (ctrs != null && sizes != null) {
                ctrs[i] = ctr
                sizes[i] = wire.size
            }
        }

        if (isTimed && ctrs != null && sizes != null) {
            estimators[path].onSendBatch(ctrs, sizes, fillers, validCount, now, kindWhenNonFiller = PathEstimator.SendKind.OFFERED)
            if (usesAlong) {
                for (i in 0 until validCount) {
                    fates.onSend(path, ctrs[i] and TsubasaCrypto.NUMBER_MASK, now)
                }
            }
            pathSet.noteSend(path, now)
        }
        return out
    }

    fun isSilent(nowNanos: Long = System.nanoTime()): Boolean = goneFlag.get() || pathSet.isSilent(nowNanos)
    fun allPathsDead(nowNanos: Long = System.nanoTime()): Boolean = isSilent(nowNanos)

    fun ask(): List<ByteArray> = pathSet.openIDs().map { keepaliveOn(it) }

    fun answerTimeNanos(): Long {
        var w = 0L
        for (i in pathSet.openIDs()) {
            val (_, wi) = questionTerms(i)
            if (wi > w) w = wi
        }
        return w
    }

    fun currentParams(): SizingParams = paramsLock.withLock { params.copy() }

    private fun paramsSnap(): ParamsSnapshot = paramsLock.withLock {
        ParamsSnapshot(params.copy(), baseMaxWire, fecOn, obfsOverhead)
    }

    fun enableFEC(rawMaxGen: Int, rawRedundancy: Int) {
        val useAlong = session.hasCapability(TsubasaCrypto.CAP_ALONG)
        if (useAlong) {
            paramsLock.withLock {
                fecOn = true
                params.overhead = session.overhead + FrameCodec.SOURCE_HDR + obfsOverhead
                params.maxWire = baseMaxWire - ALONG_FEC_MTU_RESERVE
            }
            sendLock.withLock {
                enc = null
                along = AlongState()
            }
            decodeLock.withLock {
                dec = null
            }
            wantReports(ALONG_REPORTS_NANOS)
            return
        }
        val capMax = if (shortFrames) 256 else FECConstants.MAX_GEN_K
        val mg = if (rawMaxGen < 1) 8 else minOf(rawMaxGen, capMax)
        val red = maxOf(0, minOf(rawRedundancy, mg))
        val fecDataHdr = if (shortFrames) FrameCodec.FEC_DATA_SHORT_HDR else FrameCodec.FEC_DATA_HDR
        paramsLock.withLock {
            fecOn = true
            params.overhead = session.overhead + fecDataHdr + obfsOverhead
            params.maxWire = baseMaxWire - FEC_MTU_RESERVE
        }
        sendLock.withLock {
            enc = FECEncoder()
            along = null
            maxGen = mg
            redundancy = red
        }
        decodeLock.withLock {
            dec = FECDecoder(maxGensInit = 64, maxBytesInit = 8 * 1024 * 1024)
        }
    }

    fun enableHARQ(cfg: HARQConfig = HARQConfig()) {
        if (usesAlong) {
            sendLock.withLock {
                harqOn = true
                harq = cfg
                along?.harqTokens = HARQ_BURST
            }
            return
        }
        val hasEnc = sendLock.withLock {
            val e = enc ?: return@withLock false
            harqOn = true
            harq = cfg
            e.setRetention(HARQ_KEEP_GENS, cfg.keepBytes, cfg.deadlineMs * 2L)
            answered.clear()
            harqTokens = HARQ_BURST
            true
        }
        if (!hasEnc) return
        decodeLock.withLock {
            dec?.setRetention(HARQ_KEEP_GENS, cfg.deadlineMs, cfg.decodeMaxBytes)
            nacks.clear()
        }
    }

    fun enableObfs(overhead: Int) {
        paramsLock.withLock {
            obfsOverhead = overhead
            params.overhead += overhead
        }
    }

    fun openPaths(n: Int) {
        if (pathSet.openPaths(n)) {
            wantReports(REPORT_EVERY_NANOS)
        }
    }

    fun openPath(): Int? {
        val p = pathSet.openOnePath { idx -> resetEstimatorAndRecv(idx) } ?: return null
        wantReports(REPORT_EVERY_NANOS)
        return p
    }

    fun pathMoved(path: Int) {
        pathSet.resetPath(path) { idx -> resetEstimatorAndRecv(idx) }
    }

    private fun resetEstimatorAndRecv(path: Int) {
        estimators[path].reset()
        for (j in estimators.indices) {
            if (j != path) estimators[j].mark(path)
        }
        recvLock.withLock {
            val rp = recvPaths[path]
            rp.inTally.reset()
            rp.dataAtNanos = 0L
        }
        flowBegins(path)
    }

    fun setCarry(n: Int) = pathSet.setCarry(n)

    fun setWindow(win: DropWindow, maxWireNew: Int) {
        paramsLock.withLock {
            var base = if (maxWireNew > 0) maxWireNew else baseMaxWire
            if (shortCap > 0 && base > shortCap) base = shortCap
            val reserve = if (!fecOn) 0 else if (session.hasCapability(TsubasaCrypto.CAP_ALONG)) ALONG_FEC_MTU_RESERVE else FEC_MTU_RESERVE
            val np = params.copy(win = win, maxWire = base - reserve)
            np.validate()
            baseMaxWire = base
            if (base > origMaxWire) origMaxWire = base
            params = np
            for (est in estimators) est.sizes(base)
        }
    }

    fun setRedundancy(n: Int) {
        sendLock.withLock {
            redundancy = maxOf(0, minOf(n, maxGen))
        }
    }

    fun setEgressLoss(ppm: Int) {
        sendLock.withLock {
            egressPPM = ppm
        }
    }

    fun inheritFEC(old: TsubasaLink) {
        val (oldRed, oldPpm) = old.sendLock.withLock { old.redundancy to old.egressPPM }
        setRedundancy(oldRed)
        setEgressLoss(oldPpm)
        rest = old.rest
        wide = old.wide
    }

    private fun roomBehind(plainLen: Int): Int {
        val ps = paramsSnap()
        val ov = session.overhead + ps.obfsOverhead
        var room = ps.baseMaxWire - ov - plainLen - 2
        val win = ps.params.win
        if (win.isActive && ov + plainLen < win.lo) {
            room = minOf(room, win.lo - 1 - ov - plainLen - 2)
        }
        return room
    }

    private fun claimReportForPath(path: Int, availRoom: Int): AckPayload? = recvLock.withLock {
        val rp = recvPaths[path]
        if (rp.pkts <= 0L || !ctl.takeOwedBit(path)) return@withLock null
        val now = System.nanoTime()
        rp.toldAtNanos = now
        rp.toldPkts = rp.pkts
        rp.toldBytes = rp.bytes
        val recvAt = maxOf(0L, (rp.highAtNanos - epochNanos) / 1000L)
        val hold = ((now - rp.highAtNanos) / 1000L).coerceIn(0L, 0xFFFF_FFFFL)
        val includeCame = rp.coded && availRoom >= FrameCodec.ACK_CAME_LEN
        val c0 = if (includeCame) rp.came0 else 0L
        val c1 = if (includeCame) rp.came1 else 0L
        if (includeCame) rp.coded = false
        AckPayload(
            path = path,
            ctr = rp.high,
            packets = rp.pkts,
            bytes = rp.bytes,
            recvAtMicros = recvAt,
            holdMicros = hold,
            came0 = c0,
            came1 = c1,
            hasCame = includeCame
        )
    }

    private fun seal(payload: ByteArray): ByteArray = sealOn(pathSet.pick(), payload)

    private fun sealOn(path: Int, payload: ByteArray): ByteArray =
        sealWith(path, payload, flags = 0, traffic = true)

    internal fun sealWith(path: Int, payload: ByteArray, flags: Int, traffic: Boolean): ByteArray {
        val ft = if (payload.isNotEmpty()) FrameType.canonical((payload[0].toInt() and FrameCodec.TYPE_BITS).toByte()) else null
        val kind = when (ft) {
            FrameType.STREAM -> PathEstimator.SendKind.OFFERED
            FrameType.DATA,
            FrameType.FRAG,
            FrameType.FEC_DATA,
            FrameType.FEC_REPAIR,
            FrameType.SOURCE,
            FrameType.REPAIR -> PathEstimator.SendKind.UNSAID
            else -> PathEstimator.SendKind.FILLER
        }
        return sealAsWithCtr(path, payload, flags, traffic, kind).first
    }

    internal fun sealAs(path: Int, payload: ByteArray, flags: Int, traffic: Boolean, filler: Boolean): ByteArray =
        sealAsWithCtr(
            path,
            payload,
            flags,
            traffic,
            if (filler) PathEstimator.SendKind.FILLER else PathEstimator.SendKind.OFFERED
        ).first

    internal fun sealAsWithCtr(
        path: Int,
        payload: ByteArray,
        flags: Int,
        traffic: Boolean,
        kind: PathEstimator.SendKind
    ): Pair<ByteArray, Long> {
        val isTimed = timed.get()
        val now = if (isTimed) System.nanoTime() else 0L
        var pl = payload
        if (traffic) {
            if ((ctl.owed.get() != 0 || ctl.due.get() != 0) && !pqPending) {
                val at = if (isTimed) now else System.nanoTime()
                val room = roomBehind(pl.size)
                if (room > 0) {
                    val fields = ctl.gather(path, at, room, alone = false, hsRttNanos = hsRttNanos.get()) { p, avail ->
                        claimReportForPath(p, avail)
                    }
                    if (fields.isNotEmpty()) {
                        pl = FrameCodec.joinFields(pl, fields)
                    }
                }
            }
        }
        val (wire, ctr) = if (flags != 0) {
            val copy = pl.copyOf()
            copy[0] = ((copy[0].toInt() and 0xFF) or flags).toByte()
            session.sealWithCounter(path, copy)
        } else {
            session.sealWithCounter(path, pl)
        }
        if (!isTimed) {
            if ((flags and FrameCodec.FLAG_WANT) != 0) {
                asked(path, System.nanoTime())
            }
            return wire to ctr
        }
        estimators[path].onSendKind(ctr, wire.size, now, kind = kind)
        if (usesAlong) {
            fates.onSend(path, TsubasaPacketHeader.parse(ctr).number, now)
        }
        if (traffic) {
            pathSet.noteSend(path, now)
        }
        if ((flags and FrameCodec.FLAG_WANT) != 0) {
            asked(path, now)
        }
        return wire to ctr
    }

    /**
     * Emits a standalone `FrameType.NONE` datagram carrying fields due on `path`, or `null` if none.
     */
    fun tellOn(path: Int): ByteArray? {
        if (pqPending) return null
        val ps = paramsSnap()
        val ov = session.overhead + ps.obfsOverhead
        val room = ps.baseMaxWire - ov - 1 - 2
        val fields = ctl.gather(path, System.nanoTime(), room, alone = true, hsRttNanos = hsRttNanos.get()) { p, avail ->
            claimReportForPath(p, avail)
        }
        if (fields.isEmpty()) return null
        val win = ps.params.win
        val n = ov + 1 + fields.size + 2
        val body = if (win.isActive && n >= win.lo && n <= win.hi) {
            FrameCodec.buildNone(1 + win.hi + 1 - n)
        } else {
            FrameCodec.buildNone(1)
        }
        return sealWith(path, FrameCodec.joinFields(body, fields), flags = 0, traffic = false)
    }

    /** Emits standalone `FrameType.NONE` datagrams for all owed reports or due declarations. */
    fun tell(): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        var owedBits = ctl.owed.get()
        var path = 0
        while (owedBits != 0 && path < TsubasaCrypto.MAX_PATHS) {
            if ((owedBits and 1) != 0) {
                tellOn(path)?.let { out.add(it) }
            }
            owedBits = owedBits ushr 1
            path += 1
        }
        if (out.isNotEmpty()) return out
        if (ctl.hasDueNonReport(System.nanoTime())) {
            tellOn(pathSet.pick())?.let { out.add(it) }
        }
        return out
    }

    fun hasReceived(): Boolean = recvLock.withLock { recvPaths.any { it.pkts > 0L } }

    fun hasPendingFastWork(): Boolean {
        val hasSend = sendLock.withLock {
            val a = along
            (enc?.pending ?: 0) > 0 || (a != null && (a.openTail || a.laterAtNanos != 0L))
        }
        if (hasSend) return true
        val hasDecode = decodeLock.withLock {
            val a = along
            nacks.isNotEmpty() ||
                (dec?.shortfalls(1)?.isNotEmpty() == true) ||
                (a != null && (a.came.missingCount > 0 || a.prevLots.isNotEmpty()))
        }
        if (hasDecode) return true
        val hasReach = reachLock.withLock { pendingProbes.isNotEmpty() }
        if (hasReach) return true
        return isDue || isAsking
    }

    fun minRTTSeconds(): Double {
        var m = 0.0
        for (id in pathSet.activeIDs()) {
            val r = estimators[id].minRTTSeconds()
            if (r > 0.0 && (m == 0.0 || r < m)) m = r
        }
        return m
    }

    fun lastRTTSeconds(): Double {
        val ids = pathSet.activeIDs()
        return if (ids.isEmpty()) 0.0 else estimators[ids[0]].lastRTTSeconds()
    }

    fun btlBwBytesPerSec(): Double {
        var sum = 0.0
        for (id in pathSet.activeIDs()) sum += estimators[id].btlBwBytesPerSec()
        return sum
    }

    private fun slowestRTTSeconds(): Double {
        var m = 0.0
        for (id in pathSet.activeIDs()) {
            val r = estimators[id].minRTTSeconds()
            if (r > m) m = r
        }
        return m
    }

    fun inboundLoss(): Double = decodeLock.withLock { dec?.loss() ?: 0.0 }
    fun inboundLossSample(): Pair<Double, Int> = decodeLock.withLock { dec?.lossSample() ?: (0.0 to 0) }
    fun peerGenerationSize(): Double = decodeLock.withLock { dec?.sourceK() ?: 0.0 }
    fun deliveryStats(): Pair<Long, Long> = counterLock.withLock { nDelivered to nRecovered }
    fun rebuiltCount(): Long = counterLock.withLock { nRebuilt }
    fun symbolsArrived(): Long = counterLock.withLock { symbolsIn }
    fun sentAtNanos(): Long = pathSet.sentAtNanos()

    data class RepairStats(val gens: Long, val sources: Long, val repairs: Long, val redundancy: Int, val answered: Long)
    fun repairStats(): RepairStats = sendLock.withLock {
        RepairStats(nGensSealed, nSourcesSealed, nRepairsMade, redundancy, nAnswered)
    }

    fun nackCount(): Long = counterLock.withLock { nNacks }

    fun pathsSnapshot(): List<PathStat> {
        val recvCounts = recvLock.withLock { LongArray(recvPaths.size) { recvPaths[it].pkts } }
        return pathSet.snapshot(estimators, recvCounts)
    }

    fun encode(app: ByteArray): List<ByteArray> {
        if (app.size > 0xFFFF) throw FrameException("frame: out of bounds")
        if (pqPending) throw LinkNotReadyException()
        if (pathSet.isWatched) pathSet.noteDataActivity()
        val ps = paramsSnap()
        val dataShortHdr = if (shortFrames) FrameCodec.DATA_SHORT_HDR else FrameCodec.DATA_HDR
        val (chunks, useShortData) = planned(ps.params, dataShortHdr, app.size)

        val seq: Long
        val msgID: Int
        sendLock.withLock {
            seq = sendSeq
            sendSeq = (sendSeq + 1L) and 0xFFFF_FFFFL
            if (chunks.size > 1 || (chunks.size == 1 && chunks[0].isFrag)) {
                msgID = nextMsgID
                nextMsgID = (nextMsgID + 1) and 0xFFFF
            } else {
                msgID = 0
            }
        }

        // v314.03 PR #98: zero-intermediate-copy fast path for non-FEC short DATA frames.
        if (!ps.fecOn && useShortData && chunks.size == 1 && !chunks[0].isFrag) {
            return listOf(sealDataShortFast(pathSet.pick(), seq, app))
        }

        val inners = ArrayList<ByteArray>(chunks.size)
        if (chunks.size == 1 && !chunks[0].isFrag) {
            inners.add(
                if (useShortData) FrameCodec.buildDataShort(app, seq)
                else FrameCodec.buildData(app, seq, chunks[0].padTo)
            )
        } else {
            for (c in chunks) {
                inners.add(FrameCodec.buildFrag(msgID, seq, c.offset, app.size, app, c.offset, c.length, c.padTo))
            }
        }

        var useFec = ps.fecOn
        var limit = 0
        if (useFec) {
            sendLock.withLock {
                sinceFlush += inners.size
                if (wide) {
                    if (perFlush >= BUSY_AT) {
                        limit = maxOf(WIDE_GEN, maxGen)
                    } else if (rest) {
                        useFec = (enc?.pending ?: 0) > 0
                    }
                }
            }
        }

        if (!useFec) {
            return inners.map { seal(it) }
        }

        if (session.hasCapability(TsubasaCrypto.CAP_ALONG)) {
            val now = System.nanoTime()
            val plains = sendLock.withLock {
                val a = along ?: AlongState().also { along = it }
                val out = ArrayList<ByteArray>(inners.size + 2)
                for (f in inners) {
                    if (a.lastSendNanos != 0L) {
                        val gap = (now - a.lastSendNanos).coerceIn(0L, ALONG_SOON_NANOS)
                        a.gapEmaNanos = if (a.gapEmaNanos == 0L) gap else a.gapEmaNanos + (gap - a.gapEmaNanos) / 8L
                    }
                    a.lastSendNanos = now
                    val n = a.sent.add(f, now)
                    a.openTail = true
                    a.laterAtNanos = 0L
                    nSourcesSealed += 1L
                    if (harqOn) {
                        a.harqTokens = minOf(HARQ_BURST, a.harqTokens + harq.share)
                    }
                    out.add(FrameCodec.buildSource(n, f))
                    sizeAlongLocked(a, now)
                    a.credit += a.share
                    while (a.credit >= 1.0) {
                        a.credit -= 1.0
                        val k = maxOf(1, a.sent.since(now - ALONG_WINDOW_NANOS))
                        val rep = a.sent.repair(n, k, a.share, a.reads) ?: break
                        val repPlain = tryBuildAlongRepairLocked(a, n, rep, ps, now) ?: continue
                        nRepairsMade += 1L
                        out.add(repPlain)
                    }
                }
                out
            }
            return plains.map { seal(it) }
        }

        val plains = sendLock.withLock {
            val e = enc ?: return@withLock inners
            val genLimit = if (limit == 0) maxGen else limit
            val out = ArrayList<ByteArray>(inners.size + 1)
            for (f in inners) {
                val (g, idx) = e.addSource(f)
                out.add(
                    if (shortFrames && idx <= 0xFF) FrameCodec.buildFecDataShort(g, idx, f)
                    else FrameCodec.buildFecData(g, idx, f)
                )
                if (e.pending >= genLimit) {
                    val items = closeGenLocked(e)
                    for (it in items) out.add(buildRepairPlain(it, ps))
                }
            }
            out
        }
        return plains.map { seal(it) }
    }

    private fun sealDataShortFast(path: Int, seq: Long, app: ByteArray): ByteArray {
        val isTimed = timed.get()
        val now = if (isTimed) System.nanoTime() else 0L
        val plainLen = FrameCodec.DATA_SHORT_HDR + app.size
        var fields: ByteArray? = null
        if ((ctl.owed.get() != 0 || ctl.due.get() != 0) && !pqPending) {
            val at = if (isTimed) now else System.nanoTime()
            val room = roomBehind(plainLen)
            if (room > 0) {
                val gathered = ctl.gather(path, at, room, alone = false, hsRttNanos = hsRttNanos.get()) { p, avail ->
                    claimReportForPath(p, avail)
                }
                if (gathered.isNotEmpty()) fields = gathered
            }
        }
        val prefix = ByteArray(FrameCodec.DATA_SHORT_HDR)
        val firstByte = FrameType.DATA_SHORT.code.toInt() and 0xFF
        prefix[0] = (if (fields != null) firstByte or FrameCodec.FLAG_FIELDS else firstByte).toByte()
        prefix[1] = (seq ushr 16).toByte()
        prefix[2] = (seq ushr 8).toByte()
        prefix[3] = seq.toByte()
        val (wire, ctr) = session.sealChunkedWithCounter(path, prefix, app, fields)
        if (!isTimed) return wire
        estimators[path].onSendKind(ctr, wire.size, now, kind = PathEstimator.SendKind.UNSAID)
        if (usesAlong) {
            fates.onSend(path, TsubasaPacketHeader.parse(ctr).number, now)
        }
        pathSet.noteSend(path, now)
        return wire
    }

    private fun sizeAlongLocked(a: AlongState, now: Long) {
        val run = maxOf(1, a.sent.since(now - ALONG_SOON_NANOS))
        val shouldRecompute = a.lastSizedNanos == 0L ||
            (now - a.lastSizedNanos) >= 1_000_000L ||
            run.toDouble() >= 1.125 * a.sizedFor.toDouble()
        if (!shouldRecompute) return
        a.lastSizedNanos = now
        a.sizedFor = run

        val w = fates.weather(pathSet.activeIDs())
        if (w.loss <= 0.0) {
            a.share = 0.0
            a.reads = ALONG_READS
            return
        }
        val sure = maxOf(run, a.sent.since(now - ALONG_SURE_NANOS))
        val rSoon = FECMath.enough(w.loss, w.clump, run, minOf(0.002 * run.toDouble(), 0.02))
        val rSure = FECMath.enough(w.loss, w.clump, sure, minOf(0.0001 * sure.toDouble(), 0.001))
        var share = maxOf(rSoon.toDouble() / run.toDouble(), rSure.toDouble() / sure.toDouble())
        if (run > ALONG_FEW && !w.full) {
            val rFew = FECMath.enough(w.lone, 1.0, ALONG_FEW, 0.01)
            share = maxOf(share, rFew.toDouble() / ALONG_FEW.toDouble())
        }
        val cap = maxOf(1.0, 16.0 / run.toDouble(), 2.0 * w.loss / maxOf(1.0 - w.loss, 0.05))
        a.share = minOf(share, cap)
        val readsCap = (100_000.0 * 0.008 / run.toDouble()).toInt().coerceAtLeast(1)
        a.reads = minOf(ALONG_READS, readsCap)
    }

    private fun buildAlongRepairPlain(last16: Int, how: Int, coded: ByteArray, ps: ParamsSnapshot): ByteArray {
        val rp = SizingParams(
            overhead = session.overhead + ps.obfsOverhead,
            dataHdr = FrameCodec.REPAIR_HDR,
            fragHdr = FrameCodec.REPAIR_HDR,
            maxWire = ps.baseMaxWire,
            win = ps.params.win,
            policy = SizingPolicy.PAD_UP
        )
        var padTo = FrameCodec.REPAIR_HDR + coded.size
        try {
            val plan = rp.plan(coded.size)
            if (plan.size == 1) padTo = plan[0].padTo
        } catch (_: Exception) {}
        return FrameCodec.buildRepair(last16, how, coded, padTo)
    }

    /**
     * Guards Along repair emission against discovered path MTU (`arrives`, PR #80/#81) and records
     * the burst-end repair timestamp ONLY when `last == next - 1` (PR #79).
     */
    private fun tryBuildAlongRepairLocked(
        a: AlongState,
        last: Long,
        rep: Pair<Int, ByteArray>,
        ps: ParamsSnapshot,
        nowNanos: Long
    ): ByteArray? {
        val plain = buildAlongRepairPlain(last.toInt() and 0xFFFF, rep.first, rep.second, ps)
        val wireLen = session.overhead + ps.obfsOverhead + plain.size
        val ceil = reachProber.minCeiling()
        val arrives = if (ceil > 0) minOf(ceil, ps.baseMaxWire) else ps.baseMaxWire
        if (wireLen > arrives) {
            a.sent.pass(last)
            return null
        }
        if (last == a.sent.nextNum - 1L) {
            a.lastRepairAtNanos = nowNanos
        }
        return plain
    }

    internal fun alongLastRepairAtNanos(): Long = sendLock.withLock { along?.lastRepairAtNanos ?: 0L }

    internal fun alongFirstNum(): Long = sendLock.withLock { along?.sent?.firstNum ?: 0L }

    fun flush(): List<ByteArray> {
        val ps = paramsSnap()
        if (!ps.fecOn) return emptyList()
        if (session.hasCapability(TsubasaCrypto.CAP_ALONG)) {
            val now = System.nanoTime()
            val plains = sendLock.withLock {
                val a = along ?: return@withLock emptyList<ByteArray>()
                val out = ArrayList<ByteArray>()
                if (a.lastSendNanos != 0L && (now - a.lastSendNanos) >= ALONG_KEEP_NANOS) {
                    a.openTail = false
                    a.laterAtNanos = 0L
                    a.sent.forget()
                    return@withLock out
                }
                val lastN = a.sent.nextNum - 1L
                if (lastN < 0L) return@withLock out
                val w = fates.weather(pathSet.activeIDs())
                val waitNanos = if (a.gapEmaNanos >= ALONG_SOON_NANOS) {
                    ALONG_QUIET_NANOS
                } else {
                    ((a.gapEmaNanos * 5L) / 4L).coerceIn(ALONG_QUIET_NANOS, ALONG_SOON_NANOS)
                }
                if (a.openTail && (now - a.lastSendNanos) >= waitNanos) {
                    a.openTail = false
                    val tailMax = maxOf(1, a.sent.since(a.lastSendNanos - ALONG_SOON_NANOS))
                    var emitted = 0
                    var j = 1
                    while (j <= tailMax && emitted < ALONG_AT_ONCE) {
                        val need = FECMath.enough(w.loss, w.clump, j, minOf(0.002 * j.toDouble(), 0.01))
                        while (emitted < need && emitted < ALONG_AT_ONCE) {
                            val rep = a.sent.repair(lastN, j, maxOf(a.share, 0.25), a.reads) ?: break
                            val repPlain = tryBuildAlongRepairLocked(a, lastN, rep, ps, now) ?: break
                            nRepairsMade += 1L
                            out.add(repPlain)
                            emitted += 1
                        }
                        if (j == tailMax) break
                        j = minOf(j * 2, tailMax)
                    }
                    if (emitted > 0 && FECMath.enough(w.loss, w.clump, 1, 0.002) > 0) {
                        a.laterAtNanos = a.lastSendNanos + ALONG_LATER_NANOS
                    }
                } else if (a.laterAtNanos != 0L && now >= a.laterAtNanos) {
                    a.laterAtNanos = 0L
                    val k = maxOf(1, a.sent.since(a.lastSendNanos - ALONG_WINDOW_NANOS))
                    a.sent.repair(lastN, k, maxOf(a.share, 0.25), a.reads)?.let { rep ->
                        tryBuildAlongRepairLocked(a, lastN, rep, ps, now)?.let { repPlain ->
                            nRepairsMade += 1L
                            out.add(repPlain)
                        }
                    }
                }
                out
            }
            return plains.map { seal(it) }
        }
        val plains = sendLock.withLock {
            val e = enc ?: return@withLock emptyList<ByteArray>()
            perFlush += (sinceFlush.toDouble() - perFlush) / 4.0
            sinceFlush = 0
            if (harqOn) e.expire()
            val out = ArrayList<ByteArray>()
            if (e.pending > 0) {
                val items = closeGenLocked(e)
                for (it in items) out.add(buildRepairPlain(it, ps))
            }
            out
        }
        return plains.map { seal(it) }
    }

    /** Keepalive asking for an immediate `FieldReport` (`0x43 = KEEPALIVE | FLAG_WANT`). */
    fun keepalive(): ByteArray = keepaliveOn(pathSet.pick())

    fun keepaliveOn(path: Int): ByteArray =
        sealWith(path, FrameCodec.buildKeepalive(1), flags = FrameCodec.FLAG_WANT, traffic = true)

    fun keepaliveInPlaceOf(old: TsubasaLink): ByteArray {
        sayInPlaceOf(old)
        return keepalive()
    }

    fun pathProbes(nowNanos: Long = System.nanoTime()): List<ByteArray> {
        val (askPaths, probePaths) = pathSet.dueProbes(
            timed = timed.get(),
            estimators = estimators,
            questionWaitFor = { p -> questionTerms(p).second },
            nowNanos = nowNanos
        )
        if (askPaths.isEmpty() && probePaths.isEmpty()) return emptyList()
        val out = ArrayList<ByteArray>(askPaths.size + probePaths.size)
        for (p in askPaths) {
            out.add(keepaliveOn(p))
        }
        if (probePaths.isNotEmpty()) {
            val ka = FrameCodec.buildKeepalive(1)
            for (p in probePaths) {
                out.add(sealOn(p, ka))
            }
        }
        return out
    }

    // --- Declarations (Wire Protocol v2) ---

    fun askFEC(red: Int, lossPPM: Int, flagsRaw: Int): Boolean {
        if (usesAlong) return false // Deprecated/skipped under CapAlong (`v313_proto_spec.md` §2.5)
        var flags = flagsRaw
        if (sendLock.withLock { harqOn }) flags = flags or FrameCodec.FEC_CFG_HARQ
        val v = ByteArray(5)
        FrameCodec.putBE16(v, 0, red.coerceIn(0, 0xFFFF))
        FrameCodec.putBE16(v, 2, lossPPMToQ16(lossPPM))
        v[4] = (flags and 0xFF).toByte()
        return ctl.declare(FrameCodec.FIELD_FEC, v)
    }

    fun askShape(win: DropWindow, maxWire: Int): Boolean {
        val v = ByteArray(6)
        FrameCodec.putBE16(v, 0, win.lo.coerceIn(0, 0xFFFF))
        FrameCodec.putBE16(v, 2, win.hi.coerceIn(0, 0xFFFF))
        FrameCodec.putBE16(v, 4, maxWire.coerceIn(0, 0xFFFF))
        return ctl.declare(FrameCodec.FIELD_SHAPE, v)
    }

    fun sayCarry(carry: Int): Boolean =
        ctl.declare(FrameCodec.FIELD_CARRY, byteArrayOf(carry.coerceIn(0, 255).toByte()))

    fun sayPorts(ports: IntArray): Boolean {
        val n = minOf(ports.size, FrameCodec.MAX_PORTS)
        val v = ByteArray(2 * n)
        for (i in 0 until n) FrameCodec.putBE16(v, 2 * i, ports[i] and 0xFFFF)
        return ctl.declare(FrameCodec.FIELD_PORTS, v)
    }

    fun sayAddrs(cidrs: List<String>): Boolean {
        val v4 = ByteArrayOutputStream()
        val v6 = ByteArrayOutputStream()
        for (raw in cidrs) {
            val s = raw.trim()
            if (s.isEmpty()) continue
            val slash = s.indexOf('/')
            val ipStr = if (slash >= 0) s.substring(0, slash).trim() else s
            val bitsOpt = if (slash >= 0) s.substring(slash + 1).trim().toIntOrNull() else null
            val ipBytes = parseNumericIP(ipStr) ?: continue
            if (ipBytes.size == 4) {
                val bits = (bitsOpt ?: 32).coerceIn(0, 32)
                if (v4.size() + 5 <= 250) {
                    v4.write(ipBytes)
                    v4.write(bits)
                }
            } else if (ipBytes.size == 16) {
                val bits = (bitsOpt ?: 128).coerceIn(0, 128)
                if (v6.size() + 17 <= 238) {
                    v6.write(ipBytes)
                    v6.write(bits)
                }
            }
        }
        val c4 = ctl.declare(FrameCodec.FIELD_ADDRS4, v4.toByteArray())
        val c6 = ctl.declare(FrameCodec.FIELD_ADDRS6, v6.toByteArray())
        return c4 || c6
    }

    private fun parseNumericIP(ip: String): ByteArray? {
        if (ip.isEmpty()) return null
        if (!ip.contains(':')) {
            val parts = ip.split('.')
            if (parts.size != 4) return null
            val out = ByteArray(4)
            for (i in 0 until 4) {
                val n = parts[i].toIntOrNull() ?: return null
                if (n !in 0..255) return null
                out[i] = n.toByte()
            }
            return out
        }
        // Validate strict IPv6 literal characters so InetAddress.getByName never performs DNS.
        for (ch in ip) {
            val ok = ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F' || ch == ':' || ch == '.'
            if (!ok) return null
        }
        return try {
            val addr = InetAddress.getByName(ip)
            when (addr) {
                is Inet4Address -> addr.address
                is Inet6Address -> addr.address
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    fun sayInPlaceOf(old: TsubasaLink): Boolean {
        val moved = old.sealWith(old.pathSet.pick(), FrameCodec.buildKeepMoved(id), flags = 0, traffic = false)
        return ctl.declare(FrameCodec.FIELD_PLACE, moved)
    }

    fun encodeFecCfg(red: Int, lossPPM: Int): ByteArray? =
        if (askFEC(red, lossPPM, 0)) tellOn(pathSet.pick()) else null

    fun encodeFecWide(red: Int, lossPPM: Int): ByteArray? =
        if (askFEC(red, lossPPM, FrameCodec.FEC_CFG_WIDE)) tellOn(pathSet.pick()) else null

    fun encodeFecRest(red: Int): ByteArray? =
        if (askFEC(red, 0, FrameCodec.FEC_CFG_REST)) tellOn(pathSet.pick()) else null

    fun encodeFecKeep(least: Int, wideFlag: Boolean): ByteArray? {
        var flags = FrameCodec.FEC_CFG_KEEP
        if (wideFlag) flags = flags or FrameCodec.FEC_CFG_WIDE
        return if (askFEC(least, 0, flags)) tellOn(pathSet.pick()) else null
    }

    fun encodeShapeCfg(win: DropWindow, maxWire: Int): ByteArray? =
        if (askShape(win, maxWire)) tellOn(pathSet.pick()) else null

    fun encodePortsAsk(carry: Int): ByteArray? =
        if (sayCarry(carry)) tellOn(pathSet.pick()) else null

    fun encodeProbeReq(gen: Long, specs: List<ProbeSpec>): ByteArray =
        seal(FrameCodec.buildProbeReq(gen, specs))

    fun encodeProbe(gen: Long, targetWire: Int): ByteArray? {
        val tw = minOf(0xFFFF, targetWire)
        val ps = paramsSnap()
        val plain = tw - session.overhead - ps.obfsOverhead
        if (plain < 0) return null
        return sealWith(pathSet.pick(), FrameCodec.buildProbe(gen, tw, plain), flags = 0, traffic = false)
    }

    fun askHops(nowNanos: Long = System.nanoTime()): Boolean = ctl.askHops(nowNanos, hsRttNanos.get())
    fun setHopsFrom(fn: (() -> List<HopStatus>)?) = ctl.setHopsFrom(fn)

    fun answerNack(entries: List<NackEntry>): List<ByteArray> {
        val ps = paramsSnap()
        if (usesAlong) {
            val plains = sendLock.withLock {
                val a = along ?: return@withLock emptyList<ByteArray>()
                val w = fates.weather(pathSet.activeIDs())
                val out = ArrayList<ByteArray>()
                for (ent in entries) {
                    val lot = ((ent.gen ushr 16) and 0xFFFFL).toInt()
                    if (a.hasAnsweredLot && ((lot - a.answeredLot).toShort()) <= 0) continue
                    val askedTo16 = (ent.gen and 0xFFFFL).toInt()
                    val span = ent.have.coerceIn(1, ALONG_LONG)
                    val missCount = ent.tryNum.coerceIn(1, ALONG_LOT)
                    val want = missCount + FECMath.enough(w.lone, 1.0, missCount, 0.05)
                    val budget = a.harqTokens.toInt()
                    val emitN = minOf(want, budget)
                    if (emitN <= 0) break
                    // Map 16-bit askedTo to full 64-bit source number near nextNum - 1
                    val curTop = a.sent.nextNum - 1L
                    if (curTop < 0L) continue
                    val diff = (((askedTo16 - curTop.toInt()) shl 16) shr 16).toLong()
                    val last = curTop + diff
                    if (last < 0L || last > curTop) continue
                    val now = System.nanoTime()
                    var sentAny = 0
                    for (i in 0 until emitN) {
                        val rep = a.sent.repair(last, span, maxOf(a.share, 0.25), a.reads) ?: break
                        val repPlain = tryBuildAlongRepairLocked(a, last, rep, ps, now) ?: break
                        out.add(repPlain)
                        sentAny += 1
                    }
                    if (sentAny > 0) {
                        a.answeredLot = lot
                        a.hasAnsweredLot = true
                        a.harqTokens -= sentAny.toDouble()
                        nAnswered += sentAny.toLong()
                    }
                }
                out
            }
            return plains.map { seal(it) }
        }
        val plains = sendLock.withLock {
            if (!harqOn) return@withLock emptyList<ByteArray>()
            val e = enc ?: return@withLock emptyList<ByteArray>()
            val spare = if (egressPPM >= HARQ_SPARE_PPM) 1 else 0
            val out = ArrayList<ByteArray>()
            for (ent in entries) {
                if (ent.tryNum < (answered[ent.gen] ?: 0)) continue
                val k = e.keptSourceCount(ent.gen) ?: continue
                var n = k - ent.have + spare
                if (ent.tryNum > 0) n += 1
                if (n < 1) n = 1
                val budget = harqTokens.toInt()
                if (n > budget) n = budget
                if (n <= 0) break
                val res = e.moreRepairs(ent.gen, n)
                if (res.metas.isEmpty()) continue
                answered[ent.gen] = ent.tryNum + 1
                harqTokens -= res.metas.size.toDouble()
                nAnswered += res.metas.size.toLong()
                for (i in res.metas.indices) {
                    val m = res.metas[i]
                    out.add(buildRepairPlain(RepairItem(m.gen, m.k, m.e, m.seed, res.coded[i], m.r), ps))
                }
            }
            if (answered.size > HARQ_KEEP_GENS) {
                val it = answered.keys.iterator()
                while (it.hasNext()) {
                    if (e.keptSourceCount(it.next()) == null) it.remove()
                }
            }
            out
        }
        return plains.map { seal(it) }
    }

    fun nackScan(): List<ByteArray> {
        if (usesAlong) {
            val now = System.nanoTime()
            val slowestNanos = (slowestRTTSeconds() * 1e9).toLong()
            val entries = decodeLock.withLock {
                val a = along ?: return@withLock emptyList<NackEntry>()
                a.came.giveUp(now - ALONG_KEEP_NANOS)
                if (a.lastAskNanos != 0L && (now - a.lastAskNanos) < ALONG_ASKS_NANOS) {
                    return@withLock emptyList<NackEntry>()
                }
                if (a.roundStartNanos != 0L && (now - a.roundStartNanos) > slowestNanos + 2L * ALONG_ASKS_NANOS) {
                    a.askedTo = 0L
                    a.roundStartNanos = 0L
                }
                val waitNanos = maxOf(ALONG_ASKS_NANOS, a.lateMaxNanos)
                val missing = a.came.missing()
                val newLots = ArrayList<NackEntry>()
                val capSyms = maxOf(ALONG_LOT, a.symsSinceAsk)
                var totalMissing = 0
                var i = 0
                while (i < missing.size && totalMissing < capSyms) {
                    val m = missing[i]
                    if (m.n <= a.askedTo || (now - m.sinceNanos) < waitNanos) {
                        i += 1
                        continue
                    }
                    val firstN = m.n
                    var lastN = firstN
                    var count = 1
                    i += 1
                    while (i < missing.size && count < ALONG_LOT && totalMissing + count < capSyms) {
                        val nextM = missing[i]
                        if ((now - nextM.sinceNanos) < waitNanos || (nextM.n - firstN + 1L) > ALONG_LONG.toLong()) {
                            break
                        }
                        lastN = nextM.n
                        count += 1
                        i += 1
                    }
                    a.lotSeq = ((a.lotSeq + 1) and 0xFFFF).let { if (it == 0) 1 else it }
                    val gen = ((a.lotSeq.toLong() and 0xFFFFL) shl 16) or (lastN and 0xFFFFL)
                    val span = (lastN - firstN + 1L).toInt().coerceIn(1, ALONG_LONG)
                    newLots.add(NackEntry(gen = gen, have = span, tryNum = count))
                    a.askedTo = lastN
                    if (a.roundStartNanos == 0L) a.roundStartNanos = now
                    totalMissing += count
                }
                val sendList = ArrayList<NackEntry>(a.prevLots.size + newLots.size)
                sendList.addAll(a.prevLots)
                sendList.addAll(newLots)
                a.prevLots = newLots
                if (sendList.isNotEmpty()) {
                    a.lastAskNanos = now
                    a.symsSinceAsk = 0
                }
                sendList
            }
            if (entries.isEmpty()) return emptyList()
            counterLock.withLock { nNacks += entries.size.toLong() }
            val ps = paramsSnap()
            val out = ArrayList<ByteArray>()
            var idx = 0
            while (idx < entries.size) {
                val end = minOf(idx + NACK_PER_FRAME, entries.size)
                sealNack(entries.subList(idx, end), ps)?.let { out.add(it) }
                idx = end
            }
            return out
        }
        val (hOn, settleSec, tries) = sendLock.withLock { Triple(harqOn, harq.settleMs / 1000.0, harq.tries) }
        val pHarq = counterLock.withLock { peerHARQ }
        if (!hOn || !pHarq) return emptyList()

        val now = System.nanoTime()
        val waitSec = maxOf(HARQ_MIN_WAIT_SEC, 2.0 * slowestRTTSeconds())

        val entries = decodeLock.withLock {
            val d = dec ?: return@withLock emptyList<NackEntry>()
            d.expire()
            val short = d.shortfalls(NACK_SCAN_MAX)
            val (newest, _) = d.newestGen()
            val live = HashSet<Long>(short.size)
            val list = ArrayList<NackEntry>()

            for (s in short) {
                live.add(s.gen)
                if (((newest - s.gen) and 0xFFFF_FFFFL) < 2L && (s.unseen || s.idleSec < settleSec)) {
                    continue
                }
                val st = nacks.getOrPut(s.gen) { NackState() }
                if (st.sent == 1 && (now - st.lastNanos) < HARQ_COPY_GAP_NANOS) {
                    continue
                } else if (st.sent >= 2 && (now - st.lastNanos) * 1e-9 < waitSec) {
                    continue
                } else if (st.sent >= 2) {
                    st.tryNum += 1
                    st.sent = 0
                }
                if (st.tryNum >= tries) continue
                list.add(NackEntry(s.gen, s.have.coerceIn(0, 0xFFFF), st.tryNum))
                st.sent += 1
                st.lastNanos = now
            }
            val it = nacks.keys.iterator()
            while (it.hasNext()) {
                if (!live.contains(it.next())) it.remove()
            }
            list
        }

        if (entries.isEmpty()) return emptyList()
        counterLock.withLock { nNacks += entries.size.toLong() }

        val ps = paramsSnap()
        val out = ArrayList<ByteArray>()
        var idx = 0
        while (idx < entries.size) {
            val end = minOf(idx + NACK_PER_FRAME, entries.size)
            sealNack(entries.subList(idx, end), ps)?.let { out.add(it) }
            idx = end
        }
        return out
    }

    data class DecodedPacket(val events: List<LinkEvent>, val path: Int, val newest: Boolean)

    fun decode(wire: ByteArray): List<LinkEvent> = decodeOn(wire).events

    fun decodeOn(wire: ByteArray): DecodedPacket = decodeLock.withLock {
        val opened = session.openPacket(wire)
        val split = FrameCodec.splitFieldsInPlace(opened.plaintext)
        var parsed = try {
            FrameCodec.parse(split.body)
        } catch (_: UnknownFrameTypeException) {
            // v313.33: unknown frame type from a newer release -> ignore body, still read trailing fields!
            ParsedFrame(FrameType.NONE)
        } catch (_: FrameException) {
            null
        }
        if (parsed != null) {
            if (!expandShortLocked(parsed)) {
                parsed = null
            } else if (parsed.type == FrameType.STREAM) {
                heardTokens.add(parsed.token)
            }
        }
        val path = opened.header.path
        if (pq != null) {
            val isKEM = parsed != null && parsed.type == FrameType.KEM
            if (isKEM != !opened.header.upgraded) {
                throw LinkFirstKeysException()
            }
            if (isKEM) {
                val reply = pqHandle(parsed!!)
                return DecodedPacket(
                    if (reply.isNotEmpty()) listOf(LinkEvent.Reply(reply)) else emptyList(),
                    path = path,
                    newest = false
                )
            }
            pq.confirm()
        }
        var newest = false
        val now = System.nanoTime()

        if (wire.size >= session.headerSize) {
            val ctr = opened.ctr
            val pktNum = TsubasaPacketHeader.parse(ctr).number
            val isTraffic = when (parsed?.type) {
                FrameType.DATA,
                FrameType.FRAG,
                FrameType.FEC_DATA,
                FrameType.FEC_REPAIR,
                FrameType.SOURCE,
                FrameType.REPAIR,
                FrameType.STREAM -> true
                else -> false
            }
            val marksCoded = when (parsed?.type) {
                FrameType.SOURCE, FrameType.REPAIR -> true
                FrameType.PROBE -> session.hasCapability(TsubasaCrypto.CAP_PROBED)
                else -> false
            }
            if (parsed?.type == FrameType.STREAM) {
                // Auto-enable reports on first TypeStream arrival (`link/link.go:1741-1746`)
                ctl.everyNanos.compareAndSet(0L, REPORT_EVERY_NANOS)
            }
            val multi = pathSet.isWatched
            val wallNowMs = System.currentTimeMillis()
            recvLock.withLock {
                val rp = recvPaths[path]
                val isFirst = rp.pkts == 0L
                val prevHighNum = if (isFirst) 0L else TsubasaPacketHeader.parse(rp.high).number
                rp.noteCame(pktNum, prevHighNum, isFirst)
                if (marksCoded) rp.coded = true
                rp.lastRecvWallMs = wallNowMs
                var ahead = 0L
                if (isFirst || java.lang.Long.compareUnsigned(ctr, rp.high) > 0) {
                    ahead = if (!isFirst) {
                        maxOf(0L, pktNum - prevHighNum)
                    } else {
                        1L
                    }
                    rp.high = ctr
                    rp.highAtNanos = now
                    newest = true
                }
                rp.pkts += 1L
                rp.bytes += wire.size.toLong()
                val every = ctl.reportsEveryNanos
                val sinceLastReport = if (rp.toldAtNanos == 0L) Long.MAX_VALUE else (now - rp.toldAtNanos)
                val cameSinceReport = rp.bytes - rp.toldBytes
                // TypeNone NEVER sets owed on periodic interval (prevents idle ping-pong!).
                // PROTOCOL.md §5.3: defer <250ms periodic report until >=3200 wire bytes or >=250ms.
                if (split.want || (parsed != null && parsed.type != FrameType.NONE &&
                        worthTelling(sinceLastReport, every, cameSinceReport))
                ) {
                    ctl.markOwed(1 shl path)
                }
                rp.inTally.add(TsubasaPacketHeader.parse(rp.high).number, rp.pkts, now)
                if (multi) {
                    if (isTraffic) rp.dataAtNanos = now
                    if (rp.dataAtNanos != 0L && (now - rp.dataAtNanos) < BUSY_FOR_NANOS) {
                        useGot += 1L
                        useOf += ahead
                    }
                }
            }
            if (pathSet.pathHeard(path)) {
                wantReports(REPORT_EVERY_NANOS)
            }
            if (isTraffic && multi) {
                pathSet.noteDataActivity(now)
            }
        }

        val frame = parsed ?: throw FrameException("frame: unknown or truncated")
        val evs = ArrayList<LinkEvent>(routeLocked(frame, path))
        if (split.fields.isNotEmpty() || split.want) {
            val toldRes = ctl.told(
                fields = split.fields,
                path = path,
                nowNanos = System.nanoTime(),
                wake = frame.type != FrameType.STREAM,
                onReport = { ack, ts, wake -> reported(ack, ts, wake) },
                onDeclared = { tag, body -> handleDeclared(tag, body) }
            )
            evs.addAll(toldRes.events)
            if (split.want || toldRes.fresh || (toldRes.repeat && frame.type == FrameType.NONE)) {
                evs.add(LinkEvent.Answer(path))
            }
        }
        DecodedPacket(evs, path, newest)
    }

    private fun nearU32(at: Long, last: Long, bits: Int): Long {
        val shift = 32 - bits
        val diff = (((last - at).toInt()) shl shift) shr shift
        return (at + diff.toLong()) and 0xFFFF_FFFFL
    }

    private fun expandShortLocked(f: ParsedFrame): Boolean {
        if (!f.short) return true
        return when (f.type) {
            FrameType.STREAM -> {
                val tok = saidTokens.ending(f.token.toInt()) ?: return false
                f.token = tok
                true
            }
            FrameType.DATA -> {
                f.seq = nearU32(peerSentSeq.get() and 0xFFFF_FFFFL, f.seq, 24)
                true
            }
            FrameType.FEC_DATA, FrameType.FEC_REPAIR -> {
                val d = dec
                if (d != null) {
                    val newest = d.newestGen().first
                    f.fecGen = nearU32(newest, f.fecGen, 16)
                    if (f.type == FrameType.FEC_REPAIR) {
                        f.fecSeed = FECEncoder.repairSeed(f.fecGen, f.fecIdx)
                    }
                }
                true
            }
            else -> true
        }
    }

    private fun cameSeq(seq: Long) {
        while (true) {
            val cur = peerSentSeq.get()
            val delta = ((seq + 1L) - cur).toInt().toLong()
            if (delta <= 0L) return
            if (peerSentSeq.compareAndSet(cur, cur + delta)) return
        }
    }

    private fun handleDeclared(tag: Int, v: ByteArray): List<LinkEvent> = when (tag) {
        FrameCodec.FIELD_FEC -> {
            if (v.size < 5) emptyList()
            else {
                val red = FrameCodec.readBE16(v, 0)
                val lossQ16 = FrameCodec.readBE16(v, 2)
                val flags = v[4].toInt() and 0xFF
                counterLock.withLock { peerHARQ = (flags and FrameCodec.FEC_CFG_HARQ) != 0 }
                rest = (flags and FrameCodec.FEC_CFG_REST) != 0
                wide = (flags and (FrameCodec.FEC_CFG_REST or FrameCodec.FEC_CFG_WIDE)) != 0
                if ((flags and FrameCodec.FEC_CFG_KEEP) != 0) {
                    sendLock.withLock {
                        if (redundancy < red) redundancy = minOf(red, maxGen)
                    }
                    emptyList()
                } else {
                    listOf(LinkEvent.FecCfg(red, lossQ16ToPPM(lossQ16)))
                }
            }
        }
        FrameCodec.FIELD_SHAPE -> {
            if (v.size < 6) emptyList()
            else listOf(
                LinkEvent.ShapeCfg(
                    win = DropWindow(FrameCodec.readBE16(v, 0), FrameCodec.readBE16(v, 2)),
                    maxWire = FrameCodec.readBE16(v, 4)
                )
            )
        }
        FrameCodec.FIELD_CARRY -> {
            if (v.isEmpty()) emptyList()
            else {
                val b = v[0].toInt() and 0xFF
                listOf(
                    LinkEvent.Carry(
                        carry = b and (FrameCodec.CARRY_ALONE or FrameCodec.CARRY_FEW).inv(),
                        alone = (b and FrameCodec.CARRY_ALONE) != 0,
                        few = (b and FrameCodec.CARRY_FEW) != 0
                    )
                )
            }
        }
        FrameCodec.FIELD_PORTS -> {
            val n = minOf(v.size / 2, FrameCodec.MAX_PORTS)
            val ports = IntArray(n) { i -> FrameCodec.readBE16(v, 2 * i) }
            listOf(LinkEvent.Ports(ports))
        }
        FrameCodec.FIELD_ADDRS4, FrameCodec.FIELD_ADDRS6 -> {
            val isSix = tag == FrameCodec.FIELD_ADDRS6
            val size = if (isSix) 16 else 4
            val addrs = ArrayList<String>()
            var off = 0
            while (off + size + 1 <= v.size) {
                val raw = v.copyOfRange(off, off + size)
                val bits = v[off + size].toInt() and 0xFF
                try {
                    val host = InetAddress.getByAddress(raw).hostAddress
                    if (host != null) addrs.add("$host/$bits")
                } catch (_: Exception) {}
                off += size + 1
            }
            listOf(LinkEvent.Addrs(addrs, isSix))
        }
        FrameCodec.FIELD_PLACE -> listOf(LinkEvent.Place(v.copyOf()))
        FrameCodec.FIELD_HAVE -> {
            if (v.size < 12) emptyList()
            else {
                val digest = v.copyOfRange(0, 8)
                val half = FrameCodec.readBE32(v, 8)
                onHaveCallback?.invoke(digest, half)
                listOf(LinkEvent.Have(digest, half))
            }
        }
        FrameCodec.FIELD_FROM -> {
            if (v.size < 1) emptyList()
            else {
                val addrLen = v[0].toInt() and 0xFF
                if ((addrLen != 4 && addrLen != 16) || v.size < 1 + addrLen + 2) emptyList()
                else {
                    val ip = v.copyOfRange(1, 1 + addrLen)
                    val port = FrameCodec.readBE16(v, 1 + addrLen)
                    onFromCallback?.invoke(ip, port)
                    listOf(LinkEvent.From(ip, port))
                }
            }
        }
        FrameCodec.FIELD_CREDIT -> onFieldCredit(v)
        FrameCodec.FIELD_LINE -> {
            val r = LinkFields.parseLine(v)
            if (r == null) emptyList() else {
                lineResume = r
                listOf(LinkEvent.Line(r))
            }
        }
        FrameCodec.FIELD_KNOCKED -> listOf(LinkEvent.Knocked(LinkFields.parseKnocks(v)))
        // FieldKnock is a server-side request; we do not announce CAP_KNOCK, ignore if sent.
        FrameCodec.FIELD_KNOCK -> emptyList()
        else -> emptyList()
    }

    private fun reported(a: AckPayload, nowNanos: Long, wake: Boolean) {
        if (a.path !in 0 until TsubasaCrypto.MAX_PATHS) return
        if (!timed.get()) {
            pathSet.clearAskedOnUntimedReport(a.path)
            return
        }
        val est = estimators[a.path]
        if (pathSet.wasDead(a.path, nowNanos)) {
            est.skipOutage()
        }
        val by = PathSet.answerTimeNanos(est.view())
        val sampled = est.rttSamples()
        val num = TsubasaPacketHeader.parse(a.ctr).number
        creditLock.withLock {
            if (num >= flowSentFrom[a.path]) {
                flowHeard[a.path] = true
            }
        }
        val sample = est.onAck(
            PathEstimator.AckReport(a.ctr, num, a.packets, a.bytes, a.recvAtMicros, a.holdMicros),
            nowNanos
        )
        if (sample.rttNanos > 0L) {
            pathSet.noteArrivedAt(nowNanos - sample.rttNanos - a.holdMicros * 1_000L)
        }
        if (a.hasCame) {
            if (usesAlong) {
                fates.onReport(a.path, num, a.came0, a.came1, sample.queueNanos, nowNanos)
            }
            if (session.hasCapability(TsubasaCrypto.CAP_PROBED)) {
                val (lossRate, lossOk) = est.loss()
                val effLoss = if (lossOk) lossRate else est.view().ownLoss
                val (newCeil, followUps) = reachLock.withLock {
                    reachProber.answer(a.path, num, a.came0, a.came1, nowNanos, loss = effLoss)
                }
                if (newCeil > 0) {
                    est.longest(newCeil)
                    fits(newCeil)
                }
                if (followUps.isNotEmpty()) {
                    reachLock.withLock { pendingProbes.addAll(followUps) }
                }
            }
        }
        if (sample.suspect > 0 || sample.drops > 0) {
            val ps = paramsSnap()
            val triggered = reachLock.withLock {
                reachProber.trigger(
                    path = a.path,
                    suspect = sample.suspect,
                    drops = sample.drops,
                    baseMaxWire = ps.baseMaxWire,
                    obfsOverhead = ps.obfsOverhead,
                    capProbed = session.hasCapability(TsubasaCrypto.CAP_PROBED),
                    nowNanos = nowNanos
                )
            }
            if (triggered.isNotEmpty()) {
                reachLock.withLock { pendingProbes.addAll(triggered) }
            } else if (!session.hasCapability(TsubasaCrypto.CAP_PROBED) && sample.drops > 0) {
                val c = reachProber.ceiling(a.path)
                if (c > 0) {
                    est.longest(c)
                    fits(c)
                }
            }
        }
        if (sample.vanished > 0) {
            vanishedLen.set(sample.vanished)
        }
        if (pathSet.lossless && est.rttSamples() > sampled) {
            pathSet.noteLosslessAnswer(a.path, sampled > 0L && est.lastRTTNanos() > by)
        }
        pathSet.pathAcked(a.path, estimators, nowNanos)
        if (wake && onReportCallbacks.isNotEmpty()) {
            for (cb in onReportCallbacks) cb()
        }
    }

    private fun asked(path: Int, nowNanos: Long) {
        val (need, waitNanos) = questionTerms(path)
        val (outWay, backWay) = ways(path)
        outWay.n += PathSet.HELLO_SAMPLES
        backWay.n += PathSet.HELLO_SAMPLES
        val doubt = if (pathSet.lossless) need else PathSet.questions(outWay, backWay, PathSet.DOUBT_CHANCE)
        pathSet.recordAsked(path, need, doubt, waitNanos, nowNanos)
    }

    private fun ways(i: Int): Pair<PathSet.Way, PathSet.Way> {
        val open = BooleanArray(TsubasaCrypto.MAX_PATHS)
        pathSet.lock.withLock {
            for (j in open.indices) open[j] = pathSet.send[j].open
        }
        val outWay = PathSet.Way()
        for (j in estimators.indices) {
            val (loss, _) = estimators[j].loss()
            val n = estimators[j].lossSamples()
            outWay.add(j == i, open[j], loss * n, n)
        }
        val backWay = PathSet.Way()
        recvLock.withLock {
            for (j in recvPaths.indices) {
                val res = recvPaths[j].inTally.loss()
                backWay.add(j == i, open[j], res.loss * res.n, res.n)
            }
        }
        if (!timed.get()) {
            return backWay to backWay
        }
        return outWay to backWay
    }

    internal fun questionTerms(i: Int): Pair<Int, Long> {
        val (outWay, backWay) = ways(i)
        var need = when {
            pathSet.lossless -> {
                val (late, answers) = pathSet.lock.withLock {
                    pathSet.send[i].late to pathSet.send[i].answers
                }
                PathSet.lateToDeath(late, answers)
            }
            else -> PathSet.questionsToDeath(outWay, backWay)
        }
        // CapWaits / post-sleep fast reconnect (`link/paths.go:1015-1028`):
        // uses wall-clock silence (> 1m) because monotonic clocks pause during OS sleep!
        val lastWallMs = recvLock.withLock { recvPaths[i].lastRecvWallMs }
        if (lastWallMs > 0L && (System.currentTimeMillis() - lastWallMs) > PathSet.LONG_SILENCE_MS) {
            need = minOf(need, 2)
        }
        val v = estimators[i].view()
        val waitNanos = if (v.srttNanos > 0L) {
            PathSet.answerTimeNanos(v)
        } else {
            maxOf(ctl.retellNanos(1, hsRttNanos.get()), 20_000_000L)
        }
        return need to waitNanos
    }

    internal fun setLastRecvWallMsForTest(path: Int, wallMs: Long) {
        recvLock.withLock {
            if (path in recvPaths.indices) recvPaths[path].lastRecvWallMs = wallMs
        }
    }

    internal fun questionTermsForTest(path: Int): Pair<Int, Long> = questionTerms(path)

    private fun routeLocked(f: ParsedFrame, path: Int): List<LinkEvent> = when (f.type) {
        FrameType.NONE -> emptyList()
        FrameType.DATA, FrameType.FRAG -> {
            val evs = routeDataLocked(f)
            tally(evs, false)
            evs
        }
        FrameType.PROBE_REQ -> listOf(LinkEvent.ProbeReq(f.gen, f.specs))
        FrameType.PROBE -> listOf(LinkEvent.Probe(f.gen, f.probeSize))
        FrameType.NACK -> listOf(LinkEvent.Nack(f.nacks))
        FrameType.KEEPALIVE -> {
            if (f.keep == FrameCodec.KEEP_OVER) {
                goneFlag.set(true)
                anewFlag.set(f.anew)
                listOf(LinkEvent.Keepalive(token = 0L, over = true, anew = f.anew))
            } else {
                listOf(LinkEvent.Keepalive(token = if (f.keep == FrameCodec.KEEP_MOVED) f.token else 0L))
            }
        }
        FrameType.MAP -> {
            onMapCallback?.invoke(f.mapMessages)
            listOf(LinkEvent.MapData(f.mapMessages))
        }
        FrameType.VIA -> {
            onViaCallback?.invoke(f.viaNode, f.viaHow, f.data)
            listOf(LinkEvent.Via(f.viaNode, f.viaHow, f.data))
        }
        FrameType.SOURCE -> {
            val a = along ?: AlongState().also { along = it }
            counterLock.withLock { symbolsIn += 1L }
            a.symsSinceAsk += 1
            val now = System.nanoTime()
            val res = a.came.source(f.sourceNum, f.data, now)
            if (res.lateNanos > a.lateMaxNanos) {
                a.lateMaxNanos = minOf(res.lateNanos, ALONG_SURE_NANOS)
            }
            val out = ArrayList<LinkEvent>()
            if (res.first) {
                val evs = routeInnerLocked(f.data)
                tally(evs, false)
                out.addAll(evs)
            }
            for (rec in res.recovered) {
                val evs = routeInnerLocked(rec)
                tally(evs, true)
                out.addAll(evs)
            }
            out
        }
        FrameType.REPAIR -> {
            val a = along ?: AlongState().also { along = it }
            counterLock.withLock { symbolsIn += 1L }
            a.symsSinceAsk += 1
            val out = ArrayList<LinkEvent>()
            for (rec in a.came.repair(f.repairLast, f.repairHow, f.data, System.nanoTime())) {
                val evs = routeInnerLocked(rec)
                tally(evs, true)
                out.addAll(evs)
            }
            out
        }
        FrameType.FEC_DATA -> {
            val d = dec
            if (d == null) {
                val evs = routeInnerLocked(f.data)
                tally(evs, false)
                evs
            } else if (f.fecIdx >= FECConstants.MAX_GEN_K) {
                emptyList()
            } else {
                counterLock.withLock { symbolsIn += 1L }
                val out = ArrayList<LinkEvent>()
                for (r in d.addSource(f.fecGen, f.fecIdx, f.data)) {
                    val evs = routeInnerLocked(r.payload)
                    tally(evs, r.reconstructed)
                    out.addAll(evs)
                }
                out
            }
        }
        FrameType.FEC_REPAIR -> {
            val d = dec
            if (d == null || f.fecK > FECConstants.MAX_GEN_K) {
                emptyList()
            } else {
                counterLock.withLock { symbolsIn += 1L }
                val meta = RepairMeta(f.fecGen, f.fecK, f.fecE, f.fecSeed)
                val out = ArrayList<LinkEvent>()
                for (r in d.addRepair(meta, f.data)) {
                    val evs = routeInnerLocked(r.payload)
                    tally(evs, r.reconstructed)
                    out.addAll(evs)
                }
                out
            }
        }
        FrameType.STREAM -> listOf(LinkEvent.Stream(f.token, f.data, path))
        FrameType.KEM -> emptyList()
        FrameType.STREAM_SHORT, FrameType.DATA_SHORT, FrameType.FEC_DATA_SHORT, FrameType.FEC_REPAIR_SHORT -> emptyList()
    }

    private fun routeDataLocked(f: ParsedFrame): List<LinkEvent> {
        cameSeq(f.seq)
        return when (f.type) {
            FrameType.DATA -> listOf(LinkEvent.Data(f.data, f.seq, true))
            FrameType.FRAG -> {
                val msg = reassembler.push(f)
                if (msg != null) listOf(LinkEvent.Data(msg, f.seq, true)) else emptyList()
            }
            else -> emptyList()
        }
    }

    private fun routeInnerLocked(inner: ByteArray): List<LinkEvent> {
        val f = try {
            FrameCodec.parse(inner)
        } catch (_: Exception) {
            return emptyList()
        }
        if (!expandShortLocked(f)) return emptyList()
        return routeDataLocked(f)
    }

    private fun tally(evs: List<LinkEvent>, reconstructed: Boolean) {
        var count = 0L
        for (ev in evs) {
            if (ev is LinkEvent.Data) count += 1L
        }
        if (count > 0L || reconstructed) {
            counterLock.withLock {
                if (reconstructed) nRebuilt += 1L
                nDelivered += count
                if (reconstructed) nRecovered += count
            }
        }
    }

    private fun closeGenLocked(e: FECEncoder): List<RepairItem> {
        val k = e.pending
        val res = e.seal(redundancy)
        if (harqOn) {
            harqTokens = minOf(HARQ_BURST, harqTokens + harq.share * k.toDouble())
        }
        if (res.metas.isEmpty()) return emptyList()
        nGensSealed += 1L
        nSourcesSealed += k.toLong()
        nRepairsMade += res.metas.size.toLong()
        return res.metas.indices.map { i ->
            val m = res.metas[i]
            RepairItem(m.gen, m.k, m.e, m.seed, res.coded[i], m.r)
        }
    }

    private fun buildRepairPlain(item: RepairItem, ps: ParamsSnapshot): ByteArray {
        val rp = SizingParams(
            overhead = session.overhead + ps.obfsOverhead,
            dataHdr = FrameCodec.FEC_REPAIR_HDR,
            fragHdr = FrameCodec.FEC_REPAIR_HDR,
            maxWire = ps.baseMaxWire,
            win = ps.params.win,
            policy = SizingPolicy.PAD_UP
        )
        val shortHdr = if (shortFrames && item.r <= 0xFF && item.k <= 256) FrameCodec.FEC_REPAIR_SHORT_HDR else FrameCodec.FEC_REPAIR_HDR
        try {
            val (plan, useShort) = planned(rp, shortHdr, item.e)
            if (useShort) {
                return FrameCodec.buildFecRepairShort(item.gen, item.k, item.r, item.coded)
            }
            val padTo = if (plan.size == 1) plan[0].padTo else FrameCodec.FEC_REPAIR_HDR + item.e
            return FrameCodec.buildFecRepair(item.gen, item.k, item.e, item.seed, item.coded, padTo)
        } catch (_: Exception) {
            return FrameCodec.buildFecRepair(item.gen, item.k, item.e, item.seed, item.coded, FrameCodec.FEC_REPAIR_HDR + item.e)
        }
    }

    private fun sealNack(entries: List<NackEntry>, ps: ParamsSnapshot): ByteArray? {
        val payload = FrameCodec.NACK_ENTRY_LEN * entries.size
        val rp = SizingParams(
            overhead = session.overhead + ps.obfsOverhead,
            dataHdr = FrameCodec.NACK_HDR,
            fragHdr = FrameCodec.NACK_HDR,
            maxWire = ps.baseMaxWire,
            win = ps.params.win,
            policy = SizingPolicy.PAD_UP
        )
        var padTo = FrameCodec.NACK_HDR + payload
        try {
            val plan = rp.plan(payload)
            if (plan.size == 1) padTo = plan[0].padTo
        } catch (_: Exception) {
        }
        val pl = try {
            FrameCodec.buildNack(entries, padTo)
        } catch (_: Exception) {
            return null
        }
        return seal(pl)
    }
}
