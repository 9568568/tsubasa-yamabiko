// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.link

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.stream.CCResume
import com.theslugger.tsubasa.stream.CCView
import com.theslugger.tsubasa.stream.StreamBBR
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.abs
import kotlin.math.exp

/**
 * Per-path unified RTT, receiver-clock delivery rate, one-way queue, passive length-drop detector,
 * loss, and BBR + Careful Resume estimator matching `tsubasa/internal/cc/{cc,view,lengths}.go` (v312.25).
 *
 * Mobile RAM bound: send ring starts lazily at [SEND_RING] (4096) and doubles via [lengthen]
 * up to [MAX_SEND_RING] (16384) slots.
 */
class PathEstimator(
    epochNanosInit: Long? = null,
    private val minLossPackets: Double = MIN_LOSS_PACKETS
) {
    enum class SendKind { OFFERED, UNSAID, FILLER }

    companion object {
        const val MARKS = 16
        const val SEND_LEAST = 64
        const val SEND_RING = 4096
        const val MAX_SEND_RING = 16384
        const val TAG_SHARE = 8
        const val MIN_LOSS_PACKETS = 50.0
        const val REST_AFTER_NANOS = 5_000_000_000L // 5s idle before freeing send ring (`cc.go:405`)
        const val BESIDE_OFTEN = 15.0 // pkt/s threshold for unpaced call/game beside download
        private const val LOSS_TAU_SECONDS = 15.0
        private const val OWD_WINDOW_NANOS = 10_000_000_000L
        private const val MAX_HOLD_MICROS = 0xFFFF_FFFFL
    }

    /**
     * Tracks unpaced UDP datagram flows (`SendKind.UNSAID`) running beside downloads (`cc/beside.go`):
     * prevents low-rate voice/game flows from shrinking a concurrent page's initial CWND, and caps
     * BBR startup gain to `2.0` (`BESIDE_GAIN`) once `>= 15 pkt/s`, exiting startup immediately on
     * 4 consecutive queue-growth reports (`> minRTT/50 + 2ms`).
     */
    internal class BesideTracker {
        private var emaRate: Double = 0.0
        private var lastNanos: Long = 0L
        private var queueGrowReports: Int = 0

        fun onUnsaid(nowNanos: Long) {
            if (lastNanos != 0L && nowNanos > lastNanos) {
                val dt = (nowNanos - lastNanos) * 1e-9
                val decay = exp(-dt / 1.0)
                emaRate = emaRate * decay + 1.0
            } else {
                emaRate += 1.0
            }
            lastNanos = nowNanos
        }

        fun lately(nowNanos: Long): Double {
            if (lastNanos == 0L) return 0.0
            val dt = maxOf(0.0, (nowNanos - lastNanos) * 1e-9)
            return emaRate * exp(-dt / 1.0)
        }

        fun onQueue(queueNanos: Long, minRttNanos: Long) {
            val thresh = (minRttNanos / 50L) + 2_000_000L
            if (queueNanos > thresh) {
                queueGrowReports = minOf(queueGrowReports + 1, 8)
            } else {
                queueGrowReports = 0
            }
        }

        fun full(): Boolean = queueGrowReports >= 4

        fun reset() {
            emaRate = 0.0
            lastNanos = 0L
            queueGrowReports = 0
        }
    }

    data class AckReport(
        val ctr: Long,
        val number: Long,
        val packets: Long,
        val bytes: Long,
        val recvAtMicros: Long,
        val holdMicros: Long
    )

    data class Sample(
        val rttNanos: Long = 0L,
        val queueNanos: Long = 0L,
        val vanished: Int = 0,
        val suspect: Int = 0,
        val drops: Int = 0
    ) {
        val rttSeconds: Double get() = rttNanos * 1e-9
        val queueSeconds: Double get() = queueNanos * 1e-9
    }

    private class WindowedMin(var windowNanos: Long) {
        var cur: Long = 0L
        var prev: Long = 0L
        var curAtNanos: Long = 0L
        var haveCur: Boolean = false
        var havePrev: Boolean = false

        fun add(v: Long, nowNanos: Long): Long {
            if (!haveCur) {
                cur = v
                curAtNanos = nowNanos
                haveCur = true
            } else if (nowNanos - curAtNanos > windowNanos) {
                prev = cur
                havePrev = true
                cur = v
                curAtNanos = nowNanos
            } else if (v < cur) {
                cur = v
            }
            return if (havePrev && prev < cur) prev else cur
        }

        fun min(): Long? {
            if (!haveCur) return null
            return if (havePrev && prev < cur) prev else cur
        }

        fun reset() {
            cur = 0L
            prev = 0L
            curAtNanos = 0L
            haveCur = false
            havePrev = false
        }
    }

    private class SentTag {
        var n: Int = 0
        var delivered: Long = 0L
        var recvAtNanos: Long = 0L
        var sentAtNanos: Long = 0L
        var clocked: Boolean = false
        var limited: Boolean = false
        var pushed: Boolean = false
        var phase: Int = 0
        var cycle: Int = 0

        fun copyFrom(o: SentTag) {
            n = o.n
            delivered = o.delivered
            recvAtNanos = o.recvAtNanos
            sentAtNanos = o.sentAtNanos
            clocked = o.clocked
            limited = o.limited
            pushed = o.pushed
            phase = o.phase
            cycle = o.cycle
        }
    }

    private class SendInfo {
        var ctr: Long = 0L
        var atNanos: Long = 0L
        var sum: Long = 0L
        var tag: Int = 0
        var bytes: Int = 0
        var set: Boolean = false
        var told: Boolean = false
    }

    private class MarkBucket {
        var sent: Double = 0.0
        var recv: Double = 0.0
    }

    private class KindRun(val phase: Int, val cycle: Int, var bytes: Double)

    private val changesCounter = AtomicLong(0L)
    private val lock = ReentrantLock()
    private var sent: Array<SendInfo>? = null
    private var tags: Array<SentTag>? = null
    private val curTag = SentTag()
    private var retag: Boolean = false

    private var lastRTTNanos: Long = 0L
    private var rttSamplesCount: Long = 0L
    private var srttNanos: Long = 0L
    private var rttvarNanos: Long = 0L
    private var seeded: Boolean = false

    private var sumBytes: Long = 0L
    private var ackSumBytes: Long = 0L
    private var lastSentAtNanos: Long = 0L
    private var limitedUntil: Long = 0L
    private var toldFlag: Boolean = false
    private var fatedCount: Long = 0L
    private var lostCount: Long = 0L
    private var lateCount: Long = 0L
    private var lengths: LengthsDetector? = null
    private var longestCap: Int = 0
    private val beside = BesideTracker()
    private var lastWallSentNanos: Long = 0L
    private var wentAtNanos: Long = 0L
    private var vanishedLen: Int = 0
    private var suspectLen: Int = 0
    private var dropsLen: Int = 0

    internal var rate: StreamBBR = StreamBBR(1200)
        private set
    private var heldAtNanos: Long = 0L
    private var hasHeldAt: Boolean = false

    private var epochNanos: Long = epochNanosInit ?: 0L
    private var hasEpoch: Boolean = epochNanosInit != null

    private val owd = WindowedMin(OWD_WINDOW_NANOS)
    private val near = WindowedMin(1_000_000_000L)
    private val far = WindowedMin(1_000_000_000L)
    private var queueNanos: Long = 0L
    private var outSmoothedNanos: Long = 0L
    private var outOK: Boolean = false

    private var lastAck: AckReport? = null
    private var heardNanos: Long = 0L
    private var oldestCtr: Long = 0L
    private var newestCtr: Long = 0L
    private var firstReport: Boolean = true

    // v313.90 per-flow packet credit (`CapCredit`, bit 28)
    private var lentFrom: Long = 0L
    private var lentTotal: Int = 0
    private var lastSentNum: Long = 0L
    private var hasSentNum: Boolean = false

    private var lossSent: Double = 0.0
    private var lossRecv: Double = 0.0
    private var lossCountedTotal: Double = 0.0
    private var lossAtNanos: Long = 0L
    private var hasLossAt: Boolean = false
    private var ownSent: Double = 0.0
    private var ownRecv: Double = 0.0
    private var ownFated: Double = 0.0
    private var ownLost: Double = 0.0
    private val sinceMarks = Array(MARKS) { MarkBucket() }

    fun changes(): Long = changesCounter.get()
    internal val hasRing: Boolean get() = lock.withLock { sent != null }
    internal val sendRingCapacity: Int get() = lock.withLock { sent?.size ?: 0 }

    fun sizes(mss: Int) = lock.withLock {
        changesCounter.incrementAndGet()
        if (mss > 0 && rate.mss != mss) {
            rate.mss = maxOf(256, mss)
            rate.initCwnd = StreamBBR.INIT_CWND_PACKETS * rate.mss
        }
    }

    fun onSend(ctr: Long, bytes: Int, nowNanos: Long = System.nanoTime(), filler: Boolean = false) =
        onSendKind(ctr, bytes, nowNanos, if (filler) SendKind.FILLER else SendKind.OFFERED)

    fun onSendKind(ctr: Long, bytes: Int, nowNanos: Long = System.nanoTime(), kind: SendKind = SendKind.OFFERED) {
        lock.withLock {
            changesCounter.incrementAndGet()
            onSendKindLocked(ctr, bytes, nowNanos, kind)
        }
    }

    /** Records an entire outgoing packet burst under a SINGLE lock acquisition. */
    fun onSendBatch(
        ctrs: LongArray,
        sizes: IntArray,
        fillers: BooleanArray,
        count: Int,
        nowNanos: Long = System.nanoTime(),
        kindWhenNonFiller: SendKind = SendKind.OFFERED
    ) {
        if (count <= 0) return
        lock.withLock {
            changesCounter.addAndGet(count.toLong())
            for (i in 0 until count) {
                val kind = if (i < fillers.size && fillers[i]) SendKind.FILLER else kindWhenNonFiller
                onSendKindLocked(ctrs[i], sizes[i], nowNanos, kind)
            }
        }
    }

    private fun onSendKindLocked(ctr: Long, bytes: Int, nowNanos: Long, kind: SendKind) {
        val filler = kind == SendKind.FILLER
        val unsaid = kind == SendKind.UNSAID
        lastWallSentNanos = nowNanos
        if (!hasEpoch) {
            epochNanos = nowNanos
            hasEpoch = true
        }
        var curSent = sent
        var curTags = tags
        if (curSent == null || curTags == null) {
            curSent = Array(SEND_LEAST) { SendInfo() }
            curTags = Array(maxOf(8, SEND_LEAST / TAG_SHARE)) { SentTag() }
            sent = curSent
            tags = curTags
        }
        if (unsaid) {
            beside.onUnsaid(nowNanos)
        }
        val at = nowNanos - epochNanos
        val r = rate
        val idle = sumBytes == ackSumBytes
        val still = r.stillUntilNanos != 0L && nowNanos < r.stillUntilNanos
        val unsaidLimited = unsaid && !beside.full()
        val limited = filler || unsaidLimited || limitedUntil > 0L || r.mode == StreamBBR.Mode.PROBE_RTT || still
        val besideOn = beside.lately(nowNanos) >= BESIDE_OFTEN
        r.setBeside(besideOn, beside.full())
        var phase = r.phase(true)
        var cycle = 0
        if (!filler) {
            phase = r.sendPhase(limited)
            cycle = r.cycleID(limited)
            if (limited && !idle && phase == 0 &&
                (at - wentAtNanos).toDouble() * r.pacingRate(srttNanos) < 2.0 * bytes.toDouble() * 1e9
            ) {
                phase = StreamBBR.PHASE_UNCOUNTED
            }
            wentAtNanos = at
        }
        if (still) {
            phase = StreamBBR.PHASE_UNCOUNTED
        }
        val pushed = still || (toldFlag && limitedUntil == 0L && !idle && r.sendPhase(false) > 1)
        if (retag || idle || curTag.n == 0 || curTag.limited != limited || curTag.pushed != pushed || curTag.phase != phase || curTag.cycle != cycle) {
            val nextN = curTag.n + 1
            val la = lastAck
            curTag.n = if (nextN == 0) 1 else nextN
            curTag.delivered = la?.bytes ?: 0L
            curTag.recvAtNanos = (la?.recvAtMicros ?: 0L) * 1000L
            curTag.sentAtNanos = lastSentAtNanos
            curTag.clocked = la != null
            curTag.limited = limited
            curTag.pushed = pushed
            curTag.phase = phase
            curTag.cycle = cycle
            if (idle) {
                curTag.sentAtNanos = at
                val minOwd = owd.min()
                if (minOwd != null) {
                    curTag.recvAtNanos = at + minOwd
                    curTag.clocked = true
                } else {
                    curTag.clocked = false
                }
            }
            retag = false
            curTags[curTag.n and (curTags.size - 1)].copyFrom(curTag)
        }
        if (phase == StreamBBR.CR_PHASE) {
            r.cr.sent += bytes.toDouble()
        }
        if (!filler) {
            sumBytes += bytes.toLong()
            if (idle) {
                oldestCtr = ctr
            }
        }
        if (java.lang.Long.compareUnsigned(ctr, newestCtr) > 0) {
            newestCtr = ctr
        }
        val num = ctr and TsubasaCrypto.NUMBER_MASK
        if (!hasSentNum || num > lastSentNum) {
            lastSentNum = num
            hasSentNum = true
        }
        var slot = curSent[(ctr and (curSent.size - 1).toLong()).toInt()]
        val maxRingForCwnd = maxOf(SEND_RING, minOf(MAX_SEND_RING, (2L * r.cwnd().toLong() / maxOf(256, r.mss)).toInt()))
        if (slot.set && !slot.told && slot.sum > ackSumBytes && curSent.size < maxRingForCwnd) {
            lengthenLocked(maxRingForCwnd)
            curSent = sent!!
            slot = curSent[(ctr and (curSent.size - 1).toLong()).toInt()]
        }
        slot.ctr = ctr
        slot.atNanos = at
        slot.sum = sumBytes
        slot.tag = curTag.n
        slot.bytes = minOf(bytes, 0xFFFF)
        slot.set = true
        slot.told = false
    }

    /** Caps packets longer than `n` from being counted against path loss (prevents MTU blackhole poisoning). */
    fun longest(n: Int) = lock.withLock {
        longestCap = maxOf(0, n)
    }

    /**
     * Sets a per-flow outgoing packet allowance of `n` packets starting at packet number `from`
     * (`CapCredit`, v313.90). Pass `n <= 0` for unlimited flows (`scarce = false`, zero hot-path cost).
     */
    fun lend(from: Long, n: Int) = lock.withLock {
        changesCounter.incrementAndGet()
        if (n <= 0) {
            lentFrom = 0L
            lentTotal = 0
        } else {
            lentFrom = maxOf(0L, from)
            lentTotal = n
        }
    }

    /** Frees `sent` & `tags` ring memory after `5s` idle (`cc/cc.go:Rest`). */
    fun rest(nowNanos: Long = System.nanoTime()): Boolean = lock.withLock {
        if (sent == null) return@withLock false
        if (sumBytes != ackSumBytes) return@withLock false
        if (lastWallSentNanos != 0L && (nowNanos - lastWallSentNanos) < REST_AFTER_NANOS) return@withLock false
        sent = null
        tags = null
        curTag.n = 0
        retag = true
        true
    }

    private fun lengthenLocked(cap: Int = MAX_SEND_RING) {
        val oldSent = sent ?: return
        val oldTags = tags ?: return
        val newSentLen = minOf(oldSent.size * 2, minOf(cap, MAX_SEND_RING))
        if (newSentLen <= oldSent.size) return
        val newTagsLen = newSentLen / TAG_SHARE
        val newSent = Array(newSentLen) { SendInfo() }
        val newTags = Array(newTagsLen) { SentTag() }
        val sentMask = (newSentLen - 1).toLong()
        for (si in oldSent) {
            if (si.set) {
                newSent[(si.ctr and sentMask).toInt()] = si
            }
        }
        val tagMask = newTagsLen - 1
        for (g in oldTags) {
            if (g.n != 0) {
                newTags[g.n and tagMask] = g
            }
        }
        sent = newSent
        tags = newTags
    }

    private fun tagOfLocked(n: Int): SentTag? {
        val curTags = tags ?: return null
        if (n == 0) return null
        val g = curTags[n and (curTags.size - 1)]
        return if (g.n == n) g else null
    }

    private fun sentAtLocked(ctr: Long): SendInfo? {
        val curSent = sent ?: return null
        val si = curSent[(ctr and (curSent.size - 1).toLong()).toInt()]
        return if (si.set && si.ctr == ctr) si else null
    }

    fun onAck(a: AckReport, nowNanos: Long = System.nanoTime()): Sample = lock.withLock {
        changesCounter.incrementAndGet()
        var rttOut = 0L
        var qOut = 0L
        var vanishedOut = 0
        var suspectOut = 0
        var dropsOut = 0
        val rs = StreamBBR.RateSample()
        val r = rate
        var si = sentAtLocked(a.ctr)
        if (si != null && (si.told || a.holdMicros >= MAX_HOLD_MICROS)) {
            si = null
        }
        val recvAtNanos = a.recvAtMicros * 1000L
        val holdNanos = a.holdMicros * 1000L
        if (si != null) {
            val elapsed = (nowNanos - epochNanos) - si.atNanos
            if (elapsed >= 0L) {
                val rtt = maxOf(elapsed - holdNanos, 1_000L)
                rttOut = rtt
                lastRTTNanos = rtt
                rttSamplesCount += 1L
                if (srttNanos == 0L || seeded) {
                    srttNanos = rtt
                    rttvarNanos = rtt / 2L
                    seeded = false
                } else {
                    rttvarNanos = (3L * rttvarNanos + abs(srttNanos - rtt)) / 4L
                    srttNanos = (7L * srttNanos + rtt) / 8L
                }
                val owdSample = recvAtNanos - si.atNanos
                qOut = owdSample - owd.add(owdSample, nowNanos)
                val w = if (!outOK) {
                    outOK = true
                    1.0
                } else {
                    (8.0 * (nowNanos - heardNanos).toDouble() / maxOf(srttNanos.toDouble(), 1.0)).coerceIn(0.25, 1.0)
                }
                outSmoothedNanos += (w * (owdSample - outSmoothedNanos).toDouble()).toLong()
                val winN = maxOf(StreamBBR.CYCLE_ROUNDS.toLong() * srttNanos, 1_000_000_000L)
                near.windowNanos = winN
                far.windowNanos = winN
                near.add(owdSample, nowNanos)
                far.add(-owdSample, nowNanos)
                queueNanos = qOut
                rs.rttNanos = rtt
                rs.sentNanos = epochNanos + si.atNanos
                val leastMin = r.least.min()
                val base = if (leastMin == null || rtt < leastMin) rtt else leastMin
                rs.outNanos = base + qOut
                rs.queueNanos = qOut
                r.crRTT(rs.outNanos)
                beside.onQueue(qOut, base)
                r.setBeside(beside.lately(nowNanos) >= BESIDE_OFTEN, beside.full())
            }
            si.told = true
        }

        val prev = lastAck
        if (prev != null && (a.bytes < prev.bytes || a.packets < prev.packets || a.number < prev.number)) {
            return@withLock Sample(rttOut, qOut, 0, 0, 0)
        }
        if (si != null) {
            val g = tagOfLocked(si.tag)
            if (g != null) {
                var interval = if (g.clocked) {
                    recvAtNanos - g.recvAtNanos
                } else {
                    (nowNanos - epochNanos) - g.sentAtNanos
                }
                interval = maxOf(interval, si.atNanos - g.sentAtNanos)
                val floor = if (r.minRTTNanos > 0L) r.minRTTNanos else 1_000_000L
                if (interval > 0L && a.bytes > g.delivered) {
                    rs.rate = (a.bytes - g.delivered).toDouble() / (maxOf(interval, floor / 2L) * 1e-9)
                }
                rs.priorDelivered = g.delivered
                rs.appLimited = g.limited
                rs.cruised = g.phase == StreamBBR.PHASE_CRUISE
            }
            if (si.sum > ackSumBytes) {
                ackSumBytes = si.sum
            }
            lastSentAtNanos = si.atNanos
        }
        if (limitedUntil > 0L && a.bytes > limitedUntil) {
            limitedUntil = 0L
        }
        val advanced = prev == null || a.bytes > prev.bytes || a.number > prev.number
        if (prev != null || firstReport) {
            val prevNum = prev?.number ?: 0L
            val prevPkts = prev?.packets ?: 0L
            val sentDelta = a.number - prevNum
            if (sentDelta > 0L) {
                decayLossLocked(nowNanos)
                val recvDelta = (a.packets - prevPkts).toDouble()
                val (own, countedSpan) = spanLocked(a, prev)
                vanishedOut = vanishedLen
                suspectOut = suspectLen
                dropsOut = dropsLen
                val adjSent = if (countedSpan > 0.0) countedSpan else sentDelta.toDouble()
                val adjRecv = minOf(recvDelta, adjSent)
                lossSent += adjSent
                lossCountedTotal += adjSent
                lossRecv += adjRecv
                val got = if (sentDelta > 0L) own * recvDelta / sentDelta.toDouble() else 0.0
                ownSent += own
                ownRecv += minOf(got, own)
                ownFated += own
                ownLost += maxOf(0.0, own - got)
                for (m in sinceMarks) {
                    m.sent += own
                    m.recv += minOf(got, own)
                }
            } else {
                // PR #29: credit late packets back to lossRecv, ownRecv, and sinceMarks[].recv (clamped <= sent)
                val late = a.packets - prevPkts
                if (late > 0L) {
                    lateCount += late
                    val lf = late.toDouble()
                    lossRecv = minOf(lossSent, lossRecv + lf)
                    ownRecv = minOf(ownSent, ownRecv + lf)
                    for (m in sinceMarks) {
                        m.recv = minOf(m.sent, m.recv + lf)
                    }
                }
            }
        } else {
            decayLossLocked(nowNanos)
        }
        lastAck = a
        firstReport = false
        heardNanos = nowNanos
        while (oldestCtr != 0L) {
            if (java.lang.Long.compareUnsigned(oldestCtr, newestCtr) > 0 || sumBytes == ackSumBytes) {
                oldestCtr = 0L
                break
            }
            val osi = sentAtLocked(oldestCtr)
            if (osi != null && osi.sum > ackSumBytes) break
            oldestCtr += 1L
        }
        retag = true
        if (advanced) {
            r.onAck(nowNanos, a.bytes, rs, (sumBytes - ackSumBytes).toInt())
        }
        Sample(rttOut, qOut, vanishedOut, suspectOut, dropsOut)
    }

    private fun spanLocked(a: AckReport, prev: AckReport?): Pair<Double, Double> {
        val prevNum = prev?.number ?: 0L
        val prevPkts = prev?.packets ?: 0L
        val prevBytes = prev?.bytes ?: 0L
        var from = prevNum
        val to = a.number
        val sentN = to - from
        val owed = lateCount
        val got = (a.packets - prevPkts) + lateCount
        val arrived = minOf(got, sentN)
        lateCount = got - arrived
        vanishedLen = 0
        suspectLen = 0
        dropsLen = 0

        var own = sentN.toDouble()
        var countedN = sentN.toDouble()
        val curSent = sent
        if (curSent == null) {
            fatedCount += sentN
            lostCount += (sentN - arrived)
            return own to countedN
        }
        val ld = lengths ?: LengthsDetector().also { lengths = it }
        val kinds = ArrayList<KindRun>(4)
        val ringLen = curSent.size.toLong()
        if (sentN > ringLen) {
            from = to - ringLen
        }
        val base = a.ctr - a.number
        val mask = ringLen - 1L
        var known = 0L
        var totalBytes = 0
        var oversizeCount = 0L
        var toldAtNanos = -1L
        if (prev != null) {
            val prevSi = sentAtLocked(prev.ctr)
            if (prevSi != null) {
                toldAtNanos = prevSi.atNanos + prev.holdMicros * 1000L + rttvarNanos
            }
        }
        var n = from + 1L
        while (n <= to) {
            val si = curSent[((base + n) and mask).toInt()]
            if (si.set && si.ctr == base + n) {
                ld.add(si.bytes, si.atNanos <= toldAtNanos)
                known += 1L
                totalBytes += si.bytes
                val overCap = longestCap > 0 && si.bytes > longestCap
                if (overCap) {
                    oversizeCount += 1L
                    own -= 1.0
                    countedN -= 1.0
                }
                var ph = StreamBBR.PHASE_UNCOUNTED
                var cyc = 0
                val g = tagOfLocked(si.tag)
                if (g != null) {
                    ph = g.phase
                    cyc = g.cycle
                    if (!overCap && g.pushed) own -= 1.0
                }
                val lastIdx = kinds.size - 1
                if (lastIdx >= 0 && kinds[lastIdx].phase == ph && kinds[lastIdx].cycle == cyc) {
                    kinds[lastIdx].bytes += si.bytes.toDouble()
                } else {
                    kinds.add(KindRun(ph, cyc, si.bytes.toDouble()))
                }
            }
            n += 1L
        }
        own = maxOf(0.0, own)
        countedN = maxOf(0.0, countedN)
        val effSent = maxOf(0L, sentN - oversizeCount)
        val effArrived = minOf(arrived, effSent)
        fatedCount += effSent
        lostCount += (effSent - effArrived)
        val share = if (sentN > 0L) arrived.toDouble() / sentN.toDouble() else 1.0

        var lostInSpan = -1
        val lostBytes = totalBytes - minOf(a.bytes - prevBytes, 1L shl 30).toInt()
        when {
            known != sentN || owed != 0L -> {}
            got <= sentN -> lostInSpan = (sentN - got).toInt()
            got == sentN + 1L && lostBytes < 0 -> ld.came(-lostBytes)
        }
        vanishedLen = ld.judge(lostInSpan, lostBytes)
        suspectLen = ld.suspect
        dropsLen = ld.drops
        val r = rate
        for (k in kinds) {
            val deliveredBytes = k.bytes * share
            val lostB = k.bytes - deliveredBytes
            r.fateOf(k.phase, deliveredBytes, lostB)
            r.cycleFateOf(k.cycle, k.phase, deliveredBytes, lostB)
            if (k.phase == StreamBBR.CR_PHASE) {
                r.crFate(deliveredBytes, lostB)
            }
        }
        return own to countedN
    }

    private fun decayLossLocked(nowNanos: Long) {
        if (hasLossAt) {
            val dt = maxOf(0.0, (nowNanos - lossAtNanos) * 1e-9)
            val decay = exp(-dt / LOSS_TAU_SECONDS)
            lossSent *= decay
            lossRecv *= decay
            ownSent *= decay
            ownRecv *= decay
            for (m in sinceMarks) {
                m.sent *= decay
                m.recv *= decay
            }
        }
        lossAtNanos = nowNanos
        hasLossAt = true
    }

    fun ownLoss(): Pair<Double, Double> = lock.withLock {
        if (ownSent <= 0.0) return@withLock 0.0 to 0.0
        (1.0 - ownRecv / ownSent).coerceIn(0.0, 1.0) to ownSent
    }

    fun mark(i: Int) = lock.withLock {
        if (i in 0 until MARKS) {
            sinceMarks[i].sent = 0.0
            sinceMarks[i].recv = 0.0
        }
    }

    fun lossSince(i: Int): Pair<Double, Double> = lock.withLock {
        if (i !in 0 until MARKS) return@withLock 0.0 to 0.0
        val s = sinceMarks[i]
        if (s.sent <= 0.0) return@withLock 0.0 to 0.0
        val l = (1.0 - s.recv / s.sent).coerceIn(0.0, 1.0)
        l to s.sent
    }

    fun skipOutage() = lock.withLock {
        changesCounter.incrementAndGet()
        lastAck = null
        if (rate.hold) {
            rate.retreat(0.5 * rate.bandwidth)
            rate.cr.state = StreamBBR.CRState.DONE
            rate.cr.outcome = "retreated"
        }
    }

    fun outNanos(): Long? = lock.withLock {
        if (!toldFlag && (sumBytes - ackSumBytes) > rate.initCwnd.toLong()) {
            owd.min()
        } else {
            near.min() ?: owd.min()
        }
    }

    fun reset() = lock.withLock {
        changesCounter.incrementAndGet()
        lastRTTNanos = 0L
        queueNanos = 0L
        srttNanos = 0L
        rttvarNanos = 0L
        outOK = false
        outSmoothedNanos = 0L
        owd.reset()
        near.reset()
        far.reset()
        lengths?.reset()
        beside.reset()
        lossSent = 0.0
        lossRecv = 0.0
        lossCountedTotal = 0.0
        ownSent = 0.0
        ownRecv = 0.0
        val prevBytes = lastAck?.bytes ?: 0L
        lastAck = if (prevBytes > 0L) AckReport(0L, 0L, 0L, prevBytes, 0L, 0L) else null
        for (m in sinceMarks) {
            m.sent = 0.0
            m.recv = 0.0
        }
        lastSentAtNanos = 0L
        ackSumBytes = sumBytes
        limitedUntil = 0L
        lateCount = 0L
        oldestCtr = 0L
        retag = true
        rate = StreamBBR(rate.mss)
    }

    fun resetLoss() = lock.withLock {
        lossSent = 0.0
        lossRecv = 0.0
        ownSent = 0.0
        ownRecv = 0.0
        lastAck = null
    }

    fun still(untilNanos: Long) = lock.withLock {
        changesCounter.incrementAndGet()
        rate.stillUntilNanos = untilNanos
    }

    fun seek(nowNanos: Long = System.nanoTime()) = lock.withLock {
        changesCounter.incrementAndGet()
        rate.seek(nowNanos)
    }

    fun reach(nowNanos: Long = System.nanoTime()) = lock.withLock {
        changesCounter.incrementAndGet()
        rate.reach(nowNanos)
    }

    fun view(): CCView = lock.withLock {
        val r = rate
        val leastMin = r.least.min() ?: r.minRTTNanos
        val nearMin = near.min() ?: 0L
        val sinceAt = if (oldestCtr != 0L && sumBytes > ackSumBytes) {
            val osi = sentAtLocked(oldestCtr)
            if (osi != null) epochNanos + osi.atNanos else 0L
        } else 0L
        val isScarce = lentTotal > 0
        val leftPkts = if (isScarce) {
            val used = if (hasSentNum && lastSentNum >= lentFrom) (lastSentNum - lentFrom + 1L) else 0L
            maxOf(0L, lentTotal.toLong() - used).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        } else {
            0
        }
        CCView(
            srttNanos = srttNanos,
            rttvarNanos = rttvarNanos,
            lastRttNanos = lastRTTNanos,
            minRttNanos = leastMin,
            queueNanos = queueNanos,
            inFlight = (sumBytes - ackSumBytes).toInt(),
            window = r.cwnd(),
            pacing = r.pacingRate(srttNanos),
            bandwidth = r.bandwidth,
            bdp = r.bdp(),
            mss = r.mss,
            probeRTT = r.mode == StreamBBR.Mode.PROBE_RTT,
            delivered = lastAck?.bytes ?: 0L,
            fated = fatedCount,
            lost = lostCount,
            mode = r.mode.wireName,
            round = r.round,
            filled = r.filled,
            sampled = r.pathSampled,
            told = toldFlag,
            limitedUntil = limitedUntil,
            lossFactor = r.lossFactor(),
            lossBelow = r.lossDown,
            lossAt = r.lossUp,
            lossKnown = r.fateRuns > 0,
            overdriven = r.congested,
            knee = r.knee,
            resume = r.cr.outcome,
            keepNanos = r.keepNanos(),
            stoodNanos = r.qLastNanos,
            outNanos = outSmoothedNanos,
            outLeastNanos = nearMin,
            outKnown = outOK,
            ownLoss = (ownSent - ownRecv + 1.0) / (ownSent + 2.0),
            sinceNanos = sinceAt,
            heardNanos = heardNanos,
            first = r.initCwnd,
            atNanos = (lastAck?.recvAtMicros ?: 0L) * 1000L,
            ownFated = ownFated,
            ownLost = ownLost,
            passes = lengths?.passes ?: 0,
            drops = lengths?.drops ?: 0,
            steady = r.mode == StreamBBR.Mode.PROBE_BW,
            soughtNanos = r.soughtNanos,
            scarce = isScarce,
            left = leftPkts
        )
    }

    fun offer(waiting: Int, nowNanos: Long = System.nanoTime()): Boolean = lock.withLock {
        changesCounter.incrementAndGet()
        toldFlag = true
        val r = rate
        val inflight = sumBytes - ackSumBytes
        val lastBytes = lastAck?.bytes ?: 0L
        if (waiting < 0) {
            val rtt = if (srttNanos > 0L) srttNanos else StreamBBR.INITIAL_RTT_NANOS
            val held = hasHeldAt && (nowNanos - heldAtNanos) < rtt
            when {
                held -> r.crCheck(nowNanos, r.initCwnd + 1)
                r.cr.state == StreamBBR.CRState.UNVALIDATED -> r.crCheck(nowNanos, 0)
                else -> {}
            }
            val qThresh = (r.minRTTNanos.toDouble() * (StreamBBR.STARTUP_QUEUE_RTT - 1.0)).toLong() + 2_000_000L
            val queued = queueNanos > qThresh
            if (held || queued || r.minRTTNanos == 0L) {
                limitedUntil = 0L
            } else {
                limitedUntil = maxOf(limitedUntil, lastBytes + inflight + 1L)
            }
            return@withLock limitedUntil > 0L
        }
        r.crCheck(nowNanos, waiting)
        val bw = r.bandwidth
        if ((bw > 0.0 && inflight + waiting.toLong() < (r.bdp() + r.unheard()).toLong()) ||
            (bw == 0.0 && waiting < r.mss && inflight.toInt() < r.cwnd())
        ) {
            limitedUntil = maxOf(limitedUntil, lastBytes + inflight + waiting.toLong() + 1L)
        }
        limitedUntil > 0L
    }

    fun held(nowNanos: Long = System.nanoTime()) = lock.withLock {
        changesCounter.incrementAndGet()
        heldAtNanos = nowNanos
        hasHeldAt = true
        limitedUntil = 0L
    }

    fun gap(dNanos: Long) = lock.withLock {
        changesCounter.incrementAndGet()
        rate.gap(dNanos)
    }

    fun dry() = lock.withLock {
        changesCounter.incrementAndGet()
        val lastBytes = lastAck?.bytes ?: 0L
        limitedUntil = lastBytes + (sumBytes - ackSumBytes) + 1L
    }

    fun retained(): CCResume? {
        val v = view()
        if (v.bandwidth <= 0.0 || v.minRttNanos <= 0L) return null
        val (seenLoss, _) = loss()
        return CCResume(
            bandwidth = v.bandwidth,
            minRttNanos = v.minRttNanos,
            loss = if (v.lossKnown) v.lossBelow else 0.0,
            seen = seenLoss,
            more = !v.filled
        )
    }

    fun resume(r: CCResume) = lock.withLock {
        changesCounter.incrementAndGet()
        rate.crStart(r)
    }

    fun seed(rttNanos: Long) = lock.withLock {
        changesCounter.incrementAndGet()
        if (srttNanos == 0L && rttNanos > 0L) {
            srttNanos = rttNanos
            rttvarNanos = rttNanos / 2L
            seeded = true
        }
    }

    fun pacingRate(): Double = lock.withLock { rate.pacingRate(srttNanos) }

    fun loss(): Pair<Double, Boolean> = lock.withLock {
        if (lossSent < minLossPackets) return@withLock 0.0 to false
        val l = (1.0 - lossRecv / lossSent).coerceIn(0.0, 1.0)
        l to true
    }

    fun lossSamples(): Double = lock.withLock { lossSent }
    fun lossCounted(): Double = lock.withLock { lossCountedTotal }
    fun rttSamples(): Long = lock.withLock { rttSamplesCount }
    fun minRTTNanos(): Long = lock.withLock { rate.minRTTNanos }
    fun lastRTTNanos(): Long = lock.withLock { lastRTTNanos }
    fun minRTTSeconds(): Double = minRTTNanos() * 1e-9
    fun lastRTTSeconds(): Double = lastRTTNanos() * 1e-9
    fun btlBwBytesPerSec(): Double = lock.withLock { rate.bandwidth }
}

typealias CCTally = InboundTally

/**
 * Inbound packet loss tally matching `cc.Tally` (`cc.go:581-619`):
 * tracks the loss of packets received on a path over `lossTau = 15s`, with [skip]
 * to undo an outage/flow-cut loss gap without poisoning path loss statistics.
 */
class InboundTally(private val minLossPackets: Double = PathEstimator.MIN_LOSS_PACKETS) {
    companion object {
        private const val LOSS_TAU_SECONDS = 15.0
    }

    private var sent: Double = 0.0
    private var recv: Double = 0.0
    private var countedTotal: Double = 0.0
    private var atNanos: Long = 0L
    private var hasAt: Boolean = false
    private var lastSent: Long = 0L
    private var lastRecv: Long = 0L
    private var have: Boolean = false
    private var gap: Double = 0.0

    fun add(sentTotal: Long, recvTotal: Long, nowNanos: Long = System.nanoTime()) {
        if (hasAt) {
            val dt = maxOf(0.0, (nowNanos - atNanos) * 1e-9)
            val decay = exp(-dt / LOSS_TAU_SECONDS)
            sent *= decay
            recv *= decay
            gap *= decay
        }
        atNanos = nowNanos
        hasAt = true
        if (have && sentTotal >= lastSent && recvTotal >= lastRecv) {
            val dSent = (sentTotal - lastSent).toDouble()
            val dRecv = (recvTotal - lastRecv).toDouble()
            sent += dSent
            recv += dRecv
            countedTotal += dSent
            gap = maxOf(dSent - dRecv, 0.0)
        } else {
            gap = 0.0
        }
        lastSent = sentTotal
        lastRecv = recvTotal
        have = true
    }

    /**
     * Undoes the loss gap (`gap = max(of - came, 0)`) from the most recent [add] (e.g. a flow cut
     * or outage), subtracts `gap` from `sent` and `counted`, clears `have = false`, and returns
     * `true` iff `gap > 0`.
     */
    fun skip(): Boolean {
        val g = gap
        gap = 0.0
        have = false
        if (g <= 0.0) return false
        sent = maxOf(sent - g, recv)
        countedTotal = maxOf(countedTotal - g, 0.0)
        return true
    }

    data class LossResult(val loss: Double, val n: Double, val ok: Boolean)

    fun loss(): LossResult {
        if (sent < minLossPackets) return LossResult(0.0, sent, false)
        return LossResult((1.0 - recv / sent).coerceIn(0.0, 1.0), sent, true)
    }

    fun counted(): Double = countedTotal

    fun reset() {
        sent = 0.0
        recv = 0.0
        countedTotal = 0.0
        atNanos = 0L
        hasAt = false
        lastSent = 0L
        lastRecv = 0L
        have = false
        gap = 0.0
    }
}
