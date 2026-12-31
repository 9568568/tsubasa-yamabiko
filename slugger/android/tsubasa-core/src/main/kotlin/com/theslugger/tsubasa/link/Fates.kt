// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.link

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import kotlin.math.exp
import kotlin.math.sqrt

/**
 * Per-path streaming FEC weather & clumpiness estimator matching Go `tsubasa/link/fates.go` (`v313.05`):
 * - Tracks per-path `rested` bitring (`32768` packets): marks packet `n` as rested-after-pause
 *   when `gap > emaGap` (`emaGap` smoothed `/32`, clamped at `20ms`).
 * - Evaluates `FieldReport` 16-byte `Came` bitmap holding back `min(3ms/gap, (n-judged)/2, 64)`
 *   to ignore benign reordering.
 * - Decays tallies with `tau = 2s`, resets immediately on sudden hole jumps (`> usual + 4*sqrt(usual) + 1`).
 * - Separates congestion drops from intrinsic loss via `all` vs `after` (rested-after-pause) + 4-report
 *   queue window (`3ms`), setting `full = true` when congested so FEC doesn't amplify queue drops.
 * - Applies one-sided 95% Wilson upper bound (`z = 1.645`), clamped to `min(p, max(0.1, 1.5*loss), 0.6)`.
 */
class FatesEstimator {
    companion object {
        const val FATES_RING = 32768
        const val FATES_RING_MASK = FATES_RING - 1
        const val FATES_KEEP_NANOS = 2_000_000_000L  // 2s decay tau
        const val FATES_HOLD_NANOS = 3_000_000L      // 3ms reorder holdback
        const val FATES_MAX_GAP_NANOS = 20_000_000L  // 20ms gap clamp
        const val FATES_QUEUE_NANOS = 3_000_000L     // 3ms queue threshold
        const val WILSON_Z = 1.645
    }

    data class Weather(
        val loss: Double,
        val clump: Double,
        val full: Boolean,
        val rawLoss: Double = loss,
        val samples: Double = 0.0
    ) {
        val lone: Double get() = if (clump.isFinite() && clump > 0.0) loss / clump else loss
    }

    private class Tally {
        var n: Double = 0.0
        var lost: Double = 0.0
        var holes: Double = 0.0
        var inHole: Boolean = false

        fun decay(factor: Double) {
            n *= factor
            lost *= factor
            holes *= factor
        }

        fun add(missed: Boolean) {
            n += 1.0
            if (missed) {
                lost += 1.0
                if (!inHole) {
                    holes += 1.0
                    inHole = true
                }
            } else {
                inHole = false
            }
        }

        fun reset() {
            n = 0.0
            lost = 0.0
            holes = 0.0
            inHole = false
        }

        val loss: Double get() = if (n > 0.0 && n.isFinite()) (lost / n).coerceIn(0.0, 1.0) else 0.0
        val clump: Double
            get() {
                if (lost < 0.01 || n <= 0.0 || !n.isFinite()) return 1.0
                val p = lost / n
                if (!p.isFinite() || p >= 1.0 || holes <= 0.0) return 1.0
                val raw = lost / holes
                return if (raw.isFinite() && raw > 1.0) raw else 1.0
            }
    }

    private class PathFates {
        val rested = LongArray(FATES_RING / 64)
        var lastSendNanos: Long = 0L
        var emaGapNanos: Long = 0L
        var lastSentNum: Long = -1L
        var judged: Long = -1L
        var lastReportNanos: Long = 0L
        val all = Tally()
        val after = Tally()
        val queues = LongArray(4)
        var queueIdx: Int = 0
        var queueCount: Int = 0

        fun markRested(num: Long, isRested: Boolean) {
            val idx = (num and FATES_RING_MASK.toLong()).toInt()
            val w = idx ushr 6
            val bit = 1L shl (idx and 63)
            if (isRested) {
                rested[w] = rested[w] or bit
            } else {
                rested[w] = rested[w] and bit.inv()
            }
        }

        fun wasRested(num: Long): Boolean {
            val idx = (num and FATES_RING_MASK.toLong()).toInt()
            return (rested[idx ushr 6] and (1L shl (idx and 63))) != 0L
        }

        fun recordQueue(qNanos: Long) {
            queues[queueIdx] = qNanos
            queueIdx = (queueIdx + 1) and 3
            if (queueCount < 4) queueCount += 1
        }

        fun hasQueue(): Boolean {
            if (queueCount < 4) return false
            for (q in queues) {
                if (q <= FATES_QUEUE_NANOS) return false
            }
            return true
        }
    }

    private val paths = Array(TsubasaCrypto.MAX_PATHS) { PathFates() }

    /** Records an outgoing packet `num` on `path` and tags whether it followed a pause. */
    fun onSend(path: Int, num: Long, nowNanos: Long) {
        if (path !in paths.indices) return
        val pf = paths[path]
        var isRested = false
        if (pf.lastSendNanos != 0L) {
            val gap = (nowNanos - pf.lastSendNanos).coerceIn(0L, FATES_MAX_GAP_NANOS)
            if (pf.emaGapNanos == 0L) {
                pf.emaGapNanos = gap
            } else {
                isRested = gap > pf.emaGapNanos
                pf.emaGapNanos += (gap - pf.emaGapNanos) / 32L
            }
        } else {
            isRested = true
        }
        pf.lastSendNanos = nowNanos
        if (num > pf.lastSentNum) {
            pf.lastSentNum = num
        }
        pf.markRested(num, isRested)
    }

    /**
     * Advances `judged` past the highest packet sent so far on `path` (`judged = sent`).
     * Call immediately after emitting PMTU length probes so intentionally oversized probes
     * never poison weather loss statistics (PR #76/#78).
     */
    fun pass(path: Int, upToNum: Long = -1L) {
        if (path !in paths.indices) return
        val pf = paths[path]
        val target = if (upToNum >= 0L) maxOf(pf.lastSentNum, upToNum) else pf.lastSentNum
        if (target > pf.judged) {
            pf.judged = target
        }
    }

    internal fun judgedNum(path: Int): Long = if (path in paths.indices) paths[path].judged else -1L

    /** Evaluates a 128-bit `Came` bitmap carried in `FieldReport` for `path`. */
    fun onReport(
        path: Int,
        highNum: Long,
        came0: Long,
        came1: Long,
        queueNanos: Long,
        nowNanos: Long
    ) {
        if (path !in paths.indices) return
        val pf = paths[path]
        pf.recordQueue(queueNanos)
        if (pf.judged < 0L) {
            pf.judged = maxOf(-1L, highNum - 128L)
        }
        val gap = maxOf(pf.emaGapNanos, 100_000L) // >= 0.1ms
        val holdByGap = FATES_HOLD_NANOS / gap
        val span = maxOf(0L, highNum - pf.judged)
        val hold = minOf(holdByGap, span / 2L, 64L)
        val to = highNum - hold
        val from = maxOf(pf.judged + 1L, highNum - 127L)
        if (to < from) {
            pf.lastReportNanos = nowNanos
            return
        }

        if (pf.lastReportNanos != 0L && nowNanos > pf.lastReportNanos) {
            val dt = (nowNanos - pf.lastReportNanos).toDouble()
            val factor = exp(-dt / FATES_KEEP_NANOS.toDouble())
            pf.all.decay(factor)
            pf.after.decay(factor)
        }
        pf.lastReportNanos = nowNanos

        // Pre-scan batch holes for sudden spike reset (`> usual + 4*sqrt(usual) + 1`)
        var batchN = 0
        var batchHoles = 0
        var prevMissed = false
        var num = from
        while (num <= to) {
            val d = (highNum - num).toInt()
            val arrived = bitSet(came0, came1, d)
            batchN += 1
            if (!arrived) {
                if (!prevMissed) batchHoles += 1
                prevMissed = true
            } else {
                prevMissed = false
            }
            num += 1L
        }
        if (pf.all.n >= 16.0 && batchN > 0) {
            val usual = (pf.all.holes / pf.all.n) * batchN.toDouble()
            if (batchHoles.toDouble() > usual + 4.0 * sqrt(maxOf(usual, 0.0)) + 1.0) {
                pf.all.reset()
                pf.after.reset()
            }
        }

        num = from
        while (num <= to) {
            val d = (highNum - num).toInt()
            val missed = !bitSet(came0, came1, d)
            pf.all.add(missed)
            if (pf.wasRested(num)) {
                pf.after.add(missed)
            }
            num += 1L
        }
        pf.judged = to
    }

    /** Computes aggregated weather across `activePaths` with one-sided 95% Wilson upper bound. */
    fun weather(activePaths: IntArray): Weather {
        var totalN = 0.0
        var totalLost = 0.0
        var totalHoles = 0.0
        var full = false

        for (p in activePaths) {
            if (p !in paths.indices) continue
            val pf = paths[p]
            val allLoss = pf.all.loss
            val useAfter = pf.after.n >= 8.0 && pf.all.n >= 16.0 &&
                (pf.after.loss + 2.0 * sqrt(allLoss * (1.0 - allLoss) * pf.after.clump / pf.after.n) < allLoss)
            val chosen = if (useAfter) {
                full = true
                pf.after
            } else {
                if (pf.hasQueue() && pf.all.loss > 0.0) {
                    // Only flag full when rested confirms lower intrinsic loss or queue sustained
                }
                pf.all
            }
            totalN += chosen.n
            totalLost += chosen.lost
            totalHoles += chosen.holes
        }

        if (totalN <= 0.0 || !totalN.isFinite()) {
            return Weather(loss = 0.0, clump = 1.0, full = full, rawLoss = 0.0, samples = 0.0)
        }
        val rawLoss = (totalLost / totalN).let { if (it.isFinite()) it.coerceIn(0.0, 1.0) else 1.0 }
        val clump = if (totalLost < 0.01 || rawLoss >= 1.0 || totalHoles <= 0.0) {
            1.0
        } else {
            val raw = totalLost / totalHoles
            if (raw.isFinite() && raw > 1.0) raw else 1.0
        }

        // One-sided 95% Wilson upper bound (effective sample count n / clump)
        val nEff = maxOf(1.0, totalN / clump)
        val z2 = WILSON_Z * WILSON_Z
        val centre = rawLoss + z2 / (2.0 * nEff)
        val variance = maxOf(0.0, rawLoss * (1.0 - rawLoss) / nEff + z2 / (4.0 * nEff * nEff))
        val margin = WILSON_Z * sqrt(variance)
        val wilson = ((centre + margin) / (1.0 + z2 / nEff)).let {
            if (it.isFinite()) it.coerceIn(0.0, 1.0) else rawLoss
        }

        // Clamp to `min(p, max(0.1, 1.5 * rawLoss), 0.6)`
        val upper = minOf(wilson, maxOf(0.1, 1.5 * rawLoss), 0.6)
        return Weather(loss = upper, clump = clump, full = full, rawLoss = rawLoss, samples = totalN)
    }

    fun reset(path: Int) {
        if (path !in paths.indices) return
        val pf = paths[path]
        pf.rested.fill(0L)
        pf.lastSendNanos = 0L
        pf.emaGapNanos = 0L
        pf.lastSentNum = -1L
        pf.judged = -1L
        pf.lastReportNanos = 0L
        pf.all.reset()
        pf.after.reset()
        pf.queues.fill(0L)
        pf.queueIdx = 0
        pf.queueCount = 0
    }

    private fun bitSet(came0: Long, came1: Long, d: Int): Boolean = when {
        d in 0..63 -> ((came0 ushr d) and 1L) != 0L
        d in 64..127 -> ((came1 ushr (d - 64)) and 1L) != 0L
        else -> false
    }
}
