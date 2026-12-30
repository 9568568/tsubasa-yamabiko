// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.link

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import kotlin.random.Random

/**
 * Active binary-search path MTU prober (`CapProbed`, bit 21) matching Go `tsubasa/link/reach.go`:
 * - Emits 10 `TypeProbe (0x05)` datagrams with `Gen = REACH_RUN (0xFFFFFFFF)`:
 *   `[under, shuffled(under + (over-under)*(k+1)/8 for k=0..7), under]`
 *   with `FLAG_WANT` on the 10th probe to elicit a 53B `FieldReport` carrying `Came`.
 * - Reads `Came` bits for the 10 probe packet numbers to narrow `[most, over]` until `<= 8B`,
 *   then confirms `[most, longest]` (`whole = true`), re-probing with `30s..10m` exponential backoff.
 */
class ReachProber {
    companion object {
        const val REACH_RUN: Long = 0xFFFF_FFFFL
        const val REACH_ROOM = 48
        const val REACH_NEAR = 8
        const val REACH_SURE = 1220
        const val REACH_MIN = 508
        const val REACH_AGAIN_NANOS = 30_000_000_000L   // 30s
        const val REACH_MOST_NANOS = 600_000_000_000L   // 10m
        const val REACH_REST_NANOS = 1_000_000_000L     // 1s
        const val REACH_DOUBT = 0.125                   // >12.5% loss triggers fast re-probe (PR #76)
        const val REACH_SOON_MS = 250L                  // 250ms initial fast re-probe backoff
        const val REACH_SOON_NANOS = REACH_SOON_MS * 1_000_000L
        const val REACH_GUESS = 7                       // up to 7 fast re-probe attempts (250ms << 0..6)
        const val PROBE_BURST_COUNT = 10
    }

    data class ProbeTask(val path: Int, val size: Int, val wantReport: Boolean)

    private class PathReach {
        var ceiling: Int = 0         // 0 = unconstrained (use baseMaxWire)
        var baseLongest: Int = 0
        var under: Int = 0
        var over: Int = 0
        var probing: Boolean = false
        var whole: Boolean = false
        var probeSizes: IntArray = IntArray(0)
        var probeNums: LongArray = LongArray(0)
        var backoffNanos: Long = REACH_AGAIN_NANOS
        var nextProbeNanos: Long = 0L
        var guesses: Int = 0
        var again: Boolean = false
    }

    private val paths = Array(TsubasaCrypto.MAX_PATHS) { PathReach() }

    /** Returns discovered ceiling for `path` (0 if unconstrained). */
    fun ceiling(path: Int): Int = if (path in paths.indices) paths[path].ceiling else 0

    /** Returns minimum discovered ceiling across all active/constrained paths (0 if none). */
    fun minCeiling(): Int {
        var m = 0
        for (p in paths) {
            if (p.ceiling > 0 && (m == 0 || p.ceiling < m)) m = p.ceiling
        }
        return m
    }

    fun isProbing(path: Int): Boolean = path in paths.indices && paths[path].probing

    internal fun nextProbeDelayNanos(path: Int, nowNanos: Long): Long {
        if (path !in paths.indices) return 0L
        val next = paths[path].nextProbeNanos
        return if (next == 0L) 0L else maxOf(0L, next - nowNanos)
    }

    internal fun guessesCount(path: Int): Int = if (path in paths.indices) paths[path].guesses else 0

    /**
     * Triggered when `LengthsDetector` reports `suspect > 0` or `drops > 0` on `path`.
     * Returns the 10-probe burst to emit when `capProbed == true`, or empty list (updating legacy ceiling)
     * when `capProbed == false`.
     */
    fun trigger(
        path: Int,
        suspect: Int,
        drops: Int,
        baseMaxWire: Int,
        obfsOverhead: Int,
        capProbed: Boolean,
        nowNanos: Long = System.nanoTime()
    ): List<ProbeTask> {
        if (path !in paths.indices) return emptyList()
        val pr = paths[path]
        pr.baseLongest = baseMaxWire

        if (!capProbed) {
            if (drops > 0) {
                pr.ceiling = minOf(REACH_SURE, maxOf(REACH_MIN, drops + obfsOverhead - 1))
            }
            return emptyList()
        }

        if (pr.probing) return emptyList()
        val under = maxOf(REACH_MIN, baseMaxWire / 2 + REACH_ROOM)
        val over = if (drops > 0) minOf(baseMaxWire, drops + obfsOverhead) else baseMaxWire
        pr.under = minOf(under, over)
        pr.over = maxOf(over, pr.under)
        pr.ceiling = pr.under // Immediately throttle path to safe `under` during probing
        pr.whole = false
        pr.probing = true
        pr.again = false
        return buildBurst(path, pr)
    }

    /** Records the wire packet numbers assigned to the probes returned by [trigger]/[answer]/[tick]. */
    fun recordSent(path: Int, wireNums: LongArray, sizes: IntArray) {
        if (path !in paths.indices) return
        val pr = paths[path]
        pr.probeNums = wireNums.copyOf()
        pr.probeSizes = sizes.copyOf()
    }

    /**
     * Evaluates a 53B `FieldReport`'s `Came` bitmap for `path`.
     * Returns `(newCeiling, followUpProbes)`: `newCeiling > 0` when path MTU updated.
     */
    fun answer(
        path: Int,
        highNum: Long,
        came0: Long,
        came1: Long,
        nowNanos: Long = System.nanoTime(),
        loss: Double = 0.0
    ): Pair<Int, List<ProbeTask>> {
        if (path !in paths.indices) return 0 to emptyList()
        val pr = paths[path]
        if (!pr.probing || pr.probeNums.isEmpty()) return 0 to emptyList()

        // Wait until report covers at least the last probe
        val lastProbeNum = pr.probeNums.last()
        if (highNum < lastProbeNum) return 0 to emptyList()

        // Lost-report retry guard (`waits && high >= asked && !again && high - tried[0].n > 127`):
        // if the original FieldReport was lost and >127 packets scrolled past the 128-bit Came
        // bitmap, re-emit the same burst once instead of misreading scrolled-off probes as blackholed.
        if (!pr.again && (highNum - pr.probeNums[0]) > 127L) {
            pr.again = true
            val retryBurst = if (pr.whole) {
                listOf(
                    ProbeTask(path, pr.under, wantReport = false),
                    ProbeTask(path, maxOf(pr.under, pr.baseLongest), wantReport = true)
                )
            } else {
                buildBurst(path, pr)
            }
            return 0 to retryBurst
        }
        pr.again = false

        var most = 0
        var lowestMiss = Int.MAX_VALUE
        for (i in pr.probeNums.indices) {
            val d = (highNum - pr.probeNums[i]).toInt()
            val sz = pr.probeSizes[i]
            val arrived = when {
                d in 0..63 -> ((came0 ushr d) and 1L) != 0L
                d in 64..127 -> ((came1 ushr (d - 64)) and 1L) != 0L
                else -> false
            }
            if (arrived) {
                if (sz > most) most = sz
            } else {
                if (sz < lowestMiss) lowestMiss = sz
            }
        }

        // Ignore misses shorter than or equal to the largest size that arrived
        val over = if (lowestMiss != Int.MAX_VALUE && lowestMiss > most) lowestMiss else pr.over

        if (pr.whole) {
            // Confirmation burst completed
            pr.probing = false
            val resolved = if (most > 0) most else pr.under
            if (most <= pr.under && loss > REACH_DOUBT && pr.guesses < REACH_GUESS) {
                // High random loss (>12.5%) likely dropped the confirmation probe: fast re-probe
                // at `250ms << guesses` instead of staying stuck for 30s.
                pr.ceiling = if (resolved >= pr.baseLongest) 0 else resolved
                pr.nextProbeNanos = nowNanos + (REACH_SOON_NANOS shl pr.guesses)
                pr.guesses += 1
                return resolved to emptyList()
            }
            pr.ceiling = if (resolved >= pr.baseLongest) 0 else resolved
            if (pr.ceiling == 0) {
                pr.guesses = 0
                pr.backoffNanos = REACH_AGAIN_NANOS
                pr.nextProbeNanos = nowNanos + REACH_REST_NANOS
            } else {
                pr.nextProbeNanos = nowNanos + pr.backoffNanos
                pr.backoffNanos = minOf(pr.backoffNanos * 2L, REACH_MOST_NANOS)
            }
            return resolved to emptyList()
        }

        if (most == 0 && pr.under > REACH_MIN) {
            pr.under = maxOf(pr.under / 2, REACH_MIN)
            pr.ceiling = pr.under
            return pr.ceiling to buildBurst(path, pr)
        }

        if (most == 0) {
            // Even REACH_MIN failed -> stop probing for backoff interval
            pr.probing = false
            pr.ceiling = REACH_MIN
            pr.nextProbeNanos = nowNanos + pr.backoffNanos
            pr.backoffNanos = minOf(pr.backoffNanos * 2L, REACH_MOST_NANOS)
            return pr.ceiling to emptyList()
        }

        pr.under = most
        pr.over = maxOf(over, most)
        pr.ceiling = most

        if (pr.over - pr.under <= REACH_NEAR) {
            // Narrowed within 8B -> run final confirmation burst `[most, baseLongest]`
            pr.whole = true
            val confirmSizes = intArrayOf(most, maxOf(most, pr.baseLongest))
            return most to listOf(
                ProbeTask(path, confirmSizes[0], wantReport = false),
                ProbeTask(path, confirmSizes[1], wantReport = true)
            )
        }

        return most to buildBurst(path, pr)
    }

    /** Periodic re-probe check when a previously constrained path's backoff timer expires. */
    fun dueReprobes(baseMaxWire: Int, nowNanos: Long = System.nanoTime()): List<ProbeTask> {
        val out = ArrayList<ProbeTask>()
        for (i in paths.indices) {
            val pr = paths[i]
            if (!pr.probing && pr.ceiling > 0 && pr.nextProbeNanos != 0L && nowNanos >= pr.nextProbeNanos) {
                pr.baseLongest = baseMaxWire
                pr.under = pr.ceiling
                pr.over = maxOf(baseMaxWire, pr.ceiling)
                pr.whole = false
                pr.probing = true
                pr.again = false
                out.addAll(buildBurst(i, pr))
            }
        }
        return out
    }

    /** Copies discovered MTU ceiling from a prior session and marks immediate re-verification. */
    fun inheritFrom(old: ReachProber, nowNanos: Long = System.nanoTime()) {
        val c = old.minCeiling()
        if (c > 0) {
            paths[0].ceiling = c
            paths[0].nextProbeNanos = nowNanos
            paths[0].backoffNanos = REACH_AGAIN_NANOS
        }
    }

    private fun buildBurst(path: Int, pr: PathReach): List<ProbeTask> {
        val u = pr.under
        val o = maxOf(pr.over, u)
        val mid = IntArray(8) { k -> u + ((o - u) * (k + 1)) / 8 }
        for (i in mid.lastIndex downTo 1) {
            val j = Random.nextInt(i + 1)
            val tmp = mid[i]; mid[i] = mid[j]; mid[j] = tmp
        }
        val tasks = ArrayList<ProbeTask>(PROBE_BURST_COUNT)
        tasks.add(ProbeTask(path, u, wantReport = false))
        for (sz in mid) {
            tasks.add(ProbeTask(path, sz, wantReport = false))
        }
        tasks.add(ProbeTask(path, u, wantReport = true))
        return tasks
    }
}
