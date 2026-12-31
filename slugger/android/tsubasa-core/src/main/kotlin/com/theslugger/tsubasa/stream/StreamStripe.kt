// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.stream

import com.theslugger.tsubasa.fec.FECBlock
import com.theslugger.tsubasa.fec.FECRepair
import kotlin.math.exp
import kotlin.math.sqrt

// MARK: - v312.25 Stripes, LossShare (+ Uneven), Spells, Haste & Receiver Store (`stripe.go`, `brief.go`, `haste.go`)

internal object StreamStripeConstants {
    const val STRIPE_MIN = StreamWireConstants.STRIPE_MIN             // 64
    const val STRIPE_MAX = StreamWireConstants.STRIPE_MAX             // 256
    const val MAX_STRIPE_SPAN = StreamWireConstants.MAX_STRIPE_SPAN   // 1024
    const val STRIPE_QUIET_NANOS = 2_000_000L                         // 2ms
    const val BULK = 0.5
    const val SURE = 0.97
    const val DOUBT = 1.0 - SURE                                      // 0.03
    const val SMALL = 512
    const val CERTAIN = 0.999
    const val WHOLE_FROM = 0.005
    const val MAX_LOSS = 0.8
    const val REPORT_REPEAT = 3
    const val REPORT_MOST = 16
    const val MARK_DELAY_NANOS = 1_000_000_000L                       // 1s
    const val MARK_LEAST = 32L
    const val AT_ONCE = 4

    const val BRIEF_SPAN_NANOS = 8_000_000L                           // 8ms
    const val DATAGRAM_LIFE_NANOS = 1_000_000_000L                    // 1s
    const val SPELL_SPAN_NANOS = 10_000_000_000L                      // 10s

    const val MAX_RECV_SPAN = 1 shl 18                                // 262,144 packet numbers
    const val MAX_RECV_SETS = 1 shl 12                                // 4096 sets

    const val LOSS_SPAN = 512
    const val LOSS_RECENT = 64
    const val LOSS_HINT = 64
    const val UNEVEN_RUNS = 64.0
}

/**
 * Inter-run loss variance tracker across 64-packet windows (`stripe.go:129-158`).
 * Adds `2 * uneven.by()` when sizing repairs to `certain` so spell-loss paths don't under-protect.
 */
internal class UnevenLoss {
    private var n: Double = 0.0
    private var lost: Double = 0.0
    private var runs: Double = 0.0
    private var mean: Double = 0.0
    private var v: Double = 0.0

    fun fates(totalIn: Double, lostIn: Double) {
        var remN = totalIn
        var remLost = lostIn
        while (remN > 0.0) {
            val part = minOf((StreamStripeConstants.LOSS_RECENT.toDouble() - n) / remN, 1.0)
            n += remN * part
            lost += remLost * part
            remN *= (1.0 - part)
            remLost *= (1.0 - part)
            if (part == 1.0 && n < StreamStripeConstants.LOSS_RECENT.toDouble()) {
                return
            }
            runs = minOf(runs + 1.0, StreamStripeConstants.UNEVEN_RUNS)
            val x = lost / StreamStripeConstants.LOSS_RECENT.toDouble() - mean
            val a = 1.0 / runs
            mean += a * x
            v = (1.0 - a) * (v + a * x * x)
            n = 0.0
            lost = 0.0
        }
    }

    fun by(): Double {
        if (runs < 4.0) return 0.0
        val excess = v - mean * (1.0 - mean) / StreamStripeConstants.LOSS_RECENT.toDouble()
        return sqrt(maxOf(excess, 0.0))
    }
}

/**
 * Rolling 512-packet loss estimator with exact-binomial (`CCChance.tooFew`/`tooMany`, `5e-4`)
 * 64-packet regime-change detector + `UnevenLoss` (`stripe.go:118-249`).
 */
internal class LossShare(
    var share: Double = 0.0,
    var seen: Int = 0
) {
    private var recent: Long = 0L
    private var filled: Int = 0
    private var settle: Int = 0
    val uneven = UnevenLoss()

    fun fates(n: Int, lost: Int) {
        if (n <= 0) return
        for (i in 0 until n) {
            fate(lost > 0 && ((i + 1) * lost) / n > (i * lost) / n)
        }
    }

    fun fate(lost: Boolean) {
        val x = if (lost) 1.0 else 0.0
        if (seen < StreamStripeConstants.LOSS_SPAN) {
            seen += 1
        }
        share += (x - share) / seen.toDouble()
        recent = (recent shl 1) or (if (lost) 1L else 0L)
        if (filled < StreamStripeConstants.LOSS_RECENT) {
            filled += 1
        }
        if (filled < StreamStripeConstants.LOSS_RECENT) {
            return
        }
        val k = recent.countOneBits()
        if (settle > 0) {
            settle -= 1
            if (settle == 0) {
                share = k.toDouble() / StreamStripeConstants.LOSS_RECENT.toDouble()
                seen = StreamStripeConstants.LOSS_RECENT
            }
            return
        }
        if (seen <= StreamStripeConstants.LOSS_RECENT) {
            return
        }
        val edge = 1.0 / StreamStripeConstants.LOSS_SPAN.toDouble()
        val p = share.coerceIn(edge, 1.0 - edge)
        if (CCChance.tooFew(StreamStripeConstants.LOSS_RECENT, k, p) ||
            CCChance.tooMany(StreamStripeConstants.LOSS_RECENT, k, p)
        ) {
            share = k.toDouble() / StreamStripeConstants.LOSS_RECENT.toDouble()
            seen = StreamStripeConstants.LOSS_RECENT
            settle = StreamStripeConstants.LOSS_RECENT
        }
    }

    fun remember(loss: Double) {
        if (loss > 0.0 && seen == 0) {
            share = minOf(loss, 1.0)
            seen = StreamStripeConstants.LOSS_HINT
        }
    }

    fun sized(margin: Boolean, surely: Boolean = false): Double {
        var p = share
        if (margin && seen > 0 && p > 0.0 && p < 1.0) {
            p += sqrt(p * (1.0 - p) / seen.toDouble())
        }
        if (surely) {
            p += 2.0 * uneven.by()
        }
        return minOf(p, StreamStripeConstants.MAX_LOSS)
    }
}

/**
 * Exponentially decayed 10s loss share across spells and calm together (`brief.go:165-186`).
 */
internal class SpellsTracker {
    private var n: Double = 0.0
    private var lost: Double = 0.0
    private var atNanos: Long = 0L

    fun add(total: Double, lostCount: Double, nowNanos: Long) {
        if (atNanos != 0L) {
            val dt = maxOf(0L, nowNanos - atNanos).toDouble()
            val k = exp(-dt / StreamStripeConstants.SPELL_SPAN_NANOS.toDouble())
            n *= k
            lost *= k
        }
        n += total
        lost += lostCount
        atNanos = nowNanos
    }

    fun share(): Double {
        if (n <= 0.0) return 0.0
        return minOf(lost / n, StreamStripeConstants.MAX_LOSS)
    }
}

/**
 * Post-rest burst pacer (`haste.go:1-196`).
 * Learns how fast short bursts (pages, RPC responses) traverse a path without filling queues or
 * hitting token-bucket policers, while tolerating random weather spells.
 */
internal class HastePacer {
    companion object {
        const val FIRST_BURST = 256 shl 10
        const val HASTE_MORE = 1.25
        const val HASTE_WHOLE = 1.0 / HASTE_MORE
        const val HASTE_PACKETS = 10
        const val HASTE_BRIEF = 32
        const val HASTE_BURSTS = 16
    }

    private data class Fared(val speed: Double, val lost: Double, val bytes: Int)

    var rate: Double = 0.0
        private set
    var held: Boolean = false
        private set
    private var after: Int = 0
    private var well: Int = 0
    private var ill: Int = 0
    private var again: Double = 0.0
    private val past = ArrayList<Fared>(HASTE_BURSTS + 1)

    var on: Boolean = false
        private set
    var over: Boolean = false
        private set
    private var more: Boolean = false
    var pace: Double = 0.0
        private set
    var atNanos: Long = 0L
        private set
    private var lastNanos: Long = 0L
    private var n: Int = 0
    private var bytes: Int = 0
    private var trail: Int = 0
    private var behind: Int = 0
    private var told: Int = 0
    private var gone: Double = 0.0
    private var queueNanos: Long = -1L

    fun begin(pathRate: Double, firstRate: Double, nowNanos: Long) {
        on = true
        over = false
        more = false
        atNanos = nowNanos
        lastNanos = nowNanos
        n = 0
        bytes = 0
        trail = 0
        behind = 0
        told = 0
        gone = 0.0
        queueNanos = -1L
        pace = rate
        when {
            rate == 0.0 -> pace = maxOf(pathRate, firstRate)
            again > 0.0 -> {
                pace = again
                more = true
            }
            !held -> {
                pace = maxOf(pathRate, StreamBBR.START_GAIN * rate)
                more = true
            }
            well >= after -> {
                pace = HASTE_MORE * rate
                more = true
            }
        }
    }

    fun sent(size: Int, data: Boolean, nowNanos: Long) {
        trail += 1
        behind += size
        if (data) {
            n += trail
            bytes += behind
            lastNanos = nowNanos
            trail = 0
            behind = 0
        }
    }

    fun fates(total: Int, lostCount: Int, v: CCView) {
        if (!on || told == n || total <= 0) return
        if (queueNanos < 0L) {
            queueNanos = v.queueNanos
        }
        val of = minOf(total, n - told)
        told += of
        gone += lostCount.toDouble() * of.toDouble() / total.toDouble()
        judge(v)
    }

    fun end(v: CCView) {
        if (on && !over) {
            over = true
            judge(v)
        }
    }

    private fun judge(v: CCView) {
        if (!on || !over || told < n) return
        on = false
        val cameBytes = bytes.toDouble() * (n.toDouble() - gone) / maxOf(n, 1).toDouble()
        if (cameBytes < (HASTE_PACKETS * v.mss).toDouble()) return

        val minTookNanos = if (pace > 0.0) (bytes.toDouble() / pace * 1e9).toLong() else 1L
        val tookNanos = maxOf(lastNanos - atNanos, maxOf(minTookNanos, 1L))
        val went = bytes.toDouble() / (tookNanos * 1e-9)
        val share = gone / n.toDouble()
        val ownLoss = own(went, share)
        past.add(Fared(went, share, bytes))
        if (past.size > HASTE_BURSTS) {
            past.removeAt(0)
        }
        var grewNanos = v.queueNanos - queueNanos
        if (grewNanos < maxOf(1_000_000L, tookNanos / 4L)) {
            grewNanos = 0L
        }
        val denom = 1.0 - minOf(ownLoss, StreamStripeConstants.MAX_LOSS)
        val through = minOf((1.0 - share) / denom, 1.0) * tookNanos.toDouble() / (tookNanos + grewNanos).toDouble()
        var came = went * through
        val whole = through >= HASTE_WHOLE
        val brief = v.srttNanos > 0L && tookNanos < v.srttNanos / HASTE_BRIEF.toLong()
        came = maxOf(came, v.bandwidth)
        if (whole && went < HASTE_WHOLE * pace) return

        ill = if (whole) 0 else (ill + 1)
        when {
            !held && whole -> {
                again = 0.0
                if (!brief) {
                    rate = came
                } else if (rate == 0.0) {
                    rate = came / StreamBBR.START_GAIN
                }
            }
            !held && ill < 2 -> again = pace
            !held -> {
                held = true
                after = 1
                set(came)
            }
            more && whole && came > rate * (1.0 + HASTE_MORE) / 2.0 -> {
                after = 1
                set(came)
            }
            more -> {
                after = minOf(2 * after, 64)
                well = 0
                ill = 0
            }
            ill > 2 || (ill > 1 && well == 0) -> set(came)
            whole && !brief -> well += 1
        }
    }

    private fun set(r: Double) {
        rate = r
        again = 0.0
        well = 0
        ill = 0
    }

    private fun own(speed: Double, share: Double): Double {
        var slower = 1.0
        var faster = 1.0
        for (i in past.indices) {
            val b = past[i]
            if (b.speed * HASTE_MORE <= speed) {
                slower = minOf(slower, b.lost)
            } else if (b.speed >= speed * HASTE_MORE && b.bytes >= bytes) {
                faster = minOf(faster, b.lost)
            }
        }
        if (faster < 1.0 && share >= HASTE_WHOLE * faster) return share
        if (slower < 1.0) return slower
        return 0.0
    }

    fun worst(): Double {
        var share = 0.0
        for (i in past.indices) {
            val b = past[i]
            if (b.speed <= pace * StreamBBR.START_GAIN) {
                share = maxOf(share, b.lost)
            }
        }
        return share
    }
}

internal object StripeMath {
    fun covered(p: Double, need: Int, srcs: Int, reps: Int): Double =
        coveredCut(p, 2, need, srcs, reps)

    /**
     * Probability that a stripe short of `need` symbols (each packet coded as `cut` symbols:
     * 1 if uncut, 2 if halved) receives enough from `reps` in-flight repairs and `srcs` in-flight
     * source packets under loss probability `p` (`stripe.go:932`).
     */
    fun coveredCut(p: Double, cut: Int, need: Int, srcs: Int, reps: Int): Double {
        if (need <= 0 && srcs == 0) return 1.0
        if (p <= 0.0) {
            return if (reps >= need) 1.0 else 0.0
        }
        if (reps < need) return 0.0
        if (p >= 1.0) return 0.0

        // v313 optimization (`stream/stripe.go:981`): when `cut == 1`, sources and repairs
        // contribute 1 symbol each with identical survival probability (1 - p), avoiding the
        // nested binomial convolution loop completely.
        val effNeed: Int
        val effSrcs: Int
        val effReps: Int
        if (cut == 1 && srcs > 0) {
            effNeed = need + srcs
            effSrcs = 0
            effReps = reps + srcs
        } else {
            effNeed = need
            effSrcs = srcs
            effReps = reps
        }

        val atLeast = binomRow(effReps, 1.0 - p)
        var sum = 0.0
        for (m in effReps downTo 0) {
            sum += atLeast[m]
            atLeast[m] = sum
        }
        fun at(m: Int): Double = when {
            m <= 0 -> 1.0
            m > effReps -> 0.0
            else -> atLeast[m]
        }
        if (effSrcs == 0) {
            return at(effNeed)
        }
        var chance = 0.0
        val srcLost = binomRow(effSrcs, p)
        for (y in srcLost.indices) {
            if (effNeed + cut * y > effReps) break
            val py = srcLost[y]
            if (py > 0.0) {
                chance += py * at(effNeed + cut * y)
            }
        }
        return chance
    }

    /**
     * Spell-loss coverage probability (`brief.go:191-197`):
     * `p` overall loss, `q` conditional loss inside a spell (`q >= p`).
     */
    fun coveredSpells(p: Double, q: Double, cut: Int, need: Int, srcs: Int, reps: Int): Double {
        if (need > 0 || q <= 0.0) {
            return coveredCut(q, cut, need, srcs, reps)
        }
        return 1.0 - (p / q) * (1.0 - coveredCut(q, cut, 0, srcs, reps))
    }

    fun binomRow(n: Int, q: Double): DoubleArray {
        if (q <= 0.0) {
            val row = DoubleArray(n + 1)
            row[0] = 1.0
            return row
        }
        if (q >= 1.0) {
            val row = DoubleArray(n + 1)
            row[n] = 1.0
            return row
        }
        return CCChance.binomRow(n, q)
    }
}

/** Sender-side stripe state (`stripe.go:272`). */
internal class SendStripe(
    val first: Long,
    val on: StreamLane? = null,
    var brief: Boolean = false,
    var beganNanos: Long = 0L
) {
    var span: Long = 0L
    var k: Int = 0
    var members: ArrayList<StreamConn.SentPacket> = ArrayList()
    var size: Int = 0
    var reps: ArrayList<StreamConn.SentPacket> = ArrayList()
    var heard: Int = 0
    var closed: Boolean = false
    var done: Boolean = false
    var touched: Boolean = false

    var block: FECBlock? = null
    var nextR: Int = 0

    var fly: Int = 0
    var must: Int = 0
    var repFly: Int = 0
    var got: Int = 0
    var repGot: Int = 0

    var aim: Double = 0.0
    var ahead: Boolean = false
    var poke: Int = 0
    var queued: Boolean = false
    var tail: Boolean = false

    var longest: Int = 0
    var uncut: Boolean = false
    var rideByNanos: Long = 0L
    var crowded: Boolean = false
    var sooner: Boolean = false
    var beside: Boolean = false
    var burst: Boolean = false

    fun cut(): Int = if (uncut) 1 else 2

    fun missing(): Int = maxOf(k - fly - got, 0)

    fun need(): Int = cut() * missing() - repGot

    fun waited(): Boolean = brief || sooner || size <= StreamStripeConstants.SMALL

    fun sure(): Double =
        if ((brief || beside || size <= StreamStripeConstants.SMALL ||
                (sooner && members.size <= StreamStripeConstants.AT_ONCE)) && !crowded
        ) {
            StreamStripeConstants.CERTAIN
        } else {
            StreamStripeConstants.SURE
        }

    fun settled(): Boolean {
        if (!closed || fly > 0) return false
        if (missing() == 0) return true
        return must == 0 && repFly == 0 && aim == 0.0 && poke == 0
    }
}

internal class RecvSlot(
    val got: Boolean,
    var bytes: ByteArray?,
    val first: Long,
    val index: Int
)

/**
 * 64-entry block-based receiver packet store (`v313.71`, `stream/stripe.go`):
 * - Uses fixed `IN_BLOCK = 64`-entry blocks aligned to `pn ushr 6` (`pn / 64`).
 * - Collapses completely-received zero-retained blocks into the shared immutable [ALL_HERE] singleton
 *   and recycles vacated mutable blocks into a single reusable [spare] block to eliminate GC and
 *   memory-doubling spikes behind packet-loss gaps on mobile.
 * - Releases [spare] and idle block-table storage via [rest].
 */
internal class RecvStore(
    private val maxSpan: Int = StreamStripeConstants.MAX_RECV_SPAN
) {
    companion object {
        const val IN_BLOCK: Int = 64
        private const val BLOCK_SHIFT: Int = 6
        private const val BLOCK_MASK: Long = (IN_BLOCK - 1).toLong()

        /** Shared immutable singleton block representing 64 arrived packets with 0 retained bytes. */
        internal val ALL_HERE = RecvBlock(immutable = true).apply {
            gotMask = -1L
            retained = 0
        }
    }

    internal class RecvBlock(val immutable: Boolean = false) {
        var gotMask: Long = 0L
        var retained: Int = 0
        val slots: Array<RecvSlot?> = if (immutable) emptyArray() else arrayOfNulls(IN_BLOCK)

        fun isWhole(): Boolean {
            if (immutable) return true
            if (gotMask != -1L) return false
            if (retained == 0) return true
            // Verify in case a caller cleared `sl.bytes = null` directly.
            var count = 0
            for (i in 0 until IN_BLOCK) {
                if (slots[i]?.bytes != null) count += 1
            }
            retained = count
            return count == 0
        }

        fun clearForReuse() {
            if (immutable) return
            gotMask = 0L
            retained = 0
            slots.fill(null)
        }
    }

    var base: Long = 0L
        private set
    private var firstBlock: Long = 0L
    private val blocks = ArrayList<RecvBlock?>()
    private var blocksHead: Int = 0
    private var spare: RecvBlock? = null
    var held: Int = 0
        internal set

    val trackedCount: Int
        get() {
            val activeBlocks = blocks.size - blocksHead
            return if (activeBlocks <= 0) 0 else activeBlocks * IN_BLOCK
        }

    internal val hasSpare: Boolean get() = spare != null
    internal val blockTableSize: Int get() = blocks.size - blocksHead

    private fun takeBlock(initialMask: Long): RecvBlock {
        val b = spare?.also { spare = null } ?: RecvBlock()
        b.gotMask = initialMask
        b.retained = 0
        return b
    }

    private fun recycleBlock(b: RecvBlock) {
        if (b === ALL_HERE || b.immutable) return
        b.clearForReuse()
        if (spare == null) {
            spare = b
        }
    }

    /** Unsigned 64-bit block index relative to `base` (v314.03: never truncated to Int before bounds check). */
    internal fun block(pn: Long): Long = (pn ushr BLOCK_SHIFT) - (base ushr BLOCK_SHIFT)

    private fun blockAtIndex(blockIdx: Long): RecvBlock? {
        if (uLT(blockIdx, firstBlock)) return null
        val offLong = blockIdx - firstBlock
        val active = blocks.size - blocksHead
        if (active <= 0 || uGE(offLong, active.toLong())) return null
        return blocks[blocksHead + offLong.toInt()]
    }

    internal fun isBlockAllHere(pn: Long): Boolean {
        if (uLT(pn, base)) return false
        return blockAtIndex(pn ushr BLOCK_SHIFT) === ALL_HERE
    }

    fun advance(w: Long) {
        if (uLE(w, base)) return
        val newFirstBlock = w ushr BLOCK_SHIFT
        val oldFirstBlock = firstBlock
        val active = blocks.size - blocksHead

        if (uGT(newFirstBlock, oldFirstBlock)) {
            val dropBlocksLong = newFirstBlock - oldFirstBlock
            val drop = if (active <= 0) 0 else if (uGE(dropBlocksLong, active.toLong())) active else dropBlocksLong.toInt()
            for (i in 0 until drop) {
                val blk = blocks[blocksHead + i]
                if (blk != null && blk !== ALL_HERE) {
                    for (j in 0 until IN_BLOCK) {
                        val sl = blk.slots[j]
                        if (sl != null) {
                            val b = sl.bytes
                            if (b != null) {
                                held -= b.size
                                sl.bytes = null
                            }
                            blk.slots[j] = null
                        }
                    }
                    recycleBlock(blk)
                }
                blocks[blocksHead + i] = null
            }
            blocksHead += drop
            if (blocksHead >= blocks.size) {
                blocks.clear()
                blocksHead = 0
                held = maxOf(0, held)
            } else if (blocksHead >= 64 && blocksHead >= blocks.size - blocksHead) {
                blocks.subList(0, blocksHead).clear()
                blocksHead = 0
            }
            firstBlock = newFirstBlock
        }

        // Free any slots below `w` inside the current leading block and mark them as arrived.
        val tailOff = (w and BLOCK_MASK).toInt()
        if (tailOff > 0 && blocksHead < blocks.size) {
            val lead = blocks[blocksHead]
            if (lead != null && lead !== ALL_HERE) {
                val startOff = if (newFirstBlock == oldFirstBlock) (base and BLOCK_MASK).toInt() else 0
                for (j in startOff until tailOff) {
                    val sl = lead.slots[j]
                    if (sl != null) {
                        val b = sl.bytes
                        if (b != null) {
                            held -= b.size
                            sl.bytes = null
                            lead.retained = maxOf(0, lead.retained - 1)
                        }
                        lead.slots[j] = null
                    }
                }
                lead.gotMask = lead.gotMask or ((1L shl tailOff) - 1L)
                if (lead.isWhole()) {
                    blocks[blocksHead] = ALL_HERE
                    recycleBlock(lead)
                }
            }
        }
        base = w
    }

    fun got(pn: Long): Boolean {
        if (uLT(pn, base)) return true
        val blk = blockAtIndex(pn ushr BLOCK_SHIFT) ?: return false
        if (blk === ALL_HERE) return true
        val off = (pn and BLOCK_MASK).toInt()
        return (blk.gotMask and (1L shl off)) != 0L
    }

    fun put(pn: Long, bytes: ByteArray?, first: Long, index: Int): Boolean {
        if (uLT(pn, base)) return true
        val spanOff = pn - base
        if (uGE(spanOff, maxSpan.toLong())) return false
        val blockIdx = pn ushr BLOCK_SHIFT
        if (blocks.size == blocksHead) {
            firstBlock = base ushr BLOCK_SHIFT
        }
        if (uLT(blockIdx, firstBlock)) return false
        val bOffLong = blockIdx - firstBlock
        val maxBlocks = (maxSpan.toLong() ushr BLOCK_SHIFT) + 2L
        if (uGE(bOffLong, maxBlocks)) return false
        val bOff = bOffLong.toInt()
        while (blocks.size - blocksHead <= bOff) {
            blocks.add(null)
        }
        val pos = blocksHead + bOff
        var blk = blocks[pos]
        if (blk === ALL_HERE) return true
        if (blk == null) {
            val initMask = if (blockIdx == firstBlock) {
                val leadOff = (base and BLOCK_MASK).toInt()
                if (leadOff == 0) 0L else (1L shl leadOff) - 1L
            } else {
                0L
            }
            blk = takeBlock(initMask)
            blocks[pos] = blk
        }
        val slotOff = (pn and BLOCK_MASK).toInt()
        val bit = 1L shl slotOff
        if ((blk.gotMask and bit) == 0L) {
            blk.gotMask = blk.gotMask or bit
            if (bytes != null) {
                blk.slots[slotOff] = RecvSlot(got = true, bytes = bytes, first = first, index = index)
                blk.retained += 1
                held += bytes.size
            } else if (first != 0L) {
                blk.slots[slotOff] = RecvSlot(got = true, bytes = null, first = first, index = index)
            }
            if (blk.isWhole()) {
                blocks[pos] = ALL_HERE
                recycleBlock(blk)
            }
        }
        return true
    }

    fun slot(pn: Long): RecvSlot? {
        if (uLT(pn, base)) return null
        val blk = blockAtIndex(pn ushr BLOCK_SHIFT) ?: return null
        if (blk === ALL_HERE) return null
        return blk.slots[(pn and BLOCK_MASK).toInt()]
    }

    /** Frees retained payload bytes for `pn` if it belongs to stripe `expectedFirst`. */
    fun freeBytes(pn: Long, expectedFirst: Long) {
        if (uLT(pn, base)) return
        val blk = blockAtIndex(pn ushr BLOCK_SHIFT) ?: return
        if (blk === ALL_HERE) return
        val slotOff = (pn and BLOCK_MASK).toInt()
        val sl = blk.slots[slotOff] ?: return
        if (sl.first == expectedFirst) {
            val b = sl.bytes
            if (b != null) {
                held -= b.size
                sl.bytes = null
                blk.retained = maxOf(0, blk.retained - 1)
            }
            blk.slots[slotOff] = null
        }
    }

    /** Collapses eligible blocks covering `[from, to]` into the shared [ALL_HERE] singleton. */
    fun whole(from: Long, to: Long): Int {
        if (blocksHead >= blocks.size || uLT(to, base)) return 0
        val startBlock = maxOf(firstBlock, from ushr BLOCK_SHIFT)
        val endBlock = to ushr BLOCK_SHIFT
        val active = blocks.size - blocksHead
        var collapsed = 0
        var b = startBlock
        while (uLE(b, endBlock)) {
            if (uGE(b, firstBlock)) {
                val offLong = b - firstBlock
                if (uGE(offLong, active.toLong())) break
                val pos = blocksHead + offLong.toInt()
                val blk = blocks[pos]
                if (blk != null && blk !== ALL_HERE && blk.isWhole()) {
                    blocks[pos] = ALL_HERE
                    recycleBlock(blk)
                    collapsed += 1
                }
            }
            if (b == endBlock) break
            b += 1L
        }
        return collapsed
    }

    /** Collapses all eligible blocks into [ALL_HERE] and returns the total number of [ALL_HERE] blocks. */
    fun whole(): Int {
        var allHereCount = 0
        for (pos in blocksHead until blocks.size) {
            val blk = blocks[pos] ?: continue
            if (blk === ALL_HERE) {
                allHereCount += 1
            } else if (blk.isWhole()) {
                blocks[pos] = ALL_HERE
                recycleBlock(blk)
                allHereCount += 1
            }
        }
        return allHereCount
    }

    /** Releases the reusable [spare] block and trims idle block-table memory when idle. */
    fun rest() {
        spare = null
        while (blocks.size > blocksHead && blocks[blocks.size - 1] == null) {
            blocks.removeAt(blocks.size - 1)
        }
        if (blocksHead >= blocks.size) {
            blocks.clear()
            blocksHead = 0
            blocks.trimToSize()
        } else if (blocksHead > 0) {
            blocks.subList(0, blocksHead).clear()
            blocksHead = 0
        }
    }
}

/** Receiver-side stripe assembly & repairs (`stripe.go:1066`, v314.03 PR #91/#92). */
internal class RecvSet(
    val first: Long,
    var brief: Boolean = false
) {
    var uncut: Boolean = false
    var bare: Boolean = false
    var span: Long = 0L
    var last: Long = 0L
    var end: Long = 0L
    var k: Int = 0
    var e: Int = 0
    var got: Int = 0
    var next: Int = 0
    var path: Int = 0
    var whole: Boolean = false
    var repairs: ArrayList<FECRepair> = ArrayList()
}
