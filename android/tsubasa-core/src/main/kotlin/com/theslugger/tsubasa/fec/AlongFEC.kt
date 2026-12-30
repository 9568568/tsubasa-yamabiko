// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.fec

/**
 * Interleaved / streaming UDP FEC (`CapAlong`, bit 17) matching Go `tsubasa/internal/fec/along.go`
 * bit-for-bit:
 * - 16-bit `how` descriptor: `v = [15:10]` (6-bit reach mantissa/exp), `thin = [9:7]` (stride `2^t`),
 *   `seed_id = [6:0]` (repair index within same `last`).
 * - `AlongPicks.pick(how, last)` selects all `near = min(reach, 32)` newest packets plus one packet
 *   per `2^thin` far turn via SplitMix64 (`genCoeffsMixed`) seeded by `repairSeed(last, how)`.
 * - `AlongSent`: dynamic power-of-2 ring (`64..4096`, `400ms` retention) with thin-stride budgeting.
 * - `AlongCame`: on-the-fly Gauss-Jordan reduced row-echelon streaming decoder (`near(n, 24/16)`).
 */
object AlongHow {
    const val NEWEST = 32
    const val KEEP_LEAST = 64
    const val KEEP_MOST = 4096
    const val KEEP_FOR_NANOS = 400_000_000L // 400ms
    const val LACK_MOST = 512

    /** Decodes 6-bit `v` (`0..63`) to window reach (`0..960`). */
    fun reachOfV(vRaw: Int): Int {
        val v = vRaw and 0x3F
        if (v < 16) return v
        return (8 + (v and 7)) shl ((v ushr 3) - 1)
    }

    /** Decodes `how` (`[15:10]=v`) to window reach. */
    fun reach(how: Int): Int = reachOfV((how ushr 10) and 0x3F)

    /** Decodes `how` (`[9:7]=thin`) to thinning exponent `0..7` (stride `2^thin`). */
    fun thin(how: Int): Int = (how ushr 7) and 0x07

    /** Decodes `how` (`[6:0]=seed_id`) to seed id `0..127`. */
    fun seedId(how: Int): Int = how and 0x7F

    /** Encodes `(v, thin, seedId)` into a 16-bit `how` descriptor. */
    fun encode(v: Int, thin: Int, seedId: Int): Int =
        ((v and 0x3F) shl 10) or ((thin and 0x07) shl 7) or (seedId and 0x7F)

    /** Returns the largest 6-bit `v` whose `reachOfV(v) <= k`. */
    fun vFor(k: Int): Int {
        if (k <= 0) return 0
        if (k < 16) return k
        var best = 16
        for (v in 16..63) {
            if (reachOfV(v) <= k) best = v else break
        }
        return best
    }
}

data class AlongPickResult(
    val count: Int,
    val back: IntArray,
    val coeffs: ByteArray
)

object AlongPicks {
    /**
     * Deterministically selects `n = near + far` source offsets (`back[0..n-1]`, newest first)
     * and non-zero GF(256) coefficients (`coeffs[0..n-1]`) for `(how, last)`.
     */
    fun pick(how: Int, last: Int): AlongPickResult {
        val r = AlongHow.reach(how)
        val t = AlongHow.thin(how)
        val near = minOf(r, AlongHow.NEWEST)
        val far = if (r > near) (r - near) ushr t else 0
        val n = near + far
        if (n == 0) {
            return AlongPickResult(0, IntArray(0), ByteArray(0))
        }
        val seed = FECEncoder.repairSeed(last.toLong() and 0xFFFFL, how and 0xFFFF)
        val buf = GF256.genCoeffsMixed(seed, n + far)
        val back = IntArray(n)
        val coeffs = ByteArray(n)
        for (i in 0 until near) {
            back[i] = i
            coeffs[i] = buf[i]
        }
        for (i in 0 until far) {
            val which = buf[n + i].toInt() and 0xFF
            back[near + i] = near + (i shl t) + (which ushr (8 - t))
            coeffs[near + i] = buf[near + i]
        }
        return AlongPickResult(n, back, coeffs)
    }
}

/**
 * Sender-side sliding source ring and streaming repair generator (`fec.Sent`).
 */
class AlongSent {
    private class Slot(
        var n: Long = -1L,
        var data: ByteArray? = null,
        var atNanos: Long = 0L
    )

    private var ring: Array<Slot>? = null
    private var firstN: Long = 0L
    private var nextN: Long = 0L
    private var count: Int = 0
    private var lastRepairN: Long = -1L
    private var seedId: Int = 0
    private var scratchSyms: Array<ByteArray?>? = null
    private var scratchHdr: ByteArray? = null

    val nextNum: Long get() = nextN
    val firstNum: Long get() = firstN
    val hasRing: Boolean get() = ring != null
    val heldCount: Int get() = count

    /** Advances `first` past `n` (`first = max(first, n + 1)`) so oversized older sources are skipped (PR #80/#81). */
    fun pass(n: Long) {
        if (n + 1L > firstN) {
            firstN = n + 1L
        }
    }

    fun add(inner: ByteArray, nowNanos: Long = System.nanoTime()): Long {
        var r = ring
        if (r == null) {
            r = Array(AlongHow.KEEP_LEAST) { Slot() }
            ring = r
        }
        val n = nextN
        val idx = (n and (r.size - 1).toLong()).toInt()
        val cur = r[idx]
        if (cur.data != null && (nowNanos - cur.atNanos) < AlongHow.KEEP_FOR_NANOS && r.size < AlongHow.KEEP_MOST) {
            growLocked()
            r = ring!!
        }
        val slot = r[(n and (r.size - 1).toLong()).toInt()]
        slot.n = n
        slot.data = inner.copyOf()
        slot.atNanos = nowNanos
        nextN = n + 1L
        if (count < r.size) count += 1
        return n
    }

    private fun growLocked() {
        val old = ring ?: return
        val newCap = minOf(old.size * 2, AlongHow.KEEP_MOST)
        if (newCap <= old.size) return
        val next = Array(newCap) { Slot() }
        val mask = (newCap - 1).toLong()
        for (s in old) {
            if (s.data != null && s.n >= 0L) {
                val dst = next[(s.n and mask).toInt()]
                dst.n = s.n
                dst.data = s.data
                dst.atNanos = s.atNanos
            }
        }
        ring = next
    }

    /** Counts buffered source packets sent at or after `cutoffNanos`. */
    fun since(cutoffNanos: Long): Int {
        val r = ring ?: return 0
        if (nextN == 0L) return 0
        val mask = (r.size - 1).toLong()
        var n = nextN - 1L
        var c = 0
        val limit = minOf(count, r.size)
        while (c < limit && n >= firstN) {
            val sl = r[(n and mask).toInt()]
            if (sl.n != n || sl.data == null || sl.atNanos < cutoffNanos) break
            c += 1
            n -= 1L
        }
        return c
    }

    /** Returns how many contiguous source packets ending at `last` exist in the ring at or above `first`. */
    fun availableEndingAt(last: Long): Int {
        val r = ring ?: return 0
        if (last < firstN || last >= nextN) return 0
        val mask = (r.size - 1).toLong()
        val limit = minOf(r.size, (last - firstN + 1L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt())
        var c = 0
        while (c < limit) {
            val num = last - c.toLong()
            val sl = r[(num and mask).toInt()]
            if (sl.n != num || sl.data == null) break
            c += 1
        }
        return c
    }

    /**
     * Generates a streaming repair covering up to `k` sources ending at `last` (`last` defaults to `nextN - 1`),
     * thinning older packets as needed to keep per-packet read cost within `reads` at redundancy `share`.
     * Returns `(how, coded)` or `null` if no sources exist at `last`.
     */
    fun repair(
        last: Long,
        k: Int,
        share: Double = 0.25,
        reads: Int = 32
    ): Pair<Int, ByteArray>? {
        val r = ring ?: return null
        val avail = availableEndingAt(last)
        if (avail <= 0 || k <= 0) return null
        val clampedK = minOf(k, avail, 960)
        val v = AlongHow.vFor(clampedK)
        val reach = AlongHow.reachOfV(v)
        if (reach <= 0) return null

        // Choose thinning exponent so older packets' read cost fits `reads`
        var thin = 0
        if (reach > AlongHow.NEWEST && reads > 0 && share > 0.0) {
            val farLen = reach - AlongHow.NEWEST
            // Expected reads per far packet ~= share * farLen / 2^thin
            while (thin < 7 && (share * (farLen ushr thin).toDouble()) > reads.toDouble()) {
                thin += 1
            }
        }
        if (last != lastRepairN) {
            lastRepairN = last
            seedId = 0
        }
        val id = seedId and 0x7F
        seedId = (seedId + 1) and 0x7F

        val how = AlongHow.encode(v, thin, id)
        val picks = AlongPicks.pick(how, (last and 0xFFFFL).toInt())
        if (picks.count <= 0) return null

        val mask = (r.size - 1).toLong()
        var maxE = 0
        var syms = scratchSyms
        if (syms == null || syms.size < picks.count) {
            syms = arrayOfNulls(picks.count)
            scratchSyms = syms
        }
        for (j in 0 until picks.count) {
            val srcN = last - picks.back[j].toLong()
            if (srcN < firstN) return null
            val sl = r[(srcN and mask).toInt()]
            val data = if (sl.n == srcN) sl.data else null
            if (data == null) return null
            syms[j] = data
            val e = data.size + FECConstants.SYM_LEN_HDR
            if (e > maxE) maxE = e
        }
        if (maxE < FECConstants.SYM_LEN_HDR) return null

        val coded = ByteArray(maxE)
        val hdr = scratchHdr ?: ByteArray(FECConstants.SYM_LEN_HDR).also { scratchHdr = it }
        for (j in 0 until picks.count) {
            val c = picks.coeffs[j].toInt() and 0xFF
            val s = syms[j]!!
            syms[j] = null // avoid retaining payload references in scratch array
            if (c == 0) continue
            val sLen = s.size
            hdr[0] = (sLen ushr 8).toByte()
            hdr[1] = sLen.toByte()
            GF256.addMul(coded, 0, hdr, 0, FECConstants.SYM_LEN_HDR, c)
            if (sLen > 0) {
                GF256.addMul(coded, FECConstants.SYM_LEN_HDR, s, 0, sLen, c)
            }
        }
        return how to coded
    }

    /** Releases the ring buffer and scratch arrays after idle timeout (`alongKeep = 400ms`, PR #77). */
    fun forget() {
        ring = null
        count = 0
        firstN = nextN
        scratchSyms = null
        scratchHdr = null
    }
}

/**
 * Receiver-side streaming Gauss-Jordan decoder (`fec.Came`).
 */
class AlongCame {
    companion object {
        private const val BASE_TOP = (1L shl 24) - 1L
        private const val BASE_LOW = 1L shl 24
    }

    data class Lacking(val n: Long, val sinceNanos: Long)

    data class SourceResult(
        val first: Boolean,
        val lateNanos: Long,
        val recovered: List<ByteArray>
    )

    private class RingSlot(
        var n: Long = -1L,
        var has: Boolean = false,
        var data: ByteArray? = null,
        var atNanos: Long = 0L
    )

    private class Row(
        var of: LongArray,
        var c: ByteArray,
        var b: ByteArray
    )

    private var ring: Array<RingSlot> = Array(AlongHow.KEEP_LEAST) { RingSlot() }
    private var top: Long = BASE_TOP
    private var low: Long = BASE_LOW
    private val lack = ArrayList<Lacking>()
    private val rows = ArrayList<Row>()

    val newestNum: Long get() = top
    val missingCount: Int get() = lack.size

    /** Returns a snapshot of currently missing source numbers (ascending). */
    fun missing(): List<Lacking> = ArrayList(lack)

    /** Unwraps a `bits`-wide modular sequence number relative to `top`. */
    fun near(n: Long, bits: Int): Long {
        val shift = 32 - bits
        val by = (((n - top).toInt()) shl shift) shr shift
        return top + by.toLong()
    }

    /** Processes an arriving `TypeSource (0x17)` inner frame with 24-bit wire sequence `n24`. */
    fun source(n24: Long, payload: ByteArray, nowNanos: Long = System.nanoTime()): SourceResult {
        val at = near(n24 and 0xFF_FFFFL, 24)
        if (at > top) {
            if (at - top > AlongHow.LACK_MOST.toLong()) {
                settle(at - AlongHow.LACK_MOST.toLong())
            }
            var m = top + 1L
            while (m < at) {
                addLack(m, nowNanos)
                m += 1L
            }
            top = at
            store(at, payload, nowNanos)
            return SourceResult(first = true, lateNanos = 0L, recovered = emptyList())
        }

        val sl = slotOf(at)
        if (sl.n == at && sl.has) {
            return SourceResult(first = false, lateNanos = 0L, recovered = emptyList())
        }
        val lackIdx = findLack(at)
        if (lackIdx < 0) {
            // Already settled or evicted -> deliver without solving
            return SourceResult(first = true, lateNanos = 0L, recovered = emptyList())
        }
        val lateNanos = maxOf(0L, nowNanos - lack[lackIdx].sinceNanos)
        lack.removeAt(lackIdx)
        store(at, payload, nowNanos)

        // Substitute `at` out of every row mentioning it
        val loose = ArrayList<Row>()
        var i = 0
        while (i < rows.size) {
            val r = rows[i]
            val pos = findInSorted(r.of, at)
            if (pos < 0) {
                i += 1
                continue
            }
            val coeff = r.c[pos].toInt() and 0xFF
            addSymbolToRow(r, payload, coeff)
            removeVarAt(r, pos)
            if (r.of.isEmpty()) {
                rows.removeAt(i)
                continue
            }
            if (pos == 0) {
                rows.removeAt(i)
                loose.add(r)
            } else {
                i += 1
            }
        }
        for (lr in loose) {
            put(lr)
        }
        val rec = found(nowNanos)
        return SourceResult(first = true, lateNanos = lateNanos, recovered = rec)
    }

    /** Processes an arriving `TypeRepair (0x18)` frame with 16-bit `last16` and 16-bit `how`. */
    fun repair(last16: Int, how: Int, coded: ByteArray, nowNanos: Long = System.nanoTime()): List<ByteArray> {
        val k = AlongHow.reach(how)
        if (k < 1 || coded.size < FECConstants.SYM_LEN_HDR) return emptyList()
        val end = near(last16.toLong() and 0xFFFFL, 16)
        if (end > top + AlongHow.LACK_MOST.toLong() || end < low) return emptyList()

        upTo(end, nowNanos)

        val minN = end + 1L - k.toLong()
        if (!hasLackInRange(minN, end)) return emptyList()

        val picks = AlongPicks.pick(how, last16 and 0xFFFF)
        if (picks.count <= 0) return emptyList()

        val b = coded.copyOf()
        val unkN = ArrayList<Long>()
        val unkC = ArrayList<Byte>()

        for (j in 0 until picks.count) {
            val srcN = end - picks.back[j].toLong()
            val coeff = picks.coeffs[j].toInt() and 0xFF
            val sl = slotOf(srcN)
            if (sl.n == srcN && sl.has && sl.data != null) {
                addSymbolInto(b, sl.data!!, coeff)
            } else {
                if (srcN < low || findLack(srcN) < 0) {
                    // Referenced source was evicted or settled while missing -> discard repair
                    return emptyList()
                }
                unkN.add(srcN)
                unkC.add(coeff.toByte())
            }
        }
        if (unkN.isEmpty()) return emptyList()

        // Reverse unknowns to ascending order (`picks` is newest-first)
        val m = unkN.size
        val ofArr = LongArray(m)
        val cArr = ByteArray(m)
        for (i in 0 until m) {
            ofArr[i] = unkN[m - 1 - i]
            cArr[i] = unkC[m - 1 - i]
        }
        put(Row(ofArr, cArr, b))
        return found(nowNanos)
    }

    /** Settles any missing sources with `sinceNanos <= cutoffNanos` (`GiveUp(now - 400ms)`). */
    fun giveUp(cutoffNanos: Long) {
        var limit = low
        var changed = false
        for (item in lack) {
            if (item.sinceNanos <= cutoffNanos) {
                limit = item.n + 1L
                changed = true
            } else {
                break
            }
        }
        if (changed) {
            settle(limit)
        }
    }

    private fun upTo(end: Long, nowNanos: Long) {
        if (end <= top) return
        if (end - top > AlongHow.LACK_MOST.toLong()) {
            settle(end - AlongHow.LACK_MOST.toLong())
        }
        var m = top + 1L
        while (m <= end) {
            addLack(m, nowNanos)
            m += 1L
        }
        top = end
    }

    private fun addLack(n: Long, nowNanos: Long) {
        if (lack.size >= AlongHow.LACK_MOST) {
            val oldest = lack.first().n
            settle(oldest + 1L)
        }
        lack.add(Lacking(n, nowNanos))
    }

    private fun settle(newLow: Long) {
        if (newLow <= low) return
        low = newLow
        var dropLack = 0
        while (dropLack < lack.size && lack[dropLack].n < newLow) {
            dropLack += 1
        }
        if (dropLack > 0) {
            lack.subList(0, dropLack).clear()
        }
        val it = rows.iterator()
        while (it.hasNext()) {
            val r = it.next()
            if (r.of.isEmpty() || r.of[0] < newLow) {
                it.remove()
            }
        }
    }

    private fun slotOf(n: Long): RingSlot = ring[(n and (ring.size - 1).toLong()).toInt()]

    private fun store(n: Long, payload: ByteArray, nowNanos: Long) {
        var idx = (n and (ring.size - 1).toLong()).toInt()
        val cur = ring[idx]
        if (cur.has && cur.n != n && (nowNanos - cur.atNanos) < AlongHow.KEEP_FOR_NANOS && ring.size < AlongHow.KEEP_MOST) {
            growRing()
            idx = (n and (ring.size - 1).toLong()).toInt()
        }
        val sl = ring[idx]
        sl.n = n
        sl.has = true
        sl.data = payload.copyOf()
        sl.atNanos = nowNanos
    }

    private fun growRing() {
        val old = ring
        val newCap = minOf(old.size * 2, AlongHow.KEEP_MOST)
        if (newCap <= old.size) return
        val next = Array(newCap) { RingSlot() }
        val mask = (newCap - 1).toLong()
        for (s in old) {
            if (s.has) {
                val dst = next[(s.n and mask).toInt()]
                dst.n = s.n
                dst.has = true
                dst.data = s.data
                dst.atNanos = s.atNanos
            }
        }
        ring = next
    }

    private fun findLack(n: Long): Int {
        var lo = 0
        var hi = lack.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val v = lack[mid].n
            when {
                v < n -> lo = mid + 1
                v > n -> hi = mid - 1
                else -> return mid
            }
        }
        return -1
    }

    private fun hasLackInRange(loN: Long, hiN: Long): Boolean {
        if (lack.isEmpty()) return false
        var lo = 0
        var hi = lack.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (lack[mid].n < loN) lo = mid + 1 else hi = mid
        }
        return lo < lack.size && lack[lo].n <= hiN
    }

    private fun findInSorted(arr: LongArray, target: Long): Int {
        var lo = 0
        var hi = arr.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val v = arr[mid]
            when {
                v < target -> lo = mid + 1
                v > target -> hi = mid - 1
                else -> return mid
            }
        }
        return -1
    }

    private fun addSymbolToRow(r: Row, payload: ByteArray, coeff: Int) {
        val need = payload.size + FECConstants.SYM_LEN_HDR
        if (r.b.size < need) {
            r.b = r.b.copyOf(need)
        }
        addSymbolInto(r.b, payload, coeff)
    }

    private fun addSymbolInto(b: ByteArray, payload: ByteArray, coeff: Int) {
        val uc = coeff and 0xFF
        if (uc == 0) return
        val len = payload.size
        val hdr = byteArrayOf((len ushr 8).toByte(), len.toByte())
        GF256.addMul(b, 0, hdr, 0, FECConstants.SYM_LEN_HDR, uc)
        val n = minOf(len, b.size - FECConstants.SYM_LEN_HDR)
        if (n > 0) {
            GF256.addMul(b, FECConstants.SYM_LEN_HDR, payload, 0, n, uc)
        }
    }

    private fun removeVarAt(r: Row, pos: Int) {
        val m = r.of.size - 1
        val newOf = LongArray(m)
        val newC = ByteArray(m)
        if (pos > 0) {
            System.arraycopy(r.of, 0, newOf, 0, pos)
            System.arraycopy(r.c, 0, newC, 0, pos)
        }
        if (pos < m) {
            System.arraycopy(r.of, pos + 1, newOf, pos, m - pos)
            System.arraycopy(r.c, pos + 1, newC, pos, m - pos)
        }
        r.of = newOf
        r.c = newC
    }

    /** Eliminates `src` (whose leading pivot is `src.of[0]` with `src.c[0] == 1`) from `dst` using factor `f`. */
    private fun eliminate(dst: Row, src: Row, f: Int) {
        val uf = f and 0xFF
        if (uf == 0) return
        if (dst.b.size < src.b.size) {
            dst.b = dst.b.copyOf(src.b.size)
        }
        GF256.addMul(dst.b, 0, src.b, 0, src.b.size, uf)

        // Merge-subtract sorted variable lists `dst.of` and `src.of`
        val aOf = dst.of; val aC = dst.c
        val bOf = src.of; val bC = src.c
        val outOf = LongArray(aOf.size + bOf.size)
        val outC = ByteArray(aOf.size + bOf.size)
        var i = 0; var j = 0; var k = 0
        while (i < aOf.size && j < bOf.size) {
            val ai = aOf[i]; val bj = bOf[j]
            when {
                ai < bj -> {
                    outOf[k] = ai; outC[k] = aC[i]; k += 1; i += 1
                }
                bj < ai -> {
                    val v = GF256.mul(bC[j].toInt() and 0xFF, uf)
                    if (v != 0) {
                        outOf[k] = bj; outC[k] = v.toByte(); k += 1
                    }
                    j += 1
                }
                else -> {
                    val v = (aC[i].toInt() and 0xFF) xor GF256.mul(bC[j].toInt() and 0xFF, uf)
                    if (v != 0) {
                        outOf[k] = ai; outC[k] = v.toByte(); k += 1
                    }
                    i += 1; j += 1
                }
            }
        }
        while (i < aOf.size) {
            outOf[k] = aOf[i]; outC[k] = aC[i]; k += 1; i += 1
        }
        while (j < bOf.size) {
            val v = GF256.mul(bC[j].toInt() and 0xFF, uf)
            if (v != 0) {
                outOf[k] = bOf[j]; outC[k] = v.toByte(); k += 1
            }
            j += 1
        }
        dst.of = outOf.copyOf(k)
        dst.c = outC.copyOf(k)
    }

    /** Inserts `r` maintaining reduced row-echelon invariant (unique pivots with `c[0] == 1`). */
    private fun put(r: Row) {
        // Forward-eliminate existing pivots from `r`
        for (o in rows) {
            if (r.of.isEmpty()) return
            val pivot = o.of[0]
            val pos = findInSorted(r.of, pivot)
            if (pos >= 0) {
                eliminate(r, o, r.c[pos].toInt() and 0xFF)
            }
        }
        if (r.of.isEmpty()) return
        val leadC = r.c[0].toInt() and 0xFF
        if (leadC != 1) {
            val inv = GF256.inv(leadC)
            GF256.scale(r.c, inv)
            GF256.scale(r.b, inv)
        }
        val newPivot = r.of[0]
        // Back-eliminate `newPivot` from every existing row
        for (o in rows) {
            val pos = findInSorted(o.of, newPivot)
            if (pos >= 0) {
                eliminate(o, r, o.c[pos].toInt() and 0xFF)
            }
        }
        rows.add(r)
    }

    /** Extracts all solved rows (`of.size == 1`), ascending by source number, stores & returns them. */
    private fun found(nowNanos: Long): List<ByteArray> {
        val solved = ArrayList<Pair<Long, ByteArray>>()
        var i = 0
        while (i < rows.size) {
            val r = rows[i]
            if (r.of.size == 1) {
                rows.removeAt(i)
                val n = r.of[0]
                if (r.b.size >= FECConstants.SYM_LEN_HDR) {
                    val len = ((r.b[0].toInt() and 0xFF) shl 8) or (r.b[1].toInt() and 0xFF)
                    if (FECConstants.SYM_LEN_HDR + len <= r.b.size) {
                        val payload = r.b.copyOfRange(FECConstants.SYM_LEN_HDR, FECConstants.SYM_LEN_HDR + len)
                        solved.add(n to payload)
                    }
                }
            } else {
                i += 1
            }
        }
        if (solved.isEmpty()) return emptyList()
        solved.sortBy { it.first }
        val out = ArrayList<ByteArray>(solved.size)
        for ((n, payload) in solved) {
            val idx = findLack(n)
            if (idx >= 0) lack.removeAt(idx)
            store(n, payload, nowNanos)
            out.add(payload)
        }
        return out
    }
}
