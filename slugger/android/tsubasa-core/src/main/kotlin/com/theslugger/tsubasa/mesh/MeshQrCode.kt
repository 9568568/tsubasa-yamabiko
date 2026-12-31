// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh

/**
 * Clean-room pure-Kotlin ISO/IEC 18004 QR Code generator (Versions 1–13, Byte mode,
 * Error Correction Level M, up to 331 UTF-8 bytes) — exact capacity parity with
 * upstream `yamabiko v313.05` `internal/qr/qr.go` with zero native/third-party deps.
 */
object MeshQrCode {
    const val MAX_BYTES = 331

    data class Matrix(
        val version: Int,
        val size: Int,
        val modules: BooleanArray
    ) {
        operator fun get(x: Int, y: Int): Boolean = modules[y * size + x]

        override fun equals(other: Any?): Boolean =
            this === other || (other is Matrix && version == other.version && size == other.size && modules.contentEquals(other.modules))

        override fun hashCode(): Int = 31 * (31 * version + size) + modules.contentHashCode()
    }

    private data class VersionSpec(
        val version: Int,
        val totalCodewords: Int,
        val ecPerBlock: Int,
        val g1Blocks: Int,
        val g1Data: Int,
        val g2Blocks: Int,
        val g2Data: Int,
        val alignment: IntArray
    ) {
        val dataCapacityBytes: Int get() = g1Blocks * g1Data + g2Blocks * g2Data
        val maxByteModeChars: Int
            get() {
                val countBits = if (version <= 9) 8 else 16
                return (dataCapacityBytes * 8 - 4 - countBits) / 8
            }
    }

    // ISO/IEC 18004 Table 9 (EC Level M) for Versions 1..13 (supports up to 331 byte-mode payload)
    private val SPECS_M = arrayOf(
        VersionSpec(1, 26, 10, 1, 16, 0, 0, intArrayOf()),
        VersionSpec(2, 44, 16, 1, 28, 0, 0, intArrayOf(6, 18)),
        VersionSpec(3, 70, 26, 1, 44, 0, 0, intArrayOf(6, 22)),
        VersionSpec(4, 100, 18, 2, 32, 0, 0, intArrayOf(6, 26)),
        VersionSpec(5, 134, 24, 2, 43, 0, 0, intArrayOf(6, 30)),
        VersionSpec(6, 172, 16, 4, 27, 0, 0, intArrayOf(6, 34)),
        VersionSpec(7, 196, 18, 4, 31, 0, 0, intArrayOf(6, 22, 38)),
        VersionSpec(8, 242, 22, 2, 38, 2, 39, intArrayOf(6, 24, 42)),
        VersionSpec(9, 292, 22, 3, 36, 2, 37, intArrayOf(6, 26, 46)),
        VersionSpec(10, 346, 26, 4, 43, 1, 44, intArrayOf(6, 28, 50)),
        VersionSpec(11, 404, 30, 1, 50, 4, 51, intArrayOf(6, 30, 54)),
        VersionSpec(12, 466, 22, 6, 36, 2, 37, intArrayOf(6, 32, 58)),
        VersionSpec(13, 532, 22, 8, 37, 1, 38, intArrayOf(6, 34, 62))
    )

    // Precomputed 18-bit BCH(18,6) version information words for Versions 7..13
    private val VERSION_INFO = intArrayOf(
        0, 0, 0, 0, 0, 0, 0,
        0x07C94, // v7
        0x085BC, // v8
        0x09A99, // v9
        0x0A4D3, // v10
        0x0BBF6, // v11
        0x0C762, // v12
        0x0D847  // v13
    )

    // Precomputed 15-bit BCH(15,5) format strings for EC Level M (00) + Masks 0..7, XORed with 0x5412
    private val FORMAT_INFO_M = intArrayOf(
        0x5412, 0x5125, 0x5E7C, 0x5B4B, 0x45F9, 0x40CE, 0x4F97, 0x4AA0
    )

    // GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
    private val EXP = IntArray(512)
    private val LOG = IntArray(256)

    init {
        var x = 1
        for (i in 0 until 255) {
            EXP[i] = x
            LOG[x] = i
            x = x shl 1
            if ((x and 0x100) != 0) x = x xor 0x11D
        }
        for (i in 255 until 512) EXP[i] = EXP[i - 255]
    }

    private fun gfMul(a: Int, b: Int): Int =
        if (a == 0 || b == 0) 0 else EXP[LOG[a] + LOG[b]]

    private fun rsGeneratorPoly(degree: Int): IntArray {
        var poly = intArrayOf(1)
        for (i in 0 until degree) {
            val next = IntArray(poly.size + 1)
            val root = EXP[i]
            for (j in poly.indices) {
                next[j] = next[j] xor poly[j]
                next[j + 1] = next[j + 1] xor gfMul(poly[j], root)
            }
            poly = next
        }
        return poly
    }

    private fun rsComputeRemainder(data: ByteArray, ecLen: Int): ByteArray {
        val gen = rsGeneratorPoly(ecLen)
        val rem = IntArray(ecLen)
        for (b in data) {
            val factor = (b.toInt() and 0xFF) xor rem[0]
            System.arraycopy(rem, 1, rem, 0, ecLen - 1)
            rem[ecLen - 1] = 0
            if (factor != 0) {
                for (i in 0 until ecLen) {
                    rem[i] = rem[i] xor gfMul(gen[i + 1], factor)
                }
            }
        }
        return ByteArray(ecLen) { rem[it].toByte() }
    }

    fun encode(text: String): Matrix = encodeBytes(text.toByteArray(Charsets.UTF_8))

    fun encodeBytes(payload: ByteArray): Matrix {
        if (payload.size > MAX_BYTES) {
            throw IllegalArgumentException("qr: payload of ${payload.size} bytes exceeds v13 Level-M limit ($MAX_BYTES)")
        }
        val spec = SPECS_M.firstOrNull { payload.size <= it.maxByteModeChars }
            ?: throw IllegalArgumentException("qr: payload too large (${payload.size} bytes)")
        val codewords = buildFinalCodewords(payload, spec)
        val size = 17 + 4 * spec.version

        val funcMask = BooleanArray(size * size)
        val baseModules = BooleanArray(size * size)
        drawFunctionPatterns(spec, size, baseModules, funcMask)
        placeCodewords(codewords, size, baseModules, funcMask)

        var bestMask = 0
        var bestPenalty = Int.MAX_VALUE
        var bestModules: BooleanArray? = null
        for (mask in 0 until 8) {
            val trial = baseModules.copyOf()
            applyMask(mask, size, trial, funcMask)
            drawFormatInfo(FORMAT_INFO_M[mask], size, trial)
            if (spec.version >= 7) {
                drawVersionInfo(VERSION_INFO[spec.version], size, trial)
            }
            val p = evaluatePenalty(trial, size)
            if (p < bestPenalty) {
                bestPenalty = p
                bestMask = mask
                bestModules = trial
            }
        }
        return Matrix(spec.version, size, bestModules!!)
    }

    private fun buildFinalCodewords(payload: ByteArray, spec: VersionSpec): ByteArray {
        val bits = ArrayList<Boolean>(spec.dataCapacityBytes * 8)
        fun appendBits(value: Int, count: Int) {
            for (i in count - 1 downTo 0) {
                bits.add(((value ushr i) and 1) != 0)
            }
        }
        // Byte mode indicator (0100) + character count
        appendBits(0b0100, 4)
        appendBits(payload.size, if (spec.version <= 9) 8 else 16)
        for (b in payload) appendBits(b.toInt() and 0xFF, 8)

        val capBits = spec.dataCapacityBytes * 8
        val term = minOf(4, capBits - bits.size)
        repeat(term) { bits.add(false) }
        while (bits.size % 8 != 0) bits.add(false)

        val dataBytes = ByteArray(spec.dataCapacityBytes)
        val writtenBytes = bits.size / 8
        for (i in 0 until writtenBytes) {
            var v = 0
            for (b in 0 until 8) {
                v = (v shl 1) or if (bits[i * 8 + b]) 1 else 0
            }
            dataBytes[i] = v.toByte()
        }
        var padIdx = writtenBytes
        var toggle = true
        while (padIdx < dataBytes.size) {
            dataBytes[padIdx++] = (if (toggle) 0xEC else 0x11).toByte()
            toggle = !toggle
        }

        // Split into RS blocks and interleave data + EC codewords
        val totalBlocks = spec.g1Blocks + spec.g2Blocks
        val dataBlocks = ArrayList<ByteArray>(totalBlocks)
        val ecBlocks = ArrayList<ByteArray>(totalBlocks)
        var off = 0
        repeat(spec.g1Blocks) {
            val blk = dataBytes.copyOfRange(off, off + spec.g1Data)
            off += spec.g1Data
            dataBlocks.add(blk)
            ecBlocks.add(rsComputeRemainder(blk, spec.ecPerBlock))
        }
        repeat(spec.g2Blocks) {
            val blk = dataBytes.copyOfRange(off, off + spec.g2Data)
            off += spec.g2Data
            dataBlocks.add(blk)
            ecBlocks.add(rsComputeRemainder(blk, spec.ecPerBlock))
        }

        val out = ByteArray(spec.totalCodewords)
        var pos = 0
        val maxData = maxOf(spec.g1Data, spec.g2Data)
        for (i in 0 until maxData) {
            for (blk in dataBlocks) {
                if (i < blk.size) out[pos++] = blk[i]
            }
        }
        for (i in 0 until spec.ecPerBlock) {
            for (ec in ecBlocks) {
                out[pos++] = ec[i]
            }
        }
        return out
    }

    private fun drawFunctionPatterns(spec: VersionSpec, size: Int, mods: BooleanArray, isFunc: BooleanArray) {
        fun setFunc(x: Int, y: Int, dark: Boolean) {
            if (x in 0 until size && y in 0 until size) {
                val idx = y * size + x
                mods[idx] = dark
                isFunc[idx] = true
            }
        }

        // Timing patterns
        for (i in 0 until size) {
            setFunc(6, i, i % 2 == 0)
            setFunc(i, 6, i % 2 == 0)
        }

        // Finder patterns + separators
        fun drawFinder(cx: Int, cy: Int) {
            for (dy in -4..4) {
                for (dx in -4..4) {
                    val dist = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                    setFunc(cx + dx, cy + dy, dist != 2 && dist != 4)
                }
            }
        }
        drawFinder(3, 3)
        drawFinder(size - 4, 3)
        drawFinder(3, size - 4)

        // Alignment patterns
        val al = spec.alignment
        for (i in al.indices) {
            for (j in al.indices) {
                if ((i == 0 && j == 0) || (i == 0 && j == al.lastIndex) || (i == al.lastIndex && j == 0)) continue
                val cx = al[i]
                val cy = al[j]
                for (dy in -2..2) {
                    for (dx in -2..2) {
                        setFunc(cx + dx, cy + dy, maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy)) != 1)
                    }
                }
            }
        }

        // Reserve format info areas + dark module
        for (i in 0..8) {
            if (i != 6) {
                setFunc(8, i, false)
                setFunc(i, 8, false)
            }
        }
        for (i in 0 until 8) {
            setFunc(size - 1 - i, 8, false)
            setFunc(8, size - 1 - i, false)
        }
        setFunc(8, size - 8, true) // dark module

        // Reserve version info areas for v7..13
        if (spec.version >= 7) {
            for (i in 0 until 6) {
                for (j in 0 until 3) {
                    setFunc(size - 11 + j, i, false)
                    setFunc(i, size - 11 + j, false)
                }
            }
        }
    }

    private fun placeCodewords(codewords: ByteArray, size: Int, mods: BooleanArray, isFunc: BooleanArray) {
        var bitIdx = 0
        val totalBits = codewords.size * 8
        var x = size - 1
        var upward = true
        while (x >= 1) {
            if (x == 6) x -= 1
            for (step in 0 until size) {
                val y = if (upward) size - 1 - step else step
                for (dx in 0..1) {
                    val xx = x - dx
                    val idx = y * size + xx
                    if (!isFunc[idx]) {
                        val dark = if (bitIdx < totalBits) {
                            ((codewords[bitIdx ushr 3].toInt() ushr (7 - (bitIdx and 7))) and 1) != 0
                        } else false
                        mods[idx] = dark
                        bitIdx += 1
                    }
                }
            }
            upward = !upward
            x -= 2
        }
    }

    private fun applyMask(mask: Int, size: Int, mods: BooleanArray, isFunc: BooleanArray) {
        for (y in 0 until size) {
            for (x in 0 until size) {
                val idx = y * size + x
                if (isFunc[idx]) continue
                val invert = when (mask) {
                    0 -> (x + y) % 2 == 0
                    1 -> y % 2 == 0
                    2 -> x % 3 == 0
                    3 -> (x + y) % 3 == 0
                    4 -> ((y / 2) + (x / 3)) % 2 == 0
                    5 -> (x * y) % 2 + (x * y) % 3 == 0
                    6 -> ((x * y) % 2 + (x * y) % 3) % 2 == 0
                    else -> ((x + y) % 2 + (x * y) % 3) % 2 == 0
                }
                if (invert) mods[idx] = !mods[idx]
            }
        }
    }

    private fun drawFormatInfo(bits: Int, size: Int, mods: BooleanArray) {
        for (i in 0..5) mods[i * size + 8] = ((bits ushr i) and 1) != 0
        mods[7 * size + 8] = ((bits ushr 6) and 1) != 0
        mods[8 * size + 8] = ((bits ushr 7) and 1) != 0
        mods[8 * size + 7] = ((bits ushr 8) and 1) != 0
        for (i in 9..14) mods[8 * size + (14 - i)] = ((bits ushr i) and 1) != 0

        for (i in 0..7) mods[8 * size + (size - 1 - i)] = ((bits ushr i) and 1) != 0
        for (i in 8..14) mods[(size - 15 + i) * size + 8] = ((bits ushr i) and 1) != 0
        mods[(size - 8) * size + 8] = true
    }

    private fun drawVersionInfo(bits: Int, size: Int, mods: BooleanArray) {
        for (i in 0 until 18) {
            val dark = ((bits ushr i) and 1) != 0
            val a = size - 11 + (i % 3)
            val b = i / 3
            mods[b * size + a] = dark
            mods[a * size + b] = dark
        }
    }

    private fun evaluatePenalty(mods: BooleanArray, size: Int): Int {
        var score = 0
        // Rule 1: adjacent runs >= 5
        for (y in 0 until size) {
            var runColor = mods[y * size]
            var runLen = 1
            for (x in 1 until size) {
                val c = mods[y * size + x]
                if (c == runColor) {
                    runLen += 1
                    if (runLen == 5) score += 3 else if (runLen > 5) score += 1
                } else {
                    runColor = c
                    runLen = 1
                }
            }
        }
        for (x in 0 until size) {
            var runColor = mods[x]
            var runLen = 1
            for (y in 1 until size) {
                val c = mods[y * size + x]
                if (c == runColor) {
                    runLen += 1
                    if (runLen == 5) score += 3 else if (runLen > 5) score += 1
                } else {
                    runColor = c
                    runLen = 1
                }
            }
        }
        // Rule 2: 2x2 uniform blocks
        for (y in 0 until size - 1) {
            for (x in 0 until size - 1) {
                val c = mods[y * size + x]
                if (c == mods[y * size + x + 1] && c == mods[(y + 1) * size + x] && c == mods[(y + 1) * size + x + 1]) {
                    score += 3
                }
            }
        }
        // Rule 3: finder-like 1:1:3:1:1 patterns
        fun countFinderLike(get: (Int) -> Boolean): Int {
            var pen = 0
            for (i in 0..size - 11) {
                val p1 = get(i) && !get(i + 1) && get(i + 2) && get(i + 3) && get(i + 4) && !get(i + 5) && get(i + 6) &&
                    !get(i + 7) && !get(i + 8) && !get(i + 9) && !get(i + 10)
                val p2 = !get(i) && !get(i + 1) && !get(i + 2) && !get(i + 3) && get(i + 4) && !get(i + 5) &&
                    get(i + 6) && get(i + 7) && get(i + 8) && !get(i + 9) && get(i + 10)
                if (p1 || p2) pen += 40
            }
            return pen
        }
        for (y in 0 until size) score += countFinderLike { x -> mods[y * size + x] }
        for (x in 0 until size) score += countFinderLike { y -> mods[y * size + x] }

        // Rule 4: dark/light balance
        var dark = 0
        for (m in mods) if (m) dark += 1
        val total = size * size
        val k = kotlin.math.abs(dark * 20 - total * 10) / total
        score += k * 10
        return score
    }
}
