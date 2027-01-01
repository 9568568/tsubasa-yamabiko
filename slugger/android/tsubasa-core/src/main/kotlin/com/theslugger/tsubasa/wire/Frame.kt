// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.wire

import java.io.ByteArrayOutputStream

/**
 * Wire Protocol v2 inner frame types (low 6 bits of `plain[0]`).
 * Legacy v1 frames (`0x06`, `0x09`, `0x0A`, `0x0B`, `0x0C`, `0x10`) are removed.
 */
enum class FrameType(val code: Byte) {
    NONE(0x00),
    DATA(0x01),
    FRAG(0x02),
    KEEPALIVE(0x03),
    PROBE_REQ(0x04),
    PROBE(0x05),
    FEC_DATA(0x07),
    FEC_REPAIR(0x08),
    NACK(0x0D),
    KEM(0x0E),
    STREAM(0x0F),
    MAP(0x11),
    VIA(0x12),
    STREAM_SHORT(0x13),
    DATA_SHORT(0x14),
    FEC_DATA_SHORT(0x15),
    FEC_REPAIR_SHORT(0x16),
    SOURCE(0x17),
    REPAIR(0x18);

    companion object {
        private val byCode = entries.associateBy { it.code }
        fun fromCode(b: Byte): FrameType? = byCode[b]
        fun canonical(b: Byte): FrameType? = when (val ft = byCode[b]) {
            STREAM_SHORT -> STREAM
            DATA_SHORT -> DATA
            FEC_DATA_SHORT -> FEC_DATA
            FEC_REPAIR_SHORT -> FEC_REPAIR
            else -> ft
        }
    }
}

open class FrameException(message: String) : Exception(message)

class UnknownFrameTypeException(val typeCode: Int) :
    FrameException("frame: unknown type 0x%02x".format(typeCode and 0xFF))

data class ProbeSpec(val size: Int, val count: Int)
data class NackEntry(val gen: Long, val have: Int, val tryNum: Int)

data class AckPayload(
    val path: Int,
    val ctr: Long,
    val packets: Long,
    val bytes: Long,
    val recvAtMicros: Long,
    val holdMicros: Long,
    val came0: Long = 0L,
    val came1: Long = 0L,
    val hasCame: Boolean = false
)

data class SplitFieldsResult(
    val body: ByteArray,
    val fields: ByteArray,
    val want: Boolean
)

data class NextFieldResult(
    val tag: Int,
    val value: ByteArray,
    val nextOffset: Int
)

class ParsedFrame(val type: FrameType) {
    var short: Boolean = false
    var data: ByteArray = ByteArray(0)
    var seq: Long = 0L // UInt32
    var msgID: Int = 0
    var off: Int = 0
    var total: Int = 0

    var gen: Long = 0L
    var probeSize: Int = 0
    var specs: List<ProbeSpec> = emptyList()

    var fecGen: Long = 0L
    var fecIdx: Int = 0
    var fecK: Int = 0
    var fecE: Int = 0
    var fecSeed: Long = 0L
    var nacks: List<NackEntry> = emptyList()

    var token: Long = 0L // UInt32
    var keep: Int = 0
    var anew: Boolean = false

    var kemKind: Int = 0
    var kemN: Int = 0
    var kemIdx: Int = 0
    var kemSeed: Long = 0L

    // CapAlong (`0x17` SOURCE, `0x18` REPAIR)
    var sourceNum: Long = 0L
    var repairLast: Int = 0
    var repairHow: Int = 0

    // Mesh (`0x11` MAP, `0x12` VIA)
    var mapMessages: List<ByteArray> = emptyList()
    var viaNode: ByteArray = ByteArray(0)
    var viaHow: Int = 0
}

object FrameCodec {
    // First-byte flags (Wire Protocol v2)
    const val FLAG_FIELDS: Int = 0x80
    const val FLAG_WANT: Int = 0x40
    const val TYPE_BITS: Int = 0x3F

    // Trailing TLV field tags (`frame.go:58-97`)
    const val FIELD_REPORT: Int = 0x01
    const val FIELD_SEEN: Int = 0x02
    const val FIELD_WANT_HOPS: Int = 0x03
    const val FIELD_HOPS: Int = 0x04

    const val FIELD_FEC: Int = 0x10
    const val FIELD_SHAPE: Int = 0x11
    const val FIELD_CARRY: Int = 0x12
    const val FIELD_PORTS: Int = 0x13
    const val FIELD_ADDRS4: Int = 0x14
    const val FIELD_ADDRS6: Int = 0x15
    const val FIELD_PLACE: Int = 0x16
    const val FIELD_EVERY: Int = 0x17
    const val FIELD_HAVE: Int = 0x18
    const val FIELD_FROM: Int = 0x19
    const val FIELD_CREDIT: Int = 0x1A
    const val FIELD_LINE: Int = 0x1B
    const val FIELD_KNOCK: Int = 0x1C
    const val FIELD_KNOCKED: Int = 0x1D

    const val FIELD_DECL_LO: Int = FIELD_FEC
    const val FIELD_DECL_HI: Int = FIELD_KNOCKED

    const val HOP_LEN = 13
    const val ACK_LEN = 37 // path(1) + ctr(8) + pkts(8) + bytes(8) + recvAt(8) + hold(4)
    const val CAME_LEN = 16 // came[0] u64 BE + came[1] u64 BE
    const val ACK_CAME_LEN = ACK_LEN + CAME_LEN // 53

    // Inner frame header lengths
    const val DATA_HDR = 7
    const val FRAG_HDR = 13
    const val PROBE_REQ_HDR = 6
    const val PROBE_HDR = 7
    const val FEC_DATA_HDR = 7
    const val FEC_REPAIR_HDR = 13
    const val NACK_HDR = 2
    const val NACK_ENTRY_LEN = 7
    const val KEM_HDR = 9
    const val STREAM_HDR = 7
    const val VIA_HDR = 12 // 0x12 | len u16 | node[8] | how u8
    const val MAP_ROOM = 1100

    // Cap312 short-frame header lengths
    const val STREAM_SHORT_HDR = 2
    const val DATA_SHORT_HDR = 4
    const val FEC_DATA_SHORT_HDR = 4
    const val FEC_REPAIR_SHORT_HDR = 5

    // CapAlong streaming FEC header lengths
    const val SOURCE_HDR = 4 // 0x17 | n[23:0]
    const val REPAIR_HDR = 5 // 0x18 | last[15:0] | how[15:0]

    // TypeVia `how` flags (`v313_mesh_spec.md` §1.4.1)
    const val VIA_TO_MAKER = 1 shl 0
    const val VIA_PASSED_ON = 1 shl 1

    // FieldCarry flags (`link/fields.go`)
    const val CARRY_ALONE = 0x80
    const val CARRY_FEW = 0x40

    const val FEC_CFG_HARQ = 1 shl 0
    const val FEC_CFG_REST = 1 shl 1
    const val FEC_CFG_KEEP = 1 shl 2
    const val FEC_CFG_WIDE = 1 shl 3

    const val KEEP_MOVED = 1
    const val KEEP_OVER = 2
    const val MAX_PORTS = 64

    // KEM frame kinds (`frame.go`: CapPQ ML-KEM-768 two-step exchange)
    const val KEM_KEY_SOURCE = 1
    const val KEM_KEY_REPAIR = 2
    const val KEM_CIPHER_SOURCE = 3
    const val KEM_CIPHER_REPAIR = 4
    const val KEM_HAVE = 5

    private val EMPTY_BYTES = ByteArray(0)

    fun splitFields(plain: ByteArray): SplitFieldsResult {
        if (plain.isEmpty()) throw FrameException("frame: truncated")
        val first = plain[0].toInt() and 0xFF
        val want = (first and FLAG_WANT) != 0
        val body: ByteArray
        val fields: ByteArray
        if ((first and FLAG_FIELDS) != 0) {
            if (plain.size < 3) throw FrameException("frame: fields out of bounds")
            val n = readBE16(plain, plain.size - 2)
            if (n > plain.size - 3) throw FrameException("frame: fields out of bounds")
            val fieldsStart = plain.size - 2 - n
            fields = plain.copyOfRange(fieldsStart, plain.size - 2)
            body = plain.copyOfRange(0, fieldsStart)
        } else {
            fields = EMPTY_BYTES
            body = plain.copyOf()
        }
        body[0] = (first and TYPE_BITS).toByte()
        return SplitFieldsResult(body = body, fields = fields, want = want)
    }

    /**
     * Zero-copy variant of [splitFields] for exclusively-owned freshly-decrypted plaintext buffers:
     * skips the 1.3 KB `plain.copyOf()` when `FLAG_FIELDS` is unset (99%+ of steady-state packets).
     */
    internal fun splitFieldsInPlace(plain: ByteArray): SplitFieldsResult {
        if (plain.isEmpty()) throw FrameException("frame: truncated")
        val first = plain[0].toInt() and 0xFF
        val want = (first and FLAG_WANT) != 0
        if ((first and FLAG_FIELDS) == 0) {
            plain[0] = (first and TYPE_BITS).toByte()
            return SplitFieldsResult(body = plain, fields = EMPTY_BYTES, want = want)
        }
        if (plain.size < 3) throw FrameException("frame: fields out of bounds")
        val n = readBE16(plain, plain.size - 2)
        if (n > plain.size - 3) throw FrameException("frame: fields out of bounds")
        val fieldsStart = plain.size - 2 - n
        val fields = plain.copyOfRange(fieldsStart, plain.size - 2)
        val body = plain.copyOfRange(0, fieldsStart)
        body[0] = (first and TYPE_BITS).toByte()
        return SplitFieldsResult(body = body, fields = fields, want = want)
    }

    fun fieldsLen(fields: ByteArray): Int = if (fields.isEmpty()) 0 else fields.size + 2

    fun joinFields(body: ByteArray, fields: ByteArray): ByteArray {
        require(body.isNotEmpty()) { "frame: empty body" }
        val out = ByteArray(body.size + fields.size + 2)
        System.arraycopy(body, 0, out, 0, body.size)
        if (fields.isNotEmpty()) {
            System.arraycopy(fields, 0, out, body.size, fields.size)
        }
        putBE16(out, body.size + fields.size, fields.size)
        out[0] = ((out[0].toInt() and 0xFF) or FLAG_FIELDS).toByte()
        return out
    }

    fun appendField(buf: ByteArrayOutputStream, tag: Int, value: ByteArray) {
        require(value.size <= 255) { "frame: a field of more than 255 bytes" }
        buf.write(tag and 0xFF)
        buf.write(value.size and 0xFF)
        if (value.isNotEmpty()) buf.write(value)
    }

    fun nextField(buf: ByteArray, offset: Int): NextFieldResult? {
        if (buf.size - offset < 2) return null
        val len = buf[offset + 1].toInt() and 0xFF
        if (buf.size - offset < 2 + len) return null
        val tag = buf[offset].toInt() and 0xFF
        val value = buf.copyOfRange(offset + 2, offset + 2 + len)
        return NextFieldResult(tag = tag, value = value, nextOffset = offset + 2 + len)
    }

    fun encodeAck(a: AckPayload): ByteArray {
        val withCame = a.hasCame || a.came0 != 0L || a.came1 != 0L
        val out = ByteArray(if (withCame) ACK_CAME_LEN else ACK_LEN)
        out[0] = a.path.toByte()
        putBE64(out, 1, a.ctr)
        putBE64(out, 9, a.packets)
        putBE64(out, 17, a.bytes)
        putBE64(out, 25, a.recvAtMicros)
        putBE32(out, 33, a.holdMicros)
        if (withCame) {
            putBE64(out, 37, a.came0)
            putBE64(out, 45, a.came1)
        }
        return out
    }

    fun parseAck(v: ByteArray): AckPayload? {
        if (v.size < ACK_LEN) return null
        val hasCame = v.size >= ACK_CAME_LEN
        return AckPayload(
            path = v[0].toInt() and 0xFF,
            ctr = readBE64(v, 1),
            packets = readBE64(v, 9),
            bytes = readBE64(v, 17),
            recvAtMicros = readBE64(v, 25),
            holdMicros = readBE32(v, 33),
            came0 = if (hasCame) readBE64(v, 37) else 0L,
            came1 = if (hasCame) readBE64(v, 45) else 0L,
            hasCame = hasCame
        )
    }

    fun buildNone(padTo: Int = 1): ByteArray {
        val out = ByteArray(maxOf(1, padTo))
        out[0] = FrameType.NONE.code
        return out
    }

    fun buildData(data: ByteArray, seq: Long, padTo: Int = 0): ByteArray {
        if (data.size > 0xFFFF) throw FrameException("frame: out of bounds")
        val need = DATA_HDR + data.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.DATA.code
        putBE16(out, 1, data.size)
        putBE32(out, 3, seq)
        if (data.isNotEmpty()) System.arraycopy(data, 0, out, DATA_HDR, data.size)
        return out
    }

    fun buildFrag(
        msgID: Int,
        seq: Long,
        off: Int,
        total: Int,
        data: ByteArray,
        dataOff: Int = 0,
        dataLen: Int = data.size - dataOff,
        padTo: Int = 0
    ): ByteArray {
        if (dataLen > 0xFFFF || off + dataLen > total) throw FrameException("frame: out of bounds")
        val need = FRAG_HDR + dataLen
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.FRAG.code
        putBE16(out, 1, msgID)
        putBE32(out, 3, seq)
        putBE16(out, 7, off)
        putBE16(out, 9, total)
        putBE16(out, 11, dataLen)
        if (dataLen > 0) System.arraycopy(data, dataOff, out, FRAG_HDR, dataLen)
        return out
    }

    fun buildKeepalive(padTo: Int = 1): ByteArray {
        val out = ByteArray(maxOf(1, padTo))
        out[0] = FrameType.KEEPALIVE.code
        return out
    }

    fun buildKeepMoved(sid: Long): ByteArray {
        val out = ByteArray(6)
        out[0] = FrameType.KEEPALIVE.code
        out[1] = KEEP_MOVED.toByte()
        putBE32(out, 2, sid)
        return out
    }

    /** Builds `KEEPALIVE` with `KeepOver = 0x02 | anew u8 | zero pad`. */
    fun buildKeepOver(anew: Boolean, pad: Int = 0): ByteArray {
        val out = ByteArray(3 + maxOf(0, pad))
        out[0] = FrameType.KEEPALIVE.code
        out[1] = KEEP_OVER.toByte()
        out[2] = if (anew) 1 else 0
        return out
    }

    /** Builds `TypeSource (0x17)` streaming FEC source frame (`[0x17][n23..0][inner]`). */
    fun buildSource(n: Long, inner: ByteArray): ByteArray {
        val out = ByteArray(SOURCE_HDR + inner.size)
        out[0] = FrameType.SOURCE.code
        out[1] = (n ushr 16).toByte()
        out[2] = (n ushr 8).toByte()
        out[3] = n.toByte()
        if (inner.isNotEmpty()) System.arraycopy(inner, 0, out, SOURCE_HDR, inner.size)
        return out
    }

    /** Builds `TypeRepair (0x18)` streaming FEC repair frame (`[0x18][last16][how16][coded][zero pad]`). */
    fun buildRepair(last: Int, how: Int, coded: ByteArray, padTo: Int = 0): ByteArray {
        val need = REPAIR_HDR + coded.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.REPAIR.code
        putBE16(out, 1, last and 0xFFFF)
        putBE16(out, 3, how and 0xFFFF)
        if (coded.isNotEmpty()) System.arraycopy(coded, 0, out, REPAIR_HDR, coded.size)
        return out
    }

    /** Builds `TypeMap (0x11)` mesh gossip frame: `0x11 | (len u16 | msg[len])... | [0x0000 pad]`. */
    fun buildMap(messages: List<ByteArray>, padTo: Int = 0): ByteArray {
        var total = 1
        for (m in messages) {
            if (m.isEmpty() || m.size > 0xFFFF) throw FrameException("frame: map message out of bounds")
            total += 2 + m.size
        }
        val out = ByteArray(maxOf(padTo, total))
        out[0] = FrameType.MAP.code
        var off = 1
        for (m in messages) {
            putBE16(out, off, m.size)
            System.arraycopy(m, 0, out, off + 2, m.size)
            off += 2 + m.size
        }
        return out
    }

    /** Builds `TypeVia (0x12)` mesh blind-relay frame: `0x12 | len u16 | node[8] | how u8 | datagram[len]`. */
    fun buildVia(nodeId: ByteArray, how: Int, datagram: ByteArray, padTo: Int = 0): ByteArray {
        if (nodeId.size != 8 || datagram.size > 0xFFFF) throw FrameException("frame: via out of bounds")
        val need = VIA_HDR + datagram.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.VIA.code
        putBE16(out, 1, datagram.size)
        System.arraycopy(nodeId, 0, out, 3, 8)
        out[11] = (how and 0xFF).toByte()
        if (datagram.isNotEmpty()) System.arraycopy(datagram, 0, out, VIA_HDR, datagram.size)
        return out
    }

    fun buildProbeReq(gen: Long, specs: List<ProbeSpec>, padTo: Int = 0): ByteArray {
        if (specs.size > 255) throw FrameException("frame: out of bounds")
        val need = PROBE_REQ_HDR + 3 * specs.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.PROBE_REQ.code
        putBE32(out, 1, gen)
        out[5] = specs.size.toByte()
        for (i in specs.indices) {
            val o = PROBE_REQ_HDR + 3 * i
            putBE16(out, o, specs[i].size)
            out[o + 2] = specs[i].count.toByte()
        }
        return out
    }

    fun buildProbe(gen: Long, size: Int, padTo: Int = 0): ByteArray {
        val out = ByteArray(maxOf(padTo, PROBE_HDR))
        out[0] = FrameType.PROBE.code
        putBE32(out, 1, gen)
        putBE16(out, 5, size)
        return out
    }

    fun buildFecData(gen: Long, idx: Int, inner: ByteArray): ByteArray {
        val out = ByteArray(FEC_DATA_HDR + inner.size)
        out[0] = FrameType.FEC_DATA.code
        putBE32(out, 1, gen)
        putBE16(out, 5, idx)
        if (inner.isNotEmpty()) System.arraycopy(inner, 0, out, FEC_DATA_HDR, inner.size)
        return out
    }

    fun buildFecRepair(
        gen: Long,
        k: Int,
        e: Int,
        seed: Long,
        coded: ByteArray,
        padTo: Int = 0
    ): ByteArray {
        val need = FEC_REPAIR_HDR + coded.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.FEC_REPAIR.code
        putBE32(out, 1, gen)
        putBE16(out, 5, k)
        putBE16(out, 7, e)
        putBE32(out, 9, seed)
        if (coded.isNotEmpty()) System.arraycopy(coded, 0, out, FEC_REPAIR_HDR, coded.size)
        return out
    }

    fun buildNack(entries: List<NackEntry>, padTo: Int = 0): ByteArray {
        if (entries.size > 255) throw FrameException("frame: out of bounds")
        val need = NACK_HDR + NACK_ENTRY_LEN * entries.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.NACK.code
        out[1] = entries.size.toByte()
        for (i in entries.indices) {
            val o = NACK_HDR + NACK_ENTRY_LEN * i
            putBE32(out, o, entries[i].gen)
            putBE16(out, o + 4, entries[i].have)
            out[o + 6] = entries[i].tryNum.toByte()
        }
        return out
    }

    fun buildStream(token: Long, data: ByteArray, padTo: Int = 0): ByteArray {
        if (data.size > 0xFFFF) throw FrameException("frame: out of bounds")
        val need = STREAM_HDR + data.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.STREAM.code
        putBE16(out, 1, data.size)
        putBE32(out, 3, token)
        if (data.isNotEmpty()) System.arraycopy(data, 0, out, STREAM_HDR, data.size)
        return out
    }

    fun buildStreamShort(token: Long, data: ByteArray): ByteArray {
        val out = ByteArray(STREAM_SHORT_HDR + data.size)
        out[0] = FrameType.STREAM_SHORT.code
        out[1] = (token and 0xFFL).toByte()
        if (data.isNotEmpty()) System.arraycopy(data, 0, out, STREAM_SHORT_HDR, data.size)
        return out
    }

    fun buildDataShort(data: ByteArray, seq: Long): ByteArray {
        val out = ByteArray(DATA_SHORT_HDR + data.size)
        out[0] = FrameType.DATA_SHORT.code
        out[1] = (seq ushr 16).toByte()
        out[2] = (seq ushr 8).toByte()
        out[3] = seq.toByte()
        if (data.isNotEmpty()) System.arraycopy(data, 0, out, DATA_SHORT_HDR, data.size)
        return out
    }

    fun buildFecDataShort(gen: Long, idx: Int, inner: ByteArray): ByteArray {
        val out = ByteArray(FEC_DATA_SHORT_HDR + inner.size)
        out[0] = FrameType.FEC_DATA_SHORT.code
        out[1] = (gen ushr 8).toByte()
        out[2] = gen.toByte()
        out[3] = (idx and 0xFF).toByte()
        if (inner.isNotEmpty()) System.arraycopy(inner, 0, out, FEC_DATA_SHORT_HDR, inner.size)
        return out
    }

    fun buildFecRepairShort(gen: Long, k: Int, idx: Int, coded: ByteArray): ByteArray {
        val out = ByteArray(FEC_REPAIR_SHORT_HDR + coded.size)
        out[0] = FrameType.FEC_REPAIR_SHORT.code
        out[1] = (gen ushr 8).toByte()
        out[2] = gen.toByte()
        out[3] = ((k - 1) and 0xFF).toByte()
        out[4] = (idx and 0xFF).toByte()
        if (coded.isNotEmpty()) System.arraycopy(coded, 0, out, FEC_REPAIR_SHORT_HDR, coded.size)
        return out
    }

    fun buildKEM(
        kind: Int,
        n: Int,
        idx: Int,
        seed: Long,
        data: ByteArray = ByteArray(0),
        padTo: Int = 0
    ): ByteArray {
        if (data.size > 255) throw FrameException("frame: out of bounds")
        val need = KEM_HDR + data.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.KEM.code
        out[1] = (kind and 0xFF).toByte()
        out[2] = (n and 0xFF).toByte()
        out[3] = (idx and 0xFF).toByte()
        putBE32(out, 4, seed)
        out[8] = (data.size and 0xFF).toByte()
        if (data.isNotEmpty()) System.arraycopy(data, 0, out, KEM_HDR, data.size)
        return out
    }

    fun parse(plain: ByteArray): ParsedFrame {
        val count = plain.size
        if (count < 1) throw FrameException("frame: truncated")
        val ft = FrameType.fromCode(plain[0])
            ?: throw UnknownFrameTypeException(plain[0].toInt() and 0xFF)

        return when (ft) {
            FrameType.NONE -> ParsedFrame(FrameType.NONE)
            FrameType.DATA -> {
                if (count < DATA_HDR) throw FrameException("frame: truncated")
                val n = readBE16(plain, 1)
                if (DATA_HDR + n > count) throw FrameException("frame: out of bounds")
                ParsedFrame(FrameType.DATA).apply {
                    seq = readBE32(plain, 3)
                    data = plain.copyOfRange(DATA_HDR, DATA_HDR + n)
                }
            }
            FrameType.FRAG -> {
                if (count < FRAG_HDR) throw FrameException("frame: truncated")
                val msgID = readBE16(plain, 1)
                val seq = readBE32(plain, 3)
                val off = readBE16(plain, 7)
                val total = readBE16(plain, 9)
                val n = readBE16(plain, 11)
                if (FRAG_HDR + n > count || off + n > total) throw FrameException("frame: out of bounds")
                ParsedFrame(FrameType.FRAG).apply {
                    this.msgID = msgID
                    this.seq = seq
                    this.off = off
                    this.total = total
                    this.data = plain.copyOfRange(FRAG_HDR, FRAG_HDR + n)
                }
            }
            FrameType.KEEPALIVE -> ParsedFrame(FrameType.KEEPALIVE).apply {
                if (count >= 3 && (plain[1].toInt() and 0xFF) == KEEP_OVER) {
                    keep = KEEP_OVER
                    anew = (plain[2].toInt() and 0xFF) != 0
                } else if (count >= 6 && (plain[1].toInt() and 0xFF) == KEEP_MOVED) {
                    keep = KEEP_MOVED
                    token = readBE32(plain, 2)
                }
            }
            FrameType.PROBE_REQ -> {
                if (count < PROBE_REQ_HDR) throw FrameException("frame: truncated")
                val gen = readBE32(plain, 1)
                val n = plain[5].toInt() and 0xFF
                if (PROBE_REQ_HDR + 3 * n > count) throw FrameException("frame: out of bounds")
                val list = ArrayList<ProbeSpec>(n)
                for (i in 0 until n) {
                    val o = PROBE_REQ_HDR + 3 * i
                    list.add(ProbeSpec(readBE16(plain, o), plain[o + 2].toInt() and 0xFF))
                }
                ParsedFrame(FrameType.PROBE_REQ).apply {
                    this.gen = gen
                    this.specs = list
                }
            }
            FrameType.PROBE -> {
                if (count < PROBE_HDR) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.PROBE).apply {
                    gen = readBE32(plain, 1)
                    probeSize = readBE16(plain, 5)
                }
            }
            FrameType.FEC_DATA -> {
                if (count < FEC_DATA_HDR) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.FEC_DATA).apply {
                    fecGen = readBE32(plain, 1)
                    fecIdx = readBE16(plain, 5)
                    data = plain.copyOfRange(FEC_DATA_HDR, count)
                }
            }
            FrameType.FEC_REPAIR -> {
                if (count < FEC_REPAIR_HDR) throw FrameException("frame: truncated")
                val e = readBE16(plain, 7)
                if (FEC_REPAIR_HDR + e > count) throw FrameException("frame: out of bounds")
                ParsedFrame(FrameType.FEC_REPAIR).apply {
                    fecGen = readBE32(plain, 1)
                    fecK = readBE16(plain, 5)
                    fecE = e
                    fecSeed = readBE32(plain, 9)
                    data = plain.copyOfRange(FEC_REPAIR_HDR, FEC_REPAIR_HDR + e)
                }
            }
            FrameType.NACK -> {
                if (count < NACK_HDR) throw FrameException("frame: truncated")
                val n = plain[1].toInt() and 0xFF
                if (NACK_HDR + NACK_ENTRY_LEN * n > count) throw FrameException("frame: out of bounds")
                val list = ArrayList<NackEntry>(n)
                for (i in 0 until n) {
                    val o = NACK_HDR + NACK_ENTRY_LEN * i
                    list.add(NackEntry(readBE32(plain, o), readBE16(plain, o + 4), plain[o + 6].toInt() and 0xFF))
                }
                ParsedFrame(FrameType.NACK).apply { nacks = list }
            }
            FrameType.KEM -> {
                if (count < KEM_HDR) throw FrameException("frame: truncated")
                val n = plain[8].toInt() and 0xFF
                if (KEM_HDR + n > count) throw FrameException("frame: out of bounds")
                ParsedFrame(FrameType.KEM).apply {
                    kemKind = plain[1].toInt() and 0xFF
                    kemN = plain[2].toInt() and 0xFF
                    kemIdx = plain[3].toInt() and 0xFF
                    kemSeed = readBE32(plain, 4)
                    data = plain.copyOfRange(KEM_HDR, KEM_HDR + n)
                }
            }
            FrameType.STREAM -> {
                if (count < STREAM_HDR) throw FrameException("frame: truncated")
                val n = readBE16(plain, 1)
                if (STREAM_HDR + n > count) throw FrameException("frame: out of bounds")
                ParsedFrame(FrameType.STREAM).apply {
                    token = readBE32(plain, 3)
                    data = plain.copyOfRange(STREAM_HDR, STREAM_HDR + n)
                }
            }
            FrameType.STREAM_SHORT -> {
                if (count < STREAM_SHORT_HDR) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.STREAM).apply {
                    short = true
                    token = plain[1].toLong() and 0xFFL
                    data = plain.copyOfRange(STREAM_SHORT_HDR, count)
                }
            }
            FrameType.DATA_SHORT -> {
                if (count < DATA_SHORT_HDR) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.DATA).apply {
                    short = true
                    seq = ((plain[1].toLong() and 0xFFL) shl 16) or
                        ((plain[2].toLong() and 0xFFL) shl 8) or
                        (plain[3].toLong() and 0xFFL)
                    data = plain.copyOfRange(DATA_SHORT_HDR, count)
                }
            }
            FrameType.FEC_DATA_SHORT -> {
                if (count < FEC_DATA_SHORT_HDR) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.FEC_DATA).apply {
                    short = true
                    fecGen = readBE16(plain, 1).toLong()
                    fecIdx = plain[3].toInt() and 0xFF
                    data = plain.copyOfRange(FEC_DATA_SHORT_HDR, count)
                }
            }
            FrameType.FEC_REPAIR_SHORT -> {
                if (count < FEC_REPAIR_SHORT_HDR) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.FEC_REPAIR).apply {
                    short = true
                    fecGen = readBE16(plain, 1).toLong()
                    fecK = (plain[3].toInt() and 0xFF) + 1
                    fecIdx = plain[4].toInt() and 0xFF
                    fecE = count - FEC_REPAIR_SHORT_HDR
                    data = plain.copyOfRange(FEC_REPAIR_SHORT_HDR, count)
                }
            }
            FrameType.SOURCE -> {
                if (count < SOURCE_HDR) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.SOURCE).apply {
                    sourceNum = ((plain[1].toLong() and 0xFFL) shl 16) or
                        ((plain[2].toLong() and 0xFFL) shl 8) or
                        (plain[3].toLong() and 0xFFL)
                    data = plain.copyOfRange(SOURCE_HDR, count)
                }
            }
            FrameType.REPAIR -> {
                if (count < REPAIR_HDR) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.REPAIR).apply {
                    repairLast = readBE16(plain, 1)
                    repairHow = readBE16(plain, 3)
                    data = plain.copyOfRange(REPAIR_HDR, count)
                }
            }
            FrameType.MAP -> {
                val msgs = ArrayList<ByteArray>()
                var off = 1
                while (off + 2 <= count) {
                    val mlen = readBE16(plain, off)
                    if (mlen == 0) break
                    if (off + 2 + mlen > count) throw FrameException("frame: out of bounds")
                    msgs.add(plain.copyOfRange(off + 2, off + 2 + mlen))
                    off += 2 + mlen
                }
                ParsedFrame(FrameType.MAP).apply { mapMessages = msgs }
            }
            FrameType.VIA -> {
                if (count < VIA_HDR) throw FrameException("frame: truncated")
                val n = readBE16(plain, 1)
                if (VIA_HDR + n > count) throw FrameException("frame: out of bounds")
                ParsedFrame(FrameType.VIA).apply {
                    viaNode = plain.copyOfRange(3, 11)
                    viaHow = plain[11].toInt() and 0xFF
                    data = plain.copyOfRange(VIA_HDR, VIA_HDR + n)
                }
            }
        }
    }

    internal fun putBE16(p: ByteArray, off: Int, v: Int) {
        p[off] = (v ushr 8).toByte()
        p[off + 1] = v.toByte()
    }

    internal fun putBE32(p: ByteArray, off: Int, v: Long) {
        p[off] = (v ushr 24).toByte()
        p[off + 1] = (v ushr 16).toByte()
        p[off + 2] = (v ushr 8).toByte()
        p[off + 3] = v.toByte()
    }

    internal fun putBE64(p: ByteArray, off: Int, v: Long) {
        p[off] = (v ushr 56).toByte()
        p[off + 1] = (v ushr 48).toByte()
        p[off + 2] = (v ushr 40).toByte()
        p[off + 3] = (v ushr 32).toByte()
        p[off + 4] = (v ushr 24).toByte()
        p[off + 5] = (v ushr 16).toByte()
        p[off + 6] = (v ushr 8).toByte()
        p[off + 7] = v.toByte()
    }

    internal fun readBE16(d: ByteArray, off: Int): Int =
        ((d[off].toInt() and 0xFF) shl 8) or (d[off + 1].toInt() and 0xFF)

    internal fun readBE32(d: ByteArray, off: Int): Long =
        ((d[off].toLong() and 0xFFL) shl 24) or
            ((d[off + 1].toLong() and 0xFFL) shl 16) or
            ((d[off + 2].toLong() and 0xFFL) shl 8) or
            (d[off + 3].toLong() and 0xFFL)

    internal fun readBE64(d: ByteArray, off: Int): Long {
        var v = 0L
        for (i in 0 until 8) {
            v = (v shl 8) or (d[off + i].toLong() and 0xFFL)
        }
        return v
    }
}
