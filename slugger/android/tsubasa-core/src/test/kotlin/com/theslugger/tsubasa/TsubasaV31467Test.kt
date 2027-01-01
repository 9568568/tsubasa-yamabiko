// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.link.KnockEntry
import com.theslugger.tsubasa.link.LinkFields
import com.theslugger.tsubasa.stream.CCResume
import com.theslugger.tsubasa.transport.LineMemory
import com.theslugger.tsubasa.wire.FrameCodec
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** 314.67 client follow-up: cap29 FieldLine, cap32 last/, knock field codec. */
class TsubasaV31467Test {

    @Test
    fun capsAnnounced() {
        assertTrue(TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_LINE != 0L)
        assertTrue(TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_LAST != 0L)
        // Knock responder not implemented: must not announce cap31.
        assertTrue(TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_KNOCK == 0L)
        assertEquals(0x1B, FrameCodec.FIELD_LINE)
        assertEquals(0x1D, FrameCodec.FIELD_DECL_HI)
    }

    @Test
    fun lineRoundTrip() {
        val r = CCResume(
            bandwidth = 230e6 / 8, minRttNanos = 42_000_000L,
            loss = 0.01, seen = 0.02, more = true, all = 180e6 / 8
        )
        val enc = LinkFields.encodeLine(r)
        assertEquals(14, enc.size)
        val dec = LinkFields.parseLine(enc)!!
        assertEquals(230e6 / 8, dec.bandwidth, 1000.0)
        assertEquals(42_000_000L, dec.minRttNanos)
        assertEquals(0.01, dec.loss, 0.001)
        assertEquals(0.02, dec.seen, 0.001)
        assertEquals(180e6 / 8, dec.all, 1000.0)
        assertTrue(dec.more)
    }

    @Test
    fun lineShortAndGarbage() {
        assertNull(LinkFields.parseLine(ByteArray(0)))
        assertNull(LinkFields.parseLine(ByteArray(9)))
        // 10-byte form without `all` still parses (upstream len>=10).
        val dec = LinkFields.parseLine(ByteArray(10))!!
        assertEquals(0.0, dec.all)
    }

    @Test
    fun knockRoundTrip() {
        val ks = listOf(KnockEntry(5000, 55355, 7), KnockEntry(5001, 0, 8))
        assertEquals(ks, LinkFields.parseKnocks(LinkFields.encodeKnocks(ks)))
        assertEquals(emptyList(), LinkFields.parseKnocks(ByteArray(5)))
    }

    @Test
    fun resumeFits() {
        val r = CCResume(bandwidth = 1e6, minRttNanos = 100_000_000L)
        assertTrue(r.fits(50_000_000L))
        assertTrue(r.fits(200_000_000L))
        assertTrue(!r.fits(49_000_000L))
        assertTrue(!r.fits(201_000_000L))
    }

    @Test
    fun lineMemoryHighestAndExpiry() {
        LineMemory.clearForTest()
        val slow = CCResume(bandwidth = 10e6 / 8, minRttNanos = 50_000_000L)
        val fast = CCResume(bandwidth = 200e6 / 8, minRttNanos = 50_000_000L)
        LineMemory.remember("example.com:55355", false, fast)
        LineMemory.remember("example.com:55355", false, slow)
        assertEquals(fast.bandwidth, LineMemory.recall("example.com:55355", false)!!.bandwidth)
        assertNull(LineMemory.recall("example.com:55355", true))
        LineMemory.seed("old|udp", fast, System.currentTimeMillis() - 25L * 3600 * 1000)
        assertNull(LineMemory.recall("old", false))
        LineMemory.clearForTest()
    }
}
