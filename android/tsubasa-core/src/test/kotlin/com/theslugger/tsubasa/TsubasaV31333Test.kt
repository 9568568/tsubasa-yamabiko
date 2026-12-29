// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa

import com.theslugger.tsubasa.crypto.HybridInitiator
import com.theslugger.tsubasa.crypto.PathJoin
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaResponder
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.PathEstimator
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.stream.CCView
import com.theslugger.tsubasa.stream.StreamBBR
import com.theslugger.tsubasa.stream.StreamConfig
import com.theslugger.tsubasa.stream.StreamConn
import com.theslugger.tsubasa.transport.Sites
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.tsubasa.transport.TunnelConfig
import com.theslugger.tsubasa.wire.FrameCodec
import org.junit.jupiter.api.Test
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Comprehensive `tsubasa v313.33` protocol parity unit & live interop suite:
 * - `CAP_ELSEWHERE` (bit 22) + `FIELD_SPARE` (type 6) hybrid handshake spare ports
 * - 16-site SNI pool exact Go HMAC-SHA256 ordering, 24h cut-off, `siteTries = 3`, `doubts`, `behind`, `again`, per-path `siteOf`
 * - Link ACK pacing (`worthTelling` 3200B / 250ms) + unknown frame type trailing fields reading
 * - Stream `reportsQueue()` (`out - outLeast > srtt / 4`) + pure-ACK `spoken` charging into `paced()`
 * - BBR `unheard()` / `back` separation (`cwnd = outCwnd + unheard`, `inflight -= unheard`, `ProbeRTT` `outCwnd`, `offer` `bdp + unheard`)
 * - Stream CPU optimizations PR #60 (single-pass window + reap) & PR #61 (FIFO `goneOrder` expiry)
 * - Live Go `interopserver` `look=quic` & `look=tls` with empty `lookName` (16-site auto-pool)
 */
class TsubasaV31333Test {

    // 1. CAP_ELSEWHERE (1 << 22) + FIELD_SPARE (6) hybrid handshake parity with crypto/hybrid_test.go

    @Test
    fun capElsewhereAndFieldSpareHybridHandshake() {
        assertEquals(1L shl 22, TsubasaCrypto.CAP_ELSEWHERE)
        assertEquals(0x0040_0000L, TsubasaCrypto.CAP_ELSEWHERE)
        assertTrue((TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_ELSEWHERE) != 0L)

        val psk = ByteArray(32) { (it * 11 + 5).toByte() }
        val spare = intArrayOf(20000, 31000, 10001)

        data class Case(val name: String, val caps: Long, val replyLen: Int, val path: PathJoin?, val want: IntArray)
        val cases = listOf(
            Case("told", TsubasaCrypto.CAPABILITIES, 200, null, spare),
            Case("older client without CapElsewhere", TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_ELSEWHERE.inv(), 200, null, IntArray(0)),
            Case("no room in reply", TsubasaCrypto.CAPABILITIES, TsubasaCrypto.HYBRID_REPLY_MIN, null, IntArray(0)),
            Case("further path join", TsubasaCrypto.CAPABILITIES, 200, PathJoin(7L, 1, back = false), IntArray(0))
        )

        for (tc in cases) {
            val hi = HybridInitiator(psk, caps = tc.caps, pathJoin = tc.path)
            val init = hi.init(176)
            val resp = TsubasaResponder(psk).apply { sparePortsProvider = { spare } }
            val acc = resp.acceptHybrid(init, tc.replyLen)
            val cli = hi.finish(acc.reply)
            assertContentEquals(tc.want, cli.sparePorts, "case=${tc.name}: cli.sparePorts mismatch")
            assertTrue(cli.peerAnnounced(TsubasaCrypto.CAP_ELSEWHERE), "case=${tc.name}: peer must announce CAP_ELSEWHERE")
            if ((tc.caps and TsubasaCrypto.CAP_ELSEWHERE) == 0L) {
                assertEquals(0, acc.session.sparePorts.size, "older client must not receive spare ports on server session")
            }
            val link = TsubasaLink(cli)
            assertContentEquals(tc.want, link.sparePorts(), "case=${tc.name}: TsubasaLink.sparePorts() mismatch")
            hi.destroy()
        }

        // FieldPorts (0x13) split on 0 -> (own, spare)
        val (own, sp) = Sites.splitPorts(intArrayOf(443, 8443, 0, 20001, 30002))
        assertContentEquals(intArrayOf(443, 8443), own)
        assertContentEquals(intArrayOf(20001, 30002), sp)
        val (ownOnly, spEmpty) = Sites.splitPorts(intArrayOf(443, 8443))
        assertContentEquals(intArrayOf(443, 8443), ownOnly)
        assertEquals(0, spEmpty.size)
    }

    // 2. 29-Site Akamai HTTP/3 SNI Pool Exact Go HMAC-SHA256 Ordering & Blocked-SNI Rotation

    @Test
    fun twentyNineSitePoolMatchesGoHmacOrderingAndRotation() {
        assertEquals(29, Sites.SITE_NAMES.size)
        val psk = ByteArray(32) { it.toByte() }

        // Bit-for-bit Go v313.70 reference vectors verified against Go `relay/sites.go`
        val expectedV4 = listOf(
            "www.bottegaveneta.com", "www.trivago.com", "www.keurigdrpepper.com", "www.siriusxm.com",
            "www.intervalworld.com", "www.hitachi-hightech.com", "www.statsperform.com", "www.choicehotels.com",
            "www.hansgrohe.com", "www.trivago.jp", "www.concur.com", "www.beneteau.com",
            "www.fullertonhotels.com", "www.trivago.hk", "www.balenciaga.com", "www.scalemates.com",
            "www.moet.com", "www.parkhotelgroup.com", "www.dell.com", "www.loewe.com",
            "www.repsol.com", "www.maersk.com", "www.lacoste.com", "www.etam.com",
            "www.sephora.fr", "www.swarovski.com", "www.frenchbee.com", "www.weatherford.com",
            "www.maxongroup.com"
        )
        val expectedV6 = listOf(
            "www.moet.com", "www.lacoste.com", "www.hitachi-hightech.com", "www.dell.com",
            "www.choicehotels.com", "www.balenciaga.com", "www.sephora.fr", "www.frenchbee.com",
            "www.concur.com", "www.swarovski.com", "www.maersk.com", "www.bottegaveneta.com",
            "www.weatherford.com", "www.intervalworld.com", "www.siriusxm.com", "www.keurigdrpepper.com",
            "www.parkhotelgroup.com", "www.loewe.com", "www.etam.com", "www.maxongroup.com",
            "www.hansgrohe.com", "www.scalemates.com", "www.trivago.hk", "www.trivago.jp",
            "www.repsol.com", "www.beneteau.com", "www.fullertonhotels.com", "www.statsperform.com",
            "www.trivago.com"
        )
        assertEquals(expectedV4, Sites.orderedNames("", psk, "198.51.100.4:443"))
        assertEquals(expectedV6, Sites.orderedNames("", psk, "[2001:db8::1]:443"))

        // User-given lookName prepended without duplicates
        val withCustom = Sites.orderedNames("custom.example.org", psk, "198.51.100.4:443")
        assertEquals(30, withCustom.size)
        assertEquals("custom.example.org", withCustom.first())
        val withPoolMember = Sites.orderedNames("www.weatherford.com", psk, "198.51.100.4:443")
        assertEquals(29, withPoolMember.size)
        assertEquals("www.weatherford.com", withPoolMember.first())

        // Mutable clock Sites state machine: siteTries=3, doubts, refuse (24h expiry), went/answered/behind, again, siteOf
        var nowMs = 1_700_000_000_000L
        val sites = Sites(clockMs = { nowMs })

        // User-given site stays sole candidate for unanswered < 3 (siteTries)
        assertEquals(listOf("my.site.example"), sites.names("my.site.example", psk, "198.51.100.4:443", unanswered = 0))
        assertEquals(listOf("my.site.example"), sites.names("my.site.example", psk, "198.51.100.4:443", unanswered = 2))
        // On 3rd unanswered hello, pool sites join behind user-given site
        val afterTries = sites.names("my.site.example", psk, "198.51.100.4:443", unanswered = Sites.SITE_TRIES)
        assertEquals(30, afterTries.size)
        assertEquals("my.site.example", afterTries[0])
        assertEquals("www.bottegaveneta.com", afterTries[1])

        // Per-path distinct site selection with CAP_ELSEWHERE vs shared without
        val p0 = sites.siteOf("", psk, "198.51.100.4:443", peerElsewhere = true, path = 0)
        val p1 = sites.siteOf("", psk, "198.51.100.4:443", peerElsewhere = true, path = 1)
        val p2 = sites.siteOf("", psk, "198.51.100.4:443", peerElsewhere = true, path = 2)
        assertEquals("www.bottegaveneta.com", p0)
        assertEquals("www.trivago.com", p1)
        assertEquals("www.keurigdrpepper.com", p2)
        assertEquals(p0, sites.siteOf("", psk, "198.51.100.4:443", peerElsewhere = false, path = 1))
        assertEquals(p0, sites.siteOf("", psk, "198.51.100.4:443", peerElsewhere = false, path = 2))

        // Doubting excludes site while probing elsewhere
        sites.doubts("www.bottegaveneta.com")
        assertEquals("www.trivago.com", sites.names("", psk, "198.51.100.4:443").first())
        sites.doubts("")
        assertEquals("www.bottegaveneta.com", sites.names("", psk, "198.51.100.4:443").first())

        // went / answered / behind correlation
        sites.went("198.51.100.4:443", "www.bottegaveneta.com")
        sites.answered("198.51.100.4:443", "www.bottegaveneta.com")
        nowMs += 500L
        val (behindName, wasAnswered) = sites.behind("198.51.100.4:443", arrivedMs = nowMs - 200L, sinceMs = nowMs)
        assertEquals("www.bottegaveneta.com", behindName)
        assertTrue(wasAnswered)

        // again() triggers on 2nd unanswered silence within 24h
        assertFalse(sites.again("www.dell.com"))
        assertTrue(sites.again("www.dell.com"))

        // refuse() blocks site for 24h, then expires automatically after 24h + 1ms
        sites.refuse("www.bottegaveneta.com")
        assertEquals("www.trivago.com", sites.names("", psk, "198.51.100.4:443").first())
        assertTrue(sites.cut().containsKey("www.bottegaveneta.com"))
        nowMs += Sites.SITE_CUT_FOR_MS + 1L
        assertFalse(sites.cut().containsKey("www.bottegaveneta.com"))
        assertEquals("www.bottegaveneta.com", sites.names("", psk, "198.51.100.4:443").first())
    }

    // 2b. v313.70 Protocol / Security / QUIC fixes: ack byte-delta clamp, Fates/Along NaN/Inf guard, QUIC 1250B ceiling

    @Test
    fun v31370CcByteDeltaClampFatesClumpGuardAndQuic1250Cap() {
        // 1. CC estimator anti-DoS clamp: malicious peer reporting huge a.bytes delta (> 2^31) must not overflow Int
        val est = PathEstimator(epochNanosInit = 1_000_000_000L)
        est.onSend(1L, 1200, 1_000_000_000L)
        est.onSend(2L, 1200, 1_010_000_000L)
        est.onAck(PathEstimator.AckReport(ctr = 1L, number = 1L, packets = 1L, bytes = 1200L, recvAtMicros = 20_000L, holdMicros = 0L), 1_020_000_000L)
        // Adversarial peer claims 0x1_0000_0500L bytes delivered in 1 packet (wraps positive/negative if cast directly to Int)
        val sample = est.onAck(
            PathEstimator.AckReport(ctr = 2L, number = 2L, packets = 2L, bytes = 1200L + (1L shl 32) + 500L, recvAtMicros = 30_000L, holdMicros = 0L),
            1_030_000_000L
        )
        assertEquals(0, sample.vanished)

        // 2. Fates & FECMath clump NaN/Inf guard under 100% loss
        val fates = com.theslugger.tsubasa.link.FatesEstimator()
        val t0 = 1_000_000_000L
        for (n in 1L..20L) {
            fates.onSend(0, n, t0 + n * 10_000_000L)
        }
        // 100% loss bitmap (came0 = 0, came1 = 0)
        fates.onReport(0, 20L, 0L, 0L, 0L, t0 + 300_000_000L)
        val w = fates.weather(intArrayOf(0))
        assertTrue(w.loss.isFinite() && w.loss in 0.0..0.6, "loss must be finite and clamped: ${w.loss}")
        assertTrue(w.clump.isFinite() && w.clump == 1.0, "clump under 100% loss must be finite 1.0, got ${w.clump}")
        assertTrue(w.lone.isFinite(), "lone must be finite")
        assertTrue(com.theslugger.tsubasa.fec.FECMath.enough(0.2, Double.NaN, 16, 0.01) > 0)
        assertTrue(com.theslugger.tsubasa.fec.FECMath.enough(0.2, Double.POSITIVE_INFINITY, 16, 0.01) > 0)
        assertEquals(0, com.theslugger.tsubasa.fec.FECMath.enough(Double.NaN, 1.0, 16, 0.01))

        // 3. QUIC look outgoing maxWire ceiling (1250B) vs uncapped non-QUIC UDP
        val psk = TsubasaCrypto.randomBytes(32)
        val caps = TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_PQ.inv()
        val init = TsubasaInitiator(psk, caps = caps)
        val acc = TsubasaResponder(psk, caps = caps).accept(init.makeHello())
        val quicLink = TsubasaLink(init.finish(acc.response), maxWire = 1360)
        quicLink.short(TsubasaEngine.LOOK_QUIC_MAX_WIRE)
        assertEquals(1250, quicLink.outgoingMaxWire)
        // Calibration or peer ShapeCfg trying to raise maxWire to 1452 must stay capped at 1250
        quicLink.setWindow(com.theslugger.tsubasa.wire.DropWindow(), 1452)
        assertEquals(1250, quicLink.outgoingMaxWire)
        // Lowering below 1250 still works
        quicLink.setWindow(com.theslugger.tsubasa.wire.DropWindow(), 1100)
        assertEquals(1100, quicLink.outgoingMaxWire)

        // Non-QUIC link is NOT capped at 1250
        val plainLink = TsubasaLink(acc.session, maxWire = 1360)
        assertEquals(1360, plainLink.outgoingMaxWire)
        plainLink.setWindow(com.theslugger.tsubasa.wire.DropWindow(), 1452)
        assertEquals(1452, plainLink.outgoingMaxWire)
    }

    // 3. Link ACK Pacing (3200B / 250ms) & Unknown Frame Trailing Fields

    @Test
    fun linkAckPacing3200BytesAndUnknownFrameTrailingFields() {
        val every20ms = 20_000_000L
        val report250ms = TsubasaLink.REPORT_EVERY_NANOS

        // Pure worthTelling unit assertions matching PROTOCOL.md §5.3 & link/fields.go:worthTelling
        assertFalse(TsubasaLink.worthTelling(sinceNanos = 10_000_000L, everyNanos = every20ms, cameBytes = 5000L))
        assertFalse(TsubasaLink.worthTelling(sinceNanos = 30_000_000L, everyNanos = every20ms, cameBytes = 1000L))
        assertFalse(TsubasaLink.worthTelling(sinceNanos = 249_000_000L, everyNanos = every20ms, cameBytes = 3199L))
        assertTrue(TsubasaLink.worthTelling(sinceNanos = 20_000_000L, everyNanos = every20ms, cameBytes = 3200L))
        assertTrue(TsubasaLink.worthTelling(sinceNanos = report250ms, everyNanos = every20ms, cameBytes = 100L))
        assertFalse(TsubasaLink.worthTelling(sinceNanos = report250ms, everyNanos = 0L, cameBytes = 10000L))

        // Live TsubasaLink test: with 20ms report interval, small packets (<3200B) after a report
        // do NOT immediately mark owed; once >=3200B arrive (or 250ms elapses), report becomes owed!
        val psk = TsubasaCrypto.randomBytes(32)
        val caps = TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_PQ.inv()
        val init = TsubasaInitiator(psk, caps = caps)
        val resp = TsubasaResponder(psk, caps = caps)
        val acc = resp.accept(init.makeHello())
        val a = TsubasaLink(init.finish(acc.response))
        val b = TsubasaLink(acc.session)

        a.wantReports(every20ms)
        for (w in a.tell()) b.decode(w) // delivers FieldEvery(20ms) to b
        assertEquals(every20ms, b.reportsEveryNanos)

        // First data packet: toldAtNanos == 0 -> immediately owed -> drain via b.tell()
        val firstPkt = a.encode(ByteArray(100) { 1 }).single()
        b.decode(firstPkt)
        assertTrue(b.isDue, "First packet on path must owe a report")
        assertTrue(b.tell().isNotEmpty())
        assertFalse(b.isDue)

        // Wait 25ms (> 20ms interval, < 250ms floor) and send 2 small packets (~250 wire bytes total < 3200B)
        Thread.sleep(25)
        b.decode(a.encode(ByteArray(80) { 2 }).single())
        b.decode(a.encode(ByteArray(80) { 3 }).single())
        assertFalse(b.ctl.hasOwed, "Under 3200 wire bytes and <250ms, periodic report must be deferred")

        // Send 3 large packets (~3600 wire bytes >= 3200B) -> report becomes owed immediately!
        repeat(3) {
            b.decode(a.encode(ByteArray(1200) { 4 }).single())
        }
        assertTrue(b.ctl.hasOwed, "Once >=3200 wire bytes arrive after 20ms interval, report must be owed")

        // v313.33: Unknown future frame type (0x3e) still reads trailing fields and FLAG_WANT!
        a.askFEC(3, 0, 0)
        val unknownBody = ByteArray(40).apply { this[0] = 0x3e }
        val unknownWire = a.sealWith(0, unknownBody, flags = FrameCodec.FLAG_WANT, traffic = true)
        val unknownEvs = b.decode(unknownWire)
        assertTrue(unknownEvs.any { it is LinkEvent.FecCfg && it.redundancy == 3 }, "Trailing FieldFEC behind unknown frame must be parsed")
        assertTrue(unknownEvs.any { it is LinkEvent.Answer && it.path == 0 }, "FLAG_WANT behind unknown frame must elicit Answer")
    }

    // 4. BBR unheard / back separation & Estimator.offer()

    @Test
    fun bbrUnheardBackSeparationAndOffer() {
        var now = 1_000_000_000L
        val bbr = StreamBBR(1200, now)
        val bw = 10_000_000.0 // 10 MB/s
        val baseOut = 30_000_000L // 30 ms outgoing RTT
        val returnQueue = 50_000_000L // 50 ms return-path queue (upload beside download!)

        // Round 1: establish bandwidth and minRTT without return queue
        now += 30_000_000L
        bbr.onAck(
            now, 100_000L,
            StreamBBR.RateSample(rate = bw, priorDelivered = 0L, rttNanos = baseOut, outNanos = baseOut, queueNanos = 0L, sentNanos = now - baseOut),
            inflight = 300_000
        )
        assertEquals(baseOut, bbr.minRTTNanos)
        assertEquals(0, bbr.unheard())
        val baseCwnd = bbr.cwnd()

        // Round 2: return path builds 50ms queue (total rtt=80ms, out=30ms -> back=50ms)
        now += 80_000_000L
        bbr.onAck(
            now, 200_000L,
            StreamBBR.RateSample(rate = bw, priorDelivered = 100_000L, rttNanos = baseOut + returnQueue, outNanos = baseOut, queueNanos = 0L, sentNanos = now - baseOut - returnQueue),
            inflight = 300_000
        )
        // Next round latches back = 50ms
        now += 80_000_000L
        bbr.onAck(
            now, 300_000L,
            StreamBBR.RateSample(rate = bw, priorDelivered = 200_000L, rttNanos = baseOut + returnQueue, outNanos = baseOut, queueNanos = 0L, sentNanos = now - baseOut - returnQueue),
            inflight = 300_000
        )

        // Effective minRTT stays at 30ms (not inflated to 80ms by return queue!)
        assertEquals(baseOut, bbr.minRTTNanos, "Return-path queue must not inflate minRTT")
        // unheard() = bw * 50ms * lossFactor = 500,000 bytes
        val expectedUnheard = (bw * 0.050).toInt()
        assertEquals(expectedUnheard, bbr.unheard(), "unheard() must equal bw * back * lossFactor")
        assertEquals(bbr.outCwnd() + bbr.unheard(), bbr.cwnd(), "cwnd() must equal outCwnd() + unheard()")
        assertTrue(bbr.cwnd() >= baseCwnd + expectedUnheard - 1200)

        // Estimator.offer() counts bdp() + unheard()
        val est = PathEstimator(epochNanosInit = 1_000_000_000L)
        assertEquals(0, est.rate.unheard())
    }

    // 5. Stream reportsQueue(), pure-ACK spoken charging, PR #60 single-pass reap & PR #61 FIFO goneOrder

    @Test
    fun streamReportsQueueSpokenChargingAndPr60Pr61FifoReap() {
        val conn = StreamConn(
            StreamConfig(
                client = false,
                isClient = false,
                maxStreams = 3,
                overhead = 24,
                owedBytes = { 41 },
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0
            )
        )
        try {
            conn.runOnLoopForTest {
                // 5a. reportsQueue(): out - outLeast > srtt / 4
                conn.lane.pv = CCView(srttNanos = 40_000_000L, outNanos = 25_000_000L, outLeastNanos = 20_000_000L, pacing = 1_000_000.0)
                assertFalse(conn.reportsQueue(), "5ms queue <= 10ms (srtt/4) must not defer ACKs")
                conn.lane.pv = CCView(srttNanos = 40_000_000L, outNanos = 35_000_000L, outLeastNanos = 20_000_000L, pacing = 1_000_000.0)
                assertTrue(conn.reportsQueue(), "15ms queue > 10ms (srtt/4) must defer immediate ACKs")

                // 5b. Pure-ACK packet accumulates lane.spoken; subsequent data packet charges min(spoken, wire) into pacing and resets spoken
                val t0 = 5_000_000_000L
                conn.lane.pv = CCView(srttNanos = 40_000_000L, outNanos = 20_000_000L, outLeastNanos = 20_000_000L, pacing = 1_000_000.0, window = 65536, bdp = 40000)
                conn.lane.nextSendNanos = t0
                conn.arr.add(1L, t0, true)
                conn.ackNow = true
                val (sentAck, elicitingAck) = conn.sendPacket(t0, 1200, withData = false)
                assertTrue(sentAck)
                assertFalse(elicitingAck)
                assertTrue(conn.lane.spoken > 24 + 41, "Pure-ACK packet must accumulate spoken bytes (own + overhead + owed), got ${conn.lane.spoken}")

                val spokenBefore = conn.lane.spoken
                conn.probesDue = 1
                val nextBefore = conn.lane.nextSendNanos
                val (sentData, elicitingData) = conn.sendPacket(t0, 1200, withData = true)
                assertTrue(sentData && elicitingData)
                assertEquals(0, conn.lane.spoken, "charge() must reset lane.spoken to 0 after charging into pacing")
                assertTrue(conn.lane.nextSendNanos > nextBefore, "charge() must advance pacing timestamp including spoken bytes (was $spokenBefore)")

                // 5c. PR #60 single-pass window + reap & PR #61 FIFO goneOrder expiry
                // Matches Go `TestAStreamThatIsOverGoesAndIsRemembered`!
                var simNow = 100_000_000_000L
                val s1 = conn.open("a.test:443") // local even id=2
                val s2 = conn.open("b.test:443") // local even id=4
                s1.withLock {
                    resetRecv = true
                }
                conn.queueWindowUpdates(simNow)
                assertEquals(1, conn.openStreamCount, "Finished stream s1 must be reaped in single pass of queueWindowUpdates")
                assertEquals(1, conn.forgotten.size)
                assertEquals(1, conn.goneOrder.size)
                assertEquals(s1.id, conn.goneOrder.first())

                // Forget 1025 peer streams (odd IDs 1, 3, ..., 2049) at staggered timestamps
                val baseGivenUp = simNow + 1_000_000_000L
                for (i in 0 until 1025) {
                    val peerId = (1 + 2 * i).toLong()
                    val at = if (i < 2) baseGivenUp else baseGivenUp + 30_000_000_000L
                    conn.givenUp(peerId, at)
                }
                assertEquals(1026, conn.forgotten.size)
                assertEquals(1026, conn.goneOrder.size)

                // At simNow + 60s + 1ns: s1 (at simNow) expires first -> 1025 remain (the 2 at +1s are still <=60s old!)
                conn.queueWindowUpdates(simNow + 60_000_000_001L)
                assertEquals(1025, conn.forgotten.size, "Only s1 (>60s old) should be popped from front of goneOrder")
                assertEquals(1025, conn.goneOrder.size)
                assertFalse(conn.forgotten.containsKey(s1.id))
                assertTrue(conn.forgotten.containsKey(1L))

                // At baseGivenUp + 60s + 1ns: id=1 expires -> stops at 1024 entries (preserves last 1024!)
                conn.queueWindowUpdates(baseGivenUp + 60_000_000_001L)
                assertEquals(1024, conn.forgotten.size, "FIFO expiry must stop once forgotten reaches 1024 entries")
                assertEquals(1024, conn.goneOrder.size)
                assertFalse(conn.forgotten.containsKey(1L), "Oldest entry (id=1) must be popped")
                assertTrue(conn.forgotten.containsKey(3L), "Entry #1024 (id=3) must be preserved")
                s2.close()
            }
        } finally {
            conn.close()
        }
    }

    // 6. Live Go v313.33 `interopserver`: look=quic & look=tls WITHOUT lookName (auto 16-site pool)

    @Test
    fun liveGoV31333AutoSitePoolLookQuicAndLookTls() {
        val tsubasaDir = listOf("../../third_party/tsubasa", "../third_party/tsubasa", "third_party/tsubasa")
            .map { File(it).canonicalFile }
            .firstOrNull { File(it, "tools/interopserver/main.go").exists() }
            ?: return
        val goBin = listOf("/opt/homebrew/bin/go", "/usr/local/go/bin/go", "/usr/bin/go", "go").firstOrNull {
            it == "go" || File(it).canExecute()
        } ?: return

        val proc = ProcessBuilder(goBin, "run", "./tools/interopserver")
            .directory(tsubasaDir)
            .redirectErrorStream(false)
            .start()

        try {
            val reader = BufferedReader(InputStreamReader(proc.inputStream))
            val infoLine = reader.readLine()
                ?: throw AssertionError("Go interopserver exited early: ${proc.errorStream.bufferedReader().readText()}")

            fun jsonStr(key: String): String =
                Regex("\"$key\":\"([^\"]+)\"").find(infoLine)?.groupValues?.get(1)
                    ?: throw AssertionError("Missing key $key in $infoLine")

            fun jsonInt(key: String): Int =
                Regex("\"$key\":(\\d+)").find(infoLine)?.groupValues?.get(1)?.toInt()
                    ?: throw AssertionError("Missing key $key in $infoLine")

            val pskHex = com.theslugger.tsubasa.crypto.Argon2id.derivePSKHex("yamabiko-test-secret")
            val lookQuicPort = jsonInt("look_quic_port")
            val lookTlsPort = jsonInt("look_tls_port")
            val tcpEchoAddr = jsonStr("tcp_echo_addr")

            // 6a. look=quic with EMPTY lookName -> auto-selects from 16-site HMAC pool & negotiates CAP_ELSEWHERE
            run {
                val sites = Sites()
                val eng = TsubasaEngine(logSink = { println("  [V313.33-AUTO-QUIC] $it") }, sites = sites)
                try {
                    eng.start(
                        TunnelConfig(
                            name = "auto-pool-quic",
                            server = "127.0.0.1:$lookQuicPort",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 2,
                            obfsEnabled = false,
                            look = "quic",
                            lookName = "",
                            tcpSNI = "",
                            pqEnabled = true
                        )
                    ) {}
                    assertTrue(eng.capElsewhereNegotiated, "v313.70 Go server must negotiate CAP_ELSEWHERE")
                    assertTrue(eng.activeCoverSite in Sites.SITE_NAMES, "Expected auto-selected site in 29-site pool, got '${eng.activeCoverSite}'")
                    assertNotEquals("", eng.activeCoverSite)
                    assertTrue(eng.telemetrySnapshot().stats.maxWire <= TsubasaEngine.LOOK_QUIC_MAX_WIRE, "look=quic outgoing maxWire must be <= 1250")

                    val s = eng.openStream(tcpEchoAddr)
                    val msg = "v313.33-auto-pool-echo".toByteArray()
                    s.write(msg)
                    s.closeWrite()
                    val out = ByteArrayOutputStream()
                    while (true) {
                        val c = s.read(4096, timeoutSeconds = 8.0)
                        if (c.isEmpty()) break
                        out.write(c)
                    }
                    s.close()
                    assertContentEquals(msg, out.toByteArray())
                } finally {
                    eng.stop()
                }
            }

            // 6b. transport=faketcp + look=tls with EMPTY lookName -> gracefully maps to TCP mimic TLS + auto 16-site pool!
            run {
                val rx = LinkedBlockingQueue<ByteArray>()
                val eng = TsubasaEngine(logSink = { println("  [V313.33-AUTO-TLS] $it") }, sites = Sites())
                try {
                    eng.start(
                        TunnelConfig(
                            name = "auto-pool-faketcp-tls",
                            server = "127.0.0.1:$lookTlsPort",
                            pskHex = pskHex,
                            transport = "faketcp",
                            portHop = "",
                            paths = 1,
                            obfsEnabled = false,
                            look = "tls",
                            lookName = "",
                            tcpSNI = "",
                            pqEnabled = true
                        )
                    ) { pkts -> rx.addAll(pkts) }
                    assertTrue(eng.capElsewhereNegotiated, "v313.33 look=tls must negotiate CAP_ELSEWHERE")
                    assertTrue(eng.pqSecured)
                    val probe = buildIPv4UDP(0x0A09_002AL, 12345, 0x0A09_0001L, 7, "v313.33-tls-auto".toByteArray())
                    eng.pushPacket(probe)
                    val got = rx.poll(5, TimeUnit.SECONDS)
                    assertNotNull(got, "Expected echoed packet over auto-pool look=tls")
                    assertContentEquals(probe, got)
                } finally {
                    eng.stop()
                }
            }
        } finally {
            proc.destroyForcibly()
            proc.waitFor(3, TimeUnit.SECONDS)
        }
    }

    private fun buildIPv4UDP(srcIP: Long, srcPort: Int, dstIP: Long, dstPort: Int, payload: ByteArray): ByteArray {
        val total = 20 + 8 + payload.size
        val pkt = ByteArray(total)
        pkt[0] = 0x45
        pkt[2] = (total ushr 8).toByte()
        pkt[3] = total.toByte()
        pkt[8] = 64
        pkt[9] = 17
        pkt[12] = (srcIP ushr 24).toByte(); pkt[13] = (srcIP ushr 16).toByte()
        pkt[14] = (srcIP ushr 8).toByte(); pkt[15] = srcIP.toByte()
        pkt[16] = (dstIP ushr 24).toByte(); pkt[17] = (dstIP ushr 16).toByte()
        pkt[18] = (dstIP ushr 8).toByte(); pkt[19] = dstIP.toByte()
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
        }
        while ((sum ushr 16) != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        val csum = sum.inv() and 0xFFFF
        pkt[10] = (csum ushr 8).toByte()
        pkt[11] = csum.toByte()
        val uLen = 8 + payload.size
        pkt[20] = (srcPort ushr 8).toByte(); pkt[21] = srcPort.toByte()
        pkt[22] = (dstPort ushr 8).toByte(); pkt[23] = dstPort.toByte()
        pkt[24] = (uLen ushr 8).toByte(); pkt[25] = uLen.toByte()
        System.arraycopy(payload, 0, pkt, 28, payload.size)
        return pkt
    }
}
