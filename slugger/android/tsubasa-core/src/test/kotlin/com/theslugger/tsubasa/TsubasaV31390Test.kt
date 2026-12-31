// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaResponder
import com.theslugger.tsubasa.fec.AlongSent
import com.theslugger.tsubasa.link.CCTally
import com.theslugger.tsubasa.link.FatesEstimator
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.LinkFields
import com.theslugger.tsubasa.link.PathCredit
import com.theslugger.tsubasa.link.PathEstimator
import com.theslugger.tsubasa.link.ReachProber
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.routing.PacketDNSInterceptor
import com.theslugger.tsubasa.routing.RoutingAction
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.stream.RecvStore
import com.theslugger.tsubasa.stream.StreamConfig
import com.theslugger.tsubasa.stream.StreamConn
import com.theslugger.tsubasa.transport.Sites
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.tsubasa.transport.TunnelConfig
import com.theslugger.tsubasa.wire.FrameCodec
import com.theslugger.tsubasa.wire.FrameException
import com.theslugger.tsubasa.wire.NackEntry
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Targeted JUnit 5 verification suite for upstream `tsubasa v313.71` + `v313.90` upgrades on Android:
 * (a) 64-entry block [RecvStore] + [RecvStore.ALL_HERE] + `advance` / `whole` / `rest`
 * (b) [StreamConn] `still` / `owes()` idle scan skip, cached stream list, and dynamic shared `sendShare`
 * (c) [StreamConn] 1-RTT receive-only stall detection (`lull`, `expects`, `asks`, `pingAt`) & reset to `0`
 * (d) [ReachProber] fast re-probe under >12.5% loss + lost-report `again` retry, [AlongSent.pass], [FatesEstimator.pass],
 *     and [TsubasaLink] Along PR #79/#80/#81 + `encodeStream` `longest()` fallback
 * (e) `CAP_CREDIT` / `FieldCredit (0x1a)` round-trip, [PathEstimator.lend], [CCTally.skip], `spent`/`scarce`,
 *     comma-separated `lookName` + `said()` redaction + `Sites.Far`, and [SplitRules.isLocalNetworkDomain]
 */
class TsubasaV31390Test {

    // (a) 64-entry block StreamRecvStore + ALL_HERE + advance / whole / rest

    @Test
    fun recvStore64EntryBlocksAllHereAdvanceWholeAndRest() {
        assertEquals(64, RecvStore.IN_BLOCK)
        val store = RecvStore()
        store.advance(1L)

        // Leave a loss gap at pn = 5 while packets 64..319 arrive with zero retained bytes.
        // Every full 64-entry block behind the gap must collapse to the shared ALL_HERE singleton!
        for (pn in 1L..319L) {
            if (pn == 5L) continue
            assertTrue(store.put(pn, bytes = null, first = 0L, index = 0))
        }
        assertFalse(store.got(5L), "Missing packet pn=5 must remain unreceived")
        assertFalse(store.isBlockAllHere(5L), "Block 0 with missing pn=5 must not be ALL_HERE")
        for (pn in 64L..319L) {
            assertTrue(store.got(pn), "Packet pn=$pn must be marked received")
            assertTrue(store.isBlockAllHere(pn), "Completed zero-retained block containing pn=$pn must be ALL_HERE")
        }
        assertEquals(0, store.held)
        assertTrue(store.hasSpare, "Collapsing mutable blocks to ALL_HERE must retain one reusable spare block")
        assertEquals(4, store.whole(), "Expected 4 ALL_HERE blocks (64..319)")

        // Put a full 64-entry block (320..383) WITH retained stripe payload bytes.
        val payload = ByteArray(100) { 0x5A }
        for (pn in 320L..383L) {
            assertTrue(store.put(pn, bytes = payload.copyOf(), first = 320L, index = (pn - 320L).toInt()))
        }
        assertEquals(6400, store.held)
        assertFalse(store.isBlockAllHere(320L), "Block retaining stripe bytes must not collapse to ALL_HERE")
        assertNotNull(store.slot(320L)?.bytes)

        // Free stripe bytes and collapse via whole(320, 383) -> ALL_HERE + held == 0
        for (pn in 320L..383L) {
            store.freeBytes(pn, expectedFirst = 320L)
        }
        assertEquals(0, store.held)
        assertEquals(1, store.whole(320L, 383L))
        assertTrue(store.isBlockAllHere(320L))
        assertTrue(store.got(350L))
        assertNull(store.slot(350L), "ALL_HERE block retains zero per-slot payload references")

        // Advance past everything -> frees blocks, retains single spare, then rest() clears spare
        store.advance(400L)
        assertEquals(400L, store.base)
        assertTrue(store.got(5L), "Packets below base must report got=true")
        assertEquals(0, store.held)
        store.rest()
        assertFalse(store.hasSpare, "rest() must release the reusable spare block")
        assertEquals(0, store.blockTableSize, "rest() must trim empty block table")
    }

    // (b) StreamConn `still` / `owes()` & dynamic shared `sendShare`

    @Test
    fun streamConnStillOwesAndDynamicSharedSendBuffer() {
        val sent = CopyOnWriteArrayList<ByteArray>()
        var maxPkt = 0
        val sendBufBytes = 1 shl 20 // 1 MiB
        val conn = StreamConn(
            StreamConfig(
                send = { pkt ->
                    sent.add(pkt)
                    true
                },
                maxPacket = { maxPkt },
                sendBuffer = sendBufBytes,
                initialRTTSeconds = 0.02,
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0
            )
        )
        try {
            // Initially no streams -> wantSend=false sets still=true
            conn.runOnLoopForTest {
                assertFalse(conn.wantSend())
                assertTrue(conn.still, "Empty idle StreamConn must set still=true")
                assertEquals(sendBufBytes, conn.sendShare.get())
            }

            // Open 1 stream -> owes() is true, still cleared to false
            val s1 = conn.open("upload1.example:443")
            assertTrue(s1.owes(), "Newly opened local stream must report owes=true")
            assertFalse(conn.still, "Opening a stream must clear still=false")

            // Write 64 KiB on 1 stream -> filling == 1 -> keeps FULL sendBuffer (1 MiB)!
            val chunk64K = ByteArray(64 shl 10) { 0x41 }
            assertEquals(chunk64K.size, s1.writeNonBlocking(chunk64K))
            conn.runOnLoopForTest {
                conn.queueWindowUpdates(System.nanoTime())
                assertEquals(sendBufBytes, conn.sendShare.get(), "Single uploading stream must keep full sendBuffer")
                assertFalse(conn.still)
            }

            // Open 40 idle streams (0 bytes written) -> still only 1 uploading stream -> keeps FULL sendBuffer!
            val idleStreams = List(40) { idx -> conn.open("idle$idx.example:443") }
            conn.runOnLoopForTest {
                conn.queueWindowUpdates(System.nanoTime())
                assertEquals(sendBufBytes, conn.sendShare.get(), "Idle streams must not shrink single uploader's sendBuffer")
            }

            // Write 64 KiB to 15 of the other streams (total 16 concurrent uploaders) -> shared 1 MiB / 16 = 64 KiB!
            for (i in 0 until 15) {
                assertEquals(chunk64K.size, idleStreams[i].writeNonBlocking(chunk64K))
            }
            conn.runOnLoopForTest {
                conn.queueWindowUpdates(System.nanoTime())
                assertEquals(
                    sendBufBytes / 16,
                    conn.sendShare.get(),
                    "16 concurrent uploaders must share sendBuffer dynamically (1 MiB / 16 = 64 KiB)"
                )
            }

            // Write 32 KiB (= MIN_SEND_SHARE) to all 40 extra streams (total 41 uploaders) -> floored at MIN_SEND_SHARE (32 KiB)
            val chunk32K = ByteArray(StreamConn.MIN_SEND_SHARE) { 0x42 }
            for (i in 15 until 40) {
                assertEquals(chunk32K.size, idleStreams[i].writeNonBlocking(chunk32K))
            }
            conn.runOnLoopForTest {
                conn.queueWindowUpdates(System.nanoTime())
                assertEquals(
                    StreamConn.MIN_SEND_SHARE,
                    conn.sendShare.get(),
                    "41 concurrent uploaders on 1 MiB buffer must clamp at 32 KiB floor"
                )
            }
            // Verify dynamic backpressure enforces the 32 KiB cap on an additional stream.
            assertEquals(0, idleStreams[39].writeNonBlocking(chunk32K), "32 KiB-full stream must apply backpressure at MIN_SEND_SHARE")

            // Reset all streams -> owes() becomes false for all -> still transitions to true cleanly
            s1.reset()
            for (st in idleStreams) st.reset()
            conn.runOnLoopForTest {
                conn.queueWindowUpdates(System.nanoTime())
                assertFalse(s1.owes())
                assertTrue(conn.still, "Once no streams owe data/OPEN/FIN, still must become true")
                assertEquals(sendBufBytes, conn.sendShare.get(), "Idle conn must restore full sendBuffer share")
            }
        } finally {
            conn.close()
        }
    }

    // (c) 1-RTT receive-only stall detection (`lull`) & reset to 0 (0 Hz Doze)

    @Test
    fun streamConnLullStallDetectionAndResetToZero() {
        val conn = StreamConn(
            StreamConfig(
                send = { true },
                maxPacket = { 1200 },
                initialRTTSeconds = 0.050, // basePto = 50ms + 4*25ms + 5ms = 155ms
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0
            )
        )
        try {
            val s = conn.open("download.example:443")
            // Mark OPEN sent so stream is idle with listed == 0
            s.withLock { openSent = true }

            val t0 = 10_000_000_000L
            conn.runOnLoopForTest {
                assertEquals(0, conn.lull)
                assertNull(conn.pingAt(t0), "Idle stream with no active download/request must have null pingAt (0 Hz)")

                // 1. Full-size non-FIN inbound STREAM arms lull = 1
                conn.expects(packetSize = 1200, sawNonFinStream = true, sawFin = false, nowNanos = t0)
                assertEquals(1, conn.lull)
                val firstPingAt = assertNotNull(conn.pingAt(t0), "Armed lull=1 must schedule a 1-RTT stall ping")
                val basePto = firstPingAt - t0
                assertTrue(basePto in 100_000_000L..300_000_000L, "Expected ~155ms basePto, got ${basePto / 1e6}ms")

                // 2. Firing lull pings (sending the PING & getting pure TALLY ack with no data)
                //    doubles lull (1 -> 2 -> 4 -> 8 -> 0 once > 2000ms)
                var curT = firstPingAt
                val seenLulls = ArrayList<Int>()
                var steps = 0
                while (conn.lull > 0 && steps < 16) {
                    conn.onTimers(curT)
                    seenLulls.add(conn.lull)
                    // Simulate transmitting the lull PING and receiving peer's empty TALLY ACK
                    val (sentPing, _) = conn.sendPacket(curT, 1200, withData = true)
                    assertTrue(sentPing, "Lull timer must elicit a PING packet at step=$steps")
                    conn.unacked.clear()
                    conn.unackedHead = 0
                    conn.listed = 0
                    val nextAt = conn.pingAt(curT)
                    if (nextAt == null) break
                    curT = nextAt
                    steps += 1
                }
                assertEquals(0, conn.lull, "lull MUST reset to 0 once lull * pto > 2000ms (0 Hz Doze!)")
                assertTrue(seenLulls.contains(2) && seenLulls.contains(4), "Expected exponential lull doubling: $seenLulls")
                assertNull(conn.pingAt(curT + 1_000_000_000L), "Once lull resets to 0, pingAt must stay null")

                // 3. Asking stream arms lull = LULL_ASKED (4)
                s.withLock { answer = 512L }
                conn.asks(curT)
                assertEquals(StreamConn.LULL_ASKED, conn.lull)

                // 4. Inbound FIN clears asking and resets lull = 0 immediately
                s.withLock {
                    answer = 0L
                    finRecv = true
                }
                conn.expects(packetSize = 200, sawNonFinStream = false, sawFin = true, nowNanos = curT + 10_000_000L)
                assertEquals(0, conn.lull)
                assertNull(conn.pingAt(curT + 10_000_000L))
            }
        } finally {
            conn.close()
        }
    }

    // (d) PathReach fast re-probe under >12.5% loss + lost-report `again` + AlongSent.pass + Fates.pass + encodeStream fallback

    @Test
    fun reachFastReprobeLostReportAgainFatesPassAlongPassAndEncodeStreamFallback() {
        // 1. ReachProber: lost-report `again` retry when high - probeNums[0] > 127
        val prober = ReachProber()
        val t0 = 1_000_000_000L
        val burst = prober.trigger(0, suspect = 1344, drops = 0, baseMaxWire = 1360, obfsOverhead = 0, capProbed = true, nowNanos = t0)
        assertEquals(ReachProber.PROBE_BURST_COUNT, burst.size)
        val nums = LongArray(burst.size) { 100L + it }
        val sizes = IntArray(burst.size) { burst[it].size }
        prober.recordSent(0, nums, sizes)
        val ceilingBefore = prober.ceiling(0)

        // Original FieldReport lost -> report arrives much later at highNum = 250 (250 - 100 = 150 > 127)
        val (ceilOnLost, retryBurst) = prober.answer(0, highNum = 250L, came0 = 0L, came1 = 0L, nowNanos = t0 + 50_000_000L, loss = 0.0)
        assertEquals(0, ceilOnLost, "Lost-report retry must not update ceiling")
        assertEquals(ReachProber.PROBE_BURST_COUNT, retryBurst.size, "Must re-emit probe burst once on scrolled-off report")
        assertEquals(ceilingBefore, prober.ceiling(0), "Ceiling must not collapse to 508B on scrolled-off report")

        // 2. ReachProber: fast re-probe at 250ms << guesses when most <= under && whole && loss > 0.125 && guesses < 7
        val proberLoss = ReachProber()
        var curTasks = proberLoss.trigger(0, suspect = 1344, drops = 0, baseMaxWire = 1360, obfsOverhead = 0, capProbed = true, nowNanos = t0)
        var now = t0
        var seq = 1L
        // Narrow to ~1280B so we enter `whole = true` confirmation burst `[most, 1360]`
        var guard = 0
        while (curTasks.size == ReachProber.PROBE_BURST_COUNT && guard < 10) {
            val pNums = LongArray(curTasks.size) { seq++ }
            val pSizes = IntArray(curTasks.size) { curTasks[it].size }
            proberLoss.recordSent(0, pNums, pSizes)
            val high = pNums.last()
            var c0 = 0L
            for (i in pNums.indices) {
                if (pSizes[i] <= 1280) c0 = c0 or (1L shl (high - pNums[i]).toInt())
            }
            now += 20_000_000L
            curTasks = proberLoss.answer(0, high, c0, 0L, now, loss = 0.20).second
            guard += 1
        }
        assertEquals(2, curTasks.size, "Expected 2-probe confirmation burst [most, baseLongest]")
        // Drop the 1360B confirmation probe while loss = 0.20 (> 0.125) -> fast re-probe at 250ms << 0!
        val cNums = LongArray(2) { seq++ }
        val cSizes = IntArray(2) { curTasks[it].size }
        proberLoss.recordSent(0, cNums, cSizes)
        val cHigh = cNums.last()
        val onlyUnderArrived = 1L shl (cHigh - cNums[0]).toInt()
        now += 20_000_000L
        proberLoss.answer(0, cHigh, onlyUnderArrived, 0L, now, loss = 0.20)
        assertEquals(1, proberLoss.guessesCount(0))
        assertEquals(
            ReachProber.REACH_SOON_NANOS,
            proberLoss.nextProbeDelayNanos(0, now),
            "First fast re-probe under >12.5% loss must be 250ms instead of 30s"
        )

        // 3. FatesEstimator.pass(path): skips oversized PMTU probes so weather loss stays 0%
        val fates = FatesEstimator()
        for (n in 1L..20L) {
            fates.onSend(0, n, t0 + n * 5_000_000L)
        }
        // Packets 1..10 arrived, then packets 11..20 were oversized PMTU probes and all lost
        fates.pass(0, upToNum = 20L)
        assertEquals(20L, fates.judgedNum(0))
        fates.onReport(0, highNum = 20L, came0 = 0L, came1 = 0L, queueNanos = 0L, nowNanos = t0 + 150_000_000L)
        assertEquals(0.0, fates.weather(intArrayOf(0)).rawLoss, "Oversized PMTU probes skipped via pass() must not poison Fates loss")

        // 4. AlongSent.pass(n) & forget()
        val alongSent = AlongSent()
        for (i in 0 until 10) {
            alongSent.add(ByteArray(200) { i.toByte() }, t0 + i * 1_000_000L)
        }
        assertEquals(10, alongSent.availableEndingAt(9L))
        alongSent.pass(4L)
        assertEquals(5L, alongSent.firstNum)
        assertEquals(5, alongSent.availableEndingAt(9L))
        assertEquals(0, alongSent.availableEndingAt(4L))
        assertNotNull(alongSent.repair(9L, 5))
        alongSent.forget()
        assertFalse(alongSent.hasRing)
        assertEquals(0, alongSent.heldCount)
        assertEquals(10L, alongSent.firstNum)

        // 5. TsubasaLink: encodeStream `longest()` fallback behind shrunken baseMaxWire + Along PR #79/#80/#81
        val psk = TsubasaCrypto.randomBytes(32)
        val caps = (TsubasaCrypto.CAPABILITIES or TsubasaCrypto.CAP_ALONG) and TsubasaCrypto.CAP_PQ.inv()
        val init = TsubasaInitiator(psk, caps = caps)
        val acc = TsubasaResponder(psk, caps = caps).accept(init.makeHello())
        val linkA = TsubasaLink(init.finish(acc.response), maxWire = 1360)
        assertEquals(1360, linkA.longest())
        assertTrue(linkA.fits(508))
        assertEquals(508, linkA.outgoingMaxWire)
        assertEquals(1360, linkA.longest())
        // Pre-cut 1100B stream packet overflows 508B but fits longest()=1360 -> MUST NOT stall!
        val sealedStream = linkA.encodeStream(token = 42L, packet = ByteArray(1100) { 0x33 })
        assertTrue(sealedStream.size > 1100)
        // Truly oversized 1500B stream packet (> longest()=1360) still throws FrameException
        assertFailsWith<FrameException> {
            linkA.encodeStream(token = 42L, packet = ByteArray(1500) { 0x33 })
        }

        // Along oversize repair skip (PR #80/#81) & PR #79 burst-end timestamp
        val init2 = TsubasaInitiator(psk, caps = caps)
        val acc2 = TsubasaResponder(psk, caps = caps).accept(init2.makeHello())
        val alongLink = TsubasaLink(init2.finish(acc2.response), maxWire = 1360)
        alongLink.enableFEC(16, 1)
        alongLink.enableHARQ()
        // Send 2 large sources (1000B) then shrink ceiling via fits(600)
        alongLink.encode(ByteArray(1000) { 0x11 })
        alongLink.encode(ByteArray(1000) { 0x22 })
        alongLink.fits(600)
        // NACK asking for repair on oversized source 0 -> wireLen > 600 -> skipped + sent.pass(0) advances firstNum!
        val nackRepairs = alongLink.answerNack(listOf(NackEntry(gen = (1L shl 16) or 0L, have = 1, tryNum = 1)))
        assertTrue(nackRepairs.isEmpty(), "Oversized Along repair exceeding arrives ceiling must be skipped")
        assertTrue(alongLink.alongFirstNum() >= 1L, "Skipping oversized Along repair must advance sent.first via pass()")
        assertEquals(0L, alongLink.alongLastRepairAtNanos(), "Non-tail skipped repair must not record burst-end timestamp")
    }

    // (e) CapCredit / FieldCredit (0x1a) round-trip + CCTally.skip + Sites comma lookName/said/Far + isLocalNetworkDomain

    @Test
    fun capCreditFieldCreditTallySkipSitesAndLocalNetworkDomains() {
        // 1. CapCredit & FieldCredit (0x1a) encode/decode + spends() formula
        assertEquals(1L shl 28, TsubasaCrypto.CAP_CREDIT)
        assertEquals(0x1A, FrameCodec.FIELD_CREDIT)
        assertEquals(FrameCodec.FIELD_CREDIT, FrameCodec.FIELD_DECL_HI)
        assertEquals(11, LinkFields.N_DECL)
        assertEquals(1, LinkFields.ON_TRIAL)
        assertEquals(1, LinkFields.spends(LinkFields.ON_TRIAL))
        assertEquals(3, LinkFields.spends(10))
        assertEquals(8, LinkFields.spends(20))
        assertEquals(40, LinkFields.spends(100))
        assertEquals(80, LinkFields.spends(200))

        val entries = listOf(PathCredit(0, 200), PathCredit(3, LinkFields.ON_TRIAL))
        val enc = LinkFields.encodeCredit(entries)
        assertEquals(6, enc.size)
        assertEquals(entries, LinkFields.parseCredit(enc))

        // Live TsubasaLink FieldCredit round-trip + Estimator.lend + scarce/left + StreamConn spent/stripeAhead
        val psk = TsubasaCrypto.randomBytes(32)
        val caps = TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_PQ.inv()
        val init = TsubasaInitiator(psk, caps = caps)
        val acc = TsubasaResponder(psk, caps = caps).accept(init.makeHello())
        val cli = TsubasaLink(init.finish(acc.response))
        val srv = TsubasaLink(acc.session)
        assertTrue(cli.hasCapability(TsubasaCrypto.CAP_CREDIT))
        assertFalse(srv.estimator(0).view().scarce, "Normal line (credit=0) must have scarce=false")

        cli.flowBegins(0)
        srv.flowBegins(0)
        assertTrue(cli.setCredit(0, 200))
        val declWires = cli.tell()
        assertTrue(declWires.isNotEmpty())
        val evs = declWires.flatMap { srv.decode(it) }
        val creditEv = evs.filterIsInstance<LinkEvent.Credit>().firstOrNull()
        assertNotNull(creditEv, "Peer must receive LinkEvent.Credit on FieldCredit (0x1a)")
        assertEquals(listOf(PathCredit(0, 200)), creditEv.credits)
        assertEquals(200, srv.credit(0))
        val vBefore = srv.estimator(0).view()
        assertTrue(vBefore.scarce)
        assertEquals(80, vBefore.left)

        // Spend all 80 packets on srv path 0 -> left drops to 0 -> StreamConn.windowOpen() returns false
        for (i in 0 until 80) {
            srv.estimator(0).onSend(i.toLong(), 1000, 1_000_000_000L + i * 1_000_000L)
        }
        val vSpent = srv.estimator(0).view()
        assertTrue(vSpent.scarce)
        assertEquals(0, vSpent.left)
        val sc = StreamConn(
            StreamConfig(
                send = { true },
                maxPacket = { 1200 },
                pathProvider = { srv.estimator(0) },
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0
            )
        )
        try {
            sc.runOnLoopForTest {
                sc.look()
                assertFalse(sc.windowOpen(1200), "StreamConn.windowOpen must block when pv.scarce && pv.left <= 0")
            }
        } finally {
            sc.close()
        }

        // Clearing credit (0) restores scarce=false
        cli.setCredit(0, 0)
        for (w in cli.tell()) srv.decode(w)
        assertEquals(0, srv.credit(0))
        assertFalse(srv.estimator(0).view().scarce)

        // 2. CCTally.skip() undoes outage loss gap and re-anchors cleanly
        val tally = CCTally(minLossPackets = 5.0)
        val ts = 1_000_000_000L
        tally.add(10L, 10L, ts)
        tally.add(20L, 20L, ts + 10_000_000L)
        assertEquals(0.0, tally.loss().loss, 1e-6)
        assertFalse(tally.skip(), "skip() with 0 gap must return false")
        tally.add(21L, 21L, ts + 20_000_000L)
        tally.add(71L, 22L, ts + 30_000_000L) // 49-packet outage gap
        assertTrue(tally.loss().loss > 0.5)
        assertTrue(tally.skip(), "skip() after 49-packet gap must return true")
        assertEquals(0.0, tally.loss().loss, 1e-6, "skip() must undo the outage loss gap")
        assertEquals(11.0, tally.counted(), 0.5, "skip() must subtract 49-pkt gap from counted (10 + 1 arrived = 11)")

        // 3. Sites: comma/whitespace-separated lookName, said() redaction, Far cut tracking
        assertEquals(
            listOf("a.example", "b.example", "c.example"),
            Sites.givenNames("a.example, b.example  c.example,\ta.example")
        )
        assertEquals("<given>", Sites.said("secret.example", "secret.example"))
        assertEquals("<given#2>", Sites.said("two.example", "one.example, two.example"))
        assertEquals("www.dell.com", Sites.said("www.dell.com", "secret.example"))

        val sites = Sites()
        assertEquals(0, sites.far("quic"))
        assertEquals(0, sites.cut("quic", 5)) // < FLOW_LEAST (8) ignored
        assertEquals(0, sites.cut("quic", 120)) // 1 cut < CUTS_BELIEVED (2)
        assertEquals(100, sites.cut("quic", 100)) // 2nd cut -> believed min(120, 100) = 100
        assertEquals(100, sites.far("quic"))
        // 5 newer cuts push out 100 (CUTS_KEPT = 5)
        for (c in intArrayOf(210, 220, 230, 240, 250)) sites.cut("quic", c)
        assertEquals(210, sites.far("quic"))
        sites.goesOn("quic", Sites.FLOW_GOES_ON)
        assertEquals(0, sites.far("quic"), "goesOn(800) must clear believed cuts")

        // 4. Local network domains (`names.Kept`) + precedence (Mesh *.internal & custom block/proxy FIRST)
        for (dom in listOf(
            "router.lan", "nas.home", "git.corp", "printer.local",
            "wiki.intranet", "db.private", "localhost.localdomain", "box.home.arpa",
            "UPPER.LOCAL."
        )) {
            assertTrue(SplitRules.isLocalNetworkDomain(dom), "Expected local network domain: $dom")
            assertTrue(SplitRules.isDirectDomain(dom), "Local domain should default to DIRECT: $dom")
        }
        for (nonLocal in listOf("alice.internal", "notlan.com", "example.local.com", "myhome.arpa", "")) {
            assertFalse(SplitRules.isLocalNetworkDomain(nonLocal), "Must NOT match as local network domain: $nonLocal")
        }
        // Custom block & proxy override local network domains FIRST
        try {
            SplitRules.setCustomRules(listOf("domain,blocked.lan,block", "domain,tunneled.corp,proxy"))
            assertEquals(RoutingAction.BLOCK, SplitRules.evaluateDomain("blocked.lan").action)
            assertEquals(RoutingAction.PROXY, SplitRules.evaluateDomain("tunneled.corp").action)
            assertEquals(RoutingAction.DIRECT, SplitRules.evaluateDomain("other.lan").action)
        } finally {
            SplitRules.setCustomRules(emptyList())
        }

        // PacketDNSInterceptor: Mesh *.internal resolves first; local domain never leaks to remote tunnel even in strictPrivacyDNS!
        val tunnelOut = CopyOnWriteArrayList<ByteArray>()
        val tunIn = CopyOnWriteArrayList<ByteArray>()
        val localLatch = CountDownLatch(1)
        val interceptor = PacketDNSInterceptor(
            virtualDNS = "10.9.0.254",
            remoteDNS = "1.1.1.1",
            domesticDNS = listOf("127.0.0.1"), // unreachable local port -> forces fallback check
            strictPrivacyDNS = true,
            meshHostResolver = { q -> if (q == "laptop.internal") 0x0A00_0005L else null },
            sendToTunnel = { tunnelOut.add(it) },
            deliverToTUN = { pkts ->
                tunIn.addAll(pkts)
                if (tunIn.size >= 2) localLatch.countDown()
            }
        )
        try {
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!
            // Mesh *.internal resolves synchronously first
            val meshQ = buildDnsQuery(0x5001, "laptop.internal", 1)
            assertTrue(interceptor.interceptOutboundSingle(PacketDNSInterceptor.buildIPv4UDP(clientIP, 55101, vdnsIP, 53, meshQ)))
            assertEquals(1, tunIn.size)
            assertEquals(0, tunnelOut.size)

            // Local network domain must NOT be forwarded to remote tunnel even under strictPrivacyDNS=true
            val lanQ = buildDnsQuery(0x5002, "printer.lan", 1)
            assertTrue(interceptor.interceptOutboundSingle(PacketDNSInterceptor.buildIPv4UDP(clientIP, 55102, vdnsIP, 53, lanQ)))
            assertTrue(localLatch.await(2, TimeUnit.SECONDS), "Local domain query should complete without leaking to tunnel")
            assertEquals(0, tunnelOut.size, "Local network domain must NEVER leak to remote tunnel DNS")
        } finally {
            interceptor.stop()
        }

        // Verify TunnelConfig defaults for renewFlows & version
        val cfg = TunnelConfig(server = "198.51.100.4:443", pskHex = "00".repeat(32), lookName = "private.example")
        assertTrue(cfg.renewFlows)
        assertFalse(cfg.toString().contains("private.example"), "TunnelConfig.toString() must redact given lookName")
        assertEquals("3.5.8-kotlin", TsubasaEngine.ENGINE_VERSION)
    }

    private fun buildDnsQuery(txId: Int, domain: String, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01); out.write(0x00) // RD=1
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x00) // ANCOUNT=0
        out.write(0x00); out.write(0x00) // NSCOUNT=0
        out.write(0x00); out.write(0x00) // ARCOUNT=0
        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.UTF_8)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qtype ushr 8) and 0xFF); out.write(qtype and 0xFF)
        out.write(0x00); out.write(0x01) // QCLASS=IN
        return out.toByteArray()
    }
}
