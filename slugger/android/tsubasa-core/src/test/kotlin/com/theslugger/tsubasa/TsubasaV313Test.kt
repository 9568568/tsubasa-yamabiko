// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa

import com.theslugger.tsubasa.crypto.Ed25519
import com.theslugger.tsubasa.crypto.HandshakePieces
import com.theslugger.tsubasa.crypto.HybridInit
import com.theslugger.tsubasa.crypto.PathJoin
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaResponder
import com.theslugger.tsubasa.crypto.TsubasaSession
import com.theslugger.tsubasa.crypto.X25519
import com.theslugger.tsubasa.fec.AlongCame
import com.theslugger.tsubasa.fec.AlongHow
import com.theslugger.tsubasa.fec.AlongPicks
import com.theslugger.tsubasa.fec.AlongSent
import com.theslugger.tsubasa.fec.FECEncoder
import com.theslugger.tsubasa.fec.FECMath
import com.theslugger.tsubasa.fec.GF256
import com.theslugger.tsubasa.link.FatesEstimator
import com.theslugger.tsubasa.link.LengthsDetector
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.PathEstimator
import com.theslugger.tsubasa.link.ReachProber
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.mimic.ChromeTemplates
import com.theslugger.tsubasa.mimic.ClientHello
import com.theslugger.tsubasa.mimic.MimicClientHandshake
import com.theslugger.tsubasa.mimic.MimicDataShaper
import com.theslugger.tsubasa.mimic.QUICInitial
import com.theslugger.tsubasa.mimic.ServerHello
import com.theslugger.tsubasa.obfs.ObfsMode
import com.theslugger.tsubasa.obfs.Obfuscator
import com.theslugger.tsubasa.stream.StreamBBR
import com.theslugger.tsubasa.stream.StreamConfig
import com.theslugger.tsubasa.stream.StreamConn
import com.theslugger.tsubasa.stream.StreamException
import com.theslugger.tsubasa.stream.StreamFrameType
import com.theslugger.tsubasa.stream.StreamWireCodec
import com.theslugger.tsubasa.stream.TsubasaStream
import com.theslugger.tsubasa.transport.HelloCache
import com.theslugger.tsubasa.transport.RingLogger
import com.theslugger.tsubasa.transport.ServerEndpoint
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.tsubasa.transport.UDPMultiPath
import com.theslugger.tsubasa.wire.FrameCodec
import com.theslugger.tsubasa.wire.FrameType
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TsubasaV313Test {

    private fun hex(s: String): ByteArray {
        val clean = s.replace(" ", "").replace("\n", "")
        require(clean.length % 2 == 0)
        return ByteArray(clean.length / 2) { i ->
            ((Character.digit(clean[2 * i], 16) shl 4) or Character.digit(clean[2 * i + 1], 16)).toByte()
        }
    }

    private fun toHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    // 1. Capabilities bits 16-21 & <=312.25 backward compatibility

    @Test
    fun capabilitiesBits16To21AndBackwardCompat() {
        assertEquals(1L shl 16, TsubasaCrypto.CAP_TWO_KEYS)
        assertEquals(1L shl 17, TsubasaCrypto.CAP_ALONG)
        assertEquals(1L shl 18, TsubasaCrypto.CAP_WAITS)
        assertEquals(1L shl 19, TsubasaCrypto.CAP_DATAGRAM_PACKET)
        assertEquals(1L shl 20, TsubasaCrypto.CAP_ANY_CUT)
        assertEquals(1L shl 21, TsubasaCrypto.CAP_PROBED)
        assertEquals(1L shl 22, TsubasaCrypto.CAP_ELSEWHERE)
        assertEquals(1L shl 23, TsubasaCrypto.CAP_NAMED)
        assertEquals(1L shl 24, TsubasaCrypto.CAP_THIRDS)
        assertEquals(1L shl 25, TsubasaCrypto.CAP_BRIEF)
        assertEquals(1L shl 26, TsubasaCrypto.CAP_RUNS)
        assertEquals(1L shl 27, TsubasaCrypto.CAP_OUTSIDERS)
        assertEquals(1L shl 28, TsubasaCrypto.CAP_CREDIT)

        // Exact default capability bitmask (v313.90 includes CAP_ELSEWHERE bit 22 + CAP_CREDIT bit 28; CapAlong excluded by default)
        assertEquals(0x107D_9199L, TsubasaCrypto.CAPABILITIES)
        assertEquals(0x107D_9199L, TsubasaCrypto.ALL_CAPABILITIES)
        assertEquals(0x107F_9199L, TsubasaCrypto.CAPABILITIES or TsubasaCrypto.CAP_ALONG)
        assertFalse((TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_ALONG) != 0L)

        // Handshake with <=312.25 server (0x0000_9199) negotiates cleanly without bits 16..21
        val psk = TsubasaCrypto.randomBytes(32)
        val caps312 = 0x0000_9199L
        val init = TsubasaInitiator(psk, caps = TsubasaCrypto.CAPABILITIES or TsubasaCrypto.CAP_ALONG)
        val resp312 = TsubasaResponder(psk, caps = caps312)
        val acc = resp312.accept(init.makeHello())
        val cliSess = init.finish(acc.response)

        assertTrue(cliSess.hasCapability(TsubasaCrypto.CAP_312))
        assertTrue(cliSess.hasCapability(TsubasaCrypto.CAP_PQ))
        assertFalse(cliSess.hasCapability(TsubasaCrypto.CAP_TWO_KEYS))
        assertFalse(cliSess.hasCapability(TsubasaCrypto.CAP_ALONG))
        assertFalse(cliSess.hasCapability(TsubasaCrypto.CAP_WAITS))
        assertFalse(cliSess.hasCapability(TsubasaCrypto.CAP_DATAGRAM_PACKET))
        assertFalse(cliSess.hasCapability(TsubasaCrypto.CAP_ANY_CUT))
        assertFalse(cliSess.hasCapability(TsubasaCrypto.CAP_PROBED))
    }

    // 2. 1-RTT PQ InPieces (fieldPiece=0x05), Go vector #1, loss recovery, phase-0 erasure & 2-RTT fallback

    @Test
    fun oneRttPqInPiecesVectorsLossRecoveryAndPhase0Erasure() {
        // Exact Go test vector #1 (`v313_proto_spec.md` §6.1)
        assertEquals(0x00000000L, FECEncoder.repairSeed(0L, 0))
        assertContentEquals(
            hex("afcd1d7b39a820e2f465"),
            GF256.genCoeffsMixed(0L, 10),
            "genCoeffsMixed(0, 10) must match v313.05 Go vector bit-for-bit"
        )
        assertEquals(0x34c2cb2cL, FECEncoder.repairSeed(0L, 1))
        assertContentEquals(
            hex("4db7e92eeee63397177a"),
            GF256.genCoeffsMixed(0x34c2cb2cL, 10),
            "genCoeffsMixed(0x34c2cb2c, 10) must match v313.05 Go vector bit-for-bit"
        )

        val psk = TsubasaCrypto.randomBytes(32)
        val v313Caps = TsubasaCrypto.CAPABILITIES or TsubasaCrypto.CAP_ALONG
        val init = TsubasaInitiator(psk, caps = v313Caps).inPieces(pieceCount = 9)
        val resp = TsubasaResponder(psk, caps = v313Caps)

        // Generate 13 pieces (9 source pieces 0..8 + 4 GF(256) repair pieces 9..12)
        val initPieces = List(13) { init.makeHello() }
        for (p in initPieces) {
            assertTrue(p.size <= TsubasaCrypto.HS_PAD_MAX, "Init piece ${p.size}B exceeds HS_PAD_MAX (280B)")
        }

        // Drop source pieces 2 and 6; feed remaining 7 source pieces -> responder emits nothing yet
        val fed = ArrayList<ByteArray>()
        for (i in 0 until 9) {
            if (i == 2 || i == 6) continue
            val r = resp.acceptPieces(initPieces[i], from = "198.51.100.1")
            assertNull(r.session)
            assertTrue(r.responses.isEmpty())
            fed.add(initPieces[i])
        }

        // Replay an already-seen piece -> ReplayDuplicate (0 bytes sent)
        assertFailsWith<TsubasaCryptoException.ReplayDuplicate> {
            resp.acceptPieces(fed[0], from = "198.51.100.1")
        }

        // Feed repair piece 9 (8th unique piece) -> still NeedMore
        val r8 = resp.acceptPieces(initPieces[9], from = "198.51.100.1")
        assertNull(r8.session)
        assertTrue(r8.responses.isEmpty())

        // Feed repair piece 10 (9th unique piece) -> responder recovers ek, creates upgraded PQ session & emits 9 responses!
        val r9 = resp.acceptPieces(initPieces[10], from = "198.51.100.1")
        val srvSess = assertNotNull(r9.session, "Responder must complete 1-RTT PQ session on 9th independent piece")
        assertTrue(srvSess.isUpgraded, "1-RTT PQ responder session must start in phase-1 upgraded state")
        assertEquals(9, r9.responses.size, "Responder must return n=9 response pieces upon completion")

        // Extra pieces 11 and 12 from same IP elicit 1 additional ct repair response each
        val r10 = resp.acceptPieces(initPieces[11], from = "198.51.100.1")
        assertNull(r10.session)
        assertEquals(1, r10.responses.size)
        val r11 = resp.acceptPieces(initPieces[12], from = "198.51.100.1")
        assertNull(r11.session)
        assertEquals(1, r11.responses.size)

        // Initiator drops response pieces 1 and 5, uses the 2 repair responses instead -> completes 1-RTT PQ!
        val respPool = ArrayList<ByteArray>()
        for (i in 0 until 9) {
            if (i != 1 && i != 5) respPool.add(r9.responses[i])
        }
        respPool.add(r10.responses[0])
        respPool.add(r11.responses[0])

        var cliSess: TsubasaSession? = null
        for (idx in respPool.indices) {
            if (idx < 8) {
                assertFailsWith<TsubasaCryptoException.NeedMore> {
                    init.finish(respPool[idx])
                }
            } else {
                cliSess = init.finish(respPool[idx])
            }
        }
        assertNotNull(cliSess, "Initiator must complete 1-RTT PQ session on 9th response piece")
        assertTrue(cliSess.isUpgraded)
        assertEquals(srvSess.id, cliSess.id)

        // Phase-0 key erasure: sealInitial MUST fail on both ends!
        assertFailsWith<IllegalStateException> { cliSess.sealInitial(byteArrayOf(1, 2, 3)) }
        assertFailsWith<IllegalStateException> { srvSess.sealInitial(byteArrayOf(1, 2, 3)) }

        // Post-handshake link.here(true) crosses under PQ phase-1 keys and triggers Answer on server
        val cliLink = TsubasaLink(cliSess)
        val srvLink = TsubasaLink(srvSess)
        assertFalse(cliLink.pqPending)
        assertFalse(srvLink.pqPending)
        assertTrue(cliLink.secured)
        val hereWire = cliLink.here(want = true)
        val evs = srvLink.decode(hereWire)
        assertTrue(evs.any { it is LinkEvent.Answer && it.path == 0 })

        // Clean 2-RTT fallback when responder lacks Cap312/InPieces (<=312.25 server ignores unknown fieldPiece=0x05)
        val initFallback = TsubasaInitiator(psk, caps = v313Caps).inPieces(pieceCount = 8)
        val oldResp = TsubasaResponder(psk, caps = TsubasaCrypto.CAP_PQ or TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM)
        val oldAcc = oldResp.accept(initFallback.makeHello())
        val fallbackSess = initFallback.finish(oldAcc.response)
        assertFalse(fallbackSess.isUpgraded, "Fallback to <=312.25 server must leave session in phase-0 for 2-RTT PQ")
        val fallbackLink = TsubasaLink(fallbackSess)
        val oldSrvLink = TsubasaLink(oldAcc.session)
        assertTrue(fallbackLink.pqPending)
        var pending = fallbackLink.pqInitiate()
        while (pending.isNotEmpty()) {
            val next = ArrayList<ByteArray>()
            for (w in pending) {
                for (ev in oldSrvLink.decode(w)) if (ev is LinkEvent.Reply) next.addAll(ev.wires)
            }
            pending = ArrayList()
            for (w in next) {
                for (ev in fallbackLink.decode(w)) if (ev is LinkEvent.Reply) pending.addAll(ev.wires)
            }
        }
        assertTrue(fallbackLink.secured && oldSrvLink.secured, "2-RTT PQ fallback must finish cleanly")
    }

    // 3. 4-Port Racing UDP 1-RTT PQ Handshake + Runner-Up Promotion

    @Test
    fun fourPortRacingUdp1RttPqAndRunnerUpPromotion() {
        val psk = TsubasaCrypto.randomBytes(32)
        val srvCaps = TsubasaCrypto.CAPABILITIES or TsubasaCrypto.CAP_ALONG
        val responder = TsubasaResponder(psk, caps = srvCaps)
        val shaper = Obfuscator(psk, ObfsMode.PLAIN)
        val srvSock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val srvPort = srvSock.localPort
        val stopSrv = AtomicBoolean(false)
        val srvLinkRef = AtomicReference<TsubasaLink?>(null)
        val srvReceivedData = AtomicReference<ByteArray?>(null)
        val dataLatch = CountDownLatch(1)

        val srvThread = Thread({
            val buf = ByteArray(4096)
            val pkt = DatagramPacket(buf, buf.size)
            val shortShaper = shaper.short()
            try { srvSock.soTimeout = 50 } catch (_: Exception) {}
            while (!stopSrv.get()) {
                try {
                    pkt.length = buf.size
                    srvSock.receive(pkt)
                    val len = pkt.length
                    if (len <= 0) continue
                    val existingLink = srvLinkRef.get()
                    // Try Handshake first (outer 17B obfs)
                    val hsInner = shaper.unwrap(buf, 0, len)
                    if (hsInner != null && TsubasaCrypto.isInit(hsInner)) {
                        try {
                            val acc = responder.acceptPieces(hsInner, from = pkt.address.hostAddress ?: "127.0.0.1")
                            if (acc.session != null && srvLinkRef.get() == null) {
                                val l = TsubasaLink(acc.session).apply {
                                    enableFEC(16, 0)
                                    openPaths(3)
                                }
                                srvLinkRef.set(l)
                            }
                            for (r in acc.responses) {
                                val wire = shaper.wrap(r)
                                srvSock.send(DatagramPacket(wire, wire.size, pkt.address, pkt.port))
                            }
                            continue
                        } catch (_: Exception) {}
                    }
                    if (existingLink != null) {
                        val dataInner = shortShaper.unwrap(buf, 0, len) ?: continue
                        val evs = try { existingLink.decode(dataInner) } catch (_: Exception) { continue }
                        for (ev in evs) {
                            if (ev is LinkEvent.Data) {
                                srvReceivedData.set(ev.payload)
                                dataLatch.countDown()
                            }
                        }
                    }
                } catch (_: java.net.SocketTimeoutException) {
                    continue
                } catch (_: Exception) {
                    if (stopSrv.get()) break
                }
            }
        }, "test-v313-race-srv").apply { isDaemon = true; start() }

        val sched = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "test-race-sched").apply { isDaemon = true } }
        var dialRes: UDPMultiPath.Companion.DialResult? = null
        try {
            dialRes = UDPMultiPath.dialAndHandshake(
                endpoint = ServerEndpoint("127.0.0.1", srvPort),
                psk = psk,
                paths = 3,
                shaper = shaper,
                pqEnabled = true,
                fecEnabled = true,
                hopRange = null,
                hopIntervalSeconds = 0.0,
                timeoutSeconds = 4.0,
                isCancelled = { false },
                protector = null,
                scheduler = sched,
                logger = RingLogger(),
                makeLink = { sess, rtt, activeShaper ->
                    TsubasaLink(sess).apply {
                        setHandshakeRTT(rtt)
                        if (activeShaper != null) enableObfs(activeShaper.overhead)
                        enableFEC(16, 0)
                    }
                },
                onDatagram = {}
            )
            assertTrue(dialRes.session.isUpgraded, "4-port raced UDP must finish 1-RTT PQ upgraded")
            assertEquals(3, dialRes.wire.pathCount, "Runner-up sockets must be promoted to requested 3 paths")
            assertTrue(dialRes.link.usesAlong, "CapAlong must be active when fecEnabled=true")
            assertTrue(dialRes.session.hasCapability(TsubasaCrypto.CAP_WAITS))
            assertTrue(dialRes.session.hasCapability(TsubasaCrypto.CAP_DATAGRAM_PACKET))
            assertTrue(dialRes.session.hasCapability(TsubasaCrypto.CAP_PROBED))

            val payload = ByteArray(64) { (0x45 + it).toByte() }
            for (w in dialRes.link.encode(payload)) {
                dialRes.wire.send(w)
            }
            assertTrue(dataLatch.await(2, TimeUnit.SECONDS), "Server must receive CapAlong TypeSource packet")
            assertContentEquals(payload, srvReceivedData.get())
        } finally {
            stopSrv.set(true)
            dialRes?.wire?.close()
            try { srvSock.close() } catch (_: Exception) {}
            sched.shutdownNow()
            srvThread.join(500)
        }
    }

    // 4. CapAlong Streaming UDP FEC: Go vectors #2/#3/#4, Gauss-Jordan recovery, Fates, NACK lots & legacy fallback

    @Test
    fun capAlongGoVectorsAndEndToEndStreamingFec() {
        // Exact Go vector #2: AlongHow.reachOfV boundaries (`v313_proto_spec.md` §6.2)
        for (v in 0..15) assertEquals(v, AlongHow.reachOfV(v), "reachOfV($v)")
        assertEquals(16, AlongHow.reachOfV(16))
        assertEquals(18, AlongHow.reachOfV(17))
        assertEquals(30, AlongHow.reachOfV(23))
        assertEquals(32, AlongHow.reachOfV(24))
        assertEquals(60, AlongHow.reachOfV(31))
        assertEquals(64, AlongHow.reachOfV(32))
        assertEquals(128, AlongHow.reachOfV(40))
        assertEquals(256, AlongHow.reachOfV(48))
        assertEquals(512, AlongHow.reachOfV(56))
        assertEquals(896, AlongHow.reachOfV(62))
        assertEquals(960, AlongHow.reachOfV(63))

        // Exact Go vector #3: AlongPicks.pick (`v313_proto_spec.md` §6.3)
        val p1 = AlongPicks.pick(0x4000, 0x0020)
        assertEquals(16, p1.count)
        for (i in 0 until 16) assertEquals(i, p1.back[i])
        assertContentEquals(hex("c1276b0a"), p1.coeffs.copyOfRange(0, 4))
        assertContentEquals(hex("b86f639b"), p1.coeffs.copyOfRange(12, 16))

        val p2 = AlongPicks.pick(0x8105, 0x1234)
        assertEquals(40, p2.count)
        assertContentEquals(intArrayOf(0, 1, 2, 3), p2.back.copyOfRange(0, 4))
        assertContentEquals(intArrayOf(49, 53, 59, 62), p2.back.copyOfRange(36, 40))
        assertContentEquals(hex("09730f46"), p2.coeffs.copyOfRange(0, 4))
        assertContentEquals(hex("c13d856b"), p2.coeffs.copyOfRange(36, 40))

        // Exact Go vector #4: Sent.repair + Came.source/repair (`v313_proto_spec.md` §6.4)
        val s0 = hex("1400000068656c6c6f")     // 9B
        val s1 = hex("14000001776f726c6421")   // 10B
        val sent = AlongSent()
        val t0 = 1_000_000_000L
        assertEquals(0L, sent.add(s0, t0))
        assertEquals(1L, sent.add(s1, t0 + 1_000_000L))
        val (repHow, repCoded) = assertNotNull(sent.repair(last = 1L, k = 2, share = 0.25, reads = 32))
        assertEquals(0x0800, repHow, "Expected how=0x0800")
        assertContentEquals(
            hex("0005580000bb1c9ae6950d45"),
            repCoded,
            "Exact 12B CapAlong repair payload must match Go v313.05 vector bit-for-bit"
        )

        val came = AlongCame()
        val res0 = came.source(0L, s0, t0)
        assertTrue(res0.first)
        assertTrue(res0.recovered.isEmpty())
        val recovered = came.repair(1, repHow, repCoded, t0 + 2_000_000L)
        assertEquals(1, recovered.size)
        assertContentEquals(s1, recovered[0], "Came.repair must recover exact s1")

        // Multi-packet Gauss-Jordan RREF recovery (drop 3 of 10 sources, feed 3 repairs -> recover all 3!)
        val sent2 = AlongSent()
        val came2 = AlongCame()
        val pkts = List(10) { idx -> ByteArray(40 + idx * 3) { b -> ((idx * 31 + b * 7) and 0xFF).toByte() } }
        for (i in pkts.indices) {
            sent2.add(pkts[i], t0 + i * 1_000_000L)
            if (i !in setOf(2, 5, 8)) {
                came2.source(i.toLong(), pkts[i], t0 + i * 1_000_000L)
            }
        }
        val gotMulti = ArrayList<ByteArray>()
        for (r in 0 until 3) {
            val (rHow, rCoded) = assertNotNull(sent2.repair(9L, 10, 0.3, 32))
            gotMulti.addAll(came2.repair(9, rHow, rCoded, t0 + (11 + r) * 1_000_000L))
        }
        assertEquals(3, gotMulti.size, "Gauss-Jordan RREF must recover all 3 lost packets")
        assertContentEquals(pkts[2], gotMulti[0])
        assertContentEquals(pkts[5], gotMulti[1])
        assertContentEquals(pkts[8], gotMulti[2])

        // FECMath.enough negative-binomial sanity
        assertEquals(0, FECMath.enough(0.0, 1.0, 16, 0.001))
        val e10 = FECMath.enough(0.10, 1.0, 16, 0.001)
        val e20 = FECMath.enough(0.20, 1.0, 16, 0.001)
        val eBurst = FECMath.enough(0.10, 2.5, 16, 0.001)
        assertTrue(e10 > 0)
        assertTrue(e20 > e10, "Higher loss must require strictly more repairs")
        assertTrue(eBurst >= e10, "Clumpier burst loss must require >= lone-loss repairs")

        // FatesEstimator: rested-after-pause congestion separation & Wilson upper bound
        val fates = FatesEstimator()
        var now = 10_000_000_000L
        var n = 0L
        // Send 200 packets: rested packets (after 15ms pause) arrive, tight bursts (1ms gap) drop 30%
        var came0 = 0L
        var came1 = 0L
        for (i in 0 until 200) {
            val isRested = (i % 10 == 0)
            now += if (isRested) 15_000_000L else 500_000L
            n += 1L
            fates.onSend(0, n, now)
            val arrived = isRested || (i % 3 != 0)
            came1 = (came1 shl 1) or (came0 ushr 63)
            came0 = (came0 shl 1) or (if (arrived) 1L else 0L)
            if (i > 0 && i % 40 == 0) {
                // Report newest arrived with 128-bit Came mask (bit 0 = n)
                fates.onReport(0, n, came0 or 1L, came1, queueNanos = 10_000_000L, nowNanos = now + 20_000_000L)
            }
        }
        val w = fates.weather(intArrayOf(0))
        assertTrue(w.loss in 0.0..0.6, "Weather loss must be bounded <= 0.6, got ${w.loss}")
        assertTrue(w.full, "FatesEstimator must flag full=true when steady burst loss >> rested loss")

        // Full TsubasaLink CapAlong wire test: TypeSource, 53B FieldReport+Came, skip FieldFEC, NACK lot 2x & dedup
        val psk = TsubasaCrypto.randomBytes(32)
        val capsAlong = (TsubasaCrypto.CAPABILITIES or TsubasaCrypto.CAP_ALONG) and TsubasaCrypto.CAP_PQ.inv()
        val init = TsubasaInitiator(psk, caps = capsAlong)
        val resp = TsubasaResponder(psk, caps = capsAlong)
        val acc = resp.accept(init.makeHello())
        val cliLink = TsubasaLink(init.finish(acc.response)).apply { enableFEC(16, 0) }
        val srvLink = TsubasaLink(acc.session).apply { enableFEC(16, 0) }
        assertTrue(cliLink.usesAlong && srvLink.usesAlong)
        assertNull(cliLink.encodeFecCfg(2, 10_000), "CapAlong must NOT emit legacy FieldFEC declarations")

        // Encode 6 packets on cliLink, drop #2, decode the rest on srvLink
        val wires = (0 until 6).map { i -> cliLink.encode(ByteArray(80) { (i + it).toByte() }).first() }
        // Verify outer frame is TypeSource (0x17)
        val probeOpened = acc.session.openPacket(wires[0])
        assertEquals(FrameType.SOURCE.code, (probeOpened.plaintext[0].toInt() and FrameCodec.TYPE_BITS).toByte())
        // Use a fresh link pair for clean decode (since openPacket consumed replay window on acc.session)
        val init2 = TsubasaInitiator(psk, caps = capsAlong)
        val resp2 = TsubasaResponder(psk, caps = capsAlong)
        val acc2 = resp2.accept(init2.makeHello())
        val txLink = TsubasaLink(init2.finish(acc2.response)).apply {
            enableFEC(16, 0)
            wantReports(20_000_000L)
        }
        val rxLink = TsubasaLink(acc2.session).apply {
            enableFEC(16, 0)
            wantReports(20_000_000L)
        }
        val msgs = (0 until 5).map { i -> ByteArray(60) { (0x45 + i + it).toByte() } }
        val encoded = msgs.map { txLink.encode(it) }
        // Deliver 0, 1, 3, 4 (drop 2)
        val got = ArrayList<ByteArray>()
        for (i in listOf(0, 1, 3, 4)) {
            for (w in encoded[i]) {
                for (ev in rxLink.decode(w)) if (ev is LinkEvent.Data) got.add(ev.payload)
            }
        }
        assertEquals(4, got.size)

        // Verify rxLink emits 53B FieldReport with Came bitmap when owed
        rxLink.reportNow(false)
        assertEquals(57, rxLink.owedBytes(), "CapAlong owedBytes() must include 53B FieldReport + 4B overhead = 57B")
        val reportWire = assertNotNull(rxLink.tellOn(0))
        val txEvs = txLink.decode(reportWire)
        assertTrue(txEvs.any { it is LinkEvent.Reported && it.path == 0 })

        // Wait 15ms so NACK scan emits lot for missing #2 (sent 2x across two scans), answerNack recovers #2!
        Thread.sleep(16)
        val nackWires = rxLink.nackScan()
        assertTrue(nackWires.isNotEmpty(), "CapAlong nackScan must emit NACK lot for missing source #2")
        val recoveredByHarq = ArrayList<ByteArray>()
        for (nw in nackWires) {
            for (ev in txLink.decode(nw)) {
                if (ev is LinkEvent.Nack) {
                    val ansWires = txLink.answerNack(ev.entries)
                    assertTrue(ansWires.isNotEmpty(), "answerNack must emit TypeRepair for lot")
                    // Duplicate same lot MUST be deduplicated (returns empty)
                    assertTrue(txLink.answerNack(ev.entries).isEmpty(), "Duplicate NACK lot must be ignored")
                    for (aw in ansWires) {
                        for (rev in rxLink.decode(aw)) if (rev is LinkEvent.Data) recoveredByHarq.add(rev.payload)
                    }
                }
            }
        }
        assertEquals(1, recoveredByHarq.size, "CapAlong HARQ lot repair must recover dropped source #2")
        assertContentEquals(msgs[2], recoveredByHarq[0])

        // Legacy <=312.25 fallback (no CAP_ALONG) stays on generation block FEC
        val legacyCaps = 0x0000_9199L and TsubasaCrypto.CAP_PQ.inv()
        val legacyInit = TsubasaInitiator(psk, caps = legacyCaps)
        val legacyResp = TsubasaResponder(psk, caps = legacyCaps)
        val legacyAcc = legacyResp.accept(legacyInit.makeHello())
        val legacyLink = TsubasaLink(legacyInit.finish(legacyAcc.response)).apply { enableFEC(4, 1) }
        assertFalse(legacyLink.usesAlong)
        assertNotNull(legacyLink.encodeFecCfg(1, 0), "Legacy block FEC must still emit FieldFEC")
    }

    // 5. CapWaits (24h sleep), KeepOver = 0x02, longSilence, Farewell/Begins & Rest()

    @Test
    fun capWaitsKeepOverLongSilenceFarewellAndRest() {
        // Exact Go vector #7: KeepOver frame bytes (`v313_proto_spec.md` §6.7)
        assertContentEquals(hex("030201"), FrameCodec.buildKeepOver(anew = true, pad = 0))
        assertContentEquals(hex("030200"), FrameCodec.buildKeepOver(anew = false, pad = 0))

        val psk = TsubasaCrypto.randomBytes(32)
        val capsNoPq = TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_PQ.inv()
        val init = TsubasaInitiator(psk, caps = capsNoPq)
        val resp = TsubasaResponder(psk, caps = capsNoPq)
        val acc = resp.accept(init.makeHello())
        val cliLink = TsubasaLink(init.finish(acc.response))
        val srvSess = acc.session

        // KeepOver(anew=true) marks isGone + isAnew + isSilent immediately
        val reloadWire = srvSess.seal(0, FrameCodec.buildKeepOver(anew = true, pad = 2))
        val reloadEvs = cliLink.decode(reloadWire)
        assertTrue(reloadEvs.any { it is LinkEvent.Keepalive && it.over && it.anew })
        assertTrue(cliLink.isGone)
        assertTrue(cliLink.isAnew)
        assertTrue(cliLink.isSilent())

        // KeepOver(anew=false) marks isGone + !isAnew + isSilent immediately
        val init2 = TsubasaInitiator(psk, caps = capsNoPq)
        val acc2 = resp.accept(init2.makeHello())
        val cliLink2 = TsubasaLink(init2.finish(acc2.response))
        val stopWire = acc2.session.seal(0, FrameCodec.buildKeepOver(anew = false, pad = 0))
        val stopEvs = cliLink2.decode(stopWire)
        assertTrue(stopEvs.any { it is LinkEvent.Keepalive && it.over && !it.anew })
        assertTrue(cliLink2.isGone)
        assertFalse(cliLink2.isAnew)
        assertTrue(cliLink2.isSilent())

        // longSilence: > 1 minute wall-clock silence caps dead-path probes to need <= 2
        val init3 = TsubasaInitiator(psk, caps = capsNoPq)
        val acc3 = resp.accept(init3.makeHello())
        val cliLink3 = TsubasaLink(init3.finish(acc3.response))
        cliLink3.setLastRecvWallMsForTest(0, System.currentTimeMillis() - 90_000L)
        val (needAfterSleep, _) = cliLink3.questionTermsForTest(0)
        assertTrue(needAfterSleep <= 2, "After >1m wall-clock silence, need must be capped <= 2, got $needAfterSleep")

        // Farewell (fGone = 0x0F) & StreamConn.begins()
        val fw = StreamWireCodec.farewell(6)
        assertTrue(StreamConn.isFarewell(fw))
        assertFalse(StreamConn.begins(fw))
        val beginPkt = byteArrayOf(0x00, 0x00, 0x01, 0x00) // reportLen=0, pn=1, below=0 -> pn - below == 1
        val midPkt = byteArrayOf(0x00, 0x00, 0x05, 0x01)   // pn=5, below=1 -> pn - below == 4 != 1
        assertTrue(StreamConn.begins(beginPkt))
        assertFalse(StreamConn.begins(midPkt))

        // PathEstimator.rest() frees send ring after 5s idle
        val est = PathEstimator()
        val t0 = 1_000_000_000L
        est.onSend(1L, 1000, t0)
        assertTrue(est.hasRing)
        assertEquals(PathEstimator.SEND_LEAST, est.sendRingCapacity)
        est.onAck(PathEstimator.AckReport(1L, 1L, 1L, 1000L, 10_000L, 0L), t0 + 20_000_000L)
        assertFalse(est.rest(t0 + 1_000_000_000L), "Must not rest before 5s idle")
        assertTrue(est.rest(t0 + 6_000_000_000L), "Must reclaim send ring after 5s idle")
        assertFalse(est.hasRing)
    }

    // 6. PR #45 Chrome 159 Look + Spin Bit + ackFrame + HelloCache + Wire-Adaptive obfs=tls

    @Test
    fun pr45Chrome159LookSpinBitAckFrameHelloCacheAndWireAdaptiveObfs() {
        // Exact Go vector #5: multi-range QUIC Initial ackFrame (`v313_proto_spec.md` §6.5)
        assertContentEquals(hex("0202000001"), QUICInitial.ackFrame(listOf(1L, 2L)))
        assertContentEquals(hex("02040001010000"), QUICInitial.ackFrame(listOf(1L, 3L, 4L)))

        // Spin bit ALWAYS 0 on MimicDataShaper (both long & short modes) across 500 packets
        val psk = TsubasaCrypto.randomBytes(32)
        val ds = MimicDataShaper(psk, client = true)
        val dsShort = ds.short()
        val srvDs = MimicDataShaper(psk, client = false)
        val srvDsShort = srvDs.short()
        val sampleInner = ByteArray(120) { (it * 13 + 7).toByte() }
        sampleInner[0] = 0x11 // non-zero SID
        for (i in 0 until 500) {
            sampleInner[5] = (i and 0xFF).toByte()
            sampleInner[6] = ((i ushr 8) and 0xFF).toByte()
            val w1 = ds.wrap(sampleInner)
            val w2 = dsShort.wrap(sampleInner)
            assertEquals(0x40, w1[0].toInt() and 0xE0, "MimicDataShaper spin bit (0x20) MUST be 0!")
            assertEquals(0x40, w2[0].toInt() and 0xE0, "MimicDataShaper.short() spin bit (0x20) MUST be 0!")
            assertContentEquals(sampleInner, srvDs.unwrap(w1))
            assertContentEquals(sampleInner, srvDsShort.unwrap(w2))
        }

        // PR #45 Chrome 159 ClientHello:
        // - oneKey=false -> standalone X25519 share (0x001d) != hybrid tail (0x11ec[1184..1216])
        // - oneKey=true  -> legacy duplicate X25519 share (for <=312.25 interop)
        // - ECH enc is ALWAYS a valid Curve25519 public point
        // - 2 Initial packets with PN#2 encoded as 2 bytes (0xc1), Chrome 159 front=55..86 split
        val (hsTwo, flightTwo) = MimicClientHandshake.start(psk, "www.fastly.com", oneKey = false)
        assertEquals(2, flightTwo.size)
        assertEquals(1250, flightTwo[0].size)
        assertEquals(1250, flightTwo[1].size)
        val openedTwo = QUICInitial.openInitial(flightTwo, dcid = null, pickServer = false)
        val (chTwo, _) = ClientHello.parse(openedTwo.stream)
        val hybridTwo = chTwo.keyShares().first { it.group == ChromeTemplates.GROUP_X25519_MLKEM768 }.key
        val x25519Two = chTwo.keyShares().first { it.group == ChromeTemplates.GROUP_X25519 }.key
        val hybridEphC = hybridTwo.copyOfRange(1184, 1216)
        assertFalse(hybridEphC.contentEquals(x25519Two), "oneKey=false must send an independent X25519 key in 0x001d")
        assertTrue(openedTwo.numbers.contains(1L) && openedTwo.numbers.contains(2L))

        // Verify ECH enc is a real Curve25519 point (X25519 DH succeeds cleanly with non-zero output)
        val echBody = assertNotNull(chTwo.extension(ChromeTemplates.EXT_ENCRYPTED_CLIENT_HELLO))
        assertTrue(echBody.size >= 40)
        val echEnc = echBody.copyOfRange(8, 40) // type(1)+kdf(2)+aead(2)+cfg(1)+encLen(2) = 8..40
        val probePriv = X25519.generatePrivateKey()
        val echShared = X25519.sharedSecret(probePriv, echEnc)
        assertTrue(echShared.any { it != 0.toByte() }, "ECH enc must be a valid Curve25519 public key")

        // Verify legacy oneKey=true keeps duplicate X25519 share
        val (hsOne, flightOne) = MimicClientHandshake.start(psk, "www.fastly.com", oneKey = true)
        val openedOne = QUICInitial.openInitial(flightOne, dcid = null, pickServer = false)
        val (chOne, _) = ClientHello.parse(openedOne.stream)
        val hybridOne = chOne.keyShares().first { it.group == ChromeTemplates.GROUP_X25519_MLKEM768 }.key
        val x25519One = chOne.keyShares().first { it.group == ChromeTemplates.GROUP_X25519 }.key
        assertContentEquals(hybridOne.copyOfRange(1184, 1216), x25519One, "oneKey=true must duplicate ephC for <=312.25")
        hsOne.destroy()

        // Verify SecondFlight shapes: returning -> 1 datagram (1250B), non-returning -> 3 datagrams (1250B, 39B, 73/89B)
        val (hsRet, flightRet) = MimicClientHandshake.start(
            psk = psk,
            serverName = "www.fastly.com",
            pathJoin = PathJoin(0x12345678L, 0, back = true),
            returns = true,
            oneKey = false
        )
        assertEquals(2, flightRet.size)
        // Complete server side for hsRet to test returning 1-dgram SecondFlight
        val openedRet = QUICInitial.openInitial(flightRet, dcid = null, pickServer = false)
        val (chRet, _) = ClientHello.parse(openedRet.stream)
        val hybRet = chRet.keyShares().first { it.group == ChromeTemplates.GROUP_X25519_MLKEM768 }.key
        val echPayRet = assertNotNull(ChromeTemplates.parseECHBody(chRet.extension(ChromeTemplates.EXT_ENCRYPTED_CLIENT_HELLO)!!))
        val hiRet = HybridInit(
            x25519 = hybRet.copyOfRange(TsubasaCrypto.HYBRID_KEM_KEY_SIZE, hybRet.size),
            kemKey = hybRet.copyOfRange(0, TsubasaCrypto.HYBRID_KEM_KEY_SIZE),
            nonce = echPayRet.copyOfRange(0, 12),
            sealed = echPayRet.copyOfRange(12, echPayRet.size)
        )
        val scidProbe = MimicDataShaper.connID(psk, 1L, 0)
        val hsHdrLenRet = MimicClientHandshake.handshakeHeaderLen(0, scidProbe.size)
        val replyChunkRet = 1250 - hsHdrLenRet - MimicClientHandshake.HELLO_TAIL
        val accRet = TsubasaResponder(psk).acceptHybrid(hiRet, replyChunkRet - 12)
        val shRet = ServerHello.build(
            TsubasaCrypto.randomBytes(32), chRet.sessionID,
            ChromeTemplates.SUITE_AES128_GCM_SHA256, ChromeTemplates.GROUP_X25519_MLKEM768,
            TsubasaCrypto.concat(accRet.reply.kemCipher, accRet.reply.x25519)
        )
        val secretsRet = QUICInitial.deriveInitialSecrets(openedRet.hdrDCID)
        val initFramesRet = ByteArrayOutputStream().apply {
            QUICInitial.appendCryptoFrame(this, 0L, shRet, 0, shRet.size, 0, 0)
        }.toByteArray()
        val scidRet = MimicDataShaper.connID(psk, accRet.session.id, 0)
        val srvInitRet = QUICInitial.initialPacket(secretsRet.server, ByteArray(0), scidRet, 1L, initFramesRet, 1350)
        val tailMaskRet = MimicClientHandshake.helloTailMask(psk, hiRet.x25519)
        val hsPayloadRet = ByteArrayOutputStream(replyChunkRet + MimicClientHandshake.HELLO_TAIL).apply {
            write(accRet.reply.nonce)
            write(accRet.reply.sealed)
            for (i in 0 until MimicClientHandshake.HELLO_TAIL) {
                val b = (shRet[shRet.size - MimicClientHandshake.HELLO_TAIL + i].toInt() and 0xFF) xor (tailMaskRet[i].toInt() and 0xFF)
                write(b)
            }
        }.toByteArray()
        val hpRet = MimicClientHandshake.handshakeHPKey(psk, hiRet.x25519, accRet.reply.x25519)
        val srvHsRet = MimicClientHandshake.handshakePacket(hpRet, ByteArray(0), scidRet, 0, hsPayloadRet, 1250)
        assertNotNull(hsRet.receive(TsubasaCrypto.concat(srvInitRet, srvHsRet)))
        val secondRet = hsRet.secondFlight()
        assertEquals(1, secondRet.size, "Returning Chrome 159 SecondFlight must be 1 coalesced 1250B datagram")
        assertEquals(1250, secondRet[0].size)
        hsRet.destroy()
        hsTwo.destroy()

        // HelloCache: hello=browser, CapTwoKeys learning, 20-unanswered fallback & disk persistence
        val tmpFile = File.createTempFile("hellos-test-", ".tsv").apply { deleteOnExit() }
        try {
            HelloCache.clear()
            HelloCache.setBackingFile(tmpFile)
            assertFalse(HelloCache.shouldUseOneKey("unknown.example:443", "browser"))
            assertTrue(HelloCache.shouldUseOneKey("srv.example:443", ""))
            HelloCache.recordSuccess("srv.example:443", peerHasTwoKeys = true)
            assertFalse(HelloCache.shouldUseOneKey("srv.example:443", ""))
            // Reload from disk file
            HelloCache.setBackingFile(tmpFile)
            assertTrue(HelloCache.knowsTwoKeys("srv.example:443"))
            // 20 consecutive unanswered hellos revert to oneKey=true
            repeat(HelloCache.HELLOS_UNANSWERED) {
                HelloCache.recordUnanswered("srv.example:443")
            }
            assertTrue(HelloCache.shouldUseOneKey("srv.example:443", ""))
        } finally {
            HelloCache.setBackingFile(null)
            HelloCache.clear()
            tmpFile.delete()
        }

        // Wire-adaptive obfs=tls & cross-mode unwrap
        assertEquals(ObfsMode.PLAIN, ObfsMode.wireAdaptive("", "udp"))
        assertEquals(ObfsMode.PLAIN, ObfsMode.wireAdaptive("tls", "udp"))
        assertEquals(ObfsMode.TLS, ObfsMode.wireAdaptive("", "faketcp"))
        assertEquals(ObfsMode.TLS, ObfsMode.wireAdaptive("tls", "faketcp"))
        assertEquals(ObfsMode.QUIC, ObfsMode.wireAdaptive("quic", "udp"))
        assertEquals(ObfsMode.DTLS, ObfsMode.wireAdaptive("dtls", "udp"))

        val obfsPlain = Obfuscator(psk, ObfsMode.PLAIN)
        val obfsTls = Obfuscator(psk, ObfsMode.TLS)
        val shortPlain = obfsPlain.short()
        val shortTls = obfsTls.short()
        val samplePkt = ByteArray(48) { (it + 1).toByte() }
        assertContentEquals(samplePkt, obfsPlain.unwrap(obfsTls.wrap(samplePkt)))
        assertContentEquals(samplePkt, obfsTls.unwrap(obfsPlain.wrap(samplePkt)))
        assertContentEquals(samplePkt, shortPlain.unwrap(shortTls.wrap(samplePkt)))
        assertContentEquals(samplePkt, shortTls.unwrap(shortPlain.wrap(samplePkt)))
        assertEquals(0, shortPlain.overhead)
        assertEquals(5, shortTls.overhead)
    }

    // 7. CapProbed, CapDatagramPacket, PR #29, PR #41, cc/beside, Owed() & P2 Memory Bounds

    @Test
    fun capProbedCapDatagramPacketPr29Pr41BesideOwedAndP2Bounds() {
        // Exact Go vector #6: CapDatagramPacket (`v313_proto_spec.md` §6.6)
        val dgWire = StreamWireCodec.encodeDatagramPacket(0x12345678L, 300L, "hi".toByteArray())
        assertContentEquals(hex("0112345678ac026869"), dgWire)
        val dgDec = assertNotNull(StreamWireCodec.decodeDatagramPacket(dgWire))
        assertEquals(0x12345678L, dgDec.token)
        assertEquals(300L, dgDec.streamId)
        assertContentEquals("hi".toByteArray(), dgDec.payload)

        // QUIC PMTU guard: drops >1200B packet with 0x40 fixed bit when !wholeFits
        val quicBig = ByteArray(1280).apply { this[0] = 0x40 }
        val nonQuicBig = ByteArray(1280).apply { this[0] = 0x00 }
        val quicSmall = ByteArray(1200).apply { this[0] = 0x40 }
        assertTrue(StreamWireCodec.isQuicTooLong(quicBig) { it <= 1250 })
        assertFalse(StreamWireCodec.isQuicTooLong(quicBig) { it <= 1400 })
        assertFalse(StreamWireCodec.isQuicTooLong(nonQuicBig) { it <= 1250 })
        assertFalse(StreamWireCodec.isQuicTooLong(quicSmall) { it <= 1250 })

        // LengthsDetector.checkDoubt(): 4 longest-bucket packets vanish while shorter arrive -> immediate suspect!
        val ld = LengthsDetector()
        for (i in 0 until 4) ld.add(1360, isEarly = false)
        for (i in 0 until 10) ld.add(400, isEarly = false)
        ld.came(400)
        ld.judge(lost = 4, lostBytes = 4 * 1360)
        assertEquals((1360 / LengthsDetector.LENGTH_STEP) * LengthsDetector.LENGTH_STEP, ld.suspect, "4 vanished longest packets with arriving short packets must trigger suspect")

        // ReachProber 10-probe binary search + TsubasaLink CapProbed + Estimator.longest() exclusion
        val prober = ReachProber()
        val t0 = 1_000_000_000L
        val tasks1 = prober.trigger(
            path = 0,
            suspect = 1344,
            drops = 0,
            baseMaxWire = 1360,
            obfsOverhead = 0,
            capProbed = true,
            nowNanos = t0
        )
        assertEquals(ReachProber.PROBE_BURST_COUNT, tasks1.size)
        assertTrue(tasks1.last().wantReport, "10th probe must set FLAG_WANT")
        // Simulate path MTU blackhole at 1280B: narrow until converged
        var curTasks = tasks1
        var now = t0
        var round = 0
        while (curTasks.isNotEmpty() && round < 8) {
            val nums = LongArray(curTasks.size) { (round * 20 + it + 1).toLong() }
            val sizes = IntArray(curTasks.size) { curTasks[it].size }
            prober.recordSent(0, nums, sizes)
            val high = nums.last()
            var c0 = 0L
            for (k in nums.indices) {
                if (sizes[k] <= 1280) {
                    val d = (high - nums[k]).toInt()
                    c0 = c0 or (1L shl d)
                }
            }
            now += 50_000_000L
            val (_, nextProbes) = prober.answer(0, high, c0, 0L, now)
            curTasks = nextProbes
            round += 1
        }
        val ceiling = prober.ceiling(0)
        assertTrue(ceiling in 1272..1280, "ReachProber must converge within 8B of 1280B path MTU, got $ceiling")

        // Estimator.longest() excludes oversized packets (>1280) from loss statistics
        val estLong = PathEstimator(minLossPackets = 5.0)
        estLong.longest(1280)
        var t = 1_000_000_000L
        for (c in 1L..20L) {
            t += 5_000_000L
            val sz = if (c % 2L == 0L) 1360 else 600 // even packets oversized & lost; odd packets arrive
            estLong.onSend(c, sz, t)
        }
        estLong.onAck(PathEstimator.AckReport(19L, 19L, 10L, 6000L, 100_000L, 0L), t + 20_000_000L)
        val (lossAfterCap, _) = estLong.loss()
        assertTrue(lossAfterCap < 0.05, "Oversized packets > longestCap must not poison loss stats, got $lossAfterCap")

        // PR #29: Late packet credit reduces loss when a.number == last.number && a.packets > last.packets
        val estPr29 = PathEstimator(minLossPackets = 5.0)
        var tp = 1_000_000_000L
        for (c in 1L..10L) {
            tp += 5_000_000L
            estPr29.onSend(c, 1000, tp)
        }
        estPr29.onAck(PathEstimator.AckReport(10L, 10L, 7L, 7000L, 50_000L, 0L), tp + 20_000_000L)
        val lossBeforeLate = estPr29.loss().first
        // 3 out-of-order packets arrive late with same highest ctr=10 -> packets jumps 7 -> 10
        estPr29.onAck(PathEstimator.AckReport(10L, 10L, 10L, 10_000L, 55_000L, 0L), tp + 25_000_000L)
        val lossAfterLate = estPr29.loss().first
        assertTrue(lossAfterLate < lossBeforeLate, "PR #29 late packet credit must reduce loss ($lossBeforeLate -> $lossAfterLate)")

        // cc/beside: StreamBBR lowers startup gains from HIGH_GAIN (2.885) to BESIDE_GAIN (2.0), exits startup when besideFull
        val bbr = StreamBBR(1200, t0)
        assertEquals(StreamBBR.Mode.STARTUP, bbr.mode)
        bbr.onAck(
            t0 + 50_000_000L,
            50_000L,
            StreamBBR.RateSample(rate = 1_000_000.0, priorDelivered = 0L, appLimited = false, rttNanos = 50_000_000L, outNanos = 50_000_000L),
            inflight = 24_000
        )
        val rateNormal = bbr.pacingRate(50_000_000L)
        bbr.setBeside(active = true, full = false)
        val rateBeside = bbr.pacingRate(50_000_000L)
        assertTrue(rateBeside < rateNormal, "besideActive=true must lower startup pacing rate ($rateNormal -> $rateBeside)")
        assertEquals(StreamBBR.BESIDE_GAIN / 2.885, rateBeside / rateNormal, 0.02)
        bbr.setBeside(active = true, full = true)
        assertTrue(bbr.filled, "besideFull=true must exit STARTUP immediately")

        // PR #41: uint64 wrap and connection-window enforcement BEFORE buffering
        val p2Cfg = StreamConfig(
            streamWindow = TsubasaEngine.ANDROID_STREAM_WINDOW,
            connWindow = TsubasaEngine.ANDROID_CONN_WINDOW,
            sendBuffer = TsubasaEngine.ANDROID_SEND_BUFFER,
            idleTimeoutSeconds = 0.0,
            keepaliveSeconds = 0.0
        )
        assertEquals(8L shl 20, TsubasaEngine.ANDROID_STREAM_WINDOW)
        assertEquals(32L shl 20, TsubasaEngine.ANDROID_CONN_WINDOW)
        assertEquals(8 shl 20, TsubasaEngine.ANDROID_SEND_BUFFER)
        assertEquals(16L shl 20, p2Cfg.streamTop)
        val connPr41 = StreamConn(p2Cfg)
        try {
            val st = connPr41.open("example.com:80")
            // uint64 wrap: off = -4L (0xFFFF...FFFC), data.size = 8 -> end = 4 < off -> reset code 2
            val wrapRes = st.ingestData(-4L, ByteArray(8), fin = false, connRoom = 1024L)
            assertEquals(2, wrapRes.resetCode, "PR #41 must reject uint64 off+len wrap with reset code 2")
            assertEquals(0, st.bufferedReadBytes, "PR #41 must reject wrap BEFORE buffering")
            // connRoom exceeded BEFORE buffering
            val overConnRes = st.ingestData(0L, ByteArray(200), fin = false, connRoom = 100L)
            assertEquals(2, overConnRes.resetCode, "PR #41 must reject connWindow violation with reset code 2")
            assertEquals(0, st.bufferedReadBytes, "PR #41 must reject connWindow violation BEFORE buffering")
        } finally {
            connPr41.close()
        }

        // Byte-bounded datagram queue (128 KiB pre-read, 4 MiB post-read) + early-arrival buffer + P2 bounded inbound queue
        val dgConn = StreamConn(StreamConfig(idleTimeoutSeconds = 0.0, keepaliveSeconds = 0.0))
        try {
            // Deliver datagram BEFORE stream #1 is opened -> buffered in earlyDatagrams
            dgConn.deliverDatagram(1L, "early-hello".toByteArray())
            val st = dgConn.open("udp:1.1.1.1:53")
            assertEquals(1L, st.id)
            assertContentEquals("early-hello".toByteArray(), st.readDatagram(1.0))

            // Post-read cap is 4 MiB: push 5 MiB -> oldest evicted, newest retained
            val chunk = ByteArray(64 * 1024)
            var overrunSeen = false
            for (i in 0 until 80) { // 80 * 64 KiB = 5 MiB > 4 MiB
                chunk[0] = i.toByte()
                if (st.pushDatagram(chunk.copyOf())) overrunSeen = true
            }
            assertTrue(overrunSeen, "Byte-bounded datagram queue must evict oldest past 4 MiB")
        } finally {
            dgConn.close()
        }
    }

    // 8. Mesh Wire Hooks (TypeMap 0x11, TypeVia 0x12, FieldHave 0x18, FieldFrom 0x19) & Bidirectional StreamConn accept()

    @Test
    fun meshWireHooksAndBidirectionalStreamConnAccept() {
        // Pairwise PSK derivation is symmetric between Node A and Node B
        val ownerPub = TsubasaCrypto.randomBytes(32)
        val privA = X25519.generatePrivateKey()
        val pubA = X25519.publicFromPrivate(privA)
        val privB = X25519.generatePrivateKey()
        val pubB = X25519.publicFromPrivate(privB)
        val idA = hex("0102030405060708")
        val idB = hex("1112131415161718")
        val pskAB = TsubasaCrypto.derivePairwisePSK(privA, pubB, idA, idB, ownerPub)
        val pskBA = TsubasaCrypto.derivePairwisePSK(privB, pubA, idB, idA, ownerPub)
        assertEquals(32, pskAB.size)
        assertContentEquals(pskAB, pskBA, "Pairwise PSK must be identical from both sides")

        // TypeMap (0x11), TypeVia (0x12), FieldHave (0x18), FieldFrom (0x19) over TsubasaLink
        val meshCaps = TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_PQ.inv()
        val init = TsubasaInitiator(pskAB, caps = meshCaps)
        val resp = TsubasaResponder(pskAB, caps = meshCaps)
        val acc = resp.accept(init.makeHello())
        val linkA = TsubasaLink(init.finish(acc.response))
        val linkB = TsubasaLink(acc.session)

        val baseMW = linkA.currentParams().maxWire
        linkA.betweenNodes()
        assertEquals(baseMW - TsubasaLink.WAY_ROOM, linkA.currentParams().maxWire)

        val gotMap = AtomicReference<List<ByteArray>?>(null)
        val gotVia = AtomicReference<Triple<ByteArray, Int, ByteArray>?>(null)
        val gotHave = AtomicReference<Pair<ByteArray, Long>?>(null)
        val gotFrom = AtomicReference<Pair<ByteArray, Int>?>(null)
        linkB.onMapCallback = { gotMap.set(it) }
        linkB.onViaCallback = { node, how, dgram -> gotVia.set(Triple(node, how, dgram)) }
        linkB.onHaveCallback = { dig, half -> gotHave.set(dig to half) }
        linkB.onFromCallback = { ip, port -> gotFrom.set(ip to port) }

        val digest = hex("aabbccddeeff0011")
        assertTrue(linkA.sayHave(digest, 0x11223344L))
        assertTrue(linkA.sayFrom(byteArrayOf(203.toByte(), 0, 113, 42), 51820))

        val m1 = byteArrayOf(0x01, 0x10, 0x20, 0x30)
        val m2 = byteArrayOf(0x02, 0x40, 0x50)
        val mapWire = linkA.encodeMap(listOf(m1, m2))
        val mapEvs = linkB.decode(mapWire)
        assertTrue(mapEvs.any { it is LinkEvent.MapData })
        assertTrue(mapEvs.any { it is LinkEvent.Have })
        assertTrue(mapEvs.any { it is LinkEvent.From })
        assertEquals(2, gotMap.get()?.size)
        assertContentEquals(m1, gotMap.get()!![0])
        assertContentEquals(m2, gotMap.get()!![1])
        assertContentEquals(digest, gotHave.get()!!.first)
        assertEquals(0x11223344L, gotHave.get()!!.second)
        assertContentEquals(byteArrayOf(203.toByte(), 0, 113, 42), gotFrom.get()!!.first)
        assertEquals(51820, gotFrom.get()!!.second)

        val viaPayload = "blind-relay-pkt".toByteArray()
        val viaWire = assertNotNull(linkA.encodeVia(idB, FrameCodec.VIA_TO_MAKER, viaPayload))
        val viaEvs = linkB.decode(viaWire)
        assertTrue(viaEvs.any { it is LinkEvent.Via })
        assertContentEquals(idB, gotVia.get()!!.first)
        assertEquals(FrameCodec.VIA_TO_MAKER, gotVia.get()!!.second)
        assertContentEquals(viaPayload, gotVia.get()!!.third)

        // Relayed-only path refuses TypeVia to prevent double relaying
        linkA.setPathRelayed(0, true)
        assertNull(linkA.encodeVia(idB, FrameCodec.VIA_TO_MAKER, viaPayload))

        // MeshDatagrams whole + multi-fragment reassembly
        var seq = 0
        val wholeFrames = StreamWireCodec.MeshDatagrams.encode("short".toByteArray(), 100) { ++seq }
        assertEquals(1, wholeFrames.size)
        assertEquals(0.toByte(), wholeFrames[0][0])
        val reasm = StreamWireCodec.MeshDatagrams.Reassembler()
        assertContentEquals("short".toByteArray(), reasm.feed(wholeFrames[0]))

        val bigMeshDg = ByteArray(250) { (it * 5).toByte() }
        val fragFrames = StreamWireCodec.MeshDatagrams.encode(bigMeshDg, 60) { ++seq }
        assertTrue(fragFrames.size >= 5)
        var assembled: ByteArray? = null
        for (f in fragFrames) assembled = reasm.feed(f)
        assertContentEquals(bigMeshDg, assembled)

        // Bidirectional peer-to-peer StreamConn: BOTH sides call open() AND accept() concurrently!
        lateinit var peerA: StreamConn
        lateinit var peerB: StreamConn
        peerA = StreamConn(
            StreamConfig(
                send = { pkt -> peerB.receive(pkt); true },
                isClient = true,
                acceptPeerStreams = true,
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0
            )
        )
        peerB = StreamConn(
            StreamConfig(
                send = { pkt -> peerA.receive(pkt); true },
                isClient = false,
                acceptPeerStreams = true,
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0
            )
        )
        try {
            assertTrue(peerA.isClient)
            assertFalse(peerB.isClient)

            val stAtoB = peerA.open("node-b:8080")
            val stBtoA = peerB.open("node-a:9090")
            assertEquals(1L, stAtoB.id, "isClient=true must allocate odd stream IDs")
            assertEquals(2L, stBtoA.id, "isClient=false must allocate even stream IDs")

            stAtoB.write("hello-from-A".toByteArray())
            stAtoB.closeWrite()
            stBtoA.write("hello-from-B".toByteArray())
            stBtoA.closeWrite()

            val accOnB = peerB.accept(timeoutSeconds = 3.0)
            val accOnA = peerA.accept(timeoutSeconds = 3.0)
            assertEquals("node-b:8080", accOnB.addr)
            assertEquals("node-a:9090", accOnA.addr)
            assertEquals("hello-from-A", String(accOnB.read(1024, timeoutSeconds = 3.0)))
            assertEquals("hello-from-B", String(accOnA.read(1024, timeoutSeconds = 3.0)))
        } finally {
            peerA.close()
            peerB.close()
        }
    }

    // 9. Clean-room Pure-Kotlin RFC 8032 Ed25519 Official Test Vectors

    @Test
    fun rfc8032Ed25519OfficialTestVectors() {
        data class Vec(val name: String, val seed: String, val pub: String, val msg: String, val sig: String)
        val vectors = listOf(
            Vec(
                "RFC8032 TEST 1 (empty)",
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            ),
            Vec(
                "RFC8032 TEST 2 (0x72)",
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
                    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            ),
            Vec(
                "RFC8032 TEST 3 (0xaf82)",
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
                    "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
            ),
            Vec(
                "RFC8032 TEST 5 (SHA(abc))",
                "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
                "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
                    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589" +
                    "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"
            )
        )

        for (v in vectors) {
            val seed = hex(v.seed)
            val expPub = hex(v.pub)
            val msg = hex(v.msg)
            val expSig = hex(v.sig)

            val pub = Ed25519.publicKeyFromSeed(seed)
            assertEquals(v.pub, toHex(pub), "${v.name}: publicKey mismatch")

            val sigFromSeed = Ed25519.sign(seed, msg)
            assertEquals(v.sig, toHex(sigFromSeed), "${v.name}: sign(seed) mismatch")

            val priv64 = Ed25519.privateKeyFromSeed(seed)
            val sigFromPriv = Ed25519.sign(priv64, msg)
            assertEquals(v.sig, toHex(sigFromPriv), "${v.name}: sign(priv64) mismatch")

            assertTrue(Ed25519.verify(expPub, msg, expSig), "${v.name}: verify must accept valid signature")

            // Flip 1 bit in signature -> must reject
            val badSig = expSig.copyOf().apply { this[10] = (this[10].toInt() xor 0x01).toByte() }
            assertFalse(Ed25519.verify(expPub, msg, badSig), "${v.name}: tampered signature must fail")

            // Flip 1 bit in message -> must reject
            val badMsg = if (msg.isEmpty()) byteArrayOf(0x00) else msg.copyOf().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
            assertFalse(Ed25519.verify(expPub, badMsg, expSig), "${v.name}: tampered message must fail")
        }

        // Strict canonical rejection: non-canonical S >= L (set top bits or S = L) and y >= p
        val kp = Ed25519.generateKeyPair()
        val msg = "tsubasa node certificate 1|test".toByteArray()
        val goodSig = Ed25519.sign(kp.seed, msg)
        assertTrue(Ed25519.verify(kp.publicKey, msg, goodSig))

        val highBitS = goodSig.copyOf().apply { this[63] = (this[63].toInt() or 0x80).toByte() }
        assertFalse(Ed25519.verify(kp.publicKey, msg, highBitS), "Non-canonical S with high bit must fail")

        // L in little-endian: edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010
        val sEqualsL = goodSig.copyOf()
        val lLE = hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
        System.arraycopy(lLE, 0, sEqualsL, 32, 32)
        assertFalse(Ed25519.verify(kp.publicKey, msg, sEqualsL), "S == L must fail canonical check")

        // Non-canonical public key y = p = 2^255 - 19 = edffff...ff7f
        val nonCanonicalPub = hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
        assertFalse(Ed25519.verify(nonCanonicalPub, msg, goodSig), "Non-canonical public key y >= p must fail")
    }
}
