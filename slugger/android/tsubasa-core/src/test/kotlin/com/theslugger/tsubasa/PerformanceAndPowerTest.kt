// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa

import com.theslugger.tsubasa.crypto.HybridInit
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaResponder
import com.theslugger.tsubasa.fec.FECBlock
import com.theslugger.tsubasa.fec.FECDecoder
import com.theslugger.tsubasa.fec.FECEncoder
import com.theslugger.tsubasa.fec.GF256
import com.theslugger.tsubasa.fec.NativeGF256
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.mimic.ChromeTemplates
import com.theslugger.tsubasa.mimic.ClientHello
import com.theslugger.tsubasa.mimic.MimicClientHandshake
import com.theslugger.tsubasa.mimic.MimicDataShaper
import com.theslugger.tsubasa.mimic.MimicRecordShaper
import com.theslugger.tsubasa.mimic.QUICInitial
import com.theslugger.tsubasa.mimic.ServerHello
import com.theslugger.tsubasa.crypto.Argon2id
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.link.LinkEvent
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.stream.LocalTCPBridge
import com.theslugger.tsubasa.stream.StreamConfig
import com.theslugger.tsubasa.stream.StreamConn
import com.theslugger.tsubasa.stream.TsubasaStream
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.tsubasa.transport.TunnelConfig
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.random.Random
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PerformanceAndPowerTest {

    // 1. GF256.sumFlat, addMul, scale & FECBlock/FECEncoder bit-exact parity
    //    (verifies pure-Kotlin 4-row unrolled fallback AND native NEON dylib when java.library.path is set)

    @Test
    fun gf256SumFlatAddMulScaleAndFecBlockBitExactParity() {
        val rng = Random(0x356_C0DE)
        val ks = listOf(1, 2, 3, 4, 5, 7, 8, 15, 16, 31, 32, 64)
        val es = listOf(1, 7, 15, 16, 17, 63, 64, 65, 1280, 4064)

        for (k in ks) {
            for (e in es) {
                val syms = rng.nextBytes(k * e)
                val coeffs = rng.nextBytes(k)
                val initDst = rng.nextBytes(e)

                val expected = initDst.copyOf()
                for (j in 0 until k) {
                    GF256.addMulKotlin(expected, 0, syms, j * e, e, coeffs[j].toInt() and 0xFF)
                }

                val kotlinFast = initDst.copyOf()
                GF256.sumFlatKotlin(kotlinFast, syms, coeffs, k, e)
                assertContentEquals(expected, kotlinFast, "sumFlatKotlin mismatch at k=$k e=$e")

                val dispatched = initDst.copyOf()
                GF256.sumFlat(dispatched, syms, coeffs, k, e)
                assertContentEquals(expected, dispatched, "sumFlat (${NativeGF256.kernelName}) mismatch at k=$k e=$e")
            }
        }

        // Verify addMul (with non-zero offsets & same-array aliasing) and scale across lengths
        for (len in listOf(1, 15, 63, 64, 65, 255, 1280, 4064)) {
            val dstInit = rng.nextBytes(len + 16)
            val src = rng.nextBytes(len + 16)
            for (c in intArrayOf(0, 1, 2, 0x57, 0xA7, 0xFF)) {
                val ref = dstInit.copyOf()
                GF256.addMulKotlin(ref, 5, src, 7, len, c)
                val got = dstInit.copyOf()
                GF256.addMul(got, 5, src, 7, len, c)
                assertContentEquals(ref, got, "addMul mismatch len=$len c=$c kernel=${NativeGF256.kernelName}")

                // Same-array aliasing test (dst === src, same offset)
                val aliasRef = dstInit.copyOf()
                GF256.addMulKotlin(aliasRef, 3, aliasRef, 3, len, c)
                val aliasGot = dstInit.copyOf()
                GF256.addMul(aliasGot, 3, aliasGot, 3, len, c)
                assertContentEquals(aliasRef, aliasGot, "addMul alias mismatch len=$len c=$c")

                val scRef = dstInit.copyOf()
                GF256.scaleKotlin(scRef, 4, len, c)
                val scGot = dstInit.copyOf()
                GF256.scale(scGot, 4, len, c)
                assertContentEquals(scRef, scGot, "scale mismatch len=$len c=$c kernel=${NativeGF256.kernelName}")
            }
        }

        // FECBlock repair + missing-only rebuild parity across large 4064B payloads
        val sources = List(16) { idx -> rng.nextBytes(300 + idx * 230) }
        val block = FECBlock(sources)
        val repairs = List(4) { r -> block.repair(r) }
        val have = Array<ByteArray?>(sources.size) { i ->
            if (i in setOf(0, 5, 11, 15)) null else sources[i]
        }
        val rebuilt = assertNotNull(FECBlock.rebuild(have, repairs, block.e))
        assertEquals(4, rebuilt.size)
        for (missingIdx in setOf(0, 5, 11, 15)) {
            assertContentEquals(sources[missingIdx], rebuilt[missingIdx], "FECBlock rebuild mismatch at idx=$missingIdx")
        }

        // FECEncoder.seal (sumFlat path) + FECDecoder recovery
        val enc = FECEncoder().apply { mixed = true }
        val dec = FECDecoder()
        for (s in sources) enc.addSource(s)
        val sealed = enc.seal(repairsRaw = 3)
        assertEquals(3, sealed.metas.size)
        val recovered = HashMap<Int, ByteArray>()
        for (i in sources.indices) {
            if (i == 2 || i == 9 || i == 14) continue
            for (r in dec.addSource(0L, i, sources[i])) recovered[r.idx] = r.payload
        }
        for (j in sealed.metas.indices) {
            for (r in dec.addRepair(sealed.metas[j], sealed.coded[j])) recovered[r.idx] = r.payload
        }
        for (i in sources.indices) {
            assertContentEquals(sources[i], recovered[i], "FECEncoder/FECDecoder mismatch at idx=$i")
        }
    }

    // 2. LocalTCPBridge with tunMTU = 4064 (ourMSS = 4024), large segment delivery & unrolled checksum

    @Test
    fun localTcpBridgeHighSpeedMtu4064AndUnrolledChecksum() {
        // Exhaustively verify unrolled onesComplementChecksum against naive 16-bit reference
        val rng = Random(0x4064)
        for (len in listOf(0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 20, 40, 63, 64, 65, 1280, 4024, 4064)) {
            val buf = rng.nextBytes(len + 10)
            val initSum = (rng.nextInt() and 0xFFFF).toLong()
            val expected = naiveOnesComplementChecksum(buf, 3, len, initSum)
            val got = LocalTCPBridge.onesComplementChecksum(buf, 3, len, initSum)
            assertEquals(expected, got, "onesComplementChecksum mismatch at len=$len")
        }

        // Loopback StreamConn pair so LocalTCPBridge performs full SYN -> SYN-ACK -> large 4024B download
        val cliRef = AtomicReference<StreamConn?>(null)
        val srvRef = AtomicReference<StreamConn?>(null)
        val pipeExec = Executors.newSingleThreadExecutor { r -> Thread(r, "test-stream-pipe").apply { isDaemon = true } }
        val acceptedStream = AtomicReference<TsubasaStream?>(null)
        val acceptedLatch = CountDownLatch(1)

        val cliConn = StreamConn(
            StreamConfig(
                sendOnPath = { _, pkt, _ ->
                    pipeExec.execute { srvRef.get()?.receive(pkt) }
                    true
                },
                maxPacket = { 4500 },
                acceptPeerStreams = false
            )
        )
        val srvConn = StreamConn(
            StreamConfig(
                sendOnPath = { _, pkt, _ ->
                    pipeExec.execute { cliRef.get()?.receive(pkt) }
                    true
                },
                maxPacket = { 4500 },
                acceptPeerStreams = true,
                onAccept = { st ->
                    acceptedStream.set(st)
                    acceptedLatch.countDown()
                }
            )
        )
        cliRef.set(cliConn)
        srvRef.set(srvConn)

        val tunOut = CopyOnWriteArrayList<ByteArray>()
        val synAckLatch = CountDownLatch(1)
        val dataBytesReceived = AtomicInteger(0)
        val maxObservedSegmentPayload = AtomicInteger(0)
        val dataDoneLatch = CountDownLatch(1)
        val targetPayload = rng.nextBytes(16_384)

        val bridge = LocalTCPBridge(
            tunMTU = 4064,
            openStream = { addr -> cliConn.open(addr) },
            deliverToTUN = { pkts ->
                for (p in pkts) {
                    tunOut.add(p)
                    assertEquals(0, verifyIPv4HeaderChecksum(p), "Bridge IPv4 header checksum invalid")
                    assertEquals(0, verifyIPv4TcpChecksum(p), "Bridge TCP checksum invalid")
                    val ihl = (p[0].toInt() and 0x0F) * 4
                    val tcpHdrLen = ((p[ihl + 12].toInt() ushr 4) and 0x0F) * 4
                    val flags = p[ihl + 13].toInt() and 0xFF
                    if ((flags and 0x12) == 0x12) {
                        synAckLatch.countDown()
                    }
                    val payLen = p.size - ihl - tcpHdrLen
                    if (payLen > 0) {
                        maxObservedSegmentPayload.accumulateAndGet(payLen) { a, b -> maxOf(a, b) }
                        if (dataBytesReceived.addAndGet(payLen) >= targetPayload.size) {
                            dataDoneLatch.countDown()
                        }
                    }
                }
            }
        )

        try {
            assertEquals(4024, bridge.mssForTest, "LocalTCPBridge(4064) must advertise ourMSS = 4024")

            val srcIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val dstIP = SplitRules.parseIPv4HostOrder("93.184.216.34")!!
            val syn = buildTcpSynWithMss(srcIP, 51234, dstIP, 443, seq = 1000, mss = 4024)
            assertTrue(bridge.interceptOutboundSingle(syn, allowNewStreams = true))
            assertTrue(synAckLatch.await(3, TimeUnit.SECONDS), "Expected SYN-ACK from LocalTCPBridge")

            // Verify SYN-ACK advertises MSS = 4024 in TCP options
            val synAck = tunOut.first { ((it[33].toInt() and 0xFF) and 0x12) == 0x12 }
            assertEquals(4024, extractTcpMssOption(synAck), "SYN-ACK MSS option must be 4024")
            val srvIss = readBE32(synAck, 24)

            // Complete 3-way handshake with ACK (large peer window = 65535)
            val ack = buildSimpleTcp(srcIP, 51234, dstIP, 443, seq = 1001, ack = srvIss + 1, flags = 0x10)
            assertTrue(bridge.interceptOutboundSingle(ack, allowNewStreams = true))
            assertTrue(acceptedLatch.await(3, TimeUnit.SECONDS), "Expected server to accept stream")

            // Server writes 16 KiB -> LocalTCPBridge should emit jumbo >3000B TCP segments (up to 4024B MSS!)
            val srvStream = assertNotNull(acceptedStream.get())
            srvStream.write(targetPayload)
            assertTrue(dataDoneLatch.await(5, TimeUnit.SECONDS), "Expected 16 KiB delivery to TUN")
            assertTrue(
                maxObservedSegmentPayload.get() >= 4000,
                "Expected jumbo TCP segment near 4024B MSS, got max=${maxObservedSegmentPayload.get()}"
            )

            // Verify setSleeping(true/false) does not throw or break cleanup
            bridge.setSleeping(true)
            bridge.setSleeping(false)
        } finally {
            bridge.stop()
            cliConn.close()
            srvConn.close()
            pipeExec.shutdownNow()
        }
    }

    // 3. TsubasaEngine passthrough TCP SYN MSS clamping (>1240 -> 1240) + ICMPv4 Frag Needed PTB (>1280)

    @Test
    fun passthroughTcpSynMssClampingAndIcmpv4FragNeededPtb() {
        val srcIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
        val dstIP = SplitRules.parseIPv4HostOrder("1.1.1.1")!!

        // A. TCP SYN with MSS = 4024 -> clamped to 1240 with exact RFC 1624 TCP checksum!
        val syn4024 = buildTcpSynWithMss(srcIP, 52000, dstIP, 443, seq = 0x11223344, mss = 4024)
        assertEquals(0, verifyIPv4TcpChecksum(syn4024), "Initial SYN checksum must be valid")
        val clamped = TsubasaEngine.clampPassthroughTCPSynMSS(syn4024, maxMSS = 1240)
        assertEquals(1240, extractTcpMssOption(clamped), "SYN MSS 4024 must clamp to 1240")
        assertEquals(0, verifyIPv4TcpChecksum(clamped), "Clamped SYN TCP checksum must remain valid (RFC 1624)")
        assertEquals(0, verifyIPv4HeaderChecksum(clamped), "Clamped SYN IPv4 checksum must remain valid")

        // B. TCP SYN with MSS = 1200 (<= 1240) -> untouched
        val syn1200 = buildTcpSynWithMss(srcIP, 52001, dstIP, 443, seq = 1, mss = 1200)
        val untouched = TsubasaEngine.clampPassthroughTCPSynMSS(syn1200, maxMSS = 1240)
        assertEquals(1200, extractTcpMssOption(untouched))
        assertContentEquals(syn1200, untouched)

        // C. Non-SYN TCP packet -> untouched
        val ackPkt = buildSimpleTcp(srcIP, 52002, dstIP, 443, seq = 10, ack = 20, flags = 0x10)
        assertContentEquals(ackPkt, TsubasaEngine.clampPassthroughTCPSynMSS(ackPkt, maxMSS = 1240))

        // D. Oversized DF=1 UDP IPv4 packet (1500B & 4064B) -> ICMPv4 Type 3 Code 4 Next-Hop MTU 1280
        for (pktLen in listOf(1500, 4064)) {
            val udpPkt = buildIpv4Udp(srcIP, 53000, dstIP, 443, ByteArray(pktLen - 28) { it.toByte() }, df = true)
            assertEquals(pktLen, udpPkt.size)
            val ptb = assertNotNull(
                TsubasaEngine.buildICMPv4FragNeeded(udpPkt, nextHopMTU = 1280),
                "Oversized DF=1 UDP ($pktLen B) must produce ICMPv4 Frag Needed PTB"
            )
            assertEquals(20 + 8 + 28, ptb.size, "PTB length must be IPv4(20) + ICMP(8) + quoted(28)")
            assertEquals(1, ptb[9].toInt() and 0xFF, "PTB protocol must be ICMPv4 (1)")
            assertEquals(dstIP, readU32(ptb, 12), "PTB srcIP must be original dstIP")
            assertEquals(srcIP, readU32(ptb, 16), "PTB dstIP must be original srcIP")
            assertEquals(0, verifyIPv4HeaderChecksum(ptb), "PTB IPv4 header checksum must be valid")
            assertEquals(3, ptb[20].toInt() and 0xFF, "ICMP Type must be 3 (Dest Unreachable)")
            assertEquals(4, ptb[21].toInt() and 0xFF, "ICMP Code must be 4 (Fragmentation Needed)")
            val nextHopMtu = ((ptb[26].toInt() and 0xFF) shl 8) or (ptb[27].toInt() and 0xFF)
            assertEquals(1280, nextHopMtu, "ICMP Next-Hop MTU must be 1280")
            assertEquals(0, verifyIcmpChecksum(ptb), "PTB ICMP checksum must be valid")
            assertContentEquals(udpPkt.copyOfRange(0, 28), ptb.copyOfRange(28, 56), "PTB must quote original IP+8B")
        }

        // E. DF=0 UDP packet -> null (no PTB), ICMP packet -> null (never ICMP-on-ICMP)
        val noDfUdp = buildIpv4Udp(srcIP, 53001, dstIP, 443, ByteArray(1500 - 28), df = false)
        assertNull(TsubasaEngine.buildICMPv4FragNeeded(noDfUdp, nextHopMTU = 1280))

        val oversizedIcmp = buildIpv4Udp(srcIP, 0, dstIP, 0, ByteArray(1500 - 28), df = true).also { it[9] = 1 }
        assertNull(TsubasaEngine.buildICMPv4FragNeeded(oversizedIcmp, nextHopMTU = 1280))
    }

    // 4. TsubasaEngine strict 0 Hz CapBack idle (fastFuture == null AND keepaliveFuture == null)
    //    + re-arm on outbound traffic + handleSleep() / handleWake()

    @Test
    fun tsubasaEngineCapBackZeroHzIdleAndDozeSleepWake() {
        val psk = TsubasaCrypto.randomBytes(32)
        val pskHex = psk.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        val srvCaps = TsubasaCrypto.CAPABILITIES
        val responder = TsubasaResponder(psk, caps = srvCaps)

        val srvSock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val srvPort = srvSock.localPort
        val stopSrv = AtomicBoolean(false)
        val rxCountAfterWake = AtomicInteger(0)
        val countingWakeRx = AtomicBoolean(false)

        val srvThread = Thread({
            val buf = ByteArray(4096)
            val pkt = DatagramPacket(buf, buf.size)
            var srvShaper: MimicDataShaper? = null
            var srvLink: TsubasaLink? = null
            val initPackets = ArrayList<ByteArray>()
            try {
                srvSock.soTimeout = 100
                while (!stopSrv.get()) {
                    pkt.length = buf.size
                    try {
                        srvSock.receive(pkt)
                    } catch (_: java.net.SocketTimeoutException) {
                        continue
                    }
                    val raw = buf.copyOf(pkt.length)
                    if (countingWakeRx.get()) {
                        rxCountAfterWake.incrementAndGet()
                    }
                    if ((raw[0].toInt() and 0x80) != 0) {
                        // QUIC Initial / Handshake from client
                        initPackets.add(raw)
                        val opened = try {
                            QUICInitial.openInitial(initPackets, dcid = null, pickServer = false)
                        } catch (_: Exception) {
                            continue
                        }
                        val (ch, _) = try {
                            ClientHello.parse(opened.stream)
                        } catch (_: Exception) {
                            continue
                        }
                        val hyb = ch.keyShares().firstOrNull { it.group == ChromeTemplates.GROUP_X25519_MLKEM768 }?.key
                            ?: continue
                        val echExt = ch.extension(ChromeTemplates.EXT_ENCRYPTED_CLIENT_HELLO) ?: continue
                        val echPay = ChromeTemplates.parseECHBody(echExt) ?: continue
                        val hi = HybridInit(
                            x25519 = hyb.copyOfRange(TsubasaCrypto.HYBRID_KEM_KEY_SIZE, hyb.size),
                            kemKey = hyb.copyOfRange(0, TsubasaCrypto.HYBRID_KEM_KEY_SIZE),
                            nonce = echPay.copyOfRange(0, 12),
                            sealed = echPay.copyOfRange(12, echPay.size)
                        )
                        val scidProbe = MimicDataShaper.connID(psk, 1L, 0)
                        val hsHdrLen = MimicClientHandshake.handshakeHeaderLen(0, scidProbe.size)
                        val replyChunk = 1250 - hsHdrLen - MimicClientHandshake.HELLO_TAIL
                        val acc = responder.acceptHybrid(hi, replyChunk - 12)
                        val sh = ServerHello.build(
                            TsubasaCrypto.randomBytes(32), ch.sessionID,
                            ChromeTemplates.SUITE_AES128_GCM_SHA256, ChromeTemplates.GROUP_X25519_MLKEM768,
                            TsubasaCrypto.concat(acc.reply.kemCipher, acc.reply.x25519)
                        )
                        val secrets = QUICInitial.deriveInitialSecrets(opened.hdrDCID)
                        val initFrames = ByteArrayOutputStream().apply {
                            QUICInitial.appendCryptoFrame(this, 0L, sh, 0, sh.size, 0, 0)
                        }.toByteArray()
                        val scid = MimicDataShaper.connID(psk, acc.session.id, 0)
                        val srvInit = QUICInitial.initialPacket(secrets.server, ByteArray(0), scid, 1L, initFrames, 1350)
                        val tailMask = MimicClientHandshake.helloTailMask(psk, hi.x25519)
                        val hsPayload = ByteArrayOutputStream(replyChunk + MimicClientHandshake.HELLO_TAIL).apply {
                            write(acc.reply.nonce)
                            write(acc.reply.sealed)
                            for (i in 0 until MimicClientHandshake.HELLO_TAIL) {
                                val b = (sh[sh.size - MimicClientHandshake.HELLO_TAIL + i].toInt() and 0xFF) xor
                                    (tailMask[i].toInt() and 0xFF)
                                write(b)
                            }
                        }.toByteArray()
                        val hp = MimicClientHandshake.handshakeHPKey(psk, hi.x25519, acc.reply.x25519)
                        val srvHs = MimicClientHandshake.handshakePacket(hp, ByteArray(0), scid, 0, hsPayload, 1250)
                        srvSock.send(DatagramPacket(srvInit, srvInit.size, pkt.address, pkt.port))
                        srvSock.send(DatagramPacket(srvHs, srvHs.size, pkt.address, pkt.port))

                        val isShort = acc.session.hasCapability(TsubasaCrypto.CAP_312)
                        srvShaper = MimicDataShaper(psk, client = false).let { if (isShort) it.short() else it }
                        srvLink = TsubasaLink(acc.session)
                        initPackets.clear()
                    } else {
                        val sh = srvShaper ?: continue
                        val lk = srvLink ?: continue
                        val inner = sh.unwrap(raw, 0, raw.size) ?: continue
                        val evs = try { lk.decode(inner) } catch (_: Exception) { continue }
                        for (ev in evs) {
                            if (ev is com.theslugger.tsubasa.link.LinkEvent.Answer) {
                                lk.tellOn(ev.path)?.let { reply ->
                                    val w = sh.wrap(reply)
                                    srvSock.send(DatagramPacket(w, w.size, pkt.address, pkt.port))
                                }
                            }
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }, "test-capback-srv").apply {
            isDaemon = true
            start()
        }

        val eng = TsubasaEngine()
        try {
            eng.start(
                TunnelConfig(
                    name = "capback-idle-test",
                    server = "127.0.0.1:$srvPort",
                    pskHex = pskHex,
                    transport = "udp",
                    portHop = "",
                    paths = 1,
                    obfsEnabled = false,
                    look = "quic",
                    lookName = "www.dell.com",
                    pqEnabled = true,
                    fecEnabled = false,
                    keepalive = "25s"
                )
            ) {}

            assertTrue(eng.capBackNegotiated, "Mock look=quic server must negotiate CapBack")
            assertTrue(eng.streamsAvailable, "Mock server must negotiate CapStream")
            assertTrue(eng.isFastTimerArmed, "Fast timer should start armed")
            assertTrue(eng.isKeepaliveTimerArmed, "Keepalive timer should start armed")

            // 1. Wait up to 8.5s for 5.5s idle quiet shift -> BOTH fastFuture AND keepaliveFuture must disarm (0.00 Hz)!
            val deadline = System.nanoTime() + 8_500_000_000L
            while ((eng.isFastTimerArmed || eng.isKeepaliveTimerArmed) && System.nanoTime() < deadline) {
                Thread.sleep(100)
            }
            assertFalse(eng.isFastTimerArmed, "CapBack idle must disarm fast timer: ${eng.fastTimerDebugState()}")
            assertFalse(eng.isKeepaliveTimerArmed, "CapBack idle (mayRest) must disarm keepalive timer for strict 0 Hz!")

            // Stay strictly at 0.00 Hz across 1s of continued silence
            Thread.sleep(1000)
            assertFalse(eng.isFastTimerArmed)
            assertFalse(eng.isKeepaliveTimerArmed)

            // 2. Real outbound traffic immediately re-arms BOTH fastFuture and keepaliveFuture!
            val srcIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val dstIP = SplitRules.parseIPv4HostOrder("8.8.8.8")!!
            eng.pushPacket(buildIpv4Udp(srcIP, 55555, dstIP, 53, "wake".toByteArray(), df = true))
            assertTrue(eng.isFastTimerArmed, "Outbound packet must re-arm fast timer")
            assertTrue(eng.isKeepaliveTimerArmed, "Outbound packet must re-arm disarmed CapBack keepalive timer")

            // 3. Doze handleSleep() immediately disarms all timers & marks sleeping
            eng.handleSleep()
            assertTrue(eng.isSleepingForTest)
            assertFalse(eng.isFastTimerArmed, "handleSleep() must cancel fast timer")
            assertFalse(eng.isKeepaliveTimerArmed, "handleSleep() must cancel keepalive timer")

            // 4. Doze handleWake() resumes timers and sends an immediate keepalive probe
            countingWakeRx.set(true)
            eng.handleWake()
            assertFalse(eng.isSleepingForTest)
            assertTrue(eng.isFastTimerArmed, "handleWake() must re-arm fast timer")
            assertTrue(eng.isKeepaliveTimerArmed, "handleWake() must re-arm keepalive timer")

            val wakeDeadline = System.nanoTime() + 2_000_000_000L
            while (rxCountAfterWake.get() == 0 && System.nanoTime() < wakeDeadline) {
                Thread.sleep(20)
            }
            assertTrue(rxCountAfterWake.get() >= 1, "handleWake() must emit an immediate keepalive probe")
        } finally {
            eng.stop()
            stopSrv.set(true)
            srvSock.close()
            srvThread.join(1000)
        }
    }

    // Helpers

    private fun naiveOnesComplementChecksum(buf: ByteArray, offset: Int, length: Int, initialSum: Long): Int {
        var sum = initialSum
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += (((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)).toLong()
            i += 2
        }
        if (i < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun verifyIPv4HeaderChecksum(pkt: ByteArray): Int {
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        return naiveOnesComplementChecksum(pkt, 0, ihl, 0L)
    }

    private fun verifyIPv4TcpChecksum(pkt: ByteArray): Int {
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        val totalLen = ((pkt[2].toInt() and 0xFF) shl 8) or (pkt[3].toInt() and 0xFF)
        val tcpLen = totalLen - ihl
        val srcIP = readU32(pkt, 12)
        val dstIP = readU32(pkt, 16)
        val pseudo = ((srcIP ushr 16) and 0xFFFFL) + (srcIP and 0xFFFFL) +
            ((dstIP ushr 16) and 0xFFFFL) + (dstIP and 0xFFFFL) + 6L + tcpLen.toLong()
        return naiveOnesComplementChecksum(pkt, ihl, tcpLen, pseudo)
    }

    private fun verifyIcmpChecksum(pkt: ByteArray): Int {
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        val totalLen = ((pkt[2].toInt() and 0xFF) shl 8) or (pkt[3].toInt() and 0xFF)
        return naiveOnesComplementChecksum(pkt, ihl, totalLen - ihl, 0L)
    }

    private fun readU32(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFFL) shl 24) or
            ((b[off + 1].toLong() and 0xFFL) shl 16) or
            ((b[off + 2].toLong() and 0xFFL) shl 8) or
            (b[off + 3].toLong() and 0xFFL)

    private fun readBE32(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or
            ((b[off + 1].toInt() and 0xFF) shl 16) or
            ((b[off + 2].toInt() and 0xFF) shl 8) or
            (b[off + 3].toInt() and 0xFF)

    private fun extractTcpMssOption(pkt: ByteArray): Int {
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        val tcpHdrLen = ((pkt[ihl + 12].toInt() ushr 4) and 0x0F) * 4
        var oi = ihl + 20
        val optEnd = ihl + tcpHdrLen
        while (oi < optEnd) {
            val kind = pkt[oi].toInt() and 0xFF
            if (kind == 0) break
            if (kind == 1) { oi += 1; continue }
            val len = pkt[oi + 1].toInt() and 0xFF
            if (kind == 2 && len == 4) {
                return ((pkt[oi + 2].toInt() and 0xFF) shl 8) or (pkt[oi + 3].toInt() and 0xFF)
            }
            oi += len
        }
        return -1
    }

    private fun buildTcpSynWithMss(
        srcIP: Long,
        srcPort: Int,
        dstIP: Long,
        dstPort: Int,
        seq: Int,
        mss: Int
    ): ByteArray {
        val totalLen = 44 // 20B IP + 24B TCP (with 4B MSS option)
        val b = ByteArray(totalLen)
        b[0] = 0x45
        b[2] = ((totalLen ushr 8) and 0xFF).toByte()
        b[3] = (totalLen and 0xFF).toByte()
        b[6] = 0x40
        b[8] = 64
        b[9] = 6
        b[12] = ((srcIP ushr 24) and 0xFF).toByte()
        b[13] = ((srcIP ushr 16) and 0xFF).toByte()
        b[14] = ((srcIP ushr 8) and 0xFF).toByte()
        b[15] = (srcIP and 0xFF).toByte()
        b[16] = ((dstIP ushr 24) and 0xFF).toByte()
        b[17] = ((dstIP ushr 16) and 0xFF).toByte()
        b[18] = ((dstIP ushr 8) and 0xFF).toByte()
        b[19] = (dstIP and 0xFF).toByte()
        val ipCs = naiveOnesComplementChecksum(b, 0, 20, 0L)
        b[10] = ((ipCs ushr 8) and 0xFF).toByte()
        b[11] = (ipCs and 0xFF).toByte()

        b[20] = ((srcPort ushr 8) and 0xFF).toByte()
        b[21] = (srcPort and 0xFF).toByte()
        b[22] = ((dstPort ushr 8) and 0xFF).toByte()
        b[23] = (dstPort and 0xFF).toByte()
        b[24] = ((seq ushr 24) and 0xFF).toByte()
        b[25] = ((seq ushr 16) and 0xFF).toByte()
        b[26] = ((seq ushr 8) and 0xFF).toByte()
        b[27] = (seq and 0xFF).toByte()
        b[32] = 0x60 // 24B TCP header
        b[33] = 0x02 // SYN
        b[34] = 0xFF.toByte()
        b[35] = 0xFF.toByte()
        b[40] = 2
        b[41] = 4
        b[42] = ((mss ushr 8) and 0xFF).toByte()
        b[43] = (mss and 0xFF).toByte()

        val pseudo = ((srcIP ushr 16) and 0xFFFFL) + (srcIP and 0xFFFFL) +
            ((dstIP ushr 16) and 0xFFFFL) + (dstIP and 0xFFFFL) + 6L + 24L
        val tcpCs = naiveOnesComplementChecksum(b, 20, 24, pseudo)
        b[36] = ((tcpCs ushr 8) and 0xFF).toByte()
        b[37] = (tcpCs and 0xFF).toByte()
        return b
    }

    private fun buildSimpleTcp(
        srcIP: Long,
        srcPort: Int,
        dstIP: Long,
        dstPort: Int,
        seq: Int,
        ack: Int,
        flags: Int
    ): ByteArray {
        val totalLen = 40
        val b = ByteArray(totalLen)
        b[0] = 0x45
        b[2] = 0
        b[3] = 40
        b[6] = 0x40
        b[8] = 64
        b[9] = 6
        b[12] = ((srcIP ushr 24) and 0xFF).toByte()
        b[13] = ((srcIP ushr 16) and 0xFF).toByte()
        b[14] = ((srcIP ushr 8) and 0xFF).toByte()
        b[15] = (srcIP and 0xFF).toByte()
        b[16] = ((dstIP ushr 24) and 0xFF).toByte()
        b[17] = ((dstIP ushr 16) and 0xFF).toByte()
        b[18] = ((dstIP ushr 8) and 0xFF).toByte()
        b[19] = (dstIP and 0xFF).toByte()
        val ipCs = naiveOnesComplementChecksum(b, 0, 20, 0L)
        b[10] = ((ipCs ushr 8) and 0xFF).toByte()
        b[11] = (ipCs and 0xFF).toByte()

        b[20] = ((srcPort ushr 8) and 0xFF).toByte()
        b[21] = (srcPort and 0xFF).toByte()
        b[22] = ((dstPort ushr 8) and 0xFF).toByte()
        b[23] = (dstPort and 0xFF).toByte()
        b[24] = ((seq ushr 24) and 0xFF).toByte()
        b[25] = ((seq ushr 16) and 0xFF).toByte()
        b[26] = ((seq ushr 8) and 0xFF).toByte()
        b[27] = (seq and 0xFF).toByte()
        b[28] = ((ack ushr 24) and 0xFF).toByte()
        b[29] = ((ack ushr 16) and 0xFF).toByte()
        b[30] = ((ack ushr 8) and 0xFF).toByte()
        b[31] = (ack and 0xFF).toByte()
        b[32] = 0x50
        b[33] = (flags and 0xFF).toByte()
        b[34] = 0xFF.toByte()
        b[35] = 0xFF.toByte()

        val pseudo = ((srcIP ushr 16) and 0xFFFFL) + (srcIP and 0xFFFFL) +
            ((dstIP ushr 16) and 0xFFFFL) + (dstIP and 0xFFFFL) + 6L + 20L
        val tcpCs = naiveOnesComplementChecksum(b, 20, 20, pseudo)
        b[36] = ((tcpCs ushr 8) and 0xFF).toByte()
        b[37] = (tcpCs and 0xFF).toByte()
        return b
    }

    private fun buildIpv4Udp(
        srcIP: Long,
        srcPort: Int,
        dstIP: Long,
        dstPort: Int,
        payload: ByteArray,
        df: Boolean
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val b = ByteArray(totalLen)
        b[0] = 0x45
        b[2] = ((totalLen ushr 8) and 0xFF).toByte()
        b[3] = (totalLen and 0xFF).toByte()
        b[6] = if (df) 0x40 else 0x00
        b[8] = 64
        b[9] = 17
        b[12] = ((srcIP ushr 24) and 0xFF).toByte()
        b[13] = ((srcIP ushr 16) and 0xFF).toByte()
        b[14] = ((srcIP ushr 8) and 0xFF).toByte()
        b[15] = (srcIP and 0xFF).toByte()
        b[16] = ((dstIP ushr 24) and 0xFF).toByte()
        b[17] = ((dstIP ushr 16) and 0xFF).toByte()
        b[18] = ((dstIP ushr 8) and 0xFF).toByte()
        b[19] = (dstIP and 0xFF).toByte()
        val ipCs = naiveOnesComplementChecksum(b, 0, 20, 0L)
        b[10] = ((ipCs ushr 8) and 0xFF).toByte()
        b[11] = (ipCs and 0xFF).toByte()

        b[20] = ((srcPort ushr 8) and 0xFF).toByte()
        b[21] = (srcPort and 0xFF).toByte()
        b[22] = ((dstPort ushr 8) and 0xFF).toByte()
        b[23] = (dstPort and 0xFF).toByte()
        b[24] = ((udpLen ushr 8) and 0xFF).toByte()
        b[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(payload, 0, b, 28, payload.size)
        return b
    }

    // 5. v3.5.8 Data-Plane Microbenchmark & Bit-Exact Parity:
    //    MimicDataShaper (ConnID cache + scratch) + TsubasaLink.encodeStreamBatch (1-lock counter reservation + zero-copy)

    @Test
    fun mimicDataShaperAndEncodeStreamBatchMicrobenchAndParity() {
        val psk = TsubasaCrypto.randomBytes(32)
        val flowId = MimicDataShaper.flowID(psk, TsubasaCrypto.randomBytes(32))
        val cliShaper = MimicDataShaper(psk, client = true).short().withFlow(flowId)
        val srvShaper = MimicDataShaper(psk, client = false).short()
        val recShaper = MimicRecordShaper(psk).short()

        // Verify ConnID cache returns bit-exact IDs across multiple (sid, path) pairs & key-phase flips
        val rng = Random(0x358_FA57)
        for (sid in longArrayOf(0x11223344L, 0x55667788L, 0xAABBCCDDL)) {
            for (path in 0 until 4) {
                for (phaseBit in intArrayOf(0x00, 0x80)) {
                    val pkt = rng.nextBytes(1200)
                    pkt[0] = (sid ushr 24).toByte()
                    pkt[1] = (sid ushr 16).toByte()
                    pkt[2] = (sid ushr 8).toByte()
                    pkt[3] = sid.toByte()
                    pkt[4] = (phaseBit or path).toByte()
                    val wrapped1 = cliShaper.wrap(pkt)
                    val wrapped2 = cliShaper.wrap(pkt) // cache hit
                    assertContentEquals(wrapped1, wrapped2, "Cached MimicDataShaper.wrap must be bit-exact")
                    val unwrapped = assertNotNull(srvShaper.unwrap(wrapped2, 0, wrapped2.size))
                    assertContentEquals(pkt, unwrapped, "Server unwrap of cached wrap must match")
                    val recW = recShaper.wrap(pkt)
                    val recU = assertNotNull(recShaper.unwrap(recW, 0, recW.size))
                    assertContentEquals(pkt, recU, "MimicRecordShaper round-trip mismatch")
                }
            }
        }

        // Verify encodeStreamBatch parity (both full 7B STREAM & 2B STREAM_SHORT + piggybacked FieldReport)
        // using phase-1 upgraded PQ sessions (also exercises lock-free phase1Keys RX path!)
        val init = TsubasaInitiator(psk, TsubasaCrypto.CAPABILITIES).inPieces(8)
        val resp = TsubasaResponder(psk, TsubasaCrypto.CAPABILITIES)
        var srvSess: com.theslugger.tsubasa.crypto.TsubasaSession? = null
        val respPieces = ArrayList<ByteArray>()
        for (i in 0 until init.piecesCount) {
            val acc = resp.acceptPieces(init.makeHello(), "bench-peer")
            if (acc.session != null) srvSess = acc.session
            respPieces.addAll(acc.responses)
        }
        var cliSess: com.theslugger.tsubasa.crypto.TsubasaSession? = null
        for (rp in respPieces) {
            try {
                cliSess = init.finish(rp)
                break
            } catch (_: com.theslugger.tsubasa.crypto.TsubasaCryptoException.NeedMore) {}
        }
        val cliLink = TsubasaLink(assertNotNull(cliSess))
        val srvLink = TsubasaLink(assertNotNull(srvSess))
        assertTrue(cliLink.session.isUpgraded && srvLink.session.isUpgraded, "Expected upgraded phase-1 sessions")
        cliLink.wantReports(TsubasaLink.REPORT_EVERY_NANOS)
        srvLink.wantReports(TsubasaLink.REPORT_EVERY_NANOS)

        val token = 0x1234_5678L
        // First exchange so `heardTokens` activates 2B STREAM_SHORT
        val srvPrime = srvLink.encodeStream(token, "prime".toByteArray(), filler = false)
        val cliPrimeEvs = cliLink.decode(srvPrime)
        assertTrue(cliPrimeEvs.any { it is LinkEvent.Stream && it.token == token })

        // Trigger an owed FieldReport on cliLink, then encode a 64-packet batch via encodeStreamBatch
        cliLink.reportNow(false)
        val batchPayloads = List(64) { i -> ByteArray(1180) { b -> ((i * 37 + b) and 0xFF).toByte() } }
        val batchFillers = BooleanArray(64) { i -> i == 63 }
        val wires = cliLink.encodeStreamBatch(token, batchPayloads, batchFillers, path = 0)
        assertEquals(64, wires.size)
        var sawReport = false
        for (i in wires.indices) {
            val evs = srvLink.decode(wires[i])
            if (evs.any { it is LinkEvent.Reported }) sawReport = true
            val stEv = evs.filterIsInstance<LinkEvent.Stream>().singleOrNull()
            assertNotNull(stEv, "Batch packet #$i must decode as LinkEvent.Stream")
            assertEquals(token, stEv.token)
            assertContentEquals(batchPayloads[i], stEv.data, "Batch payload #$i mismatch")
        }
        assertTrue(sawReport, "Packet 0 of encodeStreamBatch must piggyback owed FieldReport")

        // Microbenchmark 1: MimicDataShaper wrap + unwrap (1200B packets)
        val samplePkt = ByteArray(1200) { i -> (i and 0xFF).toByte() }
        samplePkt[0] = 0x12; samplePkt[1] = 0x34; samplePkt[2] = 0x56; samplePkt[3] = 0x78; samplePkt[4] = 0x80.toByte()
        val s2cShaper = MimicDataShaper(psk, client = false).short()
        val c2sUnwrapShaper = MimicDataShaper(psk, client = true).short()
        val s2cWire = s2cShaper.wrap(samplePkt)
        // Warmup JIT
        repeat(10_000) {
            val w = cliShaper.wrap(samplePkt)
            c2sUnwrapShaper.unwrap(s2cWire, 0, s2cWire.size)
            if (w.isEmpty()) throw AssertionError()
        }
        val mimicIters = 100_000
        var sinkXor = 0
        val tWrap0 = System.nanoTime()
        for (i in 0 until mimicIters) {
            val w = cliShaper.wrap(samplePkt)
            sinkXor = sinkXor xor w[0].toInt()
        }
        val wrapNs = System.nanoTime() - tWrap0
        val tUnwrap0 = System.nanoTime()
        for (i in 0 until mimicIters) {
            val u = c2sUnwrapShaper.unwrap(s2cWire, 0, s2cWire.size)!!
            sinkXor = sinkXor xor u[0].toInt()
        }
        val unwrapNs = System.nanoTime() - tUnwrap0
        val wrapGbps = (mimicIters.toDouble() * samplePkt.size * 8.0) / wrapNs.toDouble()
        val unwrapGbps = (mimicIters.toDouble() * samplePkt.size * 8.0) / unwrapNs.toDouble()

        // Microbenchmark 2: TsubasaLink.encodeStreamBatch (64-pkt batches, 1180B payload) + decode
        val noFillers = BooleanArray(64)
        repeat(50) {
            val ws = cliLink.encodeStreamBatch(token, batchPayloads, noFillers, path = 0)
            for (w in ws) srvLink.decode(w)
        }
        val batchRounds = 400 // 25,600 packets (~30.2 MB)
        var encodedWires = ArrayList<List<ByteArray>>(batchRounds)
        val tEnc0 = System.nanoTime()
        for (r in 0 until batchRounds) {
            encodedWires.add(cliLink.encodeStreamBatch(token, batchPayloads, noFillers, path = 0))
        }
        val encNs = System.nanoTime() - tEnc0
        val tDec0 = System.nanoTime()
        for (r in 0 until batchRounds) {
            val ws = encodedWires[r]
            for (i in ws.indices) {
                val evs = srvLink.decode(ws[i])
                sinkXor = sinkXor xor evs.size
            }
        }
        val decNs = System.nanoTime() - tDec0
        val totalStreamBytes = batchRounds.toDouble() * 64.0 * 1180.0
        val encGbps = (totalStreamBytes * 8.0) / encNs.toDouble()
        val decGbps = (totalStreamBytes * 8.0) / decNs.toDouble()

        println(
            String.format(
                "[ANDROID-BENCH] MimicDataShaper(1200B): wrap=%.2f Gbps, unwrap=%.2f Gbps | " +
                    "encodeStreamBatch(64x1180B)=%.2f Gbps, decode=%.2f Gbps (sink=%d)",
                wrapGbps, unwrapGbps, encGbps, decGbps, sinkXor
            )
        )
        assertTrue(wrapGbps > 0.1 && unwrapGbps > 0.1 && encGbps > 0.1 && decGbps > 0.1)
    }

    // 6. Live Go 314.03-yamabiko `-look quic` StreamConn E2E Throughput Benchmark
    //    Exercises DatagramChannel+Selector 64-pkt RX batching, LookFlowSlot lock-free TX,
    //    ConnID-cached MimicDataShaper, and encodeStreamBatch against real Go server!

    @Test
    fun liveGoLookQuicStreamThroughputBenchmark() {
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
            fun beU32(v: Int): ByteArray = byteArrayOf(
                (v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte()
            )
            fun readExact(stream: TsubasaStream, n: Int, timeoutSec: Double): ByteArray {
                val out = ByteArrayOutputStream(n)
                while (out.size() < n) {
                    val c = stream.read(n - out.size(), timeoutSeconds = timeoutSec)
                    if (c.isEmpty()) break
                    out.write(c)
                }
                return out.toByteArray()
            }

            val pskHex = Argon2id.derivePSKHex("yamabiko-test-secret")
            val lookQuicPort = jsonInt("look_quic_port")
            val tcpBulkAddr = jsonStr("tcp_bulk_addr")
            val tcpSinkAddr = jsonStr("tcp_sink_addr")

            val eng = TsubasaEngine(logSink = { println("  [GO-BENCH] $it") })
            try {
                eng.start(
                    TunnelConfig(
                        name = "go-look-quic-bench",
                        server = "127.0.0.1:$lookQuicPort",
                        pskHex = pskHex,
                        transport = "udp",
                        portHop = "",
                        paths = 1,
                        obfsEnabled = false,
                        look = "quic",
                        hello = "browser",
                        fecEnabled = true,
                        reorder = false
                    )
                ) {}
                assertTrue(eng.streamsAvailable, "Go 314.03-yamabiko look_quic_port must negotiate CAP_STREAM")
                assertTrue(eng.cap312Negotiated, "Must negotiate Cap312")
                assertTrue(eng.capBackNegotiated, "Must negotiate CapBack")

                // Warmup 2 MiB download so BBRv3 & JVM JIT reach steady state
                run {
                    val warmTarget = 2 * 1024 * 1024
                    val s = eng.openStream(tcpBulkAddr)
                    s.write(beU32(warmTarget))
                    var got = 0
                    while (got < warmTarget) {
                        val c = s.read(65536, timeoutSeconds = 10.0)
                        if (c.isEmpty()) break
                        got += c.size
                    }
                    assertEquals(warmTarget, got)
                    s.close()
                }

                // 1. Bulk Download: 16 MiB over live Go 314.03-yamabiko `-look quic`
                val downBytes = 16 * 1024 * 1024
                val tDown0 = System.nanoTime()
                run {
                    val s = eng.openStream(tcpBulkAddr)
                    s.write(beU32(downBytes))
                    var total = 0
                    while (total < downBytes) {
                        val c = s.read(65536, timeoutSeconds = 15.0)
                        if (c.isEmpty()) break
                        // Spot-check first & last byte of every read chunk to verify payload integrity
                        val firstWant = ((total * 31 + 17) and 0xFF).toByte()
                        val lastPos = total + c.size - 1
                        val lastWant = ((lastPos * 31 + 17) and 0xFF).toByte()
                        if (c[0] != firstWant || c[c.size - 1] != lastWant) {
                            throw AssertionError("Download integrity mismatch at offset $total")
                        }
                        total += c.size
                    }
                    assertEquals(downBytes, total, "16 MiB download byte count mismatch")
                    val eof = s.read(1024, timeoutSeconds = 5.0)
                    assertEquals(0, eof.size, "Expected EOF after 16 MiB download")
                    s.closeWrite()
                    s.close()
                }
                val downNs = System.nanoTime() - tDown0
                val downMbps = (downBytes.toDouble() * 8.0) / (downNs.toDouble() / 1e3)

                // 2. Bulk Upload: 16 MiB over live Go 314.03-yamabiko `-look quic`
                val upBytes = 16 * 1024 * 1024
                val chunk = ByteArray(65536) { idx -> ((idx * 13 + 7) and 0xFF).toByte() }
                var expectedFnv = 0x811c9dc5L
                run {
                    var rem = upBytes
                    while (rem > 0) {
                        val n = minOf(rem, chunk.size)
                        for (i in 0 until n) {
                            expectedFnv = (expectedFnv xor (chunk[i].toLong() and 0xFFL))
                            expectedFnv = (expectedFnv * 0x01000193L) and 0xFFFF_FFFFL
                        }
                        rem -= n
                    }
                }
                val tUp0 = System.nanoTime()
                run {
                    val s = eng.openStream(tcpSinkAddr)
                    var rem = upBytes
                    while (rem > 0) {
                        val n = minOf(rem, chunk.size)
                        val slice = if (n == chunk.size) chunk else chunk.copyOf(n)
                        s.write(slice)
                        rem -= n
                    }
                    s.closeWrite()
                    val resp = readExact(s, 12, 15.0)
                    assertEquals(12, resp.size)
                    var count = 0L
                    for (i in 0 until 8) count = (count shl 8) or (resp[i].toLong() and 0xFFL)
                    var gotFnv = 0L
                    for (i in 8 until 12) gotFnv = (gotFnv shl 8) or (resp[i].toLong() and 0xFFL)
                    assertEquals(upBytes.toLong(), count, "16 MiB upload byte count mismatch")
                    assertEquals(expectedFnv, gotFnv, "16 MiB upload FNV-1a checksum mismatch")
                    s.close()
                }
                val upNs = System.nanoTime() - tUp0
                val upMbps = (upBytes.toDouble() * 8.0) / (upNs.toDouble() / 1e3)

                println(
                    String.format(
                        "[ANDROID-BENCH] Live Go 314.03-yamabiko -look quic E2E (16 MiB): Download=%.1f Mbps (%.0f ms), Upload=%.1f Mbps (%.0f ms)",
                        downMbps, downNs / 1e6, upMbps, upNs / 1e6
                    )
                )
                assertTrue(downMbps > 10.0, "Expected healthy E2E download throughput, got $downMbps Mbps")
                assertTrue(upMbps > 10.0, "Expected healthy E2E upload throughput, got $upMbps Mbps")
            } finally {
                eng.stop()
            }
        } finally {
            proc.destroyForcibly()
            proc.waitFor(3, TimeUnit.SECONDS)
        }
    }
}
