// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaResponder
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.LinkFields
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.mesh.MeshAddr
import com.theslugger.tsubasa.mesh.MeshAddrPort
import com.theslugger.tsubasa.mesh.MeshCert
import com.theslugger.tsubasa.mesh.MeshID
import com.theslugger.tsubasa.mesh.MeshKey
import com.theslugger.tsubasa.mesh.MeshMap
import com.theslugger.tsubasa.mesh.MeshNode
import com.theslugger.tsubasa.mesh.MeshOwner
import com.theslugger.tsubasa.mesh.MeshPlace
import com.theslugger.tsubasa.mesh.MeshRecord
import com.theslugger.tsubasa.mesh.MeshRights
import com.theslugger.tsubasa.mesh.MeshWhereaboutsCodec
import com.theslugger.tsubasa.mesh.runtime.MeshRuntime
import com.theslugger.tsubasa.routing.PacketDNSInterceptor
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.stream.RecvSet
import com.theslugger.tsubasa.stream.RecvStore
import com.theslugger.tsubasa.stream.StreamByteBuf
import com.theslugger.tsubasa.stream.StreamConfig
import com.theslugger.tsubasa.stream.StreamConn
import com.theslugger.tsubasa.stream.StreamFrameType
import com.theslugger.tsubasa.stream.StreamWireCodec
import com.theslugger.tsubasa.stream.StreamWireConstants
import com.theslugger.tsubasa.transport.ConfigParsers
import com.theslugger.tsubasa.transport.HostResolver
import com.theslugger.tsubasa.transport.Sites
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.tsubasa.transport.TsubasaEngineException
import com.theslugger.tsubasa.transport.TunnelConfig
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.file.Files
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Comprehensive verification suite for Yamabiko v3.5.8 & upstream `tsubasa v313.91` + `v314.03`:
 * 1. Physical-network `HostResolver`, pre-resolved IP prioritization, cached-IP fallback on DNS failure,
 *    `PacketDNSInterceptor` `bypassDomains` deadlock prevention, and live multi-port `serverPorts` failover.
 * 2. Stream security & PRs #90, #91, #92, #97, #98 (`LAST_NUMBER`, `fRepair` off clamp, unsigned `block(pn)`,
 *    `tellDue` order, `setBare` duplicate-copy guard, immediate `sendQ` reset reclamation, `!fec` short fast path).
 * 3. `Sites` `atPort`, `odd` guard band, immediate retry of newly given names, and 12/s `LookFlowRateLimiter`.
 * 4. Mesh security hardening (`Whereabouts` / `places()` filter, `hostsOwn` cloud metadata filter,
 *    `reachedAt()` filtering, remote `manage` membership mutation 403 block, and `"yamabiko 314.03"`).
 */
class TsubasaV31403Test {

    // 1. Domain+Port Resolution, Cached-IP Fallback, PacketDNSInterceptor bypassDomains, Multi-Port Failover

    @Test
    fun hostResolverPreResolvedPriorityPhysicalDnsAndCachedFallback() {
        val cache = ConcurrentHashMap<String, List<InetAddress>>()
        val dnsCalls = AtomicInteger(0)
        val preIp = InetAddress.getByName("198.51.100.10")
        val freshIp = InetAddress.getByName("203.0.113.20")
        val v6Ip = InetAddress.getByName("2001:db8::20")

        // 1. IP literals never touch DNS
        val lit = HostResolver.resolve(
            host = "192.0.2.5",
            dnsResolver = {
                dnsCalls.incrementAndGet()
                emptyList()
            },
            ipCache = cache
        )
        assertEquals(listOf(InetAddress.getByName("192.0.2.5")), lit)
        assertEquals(0, dnsCalls.get(), "IP literal must never invoke dnsResolver")

        // 2. Pre-resolved IPs take priority without invoking live DNS and populate the cache
        val initial = HostResolver.resolve(
            host = "vpn.example.com",
            preResolved = listOf(preIp),
            dnsResolver = {
                dnsCalls.incrementAndGet()
                listOf(freshIp)
            },
            ipCache = cache
        )
        assertEquals(listOf(preIp), initial)
        assertEquals(0, dnsCalls.get(), "Pre-resolved IPs must avoid double-DNS on initial connect")
        assertEquals(listOf(preIp), cache["vpn.example.com"])

        // 3. Subsequent reconnect without preResolved calls injected physical dnsResolver & orders IPv4 before IPv6
        val refreshed = HostResolver.resolve(
            host = "vpn.example.com",
            preResolved = emptyList(),
            dnsResolver = {
                dnsCalls.incrementAndGet()
                listOf(v6Ip, freshIp)
            },
            ipCache = cache
        )
        assertEquals(1, dnsCalls.get())
        assertEquals(listOf(freshIp, v6Ip), refreshed, "IPv4 must be ordered ahead of IPv6")
        assertEquals(listOf(freshIp, v6Ip), cache["vpn.example.com"])

        // 4. DNS failure during failover immediately falls back to last-known-good cached IPs
        val fallback = HostResolver.resolve(
            host = "vpn.example.com",
            preResolved = emptyList(),
            dnsResolver = {
                dnsCalls.incrementAndGet()
                throw RuntimeException("simulated DNS outage")
            },
            ipCache = cache
        )
        assertEquals(2, dnsCalls.get())
        assertEquals(listOf(freshIp, v6Ip), fallback, "Must fall back to cached IP(s) on DNS failure")

        // 5. Unknown host with failing DNS and empty cache still fails cleanly
        assertFailsWith<TsubasaEngineException> {
            HostResolver.resolve(
                host = "never-cached.example.com",
                dnsResolver = { throw RuntimeException("NXDOMAIN") },
                ipCache = cache
            )
        }
    }

    @Test
    fun packetDnsInterceptorBypassDomainsPreventDeadlock() {
        val tunnelOut = CopyOnWriteArrayList<ByteArray>()
        val tunIn = CopyOnWriteArrayList<ByteArray>()
        val physLatch = CountDownLatch(1)
        val failLatch = CountDownLatch(1)

        val resolvedIp = InetAddress.getByName("198.51.100.44")
        val interceptor = PacketDNSInterceptor(
            virtualDNS = "10.9.0.254",
            remoteDNS = "1.1.1.1",
            domesticDNS = listOf("127.0.0.1"), // unreachable so domestic fallback fails fast if reached
            strictPrivacyDNS = true,
            enforceBlockRules = true,
            bypassDomains = setOf("VPN.EXAMPLE.COM", "alt.example.com."),
            physicalAddressResolver = { host ->
                if (host.equals("vpn.example.com", ignoreCase = true)) listOf(resolvedIp) else emptyList()
            },
            sendToTunnel = { tunnelOut.add(it) },
            deliverToTUN = { pkts ->
                tunIn.addAll(pkts)
                if (tunIn.size >= 1) physLatch.countDown()
                if (tunIn.size >= 2) failLatch.countDown()
            }
        )
        try {
            SplitRules.setCustomRules(listOf("domain,vpn.example.com,block", "domain,alt.example.com,proxy"))
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!

            assertTrue(interceptor.isBypassDomain("vpn.example.com"))
            assertTrue(interceptor.isBypassDomain("ALT.EXAMPLE.COM."))
            assertFalse(interceptor.isBypassDomain("other.example.com"))

            // 1. Primary server domain resolves via physicalAddressResolver even with strictPrivacyDNS & block rule!
            val q1 = buildDnsQuery(0x7101, "vpn.example.com", 1)
            assertTrue(interceptor.interceptOutboundSingle(PacketDNSInterceptor.buildIPv4UDP(clientIP, 56001, vdnsIP, 53, q1)))
            assertTrue(physLatch.await(2, TimeUnit.SECONDS), "Bypass domain should resolve synchronously/fast via physical resolver")
            assertEquals(0, tunnelOut.size, "Bypass domain MUST NEVER enter tunnel DNS")

            val reply1 = tunIn[0].copyOfRange(28, tunIn[0].size)
            val (rcode1, ips1) = PacketDNSInterceptor.extractARecords(reply1)
            assertEquals(0, rcode1)
            assertEquals(listOf(SplitRules.parseIPv4HostOrder("198.51.100.44")!!), ips1)

            // 2. Also= bypass domain with failing physical & domestic DNS returns SERVFAIL without EVER deadlocking into tunnel!
            val q2 = buildDnsQuery(0x7102, "alt.example.com", 1)
            assertTrue(interceptor.interceptOutboundSingle(PacketDNSInterceptor.buildIPv4UDP(clientIP, 56002, vdnsIP, 53, q2)))
            assertTrue(failLatch.await(3, TimeUnit.SECONDS), "Failing bypass domain must complete with SERVFAIL")
            assertEquals(0, tunnelOut.size, "Failing bypass domain MUST NEVER fall back to tunnel DNS")
            val reply2 = tunIn[1].copyOfRange(28, tunIn[1].size)
            assertEquals(2, reply2[3].toInt() and 0x0F, "Expected RCODE=2 (SERVFAIL) when physical/domestic DNS fail")
        } finally {
            SplitRules.setCustomRules(emptyList())
            interceptor.stop()
        }
    }

    @Test
    fun tsubasaEngineDomainPreResolvedAndMultiPortFailoverLiveLoopback() {
        val psk = TsubasaCrypto.randomBytes(32)
        val pskHex = psk.joinToString("") { "%02x".format(it) }
        val responder = TsubasaResponder(psk, caps = TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_PQ.inv())

        // Bind a dead/silent UDP port AND a live responding UDP port on loopback
        val deadSock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val liveSock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val stopServer = AtomicBoolean(false)
        val serverThread = Thread({
            val buf = ByteArray(2048)
            val pkt = DatagramPacket(buf, buf.size)
            liveSock.soTimeout = 50
            while (!stopServer.get()) {
                try {
                    pkt.length = buf.size
                    liveSock.receive(pkt)
                    val data = buf.copyOf(pkt.length)
                    if (TsubasaCrypto.isInit(data)) {
                        val acc = responder.acceptPieces(data, pkt.socketAddress.toString())
                        for (resp in acc.responses) {
                            liveSock.send(DatagramPacket(resp, resp.size, pkt.address, pkt.port))
                        }
                    }
                } catch (_: Exception) {}
            }
        }, "test-v31403-multiport-srv").apply {
            isDaemon = true
            start()
        }

        val dnsCalls = AtomicInteger(0)
        val engine = TsubasaEngine(
            dnsResolver = { host ->
                dnsCalls.incrementAndGet()
                if (host == "vpn.example.com") listOf(InetAddress.getByName("127.0.0.1")) else emptyList()
            }
        )
        try {
            val cfg = TunnelConfig(
                name = "DomainMultiPort",
                server = "vpn.example.com:${deadSock.localPort}",
                pskHex = pskHex,
                transport = "udp",
                obfsEnabled = false,
                pqEnabled = false,
                portHop = "",
                paths = 2,
                serverPorts = listOf(deadSock.localPort, liveSock.localPort),
                resolvedServerIps = listOf("127.0.0.1")
            )
            engine.start(cfg) {}
            assertEquals(0, dnsCalls.get(), "Initial connect must use pre-resolved IP without re-querying DNS")
            assertEquals(listOf(InetAddress.getByName("127.0.0.1")), engine.cachedResolvedIps("vpn.example.com"))
            assertTrue(engine.telemetrySnapshot().running, "Engine must connect over live port in serverPorts even when first port is closed/silent")
        } finally {
            engine.stop()
            stopServer.set(true)
            liveSock.close()
            deadSock.close()
            serverThread.join(500)
        }
    }

    // 2. v314.03 Stream Security & PRs #90, #91, #92, #97, #98

    @Test
    fun v31403PacketNumberCapRepairOffClampAndUnsignedRecvStoreBlock() {
        // 1. LAST_NUMBER == 2^62 - 1
        assertEquals((1L shl 62) - 1L, StreamWireConstants.LAST_NUMBER)

        fun buildPingPacket(pn: Long, below: Long = 0L): ByteArray {
            val b = StreamByteBuf(32)
            StreamWireCodec.appendUvarint(b, pn)
            StreamWireCodec.appendUvarint(b, below)
            b.appendByte(StreamFrameType.PING.code.toInt())
            return b.toByteArray()
        }

        // Valid boundary pn == LAST_NUMBER succeeds
        val okLast = StreamWireCodec.parsePacket(buildPingPacket(StreamWireConstants.LAST_NUMBER))
        assertNotNull(okLast)
        assertEquals(StreamWireConstants.LAST_NUMBER, okLast.pn)

        // Rejected: pn == 0, pn == LAST_NUMBER + 1 (2^62), pn == -1L (2^64 - 1)
        assertNull(StreamWireCodec.parsePacket(buildPingPacket(0L)), "pn=0 must be rejected")
        assertNull(StreamWireCodec.parsePacket(buildPingPacket(StreamWireConstants.LAST_NUMBER + 1L)), "pn > LAST_NUMBER must be rejected")
        assertNull(StreamWireCodec.parsePacket(buildPingPacket(-1L)), "pn = UINT64_MAX must be rejected")
        assertFalse(StreamWireCodec.begins(buildPingPacket(StreamWireConstants.LAST_NUMBER + 1L, StreamWireConstants.LAST_NUMBER)))

        // 2. fRepair / fBriefRepair / fWholeRepair with f.off >= pn clamped to 0
        for ((brief, uncut) in listOf(false to false, true to false, false to true)) {
            val b = StreamByteBuf(64)
            StreamWireCodec.appendUvarint(b, 100L) // pn = 100
            StreamWireCodec.appendUvarint(b, 0L)   // below
            StreamWireCodec.appendRepairV312(b, first = 100L, span = 10L, k = 4, brief = brief, uncut = uncut, r = 0, coded = ByteArray(8) { 7 })
            val parsed = assertNotNull(StreamWireCodec.parsePacket(b.toByteArray()))
            assertEquals(1, parsed.frames.size)
            assertEquals(0L, parsed.frames[0].off, "REPAIR with off == pn must be clamped to 0 (brief=$brief, uncut=$uncut)")

            val bGt = StreamByteBuf(64)
            StreamWireCodec.appendUvarint(bGt, 100L)
            StreamWireCodec.appendUvarint(bGt, 0L)
            StreamWireCodec.appendRepairV312(bGt, first = 500L, span = 10L, k = 4, brief = brief, uncut = uncut, r = 0, coded = ByteArray(8) { 7 })
            val parsedGt = assertNotNull(StreamWireCodec.parsePacket(bGt.toByteArray()))
            assertEquals(0L, parsedGt.frames[0].off, "REPAIR with off > pn must be clamped to 0")
        }

        // 3. RecvStore.block(pn) uses 64-bit unsigned Long (never wraps negative via Int truncation!)
        val store = RecvStore()
        store.advance(1L)
        val hugePn = (1L shl 38) + 64L // block diff = 2^32 + 1 (would truncate to 1 if cast to Int prematurely!)
        assertEquals((hugePn ushr 6) - (1L ushr 6), store.block(hugePn))
        assertTrue(store.block(hugePn) > Int.MAX_VALUE.toLong())
        assertFalse(store.got(hugePn), "Huge PN beyond tracked blocks must never alias block 1 via Int wrap")
        assertNull(store.slot(hugePn), "Huge PN slot lookup must return null without Int wrap")
        assertFalse(store.put(hugePn, ByteArray(4), 0L, 0), "Huge PN past maxSpan must be rejected cleanly")
        store.advance(hugePn) // Must advance cleanly without negative Int drop count!
        assertEquals(hugePn, store.base)
    }

    @Test
    fun v31403StreamPr90TellDuePr91SetBareDuplicateCopyGuardAndPr97ResetSendQClear() {
        val conn = StreamConn(
            StreamConfig(
                send = { true },
                maxPacket = { 1200 },
                initialRTTSeconds = 0.02,
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0
            )
        )
        try {
            // PR #90: tellDueLocked() returns true immediately when kept >= said + step
            val s0 = conn.open("pr90.example:443")
            s0.withLock {
                said = 0L
                step = 1024L
                consumed = 1024L
                recvNext = 1024L
                recvHigh = 1024L
                recvMax = 100L shl 20 // huge recvMax so only kept >= said + step triggers
                assertTrue(tellDueLocked(), "PR #90: tellDue must return true when kept >= said + step")
            }

            // PR #97: local resetStream() clears sendQ immediately for instant heap reclamation
            val sLocal = conn.open("pr97-local.example:443")
            val payload = ByteArray(128 * 1024) { 0x3A }
            assertEquals(payload.size, sLocal.writeNonBlocking(payload))
            assertEquals(payload.size, sLocal.withLock { sendQLenLocked() })
            sLocal.reset(code = 1)
            conn.runOnLoopForTest {
                conn.queueWindowUpdates(System.nanoTime())
            }
            assertEquals(0, sLocal.withLock { sendQLenLocked() }, "PR #97: local resetStream must clear sendQ immediately")

            // PR #97: incoming RESET frame clears sendQ immediately
            val sRemote = conn.open("pr97-remote.example:443")
            assertEquals(payload.size, sRemote.writeNonBlocking(payload))
            assertEquals(payload.size, sRemote.withLock { sendQLenLocked() })
            val rstBuf = StreamByteBuf(32)
            StreamWireCodec.appendUvarint(rstBuf, 1L)
            StreamWireCodec.appendUvarint(rstBuf, 0L)
            StreamWireCodec.appendReset(rstBuf, sRemote.id, code = 7)
            conn.runOnLoopForTest {
                conn.onPacket(rstBuf.toByteArray(), System.nanoTime())
            }
            assertEquals(0, sRemote.withLock { sendQLenLocked() }, "PR #97: inbound RESET must clear sendQ immediately")

            // PR #91 & #92: setBare must NOT free stripe when a packet in (set.last, set.end) is a duplicate copy of set.first!
            conn.runOnLoopForTest {
                val store = conn.store
                store.advance(100L)
                // Stripe starting at first=100: packet 100 (idx 0) arrived, packet 101 is a duplicate COPY of stripe 100
                // (e.g. from second path, so sl.first == 100), and next stripe begins at end=102.
                val pktBytes = ByteArray(200) { 0x11 }
                assertTrue(store.put(100L, pktBytes.copyOf(), first = 100L, index = 0))
                assertTrue(store.put(101L, pktBytes.copyOf(), first = 100L, index = 1))

                val set = RecvSet(first = 100L).apply {
                    got = 1
                    next = 1
                    last = 100L
                    end = 102L
                }
                conn.setBare(set)
                assertFalse(set.bare, "PR #91: duplicate copy of same stripe in (last, end) must NOT mark stripe bare!")
                assertNotNull(store.slot(100L)?.bytes, "PR #91: stripe packet bytes must remain retained for FEC rebuild")

                // Contrast: stripe starting at first=200 where 201 belongs to a DIFFERENT stripe (201) -> setBare frees 200!
                assertTrue(store.put(200L, pktBytes.copyOf(), first = 200L, index = 0))
                assertTrue(store.put(201L, pktBytes.copyOf(), first = 201L, index = 0))
                val cleanSet = RecvSet(first = 200L).apply {
                    got = 1
                    next = 1
                    last = 200L
                    end = 202L
                }
                conn.setBare(cleanSet)
                assertTrue(cleanSet.bare, "Complete stripe followed only by other stripe's packets must become bare")
                assertEquals(200L, cleanSet.last, "PR #92: last preserved on RecvSet")
                assertEquals(202L, cleanSet.end, "PR #92: end preserved on RecvSet")
                assertNull(store.slot(200L)?.bytes, "Bare stripe must free its retained bytes")
            }
        } finally {
            conn.close()
        }
    }

    @Test
    fun v31403Pr98ShortFrameNoFecFastPathRoundTripWithAndWithoutFields() {
        val psk = TsubasaCrypto.randomBytes(32)
        val caps = (TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_PQ.inv())
        val init = TsubasaInitiator(psk, caps = caps)
        val acc = TsubasaResponder(psk, caps = caps).accept(init.makeHello())
        val cli = TsubasaLink(init.finish(acc.response))
        val srv = TsubasaLink(acc.session)
        assertTrue(cli.hasCapability(TsubasaCrypto.CAP_312), "Cap312 short frames must be active")

        // 1. Plain non-FEC short DATA packet without trailing fields
        val msg1 = ByteArray(512) { (it * 31 + 7).toByte() }
        val wires1 = cli.encode(msg1)
        assertEquals(1, wires1.size)
        val ev1 = srv.decode(wires1[0]).filterIsInstance<LinkEvent.Data>().single()
        assertContentEquals(msg1, ev1.payload)

        // 2. Non-FEC short DATA packet WITH piggybacked trailing TLV fields (FieldEvery)
        cli.wantReports(20_000_000L)
        val msg2 = ByteArray(700) { (it * 13 + 3).toByte() }
        val wires2 = cli.encode(msg2)
        assertEquals(1, wires2.size)
        val ev2 = srv.decode(wires2[0]).filterIsInstance<LinkEvent.Data>().single()
        assertContentEquals(msg2, ev2.payload)
    }

    // 3. SiteChooser (`Sites`) atPort + odd Guard Band + Newly Given Retry + Look Storm Limiter

    @Test
    fun v31403SitesAtPortOddGuardBandGivenRetryAndStormLimiter() {
        var nowMs = 10_000_000_000L
        val sites = Sites(clockMs = { nowMs })
        val psk = ByteArray(32) { (it + 1).toByte() }
        val server = "198.51.100.4:443"

        assertEquals("www.dell.com:443", Sites.atPort("www.dell.com", 443))

        // Establish a cut rule: 2 cuts around 20 packets -> usual = 20, rule = true, 2*spends(20) = 16
        sites.cut("quic", "bad1.example", 443, 20, nowMs - 500, nowMs)
        nowMs += 1000
        sites.cut("quic", "bad2.example", 443, 22, nowMs - 500, nowMs)
        val (usual, rule) = sites.farCount("quic")
        assertTrue(rule)
        assertEquals(20, usual)
        assertEquals(16, 2 * LinkFields.spends(usual))
        assertTrue(sites.isSiteOff("quic", "bad1.example", 443))
        assertFalse(sites.isSiteOff("quic", "bad1.example", 8443), "atPort must isolate port 8443 from port 443")

        // Mark good.example working on port 443 (and verify isolated from port 8443)
        assertTrue(sites.goesOn("quic", "good.example", 443))
        assertTrue(sites.isSiteOn("quic", "good.example", 443))
        assertFalse(sites.isSiteOn("quic", "good.example", 8443))

        // Guard band EARLY cut (n=5 < 16) on a fresh site: 1st cut records `odd` and does NOT mark `off`!
        nowMs += 1000
        sites.cut("quic", "early.example", 443, 5, nowMs - 200, nowMs)
        assertTrue(sites.isSiteOdd("quic", "early.example", 443), "Single early cut must set odd guard-band state")
        assertFalse(sites.isSiteOff("quic", "early.example", 443), "Single early cut MUST NOT blacklist site for 24h")

        // 2nd early cut 3 seconds later -> short backoff of 3s (NOT 24h!)
        nowMs += 3_000
        sites.cut("quic", "early.example", 443, 4, nowMs - 200, nowMs)
        assertTrue(sites.isSiteOff("quic", "early.example", 443), "Second early cut sets short cooldown")
        nowMs += 2_000 // still inside 3s cooldown
        assertTrue(sites.isSiteOff("quic", "early.example", 443))
        nowMs += 2_000 // past 3s cooldown -> eligible again immediately (never 24h!)
        assertFalse(sites.isSiteOff("quic", "early.example", 443), "Repeated early cut must expire in fell-since, never 24h")

        // Single cut on an `on` site (good.example:443) records `odd` without blacklisting for 24h
        nowMs += 1_000
        sites.cut("quic", "good.example", 443, 20, nowMs - 200, nowMs)
        assertTrue(sites.isSiteOdd("quic", "good.example", 443))
        assertFalse(sites.isSiteOff("quic", "good.example", 443), "First cut of an `on` site must give it another chance")

        // Guard band PAST cut (n=50 >= 2*usual=40) neither blacklists nor pollutes cuts
        nowMs += 1_000
        sites.cut("quic", "past.example", 443, 50, nowMs - 200, nowMs)
        assertFalse(sites.isSiteOff("quic", "past.example", 443), "Past cut >= 2*usual must not blacklist site")

        // Newly given name is tried IMMEDIATELY (hopes=true) even when rule=true and old names are cut!
        val knows = sites.knows("quic", "brandnew.example", psk, server, 443)
        assertTrue(knows.rule)
        assertTrue(knows.hopes)
        assertTrue(knows.fresh.contains("brandnew.example"))
        val orderedForPort = sites.namesForPort("quic", "brandnew.example", psk, server, 443)
        assertTrue(orderedForPort.contains("brandnew.example"))
        // If no `on` site exists on port 8443, newly given name is literally FIRST!
        val orderedPort8443 = sites.namesForPort("quic", "brandnew.example", psk, server, 8443)
        assertEquals("brandnew.example", orderedPort8443.first())

        // Look storm limiter (~12 flows/sec cap)
        var nanoClock = 1_000_000_000L
        val limiter = Sites.LookFlowRateLimiter(maxPerSec = 12, clockNanos = { nanoClock })
        repeat(12) { idx ->
            assertTrue(limiter.tryAcquire(), "Opening #$idx within 12/sec budget must succeed")
            nanoClock += 1_000_000L // 1ms spacing (LAN server)
        }
        assertFalse(limiter.tryAcquire(), "13th opening within 1s must be rate-limited to prevent socket storm")
        assertTrue(limiter.waitNanos() > 900_000_000L)
        nanoClock += 1_000_000_000L
        assertTrue(limiter.tryAcquire(), "After 1s window slides, limiter must permit new flow opening")
    }

    // 4. Mesh Security Hardening (Whereabouts filter, hostsOwn metadata filter, remote manage 403)

    @Test
    fun v31403MeshWhereaboutsFilterHostsOwnReachedAtAndRemoteManage403() {
        val nowMs = 1_750_000_000_000L
        val owner = MeshOwner.generate()
        val kA = MeshKey.generate()
        val kB = MeshKey.generate()

        // 1. WireReader.places() filters out port 0, unspecified, multicast, and link-local in Whereabouts & Record
        val validGlobal = MeshPlace(MeshAddrPort.parse("198.51.100.10:15300")!!)
        val validLoopback = MeshPlace(MeshAddrPort.parse("127.0.0.1:15300")!!)
        val badPortZero = MeshPlace(MeshAddrPort.parse("198.51.100.11:0")!!)
        val badUnspec = MeshPlace(MeshAddrPort.parse("0.0.0.0:15300")!!)
        val badMulticast = MeshPlace(MeshAddrPort.parse("224.0.0.1:15300")!!)
        val badLinkLocal = MeshPlace(MeshAddrPort.parse("169.254.169.254:80")!!)
        val badLinkLocalV6 = MeshPlace(MeshAddrPort.parse("[fe80::1]:15300")!!)

        val rawRec = MeshRecord(
            node = kA.id(),
            version = 1L,
            at = listOf(validGlobal, validLoopback, badPortZero, badUnspec, badMulticast, badLinkLocal, badLinkLocalV6),
            runs = "yamabiko 314.03"
        ).sign(owner.net(), kA)
        val parsedRec = MeshRecord.parse(rawRec)
        assertEquals(listOf(validGlobal, validLoopback), parsedRec.at, "places() must keep only port!=0 && (globalUnicast||loopback)")
        assertEquals("yamabiko 314.03", parsedRec.runs)

        // Same filter through WhereaboutsCodec.leave/found
        val dirA = Files.createTempDirectory("mesh-v31403-a").toFile()
        val rt = MeshRuntime(dirA)
        try {
            rt.createNetwork("alpha", nowMs)
            val inst = assertNotNull(rt.ownerInstanceForTest())
            inst.map.change(MeshCert(key = kB.public, name = "beta", can = MeshRights.OWN), nowMs = nowMs)
            val (_, sealedWord) = assertNotNull(
                MeshWhereaboutsCodec.leave(inst.map, kB.id(), listOf(validGlobal, badPortZero, badLinkLocal, badMulticast), nowMs)
            )
            // Decrypt from B's perspective using peer B's MeshMap (sender `of` = inst.map.self)
            val mapB = MeshMap.create(inst.map.net, kB, *inst.map.allMessages().toTypedArray())
            val found = assertNotNull(MeshWhereaboutsCodec.found(mapB, inst.map.self, sealedWord, nowMs))
            assertEquals(listOf(validGlobal), found.at, "WhereaboutsCodec.found must filter invalid places")

            // 2. Cloud metadata (`hostsOwn`) + private/CGNAT/loopback/link-local rejected by isPublicOpen & reachedAt()
            val forbiddenIps = listOf(
                // All 11 cloud metadata hostsOwn IPs
                "169.254.169.254", "169.254.170.2", "169.254.170.23", "169.254.0.23",
                "100.100.100.200", "168.63.129.16", "192.0.0.192",
                "fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254", "fd00:a9fe:a9fe::1",
                // Private, CGNAT, link-local, loopback
                "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "::1", "fe80::1", "fc00::1"
            )
            for (ipStr in forbiddenIps) {
                val a = assertNotNull(MeshAddr.parse(ipStr), "Failed to parse $ipStr")
                assertFalse(a.isPublicOpen, "Address $ipStr MUST NOT be isPublicOpen")
            }
            for (metaStr in listOf(
                "169.254.169.254", "169.254.170.2", "169.254.170.23", "169.254.0.23",
                "100.100.100.200", "168.63.129.16", "192.0.0.192",
                "fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254", "fd00:a9fe:a9fe::1"
            )) {
                assertTrue(MeshAddr.parse(metaStr)!!.isHostsOwn, "Expected isHostsOwn=true for $metaStr")
            }
            assertTrue(MeshAddr.parse("198.51.100.10")!!.isPublicOpen)
            assertFalse(MeshAddr.parse("198.51.100.10")!!.isHostsOwn)

            val ownerStatic = MeshAddrPort.parse("192.168.50.5:15300")!! // owner-signed cert.at stays allowed
            val pubSelf = MeshAddrPort.parse("198.51.100.55:15300")!!
            val fakeNode = MeshNode(
                id = kB.id(),
                cert = MeshCert(key = kB.public, name = "beta", at = listOf(ownerStatic)),
                said = MeshRecord(
                    node = kB.id(),
                    at = listOf(
                        MeshPlace(MeshAddrPort.parse("169.254.169.254:80")!!),
                        MeshPlace(MeshAddrPort.parse("100.100.100.200:80")!!),
                        MeshPlace(MeshAddrPort.parse("168.63.129.16:80")!!),
                        MeshPlace(MeshAddrPort.parse("192.0.0.192:80")!!),
                        MeshPlace(MeshAddrPort.parse("[fd00:ec2::254]:80")!!),
                        MeshPlace(MeshAddrPort.parse("10.0.0.5:15300")!!),
                        MeshPlace(MeshAddrPort.parse("100.64.1.5:15300")!!),
                        MeshPlace(MeshAddrPort.parse("127.0.0.1:15300")!!),
                        MeshPlace(pubSelf)
                    )
                )
            )
            assertEquals(listOf(ownerStatic, pubSelf), inst.reachedAt(fakeNode), "reachedAt must reject self-reported private/CGNAT/loopback/metadata IPs")

            // 3. Remote `manage` peer blocked from mutating membership via /v1/ask, POST /v1/map, or POST /v1/run mesh invite (403)
            val askResp = inst.handleRemoteKeeperHttp(true, "POST /v1/ask HTTP/1.1\r\nHost: localhost\r\n\r\n{}".toByteArray())
            assertTrue(askResp.startsWith("HTTP/1.1 403 Forbidden"), "Remote /v1/ask must return 403: $askResp")

            val mapPostResp = inst.handleRemoteKeeperHttp(true, "POST /v1/map HTTP/1.1\r\nHost: localhost\r\n\r\n{\"Do\":\"invite\"}".toByteArray())
            assertTrue(mapPostResp.startsWith("HTTP/1.1 403 Forbidden"), "Remote POST /v1/map must return 403: $mapPostResp")

            val runInviteResp = inst.handleRemoteKeeperHttp(true, "POST /v1/run HTTP/1.1\r\nHost: localhost\r\n\r\n{\"args\":[\"mesh\",\"invite\"]}".toByteArray())
            assertTrue(runInviteResp.startsWith("HTTP/1.1 403 Forbidden"), "Remote POST /v1/run mesh invite must return 403: $runInviteResp")

            val runShowResp = inst.handleRemoteKeeperHttp(true, "POST /v1/run HTTP/1.1\r\nHost: localhost\r\n\r\n{\"args\":[\"mesh\",\"show\"]}".toByteArray())
            assertTrue(runShowResp.startsWith("HTTP/1.1 200 OK"), "Remote POST /v1/run mesh show remains allowed")

            val aboutResp = inst.handleRemoteKeeperHttp(true, "GET /v1/about HTTP/1.1\r\nHost: localhost\r\n\r\n".toByteArray())
            assertTrue(aboutResp.startsWith("HTTP/1.1 200 OK"))
            assertTrue(aboutResp.contains("\"version\":\"314.03\""), "About version must be 314.03: $aboutResp")

            val deniedResp = inst.handleRemoteKeeperHttp(false, "GET /v1/about HTTP/1.1\r\nHost: localhost\r\n\r\n".toByteArray())
            assertTrue(deniedResp.startsWith("HTTP/1.1 403 Forbidden"))

            // 4. ConfigParsers.parseServerPorts validation
            assertEquals(listOf(443, 8443), ConfigParsers.parseServerPorts("443, 8443"))
            assertEquals(emptyList(), ConfigParsers.parseServerPorts(""))
            assertFailsWith<IllegalArgumentException> { ConfigParsers.parseServerPorts("0") }
            assertFailsWith<IllegalArgumentException> { ConfigParsers.parseServerPorts("65536") }
            assertFailsWith<IllegalArgumentException> { ConfigParsers.parseServerPorts("443,443") }
            assertFailsWith<IllegalArgumentException> { ConfigParsers.parseServerPorts("1,2,3,4,5,6,7,8,9") }
        } finally {
            rt.stop()
            dirA.deleteRecursively()
        }
    }

    private fun buildDnsQuery(txId: Int, domain: String, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01); out.write(0x00)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.UTF_8)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qtype ushr 8) and 0xFF); out.write(qtype and 0xFF)
        out.write(0x00); out.write(0x01)
        return out.toByteArray()
    }
}
