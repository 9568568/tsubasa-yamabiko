package com.theslugger.yamabiko

import com.theslugger.tsubasa.crypto.HybridInitiator
import com.theslugger.tsubasa.crypto.PathJoin
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaResponder
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.stream.StreamBBR
import com.theslugger.tsubasa.stream.StreamConfig
import com.theslugger.tsubasa.stream.StreamConn
import com.theslugger.tsubasa.transport.ServerEndpoint
import com.theslugger.tsubasa.transport.Sites
import com.theslugger.yamabiko.model.NodeConfig
import org.junit.jupiter.api.Test
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * Full verification suite in `android/app/src/test/` covering:
 * 1. Upstream `tsubasa v313.33` protocol parity (`CAP_ELSEWHERE`, `FIELD_SPARE`, 16-site Go HMAC ordering,
 *    Link ACK pacing 3200B/250ms, BBR `unheard`/`back` separation).
 * 2. Official upstream `AFK-in-RL/tsubasa` & `AFK-in-RL/yamabiko` `tsubasa://` URI & subscription batch import.
 */
class V31333ParityAndImportTest {

    // --- Part 1: Protocol v313.33 Parity Checks (exercised by :app:testDebugUnitTest) ---

    @Test
    fun v31333CapElsewhereFieldSpareAndSitePoolGoParity() {
        assertEquals(0x0040_0000L, TsubasaCrypto.CAP_ELSEWHERE)
        assertTrue((TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_ELSEWHERE) != 0L)

        // Hybrid handshake FIELD_SPARE parsing
        val psk = ByteArray(32) { it.toByte() }
        val spare = intArrayOf(18443, 24443, 34443)
        val hi = HybridInitiator(psk, caps = TsubasaCrypto.CAPABILITIES)
        val resp = TsubasaResponder(psk).apply { sparePortsProvider = { spare } }
        val acc = resp.acceptHybrid(hi.init(176), 200)
        val sess = hi.finish(acc.reply)
        assertContentEquals(spare, sess.sparePorts)
        assertTrue(sess.hasCapability(TsubasaCrypto.CAP_ELSEWHERE))
        hi.destroy()

        // Older client without CAP_ELSEWHERE receives no spare ports
        val hiOld = HybridInitiator(psk, caps = TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_ELSEWHERE.inv())
        val accOld = resp.acceptHybrid(hiOld.init(176), 200)
        val sessOld = hiOld.finish(accOld.reply)
        assertEquals(0, sessOld.sparePorts.size)
        hiOld.destroy()

        // Further path join receives no spare ports
        val hiPath = HybridInitiator(psk, caps = TsubasaCrypto.CAPABILITIES, pathJoin = PathJoin(1234L, 1))
        val accPath = resp.acceptHybrid(hiPath.init(176), 200)
        val sessPath = hiPath.finish(accPath.reply)
        assertEquals(0, sessPath.sparePorts.size)
        hiPath.destroy()

        // Exact 29-site Akamai HTTP/3 HMAC-SHA256 ordering matching Go v313.70 `relay/sites.go`
        assertEquals(29, Sites.SITE_NAMES.size)
        assertEquals(
            listOf(
                "www.bottegaveneta.com", "www.trivago.com", "www.keurigdrpepper.com", "www.siriusxm.com",
                "www.intervalworld.com", "www.hitachi-hightech.com", "www.statsperform.com", "www.choicehotels.com",
                "www.hansgrohe.com", "www.trivago.jp", "www.concur.com", "www.beneteau.com",
                "www.fullertonhotels.com", "www.trivago.hk", "www.balenciaga.com", "www.scalemates.com",
                "www.moet.com", "www.parkhotelgroup.com", "www.dell.com", "www.loewe.com",
                "www.repsol.com", "www.maersk.com", "www.lacoste.com", "www.etam.com",
                "www.sephora.fr", "www.swarovski.com", "www.frenchbee.com", "www.weatherford.com",
                "www.maxongroup.com"
            ),
            Sites.orderedNames("", psk, "198.51.100.4:443")
        )

        // 24h cut-off and siteTries=3 rotation
        var clock = 1_000_000_000L
        val sites = Sites(clockMs = { clock })
        assertEquals(listOf("custom.example"), sites.names("custom.example", psk, "198.51.100.4:443", unanswered = 2))
        assertEquals(30, sites.names("custom.example", psk, "198.51.100.4:443", unanswered = 3).size)
        sites.refuse("www.bottegaveneta.com")
        assertEquals("www.trivago.com", sites.names("", psk, "198.51.100.4:443").first())
        clock += Sites.SITE_CUT_FOR_MS + 1L
        assertEquals("www.bottegaveneta.com", sites.names("", psk, "198.51.100.4:443").first())
    }

    @Test
    fun v31333LinkAckPacingAndBbrUnheardSeparation() {
        // Link ACK pacing (PROTOCOL.md §5.3): <250ms & <3200B defers; >=3200B or >=250ms sends
        assertFalse(TsubasaLink.worthTelling(25_000_000L, 20_000_000L, 3199L))
        assertTrue(TsubasaLink.worthTelling(20_000_000L, 20_000_000L, 3200L))
        assertTrue(TsubasaLink.worthTelling(250_000_000L, 20_000_000L, 64L))

        // Live Link packet pacing check
        val psk = TsubasaCrypto.randomBytes(32)
        val caps = TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_PQ.inv()
        val init = TsubasaInitiator(psk, caps = caps)
        val acc = TsubasaResponder(psk, caps = caps).accept(init.makeHello())
        val a = TsubasaLink(init.finish(acc.response))
        val b = TsubasaLink(acc.session)
        a.wantReports(20_000_000L)
        for (w in a.tell()) b.decode(w)
        b.decode(a.encode(ByteArray(100) { 1 }).single())
        val firstReports = b.tell()
        assertTrue(firstReports.isNotEmpty())
        // Deliver b's report+FieldAck back to a so a stops retransmitting FieldEvery
        for (w in firstReports) a.decode(w)
        assertFalse(b.isDue)
        assertEquals(0, b.owedBytes())

        Thread.sleep(25)
        b.decode(a.encode(ByteArray(100) { 2 }).single())
        assertFalse(b.isDue, "Report must be deferred when <3200 wire bytes arrived in <250ms")
        assertEquals(0, b.owedBytes(), "Owed report bytes must be 0 while <3200 wire bytes arrived in <250ms")
        repeat(3) { b.decode(a.encode(ByteArray(1200) { 3 }).single()) }
        assertTrue(b.isDue, "Report must trigger once >=3200 wire bytes arrive")
        assertTrue(b.owedBytes() > 0, "Owed report bytes must be >0 once >=3200 wire bytes arrive")

        // BBR unheard / back separation
        val now = 1_000_000_000L
        val bbr = StreamBBR(1200, now)
        bbr.onAck(now + 20_000_000L, 50_000L, StreamBBR.RateSample(rate = 5_000_000.0, priorDelivered = 0L, rttNanos = 20_000_000L, outNanos = 20_000_000L), 100_000)
        bbr.onAck(now + 100_000_000L, 100_000L, StreamBBR.RateSample(rate = 5_000_000.0, priorDelivered = 50_000L, rttNanos = 60_000_000L, outNanos = 20_000_000L), 100_000)
        bbr.onAck(now + 180_000_000L, 150_000L, StreamBBR.RateSample(rate = 5_000_000.0, priorDelivered = 100_000L, rttNanos = 60_000_000L, outNanos = 20_000_000L), 100_000)
        assertEquals(20_000_000L, bbr.minRTTNanos)
        assertEquals(200_000, bbr.unheard()) // 5 MB/s * 40 ms
        assertEquals(bbr.outCwnd() + 200_000, bbr.cwnd())
    }

    @Test
    fun v31333StreamSinglePassReapAndFifoForgottenChurn() {
        // End-to-end loopback test exercising StreamConn single-pass window+reap (PR #60)
        // and FIFO forgotten-stream queue (PR #61) under >1024 closed streams.
        lateinit var clientConn: StreamConn
        lateinit var serverConn: StreamConn
        val acceptedCount = AtomicInteger(0)
        val totalStreams = 1050
        val doneLatch = CountDownLatch(totalStreams)

        serverConn = StreamConn(
            StreamConfig(
                send = { pkt ->
                    clientConn.receive(pkt)
                    true
                },
                maxPacket = { 1200 },
                initialRTTSeconds = 0.01,
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0,
                onAccept = { s ->
                    acceptedCount.incrementAndGet()
                    s.close()
                    doneLatch.countDown()
                }
            )
        )
        clientConn = StreamConn(
            StreamConfig(
                send = { pkt ->
                    serverConn.receive(pkt)
                    true
                },
                maxPacket = { 1200 },
                initialRTTSeconds = 0.01,
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0,
                client = true
            )
        )
        try {
            repeat(totalStreams) { idx ->
                val s = clientConn.open("s$idx.test:443")
                s.close()
            }
            assertTrue(doneLatch.await(10, TimeUnit.SECONDS), "All $totalStreams churned streams should be accepted and closed cleanly")
            assertEquals(totalStreams, acceptedCount.get())
            // Wait briefly for final FIN/RST reaping and verify open streams drop cleanly back to 0
            val deadline = System.currentTimeMillis() + 3_000L
            while (System.currentTimeMillis() < deadline &&
                (clientConn.stats.streams > 0 || serverConn.stats.streams > 0)
            ) {
                Thread.sleep(20)
            }
            assertEquals(0, clientConn.stats.streams, "Client must reap all closed streams in single pass")
            assertEquals(0, serverConn.stats.streams, "Server must reap all closed streams in single pass")
        } finally {
            clientConn.close()
            serverConn.close()
        }
    }

    // --- Part 2: Official Upstream tsubasa:// & Subscription Batch Import ---

    @Test
    fun officialUpstreamNoSniLookNoHopNoObfsAndShareUriCleanliness() {
        // 1. look=quic without sni= -> activates 16-site auto-pool, no hop injected, obfs off
        val q = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:443?look=quic&hello=browser#Tokyo")
        assertEquals("Tokyo", q.name)
        assertEquals("quic", q.look)
        assertEquals("", q.lookName)
        assertEquals("", q.tcpSNI)
        assertEquals("browser", q.hello)
        assertFalse(q.obfsEnabled)
        assertEquals("", q.obfsPrefix)
        assertEquals("", q.portHop)
        val qUri = q.shareURI
        assertTrue(qUri.contains("look=quic"))
        assertTrue(qUri.contains("hello=browser"))
        assertFalse(qUri.contains("sni="), "Auto-pool look=quic shareURI must omit sni=: $qUri")
        assertFalse(qUri.contains("obfs="), "look=quic shareURI must omit obfs=: $qUri")
        assertFalse(qUri.contains("hop="), "Empty portHop shareURI must omit hop=: $qUri")

        // 2. look=tls + transport=faketcp without sni= -> non-root Android falls back cleanly to tcp + look=tls auto-pool
        val ft = NodeConfig.parseImport("tsubasa://pw@198.51.100.5:443?transport=faketcp&look=tls#FakeTLS")
        assertEquals("faketcp", ft.transport)
        assertEquals("tls", ft.look)
        assertEquals("", ft.lookName)
        assertEquals("", ft.tcpSNI)
        assertEquals("", ft.portHop)
        assertTrue(ft.usesFakeTCPFallbackOnAndroid)
        val ftTun = ft.toTunnelConfig("00".repeat(32), "10.9.0.42/24")
        assertEquals("tcp", ftTun.transport)
        assertEquals("tls", ftTun.look)
        assertEquals("", ftTun.lookName)
        assertEquals("", ftTun.tcpSNI)
        assertFalse(ft.shareURI.contains("sni="))

        // 3. look=quic + obfs=none (explicitly allowed by official subscribe_test.go)
        val qNone = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:443?look=quic&sni=www.example.org&obfs=none")
        assertEquals("quic", qNone.look)
        assertEquals("www.example.org", qNone.lookName)
        assertFalse(qNone.obfsEnabled)
        assertEquals("", qNone.obfsPrefix)

        // 4. Plain tsubasa:// URI with no obfs=, no look=, no hop= -> obfsEnabled=false, portHop=""
        val plain = NodeConfig.parseImport("tsubasa://pw@198.51.100.6:15300#Plain")
        assertFalse(plain.obfsEnabled, "Omitted obfs= must set obfsEnabled=false (subscribe.go parity)")
        assertEquals("", plain.obfsPrefix)
        assertEquals("", plain.portHop, "Omitted hop= must NEVER inject 15000-15999")
        assertEquals("tsubasa://pw@198.51.100.6:15300#Plain", plain.shareURI)

        // 5. Explicit obfs=tls / quic / dtls / none / plain / off all preserved intact
        for (mode in listOf("tls", "quic", "dtls", "none", "plain")) {
            val n = NodeConfig.parseImport("tsubasa://pw@198.51.100.6:15300?obfs=$mode")
            assertTrue(n.obfsEnabled, "obfs=$mode must enable obfs")
            assertEquals(mode, n.obfsPrefix)
            assertEquals("", n.portHop, "Omitted hop= with obfs=$mode must still leave portHop empty")
        }
        val off = NodeConfig.parseImport("tsubasa://pw@198.51.100.6:15300?obfs=off")
        assertFalse(off.obfsEnabled)
        assertEquals("", off.obfsPrefix)
    }

    @Test
    fun officialUpstreamPeersPrefixDualStackIpBareIpv6AlsoAndViaRejection() {
        // 1. Upstream `tsubasa-tun -link -peers` prefix (`<peerName>  tsubasa://...`)
        val peerNoFrag = NodeConfig.parseImport("alice  tsubasa://pw@198.51.100.4:443?look=quic&ip=10.9.0.2/24")
        assertEquals("alice", peerNoFrag.name, "Peer prefix must be fallback name when #fragment is empty")
        assertEquals("198.51.100.4:443", peerNoFrag.server)
        assertEquals("10.9.0.2/24", peerNoFrag.tunAddr)

        val peerWithFrag = NodeConfig.parseImport("bob\ttsubasa://pw@198.51.100.4:443?look=quic#Tokyo-Edge")
        assertEquals("Tokyo-Edge", peerWithFrag.name, "#fragment takes precedence over peer prefix")

        val peerCustom = NodeConfig.parseImport("alice  tsubasa://pw@198.51.100.4:443?look=quic", customName = "MyNode")
        assertEquals("MyNode", peerCustom.name, "Explicit customName takes highest precedence")

        // 2. Dual-stack comma-separated ip=
        val dual1 = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:443?look=quic&ip=10.9.0.2/24,fd09::2/64")
        assertEquals("10.9.0.2/24", dual1.tunAddr, "Dual-stack ip= must extract IPv4 CIDR cleanly")

        val dualRev = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:443?look=quic&ip=fd09::2/64,10.9.0.9/24")
        assertEquals("10.9.0.9/24", dualRev.tunAddr, "Reversed dual-stack ip= must still extract IPv4 CIDR")

        val dualMasked = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:443?look=quic&ip=10.9.0.0/24,fd09::/64")
        assertTrue(dualMasked.tunAddr.startsWith("10.9.0.") && dualMasked.tunAddr.endsWith("/24"))
        assertNotEquals("10.9.0.0/24", dualMasked.tunAddr)

        val v6OnlyIp = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:443?look=quic&ip=fd09::2/64")
        assertEquals("", v6OnlyIp.tunAddr, "IPv6-only ip= must not corrupt IPv4 tunAddr")

        // 3. Bare IPv6 in also= (matching official subscribe_test.go)
        val alsoNode = NodeConfig.parseImport(
            "tsubasa://pw@192.0.2.7:15300?obfs=tls&also=2001:db8::7,198.51.100.4:15320,[2001:db8::9]:443#TwoWays"
        )
        assertEquals(
            listOf("2001:db8::7", "198.51.100.4:15320", "[2001:db8::9]:443"),
            alsoNode.also
        )
        // Verify each also= entry resolves cleanly via ServerEndpoint.parseWithDefaultPort
        assertEquals(ServerEndpoint("2001:db8::7", 15300), ServerEndpoint.parseWithDefaultPort(alsoNode.also[0], 15300))
        assertEquals(ServerEndpoint("198.51.100.4", 15320), ServerEndpoint.parseWithDefaultPort(alsoNode.also[1], 15300))
        assertEquals(ServerEndpoint("2001:db8::9", 443), ServerEndpoint.parseWithDefaultPort(alsoNode.also[2], 15300))
        val alsoRound = NodeConfig.parseImport(alsoNode.shareURI)
        assertEquals(alsoNode.also, alsoRound.also)

        // 4. Non-empty via= rejected with clear Chinese error (and never leaks relay password!)
        val viaSecret = "SuperSecretRelayChainPass999"
        val viaEx = assertFailsWith<IllegalArgumentException> {
            NodeConfig.parseImport("tsubasa://own@relay.example:15300?obfs=tls&via=$viaSecret#home")
        }
        assertEquals("暂不支持多跳中继链参数 via=", viaEx.message)
        assertFalse(viaEx.message.orEmpty().contains(viaSecret))
    }

    @Test
    fun parseImportBatchMultiLinePeersAndBase64Variants() {
        val multiText = """
            # Yamabiko subscription export
            // ignored comment
            other://ignored-scheme

            alice  tsubasa://p1@198.51.100.1:443?look=quic&ip=10.9.0.2/24,fd09::2/64
            bob    tsubasa://p2@198.51.100.2:443?transport=faketcp&look=tls#Bob-Edge
            tsubasa://p3@198.51.100.3:15300?obfs=tls&also=2001:db8::7#Osaka
        """.trimIndent()

        // 1. Plain multi-line batch (including -peers lines & comments)
        val plainNodes = NodeConfig.parseImportBatch(multiText)
        assertEquals(3, plainNodes.size)
        assertEquals("alice", plainNodes[0].name)
        assertEquals("10.9.0.2/24", plainNodes[0].tunAddr)
        assertEquals("quic", plainNodes[0].look)
        assertEquals("", plainNodes[0].lookName)
        assertEquals("Bob-Edge", plainNodes[1].name)
        assertEquals("tls", plainNodes[1].look)
        assertEquals("faketcp", plainNodes[1].transport)
        assertEquals("Osaka", plainNodes[2].name)
        assertEquals(listOf("2001:db8::7"), plainNodes[2].also)
        // Unique IDs across batch
        assertEquals(3, plainNodes.map { it.id }.toSet().size)

        // 2. Base64 subscriptions: Std, RawStd (unpadded), URL, RawURL (unpadded), and line-wrapped
        val rawBytes = multiText.toByteArray(Charsets.UTF_8)
        val b64Std = Base64.getEncoder().encodeToString(rawBytes)
        val b64RawStd = Base64.getEncoder().withoutPadding().encodeToString(rawBytes)
        val b64Url = Base64.getUrlEncoder().encodeToString(rawBytes)
        val b64RawUrl = Base64.getUrlEncoder().withoutPadding().encodeToString(rawBytes)
        val b64Wrapped = b64Std.chunked(40).joinToString("\n")

        for ((label, payload) in listOf(
            "Std" to b64Std,
            "RawStd" to b64RawStd,
            "URL" to b64Url,
            "RawURL" to b64RawUrl,
            "Wrapped" to b64Wrapped
        )) {
            val decoded = NodeConfig.parseImportBatch(payload)
            assertEquals(3, decoded.size, "Base64 variant $label must decode 3 nodes")
            assertEquals(listOf("alice", "Bob-Edge", "Osaka"), decoded.map { it.name }, "Names mismatch for $label")
        }

        // 3. Single URI with customName applies customName
        val single = NodeConfig.parseImportBatch("tsubasa://pw@198.51.100.4:443?look=quic", customName = "CustomSingle")
        assertEquals(1, single.size)
        assertEquals("CustomSingle", single[0].name)

        // 4. Single host:port shorthand works in batch importer too
        val short = NodeConfig.parseImportBatch("198.51.100.8:15300", customName = "DirectIP")
        assertEquals(1, short.size)
        assertEquals("DirectIP", short[0].name)
        assertEquals("198.51.100.8:15300", short[0].server)

        // 5. Malformed tsubasa:// line inside batch fails the whole import cleanly (without leaking password)
        val badBatch = "tsubasa://ok@198.51.100.1:443#OK\ntsubasa://TopSecretBatchPw@198.51.100.2:443?via=relaypw#Bad"
        val ex = assertFailsWith<IllegalArgumentException> {
            NodeConfig.parseImportBatch(badBatch)
        }
        assertEquals("暂不支持多跳中继链参数 via=", ex.message)
        assertFalse(ex.message.orEmpty().contains("TopSecretBatchPw"))
    }

    @Test
    fun androidPerAppRoutingDefaultsToProxyWhitelistAndPreservesLegacyCompat() {
        val defaultCfg = com.theslugger.yamabiko.model.AppConfig()
        assertEquals(com.theslugger.yamabiko.model.AppRoutingMode.PROXY_SELECTED, defaultCfg.appRoutingMode)
        assertTrue(defaultCfg.proxyCommonApps)

        val proxyPreset = com.theslugger.yamabiko.data.CommonProxyApps.packages
        val bypassPreset = com.theslugger.yamabiko.data.CommonBypassApps.packages
        assertTrue(proxyPreset.contains("com.android.chrome"))
        assertTrue(proxyPreset.contains("org.telegram.messenger"))
        assertTrue(proxyPreset.contains("com.twitter.android"))
        assertTrue(proxyPreset.contains("com.google.android.youtube"))
        assertTrue(proxyPreset.contains("com.openai.chatgpt"))
        assertTrue(proxyPreset.contains("com.android.vending"))
        assertTrue(proxyPreset.contains("com.google.android.gms"))
        assertFalse(proxyPreset.contains("com.tencent.mm"), "Domestic WeChat must not be in proxy whitelist")
        assertFalse(proxyPreset.contains("com.eg.android.AlipayGphone"), "Domestic Alipay must not be in proxy whitelist")
        assertFalse(proxyPreset.contains("com.theslugger.yamabiko"), "Yamabiko self must never be in proxy whitelist")

        val effDefault = defaultCfg.effectiveAppPackages(proxyPreset, bypassPreset)
        assertEquals(proxyPreset.size, effDefault.size)
        assertTrue(effDefault.contains("org.telegram.messenger"))

        // Custom additions + exclusions in proxy whitelist mode
        val customized = defaultCfg.copy(
            customProxyApps = listOf("com.custom.overseas"),
            excludedProxyApps = listOf("com.android.chrome")
        )
        val effCustom = customized.effectiveAppPackages(proxyPreset, bypassPreset)
        assertTrue(effCustom.contains("com.custom.overseas"))
        assertFalse(effCustom.contains("com.android.chrome"))

        // Disabling preset keeps only manually selected customProxyApps
        val manualOnly = customized.copy(proxyCommonApps = false)
        assertEquals(listOf("com.custom.overseas"), manualOnly.effectiveAppPackages(proxyPreset, bypassPreset))

        // Global mode clears per-app restriction list
        val globalCfg = customized.copy(routingPolicy = com.theslugger.yamabiko.model.RoutingPolicy.GLOBAL)
        assertTrue(globalCfg.effectiveAppPackages(proxyPreset, bypassPreset).isEmpty())

        // Optional secondary BYPASS_SELECTED mode still honors CommonBypassApps
        val bypassModeCfg = defaultCfg.copy(
            appRoutingMode = com.theslugger.yamabiko.model.AppRoutingMode.BYPASS_SELECTED
        )
        val effBypass = bypassModeCfg.effectiveAppPackages(proxyPreset, bypassPreset)
        assertTrue(effBypass.contains("com.tencent.mm"))
        assertFalse(effBypass.contains("org.telegram.messenger"))

        // Legacy v3.5.1 config JSON without new fields deserializes cleanly into PROXY_SELECTED default
        val legacyJson = """{"routing_policy":"rule","bypass_common_apps":true,"custom_bypass_apps":["com.local.app"]}"""
        val decoded = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
            .decodeFromString<com.theslugger.yamabiko.model.AppConfig>(legacyJson)
        assertEquals(com.theslugger.yamabiko.model.AppRoutingMode.PROXY_SELECTED, decoded.appRoutingMode)
        assertTrue(decoded.proxyCommonApps)
        assertEquals(listOf("com.local.app"), decoded.customBypassApps)
        assertTrue(decoded.customRules.isEmpty(), "Legacy JSON without custom_rules must default to empty list")

        // v3.5.6 custom_rules serialization round-trip into TunnelConfig
        val rulesJson = """{"routing_policy":"rule","custom_rules":["suffix,example.com,proxy","port,853,block"]}"""
        val decodedRules = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
            .decodeFromString<com.theslugger.yamabiko.model.AppConfig>(rulesJson)
        assertEquals(listOf("suffix,example.com,proxy", "port,853,block"), decodedRules.customRules)
        val tunWithRules = NodeConfig(server = "198.51.100.1:443").toTunnelConfig(
            pskHex = "00".repeat(32),
            deviceTunAddr = "10.9.0.42/24",
            customRules = decodedRules.customRules
        )
        assertEquals(listOf("suffix,example.com,proxy", "port,853,block"), tunWithRules.customRules)

        // OEM app-list permission & MIUI blank-pass classification
        assertEquals(
            com.theslugger.yamabiko.data.AppListPermissionStatus.OEM_PERMISSION_DENIED,
            com.theslugger.yamabiko.data.AppListPermissionHelper.classifyStatus(supportsOem = true, oemGranted = false, nonSelfAppCount = 0)
        )
        assertEquals(
            com.theslugger.yamabiko.data.AppListPermissionStatus.RESTRICTED_EMPTY,
            com.theslugger.yamabiko.data.AppListPermissionHelper.classifyStatus(supportsOem = true, oemGranted = true, nonSelfAppCount = 1)
        )
        assertEquals(
            com.theslugger.yamabiko.data.AppListPermissionStatus.RESTRICTED_EMPTY,
            com.theslugger.yamabiko.data.AppListPermissionHelper.classifyStatus(supportsOem = false, oemGranted = true, nonSelfAppCount = 0)
        )
        assertEquals(
            com.theslugger.yamabiko.data.AppListPermissionStatus.GRANTED,
            com.theslugger.yamabiko.data.AppListPermissionHelper.classifyStatus(supportsOem = true, oemGranted = true, nonSelfAppCount = 42)
        )
    }

    @Test
    fun v31390DualStackIpV4V6RenewFlowsAndCommaSeparatedLookName() {
        // 1. Dual-stack explicit IPv4 + IPv6 preserves both and round-trips through shareURI & TunnelConfig
        val explicit = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:443?look=quic&ip=10.9.0.2/24,fd09::2/64#Dual")
        assertEquals("10.9.0.2/24", explicit.tunAddr)
        assertEquals("fd09::2/64", explicit.tunAddr6)
        assertTrue(explicit.renewFlows)
        val round = NodeConfig.parseImport(explicit.shareURI)
        assertEquals("10.9.0.2/24", round.tunAddr)
        assertEquals("fd09::2/64", round.tunAddr6)
        val tunCfg = explicit.toTunnelConfig("00".repeat(32), "10.9.0.42/24")
        assertEquals("10.9.0.2/24", tunCfg.tunAddr)
        assertEquals("fd09::2/64", tunCfg.tunAddr6)
        assertTrue(tunCfg.renewFlows)

        // 2. Masked dual-stack CIDR (`10.9.0.0/24,fd09::/64`) picks random hosts in BOTH subnets
        val masked = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:443?look=quic&ip=10.9.0.0/24,fd09::/64")
        assertTrue(masked.tunAddr.startsWith("10.9.0.") && masked.tunAddr.endsWith("/24"))
        assertNotEquals("10.9.0.0/24", masked.tunAddr)
        assertTrue(masked.tunAddr6.startsWith("fd09::") && masked.tunAddr6.endsWith("/64"))
        assertNotEquals("fd09::/64", masked.tunAddr6)

        // 3. IPv6-only `ip=fd09::2/64` leaves IPv4 empty while preserving IPv6
        val v6Only = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:443?look=quic&ip=fd09::2/64")
        assertEquals("", v6Only.tunAddr)
        assertEquals("fd09::2/64", v6Only.tunAddr6)

        // 4. Comma-separated look_name / sni parses and feeds Sites.givenNames cleanly
        val multiSni = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:443?look=quic&sni=one.example,two.example")
        assertEquals(listOf("one.example", "two.example"), Sites.givenNames(multiSni.lookName))
        assertEquals("<given#1>", Sites.said("one.example", multiSni.lookName))

        // 5. Legacy JSON without `tun_addr6` / `renew_flows` deserializes cleanly with safe defaults
        val legacyNodeJson = """{"id":"n1","name":"Legacy","server":"198.51.100.4:443"}"""
        val decodedNode = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
            .decodeFromString<NodeConfig>(legacyNodeJson)
        assertEquals("", decodedNode.tunAddr6)
        assertTrue(decodedNode.renewFlows)
        assertEquals("3.5.7-kotlin", com.theslugger.tsubasa.transport.TsubasaEngine.ENGINE_VERSION)
    }
}
