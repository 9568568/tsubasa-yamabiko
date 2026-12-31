// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa

import com.theslugger.tsubasa.routing.CustomRule
import com.theslugger.tsubasa.routing.IPv4CIDR
import com.theslugger.tsubasa.routing.PacketDNSInterceptor
import com.theslugger.tsubasa.routing.RoutingAction
import com.theslugger.tsubasa.routing.SplitRuleData
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.stream.LocalTCPBridge
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.tsubasa.transport.TunnelConfig
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SecurityAndRoutingTest {

    @Test
    fun tunnelConfigToStringRedactsPskHex() {
        val secretPsk = "deadbeefcafebabe0123456789abcdef0123456789abcdefdeadbeefcafebabe"
        val cfg = TunnelConfig(
            name = "Tokyo-01",
            server = "203.0.113.10:443",
            pskHex = secretPsk,
            tcpSNI = "example.com"
        )
        val str = cfg.toString()
        assertFalse(str.contains(secretPsk), "TunnelConfig.toString() leaked pskHex!")
        assertTrue(str.contains("pskHex=***"), "TunnelConfig.toString() should contain pskHex=***")
        assertTrue(str.contains("Tokyo-01"))
        assertTrue(str.contains("203.0.113.10:443"))
    }

    @Test
    fun ruleUpdateURLsUseGaoyifanChinaOperatorIpMit() {
        assertTrue(SplitRules.ruleUpdateURLs.isNotEmpty())
        for (url in SplitRules.ruleUpdateURLs) {
            assertFalse(url.contains("Loyalsoldier", ignoreCase = true), "Must not reference Loyalsoldier: $url")
            assertTrue(url.contains("gaoyifan/china-operator-ip"), "Expected gaoyifan/china-operator-ip URL: $url")
            assertTrue(url.endsWith("/china.txt"), "Expected china.txt endpoint: $url")
        }
    }

    @Test
    fun matchesProxyDomainCanonicalSuffixesAndBoundaries() {
        assertEquals(SplitRuleData.proxyDomainSuffixes.size, SplitRules.proxyDomainSuffixes.size)
        assertTrue(SplitRules.proxyDomainSuffixes.size >= 200)
        val directSet = SplitRuleData.directDomainSuffixes.map { it.lowercase() }.toSet()
        for (d in SplitRules.proxyDomainSuffixes) {
            assertFalse(directSet.contains(d.lowercase()), "Proxy domain $d must not overlap directDomainSuffixes")
            assertTrue(SplitRules.matchesProxyDomain(d), "Exact proxy domain should match: $d")
            assertTrue(SplitRules.matchesProxyDomain("sub.$d"), "Subdomain should match: sub.$d")
            assertTrue(SplitRules.matchesProxyDomain("API.${d.uppercase()}."), "Case/trailing dot should match: $d")
        }

        // Speedtest & newly expanded direct/proxy domains
        assertTrue(SplitRules.matchesProxyDomain("www.speedtest.net"))
        assertTrue(SplitRules.matchesProxyDomain("speed.cloudflare.com"))
        assertTrue(SplitRules.isDirectDomain("chat.deepseek.com"))
        assertTrue(SplitRules.isDirectDomain("www.doubao.com"))

        // Route-budget helper for Android API 33+ (100% CN) and API <33 (<= /20)
        val fullCn = SplitRules.bypassCIDRs(maxPrefixLen = 32, maxRoutes = 5500)
        assertTrue(fullCn.size >= 4000 && fullCn.size <= 5500)
        val legacyCn = SplitRules.bypassCIDRs(maxPrefixLen = 20, maxRoutes = 2200)
        assertTrue(legacyCn.size in 1500..2200)

        // Custom domain override precedence: custom proxy > custom direct > built-in
        try {
            SplitRules.setCustomDomains(direct = listOf("github.com"), proxy = listOf("example.cn"))
            assertTrue(SplitRules.isDirectDomain("api.github.com"))
            assertFalse(SplitRules.matchesProxyDomain("api.github.com"))
            assertTrue(SplitRules.matchesProxyDomain("sub.example.cn"))
            assertFalse(SplitRules.isDirectDomain("sub.example.cn"))
        } finally {
            SplitRules.setCustomDomains(emptyList(), emptyList())
        }

        // Label-boundary safety: suffixes must not match arbitrary string endings
        assertFalse(SplitRules.matchesProxyDomain("notgoogle.com"))
        assertFalse(SplitRules.matchesProxyDomain("myx.com"))
        assertFalse(SplitRules.matchesProxyDomain("fakegithub.com"))
        assertFalse(SplitRules.matchesProxyDomain("www.taobao.com"))
        assertFalse(SplitRules.matchesProxyDomain(""))
        assertFalse(SplitRules.matchesProxyDomain("   "))
    }

    @Test
    fun remoteCidrValidationRejectsPrefixLt8AndPrivateRanges() {
        // Every bundled CIDR must satisfy the safe public CIDR invariant
        assertTrue(SplitRules.allCIDRs.all { SplitRules.isSafeRemoteCIDR(it) })

        // Individual dangerous CIDRs rejected
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(0L, 0)))                                       // 0.0.0.0/0
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(0L, 1)))                                       // 0.0.0.0/1
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("128.0.0.0")!!, 1))) // 128.0.0.0/1
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("2.0.0.0")!!, 7)))   // /7 < /8
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("10.0.0.0")!!, 8)))  // RFC 1918
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("172.16.0.0")!!, 12)))
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("192.168.1.0")!!, 24)))
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("127.0.0.0")!!, 8))) // loopback
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("169.254.0.0")!!, 16))) // link-local
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("100.64.0.0")!!, 10))) // CGNAT
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("192.0.0.0")!!, 8))) // overlaps 192.168/16
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("224.0.0.0")!!, 4))) // multicast

        // Valid public CN blocks accepted
        assertTrue(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("223.5.5.0")!!, 24)))
        assertTrue(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("114.114.114.0")!!, 24)))
        assertTrue(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("1.0.1.0")!!, 24)))

        // Build 2,500 valid public /24 CIDRs under 11.x.y.0/24
        val validLines = buildString {
            var count = 0
            for (b in 0..255) {
                for (c in 0..255) {
                    if (count >= 2500) break
                    append("11.$b.$c.0/24\n")
                    count++
                }
                if (count >= 2500) break
            }
        }

        val ok = SplitRules.parseAndPackCIDRText(validLines)
        assertNotNull(ok)
        assertEquals(2500, ok.second)

        // Injecting prefix < 8 (0.0.0.0/1, 128.0.0.0/1, 0.0.0.0/0, 1.0.0.0/7) must fail-closed -> null
        assertNull(SplitRules.parseAndPackCIDRText(validLines + "0.0.0.0/1\n"))
        assertNull(SplitRules.parseAndPackCIDRText(validLines + "128.0.0.0/1\n"))
        assertNull(SplitRules.parseAndPackCIDRText(validLines + "0.0.0.0/0\n"))
        assertNull(SplitRules.parseAndPackCIDRText(validLines + "1.0.0.0/7\n"))

        // Injecting RFC 1918 / loopback / link-local / CGNAT must strip all private ranges
        val withPrivate = validLines +
            "10.0.0.0/8\n" +
            "172.16.0.0/12\n" +
            "192.168.0.0/16\n" +
            "127.0.0.0/8\n" +
            "169.254.0.0/16\n" +
            "100.64.0.0/10\n"
        val stripped = SplitRules.parseAndPackCIDRText(withPrivate)
        assertNotNull(stripped)
        assertEquals(2500, stripped.second, "All RFC1918/loopback/link-local/CGNAT ranges must be excluded")
    }

    @Test
    fun dnsInterceptorSuppressesSvcbAndHttpsWhenEnabled() {
        val tunnelOut = CopyOnWriteArrayList<ByteArray>()
        val tunIn = CopyOnWriteArrayList<ByteArray>()
        val domesticProbes = AtomicInteger(0)

        val interceptor = PacketDNSInterceptor(
            virtualDNS = "10.9.0.254",
            remoteDNS = "1.1.1.1",
            suppressHTTPSSVCB = true,
            udpProtector = {
                domesticProbes.incrementAndGet()
                true
            },
            sendToTunnel = { tunnelOut.add(it) },
            deliverToTUN = { tunIn.addAll(it) }
        )

        try {
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!

            for ((idx, qtype) in listOf(28, 64, 65).withIndex()) {
                val txId = 0x1000 + idx
                val query = buildDnsQuery(txId, "example.com", qtype)
                val pkt = PacketDNSInterceptor.buildIPv4UDP(clientIP, 54000 + idx, vdnsIP, 53, query)
                assertTrue(interceptor.interceptOutboundSingle(pkt))
            }

            assertEquals(0, tunnelOut.size, "AAAA/SVCB/HTTPS must not be forwarded to tunnel when suppressed")
            assertEquals(0, domesticProbes.get(), "AAAA/SVCB/HTTPS must not probe domestic DNS when suppressed")
            assertEquals(3, tunIn.size, "Expected synthetic empty NOERROR replies for AAAA(28), SVCB(64), HTTPS(65)")

            for ((idx, replyPkt) in tunIn.withIndex()) {
                val dns = extractUdpPayload(replyPkt)
                assertEquals(0x1000 + idx, ((dns[0].toInt() and 0xFF) shl 8) or (dns[1].toInt() and 0xFF))
                assertEquals(0, dns[3].toInt() and 0x0F, "Expected RCODE=NOERROR")
                assertEquals(0, ((dns[6].toInt() and 0xFF) shl 8) or (dns[7].toInt() and 0xFF), "Expected ANCOUNT=0")
            }
        } finally {
            interceptor.stop()
        }
    }

    @Test
    fun dnsInterceptorForwardsSvcbAndHttpsWhenSuppressionDisabled() {
        val tunnelOut = CopyOnWriteArrayList<ByteArray>()
        val tunIn = CopyOnWriteArrayList<ByteArray>()

        val interceptor = PacketDNSInterceptor(
            virtualDNS = "10.9.0.254",
            remoteDNS = "1.1.1.1",
            suppressHTTPSSVCB = false,
            sendToTunnel = { tunnelOut.add(it) },
            deliverToTUN = { tunIn.addAll(it) }
        )

        try {
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!

            // AAAA (28) still suppressed on IPv4-only VPN
            assertTrue(
                interceptor.interceptOutboundSingle(
                    PacketDNSInterceptor.buildIPv4UDP(clientIP, 54100, vdnsIP, 53, buildDnsQuery(0x2001, "google.com", 28))
                )
            )
            assertEquals(1, tunIn.size)
            assertEquals(0, tunnelOut.size)

            // SVCB (64) and HTTPS (65) forwarded when suppressHTTPSSVCB=false
            assertTrue(
                interceptor.interceptOutboundSingle(
                    PacketDNSInterceptor.buildIPv4UDP(clientIP, 54101, vdnsIP, 53, buildDnsQuery(0x2002, "google.com", 64))
                )
            )
            assertTrue(
                interceptor.interceptOutboundSingle(
                    PacketDNSInterceptor.buildIPv4UDP(clientIP, 54102, vdnsIP, 53, buildDnsQuery(0x2003, "google.com", 65))
                )
            )
            assertEquals(2, tunnelOut.size)
            assertEquals(1, tunIn.size)
        } finally {
            interceptor.stop()
        }
    }

    @Test
    fun dnsInterceptorRoutesProxyDomainsAndStrictPrivacyWithoutDomesticQuery() {
        val tunnelOut = CopyOnWriteArrayList<ByteArray>()
        val tunIn = CopyOnWriteArrayList<ByteArray>()
        val domesticProbes = AtomicInteger(0)

        // Default mode (strictPrivacyDNS = false): proxy domain must skip domestic DNS completely
        val interceptor = PacketDNSInterceptor(
            virtualDNS = "10.9.0.254",
            remoteDNS = "1.1.1.1",
            strictPrivacyDNS = false,
            udpProtector = {
                domesticProbes.incrementAndGet()
                true
            },
            sendToTunnel = { tunnelOut.add(it) },
            deliverToTUN = { tunIn.addAll(it) }
        )
        try {
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!
            val pkt = PacketDNSInterceptor.buildIPv4UDP(
                clientIP, 54200, vdnsIP, 53, buildDnsQuery(0x3001, "api.openai.com", 1)
            )
            assertTrue(interceptor.interceptOutboundSingle(pkt))
            Thread.sleep(60)
            assertEquals(1, tunnelOut.size, "Proxy domain should go straight to tunnel DNS")
            assertEquals(0, domesticProbes.get(), "Proxy domain must NEVER probe plaintext domestic DNS")
        } finally {
            interceptor.stop()
        }

        // Strict Privacy DNS mode (strictPrivacyDNS = true): unknown domain must also skip domestic DNS
        tunnelOut.clear()
        domesticProbes.set(0)
        val strictInterceptor = PacketDNSInterceptor(
            virtualDNS = "10.9.0.254",
            remoteDNS = "1.1.1.1",
            strictPrivacyDNS = true,
            udpProtector = {
                domesticProbes.incrementAndGet()
                true
            },
            sendToTunnel = { tunnelOut.add(it) },
            deliverToTUN = { tunIn.addAll(it) }
        )
        try {
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!
            val pkt = PacketDNSInterceptor.buildIPv4UDP(
                clientIP, 54201, vdnsIP, 53, buildDnsQuery(0x3002, "unknown-sensitive.example", 1)
            )
            assertTrue(strictInterceptor.interceptOutboundSingle(pkt))
            Thread.sleep(60)
            assertEquals(1, tunnelOut.size, "Unknown domain in strictPrivacyDNS must go straight to tunnel DNS")
            assertEquals(0, domesticProbes.get(), "Unknown domain in strictPrivacyDNS must NEVER probe domestic DNS")
        } finally {
            strictInterceptor.stop()
        }
    }

    @Test
    fun dnsInterceptorSkipsCachingTruncatedRepliesAndCachesNormalReplies() {
        val tunnelOut = CopyOnWriteArrayList<ByteArray>()
        val tunIn = CopyOnWriteArrayList<ByteArray>()

        val interceptor = PacketDNSInterceptor(
            virtualDNS = "10.9.0.254",
            remoteDNS = "1.1.1.1",
            sendToTunnel = { tunnelOut.add(it) },
            deliverToTUN = { tunIn.addAll(it) }
        )

        try {
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!
            val remoteIP = SplitRules.parseIPv4HostOrder("1.1.1.1")!!

            // 1. Query proxy domain -> forwarded to tunnel
            val q1 = buildDnsQuery(0x4001, "google.com", 1)
            assertTrue(interceptor.interceptOutboundSingle(PacketDNSInterceptor.buildIPv4UDP(clientIP, 55001, vdnsIP, 53, q1)))
            assertEquals(1, tunnelOut.size)

            // 2. Deliver a TRUNCATED reply (TC=1, header byte 2 = 0x83 -> 0x80 QR | 0x02 TC | 0x01 RD)
            val truncatedReply = buildDnsAReply(0x4001, "google.com", 0x8EFA_BE4EL, ttl = 120, truncated = true)
            val in1 = interceptor.interceptInbound(
                listOf(PacketDNSInterceptor.buildIPv4UDP(remoteIP, 53, clientIP, 55001, truncatedReply))
            )
            assertEquals(1, in1.size, "Truncated reply should still be delivered to client so it retries over TCP")

            // 3. Repeat query for google.com -> MUST NOT hit cache because TC=1 reply was skipped
            val q2 = buildDnsQuery(0x4002, "google.com", 1)
            assertTrue(interceptor.interceptOutboundSingle(PacketDNSInterceptor.buildIPv4UDP(clientIP, 55002, vdnsIP, 53, q2)))
            assertEquals(2, tunnelOut.size, "TC=1 reply must not be cached; second query must forward to tunnel")
            assertEquals(0, tunIn.size)

            // 4. Now deliver a normal non-truncated reply (TC=0)
            val normalReply = buildDnsAReply(0x4002, "google.com", 0x8EFA_BE4EL, ttl = 120, truncated = false)
            val in2 = interceptor.interceptInbound(
                listOf(PacketDNSInterceptor.buildIPv4UDP(remoteIP, 53, clientIP, 55002, normalReply))
            )
            assertEquals(1, in2.size)

            // 5. Third query for google.com -> MUST hit cache (served directly to TUN, no extra tunnel packet)
            val q3 = buildDnsQuery(0x4003, "google.com", 1)
            assertTrue(interceptor.interceptOutboundSingle(PacketDNSInterceptor.buildIPv4UDP(clientIP, 55003, vdnsIP, 53, q3)))
            assertEquals(2, tunnelOut.size, "Normal TC=0 reply should be cached")
            assertEquals(1, tunIn.size, "Cached reply should be delivered immediately to TUN")
            val cachedDns = extractUdpPayload(tunIn[0])
            assertEquals(0x4003, ((cachedDns[0].toInt() and 0xFF) shl 8) or (cachedDns[1].toInt() and 0xFF))
        } finally {
            interceptor.stop()
        }
    }

    @Test
    fun v356UnifiedRulesSpecificityDraftTesterAndBypassBinderCap() {
        // 1. Parse all aliases, comments, inline comments, port ranges, reject -> block, and invalid lines
        val rawText = """
            # Unified rules test
            // another comment
            domain,ads.example.com,reject # inline comment
            full,exact.sub.example.com,direct
            suffix,sub.example.com,proxy
            domain-suffix,example.com,direct
            keyword,tracker,block
            domain-keyword,track,proxy
            cidr,1.1.1.0/24,direct
            ip-cidr,1.1.1.1/32,block
            ip,8.8.4.4,direct
            port,853,block
            port,6881-6889,direct
            bad_kind,foo,direct
            port,70000,block
            domain,missing_action
        """.trimIndent()
        val (valid, invalid) = SplitRules.parseRulesText(rawText)
        assertEquals(11, valid.size, "Expected 11 valid canonical rules, got $valid")
        assertEquals(3, invalid.size, "Expected 3 invalid lines, got $invalid")
        assertTrue(valid.contains("domain,ads.example.com,block"))
        assertTrue(valid.contains("cidr,8.8.4.4/32,direct"))
        assertTrue(valid.contains("port,6881-6889,direct"))

        // 2. Draft rule tester evaluates unsaved rules live without mutating global SplitRules
        SplitRules.setCustomRules(emptyList(), emptyList(), emptyList())
        assertEquals(RoutingAction.BLOCK, SplitRules.testTarget("https://ads.example.com/pixel", draftRules = valid).action)
        assertEquals(RoutingAction.DIRECT, SplitRules.testTarget("exact.sub.example.com:443", draftRules = valid).action)
        assertEquals(RoutingAction.PROXY, SplitRules.testTarget("a.sub.example.com", draftRules = valid).action)
        assertEquals(RoutingAction.DIRECT, SplitRules.testTarget("other.example.com", draftRules = valid).action)
        assertEquals(RoutingAction.BLOCK, SplitRules.testTarget("my-tracker.net", draftRules = valid).action)
        assertEquals(RoutingAction.PROXY, SplitRules.testTarget("fasttrack.net", draftRules = valid).action)
        // Narrowest CIDR wins: 1.1.1.1/32 (block) > 1.1.1.0/24 (direct)
        assertEquals(RoutingAction.BLOCK, SplitRules.testTarget("1.1.1.1:443", draftRules = valid).action)
        assertEquals(RoutingAction.DIRECT, SplitRules.testTarget("1.1.1.2:443", draftRules = valid).action)
        // Port fallback for unknown domain / non-CIDR IP
        assertEquals(RoutingAction.BLOCK, SplitRules.testTarget("unknown-host.test:853", draftRules = valid).action)
        assertEquals(RoutingAction.DIRECT, SplitRules.testTarget("203.0.113.5:6885", draftRules = valid).action)
        // Global state remained untouched by draft testTarget
        assertFalse(SplitRules.isBlockedDomain("ads.example.com"))

        // 3. Installed rules specificity + legacy custom domain precedence + bypassCIDRs carve-out & <= 1400 Binder cap
        try {
            val cnSample = SplitRules.allCIDRs.first { it.prefixLen <= 18 }
            val cnStartIp = cnSample.start
            val cnMidIp = cnSample.start + 1L
            val cnCarveOut = "${SplitRules.formatIPv4(cnStartIp)}/24"
            val extraRules = valid + listOf(
                "cidr,$cnCarveOut,proxy",
                "cidr,203.0.113.0/24,direct"
            )
            SplitRules.setCustomRules(
                extraRules,
                legacyDirect = listOf("legacy-direct.org"),
                legacyProxy = listOf("legacy-proxy.org")
            )
            // Exact > longest suffix > legacy > keyword > built-in
            assertEquals(RoutingAction.BLOCK, SplitRules.evaluateDomain("ads.example.com").action)
            assertEquals(RoutingAction.DIRECT, SplitRules.evaluateDomain("exact.sub.example.com").action)
            assertEquals(RoutingAction.PROXY, SplitRules.evaluateDomain("deep.sub.example.com").action)
            assertEquals(RoutingAction.PROXY, SplitRules.evaluateDomain("api.legacy-proxy.org").action)
            assertEquals(RoutingAction.DIRECT, SplitRules.evaluateDomain("api.legacy-direct.org").action)
            assertEquals(RoutingAction.BLOCK, SplitRules.evaluateDomain("badtracker.invalid").action)
            assertFalse(SplitRules.isDirectDomain("ads.example.com"))
            assertFalse(SplitRules.matchesProxyDomain("ads.example.com"))

            // Carve-out removed cnStartIp/24 from bypassCIDRs while keeping cnSample's other IPs & domestic DNS <= 1400
            val binderSafe = SplitRules.bypassCIDRs(maxPrefixLen = 19, maxRoutes = 1400)
            assertTrue(binderSafe.size <= 1400, "bypassCIDRs MUST strictly enforce Android 1400 Binder route cap, got ${binderSafe.size}")
            assertFalse(binderSafe.any { cnStartIp in it.start..it.end }, "Carved-out proxy CIDR must NOT remain in bypassCIDRs")
            assertTrue(binderSafe.any { (cnSample.end) in it.start..it.end }, "Uncarved sibling IP in CN block must remain bypassed")
            val customDirectIp = SplitRules.parseIPv4HostOrder("203.0.113.42")!!
            assertTrue(binderSafe.any { customDirectIp in it.start..it.end }, "Custom public direct CIDR must be in bypassCIDRs")
            for (dns in SplitRules.domesticDNSServers) {
                val dnsIp = SplitRules.parseIPv4HostOrder(dns)!!
                assertTrue(binderSafe.any { dnsIp in it.start..it.end }, "Domestic DNS $dns must always stay bypassed")
            }

            // Engine IPv4 packet block filter for non-bridged UDP/ICMP packets
            val clientIp = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val blockedIp = SplitRules.parseIPv4HostOrder("1.1.1.1")!!
            val allowedIp = SplitRules.parseIPv4HostOrder("1.1.1.2")!!
            assertTrue(
                TsubasaEngine.isIPv4PacketBlockedByCustomRules(
                    PacketDNSInterceptor.buildIPv4UDP(clientIp, 50000, blockedIp, 443, byteArrayOf(1, 2, 3))
                )
            )
            assertFalse(
                TsubasaEngine.isIPv4PacketBlockedByCustomRules(
                    PacketDNSInterceptor.buildIPv4UDP(clientIp, 50000, allowedIp, 443, byteArrayOf(1, 2, 3))
                )
            )
            val otherIp = SplitRules.parseIPv4HostOrder("9.9.9.9")!!
            assertFalse(
                TsubasaEngine.isIPv4PacketBlockedByCustomRules(
                    PacketDNSInterceptor.buildIPv4UDP(clientIp, 50000, allowedIp, 853, byteArrayOf(1, 2, 3))
                ),
                "cidr,1.1.1.0/24,direct has higher specificity than port,853,block"
            )
            assertTrue(
                TsubasaEngine.isIPv4PacketBlockedByCustomRules(
                    PacketDNSInterceptor.buildIPv4UDP(clientIp, 50000, otherIp, 853, byteArrayOf(1, 2, 3))
                ),
                "Blocked port 853 UDP packet to non-CIDR IP must be dropped"
            )
            assertFalse(cnMidIp == 0L)
        } finally {
            SplitRules.setCustomRules(emptyList(), emptyList(), emptyList())
        }
    }

    @Test
    fun v356DnsInterceptorReturnsNxdomainForBlockedDomainsInRuleModeOnly() {
        val tunnelOut = CopyOnWriteArrayList<ByteArray>()
        val tunIn = CopyOnWriteArrayList<ByteArray>()
        val domesticProbes = AtomicInteger(0)
        try {
            SplitRules.setCustomRules(listOf("suffix,doubleclick.net,block"))
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!

            val ruleInterceptor = PacketDNSInterceptor(
                virtualDNS = "10.9.0.254",
                remoteDNS = "1.1.1.1",
                enforceBlockRules = true,
                udpProtector = { domesticProbes.incrementAndGet(); true },
                sendToTunnel = { tunnelOut.add(it) },
                deliverToTUN = { tunIn.addAll(it) }
            )
            try {
                val pkt = PacketDNSInterceptor.buildIPv4UDP(
                    clientIP, 56001, vdnsIP, 53, buildDnsQuery(0x5001, "ad.doubleclick.net", 1)
                )
                assertTrue(ruleInterceptor.interceptOutboundSingle(pkt))
                assertEquals(0, tunnelOut.size, "Blocked domain must never leak to tunnel")
                assertEquals(0, domesticProbes.get(), "Blocked domain must never probe domestic DNS")
                assertEquals(1, tunIn.size, "Blocked domain must get immediate synthetic NXDOMAIN")
                val dns = extractUdpPayload(tunIn[0])
                assertEquals(0x5001, ((dns[0].toInt() and 0xFF) shl 8) or (dns[1].toInt() and 0xFF))
                assertEquals(3, dns[3].toInt() and 0x0F, "Expected RFC 1035 RCODE=3 (NXDOMAIN)")
                assertEquals(0, ((dns[6].toInt() and 0xFF) shl 8) or (dns[7].toInt() and 0xFF), "Expected ANCOUNT=0")
            } finally {
                ruleInterceptor.stop()
            }

            // Global mode (enforceBlockRules = false) does NOT return NXDOMAIN for block rules
            tunnelOut.clear()
            tunIn.clear()
            val globalInterceptor = PacketDNSInterceptor(
                virtualDNS = "10.9.0.254",
                remoteDNS = "1.1.1.1",
                strictPrivacyDNS = true,
                enforceBlockRules = false,
                sendToTunnel = { tunnelOut.add(it) },
                deliverToTUN = { tunIn.addAll(it) }
            )
            try {
                val pkt = PacketDNSInterceptor.buildIPv4UDP(
                    clientIP, 56002, vdnsIP, 53, buildDnsQuery(0x5002, "ad.doubleclick.net", 1)
                )
                assertTrue(globalInterceptor.interceptOutboundSingle(pkt))
                assertEquals(0, tunIn.size)
                assertEquals(1, tunnelOut.size, "Global mode must forward DNS instead of applying Rule-Mode block")
            } finally {
                globalInterceptor.stop()
            }
        } finally {
            SplitRules.setCustomRules(emptyList(), emptyList(), emptyList())
        }
    }

    @Test
    fun v356LocalTcpBridgeInstantOrphanRstAndBlockedSynRst() {
        val replies = CopyOnWriteArrayList<ByteArray>()
        val openCalls = AtomicInteger(0)
        val latch = CountDownLatch(3)

        val bridge = LocalTCPBridge(
            tunMTU = 1280,
            openStream = {
                openCalls.incrementAndGet()
                throw IllegalStateException("should not open stream for orphan or blocked SYN")
            },
            deliverToTUN = { pkts ->
                replies.addAll(pkts)
                repeat(pkts.size) { latch.countDown() }
            }
        )

        try {
            SplitRules.setCustomRules(listOf("cidr,198.51.100.0/24,block", "port,853,block"))
            val srcIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val dstIP = SplitRules.parseIPv4HostOrder("203.0.113.10")!!
            val blockedIP = SplitRules.parseIPv4HostOrder("198.51.100.77")!!

            // 1. Orphan PSH+ACK (stale pre-reconnect segment with ACK set) -> instant RST with seq = seg.ack, ACK=0
            val orphanAck = buildIpv4Tcp(srcIP, 40001, dstIP, 443, seq = 1000, ack = 7777, flags = 0x18, payload = "hi".toByteArray())
            assertTrue(bridge.interceptOutboundSingle(orphanAck, allowNewStreams = true, enforceBlockRules = true))

            // 2. Orphan FIN without ACK -> instant RST+ACK with seq = 0, ack = seg.seq + segLen (payload + FIN)
            val orphanNoAck = buildIpv4Tcp(srcIP, 40002, dstIP, 443, seq = 2000, ack = 0, flags = 0x01, payload = "abc".toByteArray())
            val restBatch = bridge.interceptOutbound(listOf(orphanNoAck), allowNewStreams = true, enforceBlockRules = true)
            assertTrue(restBatch.isEmpty(), "Orphan segment must be consumed by bridge and not forwarded to tunnel")

            // 3. Orphan RST -> silently dropped (NO RST-on-RST!)
            val orphanRst = buildIpv4Tcp(srcIP, 40003, dstIP, 443, seq = 3000, ack = 0, flags = 0x04)
            assertTrue(bridge.interceptOutboundSingle(orphanRst, allowNewStreams = true, enforceBlockRules = true))

            // 4. Blocked CIDR SYN (Rule Mode: enforceBlockRules = true) -> instant RST+ACK without calling openStream
            val blockedSyn = buildIpv4Tcp(srcIP, 40004, blockedIP, 443, seq = 5000, ack = 0, flags = 0x02)
            assertTrue(bridge.interceptOutboundSingle(blockedSyn, allowNewStreams = true, enforceBlockRules = true))

            assertTrue(latch.await(3, TimeUnit.SECONDS), "Expected 3 instant RST replies, got ${replies.size}")
            Thread.sleep(60) // ensure no 4th reply for orphan RST
            assertEquals(3, replies.size, "Orphan RST must NOT trigger RST-on-RST")
            assertEquals(0, openCalls.get(), "Blocked SYN and orphans must never call openStream")

            // Verify exact RFC 793 RST fields for each reply
            fun parseTcpReply(pkt: ByteArray): Triple<Int, Int, Int> { // (dstPort, flags, seq/ack via helper)
                val dPort = ((pkt[22].toInt() and 0xFF) shl 8) or (pkt[23].toInt() and 0xFF)
                val flags = pkt[33].toInt() and 0xFF
                val seq = ((pkt[24].toInt() and 0xFF) shl 24) or ((pkt[25].toInt() and 0xFF) shl 16) or ((pkt[26].toInt() and 0xFF) shl 8) or (pkt[27].toInt() and 0xFF)
                return Triple(dPort, flags, seq)
            }
            fun parseTcpAck(pkt: ByteArray): Int =
                ((pkt[28].toInt() and 0xFF) shl 24) or ((pkt[29].toInt() and 0xFF) shl 16) or ((pkt[30].toInt() and 0xFF) shl 8) or (pkt[31].toInt() and 0xFF)

            val r1 = replies.first { parseTcpReply(it).first == 40001 }
            assertEquals(0x04, parseTcpReply(r1).second, "ACK-set orphan must receive pure RST (no ACK)")
            assertEquals(7777, parseTcpReply(r1).third, "ACK-set orphan RST seq must equal incoming seg.ack")

            val r2 = replies.first { parseTcpReply(it).first == 40002 }
            assertEquals(0x14, parseTcpReply(r2).second, "ACK-clear orphan must receive RST+ACK")
            assertEquals(0, parseTcpReply(r2).third, "ACK-clear orphan RST seq must be 0")
            assertEquals(2004, parseTcpAck(r2), "ACK-clear orphan RST ack must equal seq + payload(3) + FIN(1)")

            val r3 = replies.first { parseTcpReply(it).first == 40004 }
            assertEquals(0x14, parseTcpReply(r3).second, "Blocked SYN must receive RST+ACK")
            assertEquals(0, parseTcpReply(r3).third)
            assertEquals(5001, parseTcpAck(r3), "Blocked SYN RST+ACK ack must equal syn.seq + 1")

            // 5. Global Mode (enforceBlockRules = false): SYN to blocked CIDR DOES invoke openStream
            val globalSyn = buildIpv4Tcp(srcIP, 40005, blockedIP, 443, seq = 6000, ack = 0, flags = 0x02)
            assertTrue(bridge.interceptOutboundSingle(globalSyn, allowNewStreams = true, enforceBlockRules = false))
            val deadline = System.currentTimeMillis() + 2000L
            while (openCalls.get() == 0 && System.currentTimeMillis() < deadline) Thread.sleep(20)
            assertEquals(1, openCalls.get(), "Global mode (enforceBlockRules=false) must NOT block SYN")
        } finally {
            SplitRules.setCustomRules(emptyList(), emptyList(), emptyList())
            bridge.stop()
        }
    }

    private fun buildIpv4Tcp(
        srcIP: Long,
        srcPort: Int,
        dstIP: Long,
        dstPort: Int,
        seq: Int,
        ack: Int,
        flags: Int,
        payload: ByteArray = ByteArray(0)
    ): ByteArray {
        val total = 40 + payload.size
        val b = ByteArray(total)
        b[0] = 0x45
        b[2] = ((total ushr 8) and 0xFF).toByte()
        b[3] = (total and 0xFF).toByte()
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
        b[32] = 0x50 // 20B TCP header
        b[33] = (flags and 0xFF).toByte()
        b[34] = 0xFF.toByte()
        b[35] = 0xFF.toByte()
        if (payload.isNotEmpty()) System.arraycopy(payload, 0, b, 40, payload.size)
        return b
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
        for (label in domain.split(".")) {
            val bytes = label.toByteArray(Charsets.UTF_8)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        out.write((qtype ushr 8) and 0xFF); out.write(qtype and 0xFF)
        out.write(0x00); out.write(0x01) // QCLASS=IN
        return out.toByteArray()
    }

    private fun buildDnsAReply(txId: Int, domain: String, ipv4: Long, ttl: Int, truncated: Boolean): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(if (truncated) 0x83 else 0x81) // QR=1, RD=1, optional TC=1 (0x02)
        out.write(0x80) // RA=1, RCODE=0
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x01) // ANCOUNT=1
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        for (label in domain.split(".")) {
            val bytes = label.toByteArray(Charsets.UTF_8)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        out.write(0x00); out.write(0x01) // QTYPE=A
        out.write(0x00); out.write(0x01) // QCLASS=IN
        // Answer section: compression pointer to offset 12 (0xC00C)
        out.write(0xC0); out.write(0x0C)
        out.write(0x00); out.write(0x01) // TYPE=A
        out.write(0x00); out.write(0x01) // CLASS=IN
        out.write((ttl ushr 24) and 0xFF)
        out.write((ttl ushr 16) and 0xFF)
        out.write((ttl ushr 8) and 0xFF)
        out.write(ttl and 0xFF)
        out.write(0x00); out.write(0x04) // RDLENGTH=4
        out.write(((ipv4 ushr 24) and 0xFF).toInt())
        out.write(((ipv4 ushr 16) and 0xFF).toInt())
        out.write(((ipv4 ushr 8) and 0xFF).toInt())
        out.write((ipv4 and 0xFF).toInt())
        return out.toByteArray()
    }

    private fun extractUdpPayload(pkt: ByteArray): ByteArray {
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        val udpLen = ((pkt[ihl + 4].toInt() and 0xFF) shl 8) or (pkt[ihl + 5].toInt() and 0xFF)
        return pkt.copyOfRange(ihl + 8, ihl + udpLen)
    }
}
