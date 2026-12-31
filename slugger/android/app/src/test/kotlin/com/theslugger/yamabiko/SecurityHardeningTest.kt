package com.theslugger.yamabiko

import com.theslugger.yamabiko.data.RootHelper
import com.theslugger.yamabiko.model.AppConfig
import com.theslugger.yamabiko.model.NodeConfig
import com.theslugger.yamabiko.vpn.YamabikoVpnService
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SecurityHardeningTest {

    @Test
    fun nodeConfigAndAppConfigToStringRedactPassword() {
        val secret = "SuperSecret-Node-Password-2026!"
        val node = NodeConfig(
            id = "node-test-1",
            name = "Osaka-Node",
            server = "203.0.113.20:443",
            password = secret,
            tcpSNI = "cdn.example.com",
            look = "quic",
            lookName = "www.cloudflare.com"
        )
        val nodeStr = node.toString()
        assertFalse(nodeStr.contains(secret), "NodeConfig.toString() leaked password!")
        assertTrue(nodeStr.contains("password=***"), "NodeConfig.toString() must redact password as ***")
        assertTrue(nodeStr.contains("Osaka-Node"))

        val tunCfg = node.toTunnelConfig("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "10.9.0.42/24")
        val tunStr = tunCfg.toString()
        assertFalse(tunStr.contains("0123456789abcdef"), "TunnelConfig.toString() leaked pskHex!")
        assertTrue(tunStr.contains("pskHex=***"))

        val appCfg = AppConfig(activeID = node.id, nodes = listOf(node))
        val appStr = appCfg.toString()
        assertFalse(appStr.contains(secret), "AppConfig.toString() leaked nested NodeConfig password!")
        assertTrue(appStr.contains("password=***"))
    }

    @Test
    fun nodeConfigUriRoundTripLookIpObfsAndFakeTcpFallback() {
        // 1. Legacy obfs=quic|dtls|tls|none backward compatibility
        for (mode in listOf("quic", "dtls", "tls", "none")) {
            val uri = "tsubasa://my%2Bpass@203.0.113.10:15300?obfs=$mode&hop=15000-15999&sni=cdn.example.com#Tokyo%20Node"
            val parsed = NodeConfig.parseImport(uri)
            assertEquals("Tokyo Node", parsed.name)
            assertEquals("203.0.113.10:15300", parsed.server)
            assertEquals("my+pass", parsed.password)
            assertEquals("", parsed.look)
            assertTrue(parsed.obfsEnabled)
            assertEquals(mode, parsed.obfsPrefix)
            assertEquals("15000-15999", parsed.portHop)
            assertEquals("cdn.example.com", parsed.tcpSNI)
            assertTrue(parsed.pqEnabled)

            val reParsed = NodeConfig.parseImport(parsed.shareURI)
            assertEquals(parsed.server, reParsed.server)
            assertEquals(parsed.password, reParsed.password)
            assertEquals(parsed.obfsPrefix, reParsed.obfsPrefix)
            assertEquals(parsed.look, reParsed.look)
        }

        // 2. Chrome 158 `-look quic` URI round-trip (omits obfs=, enforces obfsEnabled=false, pqEnabled=true)
        val lookQuicUri = "tsubasa://s3cr3t@198.51.100.2:15300?look=quic&sni=www.cloudflare.com&hop=15000-15999#Chrome-Node"
        val lookQuic = NodeConfig.parseImport(lookQuicUri)
        assertEquals("quic", lookQuic.look)
        assertEquals("www.cloudflare.com", lookQuic.lookName)
        assertFalse(lookQuic.obfsEnabled)
        assertTrue(lookQuic.pqEnabled)
        assertEquals("15000-15999", lookQuic.portHop)
        val exported = lookQuic.shareURI
        assertTrue(exported.contains("look=quic"))
        assertTrue(exported.contains("sni=www.cloudflare.com"))
        assertFalse(exported.contains("obfs="), "look=quic shareURI must omit legacy obfs=")
        val lookQuicRound = NodeConfig.parseImport(exported)
        assertEquals("quic", lookQuicRound.look)
        assertEquals("www.cloudflare.com", lookQuicRound.lookName)

        // 3. Upstream `tsubasa-tun -link` with `ip=` alias for `tun=` and no `hop=`
        val upstreamUri = "tsubasa://uppass@198.51.100.3:15300?look=quic&sni=www.google.com&ip=10.9.0.2/24"
        val upstream = NodeConfig.parseImport(upstreamUri)
        assertEquals("10.9.0.2/24", upstream.tunAddr)
        assertEquals("", upstream.portHop, "Upstream -link without hop= must not inject default hop range")
        assertEquals("quic", upstream.look)
        assertEquals("www.google.com", upstream.lookName)

        // 4. v313.33: Allow `look=quic` and `look=tls` WITHOUT `sni=` (activates 16-site SNI pool)
        val autoQuic = NodeConfig.parseImport("tsubasa://pw@198.51.100.3:15300?look=quic")
        assertEquals("quic", autoQuic.look)
        assertEquals("", autoQuic.lookName)
        assertEquals("", autoQuic.tcpSNI)
        assertFalse(autoQuic.obfsEnabled)
        assertEquals("", autoQuic.portHop)
        assertFalse(autoQuic.shareURI.contains("sni="), "Auto-pool look=quic shareURI must omit empty sni=")

        val autoTls = NodeConfig.parseImport("tsubasa://pw@198.51.100.3:15300?look=tls&transport=tcp")
        assertEquals("tls", autoTls.look)
        assertEquals("", autoTls.lookName)
        assertEquals("", autoTls.tcpSNI)
        assertFalse(autoTls.obfsEnabled)
        assertEquals("", autoTls.portHop)
        assertFalse(autoTls.shareURI.contains("sni="), "Auto-pool look=tls shareURI must omit empty sni=")

        // 5. `faketcp=` & `transport=faketcp` graceful fallback on non-root Android
        val ftNode = NodeConfig.parseImport("tsubasa://pw@198.51.100.5:15300?look=tls&sni=www.cloudflare.com&transport=faketcp&faketcp=15301")
        assertEquals("15301", ftNode.fakeTCPPort)
        assertTrue(ftNode.usesFakeTCPFallbackOnAndroid)
        val ftTun = ftNode.toTunnelConfig("00".repeat(32), "10.9.0.42/24")
        assertEquals("tcp", ftTun.transport, "faketcp on non-root Android must gracefully fall back to tcp (-look tls)")
        assertEquals("tls", ftTun.look)
        assertEquals("www.cloudflare.com", ftTun.lookName)
    }

    @Test
    fun rootHelperPackageNameValidationBlocksShellInjection() {
        assertTrue(RootHelper.isValidPackageName("com.theslugger.yamabiko"))
        assertTrue(RootHelper.isValidPackageName("com.example.app_v2.debug"))

        assertFalse(RootHelper.isValidPackageName(""))
        assertFalse(RootHelper.isValidPackageName("com.foo; id"))
        assertFalse(RootHelper.isValidPackageName("com.foo && rm -rf /"))
        assertFalse(RootHelper.isValidPackageName("com.foo|cat /etc/passwd"))
        assertFalse(RootHelper.isValidPackageName("com.foo$(id)"))
        assertFalse(RootHelper.isValidPackageName("com.foo`id`"))
        assertFalse(RootHelper.isValidPackageName("com.foo\nid"))
        assertFalse(RootHelper.isValidPackageName("com.foo/bar"))
        assertFalse(RootHelper.isValidPackageName("com.foo'bar"))
        assertFalse(RootHelper.isValidPackageName("com.foo\"bar"))
        assertFalse(RootHelper.isValidPackageName("a".repeat(257)))
    }

    @Test
    fun v330FecMinZeroIpNetworkAutoPickAlsoAndAllowHttp3Defaults() {
        // 1. fecMin defaults to 0 and is NOT clamped to 1
        val defNode = NodeConfig(server = "203.0.113.10:15300", password = "pw")
        assertEquals(0, defNode.fecMin)
        val defTun = defNode.toTunnelConfig("00".repeat(32), "10.9.0.42/24")
        assertEquals(0, defTun.fecMin, "fecMin=0 must NOT be clamped to 1")
        assertFalse(defTun.allowHTTP3, "allowHTTP3 must default to false")

        // 2. AppConfig allowHTTP3 defaults to false
        val appCfg = AppConfig()
        assertFalse(appCfg.allowHTTP3)

        // 3. ip=10.9.0.0/24 (host bits == 0) must NOT copy .0/24 verbatim!
        val netNode = NodeConfig.parseImport("tsubasa://pw@203.0.113.10:15300?look=quic&sni=www.cloudflare.com&ip=10.9.0.0/24")
        assertFalse(netNode.tunAddr == "10.9.0.0/24", "Network address 10.9.0.0/24 must never be copied verbatim!")
        if (netNode.tunAddr.isNotEmpty()) {
            val parts = netNode.tunAddr.split("/")
            assertEquals(2, parts.size)
            assertEquals("24", parts[1])
            val lastOctet = parts[0].split(".").last().toInt()
            assertTrue(lastOctet in 2..254, "Auto-picked host octet must be in 2..254, got $lastOctet")
        }

        // Different subnet prefix with zero host bits -> picks valid host in that prefix
        val otherNet = NodeConfig.parseImport("tsubasa://pw@203.0.113.10:15300?obfs=tls&ip=10.77.5.0/24")
        assertTrue(otherNet.tunAddr.startsWith("10.77.5."), "Expected host in 10.77.5.0/24, got ${otherNet.tunAddr}")
        assertFalse(otherNet.tunAddr == "10.77.5.0/24")
        assertFalse(otherNet.tunAddr == "10.77.5.1/24")

        // 4. also= comma-separated extra server addresses round-trip
        val alsoUri = "tsubasa://pw@203.0.113.10:15300?look=quic&sni=www.cloudflare.com&also=203.0.113.11:15300,203.0.113.12#MultiAddr"
        val parsedAlso = NodeConfig.parseImport(alsoUri)
        assertEquals(listOf("203.0.113.11:15300", "203.0.113.12"), parsedAlso.also)
        val tunAlso = parsedAlso.toTunnelConfig("00".repeat(32), "10.9.0.42/24", allowHTTP3 = true)
        assertEquals(listOf("203.0.113.11:15300", "203.0.113.12"), tunAlso.also)
        assertTrue(tunAlso.allowHTTP3)

        val reExported = parsedAlso.shareURI
        assertTrue(reExported.contains("also="), "shareURI must preserve also=")
        val reParsed = NodeConfig.parseImport(reExported)
        assertEquals(parsedAlso.also, reParsed.also)

        // 5. hop=off & obfs=off preservation across upstream-compatible shareURI round-trip; obfs=none keeps random-stream obfs
        val noHopNode = NodeConfig.parseImport("tsubasa://pw@203.0.113.10:15300?obfs=off&hop=off#Direct")
        assertFalse(noHopNode.obfsEnabled, "obfs=off must disable obfs")
        assertEquals("", noHopNode.portHop, "hop=off must clear portHop")
        val noHopExport = noHopNode.shareURI
        assertFalse(noHopExport.contains("hop="), "Clean upstream shareURI omits empty hop=: $noHopExport")
        assertFalse(noHopExport.contains("obfs="), "Clean upstream shareURI omits bare obfs=: $noHopExport")
        val noHopReimported = NodeConfig.parseImport(noHopExport)
        assertEquals("", noHopReimported.portHop, "Re-importing bare shareURI must not restore default 15000-15999")
        assertFalse(noHopReimported.obfsEnabled, "Re-importing bare shareURI must keep obfs disabled")
        val plainObfsNode = NodeConfig.parseImport("tsubasa://pw@203.0.113.10:15300?obfs=none")
        assertTrue(plainObfsNode.obfsEnabled, "obfs=none selects ObfsMode.PLAIN random stream, not disabled")
        assertEquals("none", plainObfsNode.obfsPrefix)
        assertEquals("", plainObfsNode.portHop, "Omitted hop= must stay empty, never inject 15000-15999")
        assertEquals("随机流", plainObfsNode.obfsDisplayName)
        assertEquals("无混淆 (直连)", noHopNode.obfsDisplayName)
        assertEquals("无混淆", noHopNode.obfsShortName)

        // 6. IPv6 server URI round-trip
        val ipv6Node = NodeConfig.parseImport("tsubasa://pw@[2001:db8::2]:15300?obfs=off&hop=off#V6")
        assertEquals("[2001:db8::2]:15300", ipv6Node.server)
        val ipv6Export = ipv6Node.shareURI
        assertTrue(ipv6Export.contains("@[2001:db8::2]:15300#V6"), "IPv6 shareURI must bracket host cleanly: $ipv6Export")
        val ipv6Round = NodeConfig.parseImport(ipv6Export)
        assertEquals("[2001:db8::2]:15300", ipv6Round.server)
        assertEquals("pw", ipv6Round.password)
        assertFalse(ipv6Round.obfsEnabled)
        assertEquals("", ipv6Round.portHop)
    }

    @Test
    fun v313HelloBrowserAndWireAdaptiveObfsUriParsing() {
        // 1. hello=browser query parameter round-trips on look=quic and look=tls links
        val browserUri = "tsubasa://s3cr3t@198.51.100.8:443?look=quic&sni=www.fastly.com&hello=browser#Fastly"
        val parsed = NodeConfig.parseImport(browserUri)
        assertEquals("browser", parsed.hello)
        assertEquals("quic", parsed.look)
        assertEquals("www.fastly.com", parsed.lookName)
        assertTrue(parsed.shareURI.contains("hello=browser"), "shareURI must preserve hello=browser: ${parsed.shareURI}")
        val round = NodeConfig.parseImport(parsed.shareURI)
        assertEquals("browser", round.hello)
        val tunCfg = parsed.toTunnelConfig("00".repeat(32), "10.9.0.42/24")
        assertEquals("browser", tunCfg.hello)

        // 2. Official upstream subscribe.go semantics: omitted obfs= without look= means bare (obfsEnabled=false),
        // while explicit obfs=tls or default obfsEnabled=true exports clean obfs=tls.
        val bareUri = "tsubasa://pw@198.51.100.9:15300#Bare"
        val bare = NodeConfig.parseImport(bareUri)
        assertFalse(bare.obfsEnabled, "Omitted obfs= without look= must set obfsEnabled=false")
        assertEquals("", bare.obfsPrefix)
        assertEquals("", bare.portHop, "Omitted hop= must leave portHop empty")
        assertFalse(bare.shareURI.contains("obfs="), "Bare node shareURI must omit obfs=")
        val bareTun = bare.toTunnelConfig("00".repeat(32), "10.9.0.42/24")
        assertFalse(bareTun.obfsEnabled)
        assertEquals("", bareTun.obfsPrefix)

        val defaultObfsNode = NodeConfig(name = "ObfsDefault", server = "198.51.100.9:15300", password = "pw", portHop = "", obfsEnabled = true, obfsPrefix = "")
        assertTrue(defaultObfsNode.shareURI.contains("obfs=tls"), "Default enabled obfs shareURI must emit obfs=tls: ${defaultObfsNode.shareURI}")

        // 3. PR #56: parseImport errors must never echo the password from a malformed tsubasa:// URI
        val badSecret = "UltraSecretPasswordNeverLogMe999"
        val ex = assertFailsWith<IllegalArgumentException> {
            NodeConfig.parseImport("tsubasa://$badSecret@not-a-valid-host-no-port?look=quic&sni=www.fastly.com")
        }
        assertFalse(ex.message.orEmpty().contains(badSecret), "Error message must never leak password!")
    }

    @Test
    fun effectiveAndroidTunMtuDefaultsTo4064() {
        assertEquals(4064, YamabikoVpnService.ANDROID_HIGH_SPEED_TUN_MTU)
        assertEquals(4064, YamabikoVpnService.effectiveAndroidTunMTU(1280))
        assertEquals(4064, YamabikoVpnService.effectiveAndroidTunMTU(0))
        assertEquals(4064, YamabikoVpnService.effectiveAndroidTunMTU(-1))
        assertEquals(1500, YamabikoVpnService.effectiveAndroidTunMTU(1500))
        assertEquals(4096, YamabikoVpnService.effectiveAndroidTunMTU(9000))
        assertEquals(1200, YamabikoVpnService.effectiveAndroidTunMTU(500))
    }
}
