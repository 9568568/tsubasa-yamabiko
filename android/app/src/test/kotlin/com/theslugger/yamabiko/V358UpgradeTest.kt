package com.theslugger.yamabiko

import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.yamabiko.model.NodeConfig
import com.theslugger.yamabiko.vpn.YamabikoVpnService
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Test
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Verification suite for Yamabiko Android v3.5.8 (Build 49):
 * 1. QUIC-first default new NodeConfig (`look="quic"`, `hello="browser"`, `obfsEnabled=false`, `lookName=""`)
 *    with 100% backward compatibility for saved legacy JSON nodes and `obfs=tls`/`look=tls`/`look=none` URIs.
 * 2. Domain+port single pre-resolution (`YamabikoVpnService.preResolveEndpoints`), `also=` domain support,
 *    `bypassDomains` extraction, and preservation of empty `lookName` (29-site Akamai rotation).
 * 3. `ports=` URI parsing, validation (1..65535 unique, max 8, UDP-only), and round-trip into `TunnelConfig.serverPorts`.
 */
class V358UpgradeTest {

    @Test
    fun defaultNewNodeConfigIsQuicFirstAndBackwardCompatible() {
        // 1. Fresh NodeConfig() & emptyTemplate() default to QUIC-compatible Chrome mimicry
        for (node in listOf(NodeConfig(), NodeConfig.emptyTemplate(), NodeConfig(server = "vpn.example.com:443"))) {
            assertEquals("quic", node.look)
            assertEquals("browser", node.hello)
            assertFalse(node.obfsEnabled)
            assertEquals("", node.obfsPrefix)
            assertEquals("", node.lookName)
            assertEquals("", node.portHop)
            assertEquals("", node.ports)
            assertTrue(node.pqEnabled)
            val tun = node.toTunnelConfig("00".repeat(32), "10.9.0.42/24")
            assertEquals("quic", tun.look)
            assertEquals("browser", tun.hello)
            assertFalse(tun.obfsEnabled)
            assertEquals("", tun.lookName)
        }

        // 2. Host:port shorthand with domain name gets QUIC-first defaults and NEVER overwrites lookName with server domain
        val domainShort = NodeConfig.parseImport("vpn.example.com:443")
        assertEquals("vpn.example.com:443", domainShort.server)
        assertEquals("vpn.example.com", domainShort.name)
        assertEquals("quic", domainShort.look)
        assertEquals("browser", domainShort.hello)
        assertFalse(domainShort.obfsEnabled)
        assertEquals("", domainShort.lookName, "Must NEVER overwrite lookName with user's server domain!")
        assertEquals("", domainShort.tcpSNI)

        // 3. Domain + look=quic URI with blank sni/lookName preserves 29-site rotation (lookName="")
        val domainQuicUri = NodeConfig.parseImport("tsubasa://pw@vpn.example.com:443?look=quic#Edge")
        assertEquals("quic", domainQuicUri.look)
        assertEquals("", domainQuicUri.lookName)
        assertEquals("", domainQuicUri.tcpSNI)

        // 4. Backward compatibility: already-saved legacy JSON nodes (with explicit obfs_enabled=true and no look key)
        val json = Json { ignoreUnknownKeys = true }
        val legacyObfsJson = """{"id":"legacy-1","name":"OldObfs","server":"198.51.100.4:15300","obfs_enabled":true,"obfs_prefix":"tls"}"""
        val decodedObfs = json.decodeFromString<NodeConfig>(legacyObfsJson)
        assertTrue(decodedObfs.obfsEnabled, "Saved obfs_enabled=true node must stay obfs-enabled")
        assertEquals("tls", decodedObfs.obfsPrefix)
        assertEquals("", decodedObfs.look, "Saved obfs_enabled=true node without look key must NOT turn into look=quic")
        assertEquals("", decodedObfs.hello)

        // Already-saved explicit look="" bare node stays bare
        val savedBareJson = """{"id":"legacy-2","name":"SavedBare","server":"198.51.100.5:15300","obfs_enabled":false,"look":"","hello":""}"""
        val decodedBare = json.decodeFromString<NodeConfig>(savedBareJson)
        assertFalse(decodedBare.obfsEnabled)
        assertEquals("", decodedBare.look)
        assertEquals("", decodedBare.hello)

        // 5. Backward compatibility for imported obfs=tls, look=tls, look=none URIs
        val obfsTls = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:15300?obfs=tls")
        assertTrue(obfsTls.obfsEnabled)
        assertEquals("tls", obfsTls.obfsPrefix)
        assertEquals("", obfsTls.look)

        val lookTls = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:443?look=tls&transport=tcp")
        assertEquals("tls", lookTls.look)
        assertFalse(lookTls.obfsEnabled)
        assertEquals("", lookTls.lookName)

        val lookNone = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:15300?look=none")
        assertEquals("", lookNone.look)
        assertFalse(lookNone.obfsEnabled)
    }

    @Test
    fun portsUriParsingValidationRoundTripAndTunnelConfigWiring() {
        // 1. Valid multi-port URI round-trip
        val n = NodeConfig.parseImport("tsubasa://pw@vpn.example.com:443?look=quic&hello=browser&ports=443,8443#MultiPort")
        assertEquals("443,8443", n.ports)
        assertTrue(n.shareURI.contains("ports=443,8443"), "shareURI must preserve ports=: ${n.shareURI}")
        val round = NodeConfig.parseImport(n.shareURI)
        assertEquals("443,8443", round.ports)
        val tun = n.toTunnelConfig("00".repeat(32), "10.9.0.42/24")
        assertEquals(listOf(443, 8443), tun.serverPorts)

        // 2. Max 8 ports allowed
        val eight = NodeConfig.parseImport("tsubasa://pw@198.51.100.4:443?look=quic&ports=443,8443,444,445,446,447,448,449")
        assertEquals(8, NodeConfig.parsePorts(eight.ports).size)

        // 3. Rejects > 8 ports, duplicate ports, out-of-range ports, non-UDP transport (and never leaks password)
        val secret = "NeverLeakThisPortPw999"
        for (badQuery in listOf(
            "ports=443,443",
            "ports=0,443",
            "ports=443,65536",
            "ports=abc",
            "ports=1,2,3,4,5,6,7,8,9",
            "transport=tcp&ports=443,8443",
            "transport=faketcp&ports=443,8443"
        )) {
            val ex = assertFailsWith<IllegalArgumentException>("Expected failure for $badQuery") {
                NodeConfig.parseImport("tsubasa://$secret@198.51.100.4:443?$badQuery")
            }
            assertFalse(ex.message.orEmpty().contains(secret), "Parser error must never leak password")
        }
    }

    @Test
    fun alsoDomainsAndSinglePassPreResolutionSharedBetweenEngineAndTunExclusions() {
        // 1. also= accepts domain hostnames (both bare host and host:port) alongside IP literals
        val uri = "tsubasa://pw@vpn.example.com:443?look=quic&also=backup.example.com,edge2.example.com:8443,203.0.113.9:15300#DomainAlso"
        val node = NodeConfig.parseImport(uri)
        assertEquals(listOf("backup.example.com", "edge2.example.com:8443", "203.0.113.9:15300"), node.also)
        assertEquals("", node.lookName, "Domain server + also= must leave lookName empty for 29-site rotation")
        val round = NodeConfig.parseImport(node.shareURI)
        assertEquals(node.also, round.also)

        // 2. YamabikoVpnService.preResolveEndpoints resolves each domain ONCE and produces exact shared IP sets + bypassDomains
        val resolveCounts = LinkedHashMap<String, AtomicInteger>()
        val res = YamabikoVpnService.preResolveEndpoints(
            server = node.server,
            also = node.also,
            resolver = { host ->
                resolveCounts.getOrPut(host) { AtomicInteger(0) }.incrementAndGet()
                when (host) {
                    "vpn.example.com" -> listOf(
                        InetAddress.getByName("198.51.100.10"),
                        InetAddress.getByName("2001:db8::10")
                    )
                    "backup.example.com" -> listOf(InetAddress.getByName("198.51.100.11"))
                    "edge2.example.com" -> listOf(InetAddress.getByName("192.0.2.22"))
                    else -> emptyList()
                }
            }
        )

        // Every domain resolved exactly ONCE (zero GeoDNS double-resolution!) and IP literals never hit DNS
        assertEquals(1, resolveCounts["vpn.example.com"]?.get())
        assertEquals(1, resolveCounts["backup.example.com"]?.get())
        assertEquals(1, resolveCounts["edge2.example.com"]?.get())
        assertFalse(resolveCounts.containsKey("203.0.113.9"))

        // Primary & also IPs match exact TUN exclusion sets (Java Inet6Address.hostAddress expands ::)
        assertEquals(
            listOf(InetAddress.getByName("198.51.100.10"), InetAddress.getByName("2001:db8::10")),
            com.theslugger.tsubasa.transport.HostResolver.parseIpStrings(res.primaryIps)
        )
        assertEquals(listOf("198.51.100.11"), res.alsoIps["backup.example.com"])
        assertEquals(listOf("192.0.2.22"), res.alsoIps["edge2.example.com"])
        assertEquals(listOf("203.0.113.9"), res.alsoIps["203.0.113.9"])

        assertEquals(
            setOf(
                SplitRules.parseIPv4HostOrder("198.51.100.10")!!,
                SplitRules.parseIPv4HostOrder("198.51.100.11")!!,
                SplitRules.parseIPv4HostOrder("192.0.2.22")!!,
                SplitRules.parseIPv4HostOrder("203.0.113.9")!!
            ),
            res.excludedV4
        )
        assertEquals(setOf(InetAddress.getByName("2001:db8::10")), res.excludedV6)

        // bypassDomains contains ONLY domain hostnames (lowercased), NOT IP literals
        assertEquals(setOf("vpn.example.com", "backup.example.com", "edge2.example.com"), res.bypassDomains)

        // Anti-regression guardrails
        assertEquals(4064, YamabikoVpnService.ANDROID_HIGH_SPEED_TUN_MTU)
        assertEquals("3.5.8-kotlin", TsubasaEngine.ENGINE_VERSION)
    }
}
