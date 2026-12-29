// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa

import com.theslugger.tsubasa.crypto.Ed25519
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.dht.Bencode
import com.theslugger.tsubasa.dht.DHTNode
import com.theslugger.tsubasa.mesh.MeshAddr
import com.theslugger.tsubasa.mesh.MeshAddrPort
import com.theslugger.tsubasa.mesh.MeshAsk
import com.theslugger.tsubasa.mesh.MeshCert
import com.theslugger.tsubasa.mesh.MeshDir
import com.theslugger.tsubasa.mesh.MeshGiven
import com.theslugger.tsubasa.mesh.MeshGrant
import com.theslugger.tsubasa.mesh.MeshID
import com.theslugger.tsubasa.mesh.MeshKey
import com.theslugger.tsubasa.mesh.MeshKind
import com.theslugger.tsubasa.mesh.MeshLink
import com.theslugger.tsubasa.mesh.MeshMap
import com.theslugger.tsubasa.mesh.MeshNetwork
import com.theslugger.tsubasa.mesh.MeshOwner
import com.theslugger.tsubasa.mesh.MeshPlace
import com.theslugger.tsubasa.mesh.MeshPrefix
import com.theslugger.tsubasa.mesh.MeshQrCode
import com.theslugger.tsubasa.mesh.MeshRecord
import com.theslugger.tsubasa.mesh.MeshRights
import com.theslugger.tsubasa.mesh.MeshText
import com.theslugger.tsubasa.mesh.MeshWhereaboutsCodec
import com.theslugger.tsubasa.mesh.doAsk
import com.theslugger.tsubasa.mesh.runtime.MeshDoor
import com.theslugger.tsubasa.mesh.runtime.MeshExitSpec
import com.theslugger.tsubasa.mesh.runtime.MeshHttpClient
import com.theslugger.tsubasa.mesh.runtime.MeshNetworkState
import com.theslugger.tsubasa.mesh.runtime.MeshRuntime
import com.theslugger.tsubasa.mesh.runtime.MeshStreamAcl
import com.theslugger.tsubasa.mesh.runtime.MeshTalkTokens
import com.theslugger.tsubasa.mesh.runtime.MeshTunRouter
import com.theslugger.tsubasa.mesh.runtime.MeshVia
import com.theslugger.tsubasa.routing.PacketDNSInterceptor
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.stream.StreamConfig
import com.theslugger.tsubasa.stream.StreamConn
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Comprehensive Wave 2 Android Native Mesh (`M0-M7`) verification suite:
 * - Identity, raw-base64url wire lines (`tsubasa-{net,owner,join,share,cert}:`), pairwise PSK
 * - Deterministic rank-ordered CRDT `settle()`, invitations, scoped guest shares, cascading revocation, `10.a.b.c` inside IPs
 * - Pure-Kotlin QR Code generator v1-13 (<=331B)
 * - Read-only BEP 5/43/44 BitTorrent DHT & daily rotating pairwise `Whereabouts`
 * - `*.internal` DNS synthesis (`TTL=30s`) inside `PacketDNSInterceptor`
 * - `TypeVia` strict 1-hop blind relay, `MeshDoor` reflexive NAT consensus, bidirectional `talk` tokens & ACLs
 * - Remote management HTTP/1.1 over `tsubasa:` stream & 60s trial rollback orchestrator
 * - Live two-node UDP `MeshRuntime` handshake, `TypeMap` gossip convergence, and bidirectional `talk`
 * - Byte-for-byte cross-language parity test against local Go `third_party/tsubasa` `v313.05`!
 */
class MeshProtocolTest {

    // 1. Wire lines, identity crypto, cert/record binary codecs & link quantization

    @Test
    fun wireLinesIdentityCertRecordAndPairwisePsk() {
        val owner = MeshOwner.generate()
        val net = owner.net()
        val netLine = net.toString()
        val ownerLine = owner.toString()
        assertTrue(netLine.startsWith("tsubasa-net:"))
        assertTrue(ownerLine.startsWith("tsubasa-owner:"))
        assertFalse(netLine.contains('='), "Raw base64url must not contain padding")
        assertFalse(ownerLine.contains('='))
        assertEquals(net, MeshText.parseNetwork(netLine))
        assertContentEquals(owner.seed, MeshText.parseOwner(ownerLine).seed)

        // Reject padded base64url or wrong prefix
        assertFailsWith<IllegalArgumentException> { MeshText.parseNetwork("tsubasa-owner:AAAA") }
        assertFailsWith<IllegalArgumentException> { MeshText.decodeBase64Url("YWJj=") }

        val keyA = MeshKey.generate()
        val keyB = MeshKey.generate()
        val pskAB = keyA.shared(net, keyB.public)
        val pskBA = keyB.shared(net, keyA.public)
        assertEquals(32, pskAB.size)
        assertContentEquals(pskAB, pskBA, "Pairwise PSK must match from both sides")

        val nowSec = 1_760_000_000L
        val cert = MeshCert(
            rank = 1L,
            serial = nowSec,
            can = MeshRights.OWN,
            key = keyA.public,
            by = MeshID.ZERO,
            name = "alpha-1",
            behind = listOf(MeshPrefix.parse("192.168.50.0/24")!!),
            at = listOf(MeshAddrPort.parse("203.0.113.10:15300")!!),
            only = listOf(MeshGrant(keyB.id(), ":8080"))
        )
        val rawCert = owner.sign(cert)
        val certLine = MeshText.formatCert(rawCert)
        assertTrue(certLine.startsWith("tsubasa-cert:"))
        assertContentEquals(rawCert, MeshText.parseCert(certLine))
        assertTrue(net.signed(MeshCert.CERT_LABEL, rawCert, net.owner))
        val parsedCert = MeshCert.parse(rawCert)
        assertEquals(cert.rank, parsedCert.rank)
        assertEquals(cert.serial, parsedCert.serial)
        assertEquals(cert.can, parsedCert.can)
        assertEquals(cert.key, parsedCert.key)
        assertEquals(cert.name, parsedCert.name)
        assertEquals(cert.behind, parsedCert.behind)
        assertEquals(cert.at, parsedCert.at)
        assertEquals(cert.only, parsedCert.only)

        // Record binary codec & coarse link quantization
        val rec = MeshRecord(
            node = keyA.id(),
            version = 7L,
            at = listOf(
                MeshPlace(MeshAddrPort.parse("198.51.100.2:41234")!!, seen = true, near = false),
                MeshPlace(MeshAddrPort.parse("192.168.1.5:41234")!!, seen = false, near = true)
            ),
            links = listOf(
                MeshLink(keyB.id(), rttMicros = 42_300L, loss = 0.04, rateBytesPerSec = 12_500_000.0, via = true)
            ),
            wants = listOf(keyB.id()),
            runs = "yamabiko 313.05"
        )
        val rawRec = rec.sign(net, keyA)
        assertTrue(net.signed(MeshCert.RECORD_LABEL, rawRec, keyA.public.sign))
        val parsedRec = MeshRecord.parse(rawRec)
        assertEquals(rec.node, parsedRec.node)
        assertEquals(rec.version, parsedRec.version)
        assertEquals(rec.at, parsedRec.at)
        assertEquals(1, parsedRec.links.size)
        assertEquals(42_300L, parsedRec.links[0].rttMicros)
        assertTrue(parsedRec.links[0].via)
        assertTrue(parsedRec.links[0].rateBytesPerSec > 10_000_000.0)
        assertEquals("yamabiko 313.05", parsedRec.runs)
    }

    // 2. Deterministic CRDT settle(), invitations, guest scoping, cascading revocation & 10.a.b.c IPs

    @Test
    fun crdtSettleInvitesGuestSharesRevocationAndInsideIps() {
        val nowMs = 1_760_000_000_000L
        val owner = MeshOwner.generate()
        val net = owner.net()
        val k1 = MeshKey.generate()
        val k2 = MeshKey.generate()
        val k3 = MeshKey.generate()
        val kRelay1 = MeshKey.generate()
        val kRelay2 = MeshKey.generate()
        val kRelay3 = MeshKey.generate()

        val c1 = owner.sign(
            MeshCert(
                rank = 1,
                serial = nowMs / 1000L,
                can = MeshRights.OWN,
                key = k1.public,
                name = "laptop",
                at = listOf(MeshAddrPort.parse("203.0.113.1:15300")!!),
                behind = listOf(MeshPrefix.parse("192.168.10.0/24")!!)
            )
        )
        val map1 = MeshMap.create(net, k1, c1)

        // Admit 3 public relays and a subordinate admin k2 (without MANAGE, testing privilege capping)
        map1.change(
            MeshCert(key = k2.public, name = "workstation", can = MeshRights.OPEN or MeshRights.LEAVE or MeshRights.ADMIT),
            nowMs = nowMs + 1000
        )
        for ((idx, rk) in listOf(kRelay1, kRelay2, kRelay3).withIndex()) {
            map1.change(
                MeshCert(
                    key = rk.public,
                    name = "vps-${idx + 1}",
                    can = MeshRights.SERVES,
                    at = listOf(MeshAddrPort.parse("203.0.113.${10 + idx}:15300")!!)
                ),
                nowMs = nowMs + 2000 + idx * 1000L
            )
        }

        // Workstation (rank 2, lacks MANAGE) admits k3 trying to grant MANAGE + EXIT + RELAY:
        // settle() must strip MANAGE (signer lacks it) while ALLOWING EXIT & RELAY!
        val map2 = MeshMap.create(net, k2, *map1.allMessages().toTypedArray())
        map2.change(
            MeshCert(key = k3.public, name = "laptop", can = MeshRights.OWN or MeshRights.SERVES),
            nowMs = nowMs + 10_000
        )
        // Name collision with rank-1 "laptop" -> deduplicated to "laptop-2"!
        val n3 = map2.node(k3.id())
        assertEquals("laptop-2", n3.cert.name, "Duplicate name must be suffixed -2 for higher-rank node")
        assertEquals(0, n3.cert.can and MeshRights.MANAGE, "Privilege capping must strip MANAGE")
        assertTrue((n3.cert.can and MeshRights.EXIT) != 0, "Admitter may still grant EXIT to servers")
        assertTrue((n3.cert.can and MeshRights.RELAY) != 0, "Admitter may still grant RELAY to servers")

        // Permutation invariance: loading all certs in reverse order yields the EXACT same digest & inside IPs!
        val allMsgs = map2.allMessages()
        val mapRev = MeshMap.create(net, k1, *allMsgs.reversed().toTypedArray())
        assertEquals(map2.digest(), mapRev.digest(), "CRDT settle() must converge identically regardless of arrival order")

        // Deterministic 10.a.b.c inside IPv4 assignment: never 10.9.x.x, .0, or .255
        for (n in map2.nodes()) {
            val ip = assertNotNull(n.inside)
            assertTrue(ip.is4)
            assertEquals(10, ip.bytes[0].toInt() and 0xFF)
            assertNotEquals(9, ip.bytes[1].toInt() and 0xFF)
            val last = ip.bytes[3].toInt() and 0xFF
            assertTrue(last in 1..254)
            assertEquals(ip, mapRev.inside(n.id))
        }

        // Self-signed name/At override (without elevating Can)
        map2.change(
            map2.node(k2.id()).cert.copy(name = "desk-pro", at = listOf(MeshAddrPort.parse("198.51.100.9:15300")!!)),
            nowMs = nowMs + 20_000
        )
        assertEquals("desk-pro", map2.node(k2.id()).cert.name)
        assertEquals(1, map2.node(k2.id()).cert.at.size)

        // Sync map2 back into map1
        map1.load(map2.allMessages(), nowMs + 25_000)
        assertEquals(map1.digest(), map2.digest())

        // 24h 1-machine invitation & earliest-claim race
        val invLine = map1.invite(MeshRights.OWN, nowMs = nowMs + 30_000)
        assertTrue(invLine.startsWith("tsubasa-join:"))
        val raceA = MeshKey.generate()
        val raceB = MeshKey.generate()
        val joinMapA = MeshMap.invited(invLine, raceA).apply { arrive("phone-a", nowMs + 31_000) }
        val joinMapB = MeshMap.invited(invLine, raceB).apply { arrive("phone-b", nowMs + 35_000) }
        // Feed later claim B first, then earlier claim A -> earliest claim A MUST win!
        map1.load(joinMapB.allMessages(), nowMs + 36_000)
        map1.load(joinMapA.allMessages(), nowMs + 37_000)
        assertTrue(map1.knows(raceA.id()), "Earlier invitation claim must win")
        assertFalse(map1.knows(raceB.id()), "Second machine using same 1-machine invite must be rejected")

        // Scoped guest share (`tsubasa-share:`, max 2 relays, isolated from other members)
        val shareLine = map1.invite(
            can = 0,
            only = listOf(MeshGrant(k1.id(), ":8096")),
            nowMs = nowMs + 40_000
        )
        assertTrue(shareLine.startsWith("tsubasa-share:"))
        val kGuest = MeshKey.generate()
        val guestMap = MeshMap.invited(shareLine, kGuest).apply { arrive("friend", nowMs + 41_000) }
        map1.load(guestMap.allMessages(), nowMs + 42_000)
        map1.tidy(nowMs + 43_000)
        assertTrue(map1.node(kGuest.id()).cert.isGuest)
        assertTrue(map1.deal(kGuest.id(), k1.id()), "Guest must deal with granted target")
        // Guest sees at most 2 relays out of 3!
        val visibleRelays = listOf(kRelay1.id(), kRelay2.id(), kRelay3.id()).count { map1.deal(kGuest.id(), it) }
        assertEquals(2, visibleRelays, "Guest must see at most guestRelays=2 relays")
        assertFalse(map1.deal(kGuest.id(), k2.id()), "Guest must NOT deal with unrelated member")
        assertTrue(map1.may(kGuest.id(), MeshKind.ITS_OWN, ":8096"))
        assertFalse(map1.may(kGuest.id(), MeshKind.ITS_OWN, ":22"))
        assertFalse(map1.may(kGuest.id(), MeshKind.ITS_KEEPER, "tsubasa:"))

        // Cascading revocation: revoking k2 would drop k3 unless k3 is in stay!
        val cascade = map1.withOut(k2.id())
        assertTrue(cascade.any { it.id == k3.id() }, "withOut(k2) must report subordinate k3")
        map1.putOut(k2.id(), stay = listOf(k3.id()), nowMs = nowMs + 50_000)
        assertFalse(map1.knows(k2.id()), "k2 must be revoked")
        assertTrue(map1.knows(k3.id()), "Rescued k3 must remain in network under k1's signature")
        assertTrue(map1.outs(nowMs + 51_000).containsKey(k2.id()), "Revoked k2 must remain in Outs tombstone PSK map")
    }

    // 3. Pure-Kotlin QR Code Generator (v1-v13, up to 331B)

    @Test
    fun pureKotlinQrCodeVersions1To13UpTo331Bytes() {
        // QR v1 Level-M byte-mode capacity is 14 bytes; 16 bytes cleanly steps up to v2 (26 bytes)
        val shortQr = MeshQrCode.encode("tsubasa-net:ok")
        assertEquals(1, shortQr.version)
        assertEquals(21, shortQr.size)
        assertEquals(2, MeshQrCode.encode("tsubasa-net:test").version)
        // Verify top-left 7x7 finder pattern dark corners and inner 3x3 dark block
        assertTrue(shortQr[0, 0] && shortQr[6, 0] && shortQr[0, 6] && shortQr[6, 6])
        assertFalse(shortQr[1, 1])
        assertTrue(shortQr[3, 3])
        // Dark module at (8, size - 8)
        assertTrue(shortQr[8, shortQr.size - 8])

        // Realistic 220-byte tsubasa-join: payload
        val invitePayload = "tsubasa-join:" + "A".repeat(207)
        val medQr = MeshQrCode.encode(invitePayload)
        assertTrue(medQr.version in 9..11)
        assertEquals(17 + 4 * medQr.version, medQr.size)

        // Exact max 331-byte v13 Level-M payload
        val maxPayload = "tsubasa-join:" + "B".repeat(331 - "tsubasa-join:".length)
        assertEquals(331, maxPayload.length)
        val v13 = MeshQrCode.encode(maxPayload)
        assertEquals(13, v13.version)
        assertEquals(69, v13.size)

        // 332 bytes must cleanly reject
        assertFailsWith<IllegalArgumentException> {
            MeshQrCode.encode("C".repeat(332))
        }
    }

    // 4. Read-Only BEP 5/43/44 BitTorrent DHT & Daily Rotating Whereabouts

    @Test
    fun dhtReadOnlyBep44AndWhereaboutsDailySlots() {
        val owner = MeshOwner.generate()
        val net = owner.net()
        val kA = MeshKey.generate()
        val kB = MeshKey.generate()
        val cA = owner.sign(MeshCert(rank = 1, serial = 1000, can = MeshRights.OWN, key = kA.public, name = "a"))
        val cB = owner.sign(MeshCert(rank = 2, serial = 1000, can = MeshRights.OWN, key = kB.public, name = "b"))
        val mapA = MeshMap.create(net, kA, cA, cB)
        val mapB = MeshMap.create(net, kB, cA, cB)

        // Mid-day UTC: single slot
        val middayMs = 20_300L * 86_400_000L + 12L * 3_600_000L
        assertEquals(1, MeshWhereaboutsCodec.daysOf(middayMs).size)
        val places = listOf(MeshPlace(MeshAddrPort.parse("198.51.100.77:51820")!!, seen = true))
        val (edPriv, word) = assertNotNull(MeshWhereaboutsCodec.leave(mapA, kB.id(), places, middayMs))
        val spotsB = MeshWhereaboutsCodec.spots(mapB, kA.id(), middayMs)
        assertEquals(1, spotsB.size)
        assertContentEquals(edPriv.copyOfRange(32, 64), spotsB[0], "Sender and receiver must derive identical daily Ed25519 DHT key")
        val decoded = assertNotNull(MeshWhereaboutsCodec.found(mapB, kA.id(), word, middayMs))
        assertEquals(places, decoded.at)
        assertEquals(middayMs, decoded.whenMs)

        // Midnight overlap (01:00 UTC next day): receiver checks BOTH today and yesterday and still decrypts!
        val nextDayEarlyMs = 20_301L * 86_400_000L + 3_600_000L
        assertEquals(2, MeshWhereaboutsCodec.daysOf(nextDayEarlyMs).size)
        val overlapDecoded = assertNotNull(MeshWhereaboutsCodec.found(mapB, kA.id(), word, nextDayEarlyMs))
        assertEquals(places, overlapDecoded.at)

        // Public IPv4 filter blocks RFC1918, CGNAT, loopback, reserved
        assertTrue(Bencode.isPublicIpv4(MeshAddrPort.parse("203.0.113.5:6881")!!))
        assertFalse(Bencode.isPublicIpv4(MeshAddrPort.parse("192.168.1.1:6881")!!))
        assertFalse(Bencode.isPublicIpv4(MeshAddrPort.parse("100.64.0.1:6881")!!))
        assertFalse(Bencode.isPublicIpv4(MeshAddrPort.parse("10.0.0.1:6881")!!))
        assertFalse(Bencode.isPublicIpv4(MeshAddrPort.parse("203.0.113.5:0")!!))

        // In-memory BEP 5/43/44 Put + Get + Reflexive Seen() voting test
        val storedItems = HashMap<String, Triple<ByteArray, Long, ByteArray>>() // kHex -> (v, seq, sig)
        val seenQueries = CopyOnWriteArrayList<ByteArray>()
        val simNodes = (1..4).map { i ->
            MeshAddrPort.parse("203.0.$i.10:6881")!! to ByteArray(20) { (i * 17 + it).toByte() }
        }
        val myObservedIp = byteArrayOf(198.toByte(), 51, 100, 42, 0xCA.toByte(), 0xFE.toByte()) // 198.51.100.42:51966

        lateinit var dht: DHTNode
        dht = DHTNode(
            send = { to, pkt ->
                seenQueries.add(pkt)
                val d = Bencode.dict(pkt) ?: return@DHTNode
                val tid = Bencode.text(d["t"]) ?: return@DHTNode
                val q = String(Bencode.text(d["q"]) ?: return@DHTNode, Charsets.US_ASCII)
                val a = Bencode.dict(d["a"]) ?: return@DHTNode
                // Verify BEP 43 read-only flag ro=1 is present on every query!
                assertEquals(1L, Bencode.number(d["ro"]), "Every outgoing DHT query must set ro=1 (BEP 43)")
                val nodeId = simNodes.first { it.first == to }.second
                val tok = "tok-${to.addr}".toByteArray()
                val resp = ByteArrayOutputStream()
                Bencode.writeAscii(resp, "d2:ip6:")
                resp.write(myObservedIp)
                Bencode.writeAscii(resp, "1:rd2:id20:")
                resp.write(nodeId)
                when (q) {
                    "find_node", "get" -> {
                        val target = Bencode.text(a["target"])!!
                        val kHex = storedItems.keys.firstOrNull { hexStr ->
                            DHTNode.sha1(hexToBytes(hexStr)).contentEquals(target)
                        }
                        if (kHex != null && q == "get") {
                            val (vRaw, seq, sig) = storedItems[kHex]!!
                            Bencode.writeAscii(resp, "1:k32:")
                            resp.write(hexToBytes(kHex))
                            Bencode.writeAscii(resp, "3:seqi${seq}e3:sig64:")
                            resp.write(sig)
                        }
                        Bencode.writeAscii(resp, "5:token")
                        Bencode.writeBytes(resp, tok)
                        if (kHex != null && q == "get") {
                            val (vRaw, _, _) = storedItems[kHex]!!
                            Bencode.writeAscii(resp, "1:v")
                            Bencode.writeBytes(resp, vRaw)
                        }
                    }
                    "put" -> {
                        val k = Bencode.text(a["k"])!!
                        val seq = Bencode.number(a["seq"])!!
                        val sig = Bencode.text(a["sig"])!!
                        val v = Bencode.text(a["v"])!!
                        assertTrue(Ed25519.verify(k, DHTNode.bep44SignedBytes(seq, a["v"]!!), sig))
                        storedItems[toHex(k)] = Triple(v, seq, sig)
                    }
                }
                Bencode.writeAscii(resp, "e1:t4:")
                resp.write(tid)
                Bencode.writeAscii(resp, "1:y1:re")
                dht.take(to, resp.toByteArray())
            },
            initialKnown = simNodes.map { it.first }
        )

        // Incoming query (y=q) is silently consumed (BEP 43)
        assertTrue(dht.take(simNodes[0].first, "d1:ad2:id20:01234567890123456789e1:q4:ping1:t4:abcd1:y1:qe".toByteArray()))

        val kept = dht.put(edPriv, { middayMs to word })
        assertEquals(4, kept, "All 4 simulated DHT nodes must accept BEP 44 signed mutable item")
        val (fetchedWord, fetchedSeq) = dht.get(spotsB[0])
        assertEquals(middayMs, fetchedSeq)
        assertContentEquals(word, fetchedWord)
        assertEquals(MeshAddrPort.parse("198.51.100.42:51966"), dht.seen(), "BEP 5 reflexive IP voting must agree")
    }

    // 5. *.internal DNS synthesis (TTL = 30s) inside PacketDNSInterceptor

    @Test
    fun internalDnsSynthesisAndBareHostnameResolution() {
        val vdns = "10.9.0.254"
        val clientIp = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
        val vdnsIp = SplitRules.parseIPv4HostOrder(vdns)!!
        val targetIp = SplitRules.parseIPv4HostOrder("10.42.7.19")!!
        val delivered = CopyOnWriteArrayList<ByteArray>()
        val tunneled = CopyOnWriteArrayList<ByteArray>()

        val interceptor = PacketDNSInterceptor(
            virtualDNS = vdns,
            meshHostResolver = { q ->
                val low = q.lowercase().trimEnd('.')
                if (low == "tokyo.internal" || low == "tokyo") targetIp else null
            },
            sendToTunnel = { tunneled.add(it) },
            deliverToTUN = { delivered.addAll(it) }
        )
        try {
            // Query A for tokyo.internal
            val q1 = buildDnsQueryPacket(clientIp, 53001, vdnsIp, 0x1234, "tokyo.internal", qtype = 1)
            assertTrue(interceptor.interceptOutboundSingle(q1))
            assertEquals(1, delivered.size)
            assertTrue(tunneled.isEmpty())
            val dnsPayload1 = delivered[0].copyOfRange(28, delivered[0].size)
            val (rcode1, ips1) = PacketDNSInterceptor.extractARecords(dnsPayload1)
            assertEquals(0, rcode1)
            assertEquals(listOf(targetIp), ips1)
            // Verify exact TTL = 30s in answer RR (last 10 bytes = TTL4 + RDLEN2 + IP4)
            val ttl = ((dnsPayload1[dnsPayload1.size - 10].toInt() and 0xFF) shl 24) or
                ((dnsPayload1[dnsPayload1.size - 9].toInt() and 0xFF) shl 16) or
                ((dnsPayload1[dnsPayload1.size - 8].toInt() and 0xFF) shl 8) or
                (dnsPayload1[dnsPayload1.size - 7].toInt() and 0xFF)
            assertEquals(30, ttl, "*.internal synthetic A record TTL must be 30s")

            // Bare single-label query "tokyo"
            delivered.clear()
            val q2 = buildDnsQueryPacket(clientIp, 53002, vdnsIp, 0x5678, "tokyo", qtype = 1)
            assertTrue(interceptor.interceptOutboundSingle(q2))
            assertEquals(1, delivered.size)
            val (_, ips2) = PacketDNSInterceptor.extractARecords(delivered[0].copyOfRange(28, delivered[0].size))
            assertEquals(listOf(targetIp), ips2)

            // AAAA for tokyo.internal -> synthetic empty NOERROR (ANCOUNT = 0)
            delivered.clear()
            val q3 = buildDnsQueryPacket(clientIp, 53003, vdnsIp, 0x9999, "tokyo.internal", qtype = 28)
            assertTrue(interceptor.interceptOutboundSingle(q3))
            assertEquals(1, delivered.size)
            val dnsPayload3 = delivered[0].copyOfRange(28, delivered[0].size)
            val (rcode3, ips3) = PacketDNSInterceptor.extractARecords(dnsPayload3)
            assertEquals(0, rcode3)
            assertTrue(ips3.isEmpty())
        } finally {
            interceptor.stop()
        }
    }

    // 6. TypeVia 1-hop blind relay, MeshDoor consensus, Talk tokens & ACLs

    @Test
    fun typeViaOneHopRelayDoorAgreedTalkTokensAndStreamAcl() {
        val r1 = MeshID(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8))
        val viaAddr = MeshVia.byWay(r1)
        assertTrue(MeshVia.isWay(viaAddr))
        assertEquals(r1, MeshVia.wayOf(viaAddr))
        assertEquals(1, viaAddr.port)
        assertNull(MeshVia.wayOf(MeshAddrPort.parse("203.0.113.1:15300")!!))

        // Strict 1-hop enforcement: VIA_PASSED_ON MUST never be forwarded again!
        val nA = MeshID(byteArrayOf(0xA, 0, 0, 0, 0, 0, 0, 1))
        val nB = MeshID(byteArrayOf(0xB, 0, 0, 0, 0, 0, 0, 2))
        val nG = MeshID(byteArrayOf(0xC, 0, 0, 0, 0, 0, 0, 3))
        val guestAcl = mapOf(nG to setOf(nA))
        assertTrue(MeshVia.canForward(true, nA, nB, 0, guestAcl))
        assertTrue(MeshVia.canForward(true, nA, nB, MeshVia.VIA_TO_MAKER, guestAcl))
        assertFalse(MeshVia.canForward(true, nA, nB, MeshVia.VIA_PASSED_ON, guestAcl), "Already-relayed frame MUST NOT be re-relayed")
        assertFalse(MeshVia.canForward(false, nA, nB, 0, guestAcl), "Non-relay node MUST NOT forward")
        assertTrue(MeshVia.canForward(true, nG, nA, 0, guestAcl), "Guest allowed to reach granted target")
        assertFalse(MeshVia.canForward(true, nG, nB, 0, guestAcl), "Guest blocked from unauthorized node")

        // WayLossCost = 100ms relay ranking picks lower (rtt + loss*100ms) relay
        val owner = MeshOwner.generate()
        val net = owner.net()
        val kSelf = MeshKey.generate()
        val kFastLossy = MeshKey.generate()
        val kClean = MeshKey.generate()
        val kTarget = MeshKey.generate()
        val map = MeshMap.create(net, kSelf, owner.sign(MeshCert(1, 100, MeshRights.OWN, kSelf.public, name = "self")))
        map.change(MeshCert(key = kFastLossy.public, name = "r-lossy", can = MeshRights.SERVES), nowMs = 200_000)
        map.change(MeshCert(key = kClean.public, name = "r-clean", can = MeshRights.SERVES), nowMs = 201_000)
        map.change(MeshCert(key = kTarget.public, name = "target", can = MeshRights.OWN), nowMs = 202_000)
        // Publish records: r-lossy has 20ms+20ms=40ms RTT but 50% loss -> 40 + 50 = 90ms;
        // r-clean has 30ms+30ms=60ms RTT and 0% loss -> 60ms < 90ms!
        map.add(MeshRecord(kSelf.id(), 1, links = listOf(
            MeshLink(kFastLossy.id(), 20_000, 0.50),
            MeshLink(kClean.id(), 30_000, 0.0)
        )).sign(net, kSelf), 203_000)
        map.add(MeshRecord(kFastLossy.id(), 1, links = listOf(MeshLink(kTarget.id(), 20_000, 0.0))).sign(net, kFastLossy), 204_000)
        map.add(MeshRecord(kClean.id(), 1, links = listOf(MeshLink(kTarget.id(), 30_000, 0.0))).sign(net, kClean), 205_000)
        val ranked = MeshVia.rankRelays(map, kTarget.id(), setOf(kFastLossy.id(), kClean.id()))
        assertEquals(2, ranked.size)
        assertEquals(kClean.id(), ranked[0].relayId, "WayLossCost=100ms must prefer clean 60ms path over lossy 90ms effective path")

        // MeshDoor reflexive NAT consensus
        val pubA = MeshAddrPort.parse("203.0.113.9:40001")!!
        val pubB = MeshAddrPort.parse("203.0.113.9:40002")!!
        val lan = MeshAddrPort.parse("192.168.1.2:40001")!!
        assertEquals(pubA, MeshDoor.agreed(mapOf(nA to pubA, nB to pubA, nG to lan)), "Majority public votes agree (ignoring LAN)")
        assertNull(MeshDoor.agreed(mapOf(nA to pubA, nB to pubB)), "Symmetric NAT (conflicting ports) must yield null")

        // Talk token math & MeshExitSpec
        val tok1 = MeshTalkTokens.mainToken(nA, 0x11223344L, nB, 0xAABBCCDDL)
        val tok2 = MeshTalkTokens.mainToken(nB, 0xAABBCCDDL, nA, 0x11223344L)
        assertEquals(tok1, tok2, "Main talk token must be symmetric")
        assertTrue((tok1 and MeshTalkTokens.A_TALK) != 0L)
        assertEquals(0L, tok1 and MeshTalkTokens.BESIDE_IT)
        assertTrue((tok1 and 0xFFL) in 1L..255L)

        val besideTok = MeshTalkTokens.besideOf(0x12345678L)
        assertTrue(MeshTalkTokens.isBeside(besideTok))
        assertTrue(MeshTalkTokens.isOf(besideTok, 0x12345678L))
        assertTrue((besideTok and 0xFFL) in 1L..255L)

        assertEquals(MeshExitSpec("tokyo", null), MeshExitSpec.parse("tokyo.internal"))
        assertEquals(MeshExitSpec("tokyo", "osaka"), MeshExitSpec.parse("osaka>tokyo.internal"))
        assertNull(MeshExitSpec.parse("example.com"))

        // Stream ACL checks
        assertTrue(MeshStreamAcl.authorize(map, kTarget.id(), "tsubasa:"))
        assertTrue(MeshStreamAcl.authorize(map, kTarget.id(), ":8080"))
        assertFalse(MeshStreamAcl.authorize(map, kFastLossy.id(), "tsubasa:"), "Server (SERVES) lacks Manage right")
        assertFalse(MeshStreamAcl.authorize(map, kFastLossy.id(), ":22"), "Server (SERVES) lacks Open right")
    }

    // 7. Remote Management HTTP/1.1 over tsubasa: Stream & 60s Trial Rollback

    @Test
    fun remoteMgmtHttpClientAnd60sTrialRollback() {
        lateinit var clientConn: StreamConn
        lateinit var serverConn: StreamConn
        clientConn = StreamConn(StreamConfig(send = { serverConn.receive(it); true }, isClient = true, idleTimeoutSeconds = 0.0, keepaliveSeconds = 0.0))
        serverConn = StreamConn(StreamConfig(send = { clientConn.receive(it); true }, isClient = false, idleTimeoutSeconds = 0.0, keepaliveSeconds = 0.0))

        val aboutCallCount = AtomicInteger(0)
        val keepReceived = AtomicBoolean(false)
        val serverThread = Thread({
            while (!serverConn.isClosed) {
                val st = try { serverConn.accept(timeoutSeconds = 2.0) } catch (_: Exception) { break }
                Thread {
                    try {
                        if (st.addr == ":") {
                            st.write("""[{"port":8096,"program":"jellyfin","speaks":"http","title":"Jellyfin"}]""".toByteArray())
                            st.closeWrite()
                            st.close()
                            return@Thread
                        }
                        val reqBytes = st.read(16384, timeoutSeconds = 2.0)
                        val reqLine = String(reqBytes, Charsets.UTF_8).lineSequence().firstOrNull().orEmpty()
                        val parts = reqLine.split(' ')
                        val method = parts.getOrNull(0).orEmpty()
                        val path = parts.getOrNull(1).orEmpty()
                        val (status, body) = when {
                            method == "GET" && path == "/v1/about" -> {
                                val n = aboutCallCount.incrementAndGet()
                                if (n == 1) {
                                    "200 OK" to """{"program":"tsubasa-tun","version":"313.04","system":"linux/amd64","began":"boot-1","on_trial":false}"""
                                } else {
                                    "200 OK" to """{"program":"tsubasa-tun","version":"313.05","system":"linux/amd64","began":"boot-2","on_trial":true}"""
                                }
                            }
                            method == "GET" && path == "/v1/update" ->
                                "200 OK" to """{"release":"313.05","newer":true}"""
                            method == "POST" && path == "/v1/update" ->
                                "200 OK" to """{"release":"313.05","trial_ms":5000}"""
                            method == "POST" && path == "/v1/settings/keep" -> {
                                keepReceived.set(true)
                                "200 OK" to "{}"
                            }
                            method == "GET" && path == "/v1/logs" ->
                                "200 OK" to "10:00:00 tsubasa-tun ready\n"
                            else -> "404 Not Found" to "not found"
                        }
                        val wire = "HTTP/1.1 $status\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
                        st.write(wire.toByteArray(Charsets.UTF_8))
                        st.closeWrite()
                    } catch (_: Exception) {
                    } finally {
                        st.close()
                    }
                }.start()
            }
        }).apply { isDaemon = true; start() }

        try {
            val http = MeshHttpClient(
                openKeeperStream = { clientConn.open("tsubasa:") },
                openThingsStream = { clientConn.open(":") },
                isDirectPeer = { true }
            )
            val things = http.getThings("vps-1")
            assertEquals(1, things.size)
            assertEquals(8096, things[0].port)
            assertEquals("Jellyfin", things[0].title)

            val logs = http.getLogs("vps-1")
            assertTrue(logs.contains("tsubasa-tun ready"))

            val upd = http.checkRemoteUpdate("vps-1")
            assertTrue(upd.newer)
            assertEquals("313.05", upd.release)

            val trialRes = http.triggerRemoteUpdateWithTrial("vps-1")
            assertTrue(trialRes.ok, "60s trial update must confirm via /v1/settings/keep: ${trialRes.message}")
            assertEquals("313.05", trialRes.release)
            assertTrue(trialRes.straight)
            assertTrue(keepReceived.get(), "Remote /v1/settings/keep must be called on on_trial=true")

            // Chunked transfer-encoding parser check
            val chunkedRaw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".toByteArray()
            val parsedChunked = MeshHttpClient.parseResponseBytes(chunkedRaw)
            assertEquals(200, parsedChunked.statusCode)
            assertEquals("hello world", parsedChunked.bodyText)
        } finally {
            clientConn.close()
            serverConn.close()
            serverThread.join(1000)
        }
    }

    // 8. Live Two-Node UDP MeshRuntime Handshake, Gossip Sync & Talk Stream

    @Test
    fun liveTwoNodeMeshRuntimeUdpHandshakeGossipAndTalk() {
        val dirA = Files.createTempDirectory("mesh-node-a").toFile()
        val dirB = Files.createTempDirectory("mesh-node-b").toFile()
        val rtA = MeshRuntime(dirA, runsVersion = "yamabiko-test 313.05")
        val rtB = MeshRuntime(dirB, runsVersion = "yamabiko-test 313.05")
        try {
            rtA.setFindEnabled(false)
            rtB.setFindEnabled(false)
            val ownerKey = rtA.createNetwork("node-a")
            assertTrue(ownerKey.startsWith("tsubasa-owner:"))
            rtA.start()
            val portA = rtA.snapshot().localDoorPort
            assertTrue(portA > 0, "Node A UDP door must bind a valid port")

            // Set node-a's static loopback At so node-b's invite points right to node-a's UDP door!
            rtA.doAsk(MeshAsk(doAction = "change", who = "node-a", at = listOf("127.0.0.1:$portA")))
            val invAns = rtA.doAsk(MeshAsk(doAction = "invite", can = "own"))
            assertTrue(invAns.line.startsWith("tsubasa-join:"))

            rtB.join(invAns.line, "node-b")
            rtB.start()

            // Wait up to 8s for live UDP handshake + TypeMap gossip convergence + promotion to ACTIVE
            val deadline = System.currentTimeMillis() + 8_000L
            var converged = false
            while (System.currentTimeMillis() < deadline) {
                val snapA = rtA.snapshot()
                val snapB = rtB.snapshot()
                if (snapA.state == MeshNetworkState.ACTIVE &&
                    snapB.state == MeshNetworkState.ACTIVE &&
                    snapA.peers.size == 2 &&
                    snapB.peers.size == 2 &&
                    snapA.peers.all { it.online } &&
                    snapB.peers.all { it.online }
                ) {
                    converged = true
                    break
                }
                Thread.sleep(150)
            }
            assertTrue(converged, "Live two-node UDP MeshRuntime must complete handshake & gossip convergence (A=${rtA.snapshot()}, B=${rtB.snapshot()})")

            // Verify *.internal DNS resolution works on both nodes
            assertNotNull(rtB.resolveInternalHost("node-a.internal"))
            assertNotNull(rtA.resolveInternalHost("node-b.internal"))

            // Open a live HTTP/1.1 request over a real tsubasa: talk stream from B -> A!
            val about = rtB.httpClient().getAbout("node-a")
            assertEquals("yamabiko", about.program)
            assertEquals("313.05", about.version)
        } finally {
            rtA.stop()
            rtB.stop()
            dirA.deleteRecursively()
            dirB.deleteRecursively()
        }
    }

    // 9. Exact Byte-Level Parity Against Local Go `third_party/tsubasa/mesh` (`v313.05`)

    @Test
    fun exactByteParityWithGoThirdPartyTsubasaMesh() {
        val goExe = listOf("/opt/homebrew/bin/go", "/usr/local/go/bin/go", "/usr/bin/go")
            .firstOrNull { File(it).canExecute() }
        assertNotNull(goExe, "Go toolchain must be available for live v313.05 wire parity verification")
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        var tsubasaGoDir: File? = null
        while (dir != null) {
            val cand = File(dir, "third_party/tsubasa")
            if (File(cand, "go.mod").exists()) {
                tsubasaGoDir = cand
                break
            }
            dir = dir.parentFile
        }
        assertNotNull(tsubasaGoDir, "third_party/tsubasa/go.mod not found walking up from ${System.getProperty("user.dir")}")

        // Deterministic seeds so both Go and Kotlin produce identical Ed25519/X25519 keys, certs, records, digests, IPs, and DHT spots!
        val ownerSeed = ByteArray(32) { (0x10 + it).toByte() }
        val seedA = ByteArray(32) { (0x40 + it).toByte() }
        val seedB = ByteArray(32) { (0x80 + it).toByte() }
        val nowSec = 1_760_000_000L
        val nowMs = nowSec * 1000L

        val owner = MeshOwner(ownerSeed)
        val net = owner.net()
        val keyA = MeshKey.fromSeed(seedA)
        val keyB = MeshKey.fromSeed(seedB)

        val certA = owner.sign(
            MeshCert(
                rank = 1,
                serial = nowSec,
                can = MeshRights.OWN,
                key = keyA.public,
                name = "alpha",
                behind = listOf(MeshPrefix.parse("192.168.10.0/24")!!),
                at = listOf(MeshAddrPort.parse("203.0.113.10:15300")!!)
            )
        )
        val mapA = MeshMap.create(net, keyA, certA)
        mapA.change(
            MeshCert(key = keyB.public, name = "beta", can = MeshRights.SERVES),
            nowMs = nowMs + 5_000L
        )
        val certB = mapA.allMessages().last()
        val recA = MeshRecord(
            node = keyA.id(),
            version = 1,
            at = listOf(MeshPlace(MeshAddrPort.parse("198.51.100.1:40000")!!, seen = true, moves = true)),
            links = listOf(MeshLink(keyB.id(), rttMicros = 25_000L, loss = 0.02, rateBytesPerSec = 5_000_000.0, via = false)),
            runs = "yamabiko 313.70"
        ).sign(net, keyA)
        mapA.add(recA, nowMs + 6_000L)

        val pskKotlin = keyA.shared(net, keyB.public)
        val inviteKotlin = mapA.invite(MeshRights.SERVES, nowMs = nowMs + 10_000L)
        val shareKotlin = mapA.invite(0, listOf(MeshGrant(keyA.id(), ":8080")), nowMs = nowMs + 11_000L)
        val (edPrivKotlin, wordKotlin) = assertNotNull(
            MeshWhereaboutsCodec.leave(mapA, keyB.id(), listOf(MeshPlace(MeshAddrPort.parse("203.0.113.55:12345")!!, seen = true, moves = true)), nowMs + 12_000L)
        )
        val mapB = MeshMap.create(net, keyB, certA, certB)
        val spotPubKotlin = MeshWhereaboutsCodec.spots(mapB, keyA.id(), nowMs + 12_000L).first()
        assertContentEquals(edPrivKotlin.copyOfRange(32, 64), spotPubKotlin)

        // Create a temporary Go module outside third_party/ pointing to third_party/tsubasa via replace (read-only)
        val tmpGoDir = Files.createTempDirectory("go-mesh-parity").toFile()
        try {
            File(tmpGoDir, "go.mod").writeText(
                """
                module paritycheck

                go 1.27.5

                require github.com/AFK-in-RL/tsubasa v0.0.0

                replace github.com/AFK-in-RL/tsubasa => ${tsubasaGoDir.absolutePath}
                """.trimIndent()
            )
            File(tmpGoDir, "main.go").writeText(
                """
                package main

                import (
                    "encoding/hex"
                    "fmt"
                    "net/netip"
                    "os"
                    "time"

                    "github.com/AFK-in-RL/tsubasa/mesh"
                )

                func mustHex(s string) []byte {
                    b, err := hex.DecodeString(s)
                    if err != nil { panic(err) }
                    return b
                }

                func main() {
                    owner, err := mesh.ParseOwner(os.Args[1])
                    if err != nil { panic(err) }
                    netw, err := mesh.ParseNetwork(os.Args[2])
                    if err != nil { panic(err) }
                    if owner.Net().String() != netw.String() { panic("owner/net mismatch") }

                    kA, err := mesh.KeyOf(mustHex(os.Args[3]))
                    if err != nil { panic(err) }
                    kB, err := mesh.KeyOf(mustHex(os.Args[4]))
                    if err != nil { panic(err) }

                    certA, err := mesh.ParseCert(os.Args[5])
                    if err != nil { panic(err) }
                    certB, err := mesh.ParseCert(os.Args[6])
                    if err != nil { panic(err) }
                    recA := mustHex(os.Args[7])

                    // Load Kotlin-signed certs & record into Go mesh.Map
                    m, err := mesh.New(netw, kA, certA, certB)
                    if err != nil { panic(err) }
                    if _, err := m.Add(recA, time.Unix(1760000006, 0)); err != nil { panic(err) }

                    // Also verify Go parses Kotlin-generated tsubasa-join: and tsubasa-share: lines!
                    tmpDir, _ := os.MkdirTemp("", "go-join-*")
                    defer os.RemoveAll(tmpDir)
                    if err := mesh.Dir(tmpDir).Join(os.Args[8], "go-joiner"); err != nil { panic(err) }
                    if _, err := mesh.Dir(tmpDir).Open(time.Unix(1760000015, 0)); err != nil { panic(err) }

                    tmpDir2, _ := os.MkdirTemp("", "go-share-*")
                    defer os.RemoveAll(tmpDir2)
                    if err := mesh.Dir(tmpDir2).Join(os.Args[9], "go-guest"); err != nil { panic(err) }
                    if _, err := mesh.Dir(tmpDir2).Open(time.Unix(1760000015, 0)); err != nil { panic(err) }

                    // Verify Go decrypts Kotlin-sealed Whereabouts word using Go Spots!
                    mB, err := mesh.New(netw, kB, certA, certB)
                    if err != nil { panic(err) }
                    word := mustHex(os.Args[10])
                    nowT := time.Unix(1760000012, 0)
                    spots := mB.Spots(kA.Public().ID(), nowT)
                    wb, err := mB.Found(kA.Public().ID(), word, nowT)
                    if err != nil { panic(err) }
                    if len(wb.At) != 1 || wb.At[0].Addr != netip.MustParseAddrPort("203.0.113.55:12345") || !wb.At[0].Seen || !wb.At[0].Moves {
                        panic("whereabouts mismatch")
                    }

                    psk, err := kA.Shared(netw, kB.Public())
                    if err != nil { panic(err) }
                    d := m.Digest()
                    fmt.Printf("ID_A=%s\nID_B=%s\nPSK=%s\nDIGEST=%s\nIN_A=%s\nIN_B=%s\nSPOT=%s\n",
                        kA.Public().ID().String(),
                        kB.Public().ID().String(),
                        hex.EncodeToString(psk),
                        hex.EncodeToString(d[:]),
                        m.Inside(kA.Public().ID()).String(),
                        m.Inside(kB.Public().ID()).String(),
                        hex.EncodeToString(spots[0]),
                    )
                }
                """.trimIndent()
            )

            // Also compute Kotlin digest BEFORE invite mutations for exact comparison with Go's (certA, certB, recA) map
            val kotlinCheckMap = MeshMap.create(net, keyA, certA, certB)
            kotlinCheckMap.add(recA, nowMs + 6_000L)

            val pb = ProcessBuilder(
                goExe, "run", ".",
                owner.toString(),
                net.toString(),
                toHex(seedA),
                toHex(seedB),
                MeshText.formatCert(certA),
                MeshText.formatCert(certB),
                toHex(recA),
                inviteKotlin,
                shareKotlin,
                toHex(wordKotlin)
            ).directory(tmpGoDir).redirectErrorStream(true)
            val proc = pb.start()
            val output = proc.inputStream.bufferedReader().readText()
            assertTrue(proc.waitFor(60, TimeUnit.SECONDS), "Go parity check timed out: $output")
            assertEquals(0, proc.exitValue(), "Go v313.05 parity check failed:\n$output")

            val kv = output.lines().mapNotNull { line ->
                val eq = line.indexOf('=')
                if (eq > 0) line.substring(0, eq) to line.substring(eq + 1).trim() else null
            }.toMap()

            assertEquals(kv["ID_A"], keyA.id().toHex(), "Node A ID must match Go bit-for-bit")
            assertEquals(kv["ID_B"], keyB.id().toHex(), "Node B ID must match Go bit-for-bit")
            assertEquals(kv["PSK"], toHex(pskKotlin), "Pairwise PSK must match Go bit-for-bit")
            assertEquals(kv["DIGEST"], kotlinCheckMap.digest().toHex(), "CRDT Map Digest must match Go bit-for-bit")
            assertEquals(kv["IN_A"], kotlinCheckMap.inside(keyA.id()).toString(), "Inside IPv4 A must match Go bit-for-bit")
            assertEquals(kv["IN_B"], kotlinCheckMap.inside(keyB.id()).toString(), "Inside IPv4 B must match Go bit-for-bit")
            assertEquals(kv["SPOT"], toHex(spotPubKotlin), "DHT daily Ed25519 spot pubkey must match Go bit-for-bit")
        } finally {
            tmpGoDir.deleteRecursively()
        }
    }

    // 10. LIVE Kotlin MeshRuntime <-> REAL Go v313.05 `interopserver -mesh` Over UDP!

    @Test
    fun liveKotlinMeshRuntimeJoinsRealGoInteropServerMesh() {
        val goExe = listOf("/opt/homebrew/bin/go", "/usr/local/go/bin/go", "/usr/bin/go")
            .firstOrNull { File(it).canExecute() }
        assertNotNull(goExe, "Go toolchain must be available for live Go interopserver -mesh test")
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        var tsubasaGoDir: File? = null
        while (dir != null) {
            val cand = File(dir, "third_party/tsubasa")
            if (File(cand, "tools/interopserver/main.go").exists()) {
                tsubasaGoDir = cand
                break
            }
            dir = dir.parentFile
        }
        assertNotNull(tsubasaGoDir, "third_party/tsubasa/tools/interopserver not found")

        val proc = ProcessBuilder(goExe, "run", "./tools/interopserver", "-mesh")
            .directory(tsubasaGoDir)
            .redirectErrorStream(false)
            .start()
        val kotlinMeshDir = Files.createTempDirectory("kotlin-live-go-mesh").toFile()
        val rt = MeshRuntime(kotlinMeshDir, runsVersion = "yamabiko-kotlin 313.05")
        try {
            val infoLine = proc.inputStream.bufferedReader().readLine()
                ?: throw AssertionError("Go interopserver -mesh exited early: ${proc.errorStream.bufferedReader().readText()}")
            fun jsonStr(key: String): String =
                Regex("\"$key\":\"([^\"]+)\"").find(infoLine)?.groupValues?.get(1)
                    ?: throw AssertionError("Missing $key in interopserver output: $infoLine")
            val joinLine = jsonStr("mesh_join_line")
            val shareLine = jsonStr("mesh_share_line")
            val goNodeId = jsonStr("mesh_node_id")
            assertTrue(joinLine.startsWith("tsubasa-join:"))
            assertTrue(shareLine.startsWith("tsubasa-share:"))

            // Join the real Go v313.05 mesh server over live UDP!
            rt.setFindEnabled(false)
            rt.join(joinLine, "android-live")
            rt.start()

            val deadline = System.currentTimeMillis() + 12_000L
            var joinedAndActive = false
            while (System.currentTimeMillis() < deadline) {
                val snap = rt.snapshot()
                val goPeer = snap.peers.firstOrNull { it.id == goNodeId }
                if (snap.state == MeshNetworkState.ACTIVE && goPeer != null && goPeer.online && goPeer.direct) {
                    joinedAndActive = true
                    break
                }
                Thread.sleep(150)
            }
            val finalSnap = rt.snapshot()
            assertTrue(
                joinedAndActive,
                "Kotlin MeshRuntime must complete live 1-RTT PQ UDP handshake, TypeMap gossip, and permanent promotion against real Go v313.05 server! snap=$finalSnap"
            )
            val goPeer = assertNotNull(finalSnap.peers.firstOrNull { it.id == goNodeId })
            assertEquals("interop-mesh", goPeer.name)
            assertEquals("interop-mesh.internal", goPeer.fqdn)
            assertTrue(goPeer.isExit && goPeer.isRelay)
            assertNotNull(rt.resolveInternalHost("interop-mesh.internal"))
            // Also verify `:` Things stream over real Go <-> Kotlin MeshTalk succeeds cleanly!
            val things = rt.httpClient().getThings("interop-mesh")
            assertNotNull(things)
        } finally {
            rt.stop()
            proc.destroyForcibly()
            kotlinMeshDir.deleteRecursively()
        }
    }

    // 11. v313.70 Mesh Parity: MeshPlace.moves (bit 2), DHTNode.seenAddresses/again, agreed/doorAt/sees,
    //     losses("network"|"other"|"routers"), seldom=true, v313.43 PSK guard, extractJoinOrShare, runs="yamabiko 313.70"

    @Test
    fun v31370MeshMovesDhtAgainAgreedLossesPskGuardAndCliExtract() {
        val owner = MeshOwner.generate()
        val net = owner.net()
        val kA = MeshKey.generate()
        val kB = MeshKey.generate()
        val nowMs = 1_760_000_000_000L

        // 1. MeshPlace.moves (bit 2, how & 4 != 0) encode/decode in MeshRecord & MeshWhereaboutsCodec
        val pStatic = MeshPlace(MeshAddrPort.parse("203.0.113.10:15300")!!, seen = false, near = false, moves = false)
        val pSymNat = MeshPlace(MeshAddrPort.parse("198.51.100.9:43210")!!, seen = true, near = false, moves = true)
        val pLan = MeshPlace(MeshAddrPort.parse("192.168.1.25:43210")!!, seen = false, near = true, moves = false)
        val rec = MeshRecord(
            node = kA.id(),
            version = 3L,
            at = listOf(pStatic, pSymNat, pLan),
            runs = "yamabiko 313.70"
        )
        val parsedRec = MeshRecord.parse(rec.sign(net, kA))
        assertEquals(listOf(pStatic, pSymNat, pLan), parsedRec.at)
        assertTrue(parsedRec.at[1].seen && parsedRec.at[1].moves && !parsedRec.at[1].near)
        assertEquals("yamabiko 313.70", parsedRec.runs)

        val certA = owner.sign(MeshCert(1, nowMs / 1000L, MeshRights.OWN, kA.public, name = "a"))
        val certB = owner.sign(MeshCert(2, nowMs / 1000L, MeshRights.OWN, kB.public, name = "b"))
        val mapA = MeshMap.create(net, kA, certA, certB).apply { setFinds(true) }
        val mapB = MeshMap.create(net, kB, certA, certB)
        val (_, wbWord) = assertNotNull(MeshWhereaboutsCodec.leave(mapA, kB.id(), listOf(pSymNat, pLan), nowMs))
        val wbFound = assertNotNull(MeshWhereaboutsCodec.found(mapB, kA.id(), wbWord, nowMs))
        assertEquals(listOf(pSymNat, pLan), wbFound.at)
        assertTrue(wbFound.at[0].moves)

        // 2. MeshText.extractJoinOrShare + isInvite/isShare/isJoinOrShare + MeshDir.join with CLI wrapper
        val invLine = mapA.invite(MeshRights.SERVES, nowMs = nowMs + 1000L)
        val cliWrapped = "sudo tsubasa-tun mesh join /etc/tsubasa/mesh '$invLine'\n"
        assertEquals(invLine, MeshText.extractJoinOrShare(cliWrapped))
        assertTrue(MeshText.isInvite(cliWrapped))
        assertTrue(MeshText.isJoinOrShare(cliWrapped))
        assertFalse(MeshText.isShare(cliWrapped))

        val shareLine = mapA.invite(0, listOf(MeshGrant(kA.id(), ":8080")), nowMs = nowMs + 2000L)
        val wrappedShare = "tsubasa-tun mesh join /etc/tsubasa/mesh $shareLine"
        assertEquals(shareLine, MeshText.extractJoinOrShare(wrappedShare))
        assertTrue(MeshText.isShare(wrappedShare))
        assertTrue(MeshText.isJoinOrShare(wrappedShare))

        val tmpJoinDir = Files.createTempDirectory("mesh-cli-join").toFile()
        try {
            val dir = MeshDir(tmpJoinDir)
            dir.join(cliWrapped, "srv-1")
            assertNotNull(dir.open(nowMs + 3000L))
        } finally {
            tmpJoinDir.deleteRecursively()
        }

        // 3. DHTNode.seenAddresses() (most recent first) & DHTNode.again() round-robin (FEW=4, MUTE=3)
        val pubKey = kA.public.sign
        val targetSha1 = DHTNode.sha1(pubKey)
        val simKeepers = (1..6).map { i ->
            MeshAddrPort.parse("198.51.$i.10:6881")!! to ByteArray(20) { (i * 11 + it).toByte() }
        }
        val silentSet = HashSet<MeshAddrPort>()
        var storedWord: ByteArray? = null
        var storedSeq = 0L
        var storedSig: ByteArray? = null
        val queriedOrder = ArrayList<MeshAddrPort>()
        var respPort = 41000

        lateinit var dht: DHTNode
        dht = DHTNode(
            send = { to, pkt ->
                queriedOrder.add(to)
                if (silentSet.contains(to)) return@DHTNode
                val d = Bencode.dict(pkt) ?: return@DHTNode
                val tid = Bencode.text(d["t"]) ?: return@DHTNode
                val q = String(Bencode.text(d["q"]) ?: return@DHTNode, Charsets.US_ASCII)
                val nid = simKeepers.first { it.first == to }.second
                respPort += 1
                val ip6 = byteArrayOf(203.toByte(), 0, 113, 55, (respPort ushr 8).toByte(), (respPort and 0xFF).toByte())
                val resp = ByteArrayOutputStream()
                Bencode.writeAscii(resp, "d2:ip6:")
                resp.write(ip6)
                Bencode.writeAscii(resp, "1:rd2:id20:")
                resp.write(nid)
                if (q == "get" && storedWord != null && storedSig != null) {
                    Bencode.writeAscii(resp, "1:k32:")
                    resp.write(pubKey)
                    Bencode.writeAscii(resp, "3:seqi${storedSeq}e3:sig64:")
                    resp.write(storedSig!!)
                }
                Bencode.writeAscii(resp, "5:token3:tok")
                if (q == "get" && storedWord != null && storedSig != null) {
                    Bencode.writeAscii(resp, "1:v")
                    Bencode.writeBytes(resp, storedWord!!)
                }
                Bencode.writeAscii(resp, "e1:t4:")
                resp.write(tid)
                Bencode.writeAscii(resp, "1:y1:re")
                dht.take(to, resp.toByteArray())
            },
            initialKnown = simKeepers.map { it.first }
        )

        // Initial get returns None (nothing published yet) AND populates nearest keepers cache for again()!
        assertFailsWith<DHTNode.DHTException.None> { dht.get(pubKey) }
        val seenList = dht.seenAddresses()
        assertTrue(seenList.size >= 6)
        // Most recent response port is first!
        assertTrue(seenList[0].port > seenList.last().port, "seenAddresses() must be most recent first")

        // Now publish an item on the simulated keepers and call again() — must query only FEW=4 keepers!
        storedWord = "fresh-word".toByteArray()
        storedSeq = 123456L
        val encodedV = Bencode.encodeBytes(storedWord!!)
        storedSig = Ed25519.sign(kA.signPrivate64, DHTNode.bep44SignedBytes(storedSeq, encodedV))
        queriedOrder.clear()
        val (againVal, againSeq) = dht.again(pubKey)
        assertContentEquals(storedWord, againVal)
        assertEquals(storedSeq, againSeq)
        assertEquals(DHTNode.FEW, queriedOrder.size, "again() must query only FEW=4 cached keepers")

        // Mute all 6 keepers -> after enough rounds every keeper exceeds MUTE=3 and again() throws Alone
        storedWord = null
        silentSet.addAll(simKeepers.map { it.first })
        assertFailsWith<DHTNode.DHTException.Alone> { dht.again(pubKey) }

        // 4. MeshRuntime.agreed, doorAt, sees (symmetric NAT moves=true + LAN Near), losses (15s), seldom=true, runs="yamabiko 313.70", v313.43 PSK guard
        val symAddrs = listOf(
            MeshAddrPort.parse("203.0.113.55:41001")!!,
            MeshAddrPort.parse("203.0.113.55:41002")!!,
            MeshAddrPort.parse("203.0.113.55:41003")!!,
            MeshAddrPort.parse("203.0.113.55:41004")!!
        )
        val ag = assertNotNull(MeshRuntime.agreed(symAddrs))
        assertEquals(MeshAddr.parse("203.0.113.55"), ag.at.addr)
        assertEquals(4, ag.says)
        assertEquals(1, ag.port)

        val rtDir = Files.createTempDirectory("mesh-v31370-rt").toFile()
        val rt = MeshRuntime(rtDir)
        try {
            assertTrue(rt.seldom, "Android MeshRuntime must default seldom=true to save battery")
            rt.createNetwork("phone")
            val snapInit = rt.snapshot()
            assertEquals("yamabiko 313.70", snapInit.peers.first { it.isSelf }.runs)

            // Add a second peer with no static At so DHT tracks it as missed
            val inst = assertNotNull(rt.ownerInstanceForTest())
            inst.map.change(MeshCert(key = kB.public, name = "peer-b", can = MeshRights.OWN), nowMs = nowMs)

            // Symmetric NAT DHT observations -> sees() stores dhtSeen with moves=true & publishes it
            inst.sees(symAddrs, nowMs)
            val dSeen = assertNotNull(inst.dhtSeen)
            assertTrue(dSeen.seen && dSeen.moves)
            assertEquals(MeshAddr.parse("203.0.113.55"), dSeen.addr.addr)
            assertEquals(dSeen, inst.doorAt())
            assertTrue(inst.myPlaces.any { it.seen && it.moves && it.addr.addr == dSeen.addr.addr })

            // When peer-b publishes symmetric NAT same public IP + LAN Near IP in DHT, meetTargetsLocked picks peer-b's LAN IP!
            inst.missesLocked(nowMs)
            val mEntry = assertNotNull(inst.missed[kB.id()])
            val peerLan = MeshAddrPort.parse("192.168.1.99:51234")!!
            mEntry.at = listOf(
                MeshPlace(MeshAddrPort.parse("203.0.113.55:52001")!!, seen = true, moves = true),
                MeshPlace(peerLan, near = true)
            )
            val targets = inst.meetTargetsLocked(kB.id())
            assertTrue(targets.contains(peerLan), "Symmetric NAT peers behind same public IP must discover LAN Near IP")

            // losses(now): empty before 15s; "routers" after 15s with symmetric NAT and no mutual IPv6
            assertTrue(inst.losses(nowMs + 14_999L).isEmpty(), "losses must be empty before 15s")
            assertEquals(MeshRuntime.LOST_ROUTERS, inst.losses(nowMs + 15_000L)[kB.id()])

            // "other" when peer has not published whereabouts yet
            mEntry.at = emptyList()
            assertEquals(MeshRuntime.LOST_OTHER, inst.losses(nowMs + 15_000L)[kB.id()])

            // "network" when dhtAlone is true (also populates snapshot.selfLost and peer.lost)
            inst.dhtAlone = true
            mEntry.sinceMs = System.currentTimeMillis() - 20_000L
            assertEquals(MeshRuntime.LOST_NET, inst.losses(System.currentTimeMillis())[kB.id()])
            val snapLost = rt.snapshot()
            assertEquals(MeshRuntime.LOST_NET, snapLost.selfLost)
            assertEquals(MeshRuntime.LOST_NET, snapLost.peers.first { it.name == "peer-b" }.lost)

            // v313.43 invitation-PSK isolation guard: wrong/invitation PSK rejected even when map.isIn() is true
            val realPsk = assertNotNull(inst.map.shared(kB.id()))
            val fakeInvitePsk = ByteArray(32) { 0x5A }
            assertTrue(inst.canTalkOnSession(kB.id(), realPsk))
            assertFalse(inst.canTalkOnSession(kB.id(), fakeInvitePsk))

            // Bug 2 fix: same-LAN Near peer is dialed (and prioritized ahead of Seen!) even when `mine` is non-empty
            inst.localSubnetsProvider = { listOf(MeshAddr.parse("192.168.200.10")!! to 24) }
            val sameLanPeer = MeshAddrPort.parse("192.168.200.42:40001")!!
            val otherLanPeer = MeshAddrPort.parse("10.88.0.5:40001")!!
            val wanPeer = MeshAddrPort.parse("198.51.100.77:51000")!!
            // Peer only has Near LAN address (no Seen/At) while Android already knows its own public WAN IP (`mine` non-empty)
            mEntry.at = listOf(MeshPlace(sameLanPeer, near = true))
            val lanOnlyTargets = inst.meetTargetsLocked(kB.id())
            assertEquals(listOf(sameLanPeer), lanOnlyTargets, "Same-LAN Near peer must be dialed even when mine is non-empty")

            // When peer has both Seen WAN and same-LAN Near, Near must be prioritized FIRST
            mEntry.at = listOf(
                MeshPlace(wanPeer, seen = true),
                MeshPlace(sameLanPeer, near = true)
            )
            val prioritized = inst.meetTargetsLocked(kB.id())
            assertEquals(listOf(sameLanPeer, wanPeer), prioritized, "Same-LAN Near address must be tried ahead of Seen WAN")

            // Unrelated foreign private subnet must NOT be dialed when mine is non-empty and not behind same WAN IP
            mEntry.at = listOf(MeshPlace(otherLanPeer, near = true))
            assertTrue(inst.meetTargetsLocked(kB.id()).isEmpty(), "Foreign private LAN must not be dialed")
        } finally {
            rt.stop()
            rtDir.deleteRecursively()
        }
    }

    @Test
    fun liveTwoNodeMeshPqHandshakeGossipKeeperAndIcmpIpStreamRoundTrip() {
        // Test BOTH 2-RTT PQ (useInPiecesOnDial=false, matching non-InPieces Mac/iOS/Windows peers)
        // and 1-RTT InPieces PQ (default) end-to-end across two live MeshRuntime instances over UDP!
        for (useInPieces in listOf(false, true)) {
            val dirA = Files.createTempDirectory("mesh-live-a-$useInPieces").toFile()
            val dirB = Files.createTempDirectory("mesh-live-b-$useInPieces").toFile()
            val rtA = MeshRuntime(dirA, runsVersion = "yamabiko 313.70")
            val rtB = MeshRuntime(dirB, runsVersion = "yamabiko 313.70")
            var routerA: MeshTunRouter? = null
            var routerB: MeshTunRouter? = null
            try {
                rtA.setFindEnabled(false)
                rtB.setFindEnabled(false)
                rtA.createNetwork("node-a")
                rtA.start()

                val instA = assertNotNull(rtA.ownerInstanceForTest())
                instA.useInPiecesOnDial = useInPieces
                val portA = instA.door.localPort
                assertTrue(portA > 0, "Node A UDP door must be bound")

                // Advertise Node A's loopback door address so Node B dials it directly over UDP
                val now = System.currentTimeMillis()
                rtA.doAsk(
                    MeshAsk(doAction = "change", who = "node-a", at = listOf("127.0.0.1:$portA")),
                    nowMs = now
                )

                val inv = rtA.doAsk(
                    MeshAsk(doAction = "invite", can = "own", at = listOf("127.0.0.1:$portA")),
                    nowMs = now
                )
                assertTrue(inv.line.startsWith("tsubasa-join:"), "Invite failed: $inv")

                rtB.join(inv.line, "node-b", nowMs = now)
                val instB = assertNotNull(rtB.ownerInstanceForTest())
                instB.useInPiecesOnDial = useInPieces
                rtB.start()

                // Wait for invite -> bootstrap PQ -> TypeMap admission -> permanent pairwise PQ -> FieldHave + convergence!
                val deadline = System.currentTimeMillis() + 12_000L
                var converged = false
                while (System.currentTimeMillis() < deadline) {
                    val sA = rtA.snapshot()
                    val sB = rtB.snapshot()
                    if (sA.state == MeshNetworkState.ACTIVE &&
                        sB.state == MeshNetworkState.ACTIVE &&
                        sA.peers.size == 2 &&
                        sB.peers.size == 2 &&
                        sA.peers.all { it.online } &&
                        sB.peers.all { it.online } &&
                        sA.digestHex == sB.digestHex
                    ) {
                        converged = true
                        break
                    }
                    Thread.sleep(100)
                }
                assertTrue(
                    converged,
                    "2-node Mesh (useInPieces=$useInPieces) failed to converge: A=${rtA.snapshot()} B=${rtB.snapshot()}"
                )

                // Verify tsubasa: HTTP /v1/about succeeds over PQ-upgraded Talk stream
                val about = rtB.httpClient().getAbout("node-a")
                assertEquals("yamabiko", about.program)
                assertEquals("313.70", about.version)

                // Verify `"ip:"` ICMP Echo Request -> Echo Reply round-trip through MeshTunRouter!
                val adapterA = SplitRules.parseIPv4HostOrder("10.9.0.11")!!
                val adapterB = SplitRules.parseIPv4HostOrder("10.9.0.22")!!
                val insideA = SplitRules.parseIPv4HostOrder(rtA.snapshot().selfInsideIp)!!
                val insideB = SplitRules.parseIPv4HostOrder(rtB.snapshot().selfInsideIp)!!

                val tunAInbox = CopyOnWriteArrayList<ByteArray>()
                val tunBInbox = CopyOnWriteArrayList<ByteArray>()
                val reqLatch = CountDownLatch(1)
                val repLatch = CountDownLatch(1)

                routerA = MeshTunRouter(
                    runtime = rtA,
                    tunMTU = 1280,
                    deliverToTUN = { pkts ->
                        tunAInbox.addAll(pkts)
                        repLatch.countDown()
                    },
                    adapterIp4 = adapterA
                )
                routerB = MeshTunRouter(
                    runtime = rtB,
                    tunMTU = 1280,
                    deliverToTUN = { pkts ->
                        tunBInbox.addAll(pkts)
                        reqLatch.countDown()
                    },
                    adapterIp4 = adapterB
                )

                val pingPayload = "yamabiko-icmp-$useInPieces".toByteArray(Charsets.UTF_8)
                val echoReq = buildIcmpv4EchoPacket(
                    srcIp4 = adapterA,
                    dstIp4 = insideB,
                    icmpType = 8,
                    id = 0x1234,
                    seq = 1,
                    payload = pingPayload
                )
                assertTrue(routerA.interceptOutbound(echoReq), "MeshTunRouter must capture ICMP to mesh peer")
                assertTrue(reqLatch.await(5, TimeUnit.SECONDS), "Node B did not receive ICMP Echo Request over ip: stream")

                val gotReq = tunBInbox.first()
                assertEquals(1, gotReq[9].toInt() and 0xFF, "Delivered packet must be ICMPv4")
                assertEquals(insideA, readU32BE(gotReq, 12), "Outbound srcIP must be rewritten from adapterA to insideA")
                assertEquals(adapterB, readU32BE(gotReq, 16), "Inbound dstIP must be rewritten from insideB to adapterB")
                assertEquals(0, ipv4HeaderChecksum(gotReq), "Rewritten IPv4 header checksum on Node B must be valid")
                assertEquals(8, gotReq[20].toInt() and 0xFF, "ICMP type must be Echo Request (8)")
                assertContentEquals(pingPayload, gotReq.copyOfRange(28, gotReq.size))

                // Simulate Node B kernel replying to ICMP Echo Request
                val echoReply = buildIcmpv4EchoPacket(
                    srcIp4 = adapterB,
                    dstIp4 = insideA,
                    icmpType = 0,
                    id = 0x1234,
                    seq = 1,
                    payload = pingPayload
                )
                assertTrue(routerB.interceptOutbound(echoReply), "Node B MeshTunRouter must forward ICMP Echo Reply")
                assertTrue(repLatch.await(5, TimeUnit.SECONDS), "Node A did not receive ICMP Echo Reply over ip: stream")

                val gotRep = tunAInbox.first()
                assertEquals(1, gotRep[9].toInt() and 0xFF)
                assertEquals(insideB, readU32BE(gotRep, 12), "Reply srcIP must be insideB")
                assertEquals(adapterA, readU32BE(gotRep, 16), "Reply dstIP must be rewritten back to adapterA")
                assertEquals(0, ipv4HeaderChecksum(gotRep), "Rewritten IPv4 header checksum on Node A must be valid")
                assertEquals(0, gotRep[20].toInt() and 0xFF, "ICMP type must be Echo Reply (0)")
                assertContentEquals(pingPayload, gotRep.copyOfRange(28, gotRep.size))
            } finally {
                routerA?.stop()
                routerB?.stop()
                rtA.stop()
                rtB.stop()
                dirA.deleteRecursively()
                dirB.deleteRecursively()
            }
        }
    }

    // ---- Test Helpers ----

    private fun readU32BE(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFFL) shl 24) or
            ((b[off + 1].toLong() and 0xFFL) shl 16) or
            ((b[off + 2].toLong() and 0xFFL) shl 8) or
            (b[off + 3].toLong() and 0xFFL)

    private fun ipv4HeaderChecksum(pkt: ByteArray): Int {
        var sum = 0
        var i = 0
        while (i < 20) {
            sum += ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
            i += 2
        }
        while ((sum ushr 16) != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.inv() and 0xFFFF
    }

    private fun buildIcmpv4EchoPacket(
        srcIp4: Long,
        dstIp4: Long,
        icmpType: Int,
        id: Int,
        seq: Int,
        payload: ByteArray
    ): ByteArray {
        val total = 20 + 8 + payload.size
        val b = ByteArray(total)
        b[0] = 0x45
        b[2] = ((total ushr 8) and 0xFF).toByte()
        b[3] = (total and 0xFF).toByte()
        b[6] = 0x40
        b[8] = 64
        b[9] = 1
        b[12] = ((srcIp4 ushr 24) and 0xFFL).toByte()
        b[13] = ((srcIp4 ushr 16) and 0xFFL).toByte()
        b[14] = ((srcIp4 ushr 8) and 0xFFL).toByte()
        b[15] = (srcIp4 and 0xFFL).toByte()
        b[16] = ((dstIp4 ushr 24) and 0xFFL).toByte()
        b[17] = ((dstIp4 ushr 16) and 0xFFL).toByte()
        b[18] = ((dstIp4 ushr 8) and 0xFFL).toByte()
        b[19] = (dstIp4 and 0xFFL).toByte()
        val ipCs = ipv4HeaderChecksum(b)
        b[10] = ((ipCs ushr 8) and 0xFF).toByte()
        b[11] = (ipCs and 0xFF).toByte()

        b[20] = icmpType.toByte()
        b[21] = 0
        b[24] = ((id ushr 8) and 0xFF).toByte()
        b[25] = (id and 0xFF).toByte()
        b[26] = ((seq ushr 8) and 0xFF).toByte()
        b[27] = (seq and 0xFF).toByte()
        System.arraycopy(payload, 0, b, 28, payload.size)

        var sum = 0
        var i = 20
        while (i + 1 < total) {
            sum += ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < total) sum += (b[i].toInt() and 0xFF) shl 8
        while ((sum ushr 16) != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        val icmpCs = sum.inv() and 0xFFFF
        b[22] = ((icmpCs ushr 8) and 0xFF).toByte()
        b[23] = (icmpCs and 0xFF).toByte()
        return b
    }

    private fun buildDnsQueryPacket(
        srcIp: Long,
        srcPort: Int,
        dstIp: Long,
        txId: Int,
        name: String,
        qtype: Int
    ): ByteArray {
        val dns = ByteArrayOutputStream(64)
        dns.write((txId ushr 8) and 0xFF)
        dns.write(txId and 0xFF)
        dns.write(0x01); dns.write(0x00) // RD=1
        dns.write(0x00); dns.write(0x01) // QDCOUNT=1
        dns.write(0x00); dns.write(0x00)
        dns.write(0x00); dns.write(0x00)
        dns.write(0x00); dns.write(0x00)
        for (label in name.split('.')) {
            val lb = label.toByteArray(Charsets.UTF_8)
            dns.write(lb.size)
            dns.write(lb)
        }
        dns.write(0)
        dns.write((qtype ushr 8) and 0xFF); dns.write(qtype and 0xFF)
        dns.write(0x00); dns.write(0x01) // IN
        return PacketDNSInterceptor.buildIPv4UDP(srcIp, srcPort, dstIp, 53, dns.toByteArray())
    }

    private fun toHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    private fun hexToBytes(s: String): ByteArray {
        val out = ByteArray(s.length / 2)
        for (i in out.indices) {
            out[i] = ((Character.digit(s[i * 2], 16) shl 4) or Character.digit(s[i * 2 + 1], 16)).toByte()
        }
        return out
    }
}
