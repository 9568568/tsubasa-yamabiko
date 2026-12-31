// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.transport

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.mimic.MimicClientHandshake
import com.theslugger.tsubasa.obfs.ObfsMode
import com.theslugger.tsubasa.obfs.Obfuscator
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import kotlin.math.roundToInt

enum class NodeProbeStatus {
    REACHABLE,
    UNREACHABLE,
    UNANSWERED_FAKETCP,
    SKIPPED_FAKETCP
}

data class NodeProbeResult(
    val status: NodeProbeStatus,
    val rttMs: Int? = null,
    val detail: String = ""
)

/**
 * Non-root-safe UDP/TCP reachability & RTT prober matching upstream `yamabiko` `/nodes` behavior:
 * - Never attempts raw Fake-TCP sockets.
 * - Probes Fake-TCP nodes over UDP when `look` is empty (servers commonly accept UDP alongside);
 *   marks unanswered Fake-TCP nodes cleanly as [NodeProbeStatus.UNANSWERED_FAKETCP] rather than dead.
 * - Skips Fake-TCP nodes with `look` set (e.g. `look=tls` over Fake-TCP) cleanly as [NodeProbeStatus.SKIPPED_FAKETCP].
 * - Protects probe sockets when an active `VpnService` is running so probes never loop through TUN.
 */
object NodeProber {
    private const val DEFAULT_TIMEOUT_MS = 3500L

    fun probe(
        server: String,
        pskHex: String,
        transport: String = "auto",
        obfsEnabled: Boolean = true,
        obfsPrefix: String = "",
        look: String = "",
        lookName: String = "",
        hello: String = "",
        tcpSNI: String = "",
        tcpInsecure: Boolean = false,
        serverPorts: List<Int> = emptyList(),
        timeoutMs: Long = DEFAULT_TIMEOUT_MS,
        dnsResolver: ((String) -> List<InetAddress>)? = null,
        udpProtector: ((DatagramSocket) -> Boolean)? = null,
        tcpProtector: ((Socket) -> Boolean)? = null
    ): NodeProbeResult {
        val ep = ServerEndpoint.parse(server)
            ?: return NodeProbeResult(NodeProbeStatus.UNREACHABLE, detail = "无效地址")
        val psk = ConfigParsers.decodeHex(pskHex)
            ?: return NodeProbeResult(NodeProbeStatus.UNREACHABLE, detail = "密钥无效")
        if (psk.size != TsubasaCrypto.PSK_SIZE) {
            return NodeProbeResult(NodeProbeStatus.UNREACHABLE, detail = "密钥长度无效")
        }

        val tr = transport.trim().lowercase().ifEmpty { "auto" }
        val effLook = look.trim().lowercase()
        val cover = lookName.trim().ifEmpty { tcpSNI.trim() }
        val isFakeTCP = tr == "faketcp" || tr == "faketcp-auto"

        // Upstream rule: Fake-TCP with explicit look (e.g. look=tls) cannot be probed over bare UDP.
        if (isFakeTCP && effLook.isNotEmpty() && effLook != "quic") {
            return NodeProbeResult(NodeProbeStatus.SKIPPED_FAKETCP, detail = "Fake-TCP 未测")
        }

        // Pure TCP/TLS node (not Fake-TCP): probe via TCP/TLS handshake directly.
        if (tr == "tcp" || (effLook == "tls" && !isFakeTCP)) {
            return probeTCP(ep, psk, effLook, cover, hello, tcpInsecure, timeoutMs, dnsResolver, tcpProtector)
        }

        // UDP / auto / Fake-TCP (over UDP without raw sockets):
        val portsToTry = serverPorts.filter { it in 1..65535 }.distinct().ifEmpty { listOf(ep.port) }
        val perPortMs = if (portsToTry.size > 1) maxOf(1000L, timeoutMs / portsToTry.size) else timeoutMs
        var lastRes = NodeProbeResult(NodeProbeStatus.UNREACHABLE, detail = "超时")
        for (p in portsToTry) {
            val udpRes = probeUDP(ServerEndpoint(ep.host, p), psk, obfsEnabled, obfsPrefix, effLook, cover, hello, perPortMs, dnsResolver, udpProtector)
            if (udpRes.status == NodeProbeStatus.REACHABLE) return udpRes
            lastRes = udpRes
        }
        if (isFakeTCP) {
            return NodeProbeResult(NodeProbeStatus.UNANSWERED_FAKETCP, detail = "Fake-TCP 未响应")
        }
        return lastRes
    }

    private fun probeUDP(
        ep: ServerEndpoint,
        psk: ByteArray,
        obfsEnabled: Boolean,
        obfsPrefix: String,
        look: String,
        lookName: String,
        hello: String,
        timeoutMs: Long,
        dnsResolver: ((String) -> List<InetAddress>)?,
        udpProtector: ((DatagramSocket) -> Boolean)?
    ): NodeProbeResult {
        val addr = try {
            HostResolver.resolve(ep.host, dnsResolver = dnsResolver).first()
        } catch (e: Exception) {
            return NodeProbeResult(NodeProbeStatus.UNREACHABLE, detail = "DNS 失败")
        }

        val sock = DatagramSocket()
        try {
            udpProtector?.invoke(sock)
            sock.connect(InetSocketAddress(addr, ep.port))
            val deadlineNanos = System.nanoTime() + timeoutMs * 1_000_000L
            val serverKey = "${ep.host}:${ep.port}"

            if (look == "quic") {
                val canonicalServer = Sites.formatAddrPort(addr, ep.port)
                val effectiveSite = lookName.ifEmpty { Sites.default.names("", psk, canonicalServer, 0).first() }
                val oneKey = HelloCache.shouldUseOneKey(serverKey, hello)
                val (hs, flight) = MimicClientHandshake.start(psk, effectiveSite, oneKey = oneKey)
                try {
                    val startNanos = System.nanoTime()
                    for (d in flight) sock.send(DatagramPacket(d, d.size))
                    var nextRetry = startNanos + 400_000_000L
                    val buf = ByteArray(2048)
                    val pkt = DatagramPacket(buf, buf.size)
                    while (System.nanoTime() < deadlineNanos) {
                        val now = System.nanoTime()
                        if (now >= nextRetry) {
                            for (d in hs.resend()) sock.send(DatagramPacket(d, d.size))
                            nextRetry = now + 800_000_000L
                        }
                        val remMs = maxOf(1, minOf(100, ((minOf(nextRetry, deadlineNanos) - System.nanoTime()) / 1_000_000L).toInt()))
                        try {
                            sock.soTimeout = remMs
                            pkt.length = buf.size
                            sock.receive(pkt)
                        } catch (_: SocketTimeoutException) {
                            continue
                        }
                        if (pkt.length <= 0) continue
                        val sess = try {
                            hs.receive(buf.copyOf(pkt.length))
                        } catch (_: TsubasaCryptoException.UnsupportedVersion) {
                            return NodeProbeResult(NodeProbeStatus.UNREACHABLE, detail = "版本不兼容")
                        } catch (_: Exception) {
                            continue
                        }
                        if (sess != null) {
                            HelloCache.recordSuccess(serverKey, sess.peerAnnounced(TsubasaCrypto.CAP_TWO_KEYS))
                            val rtt = maxOf(1, ((System.nanoTime() - startNanos) * 1e-6).roundToInt())
                            return NodeProbeResult(NodeProbeStatus.REACHABLE, rttMs = rtt)
                        }
                    }
                    HelloCache.recordUnanswered(serverKey)
                    return NodeProbeResult(NodeProbeStatus.UNREACHABLE, detail = "超时")
                } finally {
                    hs.destroy()
                }
            }

            val shaper = if (obfsEnabled) Obfuscator(psk, ObfsMode.wireAdaptive(obfsPrefix, "udp")) else null
            // Strip CapPQ on probes so servers never spend ML-KEM-768 work on RTT checks (`v313_proto_spec.md` §1.3).
            val probeCaps = TsubasaCrypto.CAPABILITIES and TsubasaCrypto.CAP_PQ.inv()
            val initiator = TsubasaInitiator(psk, caps = probeCaps)
            val hello = initiator.makeHello()
            val wireHello = shaper?.wrap(hello) ?: hello
            val startNanos = System.nanoTime()
            sock.send(DatagramPacket(wireHello, wireHello.size))
            var nextRetry = startNanos + 500_000_000L
            val buf = ByteArray(2048)
            val pkt = DatagramPacket(buf, buf.size)
            while (System.nanoTime() < deadlineNanos) {
                val now = System.nanoTime()
                if (now >= nextRetry) {
                    sock.send(DatagramPacket(wireHello, wireHello.size))
                    nextRetry = now + 1_000_000_000L
                }
                val remMs = maxOf(1, minOf(100, ((minOf(nextRetry, deadlineNanos) - System.nanoTime()) / 1_000_000L).toInt()))
                try {
                    sock.soTimeout = remMs
                    pkt.length = buf.size
                    sock.receive(pkt)
                } catch (_: SocketTimeoutException) {
                    continue
                }
                if (pkt.length <= 0) continue
                val unwrapped = if (shaper != null) {
                    shaper.unwrap(buf, 0, pkt.length) ?: continue
                } else {
                    buf.copyOf(pkt.length)
                }
                try {
                    initiator.finish(unwrapped)
                    val rtt = maxOf(1, ((System.nanoTime() - startNanos) * 1e-6).roundToInt())
                    return NodeProbeResult(NodeProbeStatus.REACHABLE, rttMs = rtt)
                } catch (_: TsubasaCryptoException.AuthFailed) {
                    continue
                } catch (_: TsubasaCryptoException.ShortPacket) {
                    continue
                } catch (_: TsubasaCryptoException.UnsupportedVersion) {
                    return NodeProbeResult(NodeProbeStatus.UNREACHABLE, detail = "版本不兼容")
                } catch (_: Exception) {
                    continue
                }
            }
            return NodeProbeResult(NodeProbeStatus.UNREACHABLE, detail = "超时")
        } catch (e: Exception) {
            return NodeProbeResult(NodeProbeStatus.UNREACHABLE, detail = "不可达")
        } finally {
            try { sock.close() } catch (_: Exception) {}
        }
    }

    private fun probeTCP(
        ep: ServerEndpoint,
        psk: ByteArray,
        look: String,
        sni: String,
        hello: String,
        insecure: Boolean,
        timeoutMs: Long,
        dnsResolver: ((String) -> List<InetAddress>)?,
        tcpProtector: ((Socket) -> Boolean)?
    ): NodeProbeResult {
        val startNanos = System.nanoTime()
        return try {
            val res = TCPTLSStream.dialAndHandshake(
                endpoint = ep,
                psk = psk,
                sni = sni,
                insecure = insecure,
                look = look,
                lookName = sni,
                hello = hello,
                pqEnabled = false,
                protector = tcpProtector,
                makeLink = { sess, rtt -> com.theslugger.tsubasa.link.TsubasaLink(sess).apply { setHandshakeRTT(rtt) } },
                onMessage = {},
                onDisconnect = {},
                connectTimeoutMs = timeoutMs.toInt().coerceIn(1000, 6000),
                dnsResolver = dnsResolver
            )
            res.stream.close()
            val rtt = maxOf(1, ((System.nanoTime() - startNanos) * 1e-6).roundToInt())
            NodeProbeResult(NodeProbeStatus.REACHABLE, rttMs = rtt)
        } catch (_: Exception) {
            NodeProbeResult(NodeProbeStatus.UNREACHABLE, detail = "超时")
        }
    }
}
