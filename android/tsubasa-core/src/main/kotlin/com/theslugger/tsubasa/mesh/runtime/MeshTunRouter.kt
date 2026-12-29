// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh.runtime

import com.theslugger.tsubasa.routing.PacketDNSInterceptor
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.stream.LocalTCPBridge
import com.theslugger.tsubasa.stream.TsubasaStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Layer-3 IPv4 TUN router bridging Android VPN packets into [MeshRuntime] streams:
 * - Intercepts TCP/UDP/ICMP traffic targeting mesh node `10.a.b.c` inside IPs and `Behind` CIDRs
 * - Optionally intercepts all public internet TCP/UDP traffic when a [MeshExitSpec] (`NAME.internal`
 *   or `BY>NAME.internal`) is active!
 */
class MeshTunRouter(
    private val runtime: MeshRuntime,
    tunMTU: Int,
    virtualDNSIP: Long = 0L,
    remoteDNSIP: Long = 0x0101_0101L,
    @Volatile var activeExit: MeshExitSpec? = null,
    private val enforceBlockRules: Boolean = true,
    private val deliverToTUN: (List<ByteArray>) -> Unit,
    private val onByteCount: ((Long, Long) -> Unit)? = null,
    private val adapterIp4: Long = 0x0A09_002AL
) {
    private data class UdpFlowKey(val srcIp: Long, val srcPort: Int, val dstIp: Long, val dstPort: Int)

    private class UdpFlow(
        val key: UdpFlowKey,
        val pipe: MeshDatagramPipe,
        @Volatile var lastActiveMs: Long = System.currentTimeMillis()
    )

    private val stopped = AtomicBoolean(false)
    private val udpFlows = ConcurrentHashMap<UdpFlowKey, UdpFlow>()
    private val udpExec = Executors.newCachedThreadPool { r ->
        Thread(r, "yamabiko-mesh-udp").apply { isDaemon = true }
    }
    private val sweepExec = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "yamabiko-mesh-udp-sweep").apply { isDaemon = true }
    }

    val bytesUp = AtomicLong(0L)
    val bytesDown = AtomicLong(0L)

    private val tcpBridge = LocalTCPBridge(
        tunMTU = tunMTU,
        virtualDNSIP = virtualDNSIP,
        remoteDNSIP = remoteDNSIP,
        openStream = { addr -> openTcpStreamForTarget(addr) },
        deliverToTUN = deliverToTUN,
        onByteCount = { up, down ->
            bytesUp.addAndGet(up)
            bytesDown.addAndGet(down)
            onByteCount?.invoke(up, down)
        }
    )

    init {
        runtime.setWholePacketSink(adapterIp4) { pkt ->
            if (!stopped.get()) {
                bytesDown.addAndGet(pkt.size.toLong())
                onByteCount?.invoke(0L, pkt.size.toLong())
                deliverToTUN(listOf(pkt))
            }
        }
        sweepExec.scheduleAtFixedRate({
            val cutoff = System.currentTimeMillis() - 60_000L
            val it = udpFlows.entries.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (e.value.lastActiveMs < cutoff) {
                    it.remove()
                    try { e.value.pipe.close() } catch (_: Exception) {}
                }
            }
        }, 30L, 30L, TimeUnit.SECONDS)
    }

    /**
     * Attempts to route an outbound IPv4 packet through the mesh (either to a peer's `10.a.b.c` / `Behind`
     * address, or to the internet if [activeExit] is configured).
     * Returns `true` if captured by mesh, `false` if it should continue to the classic single-node tunnel.
     */
    fun interceptOutbound(pkt: ByteArray): Boolean {
        if (stopped.get() || pkt.size < 20) return false
        if (((pkt[0].toInt() ushr 4) and 0x0F) != 4) return false
        val dstIp4 = readU32(pkt, 16)
        val route = runtime.routeInsideAddress(dstIp4)
        val exit = activeExit
        if (route == null && exit == null) return false

        val proto = pkt[9].toInt() and 0xFF
        return when (proto) {
            6 -> tcpBridge.interceptOutboundSingle(pkt, allowNewStreams = true, enforceBlockRules = enforceBlockRules && route == null)
            17 -> handleOutboundUdp(pkt, dstIp4, route, exit)
            else -> {
                if (route != null) {
                    bytesUp.addAndGet(pkt.size.toLong())
                    onByteCount?.invoke(pkt.size.toLong(), 0L)
                    runtime.sendWholePacket(route.peerId, pkt, route.networkKey.ifEmpty { null })
                    true
                } else {
                    false
                }
            }
        }
    }

    private fun openTcpStreamForTarget(addr: String): TsubasaStream {
        val colon = addr.lastIndexOf(':')
        if (colon <= 0) throw IllegalArgumentException("mesh: invalid target $addr")
        val host = addr.substring(0, colon)
        val port = addr.substring(colon + 1)
        val ip4 = SplitRules.parseIPv4HostOrder(host)
        if (ip4 != null) {
            val route = runtime.routeInsideAddress(ip4)
            if (route != null) {
                val target = if (route.isBehind) addr else ":$port"
                return runtime.openStream(route.peerName, target, route.networkKey.ifEmpty { null })
            }
        }
        val exit = activeExit ?: throw IllegalStateException("mesh: 未配置活动出口节点")
        return runtime.openExitStream(exit, addr)
    }

    private fun handleOutboundUdp(
        pkt: ByteArray,
        dstIp4: Long,
        route: MeshRouteTarget?,
        exit: MeshExitSpec?
    ): Boolean {
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || pkt.size < ihl + 8) return false
        val udpLen = readU16(pkt, ihl + 4)
        if (udpLen < 8 || ihl + udpLen > pkt.size) return false
        val srcIp4 = readU32(pkt, 12)
        val srcPort = readU16(pkt, ihl)
        val dstPort = readU16(pkt, ihl + 2)
        val payload = pkt.copyOfRange(ihl + 8, ihl + udpLen)

        val key = UdpFlowKey(srcIp4, srcPort, dstIp4, dstPort)
        val flow = udpFlows[key] ?: openUdpFlow(key, route, exit) ?: return false
        flow.lastActiveMs = System.currentTimeMillis()
        bytesUp.addAndGet(payload.size.toLong())
        onByteCount?.invoke(payload.size.toLong(), 0L)
        try {
            flow.pipe.send(payload)
        } catch (_: Exception) {
            udpFlows.remove(key)
            try { flow.pipe.close() } catch (_: Exception) {}
        }
        return true
    }

    private fun openUdpFlow(
        key: UdpFlowKey,
        route: MeshRouteTarget?,
        exit: MeshExitSpec?
    ): UdpFlow? {
        if (udpFlows.size >= 256) return null
        val dstStr = ipv4String(key.dstIp)
        val stream = try {
            if (route != null) {
                val target = if (route.isBehind) "udp:$dstStr:${key.dstPort}" else "udp::${key.dstPort}"
                runtime.openStream(route.peerName, target, route.networkKey.ifEmpty { null })
            } else if (exit != null) {
                runtime.openExitStream(exit, "udp:$dstStr:${key.dstPort}")
            } else return null
        } catch (_: Exception) {
            return null
        }
        val pipe = MeshDatagramPipe(stream) { 1100 }
        val flow = UdpFlow(key, pipe)
        val prev = udpFlows.putIfAbsent(key, flow)
        if (prev != null) {
            try { pipe.close() } catch (_: Exception) {}
            return prev
        }
        try {
            udpExec.execute {
                try {
                    while (!stopped.get()) {
                        val reply = pipe.receive(timeoutSeconds = 60.0)
                        if (reply.isEmpty()) break
                        flow.lastActiveMs = System.currentTimeMillis()
                        bytesDown.addAndGet(reply.size.toLong())
                        onByteCount?.invoke(0L, reply.size.toLong())
                        val ipPkt = PacketDNSInterceptor.buildIPv4UDP(
                            srcIP = key.dstIp,
                            srcPort = key.dstPort,
                            dstIP = key.srcIp,
                            dstPort = key.srcPort,
                            payload = reply
                        )
                        deliverToTUN(listOf(ipPkt))
                    }
                } catch (_: Exception) {
                } finally {
                    udpFlows.remove(key, flow)
                    try { pipe.close() } catch (_: Exception) {}
                }
            }
        } catch (_: Exception) {
            udpFlows.remove(key, flow)
            try { pipe.close() } catch (_: Exception) {}
            return null
        }
        return flow
    }

    fun stop() {
        if (!stopped.compareAndSet(false, true)) return
        runtime.setWholePacketSink(adapterIp4, null)
        tcpBridge.stop()
        for (f in udpFlows.values) {
            try { f.pipe.close() } catch (_: Exception) {}
        }
        udpFlows.clear()
        sweepExec.shutdownNow()
        udpExec.shutdownNow()
    }

    private fun readU16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun readU32(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFFL) shl 24) or
            ((b[off + 1].toLong() and 0xFFL) shl 16) or
            ((b[off + 2].toLong() and 0xFFL) shl 8) or
            (b[off + 3].toLong() and 0xFFL)

    private fun ipv4String(ip: Long): String =
        "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"
}
