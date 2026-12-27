// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh.runtime

import com.theslugger.tsubasa.mesh.MeshAddr
import com.theslugger.tsubasa.mesh.MeshAddrPort
import com.theslugger.tsubasa.mesh.MeshID
import com.theslugger.tsubasa.mesh.MeshMap
import com.theslugger.tsubasa.mesh.MeshRights
import com.theslugger.tsubasa.wire.FrameCodec

/**
 * 1-hop blind relay helpers matching Go `third_party/tsubasa/relay/via.go`.
 *
 * - Synthetic virtual path address: `byWay(R) = [fd 76 69 61 00 00 00 00 || R[0..7]]:1`.
 * - Strict 1-hop limit: `VIA_PASSED_ON (0x02)` prevents any frame from being relayed twice.
 * - Relay selection ranks relays with direct paths to both self and target by:
 *   `cost(R) = rtt(self, R) + rtt(R, target) + (loss(self, R) + loss(R, target)) * 100ms`.
 */
object MeshVia {
    const val VIA_TO_MAKER: Int = FrameCodec.VIA_TO_MAKER     // 1 << 0
    const val VIA_PASSED_ON: Int = FrameCodec.VIA_PASSED_ON   // 1 << 1
    const val WAY_ROOM: Int = 80
    const val WAY_LOSS_COST_MICROS: Long = 100_000L           // 100 ms
    const val MAX_WAYS: Int = 2

    private val PREFIX = byteArrayOf(0xFD.toByte(), 'v'.code.toByte(), 'i'.code.toByte(), 'a'.code.toByte(), 0, 0, 0, 0)

    /** Synthetic IPv6 address `[fd76:6961::R]:1` identifying a path through relay [relayId]. */
    fun byWay(relayId: MeshID): MeshAddrPort {
        val raw = ByteArray(16)
        System.arraycopy(PREFIX, 0, raw, 0, 8)
        System.arraycopy(relayId.bytes, 0, raw, 8, 8)
        return MeshAddrPort(MeshAddr.fromBytes(raw)!!, 1)
    }

    /** Extracts the relay [MeshID] from a synthetic `byWay` address, or `null` if not a relay path. */
    fun wayOf(addr: MeshAddrPort): MeshID? {
        val b = addr.addr.bytes
        if (b.size != 16) return null
        for (i in 0 until 8) {
            if (b[i] != PREFIX[i]) return null
        }
        return MeshID(b.copyOfRange(8, 16))
    }

    fun isWay(addr: MeshAddrPort): Boolean = wayOf(addr) != null

    /**
     * Checks guest ACL before forwarding `TypeVia` from [a] to [b] (`relay/via.go:between`).
     * [guests] maps each guest ID (or revoked/expired tombstone ID mapped to emptySet) to its allowed peers.
     */
    fun between(a: MeshID, b: MeshID, guests: Map<MeshID, Set<MeshID>>): Boolean {
        if (guests.isEmpty()) return true
        guests[a]?.let { allowed -> if (!allowed.contains(b)) return false }
        guests[b]?.let { allowed -> if (!allowed.contains(a)) return false }
        return true
    }

    data class RankedRelay(val relayId: MeshID, val costMicros: Long, val rttMicros: Long)

    /**
     * Selects up to [maxWays] (`MAX_WAYS = 2`) lowest-cost `Relay` nodes having direct sessions
     * to both `self` and [target], matching Go `relay/via.go:ways`.
     */
    fun rankRelays(
        map: MeshMap,
        target: MeshID,
        directPeers: Set<MeshID>,
        maxWays: Int = MAX_WAYS
    ): List<RankedRelay> {
        val selfId = map.self
        val candidates = ArrayList<RankedRelay>()
        for (n in map.nodes()) {
            if (n.id == target || n.id == selfId) continue
            if ((n.cert.can and (MeshRights.RELAY or MeshRights.REVOKED or MeshRights.INVITED)) != MeshRights.RELAY) continue
            if (!directPeers.contains(n.id)) continue
            val leg1 = map.way(selfId, n.id) ?: continue
            val leg2 = map.way(n.id, target) ?: continue
            if (leg1.via || leg2.via) continue
            val rttTotal = leg1.rttMicros + leg2.rttMicros
            val lossPenalty = ((leg1.loss + leg2.loss) * WAY_LOSS_COST_MICROS.toDouble()).toLong()
            candidates.add(RankedRelay(n.id, rttTotal + lossPenalty, rttTotal))
        }
        candidates.sortWith(compareBy<RankedRelay>({ it.costMicros }, { it.relayId }))
        return candidates.take(maxWays)
    }

    /**
     * Evaluates whether a received `TypeVia` frame may be forwarded:
     * returns `false` if already relayed (`VIA_PASSED_ON` set — strict 1-hop enforcement),
     * if this node does not hold `Relay` rights, or if guest ACL [between] rejects it.
     */
    fun canForward(
        thisNodeRelays: Boolean,
        from: MeshID,
        target: MeshID,
        how: Int,
        guests: Map<MeshID, Set<MeshID>>
    ): Boolean {
        if ((how and VIA_PASSED_ON) != 0) return false
        if (!thisNodeRelays) return false
        return between(from, target, guests)
    }
}
