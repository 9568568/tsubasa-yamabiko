// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mesh.runtime

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaResponder
import com.theslugger.tsubasa.crypto.TsubasaSession
import com.theslugger.tsubasa.dht.DHTNode
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.mesh.MeshAddr
import com.theslugger.tsubasa.mesh.MeshAddrPort
import com.theslugger.tsubasa.mesh.MeshAnswer
import com.theslugger.tsubasa.mesh.MeshAsk
import com.theslugger.tsubasa.mesh.MeshCert
import com.theslugger.tsubasa.mesh.MeshDigest
import com.theslugger.tsubasa.mesh.MeshDir
import com.theslugger.tsubasa.mesh.MeshGiven
import com.theslugger.tsubasa.mesh.MeshGrant
import com.theslugger.tsubasa.mesh.MeshID
import com.theslugger.tsubasa.mesh.MeshKind
import com.theslugger.tsubasa.mesh.MeshLink
import com.theslugger.tsubasa.mesh.MeshMap
import com.theslugger.tsubasa.mesh.MeshNode
import com.theslugger.tsubasa.mesh.MeshOwner
import com.theslugger.tsubasa.mesh.MeshPlace
import com.theslugger.tsubasa.mesh.MeshPrefix
import com.theslugger.tsubasa.mesh.MeshRights
import com.theslugger.tsubasa.mesh.MeshText
import com.theslugger.tsubasa.mesh.MeshWhereaboutsCodec
import com.theslugger.tsubasa.mesh.doAsk
import com.theslugger.tsubasa.obfs.ObfsMode
import com.theslugger.tsubasa.obfs.Obfuscator
import com.theslugger.tsubasa.obfs.ObfuscatorShort
import com.theslugger.tsubasa.stream.StreamConn
import com.theslugger.tsubasa.stream.TsubasaStream
import com.theslugger.tsubasa.wire.FrameCodec
import java.io.File
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

enum class MeshNetworkState {
    OFF,
    JOINING,
    ACTIVE,
    REVOKED,
    EXPIRED
}

data class MeshPeerSnapshot(
    val id: String,
    val name: String,
    val fqdn: String,
    val insideIp: String,
    val rights: String,
    val rank: Long,
    val byName: String,
    val runs: String,
    val online: Boolean,
    val direct: Boolean,
    val viaRelayName: String?,
    val rttMs: Double,
    val loss: Double,
    val isSelf: Boolean,
    val isExit: Boolean,
    val isRelay: Boolean,
    val isGuest: Boolean,
    val canManage: Boolean,
    val behind: List<String>,
    val at: List<String>,
    val only: List<MeshGiven>,
    val shareId: String? = null,
    val lost: String? = null
)

data class MeshInviteSnapshot(
    val id: String,
    val rights: String,
    val untilMs: Long,
    val isGuest: Boolean,
    val only: List<MeshGiven>,
    val lost: String? = null
)

typealias MeshInvitationSnapshot = MeshInviteSnapshot

data class MeshShareSummary(
    val shareId: String,
    val selfName: String,
    val state: MeshNetworkState,
    val peers: List<MeshPeerSnapshot>
)

data class MeshSnapshot(
    val state: MeshNetworkState = MeshNetworkState.OFF,
    val selfId: String = "",
    val selfName: String = "",
    val selfInsideIp: String = "",
    val selfRights: String = "",
    val digestHex: String = "",
    val peers: List<MeshPeerSnapshot> = emptyList(),
    val invitations: List<MeshInviteSnapshot> = emptyList(),
    val shares: List<MeshShareSummary> = emptyList(),
    val activeExit: MeshExitSpec? = null,
    val findEnabled: Boolean = true,
    val handedBytes: Long = 0L,
    val mapFramesSent: Long = 0L,
    val localDoorPort: Int = 0,
    val selfLost: String? = null
) {
    val hasAnyNetwork: Boolean get() = state != MeshNetworkState.OFF || shares.isNotEmpty()

    /** All usable exits across owner network and guest shares (including 2-hop `BY>NAME.internal` routes). */
    fun availableExitOptions(): List<MeshExitOption> {
        val allPeers = peers + shares.flatMap { it.peers }
        val exits = allPeers.filter { !it.isSelf && it.isExit }
        val relays = allPeers.filter { !it.isSelf && it.isRelay && it.online }
        val out = ArrayList<MeshExitOption>()
        for (ex in exits) {
            out.add(
                MeshExitOption(
                    spec = MeshExitSpec(ex.name, null),
                    online = ex.online,
                    direct = ex.direct,
                    rttMs = ex.rttMs,
                    label = ex.fqdn,
                    subtitle = if (ex.online) {
                        if (ex.direct) "直连 · ${ex.rttMs.toInt()} ms" else "经 ${ex.viaRelayName ?: "中继"} · ${ex.rttMs.toInt()} ms"
                    } else "离线"
                )
            )
            for (r in relays) {
                if (r.name == ex.name || r.shareId != ex.shareId) continue
                val estRtt = if (r.rttMs > 0 && ex.rttMs > 0) r.rttMs + ex.rttMs else 0.0
                out.add(
                    MeshExitOption(
                        spec = MeshExitSpec(ex.name, r.name),
                        online = ex.online && r.online,
                        direct = false,
                        rttMs = estRtt,
                        label = "${r.name} > ${ex.name}.internal",
                        subtitle = "2 跳盲中继 (经 ${r.name})"
                    )
                )
            }
        }
        return out
    }
}

data class MeshExitOption(
    val spec: MeshExitSpec,
    val online: Boolean,
    val direct: Boolean,
    val rttMs: Double,
    val label: String,
    val subtitle: String
)

/** Result of matching an outbound TUN IPv4 address against mesh nodes & `Behind` CIDRs. */
data class MeshRouteTarget(
    val networkKey: String, // "" for owner network, else shareId
    val peerId: MeshID,
    val peerName: String,
    val isBehind: Boolean
)

/**
 * Multi-network Android native Mesh Engine (`M1–M6`) managing:
 * - Primary owner network (`<root>/mesh/`)
 * - Unlimited isolated guest shares (`<root>/shared/<id>/`)
 * - Single lazy UDP door per network (with `VpnService.protect` hook), 10s UDP `knock()`,
 *   `FieldHave (0x18)` / `FieldFrom (0x19)`, `TypeMap (0x11)` gossip, `TypeVia (0x12)` 1-hop relay,
 *   read-only BEP 5/43/44 BitTorrent DHT rendezvous (`findEnabled`), bidirectional `MeshTalk`,
 *   `NAME.internal` & `BY>NAME.internal` exits, `*.internal` DNS lookup, and `MeshHttpClient` over `tsubasa:`.
 */
class MeshRuntime(
    private val baseDir: File,
    private val runsVersion: String = "yamabiko 314.03",
    private val udpProtector: ((DatagramSocket) -> Boolean)? = null,
    private val log: ((String) -> Unit)? = null,
    private val onStateChanged: ((MeshSnapshot) -> Unit)? = null,
    val seldom: Boolean = true
) {
    /** Consensus result from [agreed]: winning `(addr:port)`, host vote count `says`, and exact `addr:port` vote count `port`. */
    data class AgreedAddress(val at: MeshAddrPort, val says: Int, val port: Int)

    companion object {
        const val NODE_KEEPALIVE_MS = 10_000L
        const val NODE_QUIET_MS = 25_000L
        const val KEEP_AFTER_MS = 60_000L
        const val WAIT_FOR_NODE_MS = 2_000L
        const val DIAL_BACKOFF_MIN_MS = 1_000L
        const val DIAL_BACKOFF_MAX_MS = 30_000L
        const val DHT_TICK_MS = 5_000L
        const val DHT_REPUBLISH_MS = 50L * 60L * 1000L

        const val LOST_NET = "network"
        const val LOST_OTHER = "other"
        const val LOST_ROUTERS = "routers"
        const val LOST_AFTER_MS = 15_000L
        const val MISSED_FOR_MS = 3_000L
        const val LOOK_LEAST_MS = 5_000L
        const val LOOK_MOST_MS = 10L * 60L * 1000L
        const val LOOK_SOON_MS = 10_000L
        const val LOOK_AGAIN_MS = 30_000L

        /**
         * Host-first reflexive NAT consensus matching upstream `v313.70` `relay/door.go:agreed`.
         * Counts votes per IP host (`says`) and per exact IP:port (`port`) so symmetric NATs that
         * assign a different port per observer still yield the shared public host IP with `port == 1`.
         */
        fun agreed(all: List<MeshAddrPort>): AgreedAddress? {
            if (all.isEmpty()) return null
            val hosts = HashMap<MeshAddr, Int>()
            val ports = HashMap<MeshAddrPort, Int>()
            for (a in all) {
                hosts[a.addr] = (hosts[a.addr] ?: 0) + 1
                ports[a] = (ports[a] ?: 0) + 1
            }
            var bestAt: MeshAddrPort? = null
            var bestSays = 0
            var bestPort = 0
            for ((a, n) in ports) {
                val h = hosts[a.addr] ?: 0
                if (h > bestSays || (h == bestSays && (n > bestPort || (n == bestPort && bestAt != null && a < bestAt)))) {
                    bestAt = a
                    bestSays = h
                    bestPort = n
                }
            }
            return bestAt?.let { AgreedAddress(it, bestSays, bestPort) }
        }

        /** Mesh sessions are always StreamsOnly + Cap312 + CapPQ + CapWaits + CapDatagramPacket. */
        const val MESH_CAPS: Long =
            TsubasaCrypto.CAP_PQ or
                TsubasaCrypto.CAP_STREAM or
                TsubasaCrypto.CAP_DATAGRAM or
                TsubasaCrypto.CAP_310 or
                TsubasaCrypto.CAP_312 or
                TsubasaCrypto.CAP_WAITS or
                TsubasaCrypto.CAP_DATAGRAM_PACKET or
                TsubasaCrypto.CAP_ANY_CUT or
                TsubasaCrypto.CAP_PROBED

        /**
         * Rewrites IPv4 source (`offset == 12`) or destination (`offset == 16`) address in-place
         * and updates the IPv4 header checksum incrementally per RFC 1624.
         */
        fun rewriteIPv4Address(pkt: ByteArray, offset: Int, newIp4: Long) {
            if (pkt.size < 20 || (offset != 12 && offset != 16)) return
            val b0 = ((newIp4 ushr 24) and 0xFFL).toInt()
            val b1 = ((newIp4 ushr 16) and 0xFFL).toInt()
            val b2 = ((newIp4 ushr 8) and 0xFFL).toInt()
            val b3 = (newIp4 and 0xFFL).toInt()

            val oldCS = ((pkt[10].toInt() and 0xFF) shl 8) or (pkt[11].toInt() and 0xFF)
            var sum = oldCS.inv() and 0xFFFF

            val oldW0 = ((pkt[offset].toInt() and 0xFF) shl 8) or (pkt[offset + 1].toInt() and 0xFF)
            val newW0 = (b0 shl 8) or b1
            sum += (oldW0.inv() and 0xFFFF) + newW0

            val oldW1 = ((pkt[offset + 2].toInt() and 0xFF) shl 8) or (pkt[offset + 3].toInt() and 0xFF)
            val newW1 = (b2 shl 8) or b3
            sum += (oldW1.inv() and 0xFFFF) + newW1

            while ((sum ushr 16) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
            val finalCS = sum.inv() and 0xFFFF
            pkt[offset] = b0.toByte()
            pkt[offset + 1] = b1.toByte()
            pkt[offset + 2] = b2.toByte()
            pkt[offset + 3] = b3.toByte()
            pkt[10] = ((finalCS ushr 8) and 0xFF).toByte()
            pkt[11] = (finalCS and 0xFF).toByte()
        }

        private val rng = SecureRandom()
    }

    private val lock = ReentrantLock()
    private var ownerNet: MeshNetworkInstance? = null
    private val sharedNets = LinkedHashMap<String, MeshNetworkInstance>()
    @Volatile private var findEnabled: Boolean = true
    @Volatile private var activeExit: MeshExitSpec? = null
    @Volatile private var wholeAdapterIp4: Long = 0x0A09_002AL
    @Volatile private var wholePacketSink: ((ByteArray) -> Unit)? = null
    private val started = AtomicBoolean(false)

    private val ownerDir = MeshDir(File(baseDir, "mesh"))
    private val sharedRootDir = File(baseDir, "shared")
    private val prefsFile = File(baseDir, "mesh-prefs.txt")

    init {
        loadPrefs()
        reloadFromDisk()
    }

    fun isFindEnabled(): Boolean = findEnabled

    fun setFindEnabled(enabled: Boolean) {
        findEnabled = enabled
        savePrefs()
        lock.withLock {
            ownerNet?.setFindEnabled(enabled)
            for (sh in sharedNets.values) sh.setFindEnabled(enabled)
        }
        emitSnapshot()
    }

    fun getActiveExit(): MeshExitSpec? = activeExit

    fun setActiveExit(spec: MeshExitSpec?) {
        activeExit = spec
        savePrefs()
        emitSnapshot()
    }

    fun start() {
        if (!started.compareAndSet(false, true)) return
        lock.withLock {
            ownerNet?.start()
            for (sh in sharedNets.values) sh.start()
        }
        emitSnapshot()
    }

    fun stop() {
        if (!started.compareAndSet(true, false)) return
        lock.withLock {
            ownerNet?.stop()
            for (sh in sharedNets.values) sh.stop()
        }
        emitSnapshot()
    }

    fun protectAllSockets(protector: (DatagramSocket) -> Boolean) {
        lock.withLock {
            ownerNet?.door?.protectLiveSocket(protector)
            for (sh in sharedNets.values) sh.door.protectLiveSocket(protector)
        }
    }

    fun handleNetworkChange() {
        lock.withLock {
            ownerNet?.onNetworkChanged()
            for (sh in sharedNets.values) sh.onNetworkChanged()
        }
    }

    /** Creates a new owner network with this device as rank-1 founder; returns one-time `tsubasa-owner:...`. */
    fun createNetwork(machineName: String, nowMs: Long = System.currentTimeMillis()): String {
        val clean = MeshCert.sanitizeName(machineName.ifBlank { "android" })
        val owner: MeshOwner = lock.withLock {
            if (ownerDir.isIn()) throw IllegalStateException("本机已加入主网格，请先退出当前网格")
            val o = ownerDir.found(clean, MeshRights.OWN, nowMs)
            val map = ownerDir.open(nowMs) ?: throw IllegalStateException("无法打开新建网格")
            val inst = createInstance("", ownerDir, map)
            ownerNet = inst
            if (started.get()) inst.start()
            o
        }
        emitSnapshot()
        return owner.toString()
    }

    /** Joins an existing owner network (`tsubasa-join:`) or adds an isolated guest share (`tsubasa-share:`). */
    fun join(line: String, machineName: String, nowMs: Long = System.currentTimeMillis()) {
        val trimmed = MeshText.extractJoinOrShare(line)
        val clean = MeshCert.sanitizeName(machineName.ifBlank { "android" })
        lock.withLock {
            if (MeshText.isShare(trimmed)) {
                val id = generateShareId()
                val dir = MeshDir(File(sharedRootDir, id))
                dir.join(trimmed, clean)
                val map = dir.open(nowMs) ?: throw IllegalStateException("无法解析分享凭据")
                val inst = createInstance(id, dir, map)
                sharedNets[id] = inst
                if (started.get()) inst.start()
            } else if (MeshText.isInvite(trimmed)) {
                if (ownerDir.isIn()) throw IllegalStateException("本机已加入主网格，请先退出当前网格")
                ownerDir.join(trimmed, clean)
                val map = ownerDir.open(nowMs) ?: throw IllegalStateException("无法解析邀请凭据")
                val inst = createInstance("", ownerDir, map)
                ownerNet = inst
                if (started.get()) inst.start()
            } else {
                throw IllegalArgumentException("仅支持 tsubasa-join: 或 tsubasa-share: 凭据行")
            }
        }
        emitSnapshot()
    }

    /** Leaves the owner network (archiving to `mesh.left-*`) or removes a specific guest share. */
    fun leave(shareId: String? = null) {
        lock.withLock {
            if (shareId.isNullOrBlank()) {
                ownerNet?.stop()
                ownerNet = null
                ownerDir.leaveAndArchive()
                if (activeExit != null) activeExit = null
            } else {
                val sh = sharedNets.remove(shareId)
                sh?.stop()
                sh?.dir?.leaveAndArchive()
            }
        }
        savePrefs()
        emitSnapshot()
    }

    /** Runs a `mesh.Ask` mutation (`invite`, `share`, `change`, `out`, `with`) on the owner network. */
    fun doAsk(ask: MeshAsk, nowMs: Long = System.currentTimeMillis()): MeshAnswer {
        val ans = lock.withLock {
            val inst = ownerNet ?: throw IllegalStateException("当前未加入任何主网格")
            inst.doAsk(ask, nowMs)
        }
        emitSnapshot()
        return ans
    }

    /** Resolves `NAME.internal` or bare single-label `NAME` to IPv4 host-order `Long` (`10.a.b.c`). */
    fun resolveInternalHost(qname: String, selfTunIp4: Long? = null): Long? {
        val lower = qname.trim().lowercase().trimEnd('.')
        if (lower.isEmpty()) return null
        val label = when {
            lower.endsWith(".internal") -> lower.removeSuffix(".internal")
            !lower.contains('.') -> lower
            else -> return null
        }
        if (label.isEmpty() || label.contains('.')) return null
        return lock.withLock {
            ownerNet?.resolveNameIp4(label, selfTunIp4)?.let { return@withLock it }
            for (sh in sharedNets.values) {
                sh.resolveNameIp4(label, selfTunIp4)?.let { return@withLock it }
            }
            null
        }
    }

    /** Matches a TUN destination IPv4 against active mesh node inside IPs and `Behind` CIDRs. */
    fun routeInsideAddress(dstIp4: Long): MeshRouteTarget? {
        val addr = MeshAddr.fromIPv4Long(dstIp4)
        return lock.withLock {
            ownerNet?.routeInside(addr)?.let { return@withLock it }
            for (sh in sharedNets.values) {
                sh.routeInside(addr)?.let { return@withLock it }
            }
            null
        }
    }

    /** All `/32` peer inside IPs and `Behind` CIDRs across owner + guest networks for VPN TUN routing. */
    fun insidePrefixes(): List<MeshPrefix> = lock.withLock {
        val out = LinkedHashSet<MeshPrefix>()
        ownerNet?.collectInsidePrefixes(out)
        for (sh in sharedNets.values) sh.collectInsidePrefixes(out)
        out.toList()
    }

    /** Opens a stream to a mesh peer (by name or hex ID) for `:port`, `udp::port`, `:`, `tsubasa:`, `ip:`, `host:port`. */
    fun openStream(peerNameOrId: String, target: String, shareId: String? = null): TsubasaStream {
        val inst = findInstanceForPeer(peerNameOrId, shareId)
            ?: throw IllegalStateException("mesh: 未找到节点 $peerNameOrId")
        return inst.openStreamTo(peerNameOrId, target)
    }

    /** Opens an internet-egress stream through an active [MeshExitSpec] (`NAME.internal` or `BY>NAME.internal`). */
    fun openExitStream(spec: MeshExitSpec, target: String): TsubasaStream {
        val inst = findInstanceForPeer(spec.exitName, null)
            ?: throw IllegalStateException("mesh: 未找到出口节点 ${spec.exitName}")
        return if (spec.viaRelayName.isNullOrBlank()) {
            inst.openStreamTo(spec.exitName, target)
        } else {
            inst.openBesideStreamTo(spec.exitName, spec.viaRelayName, target)
        }
    }

    /** Registers or clears the TUN delivery sink & local adapter IPv4 for `"ip:"` whole packets (ICMP). */
    fun setWholePacketSink(adapterIp4: Long, sink: ((ByteArray) -> Unit)?) {
        lock.withLock {
            wholeAdapterIp4 = adapterIp4
            wholePacketSink = sink
            ownerNet?.setWholePacketSink(adapterIp4, sink)
            for (sh in sharedNets.values) sh.setWholePacketSink(adapterIp4, sink)
        }
    }

    /** Sends a raw connectionless IPv4 packet (e.g. ICMP `ping`) to a mesh peer over cached `"ip:"` pipe. */
    fun sendWholePacket(peerId: MeshID, packet: ByteArray, shareId: String? = null) {
        val inst = lock.withLock {
            if (!shareId.isNullOrBlank()) sharedNets[shareId] else ownerNet
        } ?: return
        inst.sendWholePacket(peerId, packet)
    }

    /** Returns a [MeshHttpClient] wired to open `tsubasa:` and `:` streams on this runtime. */
    fun httpClient(): MeshHttpClient = MeshHttpClient(
        openKeeperStream = { peer -> openStream(peer, MeshTalkTokens.TARGET_KEEPER) },
        openThingsStream = { peer -> openStream(peer, MeshTalkTokens.TARGET_THINGS) },
        isDirectPeer = { peer -> isPeerDirect(peer) }
    )

    fun isPeerDirect(peerNameOrId: String): Boolean = lock.withLock {
        ownerNet?.isPeerDirect(peerNameOrId) == true ||
            sharedNets.values.any { it.isPeerDirect(peerNameOrId) }
    }

    fun snapshot(): MeshSnapshot = lock.withLock {
        val ownerSnap = ownerNet?.snapshotOwner()
        val shareSnaps = sharedNets.values.map { it.snapshotShare() }
        if (ownerSnap != null) {
            ownerSnap.copy(
                shares = shareSnaps,
                activeExit = activeExit,
                findEnabled = findEnabled
            )
        } else {
            MeshSnapshot(
                state = MeshNetworkState.OFF,
                shares = shareSnaps,
                activeExit = activeExit,
                findEnabled = findEnabled
            )
        }
    }

    /** Exposes owner map for advanced diagnostics / unit tests. */
    internal fun ownerInstanceForTest(): MeshNetworkInstance? = lock.withLock { ownerNet }

    private fun emitSnapshot() {
        onStateChanged?.invoke(snapshot())
    }

    private fun findInstanceForPeer(peerNameOrId: String, shareId: String?): MeshNetworkInstance? = lock.withLock {
        if (!shareId.isNullOrBlank()) return@withLock sharedNets[shareId]
        ownerNet?.let { if (it.hasPeer(peerNameOrId)) return@withLock it }
        sharedNets.values.firstOrNull { it.hasPeer(peerNameOrId) }
    }

    private fun reloadFromDisk() {
        val now = System.currentTimeMillis()
        lock.withLock {
            ownerNet?.stop()
            ownerNet = null
            if (ownerDir.isIn()) {
                try {
                    ownerDir.open(now)?.let { m ->
                        ownerNet = createInstance("", ownerDir, m)
                    }
                } catch (e: Exception) {
                    log?.invoke("mesh owner load failed: ${e.message}")
                }
            }
            sharedNets.values.forEach { it.stop() }
            sharedNets.clear()
            if (sharedRootDir.isDirectory) {
                sharedRootDir.listFiles()?.sortedBy { it.name }?.forEach { sub ->
                    if (sub.isDirectory && !sub.name.contains(".left-")) {
                        val d = MeshDir(sub)
                        if (d.isIn()) {
                            try {
                                d.open(now)?.let { m ->
                                    sharedNets[sub.name] = createInstance(sub.name, d, m)
                                }
                            } catch (e: Exception) {
                                log?.invoke("mesh share ${sub.name} load failed: ${e.message}")
                            }
                        }
                    }
                }
            }
        }
    }

    private fun createInstance(shareId: String, dir: MeshDir, map: MeshMap): MeshNetworkInstance {
        map.setFinds(findEnabled)
        map.setRuns(runsVersion, System.currentTimeMillis())
        map.setTaken { addr, by -> isInsideAddrTakenElsewhere(shareId, addr, by) }
        return MeshNetworkInstance(
            shareId = shareId,
            dir = dir,
            map = map,
            runsVersion = runsVersion,
            initialFindEnabled = findEnabled,
            seldom = seldom,
            udpProtector = udpProtector,
            log = log,
            onChanged = { emitSnapshot() }
        ).apply {
            setWholePacketSink(wholeAdapterIp4, wholePacketSink)
        }
    }

    private fun isInsideAddrTakenElsewhere(myShareId: String, addr: MeshAddr, by: MeshID): Boolean {
        if (myShareId.isNotEmpty()) {
            ownerNet?.let { o ->
                if (o.claimsInsideAddr(addr, by)) return true
            }
        }
        for ((sid, sh) in sharedNets) {
            if (sid == myShareId) continue
            if (sh.claimsInsideAddr(addr, by)) return true
        }
        return false
    }

    private fun generateShareId(): String {
        val ts = (System.currentTimeMillis() / 1000L).toInt()
        val rand = rng.nextInt(0x10000)
        return "%08x%04x".format(ts, rand)
    }

    private fun loadPrefs() {
        try {
            if (!prefsFile.exists()) return
            for (line in prefsFile.readLines(Charsets.UTF_8)) {
                val eq = line.indexOf('=')
                if (eq <= 0) continue
                val k = line.substring(0, eq).trim()
                val v = line.substring(eq + 1).trim()
                when (k) {
                    "find" -> findEnabled = !v.equals("false", ignoreCase = true)
                    "exit" -> activeExit = if (v.isEmpty()) null else MeshExitSpec.parse(v)
                }
            }
        } catch (_: Exception) {}
    }

    private fun savePrefs() {
        try {
            if (!baseDir.exists()) baseDir.mkdirs()
            val content = "find=$findEnabled\nexit=${activeExit?.wireString.orEmpty()}\n"
            prefsFile.writeText(content, Charsets.UTF_8)
        } catch (_: Exception) {}
    }
}

/**
 * Live transport/session/gossip/punching/relay/DHT runtime for a single mesh network (owner or guest share).
 */
internal class MeshNetworkInstance(
    val shareId: String,
    val dir: MeshDir,
    val map: MeshMap,
    private val runsVersion: String,
    initialFindEnabled: Boolean,
    internal val seldom: Boolean = true,
    udpProtector: ((DatagramSocket) -> Boolean)?,
    private val log: ((String) -> Unit)?,
    private val onChanged: () -> Unit
) {
    private class PeerSession(
        val peerId: MeshID,
        val psk: ByteArray,
        val link: TsubasaLink,
        val isMine: Boolean,
        @Volatile var remoteAddr: MeshAddrPort,
        val viaRelay: MeshID?,
        val obfLong: Obfuscator,
        val obfShort: ObfuscatorShort
    ) {
        val sid: Long = link.session.id
        val createdMs: Long = System.currentTimeMillis()
        @Volatile var lastPqTickMs: Long = 0L
        @Volatile var lastHeardMs: Long = System.currentTimeMillis()
        @Volatile var lastKeepaliveMs: Long = System.currentTimeMillis()
        @Volatile var lastSentDigest: MeshDigest? = null
        @Volatile var lastKnockMs: Long = 0L
        @Volatile var peerDigest: MeshDigest? = null
        @Volatile var peerHalf: Long = 0L
        @Volatile var hasHave: Boolean = false

        val isDirect: Boolean get() = viaRelay == null

        fun wrapWire(inner: ByteArray): ByteArray {
            if (viaRelay != null) return inner // bare inner datagram over TypeVia
            return if (link.session.shortHeaders) obfShort.wrap(inner) else obfLong.wrap(inner)
        }

        fun unwrapWire(raw: ByteArray): ByteArray? {
            if (viaRelay != null) return raw
            return if (link.session.shortHeaders) {
                obfShort.unwrap(raw) ?: obfLong.unwrap(raw)
            } else {
                obfLong.unwrap(raw)
            }
        }
    }

    private class PendingDial(
        val peerId: MeshID,
        val psk: ByteArray,
        val initiator: TsubasaInitiator,
        val obf: Obfuscator,
        val remoteAddr: MeshAddrPort,
        val viaRelay: MeshID?,
        val createdMs: Long = System.currentTimeMillis()
    )

    private class PeerMeta(val peerId: MeshID) {
        var myHalf: Long = MeshTalkTokens.drawHalf()
        var lastDialMs: Long = 0L
        var dialTries: Int = 0
    }

    internal class MissedEntry(
        var sinceMs: Long,
        var nextMs: Long,
        var againMs: Long = 0L,
        var near: Boolean = false,
        var at: List<MeshPlace> = emptyList(),
        var whenMs: Long = 0L,
        var left: List<MeshPlace> = emptyList(),
        var untilMs: Long = 0L
    )

    private class WholeStreamBox {
        val lock = ReentrantLock()
        var pipe: MeshDatagramPipe? = null
        var opening: Boolean = false
        var closed: Boolean = false
        val pending = ArrayDeque<ByteArray>()
        @Volatile var lastActiveMs: Long = System.currentTimeMillis()
    }

    val door = MeshDoor(udpProtector = udpProtector, log = log)
    internal var localSubnetsProvider: () -> List<Pair<MeshAddr, Int>> = { MeshDoor.localIPv4Subnets() }
    internal var useInPiecesOnDial: Boolean = true

    private val mu = ReentrantLock()
    private val sessionsByPeer = HashMap<MeshID, PeerSession>()
    private val sessionsBySid = ConcurrentHashMap<Long, PeerSession>()
    private val pendingDials = ConcurrentHashMap<String, PendingDial>()
    private val responders = HashMap<MeshID, Pair<ByteArray, TsubasaResponder>>()
    private val responderObfs = HashMap<MeshID, Obfuscator>()
    private val peerMeta = HashMap<MeshID, PeerMeta>()
    internal val missed = HashMap<MeshID, MissedEntry>()
    private val mainTalks = HashMap<MeshID, MeshTalk>()
    private val besideTalks = HashMap<Pair<MeshID, Long>, MeshTalk>()
    private val besideSessions = HashMap<Pair<MeshID, MeshID>, PeerSession>() // (exitId, relayId)
    private val wholeStreams = HashMap<MeshID, WholeStreamBox>()
    @Volatile private var adapterIp4: Long = 0x0A09_002AL
    @Volatile private var onWholePacket: ((ByteArray) -> Unit)? = null
    internal val seenByPeer = HashMap<MeshID, MeshAddrPort>()
    @Volatile internal var dhtSeen: MeshPlace? = null
    @Volatile internal var dhtAlone: Boolean = false
    @Volatile internal var myPlaces: List<MeshPlace> = emptyList()
    @Volatile private var findEnabled: Boolean = initialFindEnabled
    private var lastLosses: Map<MeshID, String> = emptyMap()

    private val running = AtomicBoolean(false)
    private var tickExec: ScheduledExecutorService? = null
    private var tickFuture: ScheduledFuture<*>? = null
    private var dhtExec: ScheduledExecutorService? = null
    private var wholeExec: ExecutorService? = null
    @Volatile private var dhtNode: DHTNode? = null

    private var lastSavedDigest: MeshDigest = MeshDigest.ZERO
    private var lastSavedSigned: Int = 0
    private var saveDueMs: Long = 0L
    val handedBytes = AtomicLong(0L)
    val mapFramesSent = AtomicLong(0L)

    init {
        door.onPacket = { from, pkt -> handleDoorPacket(from, pkt) }
        mu.withLock {
            refreshKeyTableLocked(System.currentTimeMillis())
        }
    }

    fun setFindEnabled(enabled: Boolean) {
        findEnabled = enabled
        mu.withLock { map.setFinds(enabled) }
    }

    fun setWholePacketSink(adapterIp4: Long, sink: ((ByteArray) -> Unit)?) {
        mu.withLock {
            this.adapterIp4 = adapterIp4
            this.onWholePacket = sink
        }
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val staticPort = mu.withLock { map.node(map.self).cert.at.firstOrNull()?.port ?: 0 }
        try {
            door.ensureOpen(staticPort)
        } catch (e: Exception) {
            log?.invoke("mesh door open failed: ${e.message}")
        }
        wholeExec = Executors.newCachedThreadPool { r ->
            Thread(r, "tsubasa-mesh-ip-${shareId.ifEmpty { "main" }}").apply { isDaemon = true }
        }
        tickExec = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "tsubasa-mesh-tick-${shareId.ifEmpty { "main" }}").apply { isDaemon = true }
        }
        tickFuture = tickExec?.scheduleAtFixedRate({ safeTick() }, 200L, 500L, TimeUnit.MILLISECONDS)

        dhtExec = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "tsubasa-mesh-dht-${shareId.ifEmpty { "main" }}").apply { isDaemon = true }
        }
        dhtExec?.scheduleAtFixedRate({ safeDhtTick() }, 3_000L, MeshRuntime.DHT_TICK_MS, TimeUnit.MILLISECONDS)
        safeTick()
    }

    fun stop() {
        if (!running.compareAndSet(false, false)) return
        tickFuture?.cancel(false)
        tickExec?.shutdownNow()
        dhtExec?.shutdownNow()
        val oldWholeExec = wholeExec
        wholeExec = null
        val boxesToClose: List<WholeStreamBox>
        mu.withLock {
            try { dir.keep(map) } catch (_: Exception) {}
            dhtNode?.let { try { dir.keepTable(it.known()) } catch (_: Exception) {} }
            boxesToClose = wholeStreams.values.toList()
            wholeStreams.clear()
            mainTalks.values.forEach { it.close() }
            mainTalks.clear()
            besideTalks.values.forEach { it.close() }
            besideTalks.clear()
            sessionsByPeer.clear()
            sessionsBySid.clear()
            besideSessions.clear()
            pendingDials.clear()
        }
        for (b in boxesToClose) {
            val p = b.lock.withLock {
                b.closed = true
                b.pending.clear()
                b.pipe.also { b.pipe = null }
            }
            try { p?.close() } catch (_: Exception) {}
        }
        oldWholeExec?.shutdownNow()
        door.close()
    }

    fun onNetworkChanged() {
        val staticPort = mu.withLock { map.node(map.self).cert.at.firstOrNull()?.port ?: 0 }
        door.rebind(staticPort)
        val now = System.currentTimeMillis()
        mu.withLock {
            seenByPeer.clear()
            dhtSeen = null
            recomputePlacesLocked(now)
            for (pm in peerMeta.values) {
                pm.lastDialMs = 0L
                pm.dialTries = 0
            }
            for (m in missed.values) {
                m.sinceMs = now
                m.nextMs = now
                m.untilMs = now
            }
        }
    }

    fun doAsk(ask: MeshAsk, nowMs: Long): MeshAnswer {
        val ans = mu.withLock {
            map.setFinds(findEnabled)
            val res = map.doAsk(ask, nowMs)
            refreshKeyTableLocked(nowMs)
            persistNowLocked()
            flushMapDueLocked(nowMs)
            res
        }
        return ans
    }

    fun hasPeer(nameOrId: String): Boolean = mu.withLock {
        map.findNode(nameOrId) != null
    }

    fun isPeerDirect(nameOrId: String): Boolean = mu.withLock {
        val n = map.findNode(nameOrId) ?: return@withLock false
        sessionsByPeer[n.id]?.isDirect == true
    }

    fun claimsInsideAddr(addr: MeshAddr, exceptId: MeshID): Boolean = mu.withLock {
        val (ids, isBehind) = map.at(addr)
        !isBehind && ids.any { it != exceptId }
    }

    fun resolveNameIp4(label: String, selfTunIp4: Long?): Long? = mu.withLock {
        val n = map.findNode(label) ?: return@withLock null
        if (n.id == map.self && selfTunIp4 != null) return@withLock selfTunIp4
        map.inside(n.id)?.toIPv4Long()
    }

    fun routeInside(addr: MeshAddr): MeshRouteTarget? = mu.withLock {
        val (ids, isBehind) = map.at(addr)
        val first = ids.firstOrNull { it != map.self } ?: return@withLock null
        MeshRouteTarget(shareId, first, map.name(first), isBehind)
    }

    fun collectInsidePrefixes(out: MutableSet<MeshPrefix>) = mu.withLock {
        for (n in map.nodes()) {
            if (n.id == map.self || (n.cert.can and (MeshRights.REVOKED or MeshRights.INVITED)) != 0) continue
            n.inside?.let { if (it.is4) out.add(MeshPrefix(it, 32)) }
            for (b in n.cert.behind) {
                if (b.addr.is4) out.add(b)
            }
        }
    }

    /** Opens a stream on the main talk to [peerNameOrId]. Waits up to 3s for FieldHave half agreement. */
    fun openStreamTo(peerNameOrId: String, target: String): TsubasaStream {
        val deadline = System.currentTimeMillis() + 3_000L
        while (true) {
            val talk = mu.withLock {
                val n = map.findNode(peerNameOrId)
                    ?: throw IllegalStateException("mesh: 未知节点 $peerNameOrId")
                val sess = sessionsByPeer[n.id]
                if (sess != null && sess.hasHave && canTalkOnSessionLocked(n.id, sess)) {
                    ensureMainTalkLocked(n.id, sess)
                } else null
            }
            if (talk != null) return talk.open(target)
            if (System.currentTimeMillis() >= deadline) {
                val talkFallback = mu.withLock {
                    val n = map.findNode(peerNameOrId)
                        ?: throw IllegalStateException("mesh: 未知节点 $peerNameOrId")
                    val sess = sessionsByPeer[n.id]
                        ?: throw IllegalStateException("mesh: 节点 ${n.cert.name} 当前离线")
                    if (!canTalkOnSessionLocked(n.id, sess)) {
                        throw IllegalStateException("mesh: 节点 ${n.cert.name} 尚未完成正式密钥握手")
                    }
                    ensureMainTalkLocked(n.id, sess)
                }
                return talkFallback.open(target)
            }
            try { Thread.sleep(30) } catch (_: InterruptedException) { break }
        }
        throw IllegalStateException("mesh: 连接节点 $peerNameOrId 超时")
    }

    /**
     * Opens a stream on a dedicated `beside` talk routed exclusively via [relayName] (`BY>NAME.internal`),
     * matching Go `relay/nodeexit.go:startsOwn`.
     */
    fun openBesideStreamTo(exitName: String, relayName: String, target: String): TsubasaStream {
        val talk = mu.withLock {
            val exitNode = map.findNode(exitName)
                ?: throw IllegalStateException("mesh: 未知出口节点 $exitName")
            val relayNode = map.findNode(relayName)
                ?: throw IllegalStateException("mesh: 未知中继节点 $relayName")
            if ((exitNode.cert.can and (MeshRights.EXIT or MeshRights.REVOKED)) != MeshRights.EXIT) {
                throw IllegalStateException("mesh: 节点 $exitName 未启用出口权限")
            }
            if ((relayNode.cert.can and (MeshRights.RELAY or MeshRights.REVOKED)) != MeshRights.RELAY) {
                throw IllegalStateException("mesh: 节点 $relayName 未启用中继权限")
            }
            val sess = besideSessions[exitNode.id to relayNode.id]
                ?: sessionsByPeer[exitNode.id]?.takeIf { it.viaRelay == relayNode.id }
                ?: run {
                    // Kick off relay-only handshake via relayNode
                    val psk = map.shared(exitNode.id)
                        ?: throw IllegalStateException("mesh: 无权连接出口节点 $exitName")
                    initiateHandshakeLocked(exitNode.id, psk, MeshVia.byWay(relayNode.id), relayNode.id)
                    throw IllegalStateException("mesh: 正在经 $relayName 建立到 $exitName 的盲中继会话，请稍候重试")
                }
            if (!canTalkOnSessionLocked(exitNode.id, sess)) {
                throw IllegalStateException("mesh: 出口节点 $exitName 尚未完成正式密钥握手")
            }
            val meta = peerMeta.getOrPut(exitNode.id) { PeerMeta(exitNode.id) }
            val existing = besideTalks.entries.firstOrNull { (k, t) ->
                k.first == exitNode.id && t.isClient && !t.conn.isClosed
            }?.value
            if (existing != null) return@withLock existing
            val tok = MeshTalkTokens.besideOf(meta.myHalf)
            val t = createTalkLocked(exitNode.id, tok, isClient = true, peerHalf = sess.peerHalf, sess = sess, isExit = true)
            besideTalks[exitNode.id to tok] = t
            t
        }
        return talk.open(target)
    }

    // ---- Periodic Maintenance Tick ----

    private fun safeTick() {
        if (!running.get()) return
        val now = System.currentTimeMillis()
        val knocks = ArrayList<MeshAddrPort>()
        var changed = false

        mu.withLock {
            // 1. Prune timed-out pending handshakes
            pendingDials.entries.removeIf { now - it.value.createdMs > 12_000L }

            // 2. PQ retry/timeout, keepalive & silent session cleanup
            val deadPeers = ArrayList<MeshID>()
            for ((peerId, s) in sessionsByPeer) {
                if (s.link.pqPending) {
                    if (now - s.createdMs > 8_000L) {
                        deadPeers.add(peerId)
                        continue
                    }
                    if (s.isMine && now - s.lastPqTickMs >= 500L) {
                        s.lastPqTickMs = now
                        for (f in s.link.pqTick()) sendLinkPacket(s, f)
                    }
                    continue
                }
                val silentMs = now - s.lastHeardMs
                if (s.link.isGone || silentMs > MeshRuntime.NODE_QUIET_MS) {
                    deadPeers.add(peerId)
                    continue
                }
                if (now - s.lastKeepaliveMs >= MeshRuntime.NODE_KEEPALIVE_MS) {
                    s.lastKeepaliveMs = now
                    sendLinkPacket(s, s.link.keepalive())
                }
                for (w in s.link.tell()) sendLinkPacket(s, w)

                // Simultaneous NAT punching: send 8-16B random knock every 10s when relayed
                if (!s.isDirect && !s.isMine && now - s.lastKnockMs >= MeshDoor.OPEN_EVERY_MS) {
                    s.lastKnockMs = now
                    knocks.addAll(meetTargetsLocked(peerId))
                }
            }
            for (dp in deadPeers) {
                val removed = sessionsByPeer.remove(dp)
                if (removed != null) {
                    sessionsBySid.remove(removed.sid)
                    map.down(dp, now)
                    changed = true
                }
            }

            // 3. Flush due gossip messages & FieldHave declarations
            flushMapDueLocked(now)

            // 4. Dial offline peers (direct + reflexive + top 2 relays)
            planDialsLocked(now)

            // 4b. Track missed peers & surface 15s loss diagnostics promptly
            syncMissedLocked(now)
            val curLosses = lossesLocked(now)
            if (curLosses != lastLosses) {
                lastLosses = curLosses
                changed = true
            }

            // 5. Persist map when certs changed or debounce elapsed
            val curDigest = map.digest()
            val curSigned = map.signedCount
            if (curDigest != lastSavedDigest && saveDueMs == 0L) {
                saveDueMs = now + MeshRuntime.KEEP_AFTER_MS
            }
            if (curSigned != lastSavedSigned) {
                saveDueMs = now
            }
            if (saveDueMs > 0L && now >= saveDueMs) {
                persistNowLocked()
            }
        }

        for (k in knocks) door.knock(k)
        if (changed) onChanged()
    }

    private fun flushMapDueLocked(nowMs: Long) {
        val outs = map.due(nowMs) { FrameCodec.MAP_ROOM }
        for ((peerId, s) in sessionsByPeer) {
            if (s.link.pqPending) continue
            val dig = map.digestFor(peerId)
            val meta = peerMeta.getOrPut(peerId) { PeerMeta(peerId) }
            if (s.lastSentDigest != dig) {
                s.link.sayHave(dig.bytes, meta.myHalf)
                s.lastSentDigest = dig
                for (w in s.link.tell()) sendLinkPacket(s, w)
            }
        }
        for (o in outs) {
            val s = sessionsByPeer[o.to] ?: continue
            if (s.link.pqPending) continue
            try {
                val wire = s.link.encodeMap(o.messages)
                sendLinkPacket(s, wire)
                mapFramesSent.incrementAndGet()
            } catch (_: Exception) {}
        }
    }

    private fun planDialsLocked(nowMs: Long) {
        val me = map.node(map.self)
        if ((me.cert.can and MeshRights.REVOKED) != 0) return
        val targets = map.nodes() + map.invitations(nowMs)
        val directPeers = sessionsByPeer.values.filter { it.isDirect }.map { it.peerId }.toSet()

        for (n in targets) {
            if (n.id == map.self) continue
            val psk = map.shared(n.id) ?: continue
            if (sessionsByPeer.containsKey(n.id)) continue
            val meta = peerMeta.getOrPut(n.id) { PeerMeta(n.id) }
            val backoff = minOf(
                MeshRuntime.DIAL_BACKOFF_MIN_MS shl meta.dialTries.coerceIn(0, 5),
                MeshRuntime.DIAL_BACKOFF_MAX_MS
            )
            if (meta.lastDialMs > 0L && nowMs - meta.lastDialMs < backoff) continue

            val endpoints = ArrayList<Pair<MeshAddrPort, MeshID?>>()
            for (a in reachedAt(n)) endpoints.add(a to null)
            for (m in meetTargetsLocked(n.id)) {
                if (endpoints.none { it.first == m }) endpoints.add(m to null)
            }
            for (rel in MeshVia.rankRelays(map, n.id, directPeers)) {
                endpoints.add(MeshVia.byWay(rel.relayId) to rel.relayId)
            }
            if (endpoints.isEmpty()) continue

            meta.lastDialMs = nowMs
            meta.dialTries += 1
            for ((ep, relayId) in endpoints.take(4)) {
                initiateHandshakeLocked(n.id, psk, ep, relayId)
            }
        }
    }

    private fun initiateHandshakeLocked(peerId: MeshID, psk: ByteArray, ep: MeshAddrPort, relayId: MeshID?) {
        val init = TsubasaInitiator(psk, caps = MeshRuntime.MESH_CAPS).let {
            if (useInPiecesOnDial) it.inPieces() else it
        }
        val obf = Obfuscator(psk, ObfsMode.PLAIN)
        val pd = PendingDial(peerId, psk, init, obf, ep, relayId)
        val key = "${peerId.toHex()}@${ep}"
        pendingDials[key] = pd
        val pieces = init.piecesCount
        for (i in 0 until pieces) {
            val hello = init.makeHello()
            if (relayId != null) {
                forwardViaLocked(relayId, peerId, 0, hello)
            } else {
                door.send(ep, obf.wrap(hello))
            }
        }
    }

    // ---- Packet Ingress on Single Lazy UDP Door ----

    private fun handleDoorPacket(from: MeshAddrPort, pkt: ByteArray) {
        // 1. Read-only BitTorrent DHT packet?
        if (pkt.isNotEmpty() && pkt[0] == 'd'.code.toByte()) {
            val d = dhtNode
            if (d != null && d.take(from, pkt)) return
        }

        // 2. Knock packets (8..16B) are intentionally too short for tsubasa; drop silently.
        if (pkt.size < 24) return

        // 3. Check pending initiator handshake responses
        for ((key, pd) in pendingDials) {
            if (pd.viaRelay != null || pd.remoteAddr != from) continue
            val inner = pd.obf.unwrap(pkt) ?: continue
            try {
                val sess = pd.initiator.finish(inner)
                pendingDials.remove(key)
                installSession(pd.peerId, pd.psk, sess, isMine = true, remoteAddr = from, viaRelay = null)
                return
            } catch (_: TsubasaCryptoException.NeedMore) {
                return
            } catch (_: Exception) {}
        }

        // 4. Try active sessions (fast path by peeking SID via each peer's obfuscator or direct match)
        val matchedSess = mu.withLock {
            sessionsByPeer.values.firstOrNull { s ->
                s.isDirect && s.remoteAddr == from
            }
        }
        if (matchedSess != null) {
            val inner = matchedSess.unwrapWire(pkt)
            if (inner != null && dispatchSessionInner(matchedSess, inner, from)) return
        }

        // Fallback scan if peer roamed IP/port
        for (s in sessionsBySid.values) {
            if (!s.isDirect) continue
            val inner = s.unwrapWire(pkt) ?: continue
            if (dispatchSessionInner(s, inner, from)) {
                s.remoteAddr = from
                return
            }
        }

        // 5. Try inbound handshake init against known peers + Outs tombstones
        val candidates = mu.withLock { responders.entries.map { Triple(it.key, it.value.first, it.value.second) } }
        for ((peerId, psk, resp) in candidates) {
            val obf = mu.withLock { responderObfs.getOrPut(peerId) { Obfuscator(psk, ObfsMode.PLAIN) } }
            val peek = obf.peekSID(pkt)
            if (peek != 0L) continue
            val inner = obf.unwrap(pkt) ?: continue
            if (!TsubasaCrypto.isInit(inner)) continue
            try {
                val acc = resp.acceptPieces(inner, from = from.addr.toString())
                for (r in acc.responses) {
                    door.send(from, obf.wrap(r))
                }
                if (acc.session != null) {
                    installSession(peerId, psk, acc.session, isMine = false, remoteAddr = from, viaRelay = null)
                }
                return
            } catch (_: Exception) {}
        }
    }

    private fun installSession(
        peerId: MeshID,
        psk: ByteArray,
        session: TsubasaSession,
        isMine: Boolean,
        remoteAddr: MeshAddrPort,
        viaRelay: MeshID?
    ) {
        val obfLong = Obfuscator(psk, ObfsMode.PLAIN)
        val obfShort = obfLong.short()
        val link = TsubasaLink(session)
        link.betweenNodes()
        val obfsOverhead = if (viaRelay != null) 0 else if (session.shortHeaders) obfShort.overhead else obfLong.overhead
        if (obfsOverhead > 0) link.enableObfs(obfsOverhead)
        if (viaRelay != null) link.setPathRelayed(0, true)
        link.wantReports(TsubasaLink.REPORT_EVERY_NANOS)
        val ps = PeerSession(peerId, psk, link, isMine, remoteAddr, viaRelay, obfLong, obfShort)
        val now = System.currentTimeMillis()

        mu.withLock {
            if (!isMine && viaRelay == null) {
                // Tell initiator its reflexive source IP:port (`FieldFrom 0x19`)
                link.sayFrom(remoteAddr.addr.bytes, remoteAddr.port)
            }
            val meta = peerMeta.getOrPut(peerId) { PeerMeta(peerId) }
            val dig = map.digestFor(peerId)
            link.sayHave(dig.bytes, meta.myHalf)
            ps.lastSentDigest = dig

            if (viaRelay != null && besideSessions.containsKey(peerId to viaRelay)) {
                besideSessions[peerId to viaRelay] = ps
            }
            val prev = sessionsByPeer[peerId]
            val shouldReplace = prev == null ||
                prev.isMine == ps.isMine ||
                (ps.isDirect && !prev.isDirect) ||
                (now - prev.lastHeardMs >= 3_000L) ||
                (prev.link.pqPending && !ps.link.pqPending)
            if (shouldReplace) {
                if (prev != null) sessionsBySid.remove(prev.sid)
                sessionsByPeer[peerId] = ps
                sessionsBySid[ps.sid] = ps
                missed.remove(peerId)
                map.up(peerId, now)
                if (canTalkOnSessionLocked(peerId, ps)) {
                    mainTalks[peerId]?.migrateSession(
                        sendPacket = { pkt, filler -> sendStreamOnSession(ps, mainTalks[peerId]!!.token, pkt, filler) },
                        maxPacket = { ps.link.maxStreamPayload(mainTalks[peerId]!!.token) },
                        owedBytes = { ps.link.owedBytes() }
                    )
                }
                if (isMine && link.pqPending) {
                    ps.lastPqTickMs = now
                    val pqFrames = try {
                        link.pqInitiate()
                    } catch (_: Exception) {
                        emptyList()
                    }
                    for (f in pqFrames) sendLinkPacket(ps, f)
                } else if (!link.pqPending) {
                    for (w in link.tell()) sendLinkPacket(ps, w)
                    sendLinkPacket(ps, link.keepalive())
                }
            }
        }
        onChanged()
    }

    private fun dispatchSessionInner(ps: PeerSession, inner: ByteArray, from: MeshAddrPort): Boolean {
        val wasPQPending = ps.link.pqPending
        val events = try {
            ps.link.decode(inner)
        } catch (_: Exception) {
            return false
        }
        val now = System.currentTimeMillis()
        ps.lastHeardMs = now
        var stateChanged = false

        for (ev in events) {
            when (ev) {
                is LinkEvent.Reply -> {
                    for (f in ev.wires) sendLinkPacket(ps, f)
                    if (!ps.link.pqPending) {
                        for (w in ps.link.tell()) sendLinkPacket(ps, w)
                    }
                }
                is LinkEvent.MapData -> {
                    mu.withLock {
                        val wasIn = map.isIn()
                        if (map.hearMessages(ps.peerId, ev.messages, now)) {
                            stateChanged = true
                            if (!wasIn && map.isIn()) {
                                onEnteredNetworkLocked(now)
                            } else {
                                refreshKeyTableLocked(now)
                                flushMapDueLocked(now)
                            }
                        }
                    }
                }
                is LinkEvent.Have -> {
                    val dig = MeshDigest(ev.digest)
                    ps.peerDigest = dig
                    ps.peerHalf = ev.half
                    ps.hasHave = true
                    mu.withLock {
                        val wasIn = map.isIn()
                        map.have(ps.peerId, dig, now)
                        if (!wasIn && map.isIn()) {
                            onEnteredNetworkLocked(now)
                            stateChanged = true
                        } else {
                            if (canTalkOnSessionLocked(ps.peerId, ps)) {
                                ensureMainTalkLocked(ps.peerId, ps)
                            }
                            flushMapDueLocked(now)
                        }
                    }
                }
                is LinkEvent.From -> {
                    val ip = MeshAddr.fromBytes(ev.addr)
                    if (ip != null && ip.is4 && ps.isDirect) {
                        mu.withLock {
                            val ap = MeshAddrPort(ip, ev.port)
                            if (seenByPeer[ps.peerId] != ap) {
                                seenByPeer[ps.peerId] = ap
                                recomputePlacesLocked(now)
                            }
                        }
                    }
                }
                is LinkEvent.Via -> {
                    handleViaFrame(ps.peerId, MeshID(ev.nodeId), ev.how, ev.datagram)
                }
                is LinkEvent.Stream -> {
                    handleStreamFrame(ps, ev.token, ev.data)
                }
                is LinkEvent.Answer -> {
                    if (!ps.link.pqPending) {
                        for (w in ps.link.tell()) sendLinkPacket(ps, w)
                    }
                }
                is LinkEvent.Reported -> {
                    val rttUs = (ps.link.minRTTSeconds() * 1_000_000.0).toLong()
                    val (loss, _) = ps.link.inboundLossSample()
                    val rate = ps.link.btlBwBytesPerSec()
                    mu.withLock {
                        map.measured(MeshLink(ps.peerId, rttUs, loss, rate, !ps.isDirect), now)
                    }
                }
                else -> {}
            }
        }
        if (wasPQPending && !ps.link.pqPending) {
            stateChanged = true
            for (w in ps.link.tell()) sendLinkPacket(ps, w)
            sendLinkPacket(ps, ps.link.keepalive())
            mu.withLock { flushMapDueLocked(now) }
        }
        if (stateChanged) onChanged()
        return true
    }

    // ---- Strict 1-Hop TypeVia Handling (`relay/via.go`) ----

    private fun handleViaFrame(fromPeer: MeshID, otherNode: MeshID, how: Int, datagram: ByteArray) {
        if ((how and MeshVia.VIA_PASSED_ON) == 0) {
            // Relay forwarding path: enforce Relay right, guest ACL, and single-hop mark
            mu.withLock {
                val me = map.node(map.self)
                val canRelay = (me.cert.can and (MeshRights.RELAY or MeshRights.REVOKED)) == MeshRights.RELAY
                val guests = buildGuestAclLocked()
                if (!MeshVia.canForward(canRelay, fromPeer, otherNode, how, guests)) return
                if (forwardViaLocked(otherNode, fromPeer, how or MeshVia.VIA_PASSED_ON, datagram)) {
                    handedBytes.addAndGet(datagram.size.toLong())
                }
            }
            return
        }

        // Delivered to destination after 1 hop (bare inner tsubasa datagram)
        if ((how and MeshVia.VIA_TO_MAKER) != 0) {
            // Destined for initiator side
            for ((key, pd) in pendingDials) {
                if (pd.viaRelay != fromPeer || pd.peerId != otherNode) continue
                try {
                    val sess = pd.initiator.finish(datagram)
                    pendingDials.remove(key)
                    installSession(pd.peerId, pd.psk, sess, isMine = true, remoteAddr = MeshVia.byWay(fromPeer), viaRelay = fromPeer)
                    return
                } catch (_: TsubasaCryptoException.NeedMore) {
                    return
                } catch (_: Exception) {}
            }
            val s = mu.withLock { sessionsByPeer[otherNode] } ?: return
            dispatchSessionInner(s, datagram, MeshVia.byWay(fromPeer))
        } else {
            // Destined for responder side
            if (TsubasaCrypto.isInit(datagram)) {
                val pair = mu.withLock { responders[otherNode] } ?: return
                try {
                    val acc = pair.second.acceptPieces(datagram, from = MeshVia.byWay(fromPeer).addr.toString())
                    mu.withLock {
                        for (r in acc.responses) {
                            forwardViaLocked(fromPeer, otherNode, MeshVia.VIA_TO_MAKER, r)
                        }
                    }
                    if (acc.session != null) {
                        installSession(otherNode, pair.first, acc.session, isMine = false, remoteAddr = MeshVia.byWay(fromPeer), viaRelay = fromPeer)
                    }
                } catch (_: Exception) {}
                return
            }
            val s = mu.withLock { sessionsByPeer[otherNode] } ?: return
            dispatchSessionInner(s, datagram, MeshVia.byWay(fromPeer))
        }
    }

    private fun forwardViaLocked(relayOrTarget: MeshID, destNode: MeshID, how: Int, datagram: ByteArray): Boolean {
        val relaySess = sessionsByPeer[relayOrTarget] ?: return false
        if (!relaySess.isDirect) return false // Never nest relays!
        val wire = try {
            relaySess.link.encodeVia(destNode.bytes, how, datagram)
        } catch (_: Exception) {
            null
        } ?: return false
        sendLinkPacket(relaySess, wire)
        return true
    }

    private fun sendLinkPacket(ps: PeerSession, innerSealed: ByteArray) {
        if (ps.viaRelay != null) {
            val how = if (ps.isMine) 0 else MeshVia.VIA_TO_MAKER
            mu.withLock { forwardViaLocked(ps.viaRelay, ps.peerId, how, innerSealed) }
        } else {
            door.send(ps.remoteAddr, ps.wrapWire(innerSealed))
        }
    }

    private fun sendStreamOnSession(ps: PeerSession, token: Long, pkt: ByteArray, filler: Boolean): Boolean {
        return try {
            val wire = ps.link.encodeStream(token, pkt, filler = filler)
            sendLinkPacket(ps, wire)
            true
        } catch (_: Exception) {
            false
        }
    }

    // ---- Talk & Inbound Stream Handling ----

    /**
     * `v313.43` invitation-PSK isolation guard (`relay/mesh.go:433`):
     * never open, migrate, or accept Talk streams until this node is permanently in the network
     * AND the session's negotiated PSK matches the permanent pairwise key `map.shared(peerId)`.
     */
    internal fun canTalkOnSession(peerId: MeshID, sessionPsk: ByteArray): Boolean = mu.withLock {
        if (!map.isIn() || !map.knows(peerId)) return@withLock false
        val wantPsk = map.shared(peerId) ?: return@withLock false
        sessionPsk.contentEquals(wantPsk)
    }

    private fun canTalkOnSessionLocked(peerId: MeshID, ps: PeerSession): Boolean {
        if (!map.isIn() || !map.knows(peerId)) return false
        val wantPsk = map.shared(peerId) ?: return false
        return ps.psk.contentEquals(wantPsk)
    }

    private fun ensureMainTalkLocked(peerId: MeshID, ps: PeerSession): MeshTalk {
        val meta = peerMeta.getOrPut(peerId) { PeerMeta(peerId) }
        val peerHalf = if (ps.hasHave) ps.peerHalf else 0L
        val token = MeshTalkTokens.mainToken(map.self, meta.myHalf, peerId, peerHalf)
        val existing = mainTalks[peerId]
        if (existing != null && existing.token == token && !existing.conn.isClosed) {
            return existing
        }
        existing?.close()
        val t = createTalkLocked(
            peerId = peerId,
            token = token,
            isClient = map.self < peerId,
            peerHalf = peerHalf,
            sess = ps,
            isExit = false
        )
        mainTalks[peerId] = t
        return t
    }

    private fun createTalkLocked(
        peerId: MeshID,
        token: Long,
        isClient: Boolean,
        peerHalf: Long,
        sess: PeerSession,
        isExit: Boolean
    ): MeshTalk {
        return MeshTalk(
            peerId = peerId,
            token = token,
            isClient = isClient,
            peerHalf = peerHalf,
            sendPacket = { pkt, filler -> sendStreamOnSession(sess, token, pkt, filler) },
            maxPacket = { sess.link.maxStreamPayload(token) },
            owedBytes = { sess.link.owedBytes() },
            streamWindow = if (isExit) MeshTalk.EXIT_STREAM_WINDOW else MeshTalk.NON_EXIT_STREAM_WINDOW,
            connWindow = if (isExit) MeshTalk.EXIT_CONN_WINDOW else MeshTalk.NON_EXIT_CONN_WINDOW,
            sendBuffer = if (isExit) MeshTalk.EXIT_SEND_BUFFER else MeshTalk.NON_EXIT_SEND_BUFFER,
            onAccept = { fromId, stream -> handleIncomingStream(fromId, stream) },
            log = log
        )
    }

    private fun handleStreamFrame(ps: PeerSession, token: Long, data: ByteArray) {
        val talk = mu.withLock {
            if (!canTalkOnSessionLocked(ps.peerId, ps)) return@withLock null
            val main = mainTalks[ps.peerId]
            if (main != null && main.token == token) return@withLock main
            besideTalks[ps.peerId to token]?.let { return@withLock it }
            if (MeshTalkTokens.isBeside(token) && StreamConn.begins(data)) {
                val t = createTalkLocked(ps.peerId, token, isClient = false, peerHalf = ps.peerHalf, sess = ps, isExit = false)
                besideTalks[ps.peerId to token] = t
                return@withLock t
            }
            if (!MeshTalkTokens.isBeside(token)) {
                return@withLock ensureMainTalkLocked(ps.peerId, ps)
            }
            null
        }
        talk?.receive(data)
    }

    private fun handleIncomingStream(from: MeshID, stream: TsubasaStream) {
        val addr = stream.addr
        val allowed = mu.withLock { MeshStreamAcl.authorize(map, from, addr) }
        when (MeshStreamTarget.parse(addr)) {
            is MeshStreamTarget.Things -> {
                // Android sandbox acts as mesh consumer: return empty JSON array cleanly
                try {
                    stream.write("[]\n".toByteArray(Charsets.UTF_8))
                    stream.closeWrite()
                } catch (_: Exception) {}
                stream.close()
            }
            is MeshStreamTarget.Keeper -> {
                try {
                    val reqBytes = stream.read(4096, timeoutSeconds = 2.0)
                    val resp = handleRemoteKeeperHttp(allowed, reqBytes)
                    stream.write(resp.toByteArray(Charsets.UTF_8))
                    stream.closeWrite()
                } catch (_: Exception) {}
                stream.close()
            }
            is MeshStreamTarget.WholeIP -> {
                if (!allowed) {
                    stream.reset(MeshTalkTokens.RESET_NOT_GIVEN)
                } else {
                    handleWholePacketStream(from, stream)
                }
            }
            else -> {
                // Consumer-only Android VpnService resets unauthorized/unserved inbound dials with resetNotGiven = 5
                stream.reset(MeshTalkTokens.RESET_NOT_GIVEN)
            }
        }
    }

    // ---- Whole-Packet `"ip:"` Datagram Transport (ICMP / non-TCP/UDP) ----

    /** Sends a raw connectionless IPv4 packet (e.g. ICMP `ping`) to [peerId] over cached `"ip:"` pipe. */
    fun sendWholePacket(peerId: MeshID, packet: ByteArray) {
        if (packet.size < 20 || ((packet[0].toInt() ushr 4) and 0x0F) != 4) return
        val rewritten = packet.copyOf()
        val (adIp, meInside) = mu.withLock { adapterIp4 to map.inside(map.self)?.toIPv4Long() }
        val srcIp = readIPv4U32(rewritten, 12)
        if (meInside != null && srcIp == adIp) {
            MeshRuntime.rewriteIPv4Address(rewritten, 12, meInside)
        }

        val (box, shouldOpen) = mu.withLock {
            val existing = wholeStreams[peerId]
            val b = if (existing != null && !existing.closed) {
                existing
            } else {
                WholeStreamBox().also { wholeStreams[peerId] = it }
            }
            val openNow = b.lock.withLock {
                if (b.closed) return@withLock false
                b.lastActiveMs = System.currentTimeMillis()
                if (b.pipe != null) return@withLock false
                if (b.pending.size >= 64) b.pending.removeFirst()
                b.pending.addLast(rewritten)
                if (b.opening) return@withLock false
                b.opening = true
                true
            }
            b to openNow
        }

        if (shouldOpen) {
            val exec = wholeExec ?: return
            try {
                exec.execute {
                    val stream = try {
                        openStreamTo(peerId.toHex(), MeshTalkTokens.TARGET_WHOLE)
                    } catch (_: Exception) {
                        mu.withLock { if (wholeStreams[peerId] === box) wholeStreams.remove(peerId) }
                        box.lock.withLock {
                            box.opening = false
                            box.closed = true
                            box.pending.clear()
                        }
                        return@execute
                    }
                    attachAndRunWholeStream(peerId, box, stream)
                }
            } catch (_: Exception) {
                box.lock.withLock {
                    box.opening = false
                    box.closed = true
                    box.pending.clear()
                }
            }
            return
        }

        val livePipe = box.lock.withLock {
            if (box.closed) null else {
                box.lastActiveMs = System.currentTimeMillis()
                box.pipe
            }
        }
        if (livePipe != null) {
            try {
                livePipe.send(rewritten)
            } catch (_: Exception) {
                box.lock.withLock {
                    if (box.pipe === livePipe) {
                        box.pipe = null
                        box.closed = true
                    }
                }
                mu.withLock { if (wholeStreams[peerId] === box) wholeStreams.remove(peerId) }
                try { livePipe.close() } catch (_: Exception) {}
            }
        }
    }

    private fun handleWholePacketStream(from: MeshID, stream: TsubasaStream) {
        val exec = wholeExec
        if (exec == null || !running.get()) {
            stream.close()
            return
        }
        val box = mu.withLock {
            val existing = wholeStreams[from]
            if (existing != null && !existing.closed) {
                existing
            } else {
                WholeStreamBox().also { wholeStreams[from] = it }
            }
        }
        try {
            exec.execute { attachAndRunWholeStream(from, box, stream) }
        } catch (_: Exception) {
            stream.close()
        }
    }

    private fun attachAndRunWholeStream(peerId: MeshID, box: WholeStreamBox, stream: TsubasaStream) {
        val pipe = MeshDatagramPipe(stream) { 1000 }
        val (oldPipe, initialQueued, aborted) = box.lock.withLock {
            if (box.closed) {
                Triple(null, emptyList<ByteArray>(), true)
            } else {
                val prev = box.pipe
                box.opening = false
                box.pipe = pipe
                box.lastActiveMs = System.currentTimeMillis()
                val q = ArrayList<ByteArray>(box.pending.size).apply {
                    while (box.pending.isNotEmpty()) add(box.pending.removeFirst())
                }
                Triple(prev, q, false)
            }
        }
        if (aborted) {
            try { pipe.close() } catch (_: Exception) {}
            return
        }
        if (oldPipe != null) {
            try { oldPipe.close() } catch (_: Exception) {}
        }
        try {
            for (p in initialQueued) {
                pipe.send(p)
            }
            while (running.get() && !box.closed) {
                val raw = pipe.receive(timeoutSeconds = 60.0)
                if (raw.isEmpty()) break
                box.lastActiveMs = System.currentTimeMillis()
                deliverWholePacket(peerId, raw)
            }
        } catch (_: Exception) {
        } finally {
            val shouldRemove = box.lock.withLock {
                if (box.pipe === pipe) {
                    box.pipe = null
                    box.closed = true
                    true
                } else false
            }
            if (shouldRemove) {
                mu.withLock { if (wholeStreams[peerId] === box) wholeStreams.remove(peerId) }
            }
            try { pipe.close() } catch (_: Exception) {}
        }
    }

    /**
     * Validates & delivers an inbound connectionless IPv4 packet received on `"ip:"`
     * matching Go `relay/adapter.go:tookWhole` (allows `itsOwn`/`behindIt`/`outOfIt` rules or ICMP replies).
     */
    internal fun deliverWholePacket(fromPeer: MeshID, rawPacket: ByteArray) {
        if (rawPacket.size < 20 || ((rawPacket[0].toInt() ushr 4) and 0x0F) != 4) return
        val proto = rawPacket[9].toInt() and 0xFF
        if (proto == 6 || proto == 17) return
        val src = MeshAddr.fromBytes(rawPacket.copyOfRange(12, 16)) ?: return
        val dst = MeshAddr.fromBytes(rawPacket.copyOfRange(16, 20)) ?: return

        val isIcmpAnswer = if (proto == 1) {
            val fragOff = ((rawPacket[6].toInt() and 0x1F) shl 8) or (rawPacket[7].toInt() and 0xFF)
            val ihl = (rawPacket[0].toInt() and 0x0F) * 4
            if (fragOff == 0 && ihl >= 20 && rawPacket.size > ihl) {
                val icmpType = rawPacket[ihl].toInt() and 0xFF
                icmpType == 0 || icmpType == 3 || icmpType == 11
            } else false
        } else false

        val (meInside, adIp, allowed, sink) = mu.withLock {
            val meIn = map.inside(map.self)
            val theirs = map.inside(fromPeer)
            val kind = when {
                meIn != null && dst == meIn -> MeshKind.ITS_OWN
                map.node(map.self).cert.behind.any { it.contains(dst) } -> MeshKind.BEHIND_IT
                dst.isPublicOpen -> MeshKind.OUT_OF_IT
                else -> null
            }
            val byRule = kind != null && theirs == src && map.may(fromPeer, kind, MeshTalkTokens.TARGET_WHOLE)
            val byAnswer = meIn == dst && isIcmpAnswer && (theirs == src || map.at(src).first.isEmpty())
            WholeDeliverySnap(meIn, adapterIp4, byRule || byAnswer, onWholePacket)
        }
        if (!allowed) return
        val pkt = rawPacket.copyOf()
        if (meInside != null && dst == meInside) {
            MeshRuntime.rewriteIPv4Address(pkt, 16, adIp)
        }
        sink?.invoke(pkt)
    }

    private data class WholeDeliverySnap(
        val meInside: MeshAddr?,
        val adapterIp4: Long,
        val allowed: Boolean,
        val sink: ((ByteArray) -> Unit)?
    )

    private fun readIPv4U32(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFFL) shl 24) or
            ((b[off + 1].toLong() and 0xFFL) shl 16) or
            ((b[off + 2].toLong() and 0xFFL) shl 8) or
            (b[off + 3].toLong() and 0xFFL)

    // ---- Read-Only BitTorrent DHT Rendezvous (`relay/find.go`) ----

    private fun syncMissedLocked(nowMs: Long) {
        val me = map.node(map.self)
        fun meets(id: MeshID): Boolean = map.node(id).cert.at.isNotEmpty()
        val there = !findEnabled ||
            map.late(nowMs) ||
            (me.cert.can and MeshRights.REVOKED) != 0 ||
            (sessionsByPeer.isNotEmpty() && meets(map.self)) ||
            sessionsByPeer.keys.any { meets(it) }
        val may = map.nodes().any { meets(it.id) }
        val gone = LinkedHashSet<MeshID>()
        if (!there) {
            for (n in map.nodes()) {
                if (n.id == map.self || sessionsByPeer.containsKey(n.id)) continue
                if (map.shared(n.id) != null) gone.add(n.id)
            }
            for (inv in map.invitations(nowMs)) {
                if (sessionsByPeer.containsKey(inv.id)) continue
                if (inv.cert.by == map.self || inv.cert.by.isZero || (inv.cert.isGuest && map.deal(map.self, inv.id))) {
                    gone.add(inv.id)
                }
            }
            val reachableViaOther = ArrayList<MeshID>()
            for (id in gone) {
                for (other in sessionsByPeer.keys) {
                    if (map.way(other, id) != null) {
                        reachableViaOther.add(id)
                        break
                    }
                }
            }
            gone.removeAll(reachableViaOther.toSet())
        }
        missed.keys.retainAll(gone)
        for (id in gone) {
            if (!missed.containsKey(id)) {
                val next = if (may || meetTargetsLocked(id).isNotEmpty()) nowMs + MeshRuntime.MISSED_FOR_MS else nowMs
                missed[id] = MissedEntry(sinceMs = nowMs, nextMs = next)
            }
        }
    }

    internal fun missesLocked(nowMs: Long): Triple<List<MeshID>, List<MeshID>, List<MeshID>> {
        syncMissedLocked(nowMs)
        val look = ArrayList<MeshID>()
        val again = ArrayList<MeshID>()
        val leave = ArrayList<MeshID>()
        for ((id, m) in missed) {
            if (m.nextMs - nowMs > MeshRuntime.LOOK_MOST_MS ||
                m.againMs - nowMs > MeshRuntime.LOOK_MOST_MS ||
                m.untilMs - nowMs > MeshRuntime.DHT_REPUBLISH_MS
            ) {
                m.sinceMs = nowMs
                m.nextMs = nowMs
                m.againMs = nowMs
                m.untilMs = nowMs
            }
            val between = m.near && !seldom
            val due = nowMs >= m.nextMs
            if (due || (between && nowMs >= m.againMs)) {
                val interval = minOf(maxOf((nowMs - m.sinceMs) / 1000L, MeshRuntime.LOOK_AGAIN_MS), MeshRuntime.LOOK_MOST_MS)
                m.againMs = nowMs + interval
                if (!due) {
                    again.add(id)
                }
            }
            if (due) {
                val isInvited = (map.node(id).cert.can and MeshRights.INVITED) != 0
                val most = if (isInvited && (nowMs - m.sinceMs) < MeshRuntime.LOOK_MOST_MS) {
                    MeshRuntime.LOOK_SOON_MS
                } else {
                    MeshRuntime.LOOK_MOST_MS
                }
                look.add(id)
                m.nextMs = nowMs + minOf(maxOf((nowMs - m.sinceMs) / 4L, MeshRuntime.LOOK_LEAST_MS), most)
            }
            if ((due || m.untilMs != 0L) && (nowMs >= m.untilMs || m.left != myPlaces)) {
                leave.add(id)
                m.left = ArrayList(myPlaces)
                m.untilMs = nowMs + MeshRuntime.DHT_REPUBLISH_MS
            }
        }
        return Triple(look, again, leave)
    }

    private fun safeDhtTick() {
        if (!running.get() || !findEnabled) return
        val now = System.currentTimeMillis()
        val (toLook, toAgain, toLeave) = mu.withLock {
            recomputePlacesLocked(now)
            val (l, a, lv) = missesLocked(now)
            Triple(l.take(3), a.take(3), lv.take(3))
        }
        if (toLook.isEmpty() && toAgain.isEmpty() && toLeave.isEmpty()) return

        val node = ensureDhtNode()
        var anyAlone = false
        var anyChanged = false

        fun looks(id: MeshID, getFn: (ByteArray) -> Pair<ByteArray, Long>): Exception? {
            var err: Exception? = null
            try {
                val spots = mu.withLock { MeshWhereaboutsCodec.spots(map, id, System.currentTimeMillis()) }
                for (pub in spots) {
                    try {
                        val (word, _) = getFn(pub)
                        val ts = System.currentTimeMillis()
                        val found = mu.withLock { MeshWhereaboutsCodec.found(map, id, word, ts) }
                        if (found != null) {
                            mu.withLock {
                                val m = missed[id]
                                if (m != null && found.whenMs > m.whenMs) {
                                    m.whenMs = found.whenMs
                                    m.at = found.at
                                    peerMeta[id]?.lastDialMs = 0L
                                    anyChanged = true
                                }
                            }
                            break
                        }
                    } catch (_: DHTNode.DHTException.None) {
                        continue
                    } catch (e: Exception) {
                        err = e
                        return err
                    }
                }
                return null
            } finally {
                mu.withLock {
                    missed[id]?.near = err !is DHTNode.DHTException.Alone
                }
            }
        }

        for (id in toLook) {
            val err = looks(id) { pub -> node.get(pub) { !running.get() } }
            if (err is DHTNode.DHTException.Alone) anyAlone = true
        }
        for (id in toAgain) {
            var err = looks(id) { pub -> node.again(pub) { !running.get() } }
            if (err is DHTNode.DHTException.Alone) {
                err = looks(id) { pub -> node.get(pub) { !running.get() } }
            }
            if (err is DHTNode.DHTException.Alone) anyAlone = true
        }
        for (id in toLeave) {
            val signKey = mu.withLock { MeshWhereaboutsCodec.leave(map, id, emptyList(), now)?.first } ?: continue
            var err: Exception? = null
            try {
                node.put(signKey, {
                    val ts = System.currentTimeMillis()
                    mu.withLock {
                        seesLocked(node.seenAddresses(), ts)
                        recomputePlacesLocked(ts)
                        val m = missed[id]
                        if (m == null || myPlaces.isEmpty()) {
                            0L to null
                        } else {
                            m.left = ArrayList(myPlaces)
                            MeshWhereaboutsCodec.leave(map, id, m.left, ts)?.let { ts to it.second } ?: (0L to null)
                        }
                    }
                }) { !running.get() }
            } catch (e: Exception) {
                err = e
                if (e is DHTNode.DHTException.Alone) anyAlone = true
            }
            if (err != null && running.get()) {
                mu.withLock {
                    missed[id]?.let { it.untilMs = it.nextMs }
                }
            }
        }

        val endNow = System.currentTimeMillis()
        mu.withLock {
            seesLocked(node.seenAddresses(), endNow)
            dhtAlone = anyAlone
            val curLosses = lossesLocked(endNow)
            if (curLosses != lastLosses) {
                lastLosses = curLosses
                anyChanged = true
            }
        }
        val known = node.known()
        if (known.isNotEmpty() && !anyAlone) {
            try { dir.keepTable(known) } catch (_: Exception) {}
        }
        if (anyAlone || known.isEmpty()) {
            dhtNode = null
        }
        if (anyChanged) onChanged()
    }

    private fun ensureDhtNode(): DHTNode {
        dhtNode?.let { return it }
        val known = ArrayList<MeshAddrPort>(dir.readTable())
        for (fb in DHTNode.FALLBACK_IPS) {
            MeshAddrPort.parse(fb)?.let { if (!known.contains(it)) known.add(it) }
        }
        for (entry in DHTNode.ENTRIES) {
            val colon = entry.lastIndexOf(':')
            if (colon <= 0) continue
            val host = entry.substring(0, colon)
            val port = entry.substring(colon + 1).toIntOrNull() ?: continue
            try {
                for (ia in InetAddress.getAllByName(host)) {
                    if (ia is Inet4Address) {
                        val ap = MeshAddrPort(MeshAddr.fromInetAddress(ia), port)
                        if (!known.contains(ap)) known.add(ap)
                    }
                }
            } catch (_: Exception) {}
        }
        val created = DHTNode(send = { to, pkt -> door.send(to, pkt) }, initialKnown = known)
        dhtNode = created
        return created
    }

    // ---- Internal Helpers ----

    private fun refreshKeyTableLocked(nowMs: Long) {
        val active = HashMap<MeshID, ByteArray>()
        for (n in map.nodes() + map.invitations(nowMs)) {
            if (n.id == map.self) continue
            map.shared(n.id)?.let { active[n.id] = it }
        }
        for ((id, psk) in map.outs(nowMs)) {
            if (!active.containsKey(id)) active[id] = psk
        }
        responders.entries.removeIf { !active.containsKey(it.key) }
        responderObfs.entries.removeIf { !active.containsKey(it.key) }
        for ((id, psk) in active) {
            val existing = responders[id]
            if (existing == null || !existing.first.contentEquals(psk)) {
                responders[id] = psk to TsubasaResponder(psk, caps = MeshRuntime.MESH_CAPS)
                responderObfs[id] = Obfuscator(psk, ObfsMode.PLAIN)
            }
        }
    }

    private fun buildGuestAclLocked(): Map<MeshID, Set<MeshID>> {
        val out = HashMap<MeshID, Set<MeshID>>()
        val allNodes = map.nodes()
        val now = System.currentTimeMillis()
        for (g in allNodes + map.invitations(now)) {
            if (g.cert.isGuest) {
                out[g.id] = allNodes.filter { map.deal(g.id, it.id) }.map { it.id }.toSet()
            }
        }
        for (id in map.outs(now).keys) {
            if ((map.node(id).cert.can and (MeshRights.REVOKED or MeshRights.INVITED)) != 0) {
                out[id] = emptySet()
            }
        }
        return out
    }

    /**
     * Resolves where other peers (or the DHT table fallback) observe our UDP door (`relay/door.go:doorAt`),
     * flagging `moves = true` when observers agree on the public IPv4 address but disagree on port (symmetric NAT).
     */
    internal fun doorAt(): MeshPlace? = mu.withLock { doorAtLocked() }

    private fun doorAtLocked(): MeshPlace? {
        val raw = seenByPeer.values.toList()
        val hasPublic = raw.any { it.addr.isPublicOpen }
        val all = if (hasPublic) raw.filter { it.addr.isPublicOpen } else raw
        if (all.isEmpty()) return dhtSeen
        val ag = MeshRuntime.agreed(all) ?: return null
        return if (ag.says > 1 || ag.says == all.size) {
            MeshPlace(addr = ag.at, seen = true, moves = ag.says > 1 && ag.port == 1)
        } else {
            null
        }
    }

    /**
     * Updates [dhtSeen] from BitTorrent DHT BEP 5 reflexive observations (`relay/find.go:sees`).
     * Under symmetric NAT (`most(says) && !most(port)`), publishes `MeshPlace(seen=true, moves=true)`
     * and stays pinned to the first port for that host IP so peers behind the same NAT match over LAN.
     */
    internal fun sees(all: List<MeshAddrPort>, nowMs: Long = System.currentTimeMillis()) = mu.withLock {
        seesLocked(all, nowMs)
    }

    private fun seesLocked(all: List<MeshAddrPort>, nowMs: Long) {
        val ag = MeshRuntime.agreed(all) ?: return
        fun most(n: Int): Boolean = n > 2 && 2 * n > all.size
        if (!most(ag.says)) return
        val isPlace = MeshPlace(addr = ag.at, seen = true, moves = !most(ag.port))
        val cur = dhtSeen
        if (isPlace == cur || (isPlace.moves && cur != null && cur.moves && ag.at.addr == cur.addr.addr)) {
            return
        }
        dhtSeen = isPlace
        recomputePlacesLocked(nowMs)
    }

    /**
     * Diagnostic reason each missed peer or invitation has not connected after 15s (`relay/find.go:losses`):
     * - `"network"`: nobody in DHT answers (`dhtAlone`)
     * - `"routers"`: symmetric NAT (`moves == true`) on either side without mutual IPv6
     * - `"other"`: peer is offline / unreachable
     */
    internal fun losses(nowMs: Long = System.currentTimeMillis()): Map<MeshID, String> = mu.withLock {
        lossesLocked(nowMs)
    }

    internal fun lossesLocked(nowMs: Long): Map<MeshID, String> {
        val all = HashMap<MeshID, String>()
        fun isSix(p: MeshPlace): Boolean = p.addr.addr.is6
        fun isMoves(p: MeshPlace): Boolean = p.moves
        for ((id, m) in missed) {
            if (nowMs - m.sinceMs < MeshRuntime.LOST_AFTER_MS) continue
            val why = when {
                dhtAlone -> MeshRuntime.LOST_NET
                (myPlaces.any(::isMoves) || m.at.any(::isMoves)) &&
                    !(myPlaces.any(::isSix) && m.at.any(::isSix)) &&
                    m.at.isNotEmpty() -> MeshRuntime.LOST_ROUTERS
                else -> MeshRuntime.LOST_OTHER
            }
            all[id] = why
        }
        return all
    }

    private fun recomputePlacesLocked(nowMs: Long) {
        val places = ArrayList<MeshPlace>()
        val me = map.node(map.self)
        val port = door.localPort
        val (lanV4, globalV6) = MeshDoor.localAddresses()
        if (me.cert.at.isEmpty()) {
            val seen = doorAtLocked()
            if (seen != null) {
                places.add(seen)
                if (lanV4 != null && port > 0 && lanV4 != seen.addr.addr) {
                    places.add(MeshPlace(MeshAddrPort(lanV4, port), near = true))
                }
            } else if (lanV4 != null && port > 0 && !lanV4.isLoopback) {
                places.add(MeshPlace(MeshAddrPort(lanV4, port), near = true))
            }
            if (globalV6 != null && port > 0) {
                places.add(MeshPlace(MeshAddrPort(globalV6, port), seen = true))
            }
        } else if (lanV4 != null && port > 0 && !lanV4.isPublicOpen && !lanV4.isLoopback) {
            places.add(MeshPlace(MeshAddrPort(lanV4, port), near = true))
        }
        if (places != myPlaces) {
            myPlaces = places
            map.setReached(places, nowMs)
        }
    }

    private fun outsideAddrsLocked(n: MeshNode): List<MeshAddr> {
        val out = ArrayList<MeshAddr>()
        for (a in n.cert.at) out.add(a.addr)
        for (p in n.said.at) {
            if (!p.near) out.add(p.addr.addr)
        }
        return out
    }

    private fun myOutsideAddrsLocked(): List<MeshAddr> {
        val mine = ArrayList(outsideAddrsLocked(map.node(map.self)))
        for (ap in seenByPeer.values) mine.add(ap.addr)
        dhtSeen?.let { mine.add(it.addr.addr) }
        return mine
    }

    private fun behindOne(at: List<MeshPlace>, mine: List<MeshAddr>): Boolean =
        at.any { p -> !p.near && mine.contains(p.addr.addr) }

    internal fun isOnSameLanSubnet(ip: MeshAddr): Boolean =
        MeshDoor.isOnSameLanSubnet(ip, localSubnetsProvider())

    internal fun meetTargetsLocked(peerId: MeshID): List<MeshAddrPort> {
        val n = map.node(peerId)
        val hasPublic = reachedAt(n).isNotEmpty()
        val mine = myOutsideAddrsLocked()
        val same = outsideAddrsLocked(n).any { mine.contains(it) }
        val nearOut = ArrayList<MeshAddrPort>()
        val otherOut = ArrayList<MeshAddrPort>()

        fun addTarget(addr: MeshAddrPort, isNear: Boolean) {
            if (nearOut.contains(addr) || otherOut.contains(addr)) return
            if (isNear) nearOut.add(addr) else otherOut.add(addr)
        }

        for (p in n.said.at) {
            val nearAllowed = p.near && (same || mine.isEmpty() || isOnSameLanSubnet(p.addr.addr))
            if (nearAllowed) {
                addTarget(p.addr, isNear = true)
            } else if (p.seen && !hasPublic) {
                addTarget(p.addr, isNear = false)
            }
        }
        val found = missed[peerId]?.at.orEmpty()
        val foundSame = behindOne(found, mine)
        for (p in found) {
            val nearAllowed = p.near && (foundSame || mine.isEmpty() || isOnSameLanSubnet(p.addr.addr))
            if (nearAllowed) {
                addTarget(p.addr, isNear = true)
            } else if (!p.near) {
                addTarget(p.addr, isNear = false)
            }
        }
        // Prioritize Near LAN addresses ahead of Seen WAN addresses so LAN peers connect directly in <1ms.
        val out = ArrayList<MeshAddrPort>(nearOut.size + otherOut.size)
        out.addAll(nearOut)
        out.addAll(otherOut)
        return out
    }

    /**
     * Handles an inbound remote HTTP request on the `tsubasa:` keeper stream (`cmd/tsubasa-tun/control.go`
     * & `settings.go`, v314.03): blocks remote `manage` peers from mutating mesh membership via
     * `/v1/ask`, `POST /v1/map`, or `POST /v1/run` mesh mutation commands (`403 Forbidden`).
     */
    internal fun handleRemoteKeeperHttp(allowed: Boolean, requestBytes: ByteArray): String {
        if (!allowed) {
            val body = "the machine that asks is not one that may see to this one"
            return "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
        }
        val reqText = String(requestBytes, Charsets.UTF_8)
        val firstLine = reqText.lineSequence().firstOrNull()?.trim().orEmpty()
        val parts = firstLine.split(' ')
        val method = parts.getOrNull(0)?.uppercase().orEmpty()
        val rawPath = parts.getOrNull(1).orEmpty()
        val path = rawPath.substringBefore('?')
        val forbiddenMutation = path == "/v1/ask" ||
            path.startsWith("/v1/ask/") ||
            (method == "POST" && (path == "/v1/map" || path.startsWith("/v1/map/"))) ||
            (method == "POST" && path == "/v1/run" && isForbiddenRemoteMeshRun(reqText))
        if (forbiddenMutation) {
            val errJson = """{"error":"who is in the network, and as what, is said at a machine that may (admit), and not by way of another"}"""
            return "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: ${errJson.length}\r\nConnection: close\r\n\r\n$errJson"
        }
        val ver = runsVersion.substringAfter(' ', "314.03")
        val body = """{"program":"yamabiko","version":"$ver","system":"android/arm64","began":"android","on_trial":false}"""
        return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
    }

    private fun isForbiddenRemoteMeshRun(httpReq: String): Boolean {
        val bodyIdx = httpReq.indexOf("\r\n\r\n")
        val body = if (bodyIdx >= 0) httpReq.substring(bodyIdx + 4) else httpReq
        val match = Regex("\"args\"\\s*:\\s*\\[(.*?)]", RegexOption.DOT_MATCHES_ALL).find(body) ?: return false
        val tokens = Regex("\"([^\"]*)\"").findAll(match.groupValues[1]).map { it.groupValues[1] }.toList()
        return tokens.isNotEmpty() && tokens[0] == "mesh" && (tokens.size < 2 || tokens[1] != "show")
    }

    internal fun reachedAt(n: MeshNode): List<MeshAddrPort> {
        val out = ArrayList<MeshAddrPort>(n.cert.at)
        for (p in n.said.at) {
            // v314.03 security hardening (`relay/mesh.go:reachedAt`): reject self-reported private,
            // CGNAT, link-local, loopback, and cloud metadata addresses.
            if (!p.seen && !p.near && p.addr.addr.isPublicOpen && !out.contains(p.addr)) {
                out.add(p.addr)
            }
        }
        return out
    }

    private fun onEnteredNetworkLocked(nowMs: Long) {
        // Transition from bootstrap invitation key to permanent self key:
        // drop bootstrap sessions so we immediately re-handshake under permanent pairwise PSKs!
        persistNowLocked()
        val oldPeers = sessionsByPeer.keys.toList()
        for (pid in oldPeers) {
            sessionsByPeer.remove(pid)?.let { sessionsBySid.remove(it.sid) }
            map.down(pid, nowMs)
        }
        pendingDials.clear()
        mainTalks.values.forEach { it.close() }
        mainTalks.clear()
        for (pm in peerMeta.values) {
            pm.lastDialMs = 0L
            pm.dialTries = 0
        }
        refreshKeyTableLocked(nowMs)
        planDialsLocked(nowMs)
    }

    private fun persistNowLocked() {
        try {
            dir.keep(map)
            lastSavedDigest = map.digest()
            lastSavedSigned = map.signedCount
            saveDueMs = 0L
        } catch (e: Exception) {
            log?.invoke("mesh keep failed: ${e.message}")
        }
    }

    // ---- Snapshots ----

    fun snapshotOwner(): MeshSnapshot = mu.withLock {
        val now = System.currentTimeMillis()
        val me = map.node(map.self)
        val state = computeStateLocked(me, now)
        val lossMap = lossesLocked(now)
        val peers = buildPeerSnapshotsLocked(shareIdOverride = null, lossMap = lossMap)
        val names = map.nodes().associate { it.id to it.cert.name }
        val invs = map.invitations(now).map { inv ->
            MeshInviteSnapshot(
                id = inv.id.toHex(),
                rights = MeshRights.format(inv.cert.can and MeshRights.INVITED.inv()),
                untilMs = inv.cert.untilMs(),
                isGuest = inv.cert.isGuest,
                only = inv.cert.only.map { MeshGiven(names[it.of] ?: it.of.toHex(), it.what) },
                lost = lossMap[inv.id]
            )
        }
        val selfLost = when {
            lossMap.values.any { it == MeshRuntime.LOST_NET } -> MeshRuntime.LOST_NET
            !map.isIn() && lossMap.values.any { it == MeshRuntime.LOST_ROUTERS } -> MeshRuntime.LOST_ROUTERS
            !map.isIn() && lossMap.values.any { it == MeshRuntime.LOST_OTHER } -> MeshRuntime.LOST_OTHER
            else -> lossMap[map.self]
        }
        MeshSnapshot(
            state = state,
            selfId = map.self.toHex(),
            selfName = me.cert.name,
            selfInsideIp = me.inside?.toString().orEmpty(),
            selfRights = MeshRights.format(me.cert.can),
            digestHex = map.digest().toHex(),
            peers = peers,
            invitations = invs,
            handedBytes = handedBytes.get(),
            mapFramesSent = mapFramesSent.get(),
            localDoorPort = door.localPort,
            selfLost = selfLost
        )
    }

    fun snapshotShare(): MeshShareSummary = mu.withLock {
        val now = System.currentTimeMillis()
        val me = map.node(map.self)
        val lossMap = lossesLocked(now)
        MeshShareSummary(
            shareId = shareId,
            selfName = me.cert.name,
            state = computeStateLocked(me, now),
            peers = buildPeerSnapshotsLocked(shareIdOverride = shareId, lossMap = lossMap).filter { !it.isSelf }
        )
    }

    private fun computeStateLocked(me: MeshNode, nowMs: Long): MeshNetworkState = when {
        map.late(nowMs) -> MeshNetworkState.EXPIRED
        (me.cert.can and MeshRights.REVOKED) != 0 -> MeshNetworkState.REVOKED
        !map.isIn() -> MeshNetworkState.JOINING
        else -> MeshNetworkState.ACTIVE
    }

    private fun buildPeerSnapshotsLocked(
        shareIdOverride: String?,
        lossMap: Map<MeshID, String> = emptyMap()
    ): List<MeshPeerSnapshot> {
        val allNodes = map.nodes().filter { (it.cert.can and MeshRights.REVOKED) == 0 }
        val names = allNodes.associate { it.id to it.cert.name }
        val me = map.node(map.self)
        val canManage = (me.cert.can and MeshRights.MANAGE) != 0
        return allNodes.map { n ->
            val isSelf = n.id == map.self
            val sess = sessionsByPeer[n.id]
            val online = isSelf || (sess != null && !sess.link.pqPending)
            val direct = isSelf || (sess?.isDirect == true)
            val viaName = sess?.viaRelay?.let { names[it] ?: it.toHex() }
            val rttMs = when {
                isSelf -> 0.0
                sess != null -> {
                    val m = sess.link.minRTTSeconds()
                    if (m > 0.0) m * 1000.0 else (map.way(map.self, n.id)?.rttMs ?: 0.0)
                }
                else -> map.way(map.self, n.id)?.rttMs ?: 0.0
            }
            val loss = sess?.link?.inboundLossSample()?.first ?: (map.way(map.self, n.id)?.loss ?: 0.0)
            val allAt = (n.cert.at.map { it.toString() } + n.said.at.map { it.addr.toString() }).distinct()
            MeshPeerSnapshot(
                id = n.id.toHex(),
                name = n.cert.name,
                fqdn = "${n.cert.name}.internal",
                insideIp = n.inside?.toString().orEmpty(),
                rights = MeshRights.format(n.cert.can),
                rank = n.cert.rank,
                byName = if (n.cert.by.isZero) "owner" else (names[n.cert.by] ?: n.cert.by.toHex()),
                runs = if (isSelf) runsVersion else n.said.runs,
                online = online,
                direct = direct,
                viaRelayName = viaName,
                rttMs = rttMs,
                loss = loss,
                isSelf = isSelf,
                isExit = (n.cert.can and MeshRights.EXIT) != 0,
                isRelay = (n.cert.can and MeshRights.RELAY) != 0,
                isGuest = n.cert.isGuest,
                canManage = !isSelf && canManage,
                behind = n.cert.behind.map { it.toString() },
                at = allAt,
                only = n.cert.only.map { MeshGiven(names[it.of] ?: it.of.toHex(), it.what) },
                shareId = shareIdOverride,
                lost = if (online) null else lossMap[n.id]
            )
        }.sortedWith(compareByDescending<MeshPeerSnapshot> { it.isSelf }.thenByDescending { it.online }.thenBy { it.rttMs }.thenBy { it.name })
    }
}
