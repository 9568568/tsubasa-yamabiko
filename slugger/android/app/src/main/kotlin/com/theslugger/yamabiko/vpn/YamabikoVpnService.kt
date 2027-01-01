package com.theslugger.yamabiko.vpn

import android.app.Notification
import android.graphics.BitmapFactory
import android.graphics.Color
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.mesh.runtime.MeshExitSpec
import com.theslugger.tsubasa.mesh.runtime.MeshRuntime
import com.theslugger.tsubasa.mesh.runtime.MeshTunRouter
import com.theslugger.tsubasa.routing.IPv4CIDR
import com.theslugger.tsubasa.routing.LinkOnlyFilter
import com.theslugger.tsubasa.routing.PacketDNSInterceptor
import com.theslugger.tsubasa.routing.Refuser6
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.transport.HostResolver
import com.theslugger.tsubasa.transport.LineMemory
import com.theslugger.tsubasa.stream.CCResume
import com.theslugger.tsubasa.transport.ServerEndpoint
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.tsubasa.transport.TunnelConfig
import com.theslugger.yamabiko.MainActivity
import com.theslugger.yamabiko.R
import com.theslugger.yamabiko.YamabikoApp
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Pure Kotlin Android `VpnService` powered directly by `TsubasaEngine`:
 * - Rule Mode (`routing_policy=rule`): zero-false-positive GeoIP route bypass + per-app bypass + concurrent Smart-DNS
 * - Global Mode (`routing_policy=global`): full IPv4 tunnel + tunnel DNS
 * - Serialized start/stop executor for 1-tap seamless node switching without manual disconnect
 * - Active physical network tracking (`onAvailable` + `onLost` + `setUnderlyingNetworks`) for seamless Wi-Fi <-> 5G handoff
 */
class YamabikoVpnService : VpnService() {
    companion object {
        private const val TAG = "YamabikoVPN"
        private const val CHANNEL_ID = "yamabiko_vpn_channel"
        private const val NOTIF_ID = 1001

        /** High-speed local TUN MTU matching iOS `iosHighSpeedUtunMTU = 4064` (3.27x fewer TUN syscalls). */
        const val ANDROID_HIGH_SPEED_TUN_MTU = 4064

        internal fun effectiveAndroidTunMTU(configMTU: Int): Int =
            if (configMTU == 1280 || configMTU <= 0) ANDROID_HIGH_SPEED_TUN_MTU
            else configMTU.coerceIn(1200, 4096)

        /**
         * Result of a single physical-network pre-resolution pass shared verbatim between
         * `TsubasaEngine` and `VpnService.Builder` route exclusions (prevents GeoDNS / round-robin mismatch).
         */
        internal data class PreResolvedEndpoints(
            val primaryIps: List<String>,
            val alsoIps: Map<String, List<String>>,
            val excludedV4: Set<Long>,
            val excludedV6: Set<InetAddress>,
            val bypassDomains: Set<String>
        )

        /**
         * Resolves primary server host and any `also=` hosts ONCE via [resolver] and extracts exact
         * IPv4/IPv6 exclusion sets plus lowercased non-IP `bypassDomains` for [PacketDNSInterceptor].
         */
        internal fun preResolveEndpoints(
            server: String,
            also: List<String>,
            resolver: (String) -> List<InetAddress>
        ): PreResolvedEndpoints {
            val ep = ServerEndpoint.parse(server)
            val primaryHost = ep?.host?.trim().orEmpty()
            val primaryPort = ep?.port ?: 15300

            val excludedV4 = LinkedHashSet<Long>()
            val excludedV6 = LinkedHashSet<InetAddress>()
            val bypassDomains = LinkedHashSet<String>()
            val primaryIps = ArrayList<String>()
            val alsoIps = LinkedHashMap<String, List<String>>()

            fun recordAddrs(addrs: List<InetAddress>, sinkStrings: MutableList<String>) {
                for (addr in addrs) {
                    val hostAddr = addr.hostAddress?.substringBefore('%') ?: continue
                    if (!sinkStrings.contains(hostAddr)) sinkStrings.add(hostAddr)
                    val raw = addr.address
                    if (raw.size == 4) {
                        val ip4 = ((raw[0].toLong() and 0xFFL) shl 24) or
                            ((raw[1].toLong() and 0xFFL) shl 16) or
                            ((raw[2].toLong() and 0xFFL) shl 8) or
                            (raw[3].toLong() and 0xFFL)
                        excludedV4.add(ip4)
                    } else if (raw.size == 16) {
                        excludedV6.add(addr)
                    }
                }
            }

            if (primaryHost.isNotEmpty()) {
                val lit = HostResolver.parseIpLiteral(primaryHost)
                if (lit != null) {
                    recordAddrs(listOf(lit), primaryIps)
                } else {
                    bypassDomains.add(primaryHost.lowercase().trimEnd('.'))
                    val resolved = try {
                        HostResolver.orderPreferIPv4(resolver(primaryHost))
                    } catch (_: Exception) {
                        emptyList()
                    }
                    recordAddrs(resolved, primaryIps)
                }
            }

            val seenAlsoHosts = HashSet<String>()
            for (extra in also) {
                val host = ServerEndpoint.parseWithDefaultPort(extra, primaryPort)?.host?.trim().orEmpty()
                if (host.isEmpty()) continue
                val key = host.lowercase().trimEnd('.')
                if (key == primaryHost.lowercase().trimEnd('.') || !seenAlsoHosts.add(key)) continue
                val lit = HostResolver.parseIpLiteral(host)
                val list = ArrayList<String>()
                if (lit != null) {
                    recordAddrs(listOf(lit), list)
                } else {
                    bypassDomains.add(key)
                    val resolved = try {
                        HostResolver.orderPreferIPv4(resolver(host))
                    } catch (_: Exception) {
                        emptyList()
                    }
                    recordAddrs(resolved, list)
                }
                if (list.isNotEmpty()) {
                    alsoIps[key] = list
                }
            }

            return PreResolvedEndpoints(
                primaryIps = primaryIps,
                alsoIps = alsoIps,
                excludedV4 = excludedV4,
                excludedV6 = excludedV6,
                bypassDomains = bypassDomains
            )
        }

        const val ACTION_CONNECT = "com.theslugger.yamabiko.ACTION_CONNECT"
        const val ACTION_CONNECT_MESH = "com.theslugger.yamabiko.ACTION_CONNECT_MESH"
        const val ACTION_DISCONNECT = "com.theslugger.yamabiko.ACTION_DISCONNECT"
        const val ACTION_RESTART = "com.theslugger.yamabiko.ACTION_RESTART"
        const val EXTRA_CONFIG_JSON = "config_json"
        const val EXTRA_BYPASS_PACKAGES = "bypass_packages"
        const val EXTRA_APP_ROUTING_MODE = "app_routing_mode"
        const val EXTRA_APP_PACKAGES = "app_packages"
        const val APP_ROUTING_PROXY_SELECTED = "proxy_selected"
        const val APP_ROUTING_BYPASS_SELECTED = "bypass_selected"
        const val EXTRA_MESH_EXIT = "mesh_exit"
        const val EXTRA_TUN_ADDR = "tun_addr"
        const val EXTRA_ROUTING_POLICY = "routing_policy"
        const val EXTRA_STRICT_PRIVACY_DNS = "strict_privacy_dns"
        const val EXTRA_ALLOW_HTTP3 = "allow_http3"

        private val json = Json { ignoreUnknownKeys = true }

        @Volatile
        var activeInstance: YamabikoVpnService? = null
            private set

        @Volatile
        private var uiForeground: Boolean = false

        fun setUiForeground(foreground: Boolean) {
            uiForeground = foreground
            activeInstance?.syncTelemetrySchedule()
        }

        fun start(
            context: Context,
            config: TunnelConfig,
            appPackages: List<String> = emptyList(),
            appRoutingMode: String = APP_ROUTING_PROXY_SELECTED
        ) {
            val intent = Intent(context, YamabikoVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_CONFIG_JSON, json.encodeToString(config))
                putExtra(EXTRA_APP_ROUTING_MODE, appRoutingMode)
                putStringArrayListExtra(EXTRA_APP_PACKAGES, ArrayList(appPackages))
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun startMesh(
            context: Context,
            exitSpec: MeshExitSpec?,
            tunAddr: String,
            routingPolicy: String = "rule",
            strictPrivacyDNS: Boolean = false,
            allowHTTP3: Boolean = false,
            appPackages: List<String> = emptyList(),
            appRoutingMode: String = APP_ROUTING_PROXY_SELECTED
        ) {
            val intent = Intent(context, YamabikoVpnService::class.java).apply {
                action = ACTION_CONNECT_MESH
                putExtra(EXTRA_MESH_EXIT, exitSpec?.wireString.orEmpty())
                putExtra(EXTRA_TUN_ADDR, tunAddr)
                putExtra(EXTRA_ROUTING_POLICY, routingPolicy)
                putExtra(EXTRA_STRICT_PRIVACY_DNS, strictPrivacyDNS)
                putExtra(EXTRA_ALLOW_HTTP3, allowHTTP3)
                putExtra(EXTRA_APP_ROUTING_MODE, appRoutingMode)
                putStringArrayListExtra(EXTRA_APP_PACKAGES, ArrayList(appPackages))
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, YamabikoVpnService::class.java).apply {
                action = ACTION_DISCONNECT
            }
            context.startService(intent)
        }
    }

    private val serviceExec = Executors.newSingleThreadExecutor { r ->
        Thread(r, "yamabiko-vpn-ops").apply { isDaemon = true }
    }
    private val stopping = AtomicBoolean(false)
    private var engine: TsubasaEngine? = null
    private var meshRouter: MeshTunRouter? = null
    private var dnsInterceptor: PacketDNSInterceptor? = null
    private val refuser6 = Refuser6()

    private val meshRuntime: MeshRuntime?
        get() = (application as? YamabikoApp)?.mesh
    private var tunFd: ParcelFileDescriptor? = null
    private var tunLoopClosing: AtomicBoolean = AtomicBoolean(false)
    private var readerThread: Thread? = null
    private var writerThread: Thread? = null
    private val writeQueue = ArrayBlockingQueue<ByteArray>(4096)
    private var telemetryExec: ScheduledExecutorService? = null
    private var telemetryFuture: ScheduledFuture<*>? = null
    private val telemetryLock = ReentrantLock()
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var dozeReceiver: BroadcastReceiver? = null
    private val physLock = ReentrantLock()
    private val activePhysicalNetworks = LinkedHashMap<Long, Network>()
    private var lastPreferredHandle: Long = -1L

    // Active standard-VPN session metadata for seamless network-change re-resolution & TUN route updates
    private var activeTunnelCfg: TunnelConfig? = null
    private var activeAppPackages: List<String> = emptyList()
    private var activeAppRoutingMode: String = APP_ROUTING_PROXY_SELECTED
    private var activeExcludedV4: Set<Long> = emptySet()
    private var activeExcludedV6: Set<InetAddress> = emptySet()
    private var activeLinkOnly: LinkOnlyFilter? = null
    @Volatile private var notifStatusText: String = ""
    @Volatile private var notifTickerRunning = false

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                TunnelRuntime.onStateChanged(VpnState.DISCONNECTING)
                serviceExec.execute {
                    stopTunnelInternal(null)
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            ACTION_RESTART -> {
                val cfg = activeTunnelCfg
                if (cfg != null) {
                    promoteToForeground("正在重启 · ${cfg.name.ifEmpty { cfg.server }}…")
                    val pkgs = activeAppPackages
                    val mode = activeAppRoutingMode
                    serviceExec.execute { startTunnelBlocking(cfg, pkgs, mode) }
                }
                return START_STICKY
            }
            ACTION_CONNECT -> {
                val raw = intent.getStringExtra(EXTRA_CONFIG_JSON)
                if (raw.isNullOrBlank()) {
                    TunnelRuntime.onStateChanged(VpnState.DISCONNECTED, "缺少有效的隧道配置")
                    stopSelf()
                    return START_NOT_STICKY
                }
                val cfg = try {
                    json.decodeFromString<TunnelConfig>(raw)
                } catch (e: Exception) {
                    TunnelRuntime.onStateChanged(VpnState.DISCONNECTED, "配置解析失败: ${e.message}")
                    stopSelf()
                    return START_NOT_STICKY
                }
                val appMode = intent.getStringExtra(EXTRA_APP_ROUTING_MODE)
                    ?: if (intent.hasExtra(EXTRA_BYPASS_PACKAGES)) APP_ROUTING_BYPASS_SELECTED else APP_ROUTING_PROXY_SELECTED
                val appPkgs = intent.getStringArrayListExtra(EXTRA_APP_PACKAGES)
                    ?: intent.getStringArrayListExtra(EXTRA_BYPASS_PACKAGES).orEmpty()
                promoteToForeground("正在连接 ${cfg.name.ifEmpty { cfg.server }}…")
                serviceExec.execute { startTunnelBlocking(cfg, appPkgs, appMode) }
                return START_STICKY
            }
            ACTION_CONNECT_MESH -> {
                val exitRaw = intent.getStringExtra(EXTRA_MESH_EXIT).orEmpty()
                val exitSpec = if (exitRaw.isBlank()) null else MeshExitSpec.parse(exitRaw)
                val tunAddr = intent.getStringExtra(EXTRA_TUN_ADDR)?.takeIf { it.isNotBlank() } ?: "10.9.0.42/24"
                val policy = intent.getStringExtra(EXTRA_ROUTING_POLICY) ?: "rule"
                val strictPrivacy = intent.getBooleanExtra(EXTRA_STRICT_PRIVACY_DNS, false)
                val allowH3 = intent.getBooleanExtra(EXTRA_ALLOW_HTTP3, false)
                val appMode = intent.getStringExtra(EXTRA_APP_ROUTING_MODE)
                    ?: if (intent.hasExtra(EXTRA_BYPASS_PACKAGES)) APP_ROUTING_BYPASS_SELECTED else APP_ROUTING_PROXY_SELECTED
                val appPkgs = intent.getStringArrayListExtra(EXTRA_APP_PACKAGES)
                    ?: intent.getStringArrayListExtra(EXTRA_BYPASS_PACKAGES).orEmpty()
                val label = exitSpec?.displayName ?: "仅网格内网 (直连)"
                promoteToForeground("正在连接网格 · $label…")
                serviceExec.execute { startMeshTunnelBlocking(exitSpec, tunAddr, policy, strictPrivacy, allowH3, appPkgs, appMode) }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        super.onRevoke()
        serviceExec.execute {
            stopTunnelInternal(null)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    override fun onDestroy() {
        stopTunnelInternal(null)
        serviceExec.shutdownNow()
        if (activeInstance === this) activeInstance = null
        super.onDestroy()
    }

    fun clearEngineLogs() {
        engine?.clearLogs()
        TunnelRuntime.clearLogsUi()
    }

    /**
     * Pauses the 1 Hz UI telemetry ticker while the app is backgrounded to avoid waking the CPU
     * during Doze, and resumes immediately (initialDelay=0) when the UI returns to the foreground.
     */
    internal fun syncTelemetrySchedule() {
        telemetryLock.withLock {
            val exec = telemetryExec
            val eng = engine
            if (!uiForeground || stopping.get() || exec == null || exec.isShutdown || eng == null) {
                telemetryFuture?.cancel(false)
                telemetryFuture = null
                return
            }
            if (telemetryFuture != null && telemetryFuture?.isCancelled == false) {
                return
            }
            telemetryFuture = try {
                exec.scheduleAtFixedRate({
                    try {
                        val snap = eng.telemetrySnapshot()
                        val logs = eng.logsSnapshot()
                        TunnelRuntime.onTelemetryTick(snap, logs)
                    } catch (_: Exception) {}
                }, 0, 1000, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                null
            }
        }
    }

    private fun enqueueToTun(packets: List<ByteArray>) {
        for (pkt in packets) {
            if (!writeQueue.offer(pkt)) {
                writeQueue.poll()
                writeQueue.offer(pkt)
            }
        }
    }

    /**
     * Returns the preferred active non-VPN physical [Network] (Wi-Fi/Ethernet preferred over cellular),
     * querying [ConnectivityManager] directly if the async `NetworkCallback` has not populated yet.
     */
    internal fun findActivePhysicalNetwork(): Network? {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return null
        fun pickPreferred(candidates: Collection<Network>): Network? {
            var fallback: Network? = null
            for (net in candidates) {
                val caps = try { cm.getNetworkCapabilities(net) } catch (_: Exception) { null } ?: continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                    !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                ) continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                ) {
                    return net
                }
                if (fallback == null) fallback = net
            }
            return fallback
        }
        val tracked = physLock.withLock { activePhysicalNetworks.values.toList() }
        pickPreferred(tracked)?.let { return it }
        try {
            cm.activeNetwork?.let { active ->
                pickPreferred(listOf(active))?.let { return it }
            }
        } catch (_: Exception) {}
        return try {
            @Suppress("DEPRECATION")
            pickPreferred(cm.allNetworks.toList())
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Resolves [host] directly over the active underlying physical [Network] (bypassing VPN DNS
     * completely to avoid routing/DNS deadlocks), falling back to global `InetAddress.getAllByName`.
     */
    fun resolveViaPhysicalNetwork(host: String, preferredNetwork: Network? = null): List<InetAddress> {
        val trimmed = host.trim()
        HostResolver.parseIpLiteral(trimmed)?.let { return listOf(it) }
        val net = preferredNetwork ?: findActivePhysicalNetwork()
        if (net != null) {
            try {
                val addrs = net.getAllByName(trimmed)
                if (addrs.isNotEmpty()) {
                    return HostResolver.orderPreferIPv4(addrs.toList())
                }
            } catch (e: Exception) {
                Log.w(TAG, "Physical Network.getAllByName($trimmed) failed (${e.message}), falling back to global DNS")
            }
        }
        return HostResolver.orderPreferIPv4(InetAddress.getAllByName(trimmed).toList())
    }

    private fun writeTunPacket(
        fd: java.io.FileDescriptor,
        pkt: ByteArray,
        nonBlocking: Boolean,
        writePollFds: Array<StructPollfd>,
        outStream: FileOutputStream,
        loopClosing: AtomicBoolean
    ) {
        if (!nonBlocking) {
            outStream.write(pkt)
            return
        }
        while (!stopping.get() && !loopClosing.get()) {
            try {
                Os.write(fd, pkt, 0, pkt.size)
                return
            } catch (e: ErrnoException) {
                if (e.errno == OsConstants.EINTR) continue
                if (e.errno == OsConstants.EAGAIN) {
                    writePollFds[0].revents = 0
                    try {
                        Os.poll(writePollFds, 50)
                    } catch (_: ErrnoException) {}
                    continue
                }
                throw e
            }
        }
    }

    private fun startTunLoops(
        pfd: ParcelFileDescriptor,
        eng: TsubasaEngine,
        linkOnly: LinkOnlyFilter,
        interceptor: PacketDNSInterceptor?,
        mRouter: MeshTunRouter?
    ) {
        val loopClosing = AtomicBoolean(false)
        tunLoopClosing = loopClosing
        writeQueue.clear()
        val fd = pfd.fileDescriptor
        val outStream = FileOutputStream(fd)
        val inStream = FileInputStream(fd)

        // Enable O_NONBLOCK on API 30+ (Os.fcntlInt) so reader can drain up to 32 TUN packets
        // per poll wake without extra poll(0) syscalls; writer handles EAGAIN cleanly via POLLOUT.
        val nonBlocking = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                val flags = Os.fcntlInt(fd, OsConstants.F_GETFL, 0)
                Os.fcntlInt(fd, OsConstants.F_SETFL, flags or OsConstants.O_NONBLOCK)
                true
            } catch (e: Throwable) {
                Log.w(TAG, "TUN O_NONBLOCK setup failed (${e.message}), using Os.poll(0) burst fallback")
                false
            }
        } else {
            false
        }

        writerThread = Thread({
            val batch = ArrayList<ByteArray>(64)
            val writePollFds = arrayOf(
                StructPollfd().apply {
                    this.fd = fd
                    this.events = OsConstants.POLLOUT.toShort()
                }
            )
            try {
                while (!stopping.get() && !loopClosing.get()) {
                    val first = writeQueue.take()
                    if (stopping.get() || loopClosing.get()) break
                    writeTunPacket(fd, first, nonBlocking, writePollFds, outStream, loopClosing)
                    batch.clear()
                    val drained = writeQueue.drainTo(batch, 64)
                    for (i in 0 until drained) {
                        if (stopping.get() || loopClosing.get()) break
                        writeTunPacket(fd, batch[i], nonBlocking, writePollFds, outStream, loopClosing)
                    }
                }
            } catch (_: InterruptedException) {
            } catch (e: Exception) {
                if (!stopping.get() && !loopClosing.get()) Log.w(TAG, "TUN write loop ended: ${e.message}")
            }
        }, "yamabiko-tun-wr").apply {
            priority = Thread.MAX_PRIORITY - 1
            start()
        }

        readerThread = Thread({
            val buf = ByteArray(8192)
            val tunBatch = ArrayList<ByteArray>(32)
            var v6Replies: ArrayList<ByteArray>? = null
            var rxPkts = 0L
            val readPollFds = arrayOf(
                StructPollfd().apply {
                    this.fd = fd
                    this.events = OsConstants.POLLIN.toShort()
                }
            )

            fun handleOneTunPacket(n: Int) {
                if (n <= 0) return
                val version = (buf[0].toInt() ushr 4) and 0x0F
                if (!linkOnly.allowOutbound(buf, n)) return
                if (version == 4) {
                    rxPkts += 1L
                    val pkt = buf.copyOf(n)
                    if (interceptor != null && interceptor.interceptOutboundSingle(pkt)) return
                    if (mRouter != null && mRouter.interceptOutbound(pkt)) return
                    tunBatch.add(pkt)
                } else if (version == 6) {
                    refuser6.refuse(buf.copyOf(n), System.nanoTime())?.let { reply ->
                        val list = v6Replies ?: ArrayList<ByteArray>(4).also { v6Replies = it }
                        list.add(reply)
                    }
                }
            }

            try {
                while (!stopping.get() && !loopClosing.get()) {
                    // Wait in kernel poll(-1): 0 Hz / 0% CPU when idle; wakes immediately on packet or fd close.
                    readPollFds[0].revents = 0
                    val ready = try {
                        Os.poll(readPollFds, -1)
                    } catch (e: ErrnoException) {
                        if (e.errno == OsConstants.EINTR) continue
                        throw e
                    }
                    if (stopping.get() || loopClosing.get()) break
                    if (ready <= 0) continue
                    val revents = readPollFds[0].revents.toInt()
                    if ((revents and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL)) != 0 &&
                        (revents and OsConstants.POLLIN) == 0
                    ) {
                        break
                    }

                    tunBatch.clear()
                    v6Replies?.clear()
                    var burstRead = 0
                    while (burstRead < 32 && !stopping.get() && !loopClosing.get()) {
                        if (!nonBlocking && burstRead > 0) {
                            readPollFds[0].revents = 0
                            val more = try {
                                Os.poll(readPollFds, 0)
                            } catch (e: ErrnoException) {
                                if (e.errno == OsConstants.EINTR) continue else 0
                            }
                            if (more <= 0 || (readPollFds[0].revents.toInt() and OsConstants.POLLIN) == 0) break
                        }
                        val n = try {
                            if (nonBlocking) Os.read(fd, buf, 0, buf.size) else inStream.read(buf)
                        } catch (e: ErrnoException) {
                            if (e.errno == OsConstants.EAGAIN) break
                            if (e.errno == OsConstants.EINTR) continue
                            throw e
                        }
                        if (n < 0) {
                            if (tunBatch.isNotEmpty()) {
                                eng.pushPackets(tunBatch)
                                tunBatch.clear()
                            }
                            return@Thread
                        }
                        if (n == 0) break
                        burstRead += 1
                        handleOneTunPacket(n)
                    }

                    val replies = v6Replies
                    if (replies != null && replies.isNotEmpty()) {
                        enqueueToTun(ArrayList(replies))
                        replies.clear()
                    }
                    if (tunBatch.size == 1) {
                        eng.pushPacket(tunBatch[0])
                    } else if (tunBatch.size > 1) {
                        eng.pushPackets(tunBatch)
                    }
                }
            } catch (e: Exception) {
                if (!stopping.get() && !loopClosing.get()) Log.w(TAG, "TUN read loop ended: ${e.message}")
            } finally {
                Log.i(TAG, "TUN read loop exited (stopping=${stopping.get()}, swapped=${loopClosing.get()}, tunRxPkts=$rxPkts, nonBlock=$nonBlocking)")
            }
        }, "yamabiko-tun-rd").apply {
            priority = Thread.MAX_PRIORITY - 1
            start()
        }
    }

    private fun startTunnelBlocking(cfg: TunnelConfig, appPackages: List<String>, appRoutingMode: String) {
        stopTunnelInternal(null)
        stopping.set(false)
        TunnelRuntime.onStateChanged(VpnState.CONNECTING)

        try {
            val ep = ServerEndpoint.parse(cfg.server)
                ?: throw IllegalArgumentException("服务器地址格式无效")

            // 1. Pre-resolve primary server host AND any `also=` domains ONCE via the active physical
            //    Network before starting the engine or building TUN exclusions (eliminates GeoDNS mismatch).
            val physicalDns: (String) -> List<InetAddress> = { host -> resolveViaPhysicalNetwork(host) }
            val preResolved = preResolveEndpoints(cfg.server, cfg.also, physicalDns)
            if (preResolved.bypassDomains.isNotEmpty()) {
                Log.i(TAG, "Pre-resolved ${ep.host} via physical network -> ${preResolved.primaryIps.size} IP(s), bypassDomains=${preResolved.bypassDomains}")
            }

            // 2. Start engine first so initial handshake succeeds before hijacking system routes.
            // 314.67 line memory: seed from prefs, persist what servers tell us.
            run {
                val prefs = getSharedPreferences("line_memory", MODE_PRIVATE)
                for ((k, v) in prefs.all) {
                    val parts = (v as? String)?.split(",") ?: continue
                    if (parts.size == 6) {
                        LineMemory.seed(k, CCResume(
                            bandwidth = parts[0].toDoubleOrNull() ?: continue,
                            minRttNanos = parts[1].toLongOrNull() ?: continue,
                            loss = parts[2].toDoubleOrNull() ?: 0.0,
                            seen = parts[3].toDoubleOrNull() ?: 0.0,
                            more = true,
                            all = parts[4].toDoubleOrNull() ?: 0.0
                        ), parts[5].toLongOrNull() ?: continue)
                    }
                }
                LineMemory.listener = { k, r ->
                    prefs.edit().putString(k, listOf(
                        r.bandwidth, r.minRttNanos, r.loss, r.seen, r.all, System.currentTimeMillis()
                    ).joinToString(",")).apply()
                }
            }
            val eng = TsubasaEngine(
                logSink = { msg -> Log.i(TAG, msg) },
                udpProtector = { sock -> protect(sock) },
                tcpProtector = { sock -> protect(sock) },
                dnsResolver = physicalDns
            )
            val mesh = meshRuntime
            mesh?.protectAllSockets { sock -> protect(sock) }
            val selfTunIp4 = SplitRules.parseIPv4HostOrder(cfg.tunAddr.substringBefore('/'))
            val vdns = SplitRules.virtualDNSIP(cfg.tunAddr)
            val remoteDNS = cfg.dns.firstOrNull() ?: "1.1.1.1"
            val hasMesh = mesh?.snapshot()?.hasAnyNetwork == true

            SplitRules.setCustomRules(
                cfg.customRules,
                legacyDirect = cfg.customDirectDomains,
                legacyProxy = cfg.customProxyDomains
            )

            val interceptor: PacketDNSInterceptor? = if (cfg.isRuleMode || hasMesh) {
                PacketDNSInterceptor(
                    virtualDNS = vdns,
                    remoteDNS = remoteDNS,
                    suppressHTTPSSVCB = !cfg.allowHTTP3,
                    strictPrivacyDNS = !cfg.isRuleMode || cfg.strictPrivacyDNS,
                    enforceBlockRules = cfg.isRuleMode,
                    meshHostResolver = if (mesh != null) { q -> mesh.resolveInternalHost(q, selfTunIp4) } else null,
                    bypassDomains = preResolved.bypassDomains,
                    physicalAddressResolver = physicalDns,
                    udpProtector = { sock -> protect(sock) },
                    sendToTunnel = { pkt -> eng.pushPacket(pkt) },
                    deliverToTUN = { pkts -> enqueueToTun(pkts) }
                )
            } else null
            dnsInterceptor = interceptor
            val linkOnly = LinkOnlyFilter(cfg.tunAddr)
            activeLinkOnly = linkOnly

            val effectiveMTU = effectiveAndroidTunMTU(cfg.tunMTU)
            val effectiveCfg = cfg.copy(
                tunMTU = effectiveMTU,
                resolvedServerIps = preResolved.primaryIps,
                resolvedAlsoIps = preResolved.alsoIps
            )
            activeTunnelCfg = effectiveCfg
            activeAppPackages = appPackages
            activeAppRoutingMode = appRoutingMode
            activeExcludedV4 = preResolved.excludedV4
            activeExcludedV6 = preResolved.excludedV6

            val mRouter = if (mesh != null && hasMesh) {
                MeshTunRouter(
                    runtime = mesh,
                    tunMTU = effectiveMTU,
                    virtualDNSIP = SplitRules.parseIPv4HostOrder(vdns) ?: 0L,
                    remoteDNSIP = SplitRules.parseIPv4HostOrder(remoteDNS) ?: 0x0101_0101L,
                    activeExit = null,
                    deliverToTUN = { pkts -> enqueueToTun(pkts) },
                    adapterIp4 = selfTunIp4 ?: 0x0A09_002AL
                )
            } else null
            meshRouter = mRouter

            eng.start(effectiveCfg) { packets ->
                val delivered = interceptor?.interceptInbound(packets) ?: packets
                if (delivered.isNotEmpty()) enqueueToTun(delivered)
            }
            engine = eng
            TunnelRuntime.setMeshOnlyVpn(false)

            // 3. Establish Android TUN interface with the EXACT pre-resolved server IP exclusions.
            val pfd = buildTunInterface(
                effectiveCfg,
                preResolved.excludedV4,
                preResolved.excludedV6,
                appPackages,
                appRoutingMode
            ) ?: throw IllegalStateException("VpnService.Builder.establish() 返回 null，请先授予 VPN 权限")
            tunFd = pfd

            // 4. Start dedicated TUN reader & writer threads.
            startTunLoops(pfd, eng, linkOnly, interceptor, mRouter)

            // 5. Observe underlying Wi-Fi <-> 5G transitions (`onAvailable` + `onLost` + `setUnderlyingNetworks`)
            //    and Android Doze idle transitions (`handleSleep` / `handleWake`).
            registerNetworkObserver()
            registerDozeObserver()

            // 6. Start 1 Hz telemetry loop only while UI is in the foreground (0 Hz when backgrounded).
            telemetryLock.withLock {
                telemetryExec = Executors.newSingleThreadScheduledExecutor { r ->
                    Thread(r, "yamabiko-telemetry").apply { isDaemon = true }
                }
            }
            syncTelemetrySchedule()

            val policyLabel = if (cfg.isRuleMode) "规则模式" else "全局模式"
            promoteToForeground("已连接 · ${cfg.name.ifEmpty { cfg.server }} ($policyLabel)")
            TunnelRuntime.onStateChanged(VpnState.CONNECTED)
            YamabikoTileService.requestTileRefresh(this)
        } catch (e: Exception) {
            Log.e(TAG, "Tunnel start failed", e)
            var cur: Throwable? = e
            var versionErr: TsubasaCryptoException.UnsupportedVersion? = null
            while (cur != null) {
                if (cur is TsubasaCryptoException.UnsupportedVersion) {
                    versionErr = cur
                    break
                }
                cur = cur.cause
            }
            val uiMsg = if (versionErr != null) {
                "协议版本不兼容：服务端支持 v${versionErr.peerMin}..v${versionErr.peerMax}，客户端需要 Wire v2（请同步更新服务端或客户端）"
            } else {
                e.message ?: "连接失败"
            }
            stopTunnelInternal(uiMsg)
            stopSelf()
        }
    }

    private fun startMeshTunnelBlocking(
        exitSpec: MeshExitSpec?,
        tunAddr: String,
        routingPolicy: String,
        strictPrivacyDNS: Boolean,
        allowHTTP3: Boolean,
        appPackages: List<String>,
        appRoutingMode: String
    ) {
        stopTunnelInternal(null)
        stopping.set(false)
        TunnelRuntime.onStateChanged(VpnState.CONNECTING)
        try {
            val mesh = meshRuntime ?: throw IllegalStateException("网格引擎尚未初始化")
            mesh.start()
            mesh.protectAllSockets { sock -> protect(sock) }
            val selfTunIp4 = SplitRules.parseIPv4HostOrder(tunAddr.substringBefore('/'))
            val vdns = SplitRules.virtualDNSIP(tunAddr)
            val vdnsIp4 = SplitRules.parseIPv4HostOrder(vdns) ?: 0x0A09_00FEL
            val remoteDns = "1.1.1.1"
            val remoteDnsIp4 = SplitRules.parseIPv4HostOrder(remoteDns) ?: 0x0101_0101L
            val meshOnly = exitSpec == null
            val isRule = !routingPolicy.equals("global", ignoreCase = true)
            val meshMTU = if (exitSpec != null) ANDROID_HIGH_SPEED_TUN_MTU else 1280

            val mRouter = MeshTunRouter(
                runtime = mesh,
                tunMTU = meshMTU,
                virtualDNSIP = vdnsIp4,
                remoteDNSIP = remoteDnsIp4,
                activeExit = exitSpec,
                enforceBlockRules = isRule,
                deliverToTUN = { pkts -> enqueueToTun(pkts) },
                adapterIp4 = selfTunIp4 ?: 0x0A09_002AL
            )
            meshRouter = mRouter

            val interceptor = PacketDNSInterceptor(
                virtualDNS = vdns,
                remoteDNS = remoteDns,
                suppressHTTPSSVCB = !allowHTTP3,
                strictPrivacyDNS = !isRule || strictPrivacyDNS,
                enforceBlockRules = isRule,
                meshHostResolver = { q -> mesh.resolveInternalHost(q, selfTunIp4) },
                meshOnlyMode = meshOnly,
                udpProtector = { sock -> protect(sock) },
                sendToTunnel = { pkt -> mRouter.interceptOutbound(pkt) },
                deliverToTUN = { pkts -> enqueueToTun(pkts) }
            )
            dnsInterceptor = interceptor
            val linkOnly = LinkOnlyFilter(tunAddr)

            val pfd = buildMeshTunInterface(tunAddr, vdns, exitSpec, isRule, appPackages, appRoutingMode, mesh, meshMTU)
                ?: throw IllegalStateException("VpnService.Builder.establish() 返回 null，请先授予 VPN 权限")
            tunFd = pfd
            mesh.protectAllSockets { sock -> protect(sock) }

            writeQueue.clear()
            val outStream = FileOutputStream(pfd.fileDescriptor)
            val inStream = FileInputStream(pfd.fileDescriptor)

            writerThread = Thread({
                val batch = ArrayList<ByteArray>(64)
                try {
                    while (!stopping.get()) {
                        val first = writeQueue.take()
                        if (stopping.get()) break
                        outStream.write(first)
                        batch.clear()
                        val drained = writeQueue.drainTo(batch, 64)
                        for (i in 0 until drained) {
                            outStream.write(batch[i])
                        }
                    }
                } catch (_: InterruptedException) {
                } catch (e: Exception) {
                    if (!stopping.get()) Log.w(TAG, "Mesh TUN write loop ended: ${e.message}")
                }
            }, "yamabiko-mesh-tun-wr").apply {
                priority = Thread.MAX_PRIORITY - 1
                start()
            }

            readerThread = Thread({
                val buf = ByteArray(8192)
                try {
                    while (!stopping.get()) {
                        val n = inStream.read(buf)
                        if (n < 0) break
                        if (n == 0) {
                            Thread.sleep(1)
                            continue
                        }
                        val version = (buf[0].toInt() ushr 4) and 0x0F
                        if (!linkOnly.allowOutbound(buf, n)) continue
                        if (version == 4) {
                            val pkt = buf.copyOf(n)
                            if (interceptor.interceptOutboundSingle(pkt)) continue
                            mRouter.interceptOutbound(pkt)
                        } else if (version == 6 && !meshOnly) {
                            refuser6.refuse(buf.copyOf(n), System.nanoTime())?.let { reply ->
                                enqueueToTun(listOf(reply))
                            }
                        }
                    }
                } catch (e: Exception) {
                    if (!stopping.get()) Log.w(TAG, "Mesh TUN read loop ended: ${e.message}")
                }
            }, "yamabiko-mesh-tun-rd").apply {
                priority = Thread.MAX_PRIORITY - 1
                start()
            }

            registerNetworkObserver()
            TunnelRuntime.setMeshOnlyVpn(meshOnly)
            val label = exitSpec?.displayName ?: "仅网格内网 (*.internal)"
            promoteToForeground("网格已连接 · $label")
            TunnelRuntime.onStateChanged(VpnState.CONNECTED)
            YamabikoTileService.requestTileRefresh(this)
        } catch (e: Exception) {
            Log.e(TAG, "Mesh tunnel start failed", e)
            stopTunnelInternal(e.message ?: "网格 VPN 启动失败")
            stopSelf()
        }
    }

    /**
     * Applies Android per-app UID routing while strictly obeying `VpnService.Builder`'s mutual
     * exclusion between `addAllowedApplication` and `addDisallowedApplication`:
     * - `proxy_selected` (default in Rule Mode): calls `addAllowedApplication` only for selected
     *   installed packages (never `packageName`), so all unselected domestic/system apps bypass
     *   the VPN natively at the kernel level.
     * - `bypass_selected` / Global Mode: excludes `packageName` (anti-loop) plus any bypassed apps.
     */
    private fun applyPerAppRouting(
        b: Builder,
        ruleMode: Boolean,
        appRoutingMode: String,
        appPackages: List<String>
    ): String {
        val isProxySelected = ruleMode && appRoutingMode == APP_ROUTING_PROXY_SELECTED
        if (isProxySelected) {
            var applied = 0
            for (pkg in appPackages) {
                if (pkg == packageName || pkg.isBlank()) continue
                try {
                    b.addAllowedApplication(pkg)
                    applied += 1
                } catch (_: Exception) {
                    // Package not installed on this device -> ignore silently.
                }
            }
            if (applied > 0) {
                return "mode=proxy_selected, proxiedApps=$applied"
            }
            Log.w(TAG, "Proxy whitelist matched 0 installed apps; falling back to self-exclude only")
        }
        // Anti-loop: always exclude Yamabiko itself when not using addAllowedApplication.
        try { b.addDisallowedApplication(packageName) } catch (_: Exception) {}
        var bypassed = 0
        if (ruleMode && !isProxySelected && appPackages.isNotEmpty()) {
            for (pkg in appPackages) {
                if (pkg == packageName || pkg.isBlank()) continue
                try {
                    b.addDisallowedApplication(pkg)
                    bypassed += 1
                } catch (_: Exception) {
                    // Package not installed on this device -> ignore silently.
                }
            }
        }
        return if (ruleMode) "mode=bypass_selected, bypassedApps=$bypassed" else "mode=global"
    }

    private fun buildMeshTunInterface(
        tunAddr: String,
        vdns: String,
        exitSpec: MeshExitSpec?,
        ruleMode: Boolean,
        appPackages: List<String>,
        appRoutingMode: String,
        mesh: MeshRuntime,
        tunMTU: Int = if (exitSpec != null) ANDROID_HIGH_SPEED_TUN_MTU else 1280
    ): ParcelFileDescriptor? {
        val parts = tunAddr.split("/")
        val tunIP = parts.firstOrNull()?.takeIf { it.isNotBlank() } ?: "10.9.0.42"
        val prefixLen = parts.getOrNull(1)?.toIntOrNull()?.coerceIn(8, 30) ?: 24
        val b = Builder()
            .setSession("Yamabiko Mesh · ${exitSpec?.displayName ?: "Direct"}")
            .setBlocking(true)
            .setMtu(tunMTU)
            .addAddress(tunIP, prefixLen)
            .addDnsServer(vdns)
            .addSearchDomain("internal")

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)

        val meshPrefixes = mesh.insidePrefixes()
        if (exitSpec == null) {
            try { b.addDisallowedApplication(packageName) } catch (_: Exception) {}
            // Mesh-only mode: route ONLY mesh 10.x.y.z inside IPs, Behind CIDRs, and virtual DNS.
            try { b.addRoute(vdns, 32) } catch (_: Exception) {}
            for (p in meshPrefixes) {
                try { b.addRoute(p.addr.toString(), p.bits) } catch (_: Exception) {}
            }
            // Route broad 10.0.0.0/8 minus 10.9.0.0/16? No — add explicit /32s + 10.0.0.0/8 excluded so LAN 10.x stays reachable
            val tunNetAddr = computeNetworkAddress(tunIP, prefixLen)
            if (tunNetAddr != null) {
                try { b.addRoute(tunNetAddr, prefixLen) } catch (_: Exception) {}
            }
            return b.establish()
        }

        // Mesh Exit mode (NAME.internal or BY>NAME.internal): route internet + mesh inside prefixes
        applyPerAppRouting(b, ruleMode, appRoutingMode, appPackages)
        val baseExcludes = mutableListOf(
            IPv4CIDR(SplitRules.parseIPv4HostOrder("127.0.0.0")!!, 8),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("10.0.0.0")!!, 8),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("169.254.0.0")!!, 16),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("172.16.0.0")!!, 12),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("192.168.0.0")!!, 16),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("100.64.0.0")!!, 10),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("224.0.0.0")!!, 4)
        )
        val tunNetAddr = computeNetworkAddress(tunIP, prefixLen)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            b.addRoute("0.0.0.0", 0)
            for (c in baseExcludes) {
                try { b.excludeRoute(IpPrefix(c.toInetAddress(), c.prefixLen)) } catch (_: Exception) {}
            }
            if (ruleMode) {
                // Keep LinkProperties strictly under Android's 508 KB oneway Binder IPC limit
                // (<= /19 = ~1,357 routes = 98.89% CN IPv4, ~252 KB parcel).
                for (c in SplitRules.bypassCIDRs(maxPrefixLen = 19, maxRoutes = 1400)) {
                    try { b.excludeRoute(IpPrefix(c.toInetAddress(), c.prefixLen)) } catch (_: Exception) {}
                }
            }
        } else {
            val excl = ArrayList<IPv4CIDR>(baseExcludes)
            if (ruleMode) excl.addAll(SplitRules.bypassCIDRs(maxPrefixLen = 17, maxRoutes = 950))
            for (c in SplitRules.complementCIDRs(excl)) {
                try { b.addRoute(c.toInetAddress(), c.prefixLen) } catch (_: Exception) {}
            }
        }
        if (tunNetAddr != null) {
            try { b.addRoute(tunNetAddr, prefixLen) } catch (_: Exception) {}
        }
        for (p in meshPrefixes) {
            try { b.addRoute(p.addr.toString(), p.bits) } catch (_: Exception) {}
        }
        return b.establish()
    }

    private fun buildTunInterface(
        cfg: TunnelConfig,
        excludedServerV4: Set<Long>,
        excludedServerV6: Set<InetAddress>,
        appPackages: List<String>,
        appRoutingMode: String
    ): ParcelFileDescriptor? {
        // Android ConnectivityService dispatches LinkProperties to SystemUI (status bar VPN icon)
        // & Netd via `oneway` async Binder (hard kernel cap = 508 KB = BINDER_VM_SIZE/2).
        // Keeping CN bypass <= /19 (~1,357 routes, 98.89% CN IPv4, ~252 KB parcel) on API 33+
        // and <= /17 (~1,450 complement routes, ~270 KB) on API 26–32 prevents silent Binder
        // drops; automatic fallback ladder protects even unusually strict OEM ROMs.
        val budgets: List<Pair<Int, Int>> = if (!cfg.isRuleMode) {
            listOf(0 to 0)
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            listOf(19 to 1400, 16 to 850, 0 to 0)
        } else {
            listOf(17 to 950, 15 to 550, 0 to 0)
        }
        var lastError: Throwable? = null
        for ((maxPref, maxRoutes) in budgets) {
            try {
                val pfd = tryBuildTunInterface(cfg, excludedServerV4, excludedServerV6, appPackages, appRoutingMode, maxPref, maxRoutes)
                if (pfd != null) return pfd
            } catch (t: Throwable) {
                lastError = t
                Log.w(TAG, "TUN establish failed with route budget (<=/$maxPref, cap=$maxRoutes): ${t.message}")
            }
        }
        if (lastError != null) {
            Log.e(TAG, "All TUN route budgets failed: ${lastError.message}")
        }
        return null
    }

    private fun tryBuildTunInterface(
        cfg: TunnelConfig,
        excludedServerV4: Set<Long>,
        excludedServerV6: Set<InetAddress>,
        appPackages: List<String>,
        appRoutingMode: String,
        cnMaxPrefixLen: Int,
        cnMaxRoutes: Int
    ): ParcelFileDescriptor? {
        val parts = cfg.tunAddr.split("/")
        val tunIP = parts.firstOrNull()?.takeIf { it.isNotBlank() } ?: "10.9.0.42"
        val prefixLen = parts.getOrNull(1)?.toIntOrNull()?.coerceIn(8, 30) ?: 24
        val mtu = effectiveAndroidTunMTU(cfg.tunMTU)
        val ruleMode = cfg.isRuleMode
        val dnsList = if (ruleMode) {
            listOf(SplitRules.virtualDNSIP(cfg.tunAddr))
        } else {
            cfg.dns.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
        }

        val b = Builder()
            .setSession("Yamabiko · ${cfg.name.ifEmpty { cfg.server }}")
            .setBlocking(true)
            .setMtu(mtu)
            .addAddress(tunIP, prefixLen)

        // Exact pre-resolved primary + also= server IPv4/IPv6 exclusions (single-resolution parity with TsubasaEngine).
        // Add IPv6 sink address & route so IPv6 traffic enters TUN (answered immediately by Refuser6
        // with TCPv6 RST / ICMPv6 Unreachable instead of leaking outside VPN).
        try {
            b.addAddress("fd00:7473:7562::2", 128)
            b.addRoute("::", 0)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                try { b.excludeRoute(IpPrefix(InetAddress.getByName("fe80::"), 10)) } catch (_: Exception) {}
                try { b.excludeRoute(IpPrefix(InetAddress.getByName("ff00::"), 8)) } catch (_: Exception) {}
                for (ip6 in excludedServerV6) {
                    try { b.excludeRoute(IpPrefix(ip6, 128)) } catch (_: Exception) {}
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "IPv6 sink route setup skipped: ${e.message}")
        }

        for (d in dnsList) {
            try { b.addDnsServer(d.trim()) } catch (_: Exception) {}
        }
        val mesh = meshRuntime
        val hasMesh = mesh?.snapshot()?.hasAnyNetwork == true
        if (hasMesh) {
            try { b.addSearchDomain("internal") } catch (_: Exception) {}
        }

        val appRoutingLog = applyPerAppRouting(b, ruleMode, appRoutingMode, appPackages)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            b.setMetered(false)
        }

        val baseExcludes = mutableListOf(
            IPv4CIDR(SplitRules.parseIPv4HostOrder("127.0.0.0")!!, 8),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("10.0.0.0")!!, 8),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("169.254.0.0")!!, 16),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("172.16.0.0")!!, 12),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("192.168.0.0")!!, 16),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("100.64.0.0")!!, 10),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("224.0.0.0")!!, 4)
        )
        for (ip4 in excludedServerV4) {
            baseExcludes.add(IPv4CIDR(ip4, 32))
        }

        val tunNetAddr = computeNetworkAddress(tunIP, prefixLen)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            // Android 13+ (API 33+): native excludeRoute(IpPrefix).
            b.addRoute("0.0.0.0", 0)
            for (c in baseExcludes) {
                try { b.excludeRoute(IpPrefix(c.toInetAddress(), c.prefixLen)) } catch (_: Exception) {}
            }
            if (ruleMode && cnMaxPrefixLen > 0 && cnMaxRoutes > 0) {
                // Binder-safe <= /19 CN IPv4 subset (~1,357 routes, 98.89% CN IPv4 coverage, ~252 KB parcel,
                // well below Android's 508 KB oneway async Binder limit for SystemUI/Netd LinkProperties).
                val bypass = SplitRules.bypassCIDRs(maxPrefixLen = cnMaxPrefixLen, maxRoutes = cnMaxRoutes)
                for (c in bypass) {
                    try { b.excludeRoute(IpPrefix(c.toInetAddress(), c.prefixLen)) } catch (_: Exception) {}
                }
                Log.i(TAG, "Rule mode established (API33+): excluded=${bypass.size} cidrs (<=/$cnMaxPrefixLen CN), $appRoutingLog, vdns=${dnsList.firstOrNull()}")
            } else if (ruleMode) {
                Log.i(TAG, "Rule mode established (API33+ fallback): excluded=LAN-only, $appRoutingLog, vdns=${dnsList.firstOrNull()}")
            }
            if (tunNetAddr != null) {
                try { b.addRoute(tunNetAddr, prefixLen) } catch (_: Exception) {}
            }
        } else if (ruleMode && cnMaxPrefixLen > 0 && cnMaxRoutes > 0) {
            // Android 8–12 (API 26–32): no excludeRoute -> compute exact complement of LAN + <= /17 CN CIDRs
            // (~934 CN CIDRs -> ~1,450 complement routes, 97.19% coverage, ~270 KB, safely under 508 KB async Binder cap).
            val allExcluded = ArrayList<IPv4CIDR>(baseExcludes.size + 1000)
            allExcluded.addAll(baseExcludes)
            allExcluded.addAll(SplitRules.bypassCIDRs(maxPrefixLen = cnMaxPrefixLen, maxRoutes = cnMaxRoutes))
            val included = SplitRules.complementCIDRs(allExcluded)
            for (c in included) {
                try { b.addRoute(c.toInetAddress(), c.prefixLen) } catch (_: Exception) {}
            }
            if (tunNetAddr != null) {
                try { b.addRoute(tunNetAddr, prefixLen) } catch (_: Exception) {}
            }
            Log.i(TAG, "Rule mode established (API<33): included=${included.size} complement cidrs (<=/$cnMaxPrefixLen CN), $appRoutingLog")
        } else {
            // Android 8–12 (API 26–32) Global Mode: exclude RFC 1918 / loopback / link-local / CGNAT / multicast
            // via exact IPv4 CIDR complement, then re-add the TUN subnet.
            val included = SplitRules.complementCIDRs(baseExcludes)
            for (c in included) {
                try { b.addRoute(c.toInetAddress(), c.prefixLen) } catch (_: Exception) {}
            }
            if (tunNetAddr != null) {
                try { b.addRoute(tunNetAddr, prefixLen) } catch (_: Exception) {}
            }
            Log.i(TAG, "Global mode established (API<33): included=${included.size} complement cidrs (LAN excluded)")
        }

        if (mesh != null && hasMesh) {
            for (p in mesh.insidePrefixes()) {
                try { b.addRoute(p.addr.toString(), p.bits) } catch (_: Exception) {}
            }
        }

        return b.establish()
    }

    private fun computeNetworkAddress(ipStr: String, prefixLen: Int): InetAddress? {
        val ip = SplitRules.parseIPv4HostOrder(ipStr) ?: return null
        return IPv4CIDR(ip, prefixLen).toInetAddress()
    }

    private fun registerNetworkObserver() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        physLock.withLock {
            activePhysicalNetworks.clear()
            lastPreferredHandle = -1L
        }

        fun evaluateUnderlying(triggerReconnectIfChanged: Boolean) {
            val preferred = physLock.withLock {
                // Prefer Wi-Fi / Ethernet over cellular when multiple physical networks are active simultaneously.
                val list = activePhysicalNetworks.values.toList()
                val chosen = list.firstOrNull { net ->
                    val caps = cm.getNetworkCapabilities(net)
                    caps != null && (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
                } ?: list.firstOrNull()

                val newHandle = chosen?.networkHandle ?: -1L
                val prevHandle = lastPreferredHandle
                if (newHandle != -1L) lastPreferredHandle = newHandle
                Triple(chosen, prevHandle, newHandle)
            }
            val (chosen, prevHandle, newHandle) = preferred
            try {
                setUnderlyingNetworks(if (chosen != null) arrayOf(chosen) else null)
            } catch (_: Exception) {}

            if (triggerReconnectIfChanged && prevHandle != -1L && newHandle != -1L && prevHandle != newHandle) {
                Log.i(TAG, "Active physical network changed ($prevHandle -> $newHandle) -> refreshing server DNS & make-before-break reconnect")
                val targetNet = chosen
                serviceExec.execute {
                    if (stopping.get()) return@execute
                    refreshServerResolutionOnNetworkChange(targetNet)
                    engine?.handleNetworkPathChange()
                    meshRuntime?.handleNetworkChange()
                    meshRuntime?.protectAllSockets { sock -> protect(sock) }
                }
            }
        }

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                physLock.withLock { activePhysicalNetworks[network.networkHandle] = network }
                evaluateUnderlying(triggerReconnectIfChanged = true)
            }

            override fun onLost(network: Network) {
                val removed = physLock.withLock { activePhysicalNetworks.remove(network.networkHandle) != null }
                if (removed) {
                    evaluateUnderlying(triggerReconnectIfChanged = true)
                }
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                ) {
                    physLock.withLock { activePhysicalNetworks[network.networkHandle] = network }
                    evaluateUnderlying(triggerReconnectIfChanged = true)
                }
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (_: Exception) {}
    }

    /**
     * Re-resolves domain server endpoints via the newly active physical [Network] (Wi-Fi <-> 5G),
     * pushes fresh IP(s) into [TsubasaEngine], and rebuilds TUN route exclusions if any IP changed.
     */
    private fun refreshServerResolutionOnNetworkChange(newNetwork: Network?) {
        val cfg = activeTunnelCfg ?: return
        val eng = engine ?: return
        if (stopping.get()) return
        val fresh = preResolveEndpoints(cfg.server, cfg.also) { host ->
            resolveViaPhysicalNetwork(host, preferredNetwork = newNetwork)
        }
        if (fresh.primaryIps.isEmpty() && fresh.alsoIps.isEmpty()) return
        eng.updateResolvedServerIps(fresh.primaryIps, fresh.alsoIps)
        val updatedCfg = cfg.copy(
            resolvedServerIps = fresh.primaryIps.ifEmpty { cfg.resolvedServerIps },
            resolvedAlsoIps = fresh.alsoIps.ifEmpty { cfg.resolvedAlsoIps }
        )
        activeTunnelCfg = updatedCfg
        if (fresh.excludedV4 != activeExcludedV4 || fresh.excludedV6 != activeExcludedV6) {
            Log.i(TAG, "Server domain IP changed on new network -> rebuilding TUN exclusions (${fresh.primaryIps})")
            val newPfd = buildTunInterface(
                updatedCfg,
                fresh.excludedV4,
                fresh.excludedV6,
                activeAppPackages,
                activeAppRoutingMode
            )
            if (newPfd != null) {
                activeExcludedV4 = fresh.excludedV4
                activeExcludedV6 = fresh.excludedV6
                val oldClosing = tunLoopClosing
                val oldFd = tunFd
                val oldWr = writerThread
                val oldRd = readerThread
                oldClosing.set(true)
                tunFd = newPfd
                val linkOnly = activeLinkOnly ?: LinkOnlyFilter(updatedCfg.tunAddr)
                startTunLoops(newPfd, eng, linkOnly, dnsInterceptor, meshRouter)
                oldWr?.interrupt()
                oldRd?.interrupt()
                try { oldFd?.close() } catch (_: Exception) {}
            } else {
                Log.w(TAG, "TUN rebuild after server IP change returned null; keeping previous TUN")
            }
        }
    }

    private fun registerDozeObserver() {
        unregisterDozeObserver()
        val pm = getSystemService(PowerManager::class.java) ?: return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                if (intent?.action != PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED) return
                val idle = pm.isDeviceIdleMode
                Log.i(TAG, "Android Doze mode changed: isDeviceIdleMode=$idle")
                if (idle) {
                    engine?.handleSleep()
                } else {
                    engine?.handleWake()
                }
            }
        }
        val filter = IntentFilter(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                registerReceiver(receiver, filter)
            }
            dozeReceiver = receiver
        } catch (e: Exception) {
            Log.w(TAG, "Failed to register Doze observer: ${e.message}")
        }
    }

    private fun unregisterDozeObserver() {
        dozeReceiver?.let { r ->
            try {
                unregisterReceiver(r)
            } catch (_: Exception) {}
        }
        dozeReceiver = null
    }

    private fun stopTunnelInternal(errorMsg: String?) {
        notifTickerRunning = false
        stopping.set(true)
        tunLoopClosing.set(true)
        activeTunnelCfg = null
        activeExcludedV4 = emptySet()
        activeExcludedV6 = emptySet()
        activeLinkOnly = null
        unregisterDozeObserver()
        networkCallback?.let { cb ->
            try {
                getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
            } catch (_: Exception) {}
        }
        networkCallback = null
        physLock.withLock {
            activePhysicalNetworks.clear()
            lastPreferredHandle = -1L
        }

        telemetryLock.withLock {
            telemetryFuture?.cancel(false)
            telemetryFuture = null
            telemetryExec?.shutdownNow()
            telemetryExec = null
        }

        val oldInt = dnsInterceptor
        dnsInterceptor = null
        oldInt?.stop()

        val oldRouter = meshRouter
        meshRouter = null
        oldRouter?.stop()

        val eng = engine
        engine = null
        eng?.stop()
        TunnelRuntime.setMeshOnlyVpn(false)

        val fd = tunFd
        tunFd = null
        try { fd?.close() } catch (_: Exception) {}

        writerThread?.interrupt()
        readerThread?.interrupt()
        writerThread = null
        readerThread = null
        writeQueue.clear()

        TunnelRuntime.onStateChanged(VpnState.DISCONNECTED, errorMsg)
        YamabikoTileService.requestTileRefresh(this)
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Yamabiko VPN 隧道",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "保持 Yamabiko 抗丢包多路径隧道运行"
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(statusText: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, YamabikoVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val restartIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, YamabikoVpnService::class.java).setAction(ACTION_RESTART),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("Yamabiko")
            .setContentText(statusText)
            .setSmallIcon(R.drawable.ic_stat_wing2)
            .setLargeIcon(BitmapFactory.decodeResource(resources, R.mipmap.ic_launcher_wing))
            .setColor(Color.rgb(6, 48, 58))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null, "重启", restartIntent).build())
            .addAction(Notification.Action.Builder(null, "断开", stopIntent).build())
            .build()
    }

    private fun promoteToForeground(statusText: String) {
        notifStatusText = statusText
        val notif = buildNotification(statusText)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
        startNotifSpeedTicker()
    }

    /** 状态栏通知网速：连接期间每 2 秒按引擎字节计数刷新 ↓/↑ Mbps。 */
    private fun startNotifSpeedTicker() {
        if (notifTickerRunning) return
        notifTickerRunning = true
        Thread({
            var prevDown = -1L
            var prevUp = -1L
            var prevMs = 0L
            while (notifTickerRunning) {
                try { Thread.sleep(2000) } catch (_: Exception) { break }
                val eng = engine ?: continue
                if (stopping.get()) continue
                try {
                    val stats = eng.telemetrySnapshot().stats
                    val now = System.currentTimeMillis()
                    if (prevMs > 0L && now > prevMs) {
                        val dt = (now - prevMs) / 1000.0
                        val down = maxOf(0L, stats.bytesDown - prevDown) * 8.0 / dt / 1_000_000.0
                        val up = maxOf(0L, stats.bytesUp - prevUp) * 8.0 / dt / 1_000_000.0
                        val text = String.format(
                            java.util.Locale.US, "%s · ↓%.1f ↑%.1f Mbps",
                            notifStatusText, down, up
                        )
                        getSystemService(NotificationManager::class.java)
                            ?.notify(NOTIF_ID, buildNotification(text))
                    }
                    prevDown = stats.bytesDown
                    prevUp = stats.bytesUp
                    prevMs = now
                } catch (_: Exception) {}
            }
        }, "yamabiko-notif-speed").apply { isDaemon = true }.start()
    }
}
