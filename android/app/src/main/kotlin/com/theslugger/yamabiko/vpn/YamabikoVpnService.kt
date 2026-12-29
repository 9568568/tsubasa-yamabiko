package com.theslugger.yamabiko.vpn

import android.app.Notification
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

        const val ACTION_CONNECT = "com.theslugger.yamabiko.ACTION_CONNECT"
        const val ACTION_CONNECT_MESH = "com.theslugger.yamabiko.ACTION_CONNECT_MESH"
        const val ACTION_DISCONNECT = "com.theslugger.yamabiko.ACTION_DISCONNECT"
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

    private fun startTunnelBlocking(cfg: TunnelConfig, appPackages: List<String>, appRoutingMode: String) {
        stopTunnelInternal(null)
        stopping.set(false)
        TunnelRuntime.onStateChanged(VpnState.CONNECTING)

        try {
            val ep = ServerEndpoint.parse(cfg.server)
                ?: throw IllegalArgumentException("服务器地址格式无效")

            // 1. Start engine first so initial handshake succeeds before hijacking system routes.
            val eng = TsubasaEngine(
                logSink = { msg -> Log.i(TAG, msg) },
                udpProtector = { sock -> protect(sock) },
                tcpProtector = { sock -> protect(sock) }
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
                    udpProtector = { sock -> protect(sock) },
                    sendToTunnel = { pkt -> eng.pushPacket(pkt) },
                    deliverToTUN = { pkts -> enqueueToTun(pkts) }
                )
            } else null
            dnsInterceptor = interceptor
            val linkOnly = LinkOnlyFilter(cfg.tunAddr)

            val effectiveMTU = effectiveAndroidTunMTU(cfg.tunMTU)
            val effectiveCfg = if (effectiveMTU != cfg.tunMTU) cfg.copy(tunMTU = effectiveMTU) else cfg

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

            // 2. Establish Android TUN interface with Rule Mode or Global Mode routing.
            val pfd = buildTunInterface(effectiveCfg, ep.host, appPackages, appRoutingMode)
                ?: throw IllegalStateException("VpnService.Builder.establish() 返回 null，请先授予 VPN 权限")
            tunFd = pfd

            // 3. Start dedicated TUN reader & writer threads.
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
                    if (!stopping.get()) Log.w(TAG, "TUN write loop ended: ${e.message}")
                }
            }, "yamabiko-tun-wr").apply {
                priority = Thread.MAX_PRIORITY - 1
                start()
            }

            readerThread = Thread({
                val buf = ByteArray(8192)
                var rxPkts = 0L
                try {
                    while (!stopping.get()) {
                        val n = inStream.read(buf)
                        if (n < 0) break
                        if (n == 0) {
                            Thread.sleep(1)
                            continue
                        }
                        val version = (buf[0].toInt() ushr 4) and 0x0F
                        if (!linkOnly.allowOutbound(buf, n)) {
                            continue
                        }
                        if (version == 4) {
                            rxPkts += 1L
                            val pkt = buf.copyOf(n)
                            if (interceptor != null && interceptor.interceptOutboundSingle(pkt)) {
                                continue
                            }
                            if (mRouter != null && mRouter.interceptOutbound(pkt)) {
                                continue
                            }
                            eng.pushPacket(pkt)
                        } else if (version == 6) {
                            refuser6.refuse(buf.copyOf(n), System.nanoTime())?.let { reply ->
                                enqueueToTun(listOf(reply))
                            }
                        }
                    }
                } catch (e: Exception) {
                    if (!stopping.get()) Log.w(TAG, "TUN read loop ended: ${e.message}")
                } finally {
                    Log.i(TAG, "TUN read loop exited (stopping=${stopping.get()}, tunRxPkts=$rxPkts)")
                }
            }, "yamabiko-tun-rd").apply {
                priority = Thread.MAX_PRIORITY - 1
                start()
            }

            // 4. Observe underlying Wi-Fi <-> 5G transitions (`onAvailable` + `onLost` + `setUnderlyingNetworks`)
            //    and Android Doze idle transitions (`handleSleep` / `handleWake`).
            registerNetworkObserver()
            registerDozeObserver()

            // 5. Start 1 Hz telemetry loop only while UI is in the foreground (0 Hz when backgrounded).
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
        serverHost: String,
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
                val pfd = tryBuildTunInterface(cfg, serverHost, appPackages, appRoutingMode, maxPref, maxRoutes)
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
        serverHost: String,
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

        // Collect primary + also= server IPv4/IPv6 addresses so multipath & IPv6 endpoints never loop into TUN.
        val primaryPort = ServerEndpoint.parse(cfg.server)?.port ?: 15300
        val endpointHosts = LinkedHashSet<String>()
        if (serverHost.isNotBlank()) endpointHosts.add(serverHost.trim())
        for (extra in cfg.also) {
            ServerEndpoint.parseWithDefaultPort(extra, primaryPort)?.host?.takeIf { it.isNotBlank() }?.let {
                endpointHosts.add(it)
            }
        }
        val excludedServerV4 = LinkedHashSet<Long>()
        val excludedServerV6 = LinkedHashSet<InetAddress>()
        for (host in endpointHosts) {
            val v4 = SplitRules.parseIPv4HostOrder(host)
            if (v4 != null) {
                excludedServerV4.add(v4)
            } else {
                try {
                    for (addr in InetAddress.getAllByName(host)) {
                        val raw = addr.address
                        if (raw.size == 4) {
                            val ip4 = ((raw[0].toLong() and 0xFF) shl 24) or
                                ((raw[1].toLong() and 0xFF) shl 16) or
                                ((raw[2].toLong() and 0xFF) shl 8) or
                                (raw[3].toLong() and 0xFF)
                            excludedServerV4.add(ip4)
                        } else if (raw.size == 16) {
                            excludedServerV6.add(addr)
                        }
                    }
                } catch (_: Exception) {}
            }
        }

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
                Log.i(TAG, "Active physical network changed ($prevHandle -> $newHandle) -> triggering make-before-break reconnect")
                engine?.handleNetworkPathChange()
                meshRuntime?.handleNetworkChange()
                meshRuntime?.protectAllSockets { sock -> protect(sock) }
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
        stopping.set(true)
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

    private fun promoteToForeground(statusText: String) {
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

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notif = builder
            .setContentTitle("Yamabiko")
            .setContentText(statusText)
            .setSmallIcon(R.drawable.ic_qs_tile)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null, "断开", stopIntent).build())
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }
}
