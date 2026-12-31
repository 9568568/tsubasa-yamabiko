package com.hass.yamabiko

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.TrafficStats
import android.net.wifi.WifiManager
import android.os.PowerManager
import android.net.VpnService
import android.os.Build
import android.os.Debug
import android.os.ParcelFileDescriptor
import android.util.Log
import mobile.Mobile
import mobile.PacketFlow
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

class YamabikoVpnService : VpnService() {
    @Volatile private var fd: ParcelFileDescriptor? = null
    @Volatile private var out: FileOutputStream? = null
    @Volatile private var generation = 0
    @Volatile private var lastConfig: String? = null
    @Volatile private var serverLabel = ""
    private val pending = ConcurrentLinkedQueue<ByteArray>()
    private val lifecycleLock = Any()
    // 上一拍的字节计数，用于算通知里的实时速率（ticker 每 2 秒一拍）。
    @Volatile private var lastRateMs = 0L
    @Volatile private var lastUpBytes = 0L
    @Volatile private var lastDownBytes = 0L
    @Volatile private var upRate = 0L
    @Volatile private var downRate = 0L
    // 直连流量估算状态（口径同界面：总增量 - 2×隧道增量，下限 0）
    @Volatile private var lastTotalTx = -1L
    @Volatile private var lastTotalRx = -1L
    @Volatile private var directUpCum = 0L
    @Volatile private var directDownCum = 0L
    @Volatile private var directUpRate = 0L
    @Volatile private var directDownRate = 0L
    // v12 看门狗：自动重连时间戳（10 分钟窗口限次）与底层网络句柄集合
    private val autoRestartTimes = mutableListOf<Long>()
    // v26 断流自动切换：切换时间戳（防抖）与各节点失败时刻（冷却）
    private val autoSwitchTimes = mutableListOf<Long>()
    private val nodeFailedAtMs = mutableMapOf<Int, Long>()
    @Volatile private var underlyingNetworks: Set<Long> = emptySet()
    @Volatile private var netRestartPending = false
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    // tv-v3：电视待机/屏保时 CPU 与 WiFi 休眠会断隧道，连接期间持有锁
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    @Volatile private var capRetryPending = false
    @Volatile private var restartStartedAtMs = 0L
    @Volatile private var lastFailoverTriggered = false

    private fun isTv(): Boolean = try {
        packageName.endsWith(".tv") ||
            packageManager.hasSystemFeature("android.software.leanback")
    } catch (_: Exception) { false }

    private fun acquireLocks() {
        try {
            if (wakeLock == null) {
                val pm = getSystemService(PowerManager::class.java)
                wakeLock = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "yamabiko:vpn")
                    ?.apply { setReferenceCounted(false) }
            }
            wakeLock?.takeIf { !it.isHeld }?.acquire()
        } catch (e: Exception) { DiagLog.log("WakeLock 获取失败 $e") }
        try {
            if (wifiLock == null) {
                val wm = applicationContext.getSystemService(WifiManager::class.java)
                val mode = if (Build.VERSION.SDK_INT >= 29)
                    WifiManager.WIFI_MODE_FULL_LOW_LATENCY else WifiManager.WIFI_MODE_FULL
                wifiLock = wm?.createWifiLock(mode, "yamabiko:vpn")
                    ?.apply { setReferenceCounted(false) }
            }
            wifiLock?.takeIf { !it.isHeld }?.acquire()
        } catch (e: Exception) { DiagLog.log("WifiLock 获取失败 $e") }
    }

    private fun releaseLocks() {
        try { wakeLock?.takeIf { it.isHeld }?.release() } catch (_: Exception) {}
        try { wifiLock?.takeIf { it.isHeld }?.release() } catch (_: Exception) {}
    }

    companion object {
        const val ACTION_STOP = "com.hass.yamabiko.STOP"
        /** v8 新渠道：旧 "vpn" 渠道是 IMPORTANCE_LOW（静默类），锁屏上易被
         *  系统/国产 ROM 收起、状态栏图标不显示；已建渠道 importance 改不了，
         *  故换新 ID 建 IMPORTANCE_DEFAULT 渠道（无声无震），并删旧渠道。 */
        const val CHANNEL_ID = "vpn_status_v8"
        const val OLD_CHANNEL_ID = "vpn"
        const val NOTIF_ID = 1
        const val ACTION_RESTART = "com.hass.yamabiko.RESTART"
        @Volatile var status: String = "未连接"
        @Volatile var running: Boolean = false
        @Volatile var connectedAtMs: Long = 0
        /** 当前连接实际生效的局域网直连状态（connect 时从偏好读入）。 */
        @Volatile var lanDirectActive: Boolean = true
        val upBytes = AtomicLong(0)
        val downBytes = AtomicLong(0)
        // v33 诊断面板状态（看门狗每拍更新；只含状态不含密码/地址）
        @Volatile var diagPathsAlive: Int = -1
        @Volatile var diagPathsTotal: Int = 0
        @Volatile var diagProbeOk: Int = -1 // -1 未探测 0 失败 1 成功
        @Volatile var diagUpDelta: Long = 0
        @Volatile var diagDownDelta: Long = 0
        @Volatile var lastReconnectReason: String = ""
        @Volatile var lastReconnectAtMs: Long = 0
        @Volatile var blacklistedCount: Int = 0
    }

    private val flow = object : PacketFlow {
        override fun writePacket(packet: ByteArray) {
            downBytes.addAndGet(packet.size.toLong())
            val o = out
            if (o == null) {
                if (pending.size < 512) pending.add(packet.copyOf())
                return
            }
            try {
                synchronized(o) { o.write(packet) }
            } catch (e: Exception) {
                Log.w("yamabiko", "writePacket: $e")
            }
        }
        // 313.05 新增：核心要求网卡改设置（mesh 选出口等）。本 App 单节点
        // 配置不启用 mesh，记录日志即可，不重建网卡。
        override fun changeSettings(settings: String) {
            DiagLog.log("核心 changeSettings（未启用 mesh，忽略）: ${settings.take(200)}")
        }
        // 313.90 新增：核心问系统还让本进程用多少内存（SetMemoryLimit 已删）。
        // 安卓无 iOS 那种 50MB 硬限，沿用旧版 256MB 进程总预算：
        // 剩余 = 256MB - 当前 PSS，下限 16MB。核心问得勤，缓存 1 秒。
        @Volatile private var memLeftCache = 0L
        @Volatile private var memLeftAtMs = 0L
        override fun memoryLeft(): Long {
            val now = System.currentTimeMillis()
            if (now - memLeftAtMs < 1_000 && memLeftCache > 0) return memLeftCache
            val pssBytes = try {
                val mi = Debug.MemoryInfo()
                Debug.getMemoryInfo(mi)
                mi.totalPss.toLong() * 1024L
            } catch (_: Exception) { 0L }
            val left = (256L * 1024 * 1024 - pssBytes).coerceAtLeast(16L * 1024 * 1024)
            memLeftCache = left
            memLeftAtMs = now
            return left
        }
    }

    override fun onCreate() {
        super.onCreate()
        DiagLog.init(this)
        DiagLog.log("服务进程创建 tv=${isTv()} 版本=$APP_VERSION_NAME")
        registerNetworkWatch()
    }

    /** 监听底层（非 VPN）网络：连接时在用的网络消失（WiFi 断开/切移动数据、
     *  IPv6 前缀变化常伴随网络重建）时，旧 UDP 会话多半已死，防抖后主动
     *  重启隧道，不等看门狗探测。只认 onLost，不认 onAvailable，避免双网
     *  并存时误触发；VPN 自身网络用 NOT_VPN 排除。 */
    private fun registerNetworkWatch() {
        try {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onLost(network: Network) {
                    if (!running) return
                    if (network.networkHandle !in underlyingNetworks) return
                    if (System.currentTimeMillis() - connectedAtMs < 15_000) return
                    scheduleNetworkRestart()
                }
            }
            cm.registerNetworkCallback(req, cb)
            netCallback = cb
        } catch (e: Exception) {
            Log.w("yamabiko", "registerNetworkWatch: $e")
        }
    }

    private fun snapshotUnderlyingNetworks() {
        try {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return
            val handles = mutableSetOf<Long>()
            for (n in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(n) ?: continue
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    handles.add(n.networkHandle)
                }
            }
            underlyingNetworks = handles
        } catch (e: Exception) {
            Log.w("yamabiko", "snapshotUnderlyingNetworks: $e")
        }
    }

    private fun scheduleNetworkRestart() {
        if (netRestartPending) return
        netRestartPending = true
        thread(name = "yamabiko-netwatch", isDaemon = true) {
            try { Thread.sleep(4_000) } catch (_: Exception) {}
            netRestartPending = false
            val cfg = lastConfig
            if (running && cfg != null) {
                DiagLog.log("底层网络丢失，自动重启隧道")
                autoRestart(cfg, "网络变化")
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> { DiagLog.log("用户停止"); clearPersistedSession(); stopAll(); return START_NOT_STICKY }
            ACTION_RESTART -> {
                val cfg = lastConfig ?: persistedConfig()
                if (cfg != null) {
                    lastConfig = cfg
                    startForegroundTyped(notification("重启中…"))
                    thread(name = "yamabiko-restart") { restart(cfg) }
                }
                return START_STICKY
            }
        }
        val config = intent?.getStringExtra("config")
        if (config == null) {
            // v8 自恢复：服务被系统/省电策略杀掉后，START_STICKY 会以空
            // intent 重拉服务。此前这里直接 START_NOT_STICKY 退出，锁屏后
            // 图标与隧道一起消失且不回来。现从持久化的上次会话恢复；
            // VPN 授权已被撤销（prepare 非空）时不死循环，直接退出。
            val saved = persistedConfig()
            if (saved == null) return START_NOT_STICKY
            if (prepare(this) != null) {
                DiagLog.log("被杀后自恢复放弃：VPN 授权已撤销")
                status = "未连接（VPN 授权已撤销）"
                return START_NOT_STICKY
            }
            lastConfig = saved
            serverLabel = getSharedPreferences("config", MODE_PRIVATE)
                .getString("lastServerLabel", "") ?: ""
            startForegroundTyped(notification("恢复连接中…"))
            status = "恢复连接中…"
            DiagLog.log("服务被杀后自恢复连接")
            thread(name = "yamabiko-recover") { connect(saved) }
            return START_STICKY
        }
        val wasActive = running || fd != null
        lastConfig = config
        serverLabel = intent.getStringExtra("server") ?: ""
        persistSession(config, serverLabel)
        startForegroundTyped(notification(if (wasActive) "切换节点，重启中…" else "连接中…"))
        status = if (wasActive) "切换节点，重启中…" else "连接中…"
        // 已连接时收到新配置（切换节点）：先拆旧隧道再连新节点。
        thread(name = "yamabiko-start") { if (wasActive) restart(config) else connect(config) }
        return START_STICKY
    }

    /** Android 14+ startForeground 须带与 manifest 一致的类型参数
     *  （specialUse，API 34 常量）；低版本走无类型重载。 */
    private fun startForegroundTyped(n: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, n)
        }
    }

    /** 持久化上次会话（应用私有 SharedPreferences，与节点密码同级存放），
     *  供被杀后 START_STICKY 空 intent 自恢复；用户主动停止/授权撤销时清除。 */
    private fun persistSession(config: String, label: String) {
        getSharedPreferences("config", MODE_PRIVATE).edit()
            .putString("lastConfig", config)
            .putString("lastServerLabel", label)
            .putBoolean("wantRunning", true).apply()
    }

    private fun persistedConfig(): String? {
        val prefs = getSharedPreferences("config", MODE_PRIVATE)
        if (!prefs.getBoolean("wantRunning", false)) return null
        return prefs.getString("lastConfig", null)
    }

    private fun clearPersistedSession() {
        getSharedPreferences("config", MODE_PRIVATE).edit()
            .putBoolean("wantRunning", false)
            .remove("lastConfig").remove("lastServerLabel").apply()
    }

    private fun restart(config: String) {
        synchronized(lifecycleLock) {
            status = "重启中…"
            teardownLocked()
            // Give the core a moment to release its sockets.
            try { Thread.sleep(600) } catch (_: Exception) {}
        }
        connect(config)
    }

    private fun connect(rawConfig: String, fallbackLevel: Int = 0) {
        // tv-v8：旧持久化配置里的 fec min/harq 也去掉再连（见 ConfigFallback）
        val config = ConfigFallback.stripFecRedundancy(rawConfig)
        if (config != rawConfig) { lastConfig = config; persistSession(config, serverLabel) }
        val gen = synchronized(lifecycleLock) { ++generation }
        try {
            // 313.90: SetMemoryLimit 已删，内存预算经 flow.memoryLeft() 给核心
            val stateDir = File(filesDir, "state").apply { mkdirs() }.absolutePath
            // Start the core first: it handshakes with the server over the
            // physical network and tells us how to build the adapter.
            val settingsJson = Mobile.startTunnel(config, stateDir, flow)
            val s = JSONObject(settingsJson)
            val builder = Builder()
                .setSession("yamabiko")
                .setMtu(ConfigFallback.clampMtu(s.optInt("mtu", 1380), s.optBoolean("ipv6", true)))
                .addAddress(s.getString("address"), s.optInt("prefix", 24))
                .setBlocking(true)
            // tv-v6：显式 allowFamily 双栈。此前从未调用，电视 ROM 上
            // IPv6 流量未被适配器捕获、直连家宽泄漏（出口 IPv6 与直通
            // 同为 2409 开头）；核心 route.ipv6=block 的前提是系统把
            // IPv6 包送进适配器由核心拒绝，应用再回落 IPv4 经隧道。
            builder.allowFamily(android.system.OsConstants.AF_INET)
            if (s.optBoolean("ipv6", true)) {
                builder.allowFamily(android.system.OsConstants.AF_INET6)
            }
            val dns = s.optJSONArray("dns")
            if (dns != null) for (i in 0 until dns.length()) builder.addDnsServer(dns.getString(i))
            // Routes: everything except the core's "outside" networks
            // (the server itself and, in split mode, direct networks).
            // The server IP is in "outside", so the core's own wire sockets
            // bypass the tunnel by route — no addDisallowedApplication,
            // which also lets this app measure exit IP / proxy speed
            // through the tunnel like any other app.
            val outside = mutableListOf<String>()
            val arr = s.optJSONArray("outside")
            if (arr != null) for (i in 0 until arr.length()) outside.add(arr.getString(i))
            // 局域网直连（v7，默认开）：私有/链路本地/组播网段并入 outside
            // 排除表再算补集 addRoute（兼容 minSdk 26，不用 API 33 的
            // excludeRoute）。隧道自身网段在 10.0.0.0/8 内，必须靠 keep
            // 加回隧道（到对端 10.9.0.1 的包不能走物理网络）；keep 里与
            // 核心 outside 重叠的部分不加回，服务器直连不受影响。
            val lanDirect = getSharedPreferences("config", MODE_PRIVATE)
                .getBoolean("lanDirect", true)
            lanDirectActive = lanDirect
            val tunCidr = "${s.getString("address")}/${s.optInt("prefix", 24)}"
            val excludedV4 = if (lanDirect) outside + LAN_DIRECT_V4 else outside
            val keepV4 = if (lanDirect) listOf(tunCidr) else emptyList()
            val routesV4 = complementRoutes(excludedV4, keepV4, outside)
            for ((addr, prefix) in routesV4) builder.addRoute(addr, prefix)
            var routesV6 = 0
            if (s.optBoolean("ipv6", true)) {
                builder.addAddress("fd00::2", 64)
                // tv-v6：IPv6 路由改 ::/0 全捕获，不再用补集排除
                // fe80::/10、fc00::/7。电视实测补集路由下全局 IPv6
                // 泄漏直连家宽；::/0 是各 ROM 都认的规范写法，核心
                // block 拒绝后应用回落 IPv4。代价：ULA 局域网 IPv6
                // 设备不再直连（链路本地 fe80 本就不经 VPN 路由），
                // 电视看视频场景防泄漏优先。局域网直连开关只影响 IPv4。
                builder.addRoute("::", 0)
                routesV6 = 1
            }
            Log.i("yamabiko", "lanDirect=$lanDirect routes v4=${routesV4.size} v6=$routesV6 tun=$tunCidr")
            DiagLog.log("路由 v4=${routesV4.size}条 v6=${if (routesV6 > 0) "::/0全捕获" else "无"} " +
                "allowFamily=双栈 lanDirect=$lanDirect")
            val pfd = builder.establish() ?: throw IllegalStateException("VPN 网卡建立失败（权限被拒？）")
            synchronized(lifecycleLock) {
                if (gen != generation) { pfd.close(); return }
                fd = pfd
                out = FileOutputStream(pfd.fileDescriptor)
            }
            while (true) {
                val p = pending.poll() ?: break
                flow.writePacket(p)
            }
            upBytes.set(0); downBytes.set(0)
            lastUpBytes = 0; lastDownBytes = 0; upRate = 0; downRate = 0
            directUpCum = 0; directDownCum = 0; directUpRate = 0; directDownRate = 0
            lastTotalTx = TrafficStats.getTotalTxBytes()
            lastTotalRx = TrafficStats.getTotalRxBytes()
            lastRateMs = System.currentTimeMillis()
            connectedAtMs = System.currentTimeMillis()
            running = true
            status = "已连接"
            acquireLocks()
            val reconMs = if (restartStartedAtMs > 0)
                System.currentTimeMillis() - restartStartedAtMs else 0
            restartStartedAtMs = 0
            DiagLog.log("连接成功 节点=$serverLabel mtu=${s.optInt("mtu", 1380)}" +
                if (reconMs > 0) " 重连耗时=${reconMs}ms" else "")
            startForegroundTyped(connectedNotification())
            startTicker(gen)
            snapshotUnderlyingNetworks()
            startWatchdog(gen)
            pump(pfd, gen)
        } catch (e: Exception) {
            Log.e("yamabiko", "connect failed", e)
            DiagLog.log("连接失败：${e.message} 参数 ${ConfigFallback.summarize(config)} 降级级=$fallbackLevel")
            // tv-v5 降级阶梯：参数组合导致连不上（如 mtu<1280 带 IPv6 地址
            // 报 Cannot set address）时逐级退回 tv-v3 水平重试，不等自动重连
            // 用同一份坏参数反复失败。降级成功后 lastConfig 更新为可用参数。
            if (gen == generation && fallbackLevel < 2 && persistedConfig() != null) {
                val downgraded = ConfigFallback.downgrade(config, fallbackLevel + 1)
                if (downgraded != config) {
                    DiagLog.log("降级重试 级=${fallbackLevel + 1} 参数 ${ConfigFallback.summarize(downgraded)}")
                    lastConfig = downgraded
                    persistSession(downgraded, serverLabel)
                    try { Mobile.stopTunnel() } catch (_: Exception) {}
                    try { Thread.sleep(600) } catch (_: Exception) {}
                    connect(downgraded, fallbackLevel + 1)
                    return
                }
            }
            if (gen == generation) {
                status = "失败：${e.message}"
                running = false
                try { Mobile.stopTunnel() } catch (_: Exception) {}
                // tv-v3：连接失败不再直接退出等用户手动点（电视上没人盯着），
                // 只要用户没主动停止就走自动重连（退避+限次防死循环）
                val cfg = lastConfig
                if (cfg != null && persistedConfig() != null) {
                    autoRestart(cfg, "连接失败")
                } else {
                    releaseLocks()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
    }

    /** v12 看门狗：断流时通知栏上下行仍有少量流量——隧道没全死，是吞吐
     *  塌陷（paths 多数 dead 只剩烂路、streams/FEC 堵塞、会话被服务端回收
     *  后核心在旧会话上空转），字节计数不归零，靠计数判活会漏检。
     *  故每 45 秒经隧道做一次真实可用性探测：TCP 连接 1.1.1.1:80 发
     *  HTTP 请求并读回响应（境外地址，china-direct 下走隧道），全程
     *  超过 8 秒或失败判不通；连续 2 次不通判定断流，自动重启
     *  （退避+10 分钟最多 5 次，超限停并说明）。锁屏空闲时探测本身
     *  走隧道，通则不误杀；用户主动停止后 generation 变化即退出。 */
    private fun startWatchdog(gen: Int) {
        thread(name = "yamabiko-watchdog", isDaemon = true) {
            var failStreak = 0
            // 连接后宽限再开始判活，避免握手/路由未稳误判；
            // tv-v4：电视 IPv6 约 1 分钟路径全死，探测收紧到 10 秒一拍，
            // 结合 paths 存活与下行增量提前自愈，不等全死。
            val tv = isTv()
            val graceMs = if (tv) 20_000L else 60_000L
            val intervalMs = if (tv) 10_000L else 45_000L
            var lastDown = downBytes.get()
            var lastUp = upBytes.get()
            var v6Snapshot = localGlobalIpv6()
            if (tv && v6Snapshot.isNotEmpty())
                DiagLog.log("本地IPv6 ${v6Snapshot.joinToString(",")}")
            var lastPathSummary = ""
            try { Thread.sleep(graceMs) } catch (_: Exception) { return@thread }
            while (gen == generation && running) {
                // IPv6 前缀/临时地址变化：旧 UDP 会话多半已死，主动重连
                if (tv) {
                    val nowV6 = localGlobalIpv6()
                    if (WatchdogLogic.ipv6Changed(v6Snapshot, nowV6)) {
                        DiagLog.log("本地IPv6变化 ${v6Snapshot.joinToString(",")} -> " +
                            nowV6.joinToString(",").ifEmpty { "(无)" })
                        val cfg = lastConfig ?: break
                        autoRestart(cfg, "IPv6地址变化")
                        break
                    }
                    if (nowV6.isNotEmpty()) v6Snapshot = nowV6
                }
                val ok = probeThroughTunnel()
                if (gen != generation || !running) break
                val downNow = downBytes.get()
                val downDelta = (downNow - lastDown).coerceAtLeast(0)
                lastDown = downNow
                val upNow = upBytes.get()
                diagUpDelta = (upNow - lastUp).coerceAtLeast(0)
                lastUp = upNow
                diagDownDelta = downDelta
                diagProbeOk = if (ok) 1 else 0
                val paths = pathStats()
                val dead = paths.count { it.dead }
                diagPathsTotal = paths.size
                diagPathsAlive = if (paths.isEmpty()) -1 else paths.size - dead
                val summary = paths.joinToString(" ") {
                    "#${it.id}${if (it.dead) "死" else "活"} rtt=${it.rttMs}ms " +
                        "loss=${it.loss?.let { l -> "%.1f%%".format(l * 100) } ?: "-"} " +
                        "sent=${it.sent} recv=${it.received}"
                }
                if (tv && summary.isNotEmpty() && summary != lastPathSummary &&
                    (dead > 0 || !ok)) {
                    DiagLog.log("路径状态 $summary")
                }
                lastPathSummary = summary
                if (ok) {
                    failStreak = 0
                } else {
                    failStreak++
                    DiagLog.log("看门狗探测失败 $failStreak/2 " +
                        "up=${upBytes.get()} down=$downNow downDelta=$downDelta " +
                        "pathsDead=${paths.isNotEmpty() && dead == paths.size} " +
                        "deadPaths=$dead/${paths.size}")
                    if (WatchdogLogic.shouldRestartNow(
                            failStreak, dead, paths.size, downDelta)) {
                        val cfg = lastConfig ?: break
                        // v33：记录本次是否满足真故障转移条件（paths 全死
                        // 或连续探测失败），autoRestart 据此决定切不切节点
                        lastFailoverTriggered = FailoverLogic.triggered(
                            failStreak, dead, paths.size, downDelta)
                        autoRestart(cfg, if (failStreak >= 2) "检测到断流"
                            else "路径部分死亡提前自愈")
                        break
                    }
                }
                try { Thread.sleep(intervalMs) } catch (_: Exception) { break }
            }
        }
    }

    private data class PathStat(val id: Int, val dead: Boolean, val rttMs: Long,
        val loss: Double?, val sent: Long, val received: Long)

    /** 核心 /status 的 paths 明细（paths>1 时才有）；取不到返回空表。 */
    private fun pathStats(): List<PathStat> {
        return try {
            // 313.43 起 TunnelControl 返回 Answer{status, body: ByteArray}
            val ans = Mobile.tunnelControl("GET", "/status", "")
            if (ans.status != 200L) return emptyList()
            val body = String(ans.body, Charsets.UTF_8)
            val paths = JSONObject(body).optJSONArray("paths") ?: return emptyList()
            (0 until paths.length()).map { i ->
                val o = paths.getJSONObject(i)
                PathStat(o.optInt("id"), o.optBoolean("dead"),
                    o.optLong("rtt_ms"),
                    if (o.has("loss")) o.optDouble("loss") else null,
                    o.optLong("sent"), o.optLong("received"))
            }
        } catch (_: Exception) { emptyList() }
    }

    /** 物理网卡的全局 IPv6（排除 loopback/链路本地/ULA 含隧道 fd00::）。 */
    private fun localGlobalIpv6(): Set<String> {
        val out = mutableSetOf<String>()
        try {
            val ifaces = java.net.NetworkInterface.getNetworkInterfaces() ?: return out
            for (ni in ifaces) {
                if (!ni.isUp || ni.isLoopback) continue
                for (addr in ni.inetAddresses) {
                    if (addr !is java.net.Inet6Address) continue
                    if (addr.isLoopbackAddress || addr.isLinkLocalAddress ||
                        addr.isSiteLocalAddress) continue
                    out.add(addr.hostAddress?.substringBefore('%') ?: continue)
                }
            }
        } catch (_: Exception) {}
        return out
    }

    /** 经隧道真实往返探测：本应用未被整包排除，境外地址路由进 TUN。
     *  连接+发 HTTP 请求+读到响应头，全程 8 秒内完成才算通；
     *  只连上不回数据（吞吐塌陷的典型表现）判不通。 */
    private fun probeThroughTunnel(): Boolean {
        val deadline = System.currentTimeMillis() + if (isTv()) 5_000 else 8_000
        try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress("1.1.1.1", 80), 5_000)
                sock.soTimeout = (deadline - System.currentTimeMillis())
                    .coerceIn(1_000, 8_000).toInt()
                val req = "GET / HTTP/1.0\r\nHost: one.one.one.one\r\n\r\n"
                sock.getOutputStream().write(req.toByteArray())
                sock.getOutputStream().flush()
                val buf = ByteArray(256)
                val n = sock.getInputStream().read(buf)
                return n > 0 && System.currentTimeMillis() <= deadline
            }
        } catch (_: Exception) {
            return false
        }
    }

    /** 核心 /status 里 paths 是否全 dead（仅作日志参考，不单独判死）。 */
    private fun allPathsDead(): Boolean {
        return try {
            val ans = Mobile.tunnelControl("GET", "/status", "")
            if (ans.status != 200L) return false
            val body = String(ans.body, Charsets.UTF_8)
            val paths = JSONObject(body).optJSONArray("paths") ?: return false
            if (paths.length() == 0) return false
            (0 until paths.length()).all { paths.getJSONObject(it).optBoolean("dead") }
        } catch (_: Exception) { false }
    }

    /** v33 真故障转移：故障转移开关开、未手动选过、未超防抖上限时，
     *  坏节点临时拉黑（冷却 10 分钟，持久化按 server:port 记），
     *  优先切下一个 plain 节点（其次 obfs，跳过 look/冷却/超时）；
     *  不满足任一条件返回 null（退回重启当前节点）。
     *  两开关协调：自动选最快只管连接前选优，断流切节点只看故障
     *  转移开关（FailoverLogic.disconnectSwitchAllowed）。 */
    private fun tryAutoSwitchConfig(reason: String): Pair<String, String>? {
        return try {
            val prefs = getSharedPreferences("config", MODE_PRIVATE)
            if (!FailoverLogic.disconnectSwitchAllowed(
                    prefs.getBoolean("failoverEnabled", false),
                    prefs.getBoolean("autoSelectSessionOff", false))) return null
            // 看门狗断流类：须满足真故障转移条件（paths 全死或连续
            // 探测失败）才切；连接失败/隧道断开是节点不可达，直接切。
            if ((reason.contains("断流") || reason.contains("路径")) &&
                !lastFailoverTriggered) {
                DiagLog.log("故障转移未触发（未达 paths 全死/连续探测失败），重启当前节点")
                return null
            }
            val now = System.currentTimeMillis()
            synchronized(autoSwitchTimes) {
                autoSwitchTimes.removeAll { now - it > AutoSelectLogic.SWITCH_WINDOW_MS }
                if (!AutoSelectLogic.allowSwitch(autoSwitchTimes, now)) {
                    DiagLog.log("故障转移防抖：10分钟内已切 ${autoSwitchTimes.size} 次，只重启当前节点")
                    return null
                }
            }
            val (nodes, storedCurrent) = loadNodes(prefs)
            if (nodes.size <= 1) return null
            var current = storedCurrent
            if (current !in nodes.indices ||
                !serverLabel.startsWith(nodes[current].name)) {
                val byLabel = nodes.indexOfFirst { serverLabel.startsWith(it.name) }
                if (byLabel >= 0) current = byLabel
            }
            if (current !in nodes.indices) return null
            // 坏节点拉黑：内存 + 持久化（按 server:port，重启 App 仍冷却）
            nodeFailedAtMs[current] = now
            val blacklist = loadBlacklist(prefs, now).toMutableMap()
            blacklist[NodeModeLogic.serverKey(nodes[current].server, nodes[current].port)] = now
            saveBlacklist(prefs, blacklist, now)
            val failedAtByIndex = nodes.indices.associateWith { i ->
                val key = NodeModeLogic.serverKey(nodes[i].server, nodes[i].port)
                maxOf(nodeFailedAtMs[i] ?: 0L, blacklist[key] ?: 0L)
                    .takeIf { it > 0 }
            }.filterValues { it != null }.mapValues { it.value!! }
            blacklistedCount = blacklist.size
            val next = FailoverLogic.pickNext(
                nodes.map { NodeModeLogic.modeOf(it.look, it.obfs) },
                nodes.map { it.latencyMs }, current, failedAtByIndex, now)
                ?: run {
                    DiagLog.log("故障转移无可用候选（plain/obfs 全在冷却/超时，look 不作目标），重启当前节点")
                    return null
                }
            val target = nodes[next]
            if (target.server.isBlank() || target.password.isBlank()) return null
            val cfg = buildNodeConfig(target, isTv())
            synchronized(autoSwitchTimes) { autoSwitchTimes.add(now) }
            serverLabel = "${target.name} ${target.server}:${target.port}"
            lastConfig = cfg
            persistSession(cfg, serverLabel)
            saveNodes(prefs, nodes, next)
            DiagLog.log("故障转移：${nodes[current].name} -> ${target.name}" +
                "（模式 ${NodeModeLogic.badgeText(target.look, target.obfs, target.lookName)}，" +
                "延迟 ${target.latencyMs}ms，坏节点拉黑冷却 10 分钟）")
            cfg to target.name
        } catch (e: Exception) {
            DiagLog.log("故障转移失败，重启当前节点：$e")
            null
        }
    }

    /** 拉黑表持久化：key=server:port -> 失败时刻；过期条目读时清掉。 */
    private fun loadBlacklist(
        prefs: android.content.SharedPreferences, now: Long
    ): Map<String, Long> {
        val raw = prefs.getString("failoverBlacklist", "") ?: ""
        return raw.lines().mapNotNull { line ->
            val eq = line.lastIndexOf('=')
            if (eq <= 0) null
            else line.substring(eq + 1).toLongOrNull()?.let { line.substring(0, eq) to it }
        }.filter { FailoverLogic.isBlacklisted(it.second, now) }.toMap()
    }

    private fun saveBlacklist(
        prefs: android.content.SharedPreferences,
        blacklist: Map<String, Long>, now: Long
    ) {
        val alive = blacklist.filter { FailoverLogic.isBlacklisted(it.value, now) }
        blacklistedCount = alive.size
        prefs.edit().putString("failoverBlacklist",
            alive.entries.joinToString("\n") { "${it.key}=${it.value}" }).apply()
    }

    /** 自动重启：退避 2/5/10/20/30 秒，10 分钟内最多 5 次；
     *  超限则停止并在状态里说明，避免死循环耗电。 */
    private fun autoRestart(config: String, reason: String) {
        val now = System.currentTimeMillis()
        val attempt: Int
        val cap = if (isTv()) 20 else 5
        synchronized(autoRestartTimes) {
            autoRestartTimes.removeAll { now - it > 10 * 60_000 }
            if (autoRestartTimes.size >= cap) {
                // tv-v3：超限不再永久停机（电视无人值守，停了就一直没网）；
                // 冷静 2 分钟后清计数再试一轮，用户主动停止则不再恢复
                DiagLog.log("自动重连超限($cap/10分钟)，2分钟后重试")
                status = "自动重连多次失败，2 分钟后重试…"
                if (!capRetryPending) {
                    capRetryPending = true
                    thread(name = "yamabiko-cap-retry", isDaemon = true) {
                        try { Thread.sleep(120_000) } catch (_: Exception) {}
                        capRetryPending = false
                        synchronized(autoRestartTimes) { autoRestartTimes.clear() }
                        if (persistedConfig() != null) restart(config)
                    }
                }
                return
            }
            autoRestartTimes.add(now)
            attempt = autoRestartTimes.size
        }
        DiagLog.log("自动重连 第${attempt}次 原因=$reason")
        lastReconnectReason = reason
        lastReconnectAtMs = System.currentTimeMillis()
        val backoffMs = WatchdogLogic.backoffMs(attempt, isTv())
        restartStartedAtMs = System.currentTimeMillis()
        // v33：故障转移开关开且本次未手动选过、且是断流类原因时，
        // 切到下一个 plain 节点重连；网络变化/IPv6 变化是本地网络
        // 问题，仍重启当前节点。自动选最快不再管断流切换。
        val switchCfg = if (reason.contains("断流") || reason.contains("路径") ||
            reason.contains("连接失败") || reason.contains("隧道断开"))
            tryAutoSwitchConfig(reason) else null
        status = if (switchCfg != null)
            "$reason，已故障转移到 ${switchCfg.second}，重连中…"
        else "$reason，自动重连中（第 $attempt 次）…"
        try {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIF_ID, notification(status))
        } catch (_: Exception) {}
        thread(name = "yamabiko-autorestart") {
            try { Thread.sleep(backoffMs) } catch (_: Exception) {}
            restart(switchCfg?.first ?: config)
        }
    }

    private fun pump(pfd: ParcelFileDescriptor, gen: Int) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buf = ByteArray(32767)
        while (gen == generation) {
            val n = try { input.read(buf) } catch (e: Exception) { -1 }
            if (n <= 0) break
            upBytes.addAndGet(n.toLong())
            Mobile.inputPacket(buf.copyOf(n))
        }
        if (gen == generation && running) {
            val err = Mobile.tunnelLastError()
            DiagLog.log("隧道泵退出 已断开 err=$err")
            status = "已断开" + if (err.isEmpty()) "" else "：$err"
            // tv-v3：泵退出（核心崩/网卡被回收）自动重连，不永久停机
            val cfg = lastConfig
            if (cfg != null && persistedConfig() != null) autoRestart(cfg, "隧道断开")
            else stopAll()
        }
    }

    private fun teardownLocked() {
        generation++
        running = false
        try { fd?.close() } catch (_: Exception) {}
        fd = null; out = null
        pending.clear()
        try { Mobile.stopTunnel() } catch (_: Exception) {}
    }

    private fun stopAll() {
        releaseLocks()
        synchronized(lifecycleLock) { teardownLocked() }
        status = "未连接"
        connectedAtMs = 0
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() { DiagLog.log("VPN 被系统撤销"); clearPersistedSession(); stopAll() }
    override fun onDestroy() {
        DiagLog.log("服务销毁 running=$running")
        releaseLocks()
        try { Mobile.stopTunnel() } catch (_: Exception) {}
        try {
            netCallback?.let {
                getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(it)
            }
        } catch (_: Exception) {}
        synchronized(lifecycleLock) { generation++; running = false }
        try { fd?.close() } catch (_: Exception) {}
        super.onDestroy()
    }

    /** 已连接通知：折叠时一行摘要，展开后网速分两行（上行一行、下行一行）。 */
    private fun connectedNotification(): Notification {
        val now = System.currentTimeMillis()
        val up = upBytes.get(); val down = downBytes.get()
        if (lastRateMs > 0 && now > lastRateMs) {
            val dt = (now - lastRateMs) / 1000.0
            upRate = ((up - lastUpBytes).coerceAtLeast(0) / dt).toLong()
            downRate = ((down - lastDownBytes).coerceAtLeast(0) / dt).toLong()
        }
        val totTx = TrafficStats.getTotalTxBytes()
        val totRx = TrafficStats.getTotalRxBytes()
        if (lastRateMs > 0 && now > lastRateMs && lastTotalTx >= 0 &&
            totTx >= lastTotalTx && totRx >= lastTotalRx) {
            val dt2 = (now - lastRateMs) / 1000.0
            val dUp = maxOf(0L, (totTx - lastTotalTx) - 2 * (up - lastUpBytes).coerceAtLeast(0))
            val dDown = maxOf(0L, (totRx - lastTotalRx) - 2 * (down - lastDownBytes).coerceAtLeast(0))
            directUpCum += dUp; directDownCum += dDown
            directUpRate = (dUp / dt2).toLong(); directDownRate = (dDown / dt2).toLong()
        }
        if (totTx >= 0) { lastTotalTx = totTx; lastTotalRx = totRx }
        lastUpBytes = up; lastDownBytes = down; lastRateMs = now
        val secs = if (connectedAtMs > 0) (now - connectedAtMs) / 1000 else 0
        val dur = "%d:%02d:%02d".format(secs / 3600, (secs % 3600) / 60, secs % 60)
        val srv = if (serverLabel.isEmpty()) "" else " $serverLabel"
        val upLine = "↑ 上行 代理 ${fmtBytes(upRate)}/s (累计 ${fmtBytes(up)}) · 直连(估) ${fmtBytes(directUpRate)}/s (累计 ${fmtBytes(directUpCum)})"
        val downLine = "↓ 下行 代理 ${fmtBytes(downRate)}/s (累计 ${fmtBytes(down)}) · 直连(估) ${fmtBytes(directDownRate)}/s (累计 ${fmtBytes(directDownCum)})"
        val summary = "已连接$srv · $dur · ↑${fmtBytes(upRate)}/s ↓${fmtBytes(downRate)}/s"
        val big = "已连接$srv · $dur\n$upLine\n$downLine\n" +
            "局域网直连 ${if (lanDirectActive) "开" else "关"} · 软件版本 $APP_VERSION_NAME · 核心 $CORE_VERSION"
        return notification(summary, big)
    }

    private fun startTicker(gen: Int) {
        thread(name = "yamabiko-notif", isDaemon = true) {
            val nm = getSystemService(NotificationManager::class.java)
            while (gen == generation && running) {
                try { Thread.sleep(if (isTv()) 5000 else 2000) } catch (_: Exception) { break }
                if (gen == generation && running) nm.notify(NOTIF_ID, connectedNotification())
            }
        }
    }

    private fun actionIntent(action: String, code: Int): PendingIntent {
        val i = Intent(this, YamabikoVpnService::class.java).setAction(action)
        return PendingIntent.getService(this, code, i,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    @Volatile private var channelReady = false

    /** 渠道只建一次（每 2 秒刷新通知时不重建，避免无谓调用与降级风险）：
     *  IMPORTANCE_DEFAULT 保证状态栏图标与锁屏通知正常显示（MIN/LOW 静默类
     *  在锁屏上会被收起），同时关声音/震动/呼吸灯保持安静；锁屏可见性
     *  VISIBILITY_PUBLIC。旧 LOW 渠道 "vpn" 删除。 */
    private fun ensureChannel() {
        if (channelReady) return
        val nm = getSystemService(NotificationManager::class.java)
        try { nm.deleteNotificationChannel(OLD_CHANNEL_ID) } catch (_: Exception) {}
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            val ch = NotificationChannel(CHANNEL_ID, "yamabiko VPN 连接状态",
                NotificationManager.IMPORTANCE_DEFAULT)
            ch.description = "VPN 连接状态、网速与启停按钮（锁屏可见）"
            ch.setSound(null, null)
            ch.enableVibration(false)
            ch.enableLights(false)
            ch.setShowBadge(false)
            ch.lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            nm.createNotificationChannel(ch)
        }
        channelReady = true
    }

    private fun notification(text: String, bigText: String? = null): Notification {
        ensureChannel()
        val pi = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE)
        val b = Notification.Builder(this, CHANNEL_ID)
        val title = if (serverLabel.isEmpty()) "yamabiko $APP_VERSION · $APP_VERSION_NAME"
            else "yamabiko $APP_VERSION · $serverLabel"
        b.setContentTitle(title)
        b.setContentText(text)
        if (bigText != null) {
            b.setStyle(Notification.BigTextStyle().bigText(bigText).setBigContentTitle(title))
        }
        b.setSmallIcon(R.drawable.ic_stat_ya)
        b.setContentIntent(pi)
        b.setOngoing(true)
        b.setOnlyAlertOnce(true)
        // 锁屏完整显示（默认 PRIVATE 在锁屏只显示图标+隐藏内容，部分 ROM
        // 连图标一起收起）；CATEGORY_SERVICE 表明是前台服务常驻通知。
        b.setVisibility(Notification.VISIBILITY_PUBLIC)
        b.setCategory(Notification.CATEGORY_SERVICE)
        b.setShowWhen(true)
        if (connectedAtMs > 0) b.setWhen(connectedAtMs)
        // Android 12+ 默认延迟展示前台服务通知，IMMEDIATE 立即显示。
        if (Build.VERSION.SDK_INT >= 31) {
            b.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        b.addAction(Notification.Action.Builder(null, "停止", actionIntent(ACTION_STOP, 1)).build())
        b.addAction(Notification.Action.Builder(null, "重启", actionIntent(ACTION_RESTART, 2)).build())
        return b.build()
    }
}

fun fmtBytes(n: Long): String = when {
    n >= 1_000_000_000 -> "%.2fGB".format(n / 1e9)
    n >= 1_000_000 -> "%.1fMB".format(n / 1e6)
    n >= 1_000 -> "%.0fKB".format(n / 1e3)
    else -> "${n}B"
}

