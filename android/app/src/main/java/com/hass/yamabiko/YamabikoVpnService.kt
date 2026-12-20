package com.hass.yamabiko

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import mobile.Mobile
import mobile.PacketFlow
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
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

    companion object {
        const val ACTION_STOP = "com.hass.yamabiko.STOP"
        const val ACTION_RESTART = "com.hass.yamabiko.RESTART"
        @Volatile var status: String = "未连接"
        @Volatile var running: Boolean = false
        @Volatile var connectedAtMs: Long = 0
        /** 当前连接实际生效的局域网直连状态（connect 时从偏好读入）。 */
        @Volatile var lanDirectActive: Boolean = true
        val upBytes = AtomicLong(0)
        val downBytes = AtomicLong(0)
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
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> { stopAll(); return START_NOT_STICKY }
            ACTION_RESTART -> {
                val cfg = lastConfig
                if (cfg != null) {
                    startForeground(1, notification("重启中…"))
                    thread(name = "yamabiko-restart") { restart(cfg) }
                }
                return START_STICKY
            }
        }
        val config = intent?.getStringExtra("config") ?: return START_NOT_STICKY
        val wasActive = running || fd != null
        lastConfig = config
        serverLabel = intent.getStringExtra("server") ?: ""
        startForeground(1, notification(if (wasActive) "切换节点，重启中…" else "连接中…"))
        status = if (wasActive) "切换节点，重启中…" else "连接中…"
        // 已连接时收到新配置（切换节点）：先拆旧隧道再连新节点。
        thread(name = "yamabiko-start") { if (wasActive) restart(config) else connect(config) }
        return START_STICKY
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

    private fun connect(config: String) {
        val gen = synchronized(lifecycleLock) { ++generation }
        try {
            Mobile.setMemoryLimit(256)
            val stateDir = File(filesDir, "state").apply { mkdirs() }.absolutePath
            // Start the core first: it handshakes with the server over the
            // physical network and tells us how to build the adapter.
            val settingsJson = Mobile.startTunnel(config, stateDir, flow)
            val s = JSONObject(settingsJson)
            val builder = Builder()
                .setSession("yamabiko")
                .setMtu(s.optInt("mtu", 1380))
                .addAddress(s.getString("address"), s.optInt("prefix", 24))
                .setBlocking(true)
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
                if (lanDirect) {
                    // 全局 IPv6 仍进隧道被核心拒绝；本地链路/ULA 直连，
                    // 隧道自身 fd00::/64 在 fc00::/7 内，靠 keep 保留。
                    val r6 = complementRoutesV6(LAN_DIRECT_V6, listOf(TUN_V6_CIDR))
                    for ((addr, prefix) in r6) builder.addRoute(addr, prefix)
                    routesV6 = r6.size
                } else {
                    builder.addRoute("::", 0)
                    routesV6 = 1
                }
            }
            Log.i("yamabiko", "lanDirect=$lanDirect routes v4=${routesV4.size} v6=$routesV6 tun=$tunCidr")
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
            startForeground(1, connectedNotification())
            startTicker(gen)
            pump(pfd, gen)
        } catch (e: Exception) {
            Log.e("yamabiko", "connect failed", e)
            if (gen == generation) {
                status = "失败：${e.message}"
                running = false
                try { Mobile.stopTunnel() } catch (_: Exception) {}
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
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
            status = "已断开" + Mobile.tunnelLastError().let { if (it.isEmpty()) "" else "：$it" }
            stopAll()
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
        synchronized(lifecycleLock) { teardownLocked() }
        status = "未连接"
        connectedAtMs = 0
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() = stopAll()
    override fun onDestroy() {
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
                try { Thread.sleep(2000) } catch (_: Exception) { break }
                if (gen == generation && running) nm.notify(1, connectedNotification())
            }
        }
    }

    private fun actionIntent(action: String, code: Int): PendingIntent {
        val i = Intent(this, YamabikoVpnService::class.java).setAction(action)
        return PendingIntent.getService(this, code, i,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    private fun notification(text: String, bigText: String? = null): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel("vpn", "yamabiko VPN", NotificationManager.IMPORTANCE_LOW))
        }
        val pi = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE)
        val b = Notification.Builder(this, "vpn")
        val title = if (serverLabel.isEmpty()) "yamabiko $APP_VERSION · $APP_VERSION_NAME"
            else "yamabiko $APP_VERSION · $serverLabel"
        b.setContentTitle(title)
        b.setContentText(text)
        if (bigText != null) {
            b.setStyle(Notification.BigTextStyle().bigText(bigText).setBigContentTitle(title))
        }
        b.setSmallIcon(R.drawable.ic_stat_vpn)
        b.setContentIntent(pi)
        b.setOngoing(true)
        b.setOnlyAlertOnce(true)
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

