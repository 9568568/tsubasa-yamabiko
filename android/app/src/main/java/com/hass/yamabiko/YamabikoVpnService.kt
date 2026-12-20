package com.hass.yamabiko

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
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
import kotlin.concurrent.thread

class YamabikoVpnService : VpnService() {
    @Volatile private var fd: ParcelFileDescriptor? = null
    @Volatile private var out: FileOutputStream? = null
    @Volatile private var stopping = false
    private val pending = ConcurrentLinkedQueue<ByteArray>()

    companion object {
        const val ACTION_STOP = "com.hass.yamabiko.STOP"
        @Volatile var status: String = "未连接"
    }

    private val flow = object : PacketFlow {
        override fun writePacket(packet: ByteArray) {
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
        if (intent?.action == ACTION_STOP) {
            stopAll()
            return START_NOT_STICKY
        }
        val config = intent?.getStringExtra("config") ?: return START_NOT_STICKY
        startForeground(1, notification("连接中…"))
        status = "连接中…"
        thread(name = "yamabiko-start") { connect(config) }
        return START_STICKY
    }

    private fun connect(config: String) {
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
            val outside = mutableListOf<String>()
            val arr = s.optJSONArray("outside")
            if (arr != null) for (i in 0 until arr.length()) outside.add(arr.getString(i))
            for ((addr, prefix) in complementRoutes(outside)) builder.addRoute(addr, prefix)
            if (s.optBoolean("ipv6", true)) {
                // Take IPv6 into the tunnel where the core refuses it, so
                // apps fall back to IPv4 instead of leaking beside the VPN.
                builder.addAddress("fd00::2", 64)
                builder.addRoute("::", 0)
            }
            // Our own sockets (the core's wire to the server, domestic DNS)
            // bypass the VPN entirely: the Android equivalent of protect().
            try { builder.addDisallowedApplication(packageName) } catch (e: Exception) {
                Log.w("yamabiko", "addDisallowedApplication: $e")
            }
            val pfd = builder.establish() ?: throw IllegalStateException("VPN 网卡建立失败（权限被拒？）")
            fd = pfd
            out = FileOutputStream(pfd.fileDescriptor)
            // Flush anything the core sent before the adapter existed.
            while (true) {
                val p = pending.poll() ?: break
                flow.writePacket(p)
            }
            status = "已连接"
            startForeground(1, notification("已连接"))
            pump(pfd)
        } catch (e: Exception) {
            Log.e("yamabiko", "connect failed", e)
            status = "失败：${e.message}"
            try { Mobile.stopTunnel() } catch (_: Exception) {}
            stopSelf()
        }
    }

    private fun pump(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buf = ByteArray(32767)
        while (!stopping) {
            val n = try { input.read(buf) } catch (e: Exception) { -1 }
            if (n <= 0) break
            Mobile.inputPacket(buf.copyOf(n))
        }
        if (!stopping) {
            status = "已断开" + Mobile.tunnelLastError().let { if (it.isEmpty()) "" else "：$it" }
            stopAll()
        }
    }

    private fun stopAll() {
        stopping = true
        status = "未连接"
        thread(name = "yamabiko-stop") {
            try { Mobile.stopTunnel() } catch (_: Exception) {}
        }
        try { fd?.close() } catch (_: Exception) {}
        fd = null; out = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() = stopAll()
    override fun onDestroy() {
        stopping = true
        try { fd?.close() } catch (_: Exception) {}
        super.onDestroy()
    }

    private fun notification(text: String): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel("vpn", "yamabiko VPN", NotificationManager.IMPORTANCE_LOW))
        }
        val pi = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE)
        val b = Notification.Builder(this, "vpn")
        b.setContentTitle("yamabiko")
        b.setContentText(text)
        b.setSmallIcon(android.R.drawable.stat_sys_warning)
        b.setContentIntent(pi)
        b.setOngoing(true)
        return b.build()
    }
}

/** IPv4 CIDRs covering 0.0.0.0/0 minus the given outside CIDRs. */
fun complementRoutes(outside: List<String>): List<Pair<String, Int>> {
    var ranges = listOf(0L to 0xFFFFFFFFL)
    for (cidr in outside) {
        val parts = cidr.split("/")
        if (parts.size != 2) continue
        val ip = parts[0].split(".").fold(0L) { acc, o -> (acc shl 8) or (o.toLongOrNull() ?: 0L) }
        val prefix = parts[1].toIntOrNull() ?: continue
        if (prefix !in 0..32) continue
        val size = 1L shl (32 - prefix)
        val lo = ip and (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
        val hi = lo + size - 1
        ranges = ranges.flatMap { (a, b) ->
            when {
                hi < a || lo > b -> listOf(a to b)
                lo <= a && hi >= b -> emptyList()
                lo <= a -> listOf(hi + 1 to b)
                hi >= b -> listOf(a to lo - 1)
                else -> listOf(a to lo - 1, hi + 1 to b)
            }
        }
    }
    val out = mutableListOf<Pair<String, Int>>()
    for ((a0, b) in ranges) {
        var a = a0
        while (a <= b) {
            var maxSize = a and (-a)
            if (maxSize == 0L) maxSize = 1L shl 32
            while (a + maxSize - 1 > b) maxSize = maxSize shr 1
            val prefix = 32 - (63 - java.lang.Long.numberOfLeadingZeros(maxSize))
            val addr = listOf(24, 16, 8, 0).joinToString(".") { ((a shr it) and 0xFF).toString() }
            out.add(addr to prefix.toInt())
            a += maxSize
        }
    }
    return out
}
