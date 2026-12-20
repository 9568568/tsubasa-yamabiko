package com.hass.yamabiko

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import mobile.Mobile
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

class MainActivity : Activity() {
    private lateinit var server: EditText
    private lateinit var port: EditText
    private lateinit var password: EditText
    private lateinit var tunAddr: EditText
    private lateinit var paths: EditText
    private lateinit var fec: Switch
    private lateinit var obfs: Switch
    private lateinit var chinaDirect: Switch
    private lateinit var statusView: TextView
    private lateinit var rateView: TextView
    private lateinit var ipView: TextView
    private lateinit var speedView: TextView
    private lateinit var connectBtn: Button
    private lateinit var restartBtn: Button
    private lateinit var logView: TextView
    private val handler = Handler(Looper.getMainLooper())
    private val logBuf = StringBuilder()
    private var lastUp = 0L
    private var lastDown = 0L
    private var lastTickMs = 0L
    private var wasRunning = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
        }
        val prefs = getSharedPreferences("config", MODE_PRIVATE)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 48, 48, 48)
        }
        fun field(label: String, value: String, numeric: Boolean = false, secret: Boolean = false): EditText {
            root.addView(TextView(this).apply { text = label })
            val e = EditText(this).apply {
                setText(value)
                layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)
                inputType = when {
                    secret -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                    numeric -> InputType.TYPE_CLASS_NUMBER
                    else -> InputType.TYPE_CLASS_TEXT
                }
            }
            root.addView(e)
            return e
        }
        fun switch(label: String, value: Boolean): Switch {
            val s = Switch(this).apply { text = label; isChecked = value }
            root.addView(s)
            return s
        }
        root.addView(TextView(this).apply { text = "yamabiko"; textSize = 24f })
        statusView = TextView(this).apply { text = "状态：未连接"; textSize = 16f }
        root.addView(statusView)
        rateView = TextView(this).apply { text = "实时速率：↑0 B/s ↓0 B/s" }
        root.addView(rateView)
        ipView = TextView(this).apply { text = "出口 IP：—\n直通 IP：—" }
        root.addView(ipView)
        speedView = TextView(this).apply { text = "代理速度：—\n直通速度：—" }
        root.addView(speedView)
        connectBtn = Button(this).apply {
            text = "启动"
            setOnClickListener {
                if (YamabikoVpnService.running || YamabikoVpnService.status.startsWith("连接")) stopVpn()
                else saveAndConnect()
            }
        }
        root.addView(connectBtn)
        restartBtn = Button(this).apply {
            text = "重启服务"
            setOnClickListener {
                if (YamabikoVpnService.running) {
                    startService(Intent(this@MainActivity, YamabikoVpnService::class.java)
                        .setAction(YamabikoVpnService.ACTION_RESTART))
                } else saveAndConnect()
            }
        }
        root.addView(restartBtn)
        root.addView(Button(this).apply {
            text = "刷新 IP"
            setOnClickListener { refreshIps() }
        })
        root.addView(Button(this).apply {
            text = "代理测速（经隧道下载 10MB）"
            setOnClickListener { speedTest(proxy = true) }
        })
        root.addView(Button(this).apply {
            text = "直通测速（不经代理下载 10MB）"
            setOnClickListener { speedTest(proxy = false) }
        })
        server = field("服务器地址", prefs.getString("server", "203.0.113.1")!!)
        port = field("端口", prefs.getString("port", "15300")!!, numeric = true)
        password = field("密码", prefs.getString("password", "")!!, secret = true)
        tunAddr = field("隧道地址 (tun-addr)", prefs.getString("tunAddr", "10.9.0.2/24")!!)
        paths = field("多路径数 (paths)", prefs.getString("paths", "4")!!, numeric = true)
        fec = switch("FEC 前向纠错", prefs.getBoolean("fec", true))
        obfs = switch("obfs 混淆", prefs.getBoolean("obfs", true))
        chinaDirect = switch("国内直连分流（关=全局）", prefs.getBoolean("chinaDirect", true))
        root.addView(TextView(this).apply { text = "日志" })
        logView = TextView(this).apply { textSize = 11f }
        root.addView(logView)
        root.addView(TextView(this).apply {
            text = "核心：tsubasa/yamabiko v1.0.0-rc.3，PolyForm Noncommercial 许可证，见 assets 内 LICENSE/NOTICE。\n" +
                Mobile.version()
            textSize = 11f
        })
        setContentView(ScrollView(this).apply { addView(root) })
        handler.post(tick)
        refreshIps()
    }

    private val tick = object : Runnable {
        override fun run() {
            val running = YamabikoVpnService.running
            statusView.text = "状态：${YamabikoVpnService.status}"
            connectBtn.text = if (running) "停止" else "启动"
            val now = System.currentTimeMillis()
            val up = YamabikoVpnService.upBytes.get()
            val down = YamabikoVpnService.downBytes.get()
            if (lastTickMs > 0 && now > lastTickMs) {
                val dt = (now - lastTickMs) / 1000.0
                val upRate = ((up - lastUp).coerceAtLeast(0) / dt).toLong()
                val downRate = ((down - lastDown).coerceAtLeast(0) / dt).toLong()
                rateView.text = "实时速率：↑${fmtBytes(upRate)}/s ↓${fmtBytes(downRate)}/s" +
                    "（累计 ↑${fmtBytes(up)} ↓${fmtBytes(down)}）"
            }
            lastUp = up; lastDown = down; lastTickMs = now
            if (running && !wasRunning) refreshIps()
            wasRunning = running
            val lines = try { Mobile.logs() } catch (e: Exception) { "" }
            if (lines.isNotEmpty()) {
                logBuf.append(lines).append('\n')
                if (logBuf.length > 20000) logBuf.delete(0, logBuf.length - 20000)
                logView.text = logBuf.toString()
            }
            handler.postDelayed(this, 1000)
        }
    }

    override fun onDestroy() {
        handler.removeCallbacks(tick)
        super.onDestroy()
    }

    /** Underlying (non-VPN) network, for direct measurements. */
    private fun directNetwork(): Network? {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return null
        for (n in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(n) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return n
        }
        return null
    }

    private fun httpGet(url: String, direct: Boolean, maxBytes: Long = 1_000_000): Pair<ByteArray, Long> {
        val u = URL(url)
        val conn = (if (direct) {
            directNetwork()?.openConnection(u) ?: u.openConnection()
        } else u.openConnection()) as HttpURLConnection
        conn.connectTimeout = 10000
        conn.readTimeout = 30000
        conn.setRequestProperty("User-Agent", "yamabiko-android")
        val t0 = System.nanoTime()
        var total = 0L
        val buf = ByteArray(65536)
        val out = java.io.ByteArrayOutputStream()
        conn.inputStream.use { input ->
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                total += n
                if (out.size() < maxBytes) out.write(buf, 0, minOf(n, (maxBytes - out.size()).toInt()))
                if (total >= maxBytes && maxBytes > 1_000_000) break
            }
        }
        val ms = (System.nanoTime() - t0) / 1_000_000
        return out.toByteArray() to ms.coerceAtLeast(1)
    }

    @Volatile private var exitIp = "—"
    @Volatile private var directIp = "—"

    private fun refreshIps() {
        thread(name = "yamabiko-ip") {
            exitIp = try {
                String(httpGet("https://api.ipify.org", direct = false).first).trim()
            } catch (e: Exception) { "查询失败" }
            directIp = try {
                String(httpGet("https://api.ipify.org", direct = true).first).trim()
            } catch (e: Exception) { "查询失败" }
            handler.post {
                ipView.text = "出口 IP：$exitIp" +
                    (if (YamabikoVpnService.running) "（经隧道）" else "（未连接，与直通相同）") +
                    "\n直通 IP：$directIp"
            }
        }
    }

    @Volatile private var proxySpeed = "—"
    @Volatile private var directSpeed = "—"
    @Volatile private var testing = false

    private fun speedTest(proxy: Boolean) {
        if (testing) return
        if (proxy && !YamabikoVpnService.running) {
            proxySpeed = "未连接，先启动"
            updateSpeedView(); return
        }
        testing = true
        if (proxy) proxySpeed = "测速中…" else directSpeed = "测速中…"
        updateSpeedView()
        thread(name = "yamabiko-speed") {
            val result = try {
                val bytes = 10_000_000L
                val (_, ms) = httpGet(
                    "https://speed.cloudflare.com/__down?bytes=$bytes",
                    direct = !proxy, maxBytes = bytes)
                "%.1f Mbps（10MB / %.1fs）".format(bytes * 8.0 / ms / 1000.0, ms / 1000.0)
            } catch (e: Exception) { "失败：${e.message}" }
            if (proxy) proxySpeed = result else directSpeed = result
            testing = false
            handler.post { updateSpeedView() }
        }
    }

    private fun updateSpeedView() {
        speedView.text = "代理速度：$proxySpeed\n直通速度：$directSpeed"
    }

    private fun esc(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"")

    private fun buildConfig(): String {
        val sb = StringBuilder()
        sb.append("password = \"").append(esc(password.text.toString())).append("\"\n")
        sb.append("exits = [\"acck=").append(server.text.toString().trim())
            .append(':').append(port.text.toString().trim()).append("\"]\n")
        sb.append("tun-addr = \"").append(esc(tunAddr.text.toString().trim())).append("\"\n")
        sb.append("paths = ").append(paths.text.toString().trim().toIntOrNull() ?: 1).append('\n')
        sb.append("[fec]\nenabled = ").append(fec.isChecked).append('\n')
        sb.append("[obfs]\nenabled = ").append(obfs.isChecked).append('\n')
        sb.append("[streams]\ntcp = true\n")
        sb.append("[route]\nchina-direct = ").append(chinaDirect.isChecked).append('\n')
        sb.append("ipv6 = \"block\"\n")
        sb.append("[names]\nenabled = ").append(chinaDirect.isChecked).append('\n')
        if (chinaDirect.isChecked) {
            sb.append("auto = true\ndomestic = [\"223.5.5.5\", \"119.29.29.29\"]\n")
        }
        return sb.toString()
    }

    private fun saveAndConnect() {
        getSharedPreferences("config", MODE_PRIVATE).edit()
            .putString("server", server.text.toString().trim())
            .putString("port", port.text.toString().trim())
            .putString("password", password.text.toString())
            .putString("tunAddr", tunAddr.text.toString().trim())
            .putString("paths", paths.text.toString().trim())
            .putBoolean("fec", fec.isChecked)
            .putBoolean("obfs", obfs.isChecked)
            .putBoolean("chinaDirect", chinaDirect.isChecked)
            .apply()
        val prep = VpnService.prepare(this)
        if (prep != null) {
            startActivityForResult(prep, 1)
        } else {
            startVpn()
        }
    }

    @Deprecated("deprecated")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 1 && resultCode == RESULT_OK) startVpn()
    }

    private fun startVpn() {
        val intent = Intent(this, YamabikoVpnService::class.java)
            .putExtra("config", buildConfig())
            .putExtra("server", server.text.toString().trim() + ":" + port.text.toString().trim())
        startForegroundService(intent)
    }

    private fun stopVpn() {
        startService(Intent(this, YamabikoVpnService::class.java)
            .setAction(YamabikoVpnService.ACTION_STOP))
    }
}
