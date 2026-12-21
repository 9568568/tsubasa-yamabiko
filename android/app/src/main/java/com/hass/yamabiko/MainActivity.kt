package com.hass.yamabiko

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.TrafficStats
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.text.InputType
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import mobile.Mobile
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import kotlin.concurrent.thread

class MainActivity : Activity() {
    private lateinit var nodes: MutableList<Node>
    private var currentNode = 0
    private lateinit var nodeListView: LinearLayout
    private lateinit var nodeName: EditText
    private lateinit var server: EditText
    private lateinit var port: EditText
    private lateinit var password: EditText
    private lateinit var tunAddr: EditText
    private lateinit var paths: EditText
    private lateinit var fec: Switch
    private lateinit var obfs: Switch
    private lateinit var chinaDirect: Switch
    private lateinit var lanDirect: Switch
    private lateinit var statusView: TextView
    private lateinit var rateView: TextView
    private lateinit var ipView: TextView
    private lateinit var speedView: TextView
    private lateinit var connectBtn: Button
    private lateinit var restartBtn: Button
    private lateinit var latencyBtn: Button
    private lateinit var logView: TextView
    private lateinit var keepAliveView: TextView
    private var configHeader: TextView? = null
    private var configExpanded = false
    private val handler = Handler(Looper.getMainLooper())
    private val logBuf = StringBuilder()
    private var lastUp = 0L
    private var lastDown = 0L
    private var lastTickMs = 0L
    private var wasRunning = false
    private var lastTotalTx = -1L
    private var lastTotalRx = -1L
    private var directUpCum = 0L
    private var directDownCum = 0L

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
        }
        val prefs = getSharedPreferences("config", MODE_PRIVATE)
        val (loadedNodes, loadedCurrent) = loadNodes(prefs)
        nodes = loadedNodes; currentNode = loadedCurrent
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 48, 48, 48)
        }
        fun field(parent: LinearLayout, label: String, value: String, numeric: Boolean = false, secret: Boolean = false): EditText {
            parent.addView(TextView(this).apply { text = label })
            val e = EditText(this).apply {
                setText(value)
                layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)
                inputType = when {
                    secret -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                    numeric -> InputType.TYPE_CLASS_NUMBER
                    else -> InputType.TYPE_CLASS_TEXT
                }
            }
            parent.addView(e)
            return e
        }
        fun switch(parent: LinearLayout, label: String, value: Boolean): Switch {
            val s = Switch(this).apply { text = label; isChecked = value }
            parent.addView(s)
            return s
        }
        // v9：统一折叠区块，默认折叠只显示标题，点标题展开/收起。
        fun collapsible(title: String, body: View) {
            body.visibility = View.GONE
            val header = TextView(this).apply {
                text = "$title（点开）▸"; textSize = 14f; setPadding(0, 16, 0, 16)
                setOnClickListener {
                    val expand = body.visibility != View.VISIBLE
                    body.visibility = if (expand) View.VISIBLE else View.GONE
                    text = if (expand) "$title（点收起）▾" else "$title（点开）▸"
                }
            }
            root.addView(header); root.addView(body)
        }
        fun note(text: String) = TextView(this).apply { this.text = text; textSize = 12f }
        root.addView(TextView(this).apply { text = "yamabiko $APP_VERSION"; textSize = 24f })
        root.addView(TextView(this).apply {
            text = "软件版本 $APP_VERSION_NAME · 核心 $CORE_VERSION"; textSize = 13f })
        statusView = TextView(this).apply { text = "状态：未连接"; textSize = 16f }
        root.addView(statusView)
        rateView = TextView(this).apply { text = "↑ 上行 代理 0B/s · 直连(估) 0B/s\n↓ 下行 代理 0B/s · 直连(估) 0B/s" }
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
        // 局域网直连（v7）：全局开关（不分节点），默认开，持久化在
        // SharedPreferences "config"/lanDirect，服务 connect 时读取；
        // 连接中切换自动重启服务生效。
        lanDirect = Switch(this).apply {
            text = "局域网直连（私有网段不进隧道）"
            isChecked = prefs.getBoolean("lanDirect", true)
            setOnCheckedChangeListener { _, checked ->
                prefs().edit().putBoolean("lanDirect", checked).apply()
                val onOff = if (checked) "开" else "关"
                val st = YamabikoVpnService.status
                if (YamabikoVpnService.running || st.startsWith("连接") ||
                    st.startsWith("重启") || st.startsWith("切换")) {
                    Toast.makeText(this@MainActivity,
                        "局域网直连已$onOff，自动重启服务生效", Toast.LENGTH_SHORT).show()
                    startService(Intent(this@MainActivity, YamabikoVpnService::class.java)
                        .setAction(YamabikoVpnService.ACTION_RESTART))
                } else {
                    Toast.makeText(this@MainActivity,
                        "局域网直连已$onOff，下次连接生效", Toast.LENGTH_SHORT).show()
                }
            }
        }
        root.addView(lanDirect)
        collapsible("局域网直连说明", note(
            "开：10/8、172.16/12、192.168/16、169.254/16、组播 224/4 及 IPv6 本地链路/ULA " +
            "直连本地网络，连着 VPN 也能访问路由器与局域网设备；隧道自身网段仍走隧道。"))
        // 后台保活（v8）：国产 ROM 锁屏清理/省电杀后台会让状态栏图标消失、
        // 隧道断开。入口引导忽略电池优化 + 自启动/后台运行设置。
        keepAliveView = TextView(this).apply { textSize = 13f }
        root.addView(keepAliveView)
        root.addView(Button(this).apply {
            text = "后台保活设置（防锁屏杀后台）"
            setOnClickListener { keepAliveDialog() }
        })
        // v9：保活说明默认折叠，只留一行标题，点开才显示全文（分系统写路径）。
        val keepAliveBody = TextView(this).apply {
            text = "锁屏后图标消失/断连多是系统省电杀后台，请按你的系统设置：\n" +
                "【通用】点上方「后台保活设置」允许忽略电池优化。\n" +
                "【OPPO/ColorOS】设置 → 应用 → yamabiko → 耗电管理 → 允许后台运行；" +
                "自启动在 设置 → 应用 → 自启动管理，或手机管家 → 权限隐私 → 自启动管理，给 yamabiko 打开。\n" +
                "【小米/MIUI】① 设置 → 应用设置 → 应用管理 → yamabiko → 省电策略，选「无限制」；" +
                "② 自启动管理里给 yamabiko 打开自启动（设置 → 应用设置 → 授权管理 → 自启动管理）；" +
                "③ 多任务界面里把 yamabiko 卡片下拉锁定（出现锁图标）；" +
                "④ 设置 → 省电与电池 → 应用智能省电，把 yamabiko 关掉（设为不限制）。"
            textSize = 12f
        }
        collapsible("后台保活说明", keepAliveBody)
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
        root.addView(TextView(this).apply { text = "节点"; textSize = 16f })
        nodeListView = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(nodeListView)
        root.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(Button(this@MainActivity).apply {
                text = "新增节点"; setOnClickListener { addNode() } })
            addView(Button(this@MainActivity).apply {
                text = "删除当前节点"; setOnClickListener { deleteNode() } })
        })
        latencyBtn = Button(this).apply {
            text = "测试延迟（全部节点）"
            setOnClickListener { testLatencies() }
        }
        root.addView(latencyBtn)
        root.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(Button(this@MainActivity).apply {
                text = "导出节点(JSON)"; setOnClickListener { exportNodes() } })
            addView(Button(this@MainActivity).apply {
                text = "导入节点"; setOnClickListener { importNodesDialog() } })
        })
        root.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(Button(this@MainActivity).apply {
                text = "导出订阅(tsubasa://)"; setOnClickListener { exportSubscription() } })
            addView(Button(this@MainActivity).apply {
                text = "导出当前节点链接"; setOnClickListener { exportCurrentLink() } })
        })
        collapsible("使用说明", note(
            "节点点选切换，连接中切换会自动重启服务。\n" +
            "延迟：ICMP ping 3 次平均，ping 不通回退 TCP 连接计时（标注 TCP）；" +
            "VPN 连接中 ping 可能走隧道，建议断开 VPN 再测。\n" +
            "导出有两种：JSON（含全部字段）与 tsubasa:// 订阅文本（一行一条，与桌面端 yamabiko 互通），都含密码，勿外泄。\n" +
            "导入自动识别 JSON、tsubasa:// 单条/多行订阅、base64 包裹订阅，追加到列表，同名自动改名。\n" +
            "代理测速经隧道下载 10MB，直通测速不经代理；出口 IP 为经隧道看到的地址，直通 IP 为本地网络出口。"))
        val cur = nodes[currentNode]
        val configBody = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        nodeName = field(configBody, "节点名称", cur.name)
        server = field(configBody, "服务器地址", cur.server)
        port = field(configBody, "端口", cur.port, numeric = true)
        password = field(configBody, "密码", cur.password, secret = true)
        tunAddr = field(configBody, "隧道地址 (tun-addr)", cur.tunAddr)
        paths = field(configBody, "多路径数 (paths)", cur.paths, numeric = true)
        fec = switch(configBody, "FEC 前向纠错", cur.fec)
        obfs = switch(configBody, "obfs 混淆", cur.obfs)
        chinaDirect = switch(configBody, "国内直连分流（关=全局）", cur.chinaDirect)
        configBody.addView(Button(this).apply {
            text = "保存节点"
            setOnClickListener {
                try {
                    persistEditor(); refreshNodeList()
                    Toast.makeText(this@MainActivity, "已保存节点 ${nodes[currentNode].name}", Toast.LENGTH_SHORT).show()
                } catch (e: Exception) {
                    Toast.makeText(this@MainActivity, "保存失败：${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        })
        configBody.addView(note("改完点「保存节点」写入；未保存就切换节点会自动保存，不丢数据。"))
        // 节点配置默认折叠，标题显示当前节点名+地址摘要，点开编辑。
        configBody.visibility = View.GONE
        configHeader = TextView(this).apply {
            textSize = 14f; setPadding(0, 16, 0, 16)
            setOnClickListener {
                configExpanded = !configExpanded
                configBody.visibility = if (configExpanded) View.VISIBLE else View.GONE
                updateConfigHeader()
            }
        }
        root.addView(configHeader); root.addView(configBody)
        logView = TextView(this).apply { textSize = 11f }
        collapsible("日志", logView)
        collapsible("核心与许可证说明", TextView(this).apply {
            text = "核心：tsubasa/yamabiko v300.07，PolyForm Noncommercial 许可证，见 assets 内 LICENSE/NOTICE。\n" +
                Mobile.version()
            textSize = 11f
        })
        refreshNodeList()
        setContentView(ScrollView(this).apply { addView(root) })
        handler.post(tick)
        refreshIps()
    }

    private val tick = object : Runnable {
        override fun run() {
            val running = YamabikoVpnService.running
            statusView.text = "状态：${YamabikoVpnService.status}"
            keepAliveView.text = if (isIgnoringBatteryOptimizations())
                "后台保活：已忽略电池优化 ✓（仍建议开自启动/允许后台运行）"
            else "后台保活：未忽略电池优化，锁屏可能被杀后台 ✗ 点下方按钮设置"
            connectBtn.text = if (running) "停止" else "启动"
            val now = System.currentTimeMillis()
            val up = YamabikoVpnService.upBytes.get()
            val down = YamabikoVpnService.downBytes.get()
            if (lastTickMs > 0 && now > lastTickMs) {
                val dt = (now - lastTickMs) / 1000.0
                val upRate = ((up - lastUp).coerceAtLeast(0) / dt).toLong()
                val downRate = ((down - lastDown).coerceAtLeast(0) / dt).toLong()
                // 直连流量估算：系统总流量(TrafficStats)里代理包被数两次
                // (tun 网卡 + 底层网络)，故直连 ≈ 总增量 - 2×隧道增量，下限 0。
                val totTx = TrafficStats.getTotalTxBytes()
                val totRx = TrafficStats.getTotalRxBytes()
                var dUpRate = 0L; var dDownRate = 0L
                if (lastTotalTx >= 0 && totTx >= lastTotalTx && totRx >= lastTotalRx) {
                    val dUp = maxOf(0L, (totTx - lastTotalTx) - 2 * (up - lastUp).coerceAtLeast(0))
                    val dDown = maxOf(0L, (totRx - lastTotalRx) - 2 * (down - lastDown).coerceAtLeast(0))
                    directUpCum += dUp; directDownCum += dDown
                    dUpRate = (dUp / dt).toLong(); dDownRate = (dDown / dt).toLong()
                }
                if (totTx >= 0) { lastTotalTx = totTx; lastTotalRx = totRx }
                rateView.text = "↑ 上行 代理 ${fmtBytes(upRate)}/s (累计 ${fmtBytes(up)}) · 直连(估) ${fmtBytes(dUpRate)}/s (累计 ${fmtBytes(directUpCum)})\n" +
                    "↓ 下行 代理 ${fmtBytes(downRate)}/s (累计 ${fmtBytes(down)}) · 直连(估) ${fmtBytes(dDownRate)}/s (累计 ${fmtBytes(directDownCum)})"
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
        return try { directNetworkInner() } catch (_: Exception) { null }
    }

    private fun directNetworkInner(): Network? {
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

    private fun isIgnoringBatteryOptimizations(): Boolean = try {
        val pm = getSystemService(PowerManager::class.java)
        pm != null && pm.isIgnoringBatteryOptimizations(packageName)
    } catch (_: Exception) { false }

    /** 后台保活设置（v8）：忽略电池优化（标准入口）/ 应用详情（耗电管理、
     *  自启动等 ROM 设置都在里面）/ ColorOS 自启动管理（尽力直达，失败回退）。 */
    private fun keepAliveDialog() {
        val items = arrayOf(
            if (isIgnoringBatteryOptimizations()) "忽略电池优化（已允许 ✓）"
            else "请求忽略电池优化（推荐）",
            "打开应用详情设置（耗电管理/省电策略）",
            "打开自启动管理（OPPO/小米，尽力直达）")
        AlertDialog.Builder(this)
            .setTitle("后台保活设置")
            .setMessage("锁屏后状态栏图标消失、隧道断开，通常是系统省电杀后台。详细路径见界面「后台保活说明」。\n" +
                "OPPO/ColorOS：耗电管理选「允许后台运行」+ 开自启动。\n" +
                "小米/MIUI：省电策略选「无限制」+ 开自启动 + 多任务下拉锁定 + 应用智能省电里关掉 yamabiko。")
            .setItems(items) { _, which ->
                when (which) {
                    0 -> requestIgnoreBatteryOptimizations()
                    1 -> openAppDetails()
                    2 -> openAutoStartSettings()
                }
            }
            .setNegativeButton("关闭", null)
            .show()
    }

    private fun requestIgnoreBatteryOptimizations() {
        if (isIgnoringBatteryOptimizations()) {
            Toast.makeText(this, "已忽略电池优化", Toast.LENGTH_SHORT).show(); return
        }
        try {
            startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
                .setData(Uri.parse("package:$packageName")))
        } catch (_: Exception) {
            try {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            } catch (_: Exception) { openAppDetails() }
        }
    }

    private fun openAppDetails() {
        try {
            startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                .setData(Uri.parse("package:$packageName")))
        } catch (e: Exception) {
            Toast.makeText(this, "打开设置失败：${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun openAutoStartSettings() {
        // 各 ROM 自启动管理入口位置不同，逐个尝试，失败回退应用详情。
        val candidates = listOf(
            // 小米 MIUI 自启动管理
            "com.miui.securitycenter" to "com.miui.permcenter.autostart.AutoStartManagementActivity",
            // OPPO ColorOS 自启动管理
            "com.coloros.safecenter" to "com.coloros.safecenter.permission.startup.StartupAppListActivity",
            "com.coloros.safecenter" to "com.coloros.safecenter.startupapp.StartupAppListActivity",
            "com.oppo.safe" to "com.oppo.safe.permission.startup.StartupAppListActivity")
        for ((pkg, cls) in candidates) {
            try {
                startActivity(Intent().setClassName(pkg, cls)); return
            } catch (_: Exception) { /* 试下一个 */ }
        }
        Toast.makeText(this, "未找到自启动管理入口，已打开应用详情，请在里面找耗电管理/自启动",
            Toast.LENGTH_LONG).show()
        openAppDetails()
    }

    private fun prefs() = getSharedPreferences("config", MODE_PRIVATE)

    /** 把编辑区写回当前节点并持久化。 */
    private fun persistEditor() {
        val n = nodes[currentNode]
        n.name = nodeName.text.toString().trim().ifEmpty { "节点" }
        n.server = server.text.toString().trim()
        n.port = port.text.toString().trim()
        n.password = password.text.toString()
        n.tunAddr = tunAddr.text.toString().trim()
        n.paths = paths.text.toString().trim()
        n.fec = fec.isChecked; n.obfs = obfs.isChecked; n.chinaDirect = chinaDirect.isChecked
        saveNodes(prefs(), nodes, currentNode)
    }

    private fun loadEditor() {
        val n = nodes[currentNode]
        nodeName.setText(n.name); server.setText(n.server); port.setText(n.port)
        password.setText(n.password); tunAddr.setText(n.tunAddr); paths.setText(n.paths)
        fec.isChecked = n.fec; obfs.isChecked = n.obfs; chinaDirect.isChecked = n.chinaDirect
    }

    private fun latencyLabel(n: Node): Pair<String, Int> = when {
        testingLatencyNode === n -> "测试中…" to Color.GRAY
        n.latencyMs == -2L -> "超时" to Color.rgb(198, 40, 40)
        n.latencyMs < 0 -> "未测" to Color.GRAY
        else -> {
            val c = when {
                n.latencyMs < 100 -> Color.rgb(46, 125, 50)
                n.latencyMs <= 250 -> Color.rgb(230, 150, 0)
                else -> Color.rgb(198, 40, 40)
            }
            "${n.latencyMs}ms ${n.latencyKind}" to c
        }
    }

    private fun updateConfigHeader() {
        val h = configHeader ?: return
        if (nodes.isEmpty() || currentNode !in nodes.indices) return
        val n = nodes[currentNode]
        h.text = "节点配置：${n.name} ${n.server}:${n.port}" +
            if (configExpanded) "（点收起）▾" else "（点开编辑）▸"
    }

    private fun refreshNodeList() {
        updateConfigHeader()
        nodeListView.removeAllViews()
        for ((i, n) in nodes.withIndex()) {
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            row.addView(Button(this).apply {
                text = (if (i == currentNode) "● " else "○ ") + "${n.name}  ${n.server}:${n.port}"
                layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)
                setOnClickListener { selectNode(i, restartIfRunning = true) }
            })
            val (label, color) = latencyLabel(n)
            row.addView(TextView(this).apply {
                text = label; textSize = 14f; setTextColor(color)
                setPadding(16, 24, 8, 0)
            })
            nodeListView.addView(row)
        }
    }

    @Volatile private var testingLatency = false
    @Volatile private var testingLatencyNode: Node? = null

    /** 一键测全部节点延迟：ICMP ping 优先，失败回退绑底层网络的 TCP 连接计时。
     *  v6 修崩溃：整个后台线程与每节点都加异常保护（此前任一未捕获异常
     *  如并发改节点列表的 ConcurrentModificationException、ping 输出并发读
     *  StringBuilder、directNetwork 抛错，都会直接杀掉 App 界面消失）；
     *  测试期间禁用按钮防重复点；保存时用快照副本避免与 UI 并发改列表。 */
    private fun testLatencies() {
        if (testingLatency) return
        try { persistEditor() } catch (_: Exception) {}
        testingLatency = true
        latencyBtn.isEnabled = false
        latencyBtn.text = "测试延迟中…"
        if (YamabikoVpnService.running) {
            Toast.makeText(this, "VPN 连接中：ping 可能走隧道，延迟仅供参考，建议断开再测",
                Toast.LENGTH_LONG).show()
        }
        val snapshot = try { nodes.toList() } catch (_: Exception) { emptyList() }
        thread(name = "yamabiko-latency") {
            try {
                for (n in snapshot) {
                    try {
                        testingLatencyNode = n
                        handler.post { try { refreshNodeList() } catch (_: Exception) {} }
                        val (ms, kind) = try { measureLatency(n.server) }
                            catch (_: Exception) { -2L to "超时" }
                        n.latencyMs = ms; n.latencyKind = kind
                        try { saveNodes(prefs(), snapshot, currentNode.coerceIn(0, maxOf(0, snapshot.size - 1))) }
                        catch (_: Exception) {}
                    } catch (_: Exception) {
                        try { n.latencyMs = -2; n.latencyKind = "超时" } catch (_: Exception) {}
                    }
                    handler.post { try { refreshNodeList() } catch (_: Exception) {} }
                }
            } catch (_: Exception) {
                // 绝不让延迟测试杀掉界面
            } finally {
                testingLatencyNode = null
                testingLatency = false
                handler.post {
                    try {
                        refreshNodeList()
                        latencyBtn.isEnabled = true
                        latencyBtn.text = "测试延迟（全部节点）"
                        Toast.makeText(this, "延迟测试完成", Toast.LENGTH_SHORT).show()
                    } catch (_: Exception) {}
                }
            }
        }
    }

    /** 返回 (毫秒, ICMP/TCP)；都失败返回 (-2, 超时)。 */
    private fun measureLatency(serverRaw: String): Pair<Long, String> {
        val host = serverRaw.trim().removePrefix("[").removeSuffix("]")
        if (host.isEmpty()) return -2L to "超时"
        pingLatency(host)?.let { return it to "ICMP" }
        tcpLatency(host)?.let { return it to "TCP" }
        return -2L to "超时"
    }

    /** /system/bin/ping(6) 发 3 包，解析 time= 取平均；无应答返回 null。 */
    private fun pingLatency(host: String): Long? {
        val isV6 = host.contains(':')
        val bin = if (isV6) "/system/bin/ping6" else "/system/bin/ping"
        return try {
            val proc = ProcessBuilder(bin, "-c", "3", "-W", "2", "-i", "0.3", host)
                .redirectErrorStream(true).start()
            val out = StringBuffer()
            val reader = thread(name = "yamabiko-ping-io") {
                try { proc.inputStream.bufferedReader().forEachLine { out.append(it).append('\n') } }
                catch (_: Exception) {}
            }
            if (!proc.waitFor(10, java.util.concurrent.TimeUnit.SECONDS)) proc.destroyForcibly()
            reader.join(3000)
            val times = Regex("time[=<]([0-9.]+)\\s*ms").findAll(out)
                .mapNotNull { it.groupValues[1].toDoubleOrNull() }.toList()
            if (times.isEmpty()) null else times.average().toLong().coerceAtLeast(1)
        } catch (_: Exception) { null }
    }

    /** TCP 连接计时回退：绑底层非 VPN 网络，连 22222/443，成功端口测 3 次取平均。 */
    private fun tcpLatency(host: String): Long? {
        return try { tcpLatencyInner(host) } catch (_: Exception) { null }
    }

    private fun tcpLatencyInner(host: String): Long? {
        val net = directNetwork()
        val addr = try {
            if (net != null) net.getAllByName(host).firstOrNull() else java.net.InetAddress.getByName(host)
        } catch (_: Exception) { null } ?: return null
        for (port in intArrayOf(22222, 443)) {
            val samples = mutableListOf<Long>()
            repeat(3) {
                try {
                    val sock: Socket = net?.socketFactory?.createSocket() ?: Socket()
                    val t0 = System.nanoTime()
                    sock.connect(InetSocketAddress(addr, port), 3000)
                    samples.add(((System.nanoTime() - t0) / 1_000_000).coerceAtLeast(1))
                    sock.close()
                } catch (_: Exception) { /* 该次失败 */ }
            }
            if (samples.isNotEmpty()) return samples.average().toLong().coerceAtLeast(1)
        }
        return null
    }


    /** 导出全部节点为 JSON：复制剪贴板 + 分享。含密码，提醒勿外泄。 */
    private fun exportNodes() {
        try {
            persistEditor()
            val arr = org.json.JSONArray()
            for (n in nodes) arr.put(n.toJson())
            val root = org.json.JSONObject()
                .put("app", "yamabiko").put("version", 1).put("nodes", arr)
            val text = root.toString(2)
            val input = EditText(this).apply {
                setText(text); setSelectAllOnFocus(true)
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
                minLines = 6; maxLines = 14
            }
            AlertDialog.Builder(this)
                .setTitle("导出节点（${nodes.size} 个）")
                .setMessage("导出内容含节点密码，请勿外泄。")
                .setView(input)
                .setPositiveButton("复制到剪贴板") { _, _ ->
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    cm.setPrimaryClip(ClipData.newPlainText("yamabiko-nodes", text))
                    Toast.makeText(this, "已复制 ${nodes.size} 个节点", Toast.LENGTH_SHORT).show()
                }
                .setNeutralButton("分享") { _, _ ->
                    val intent = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_SUBJECT, "yamabiko 节点导出")
                        putExtra(Intent.EXTRA_TEXT, text)
                    }
                    startActivity(Intent.createChooser(intent, "分享节点"))
                }
                .setNegativeButton("关闭", null)
                .show()
        } catch (e: Exception) {
            Toast.makeText(this, "导出失败：${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    /** 导入节点：自动识别 JSON / tsubasa:// 订阅，追加到列表，同名自动改名。 */
    private fun importNodesDialog() {
        val input = EditText(this).apply {
            hint = "粘贴 JSON / tsubasa:// 链接 / 订阅文本"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 6; maxLines = 14
        }
        AlertDialog.Builder(this)
            .setTitle("导入节点")
            .setMessage("支持 JSON、tsubasa:// 单条或多行订阅、base64 包裹订阅；追加到节点列表，同名自动改名。")
            .setView(input)
            .setPositiveButton("导入") { _, _ -> doImport(input.text.toString()) }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun doImport(raw: String) {
        try {
            val text = raw.trim()
            if (text.isEmpty()) { Toast.makeText(this, "导入失败：内容为空", Toast.LENGTH_LONG).show(); return }
            if (!text.startsWith("[") && !text.startsWith("{")) { doImportSubscription(text); return }
            val arr: org.json.JSONArray = when {
                text.startsWith("[") -> org.json.JSONArray(text)
                else -> {
                    val o = org.json.JSONObject(text)
                    o.optJSONArray("nodes") ?: throw IllegalArgumentException("JSON 里没有 nodes 数组")
                }
            }
            if (arr.length() == 0) { Toast.makeText(this, "导入失败：没有节点", Toast.LENGTH_LONG).show(); return }
            persistEditor()
            var added = 0; var skipped = 0
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i)
                if (o == null) { skipped++; continue }
                val n = Node.fromJson(o)
                if (n.server.isBlank()) { skipped++; continue }
                var name = n.name.ifBlank { "导入节点" }
                if (nodes.any { it.name == name }) {
                    var k = 2
                    while (nodes.any { it.name == "$name-$k" }) k++
                    name = "$name-$k"
                }
                n.name = name
                n.latencyMs = -1; n.latencyKind = ""
                nodes.add(n); added++
            }
            if (added == 0) {
                Toast.makeText(this, "导入失败：$skipped 条无效（缺服务器地址）", Toast.LENGTH_LONG).show(); return
            }
            saveNodes(prefs(), nodes, currentNode)
            refreshNodeList()
            Toast.makeText(this, "已导入 $added 个节点" + if (skipped > 0) "，跳过 $skipped 条无效" else "",
                Toast.LENGTH_LONG).show()
        } catch (e: Exception) {
            Toast.makeText(this, "导入失败：${e.message}", Toast.LENGTH_LONG).show()
        }
    }


    /** 导出全部节点为 tsubasa:// 订阅文本（一行一条，与桌面端互通）。含密码。 */
    private fun exportSubscription() {
        try {
            persistEditor()
            val text = nodes.joinToString("\n") { ShareLink.encode(it.toShare()) }
            showExportDialog("导出订阅（${nodes.size} 个节点）", text, "yamabiko-subscription")
        } catch (e: Exception) {
            Toast.makeText(this, "导出失败：${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    /** 导出当前节点为一条 tsubasa:// 链接。含密码。 */
    private fun exportCurrentLink() {
        try {
            persistEditor()
            val text = ShareLink.encode(nodes[currentNode].toShare())
            showExportDialog("当前节点链接（${nodes[currentNode].name}）", text, "yamabiko-node-link")
        } catch (e: Exception) {
            Toast.makeText(this, "导出失败：${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun showExportDialog(title: String, text: String, clipLabel: String) {
        val input = EditText(this).apply {
            setText(text); setSelectAllOnFocus(true)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 4; maxLines = 14
        }
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage("内容含节点密码，请勿外泄。")
            .setView(input)
            .setPositiveButton("复制到剪贴板") { _, _ ->
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText(clipLabel, text))
                Toast.makeText(this, "已复制到剪贴板", Toast.LENGTH_SHORT).show()
            }
            .setNeutralButton("分享") { _, _ ->
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, title)
                    putExtra(Intent.EXTRA_TEXT, text)
                }
                startActivity(Intent.createChooser(intent, "分享节点"))
            }
            .setNegativeButton("关闭", null)
            .show()
    }

    /** 导入 tsubasa:// 订阅文本：逐行解析，追加、同名改名，报成功/失败数。 */
    private fun doImportSubscription(text: String) {
        val (parsed, failed) = ShareLink.parseSubscription(text)
        if (parsed.isEmpty()) {
            Toast.makeText(this, "导入失败：没有可识别的 tsubasa:// 节点（失败 $failed 行）",
                Toast.LENGTH_LONG).show(); return
        }
        persistEditor()
        for (sn in parsed) {
            val n = sn.toNode()
            var name = n.name.ifBlank { "导入节点" }
            if (nodes.any { it.name == name }) {
                var k = 2
                while (nodes.any { it.name == "$name-$k" }) k++
                name = "$name-$k"
            }
            n.name = name
            nodes.add(n)
        }
        saveNodes(prefs(), nodes, currentNode)
        refreshNodeList()
        Toast.makeText(this, "已导入 ${parsed.size} 个节点" +
            if (failed > 0) "，失败 $failed 行已跳过" else "", Toast.LENGTH_LONG).show()
    }

    private fun selectNode(i: Int, restartIfRunning: Boolean) {
        if (i == currentNode) { persistEditor(); refreshNodeList(); return }
        persistEditor()
        currentNode = i
        loadEditor()
        saveNodes(prefs(), nodes, currentNode)
        refreshNodeList()
        val msg = "已切换到节点 ${nodes[i].name}"
        if (restartIfRunning && YamabikoVpnService.running) {
            logBuf.append(msg).append("，自动重启服务\n"); logView.text = logBuf.toString()
            Toast.makeText(this, "$msg，自动重启服务", Toast.LENGTH_SHORT).show()
            startVpn()
        } else {
            Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
        }
    }

    private fun addNode() {
        persistEditor()
        val copy = nodes[currentNode].copy(name = "新节点${nodes.size + 1}")
        nodes.add(copy)
        currentNode = nodes.size - 1
        loadEditor()
        saveNodes(prefs(), nodes, currentNode)
        refreshNodeList()
        Toast.makeText(this, "已新增 ${copy.name}，改好地址密码后启动", Toast.LENGTH_SHORT).show()
    }

    private fun deleteNode() {
        if (nodes.size <= 1) {
            Toast.makeText(this, "至少保留一个节点", Toast.LENGTH_SHORT).show(); return
        }
        val removed = nodes.removeAt(currentNode)
        currentNode = currentNode.coerceAtMost(nodes.size - 1)
        loadEditor()
        saveNodes(prefs(), nodes, currentNode)
        refreshNodeList()
        if (YamabikoVpnService.running) {
            Toast.makeText(this, "已删除 ${removed.name}，用 ${nodes[currentNode].name} 重启服务", Toast.LENGTH_SHORT).show()
            startVpn()
        } else {
            Toast.makeText(this, "已删除 ${removed.name}", Toast.LENGTH_SHORT).show()
        }
    }

    private fun esc(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"")

    private fun buildConfig(): String {
        val sb = StringBuilder()
        sb.append("password = \"").append(esc(password.text.toString())).append("\"\n")
        sb.append("exits = [\"exit=").append(server.text.toString().trim())
            .append(':').append(port.text.toString().trim()).append("\"]\n")
        sb.append("tun-addr = \"").append(esc(tunAddr.text.toString().trim())).append("\"\n")
        sb.append("keepalive = \"10s\"\n")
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
        persistEditor(); refreshNodeList()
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
            .putExtra("server", nodes[currentNode].name + " " + server.text.toString().trim() + ":" + port.text.toString().trim())
        startForegroundService(intent)
    }

    private fun stopVpn() {
        startService(Intent(this, YamabikoVpnService::class.java)
            .setAction(YamabikoVpnService.ACTION_STOP))
    }
}
