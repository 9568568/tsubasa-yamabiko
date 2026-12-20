package com.hass.yamabiko

import android.app.Activity
import android.content.Intent
import android.net.VpnService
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
    private lateinit var logView: TextView
    private val handler = Handler(Looper.getMainLooper())
    private val logBuf = StringBuilder()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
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
        server = field("服务器地址", prefs.getString("server", "203.0.113.1")!!)
        port = field("端口", prefs.getString("port", "15300")!!, numeric = true)
        password = field("密码", prefs.getString("password", "")!!, secret = true)
        tunAddr = field("隧道地址 (tun-addr)", prefs.getString("tunAddr", "10.9.0.2/24")!!)
        paths = field("多路径数 (paths)", prefs.getString("paths", "4")!!, numeric = true)
        fec = switch("FEC 前向纠错", prefs.getBoolean("fec", true))
        obfs = switch("obfs 混淆", prefs.getBoolean("obfs", true))
        chinaDirect = switch("国内直连分流（关=全局）", prefs.getBoolean("chinaDirect", true))
        statusView = TextView(this).apply { text = "状态：未连接" }
        root.addView(statusView)
        root.addView(Button(this).apply {
            text = "连接"
            setOnClickListener { saveAndConnect() }
        })
        root.addView(Button(this).apply {
            text = "断开"
            setOnClickListener {
                startService(Intent(this@MainActivity, YamabikoVpnService::class.java)
                    .setAction(YamabikoVpnService.ACTION_STOP))
            }
        })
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
    }

    private val tick = object : Runnable {
        override fun run() {
            statusView.text = "状态：${YamabikoVpnService.status}"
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
        startForegroundService(intent)
    }
}
