package com.hass.yamabiko

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.app.UiModeManager
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.TrafficStats
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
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
import android.widget.FrameLayout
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
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.URL
import java.net.URLDecoder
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
    private lateinit var streams: Switch
    private lateinit var look: Switch
    private lateinit var lookName: EditText
    private lateinit var also: EditText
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
// v14 四标签 UI 新增视图（全部在 onCreate 一次建好，切页只改可见性）
    private lateinit var statusPill: TextView
    private lateinit var dashNodeName: TextView
    private lateinit var dashNodeServer: TextView
    private lateinit var dashChips: LinearLayout
    private lateinit var durationView: TextView
    private lateinit var dashNodeLabel: TextView
    private lateinit var upRateView: TextView
    private lateinit var downRateView: TextView
    private lateinit var upCumView: TextView
    private lateinit var downCumView: TextView
    private lateinit var ipView2: TextView
    private lateinit var trafficCumView: TextView
    private lateinit var nodeCountView: TextView
    private lateinit var updateStatusView: TextView
    private lateinit var autoUpdateSwitch: Switch
    private lateinit var autoSelectSwitch: Switch
    private lateinit var failoverSwitch: Switch
    private lateinit var diagPanelView: TextView
    private var pendingExportText: String = ""
    @Volatile private var autoSelecting = false
// ===== TV 版适配（tv-v1）：同一份代码，运行时检测电视 =====
private var tvMode: Boolean? = null
private fun isTv(): Boolean {
    tvMode?.let { return it }
    val v = try {
        val ui = getSystemService(Context.UI_MODE_SERVICE) as? UiModeManager
        ui?.currentModeType == android.content.res.Configuration.UI_MODE_TYPE_TELEVISION ||
            packageManager.hasSystemFeature("android.software.leanback")
    } catch (_: Exception) { false }
    tvMode = v; return v
}
/** TV 远距离可读：整体放大字号。手机不走这里。 */
override fun attachBaseContext(newBase: Context) {
    val tv = try {
        val ui = newBase.getSystemService(Context.UI_MODE_SERVICE) as? UiModeManager
        ui?.currentModeType == android.content.res.Configuration.UI_MODE_TYPE_TELEVISION ||
            newBase.packageManager.hasSystemFeature("android.software.leanback")
    } catch (_: Exception) { false }
    if (!tv) { super.attachBaseContext(newBase); return }
    val cfg = android.content.res.Configuration(newBase.resources.configuration)
    cfg.fontScale = (cfg.fontScale * 1.35f).coerceAtMost(1.8f)
    super.attachBaseContext(newBase.createConfigurationContext(cfg))
}
/** TV 遥控器焦点：所有可点击控件可聚焦，聚焦时放大+描边前景，高亮明显。 */
private fun applyTvFocus(root: View) {
    if (!isTv()) return
    fun walk(v: View) {
        if (v.isClickable || v is Button || v is Switch || v is EditText) {
            v.isFocusable = true
            v.isFocusableInTouchMode = false
            if (v.onFocusChangeListener == null) {
                val prev: View.OnFocusChangeListener? = null
                v.onFocusChangeListener = View.OnFocusChangeListener { view, has ->
                    prev?.onFocusChange(view, has)
                    view.animate().scaleX(if (has) 1.04f else 1f)
                        .scaleY(if (has) 1.04f else 1f).setDuration(120).start()
                    view.elevation = if (has) dp(10).toFloat() else dp(2).toFloat()
                    view.foreground = if (has) rounded(0, 24, cTeal, 3) else null
                }
            }
        }
        if (v is android.view.ViewGroup) for (i in 0 until v.childCount) walk(v.getChildAt(i))
    }
    walk(root)
}
private val pages = mutableListOf<View>()
private val tabViews = mutableListOf<LinearLayout>()
private var searchQuery = ""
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

   // ===== v14 UI 设计系统（借鉴 jidori0527/yamabiko-android 的界面组织，
// 原生 Kotlin 自行实现）：浅灰紫底、白大圆角卡、青绿主色、悬浮底栏 =====
// v15 暗色主题：颜色按 dark 动态取，onCreate 建 UI 前定好；
// 切换主题持久化后 recreate() 重建界面。
private var dark = false
private val cBg get() = if (dark) Color.rgb(18, 18, 24) else Color.rgb(241, 240, 246)
private val cCard get() = if (dark) Color.rgb(32, 32, 42) else Color.WHITE
private val cTeal get() = if (dark) Color.rgb(38, 198, 178) else Color.rgb(0, 137, 123)
private val cTealDark get() = if (dark) Color.rgb(128, 222, 208) else Color.rgb(0, 105, 92)
private val cTealLight get() = if (dark) Color.rgb(20, 58, 54) else Color.rgb(217, 240, 235)
private val cInk get() = if (dark) Color.rgb(238, 238, 242) else Color.rgb(26, 28, 30)
private val cMuted get() = if (dark) Color.rgb(168, 170, 180) else Color.rgb(107, 111, 118)
private val cChip get() = if (dark) Color.rgb(46, 46, 60) else Color.rgb(236, 234, 242)
private val cRed get() = if (dark) Color.rgb(239, 120, 120) else Color.rgb(198, 40, 40)
private fun dialogTheme(): Int =
    if (dark) android.R.style.Theme_Material_Dialog_Alert
    else android.R.style.Theme_Material_Light_Dialog_Alert

private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

private fun rounded(color: Int, radiusDp: Int, strokeColor: Int = 0, strokeDp: Int = 0) =
GradientDrawable().apply {
shape = GradientDrawable.RECTANGLE
setColor(color); cornerRadius = dp(radiusDp).toFloat()
if (strokeDp > 0) setStroke(dp(strokeDp), strokeColor)
}

private fun card(): LinearLayout = LinearLayout(this).apply {
orientation = LinearLayout.VERTICAL
background = rounded(cCard, 28)
elevation = dp(3).toFloat()
setPadding(dp(20), dp(20), dp(20), dp(20))
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
bottomMargin = dp(16)
}
}

private fun chip(text: String): TextView = TextView(this).apply {
this.text = text; textSize = 12f; setTextColor(cInk)
background = rounded(cChip, 20)
setPadding(dp(12), dp(5), dp(12), dp(5))
layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply {
rightMargin = dp(8); bottomMargin = dp(4)
}
}

/** v33 节点模式徽标：plain 灰、obfs 橙、look 红底白字醒目（带域名）。 */
private fun modeBadge(n: Node): TextView = TextView(this).apply {
text = NodeModeLogic.badgeText(n.look, n.obfs, n.lookName)
textSize = 12f
typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
when (NodeModeLogic.modeOf(n.look, n.obfs)) {
NodeMode.LOOK -> { setTextColor(Color.WHITE); background = rounded(cRed, 20) }
NodeMode.OBFS -> { setTextColor(Color.rgb(230, 126, 0)); background = rounded(cChip, 20) }
NodeMode.PLAIN -> { setTextColor(cTealDark); background = rounded(cTealLight, 20) }
}
setPadding(dp(12), dp(5), dp(12), dp(5))
layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply {
rightMargin = dp(8); bottomMargin = dp(4); topMargin = dp(4)
}
}

private fun pillButton(text: String, filled: Boolean = true, onClick: () -> Unit): Button =
Button(this).apply {
this.text = text; textSize = 15f; isAllCaps = false
stateListAnimator = null; elevation = 0f
background = if (filled) rounded(cTeal, 24)
else rounded(cCard, 24, cTeal, 1)
setTextColor(if (filled) Color.WHITE else cTealDark)
minHeight = dp(50)
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
bottomMargin = dp(10)
}
setOnClickListener { onClick()}
}

private fun halfButton(text: String, filled: Boolean, onClick: () -> Unit): Button =
pillButton(text, filled, onClick).apply {
layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply {
rightMargin = dp(6); leftMargin = dp(6); bottomMargin = dp(10)
}
}

private fun pageTitle(text: String): TextView = TextView(this).apply {
this.text = text; textSize = 30f; setTextColor(cInk)
typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply {
bottomMargin = dp(18)
}
}

private fun cardTitle(text: String): TextView = TextView(this).apply {
this.text = text; textSize = 17f; setTextColor(cInk)
typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply {
bottomMargin = dp(12)
}
}

private fun mutedText(text: String, size: Float = 13f): TextView = TextView(this).apply {
this.text = text; textSize = size; setTextColor(cMuted)
}

private fun collapsible(parent: LinearLayout, title: String, body: View) {
body.visibility = View.GONE
val header = TextView(this).apply {
text = "$title（点开）▸"; textSize = 14f; setTextColor(cTealDark)
isClickable = true; if (isTv()) isFocusable = true
setPadding(0, dp(10), 0, dp(10))
setOnClickListener {
val expand = body.visibility!= View.VISIBLE
body.visibility = if (expand) View.VISIBLE else View.GONE
text = if (expand) "$title（点收起）▾" else "$title（点开）▸"
}
}
parent.addView(header); parent.addView(body)
}

private fun switchPage(index: Int) {
for ((i, pg) in pages.withIndex())
pg.visibility = if (i == index) View.VISIBLE else View.GONE
for ((i, tab) in tabViews.withIndex()) {
val selected = i == index
tab.background = if (selected) rounded(cTealLight, 24) else null
(tab.getChildAt(0) as TextView).setTextColor(if (selected) cTealDark else cMuted)
(tab.getChildAt(1) as TextView).setTextColor(if (selected) cInk else cMuted)
}
}

override fun onCreate(savedInstanceState: Bundle?) {
super.onCreate(savedInstanceState)
// v26：手动选节点的「本次会话不自动切换」只管本次打开 App，
// 重新打开恢复自动（开关本身持久化不变）。
getSharedPreferences("config", MODE_PRIVATE).edit()
.remove("autoSelectSessionOff").apply()
// 主题：light / dark / system（默认跟随系统），建 UI 前定好
val themeMode0 = getSharedPreferences("config", MODE_PRIVATE)
.getString("themeMode", "system") ?: "system"
dark = when (themeMode0) {
"dark" -> true
"light" -> false
else -> (resources.configuration.uiMode and
android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
android.content.res.Configuration.UI_MODE_NIGHT_YES
}
// TV 上通知权限弹窗在部分 ROM 无遥控器焦点、会卡住没反应，TV 版跳过（前台服务通知仍可显示）
if (!isTv() && Build.VERSION.SDK_INT >= 33 &&
checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!= PackageManager.PERMISSION_GRANTED) {
requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
}
window.statusBarColor = cBg
window.decorView.systemUiVisibility = if (dark) 0 else View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
val prefs = getSharedPreferences("config", MODE_PRIVATE)
val (loadedNodes, loadedCurrent) = loadNodes(prefs)
nodes = loadedNodes; currentNode = loadedCurrent

fun field(parent: LinearLayout, label: String, value: String,
numeric: Boolean = false, secret: Boolean = false): EditText {
parent.addView(mutedText(label).apply { setPadding(0, dp(8), 0, dp(4))})
val e = EditText(this).apply {
setText(value); textSize = 15f; setTextColor(cInk)
background = rounded(cBg, 14)
setPadding(dp(14), dp(10), dp(14), dp(10))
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
fun switchRow(parent: LinearLayout, label: String, value: Boolean): Switch {
val s = Switch(this).apply {
text = label; isChecked = value; textSize = 15f; setTextColor(cInk)
setPadding(0, dp(8), 0, dp(8))
}
parent.addView(s)
return s
}
fun note(text: String) = mutedText(text, 12f).apply { setLineSpacing(0f, 1.25f)}
fun page(): LinearLayout {
val body = LinearLayout(this).apply {
orientation = LinearLayout.VERTICAL
setPadding(dp(20), dp(28), dp(20), dp(20))
}
val scroll = ScrollView(this).apply {
isFillViewport = true
layoutParams = FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT)
addView(body, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
}
pages.add(scroll)
return body
}

// ---------- 仪表盘 ----------
val dash = page()
dash.addView(pageTitle("仪表盘"))
val statusCard = card()
val statusRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL}
statusRow.addView(mutedText("状态", 14f).apply {
layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply {
rightMargin = dp(10)}
})
statusPill = TextView(this).apply {
text = "未运行"; textSize = 13f; setTextColor(cMuted)
background = rounded(cChip, 20)
setPadding(dp(12), dp(4), dp(12), dp(4))
}
statusRow.addView(statusPill)
statusView = TextView(this).apply { text = "状态：未连接"; textSize = 13f; setTextColor(cMuted)}
statusRow.addView(statusView.apply {
layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { leftMargin = dp(10)}
})
statusCard.addView(statusRow)
val midRow = LinearLayout(this).apply {
orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
topMargin = dp(16); bottomMargin = dp(16)}
}
val midLeft = LinearLayout(this).apply {
orientation = LinearLayout.VERTICAL
layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)
}
dashNodeName = TextView(this).apply {
textSize = 20f; setTextColor(cInk)
typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
}
dashNodeServer = mutedText("", 13f)
dashChips = LinearLayout(this).apply {
orientation = LinearLayout.HORIZONTAL
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
topMargin = dp(10)}
}
midLeft.addView(dashNodeName); midLeft.addView(dashNodeServer); midLeft.addView(dashChips)
midLeft.addView(mutedText("点此切换节点 ▾", 12f).apply {
setTextColor(cTealDark); setPadding(0, dp(6), 0, 0)})
midLeft.isClickable = true
midLeft.setOnClickListener { showNodePicker()}
// v26：仪表盘当前节点长按编辑（电视遥控长按 OK 同样）；单击不变
midLeft.setOnLongClickListener {
if (currentNode in nodes.indices) editNodeDialog(currentNode)
true
}
midRow.addView(midLeft)
connectBtn = Button(this).apply {
text = "▶"; textSize = 26f; setTextColor(Color.WHITE); isAllCaps = false
stateListAnimator = null; elevation = dp(6).toFloat()
background = GradientDrawable().apply {
shape = GradientDrawable.OVAL; setColor(cTeal)}
layoutParams = LinearLayout.LayoutParams(dp(76), dp(76))
setOnClickListener {
if (YamabikoVpnService.running || YamabikoVpnService.status.startsWith("连接")) stopVpn()
else saveAndConnect()
}
}
midRow.addView(connectBtn)
statusCard.addView(midRow)
val bottomRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL}
val durCol = LinearLayout(this).apply {
orientation = LinearLayout.VERTICAL
layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)
}
durCol.addView(mutedText("运行时长"))
durationView = TextView(this).apply {
text = "—"; textSize = 16f; setTextColor(cInk)
typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
}
durCol.addView(durationView)
val nodeCol = LinearLayout(this).apply {
orientation = LinearLayout.VERTICAL
layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)
}
nodeCol.addView(mutedText("节点（长按编辑）"))
dashNodeLabel = TextView(this).apply {
text = "—"; textSize = 16f; setTextColor(cInk)
typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
}
nodeCol.addView(dashNodeLabel)
nodeCol.isClickable = true
nodeCol.setOnClickListener { showNodePicker()}
nodeCol.setOnLongClickListener {
if (currentNode in nodes.indices) editNodeDialog(currentNode)
true
}
bottomRow.addView(durCol); bottomRow.addView(nodeCol)
statusCard.addView(bottomRow)
dash.addView(statusCard)

val speedCard = card()
speedCard.addView(cardTitle("⇅ 网络速度"))
val rateRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL}
fun rateBox(label: String): Triple<LinearLayout, TextView, TextView> {
val box = LinearLayout(this).apply {
orientation = LinearLayout.VERTICAL
background = rounded(cBg, 20)
setPadding(dp(16), dp(14), dp(16), dp(14))
layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply {
rightMargin = dp(6); leftMargin = dp(6)}
}
box.addView(mutedText(label, 14f))
val big = TextView(this).apply {
text = "0 B/s"; textSize = 24f; setTextColor(cInk)
typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
}
val cum = mutedText("累计 0 B", 12f)
box.addView(big); box.addView(cum)
return Triple(box, big, cum)
}
val (upBox, upBig, upCum) = rateBox("↑ 上传（代理）")
val (downBox, downBig, downCum) = rateBox("↓ 下载（代理）")
upRateView = upBig; downRateView = downBig; upCumView = upCum; downCumView = downCum
rateRow.addView(upBox); rateRow.addView(downBox)
speedCard.addView(rateRow)
rateView = mutedText("直连(估) ↑ 0B/s · ↓ 0B/s", 12f).apply {
setPadding(dp(6), dp(10), 0, 0)}
speedCard.addView(rateView)
dash.addView(speedCard)

val ipCard = card()
ipCard.addView(cardTitle("出口 IP"))
ipView = TextView(this).apply {
text = "出口 IP：—\n直通 IP：—"; textSize = 15f; setTextColor(cInk)
setLineSpacing(0f, 1.3f)
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
bottomMargin = dp(12)}
}
ipCard.addView(ipView)
ipCard.addView(pillButton("刷新 IP", filled = false) { refreshIps()})
dash.addView(ipCard)

restartBtn = pillButton("重启服务", filled = false) {
if (YamabikoVpnService.running) {
startService(Intent(this@MainActivity, YamabikoVpnService::class.java)
.setAction(YamabikoVpnService.ACTION_RESTART))
} else saveAndConnect()
}
dash.addView(restartBtn)
dash.addView(mutedText("yamabiko $APP_VERSION · 软件版本 $APP_VERSION_NAME · 核心 $CORE_VERSION", 12f)
.apply { gravity = Gravity.CENTER})

// ---------- 流量 ----------
val traffic = page()
traffic.addView(pageTitle("流量"))
val cumCard = card()
cumCard.addView(cardTitle("累计流量（本次连接）"))
trafficCumView = TextView(this).apply {
text = "代理 ↑ 0 B · ↓ 0 B\n直连(估) ↑ 0 B · ↓ 0 B"
textSize = 15f; setTextColor(cInk); setLineSpacing(0f, 1.35f)
}
cumCard.addView(trafficCumView)
traffic.addView(cumCard)
val testCard = card()
testCard.addView(cardTitle("测速"))
speedView = TextView(this).apply {
text = "代理速度：—\n直通速度：—"; textSize = 15f; setTextColor(cInk)
setLineSpacing(0f, 1.35f)
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
bottomMargin = dp(12)}
}
testCard.addView(speedView)
testCard.addView(pillButton("代理测速（经隧道下载 10MB）") { speedTest(proxy = true)})
testCard.addView(pillButton("直通测速（不经代理下载 10MB）", filled = false) { speedTest(proxy = false)})
testCard.addView(pillButton("一键对比：出口延迟 + 代理/直通速度", filled = false) { compareSpeed() })
if (isTv()) testCard.addView(mutedText(
"电视版 IPv6 抗丢包参数：paths 3 路、MTU 1280、keepalive 3s、FEC 强制开+冗余（手机版 paths 4 / MTU 1380）。" +
"电视慢先看一键对比：直通也慢是 WiFi/宽带问题（优先 5GHz、靠近路由或插网线）；" +
"直通快代理慢才是隧道/节点问题。", 12f))
traffic.addView(testCard)
val ipCard2 = card()
ipCard2.addView(cardTitle("出口 IP"))
ipView2 = TextView(this).apply {
text = "出口 IP：—\n直通 IP：—"; textSize = 15f; setTextColor(cInk)
setLineSpacing(0f, 1.3f)
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
bottomMargin = dp(12)}
}
ipCard2.addView(ipView2)
ipCard2.addView(pillButton("刷新 IP", filled = false) { refreshIps()})
traffic.addView(ipCard2)

// ---------- 代理 ----------
val proxy = page()
val proxyHead = LinearLayout(this).apply {
orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
}
proxyHead.addView(pageTitle("代理").apply {
layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)})
proxyHead.addView(Button(this).apply {
text = "＋"; textSize = 22f; setTextColor(cTealDark); isAllCaps = false
stateListAnimator = null; elevation = 0f; background = null
layoutParams = LinearLayout.LayoutParams(dp(52), dp(52))
setOnClickListener { addNode()}
})
proxy.addView(proxyHead)
val search = EditText(this).apply {
hint = "🔍 搜索节点"; textSize = 15f; setTextColor(cInk)
background = rounded(cCard, 20)
setPadding(dp(16), dp(12), dp(16), dp(12))
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
bottomMargin = dp(14)}
inputType = InputType.TYPE_CLASS_TEXT
addTextChangedListener(object: TextWatcher {
override fun afterTextChanged(s: Editable?) {
searchQuery = s?.toString()?.trim()?: ""
refreshNodeList()
}
override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
})
}
proxy.addView(search)
nodeCountView = mutedText("已保存节点", 14f).apply {
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
bottomMargin = dp(10)}}
proxy.addView(nodeCountView)
nodeListView = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL}
proxy.addView(nodeListView)
proxy.addView(mutedText("单击切换（连接中自动重启）· 长按编辑 · 左滑删除；延迟与配置见下方。", 12f).apply {
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
bottomMargin = dp(16)}})
val nodeBtnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL}
nodeBtnRow.addView(halfButton("新增节点", filled = true) { addNode()})
nodeBtnRow.addView(halfButton("删除当前节点", filled = false) { deleteNode()})
proxy.addView(nodeBtnRow)
// v26 自动选最快节点（可选项，默认关）：开时连接前并行测全部节点
// 选延迟最低的连，断流自动切下一个最快可用节点（服务看门狗执行）。
autoSelectSwitch = Switch(this).apply {
text = "自动选最快节点（只管连接前选优）"
textSize = 15f; setTextColor(cInk)
isChecked = prefs.getBoolean("autoSelectFastest", false)
setOnCheckedChangeListener { _, checked ->
prefs().edit().putBoolean("autoSelectFastest", checked)
.remove("autoSelectSessionOff").apply()
Toast.makeText(this@MainActivity,
if (checked) "已开：连接前自动选最快（断流切节点看故障转移开关）"
else "已关：手动选哪个连哪个", Toast.LENGTH_SHORT).show()
}
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
topMargin = dp(8); bottomMargin = dp(4)}
}
proxy.addView(autoSelectSwitch)
proxy.addView(note("默认关。只管连接前：点连接先快速测全部节点延迟、选最快的连。" +
"断流后切不切节点由下面故障转移开关管，两开关互不打架。"))
failoverSwitch = Switch(this).apply {
text = "故障转移（断流自动切 plain 节点）"
textSize = 15f; setTextColor(cInk)
isChecked = prefs.getBoolean("failoverEnabled", false)
setOnCheckedChangeListener { _, checked ->
prefs().edit().putBoolean("failoverEnabled", checked)
.remove("autoSelectSessionOff").apply()
Toast.makeText(this@MainActivity,
if (checked) "已开：断流自动切下一个 plain 节点，坏节点拉黑冷却 10 分钟"
else "已关：断流只重启当前节点", Toast.LENGTH_SHORT).show()
}
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
topMargin = dp(8); bottomMargin = dp(4)}
}
proxy.addView(failoverSwitch)
proxy.addView(note("默认关。开后看门狗经隧道探测判真断流（paths 全死或连续探测失败）时，" +
"自动切下一个 plain 节点（其次 obfs，跳过 look），坏节点临时拉黑冷却 10 分钟。" +
"手动点选节点后本次不再自动切，下次打开 App 恢复。"))
proxy.addView(pillButton("一键批量旧 look 转 plain", filled = false) { convertLookBatch() })
latencyBtn = pillButton("测试延迟（全部节点）", filled = false) { testLatencies()}
proxy.addView(latencyBtn)
val ioCard = card()
ioCard.addView(cardTitle("导入 / 导出"))
val ioRow1 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL}
ioRow1.addView(halfButton("导出 JSON", filled = false) { exportNodes()})
ioRow1.addView(halfButton("导入节点", filled = true) { importNodesDialog()})
ioCard.addView(ioRow1)
val ioRow2 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL}
ioRow2.addView(halfButton("导出订阅", filled = false) { exportSubscription()})
ioRow2.addView(halfButton("当前节点链接", filled = false) { exportCurrentLink()})
ioCard.addView(ioRow2)
val ioRow3 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL}
ioRow3.addView(halfButton("导出 Bettbox YAML", filled = false) { exportMihomoYaml() })
ioRow3.addView(halfButton("导出订阅文本", filled = false) { exportSubscription() })
ioCard.addView(ioRow3)
ioCard.addView(pillButton("局域网导入（电视推荐：手机浏览器打开地址粘贴）") { lanImportDialog() })
ioCard.addView(note("导出含节点密码，勿外泄（可复制/分享/存文件）。导入自动识别 JSON、tsubasa:// 单条/多行/混排文本、base64 包裹、Bettbox YAML；导入前确认框只显示节点名与服务器、隐藏密码，同服务器可选择替换旧节点。点 tsubasa:// 链接也可唤起本 App 导入。"))
proxy.addView(ioCard)

val cur = nodes.getOrNull(currentNode) ?: defaultNode("新节点1")
val configCard = card()
val configBody = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL}
nodeName = field(configBody, "节点名称", cur.name)
server = field(configBody, "服务器地址", cur.server)
port = field(configBody, "端口", cur.port, numeric = true)
password = field(configBody, "密码", cur.password, secret = true)
tunAddr = field(configBody, "隧道地址 (tun-addr)", cur.tunAddr)
paths = field(configBody, "多路径数 (paths)", cur.paths, numeric = true)
fec = switchRow(configBody, "FEC 前向纠错", cur.fec)
obfs = switchRow(configBody, "obfs 混淆", cur.obfs && cur.look != "quic")
look = switchRow(configBody, "look quic 伪装（与 obfs 互斥）", cur.look == "quic")
lookName = field(configBody, "look 域名 (look-name / sni)", cur.lookName)
also = field(configBody, "备用地址 also（双地址，逗号分隔 IP，可空）", cur.also)
configBody.addView(note("look 与 obfs 互斥：开 look quic 自动关并禁用 obfs，服务端须开 -look quic 并去掉 -obfs；关 look 后 obfs 才可开。"))
look.setOnCheckedChangeListener { _, _ -> syncLookUi() }
syncLookUi()
chinaDirect = switchRow(configBody, "国内直连分流（关=全局）", cur.chinaDirect)
streams = switchRow(configBody, "streams（TCP 走流）", cur.streams)
configBody.addView(pillButton("保存节点") {
try {
persistEditor(); refreshNodeList()
Toast.makeText(this@MainActivity, "已保存节点 ${nodes.getOrNull(currentNode)?.name ?: ""}", Toast.LENGTH_SHORT).show()
} catch (e: Exception) {
Toast.makeText(this@MainActivity, "保存失败：${e.message}", Toast.LENGTH_LONG).show()
}
})
configBody.addView(note("改完点「保存节点」写入；未保存就切换节点会自动保存，不丢数据。"))
configBody.visibility = View.GONE
configHeader = TextView(this).apply {
textSize = 15f; setTextColor(cInk)
typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
setPadding(0, dp(4), 0, dp(4))
setOnClickListener {
configExpanded =!configExpanded
configBody.visibility = if (configExpanded) View.VISIBLE else View.GONE
updateConfigHeader()
}
}
configCard.addView(configHeader); configCard.addView(configBody)
proxy.addView(configCard)
val usageCard = card()
collapsible(usageCard, "使用说明", note(
"节点点选切换，连接中切换会自动重启服务。\n" +
"延迟：ICMP ping 3 次平均，ping 不通回退 TCP 连接计时（标注 TCP）；" +
"VPN 连接中 ping 可能走隧道，建议断开 VPN 再测。\n" +
"导出有两种：JSON（含全部字段）与 tsubasa:// 订阅文本（一行一条，与桌面端 yamabiko 互通），都含密码，勿外泄。\n" +
"代理测速经隧道下载 10MB，直通测速不经代理；出口 IP 为经隧道看到的地址，直通 IP 为本地网络出口。"))
proxy.addView(usageCard)

// ---------- 设置 ----------
val settings = page()
settings.addView(pageTitle("设置"))
val lanCard = card()
lanCard.addView(cardTitle("局域网直连"))
// 局域网直连（v7）：全局开关（不分节点），默认开，持久化在
// SharedPreferences "config"/lanDirect，服务 connect 时读取；
// 连接中切换自动重启服务生效。
lanDirect = Switch(this).apply {
text = "局域网直连（私有网段不进隧道）"
textSize = 15f; setTextColor(cInk)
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
lanCard.addView(lanDirect)
collapsible(lanCard, "局域网直连说明", note(
"开：10/8、172.16/12、192.168/16、169.254/16、组播 224/4 及 IPv6 本地链路/ULA " +
"直连本地网络，连着 VPN 也能访问路由器与局域网设备；隧道自身网段仍走隧道。"))
settings.addView(lanCard)

val keepCard = card()
keepCard.addView(cardTitle("后台保活"))
keepAliveView = TextView(this).apply {
textSize = 14f; setTextColor(cInk); setLineSpacing(0f, 1.3f)
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
bottomMargin = dp(12)}
}
keepCard.addView(keepAliveView)
keepCard.addView(pillButton("后台保活设置（防锁屏杀后台）") { keepAliveDialog()})
val keepAliveBody = note(
"锁屏后图标消失/断连多是系统省电杀后台，请按你的系统设置：\n" +
"点上方「后台保活设置」允许忽略电池优化。\n" +
"设置 → 应用 → yamabiko → 耗电管理 → 允许后台运行；" +
"自启动在 设置 → 应用 → 自启动管理，或手机管家 → 权限隐私 → 自启动管理，给 yamabiko 打开。\n" +
"① 设置 → 应用设置 → 应用管理 → yamabiko → 省电策略，选「无限制」；" +
"② 自启动管理里给 yamabiko 打开自启动（设置 → 应用设置 → 授权管理 → 自启动管理）；" +
"③ 多任务界面里把 yamabiko 卡片下拉锁定（出现锁图标）；" +
"④ 设置 → 省电与电池 → 应用智能省电，把 yamabiko 关掉（设为不限制）。")
collapsible(keepCard, "后台保活说明", keepAliveBody)
settings.addView(keepCard)

val logCard = card()
logCard.addView(cardTitle("日志与诊断"))
logView = TextView(this).apply { textSize = 11f; setTextColor(cMuted)}
collapsible(logCard, "核心日志", logView)
val diagView = TextView(this).apply {
textSize = 12f; setTextColor(cInk); setLineSpacing(0f, 1.3f)
visibility = View.GONE
}
logCard.addView(pillButton("诊断日志（连接/断流/重连记录，卡死时看这里）", false) {
DiagLog.init(this@MainActivity)
diagView.text = DiagLog.tail(60)
diagView.visibility = if (diagView.visibility == View.VISIBLE) View.GONE else View.VISIBLE
})
logCard.addView(diagView)
val diagResult = TextView(this).apply {
textSize = 13f; setTextColor(cInk); setLineSpacing(0f, 1.35f)
visibility = View.GONE
}
logCard.addView(pillButton("一键诊断（DNS/海外连通/出口IP/路径）", false) {
diagResult.visibility = View.VISIBLE
runDiag(diagResult)
})
logCard.addView(diagResult)
logCard.addView(cardTitle("诊断面板（脱敏，可复制发人）"))
diagPanelView = TextView(this).apply {
textSize = 13f; setTextColor(cInk); setLineSpacing(0f, 1.35f)
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
bottomMargin = dp(12)}
}
logCard.addView(diagPanelView)
logCard.addView(pillButton("一键复制脱敏诊断", filled = false) {
val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
cm.setPrimaryClip(ClipData.newPlainText("yamabiko-diag", diagPanelText()))
Toast.makeText(this@MainActivity, "已复制脱敏诊断（无密码/地址）", Toast.LENGTH_SHORT).show()
})
settings.addView(logCard)



val themeCard = card()
themeCard.addView(cardTitle("主题"))
val themeMode = prefs.getString("themeMode", "system") ?: "system"
val themeRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL}
for ((mode, label) in listOf("light" to "浅色", "dark" to "深色", "system" to "跟随系统")) {
themeRow.addView(Button(this).apply {
text = (if (themeMode == mode) "● " else "") + label
textSize = 14f; isAllCaps = false; stateListAnimator = null; elevation = 0f
background = if (themeMode == mode) rounded(cTeal, 24)
else rounded(cCard, 24, cTeal, 1)
setTextColor(if (themeMode == mode) Color.WHITE else cTealDark)
minHeight = dp(46)
layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply {
rightMargin = dp(5); leftMargin = dp(5); bottomMargin = dp(6)}
setOnClickListener {
if (themeMode != mode) {
prefs().edit().putString("themeMode", mode).apply()
recreate()
}
}
})
}
themeCard.addView(themeRow)
settings.addView(themeCard)

val updateCard = card()
updateCard.addView(cardTitle("软件更新"))
updateStatusView = TextView(this).apply {
text = "当前版本 $APP_VERSION（$APP_VERSION_NAME）"
textSize = 14f; setTextColor(cMuted); setLineSpacing(0f, 1.3f)
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
bottomMargin = dp(12)}
}
updateCard.addView(updateStatusView)
updateCard.addView(pillButton("检查更新") { checkUpdate(manual = true)})
autoUpdateSwitch = Switch(this).apply {
text = "启动时自动检查更新（每天最多一次）"
textSize = 15f; setTextColor(cInk)
isChecked = prefs.getBoolean("autoUpdateCheck", true)
setOnCheckedChangeListener { _, checked ->
prefs().edit().putBoolean("autoUpdateCheck", checked).apply()
}
}
updateCard.addView(autoUpdateSwitch)
updateCard.addView(note("新版本发布在 GitHub 9568568/tsubasa-yamabiko；发现新版会提示，下载与安装都要你点确认，不会静默安装。"))
settings.addView(updateCard)

val aboutCard = card()
aboutCard.addView(cardTitle("关于"))
aboutCard.addView(TextView(this).apply {
text = "yamabiko $APP_VERSION\n软件版本 $APP_VERSION_NAME · 核心 $CORE_VERSION"
textSize = 15f; setTextColor(cInk); setLineSpacing(0f, 1.35f)
})
collapsible(aboutCard, "核心与许可证说明", TextView(this).apply {
text = "核心：tsubasa/yamabiko $CORE_VERSION，PolyForm Noncommercial 许可证，见 assets 内 LICENSE/NOTICE。\n" +
"界面设计参考 jidori0527/yamabiko-android（PolyForm Noncommercial 1.0.0），仅借鉴 UI 组织，未使用其代码。\n" +
Mobile.version()
textSize = 11f; setTextColor(cMuted)
})
settings.addView(aboutCard)

// ---------- 悬浮底栏 ----------
val root = FrameLayout(this).apply { setBackgroundColor(cBg)}
val content = FrameLayout(this).apply {
layoutParams = FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT).apply {
bottomMargin = dp(104)}
}
for (pg in pages) content.addView(pg)
root.addView(content)
val tabBar = LinearLayout(this).apply {
orientation = LinearLayout.HORIZONTAL
background = rounded(cCard, 36)
elevation = dp(8).toFloat()
setPadding(dp(8), dp(8), dp(8), dp(8))
layoutParams = FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
gravity = Gravity.BOTTOM
leftMargin = dp(16); rightMargin = dp(16); bottomMargin = dp(16)
}
}
val tabs = listOf("▦" to "仪表盘", "∿" to "流量", "◎" to "代理", "⚙" to "设置")
for ((i, t) in tabs.withIndex()) {
val tab = LinearLayout(this).apply {
orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER
setPadding(0, dp(6), 0, dp(6))
layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)
isClickable = true
setOnClickListener { switchPage(i)}
}
tab.addView(TextView(this).apply {
text = t.first; textSize = 20f; gravity = Gravity.CENTER})
tab.addView(TextView(this).apply {
text = t.second; textSize = 12f; gravity = Gravity.CENTER})
tabViews.add(tab)
tabBar.addView(tab)
}
root.addView(tabBar)
refreshNodeList()
switchPage(0)
setContentView(root)
if (isTv()) { applyTvFocus(root); connectBtn.requestFocus() }
handler.post(tick)
refreshIps()
maybeAutoCheckUpdate()
handleDeepLink(intent)
}

override fun onNewIntent(intent: Intent) {
super.onNewIntent(intent)
setIntent(intent)
handleDeepLink(intent)
}

/** v33 深链导入：tsubasa:// 链接唤起，确认框只显示节点名与服务器、
 *  隐藏密码（confirmImport），确认后才落列表。 */
private fun handleDeepLink(intent: Intent?) {
try {
val data = intent?.data ?: return
if (!data.scheme.equals("tsubasa", ignoreCase = true)) return
val link = data.toString()
val node = ShareLink.parse(link)
if (node == null) {
Toast.makeText(this, "深链导入失败：链接无法识别", Toast.LENGTH_LONG).show()
return
}
confirmImport(listOf(node.toNode()), 0, fromDeepLink = true)
} catch (e: Exception) {
Toast.makeText(this, "深链导入失败：${e.message}", Toast.LENGTH_LONG).show()
}
}

 private var tickCount = 0
 private val tick = object: Runnable {
override fun run() {
try { tickBody() } catch (e: Exception) {
    // tv-v3：刷新异常不能让循环停摆（旧版异常后不再 postDelayed，界面假死）
    try { DiagLog.log("界面刷新异常 $e") } catch (_: Exception) {}
} finally {
    handler.postDelayed(this, if (isTv()) 2000 else 1000)
}
}
private fun tickBody() {
tickCount++
val running = YamabikoVpnService.running
val st = YamabikoVpnService.status
statusView.text = "状态：$st"
statusPill.text = when {
running -> "运行中"
st.startsWith("连接") || st.startsWith("重启") ||
st.startsWith("切换") || st.startsWith("恢复") ||
st.contains("自动重连") -> "连接中"
st.startsWith("失败") || st.startsWith("已断开") -> "已断开"
else -> "未运行"
}
statusPill.setTextColor(if (running) cTealDark else cMuted)
statusPill.background = rounded(if (running) cTealLight else cChip, 20)
connectBtn.text = if (running || st.startsWith("连接")) "■" else "▶"
(connectBtn.background as? GradientDrawable)?.setColor(
if (running) cRed else cTeal)
val started = YamabikoVpnService.connectedAtMs
durationView.text = if (running && started > 0) {
val sec = ((System.currentTimeMillis() - started) / 1000).coerceAtLeast(0)
"%d:%02d:%02d".format(sec / 3600, (sec % 3600) / 60, sec % 60)
} else "—"
keepAliveView.text = if (isTv())
"电视版：连接期间已持有 WakeLock/WifiLock 防待机断隧道；仍建议在电视设置里允许本应用自启动/后台运行"
else if (isIgnoringBatteryOptimizations())
"后台保活：已忽略电池优化 ✓（仍建议开自启动/允许后台运行）"
else "后台保活：未忽略电池优化，锁屏可能被杀后台 ✗ 点下方按钮设置"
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
if (totTx >= 0) { lastTotalTx = totTx; lastTotalRx = totRx}
upRateView.text = "${fmtBytes(upRate)}/s"
downRateView.text = "${fmtBytes(downRate)}/s"
upCumView.text = "累计 ${fmtBytes(up)}"
downCumView.text = "累计 ${fmtBytes(down)}"
rateView.text = "直连(估) ↑ ${fmtBytes(dUpRate)}/s（累计 ${fmtBytes(directUpCum)}）" +
" · ↓ ${fmtBytes(dDownRate)}/s（累计 ${fmtBytes(directDownCum)}）"
trafficCumView.text = "代理 ↑ ${fmtBytes(up)} · ↓ ${fmtBytes(down)}\n" +
"直连(估) ↑ ${fmtBytes(directUpCum)} · ↓ ${fmtBytes(directDownCum)}"
}
lastUp = up; lastDown = down; lastTickMs = now
if (running &&!wasRunning) refreshIps()
wasRunning = running
if (::diagPanelView.isInitialized && diagPanelView.isShown && tickCount % 2 == 0)
diagPanelView.text = diagPanelText()
// tv-v3：核心日志只在日志区展开可见时拉取（旧版每秒在主线程调 Go 并
// 重排 20KB 文本，弱 CPU 电视上易卡界面）；TV 每 5 拍拉一次
if (logView.isShown && (!isTv() || tickCount % 5 == 0)) {
val lines = try { Mobile.logs()} catch (e: Exception) { ""}
if (lines.isNotEmpty()) {
logBuf.append(lines).append('\n')
if (logBuf.length > 20000) logBuf.delete(0, logBuf.length - 20000)
logView.text = logBuf.toString()
}
}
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

    /** tv-v8 一键诊断：DNS 解析、海外 TCP/HTTPS、出口 IP、最近路径状态，
     *  结果落诊断日志，遥控器一键跑完拍照即可定位。 */
    private fun runDiag(view: TextView) {
        view.text = "诊断中…（约 15 秒）"
        thread(name = "yamabiko-diag") {
            val lines = mutableListOf<String>()
            lines += "连接状态：${YamabikoVpnService.status}"
            for (host in listOf("www.google.com", "www.youtube.com")) {
                val t0 = System.currentTimeMillis()
                lines += try {
                    val addrs = java.net.InetAddress.getAllByName(host)
                        .joinToString(",") { it.hostAddress ?: "?" }
                    "DNS $host → $addrs（${System.currentTimeMillis() - t0}ms）"
                } catch (e: Exception) {
                    "DNS $host 失败：${e.javaClass.simpleName}（${System.currentTimeMillis() - t0}ms）"
                }
            }
            val t1 = System.currentTimeMillis()
            lines += try {
                java.net.Socket().use { it.connect(java.net.InetSocketAddress("1.1.1.1", 80), 6000) }
                "海外TCP 1.1.1.1:80 通（${System.currentTimeMillis() - t1}ms）"
            } catch (e: Exception) {
                "海外TCP 1.1.1.1:80 失败：${e.javaClass.simpleName}（${System.currentTimeMillis() - t1}ms）"
            }
            val t2 = System.currentTimeMillis()
            lines += try {
                httpGet("https://www.google.com", direct = false)
                "海外HTTPS google 通（${System.currentTimeMillis() - t2}ms）"
            } catch (e: Exception) {
                "海外HTTPS google 失败：${e.javaClass.simpleName}（${System.currentTimeMillis() - t2}ms）"
            }
            lines += "出口IPv4：${queryIp(direct = false, v6 = false).first}"
            lines += "出口IPv6：${queryIp(direct = false, v6 = true).let { if (it.second) it.first + "（泄漏？）" else "无（已拦截，正常）" }}"
            DiagLog.init(this@MainActivity)
            val lastPath = DiagLog.tail(60).lines().lastOrNull { it.contains("路径状态") }
            lines += "最近路径：${lastPath ?: "无记录（未断流或刚连接）"}"
            val text = lines.joinToString("\n")
            DiagLog.log("一键诊断\n$text")
            handler.post { view.text = text }
        }
    }

    @Volatile private var exitIp = "—"
    @Volatile private var directIp = "—"

    @Volatile private var refreshingIps = false

    /** v15 修「刷新 IP 没显示」：v14 四标签重构时流量页新增 ipView2，
     *  但 refreshIps 只回填仪表盘 ipView，流量页永远停在初始「—」。
     *  现两页同步回填；刷新中先显示状态，失败显示原因，未连接明确提示；
     *  出口查询走默认路由（连接时经隧道，china-direct 下 ipify 为境外域名
     *  走隧道），多服务兜底。 */
    private fun refreshIps() {
        if (refreshingIps) return
        refreshingIps = true
        val connected = YamabikoVpnService.running
        val loading = (if (connected) "出口 IPv4/IPv6：查询中…（经隧道）"
                       else "出口 IP：未连接，先连接再查出口") + "\n直通 IPv4/IPv6：查询中…"
        ipView.text = loading
        ipView2.text = loading
        thread(name = "yamabiko-ip") {
            // tv-v6 双栈分别查：此前单查先试 IPv4 服务、失败落到双栈
            // 服务，电视上 IPv6 泄漏时显示家宽 IPv6 还标「经隧道」。
            // 现 IPv4 出口应为节点出口，IPv6 出口应查不到（被拦截），
            // 查到即泄漏并明确警告。
            val exitV4 = if (connected) queryIp(direct = false, v6 = false) else null
            val exitV6 = if (connected) queryIp(direct = false, v6 = true) else null
            val directV4 = queryIp(direct = true, v6 = false)
            val directV6 = queryIp(direct = true, v6 = true)
            exitIp = exitV4?.first ?: "—"
            directIp = directV4.first
            refreshingIps = false
            val warn = IpLeak.warning(connected,
                exitV4?.takeIf { it.second }?.first,
                exitV6?.takeIf { it.second }?.first,
                directV4.takeIf { it.second }?.first)
            if (warn != null) DiagLog.log("出口IP检测 $warn 出口v4=${exitV4?.first} 出口v6=${exitV6?.first}")
            handler.post {
                val text = buildString {
                    if (!connected) append("出口 IP：未连接，先连接再查出口")
                    else {
                        append("出口 IPv4：${exitV4!!.first}（经隧道）")
                        append("\n出口 IPv6：")
                        append(if (exitV6!!.second) "${exitV6.first}（应被拦截）"
                               else "无（已拦截，正常）")
                    }
                    append("\n直通 IPv4：${directV4.first}")
                    append("\n直通 IPv6：${if (directV6.second) directV6.first else "无"}")
                    if (warn != null) append("\n$warn")
                }
                ipView.text = text
                ipView2.text = text
            }
        }
    }

    /** 按族查询 IP（v4 只用 IPv4 服务、v6 只用 IPv6 服务），
     *  返回 (IP 或失败原因, 是否成功)。 */
    private fun queryIp(direct: Boolean, v6: Boolean): Pair<String, Boolean> {
        val urls = if (v6) listOf(
            "https://api6.ipify.org",
            "https://ipv6.icanhazip.com")
        else listOf(
            "https://api.ipify.org",
            "https://ipv4.icanhazip.com",
            "https://ifconfig.me/ip")
        var lastError = "无响应"
        for (url in urls) {
            try {
                val body = String(httpGet(url, direct = direct).first).trim()
                if (IpLeak.isFamilyIp(body, v6)) return body to true
                lastError = "响应异常"
            } catch (e: Exception) {
                lastError = when (e) {
                    is java.net.SocketTimeoutException -> "超时"
                    is java.net.UnknownHostException -> "DNS 解析失败"
                    else -> e.message ?: e.javaClass.simpleName
                }
            }
        }
        return "查询失败（$lastError）" to false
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

    /** 当前 WiFi 链路信息（频段/速率/信号），电视慢时先分清 WiFi 还是隧道。 */
    private fun wifiInfo(): String = try {
        val wm = applicationContext.getSystemService(android.net.wifi.WifiManager::class.java)
        val info = wm?.connectionInfo
        if (info == null || info.networkId == -1) "WiFi：未连接（有线或未知）"
        else {
            val band = if (info.frequency in 4900..5900) "5GHz" else "2.4GHz"
            "WiFi：$band ${info.frequency}MHz 链路${info.linkSpeed}Mbps 信号${info.rssi}dBm"
        }
    } catch (e: Exception) { "WiFi：读取失败" }

    /** 一键对比：出口延迟（经隧道 TCP 往返 3 次取中位）+ 代理/直通 10MB，
     *  结果落诊断日志，方便与手机同节点同测速对比。 */
    private fun compareSpeed() {
        if (testing) return
        if (!YamabikoVpnService.running) {
            speedView.text = "未连接，先启动再一键对比\n${wifiInfo()}"; return
        }
        testing = true
        speedView.text = "一键对比中…\n${wifiInfo()}"
        thread(name = "yamabiko-compare") {
            fun dl(direct: Boolean): String = try {
                val bytes = 10_000_000L
                val (_, ms) = httpGet("https://speed.cloudflare.com/__down?bytes=$bytes",
                    direct = direct, maxBytes = bytes)
                "%.1f Mbps".format(bytes * 8.0 / ms / 1000.0)
            } catch (e: Exception) { "失败" }
            val lats = mutableListOf<Long>()
            repeat(3) {
                try {
                    val t0 = System.currentTimeMillis()
                    java.net.Socket().use { it.connect(
                        java.net.InetSocketAddress("1.1.1.1", 80), 5000) }
                    lats.add(System.currentTimeMillis() - t0)
                } catch (_: Exception) {}
            }
            val lat = if (lats.isEmpty()) "超时" else "${lats.sorted()[lats.size / 2]}ms"
            val proxy = dl(false); val direct = dl(true)
            val text = "出口延迟：$lat\n代理速度：$proxy\n直通速度：$direct\n${wifiInfo()}"
            DiagLog.init(this@MainActivity)
            DiagLog.log("一键对比 延迟=$lat 代理=$proxy 直通=$direct ${wifiInfo()}")
            testing = false
            handler.post { speedView.text = text }
        }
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
        AlertDialog.Builder(this, dialogTheme())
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


    // ===== v15 新版本升级 =====
    @Volatile private var checkingUpdate = false
    @Volatile private var downloadingUpdate = false

    /** 启动时静默检查：开关开且距上次检查超过 24 小时才查，
     *  只在有新版时弹窗，没新版/失败都不打扰。 */
    private fun maybeAutoCheckUpdate() {
        val p = prefs()
        if (!p.getBoolean("autoUpdateCheck", true)) return
        val last = p.getLong("lastUpdateCheckMs", 0L)
        if (System.currentTimeMillis() - last < 24L * 3600 * 1000) return
        checkUpdate(manual = false)
    }

    private fun checkUpdate(manual: Boolean) {
        if (checkingUpdate) {
            if (manual) Toast.makeText(this, "正在检查更新…", Toast.LENGTH_SHORT).show()
            return
        }
        checkingUpdate = true
        if (manual) updateStatusView.text = "当前版本 $APP_VERSION（$APP_VERSION_NAME）\n正在检查更新…"
        thread(name = "yamabiko-update-check") {
            var error: String? = null
            var info: ReleaseInfo? = null
            // 先走默认路由（VPN 开着时 GitHub 一般经隧道；关着走直连），
            // 失败再绑底层网络直连重试一次，覆盖分流把 GitHub 坑掉的情况。
            for (direct in listOf(false, true)) {
                try {
                    val json = fetchText(UpdateCheck.RELEASES_API, direct)
                    info = UpdateCheck.parseReleases(json, isTv())
                    if (info != null) { error = null; break }
                    error = "没找到安卓版发布记录"
                } catch (e: Exception) {
                    error = e.message ?: e.javaClass.simpleName
                }
            }
            prefs().edit().putLong("lastUpdateCheckMs", System.currentTimeMillis()).apply()
            checkingUpdate = false
            handler.post {
                val cur = UpdateCheck.currentVersion()
                when {
                    info == null -> {
                        if (manual) {
                            updateStatusView.text =
                                "当前版本 $APP_VERSION（$APP_VERSION_NAME）\n检查失败：$error"
                            AlertDialog.Builder(this, dialogTheme())
                                .setTitle("检查更新失败")
                                .setMessage("连不上 GitHub（$error）。\n" +
                                    "国内直连 GitHub 常不通：先连接 VPN（代理）再重试，" +
                                    "或打开 Release 页面手动下载。")
                                .setPositiveButton("打开 Release 页面") { _, _ ->
                                    openUrl(UpdateCheck.RELEASES_PAGE)
                                }
                                .setNegativeButton("关闭", null)
                                .show()
                        }
                    }
                    UpdateCheck.isNewer(info.version, cur) -> {
                        updateStatusView.text =
                            "当前版本 $APP_VERSION（$APP_VERSION_NAME）\n发现新版本 v${info.version}（${info.tag}）"
                        showUpdateDialog(info)
                    }
                    else -> {
                        updateStatusView.text =
                            "当前版本 $APP_VERSION（$APP_VERSION_NAME）\n已是最新版本（远端最新 ${info.tag}）"
                        if (manual) Toast.makeText(this, "已是最新版本 $APP_VERSION",
                            Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
    }

    private fun fetchText(url: String, direct: Boolean): String {
        val u = URL(url)
        val conn = (if (direct) {
            directNetwork()?.openConnection(u) ?: u.openConnection()
        } else u.openConnection()) as HttpURLConnection
        conn.connectTimeout = 12000
        conn.readTimeout = 20000
        conn.setRequestProperty("User-Agent", "yamabiko-android")
        conn.setRequestProperty("Accept", "application/vnd.github+json")
        val code = conn.responseCode
        if (code == 403 || code == 429) throw Exception("GitHub 接口限流（HTTP $code），稍后再试")
        if (code !in 200..299) throw Exception("HTTP $code")
        return conn.inputStream.bufferedReader().use { it.readText() }
    }

    private fun showUpdateDialog(info: ReleaseInfo) {
        val msg = StringBuilder()
        msg.append("新版本 v${info.version}（${info.tag}），当前 $APP_VERSION。\n")
        if (info.notes.isNotEmpty()) msg.append("\n").append(info.notes).append("\n")
        msg.append("\n下载后会调起系统安装器，覆盖安装、配置保留。")
        val b = AlertDialog.Builder(this, dialogTheme())
            .setTitle("发现新版本 v${info.version}")
            .setMessage(msg.toString())
            .setNegativeButton("以后再说", null)
            .setNeutralButton("打开 Release 页面") { _, _ -> openUrl(info.pageUrl) }
        if (info.apkUrl.isNotEmpty()) {
            b.setPositiveButton("下载并安装") { _, _ -> downloadAndInstall(info) }
        }
        b.show()
    }

    private fun openUrl(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (e: Exception) {
            Toast.makeText(this, "打开链接失败：${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    /** 用户点确认后才下载；下载到 cacheDir/updates，进度弹窗，完成后调安装器。 */
    private fun downloadAndInstall(info: ReleaseInfo) {
        if (downloadingUpdate) {
            Toast.makeText(this, "正在下载更新…", Toast.LENGTH_SHORT).show(); return
        }
        downloadingUpdate = true
        val progress = AlertDialog.Builder(this, dialogTheme())
            .setTitle("下载 v${info.version}")
            .setMessage("准备下载…")
            .setCancelable(false)
            .create()
        progress.show()
        thread(name = "yamabiko-update-download") {
            var failure: String? = null
            var apkFile: java.io.File? = null
            for (direct in listOf(false, true)) {
                try {
                    apkFile = downloadApk(info, direct) { done, total ->
                        handler.post {
                            progress.setMessage(
                                if (total > 0) "已下载 ${fmtBytes(done)} / ${fmtBytes(total)}" +
                                    "（${done * 100 / total}%）"
                                else "已下载 ${fmtBytes(done)}")
                        }
                    }
                    failure = null; break
                } catch (e: Exception) {
                    failure = e.message ?: e.javaClass.simpleName
                }
            }
            downloadingUpdate = false
            handler.post {
                progress.dismiss()
                if (apkFile == null) {
                    AlertDialog.Builder(this, dialogTheme())
                        .setTitle("下载失败")
                        .setMessage("下载新版 APK 失败（$failure）。\n" +
                            "可先连接 VPN 再重试，或打开 Release 页面手动下载。")
                        .setPositiveButton("打开 Release 页面") { _, _ -> openUrl(info.pageUrl) }
                        .setNegativeButton("关闭", null)
                        .show()
                } else {
                    installApk(apkFile)
                }
            }
        }
    }

    private fun downloadApk(info: ReleaseInfo, direct: Boolean,
                            onProgress: (Long, Long) -> Unit): java.io.File {
        val dir = java.io.File(cacheDir, "updates").apply { mkdirs() }
        val name = info.apkName.ifEmpty { "yamabiko-android-v${info.version}.apk" }
        val out = java.io.File(dir, name)
        val tmp = java.io.File(dir, "$name.part")
        var url = info.apkUrl
        var redirects = 0
        while (true) {
            val u = URL(url)
            val conn = (if (direct) {
                directNetwork()?.openConnection(u) ?: u.openConnection()
            } else u.openConnection()) as HttpURLConnection
            conn.connectTimeout = 15000
            conn.readTimeout = 30000
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("User-Agent", "yamabiko-android")
            val code = conn.responseCode
            if (code in 300..399) {
                val loc = conn.getHeaderField("Location")
                    ?: throw Exception("下载重定向无地址（HTTP $code）")
                if (++redirects > 5) throw Exception("下载重定向过多")
                url = loc; continue
            }
            if (code !in 200..299) throw Exception("下载 HTTP $code")
            val total = conn.contentLengthLong
            var done = 0L
            conn.inputStream.use { input ->
                tmp.outputStream().use { os ->
                    val buf = ByteArray(65536)
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        os.write(buf, 0, n); done += n
                        onProgress(done, total)
                    }
                }
            }
            if (done < 1_000_000) throw Exception("下载文件异常（${done} 字节）")
            if (out.exists()) out.delete()
            if (!tmp.renameTo(out)) throw Exception("保存下载文件失败")
            return out
        }
    }

    private fun installApk(file: java.io.File) {
        // Android 8+ 未知来源安装授权
        if (Build.VERSION.SDK_INT >= 26 && !packageManager.canRequestPackageInstalls()) {
            AlertDialog.Builder(this, dialogTheme())
                .setTitle("需要允许安装未知应用")
                .setMessage("新版已下载好。安装前请在系统设置里允许 yamabiko「安装未知应用」，" +
                    "回来后再点一次「检查更新」重新下载安装，或到设置页处理。")
                .setPositiveButton("去设置") { _, _ ->
                    try {
                        startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES)
                            .setData(Uri.parse("package:$packageName")))
                    } catch (_: Exception) { openAppDetails() }
                }
                .setNegativeButton("取消", null)
                .show()
            return
        }
        try {
            val uri = Uri.parse("content://$packageName.updatefiles/${file.name}")
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(intent)
        } catch (e: Exception) {
            Toast.makeText(this, "调起安装器失败：${e.message}", Toast.LENGTH_LONG).show()
        }
    }


    private fun prefs() = getSharedPreferences("config", MODE_PRIVATE)

    /** 把编辑区写回当前节点并持久化。 */
    private fun persistEditor() {
        val n = nodes.getOrNull(currentNode) ?: return
        n.name = nodeName.text.toString().trim().ifEmpty { "节点" }
        n.server = server.text.toString().trim()
        n.port = port.text.toString().trim()
        n.password = password.text.toString()
        n.tunAddr = tunAddr.text.toString().trim()
        n.paths = paths.text.toString().trim()
        n.fec = fec.isChecked; n.chinaDirect = chinaDirect.isChecked
        n.streams = streams.isChecked
        n.look = if (look.isChecked) "quic" else "none"
        n.lookName = lookName.text.toString().trim().ifEmpty { "www.fastly.com" }
        n.also = also.text.toString().trim()
        // look 与 obfs 互斥：look=quic 时 obfs 存值恒关。
        n.obfs = if (look.isChecked) false else obfs.isChecked
        saveNodes(prefs(), nodes, currentNode)
    }

    private fun loadEditor() {
        val n = nodes.getOrNull(currentNode)
        if (n == null) {
            nodeName.setText(""); server.setText(""); port.setText("")
            password.setText(""); tunAddr.setText(""); paths.setText("")
            lookName.setText(""); also.setText("")
            updateConfigHeader(); return
        }
        nodeName.setText(n.name); server.setText(n.server); port.setText(n.port)
        password.setText(n.password); tunAddr.setText(n.tunAddr); paths.setText(n.paths)
        fec.isChecked = n.fec; chinaDirect.isChecked = n.chinaDirect
        streams.isChecked = n.streams
        lookName.setText(n.lookName); also.setText(n.also)
        look.isChecked = n.look == "quic"
        obfs.isChecked = n.obfs && n.look != "quic"
        syncLookUi()
    }

    /** look/obfs 互斥的界面状态：开 look 自动关并禁用 obfs、域名可改；
     *  关 look 后 obfs 可开、域名禁用（值保留）。 */
    private fun syncLookUi() {
        if (look.isChecked) obfs.isChecked = false
        obfs.isEnabled = !look.isChecked
        lookName.isEnabled = look.isChecked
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
        if (nodes.isEmpty() || currentNode !in nodes.indices) {
            h.text = "节点配置：暂无节点，点「新增节点」或导入"; return
        }
        val n = nodes[currentNode]
        h.text = "节点配置：${n.name} ${n.server}:${n.port}" +
            if (configExpanded) "（点收起）▾" else "（点开编辑）▸"
    }

    private fun refreshNodeList() {
updateConfigHeader()
// 同步仪表盘当前节点展示
if (nodes.isNotEmpty() && currentNode in nodes.indices) {
val cur = nodes[currentNode]
dashNodeName.text = cur.name
dashNodeServer.text = "${cur.server}:${cur.port}"
dashNodeLabel.text = cur.name
dashChips.removeAllViews()
dashChips.addView(modeBadge(cur))
dashChips.addView(chip("${cur.paths} 路并发"))
if (cur.fec) dashChips.addView(chip("FEC 纠错"))
if (cur.streams) dashChips.addView(chip("streams"))
dashChips.addView(chip(if (cur.chinaDirect) "国内直连" else "全局代理"))
} else {
dashNodeName.text = "暂无节点"
dashNodeServer.text = "到代理页新增或导入节点"
dashNodeLabel.text = "暂无节点"
dashChips.removeAllViews()
}
nodeCountView.text = "已保存节点（${nodes.size}）"
nodeListView.removeAllViews()
for ((i, n) in nodes.withIndex()) {
if (searchQuery.isNotEmpty() &&
!n.name.contains(searchQuery, ignoreCase = true) &&
!n.server.contains(searchQuery, ignoreCase = true)) continue
val selected = i == currentNode
val row = LinearLayout(this).apply {
orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
background = rounded(cCard, 24, if (selected) cTeal else cChip,
if (selected) 2 else 1)
elevation = dp(2).toFloat()
setPadding(dp(18), dp(16), dp(18), dp(16))
layoutParams = FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)
}
attachNodeGestures(row, i)
val wrap = FrameLayout(this).apply {
layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
bottomMargin = dp(12)}
}
val deleteBg = TextView(this).apply {
text = "删除"; textSize = 16f; setTextColor(Color.WHITE)
gravity = Gravity.CENTER
background = rounded(Color.rgb(198, 40, 40), 24)
layoutParams = FrameLayout.LayoutParams(dp(96), MATCH_PARENT).apply {
gravity = Gravity.END}
isClickable = true
setOnClickListener { confirmDeleteNode(i)}
}
wrap.addView(deleteBg)
wrap.addView(row)
row.addView(TextView(this).apply {
text = if (selected) "●" else "○"; textSize = 18f
setTextColor(if (selected) cTeal else cMuted)
layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply {
rightMargin = dp(14)}
})
val col = LinearLayout(this).apply {
orientation = LinearLayout.VERTICAL
layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)
}
col.addView(TextView(this).apply {
text = n.name; textSize = 16f; setTextColor(cInk)
typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
})
col.addView(mutedText("${n.server}:${n.port}", 13f))
col.addView(modeBadge(n))
row.addView(col)
val (label, color) = latencyLabel(n)
row.addView(TextView(this).apply {
text = label; textSize = 13f; setTextColor(color)
background = rounded(cChip, 20)
setPadding(dp(12), dp(5), dp(12), dp(5))
})
nodeListView.addView(wrap)
}
if (isTv()) applyTvFocus(nodeListView)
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
                        try { saveNodes(prefs(), snapshot, if (snapshot.isEmpty()) -1 else currentNode.coerceIn(0, snapshot.size - 1)) }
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
            AlertDialog.Builder(this, dialogTheme())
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

    // ===== 局域网导入（TV 打字困难的替代方案）=====
    // 一次性 HTTP 服务：随机端口 + 6 位码，5 分钟有效，导入成功即关。
    // 手机与电视同一 WiFi，手机浏览器打开地址粘贴订阅/JSON 即可。
    @Volatile private var lanServer: ServerSocket? = null
    private fun lanImportDialog() {
        stopLanServer()
        val code = (100000..999999).random().toString()
        val candidates = lanCandidates()
        if (candidates.isEmpty()) {
            Toast.makeText(this, "没找到局域网 IP，先确认电视已连 WiFi/网线", Toast.LENGTH_LONG).show()
            return
        }
        // 绑定 0.0.0.0：WiFi/有线哪个网段进来都能接，不只绑单个 IP
        val server = try {
            ServerSocket(0, 50, java.net.InetAddress.getByName("0.0.0.0"))
        } catch (e: Exception) {
            Toast.makeText(this, "启动导入服务失败：${e.message}", Toast.LENGTH_LONG).show(); return
        }
        lanServer = server
        val port = server.localPort
        val urls = candidates.mapIndexed { i, c ->
            (if (i == 0) "★推荐 " else "　") +
                "[${c.label}${if (c.online) "·能上网" else ""}] http://${c.ip}:$port"
        }.joinToString("\n")
        val dlg = AlertDialog.Builder(this, dialogTheme())
            .setTitle("局域网导入")
            .setMessage("手机和电视连同一网络，手机浏览器打开下面任一地址" +
                "（手机连哪个网段就用哪个，优先★推荐的）：\n\n$urls\n\n" +
                "输入验证码 $code，粘贴 tsubasa:// 订阅或 JSON 点导入。\n" +
                "5 分钟内有效，导入成功自动关闭。节点含密码，只在自己局域网用。")
            .setNegativeButton("关闭") { _, _ -> stopLanServer() }
            .setOnCancelListener { stopLanServer() }
            .show()
        thread(name = "yamabiko-lan-import") {
            try {
                server.soTimeout = 5 * 60 * 1000
                while (!server.isClosed) {
                    val sock = try { server.accept() } catch (_: Exception) { break }
                    thread {
                        try { handleLanClient(sock, code) { ok ->
                            if (ok) handler.post { dlg.dismiss() }
                        } } catch (_: Exception) {}
                    }
                }
            } catch (_: Exception) {
            } finally { stopLanServer() }
        }
    }
    private fun stopLanServer() {
        try { lanServer?.close() } catch (_: Exception) {}
        lanServer = null
    }
    /**
     * 枚举全部接口的 IPv4 候选并排序：排除 loopback/VPN/tun/链路本地，
     * WiFi 与有线都列，当前默认网络且已验证能上网的排最前（LanIpPicker）。
     */
    private fun lanCandidates(): List<LanCandidate> = try {
        // ConnectivityManager：每个接口的传输类型/是否默认网络/能否上网
        data class NetInfo(val wifi: Boolean, val eth: Boolean, val vpn: Boolean,
                           val active: Boolean, val internet: Boolean, val validated: Boolean)
        val byIface = HashMap<String, NetInfo>()
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val active = cm?.activeNetwork
            cm?.allNetworks?.forEach { net ->
                val caps = cm.getNetworkCapabilities(net) ?: return@forEach
                val lp = cm.getLinkProperties(net) ?: return@forEach
                val iface = lp.interfaceName ?: return@forEach
                byIface[iface] = NetInfo(
                    wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                    eth = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
                    vpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                    active = net == active,
                    internet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                    validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED))
            }
        } catch (_: Exception) {}
        val list = NetworkInterface.getNetworkInterfaces().toList().flatMap { ni ->
            val info = byIface[ni.name]
            ni.inetAddresses.toList()
                .filterIsInstance<java.net.Inet4Address>()
                .map { addr ->
                    LanCandidate(
                        iface = ni.name,
                        ip = addr.hostAddress ?: "",
                        isUp = ni.isUp,
                        isLoopback = ni.isLoopback || addr.isLoopbackAddress,
                        isVirtual = ni.isVirtual,
                        // CM 没报到时按接口名兜底识别 WiFi/有线
                        isWifi = info?.wifi ?: ni.name.startsWith("wlan"),
                        isEthernet = info?.eth ?: ni.name.startsWith("eth"),
                        isVpn = info?.vpn ?: false,
                        isActiveNetwork = info?.active ?: false,
                        hasInternet = info?.internet ?: false,
                        isValidated = info?.validated ?: false)
                }
        }
        LanIpPicker.pick(list)
    } catch (_: Exception) { emptyList() }
    private fun handleLanClient(sock: Socket, code: String, done: (Boolean) -> Unit) {
        sock.use { s ->
            s.soTimeout = 15000
            val input = s.getInputStream().bufferedReader(Charsets.UTF_8)
            val requestLine = input.readLine() ?: return
            var contentLength = 0
            while (true) {
                val line = input.readLine() ?: break
                if (line.isEmpty()) break
                if (line.startsWith("Content-Length:", true))
                    contentLength = line.substringAfter(':').trim().toIntOrNull() ?: 0
            }
            fun respond(body: String) {
                val bytes = body.toByteArray(Charsets.UTF_8)
                s.getOutputStream().apply {
                    write(("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n" +
                        "Content-Length: ${bytes.size}\r\nConnection: close\r\n\r\n")
                        .toByteArray(Charsets.UTF_8))
                    write(bytes); flush()
                }
            }
            if (requestLine.startsWith("GET")) {
                respond("<html><head><meta name=viewport content='width=device-width,initial-scale=1'>" +
                    "</head><body style='font-family:sans-serif;padding:16px'>" +
                    "<h3>yamabiko 节点导入</h3><form method=POST action=/import>" +
                    "<p>验证码 <input name=code inputmode=numeric style='font-size:18px'></p>" +
                    "<p><textarea name=data rows=10 style='width:100%' " +
                    "placeholder='粘贴 tsubasa:// 订阅或 JSON'></textarea></p>" +
                    "<p><button style='font-size:18px;padding:10px 24px'>导入</button></p>" +
                    "</form></body></html>")
                return
            }
            if (!requestLine.startsWith("POST")) { respond("bad request"); return }
            val buf = CharArray(contentLength.coerceIn(0, 1_000_000))
            var read = 0
            while (read < buf.size) {
                val n = input.read(buf, read, buf.size - read)
                if (n < 0) break
                read += n
            }
            val params = String(buf, 0, read).split('&').mapNotNull {
                val kv = it.split('=', limit = 2)
                if (kv.size == 2) URLDecoder.decode(kv[0], "UTF-8") to
                    URLDecoder.decode(kv[1], "UTF-8") else null
            }.toMap()
            if (params["code"]?.trim() != code) {
                respond("<html><body style='font-family:sans-serif;padding:16px'>" +
                    "<h3>验证码不对</h3><a href=/>返回重试</a></body></html>")
                return
            }
            val data = params["data"].orEmpty()
            handler.post { doImport(data) }
            respond("<html><body style='font-family:sans-serif;padding:16px'>" +
                "<h3>已发送到电视，请看电视上的导入结果</h3></body></html>")
            stopLanServer()
            done(true)
        }
    }

    /** 导入节点：自动识别 JSON / tsubasa:// 订阅，追加到列表，同名自动改名。 */
    private fun importNodesDialog() {
        val input = EditText(this).apply {
            hint = "粘贴 JSON / tsubasa:// 链接 / 订阅文本"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 6; maxLines = 14
        }
        AlertDialog.Builder(this, dialogTheme())
            .setTitle("导入节点")
            .setMessage("支持 JSON、tsubasa:// 单条/多行/混排文本（说明文字里混链接也能抽）、base64 包裹、Bettbox YAML。导入前先确认，确认框隐藏密码。")
            .setView(input)
            .setPositiveButton("导入") { _, _ -> doImport(input.text.toString()) }
            .setNegativeButton("取消", null)
            .show()
    }

    /** 导入入口：自动识别 JSON / Bettbox YAML / tsubasa:// 订阅（含混排），
     *  解析后进确认框（隐藏密码），确认才落列表。 */
    private fun doImport(raw: String) {
        try {
            val text = raw.trim()
            if (text.isEmpty()) { Toast.makeText(this, "导入失败：内容为空", Toast.LENGTH_LONG).show(); return }
            when {
                text.startsWith("[") || text.startsWith("{") -> {
                    val arr: org.json.JSONArray = if (text.startsWith("["))
                        org.json.JSONArray(text)
                    else org.json.JSONObject(text).optJSONArray("nodes")
                        ?: throw IllegalArgumentException("JSON 里没有 nodes 数组")
                    val parsed = mutableListOf<Node>(); var skipped = 0
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i)
                        if (o == null) { skipped++; continue }
                        val n = Node.fromJson(o)
                        if (n.server.isBlank()) { skipped++; continue }
                        n.latencyMs = -1; n.latencyKind = ""
                        parsed.add(n)
                    }
                    if (parsed.isEmpty()) {
                        Toast.makeText(this, "导入失败：$skipped 条无效（缺服务器地址）",
                            Toast.LENGTH_LONG).show(); return
                    }
                    confirmImport(parsed, skipped)
                }
                text.contains("type: tsubasa") || text.contains("type:tsubasa") -> {
                    val parsed = MihomoYaml.parseProxies(text).map { it.toNode() }
                    if (parsed.isEmpty()) {
                        Toast.makeText(this, "导入失败：YAML 里没有可识别的 tsubasa 节点",
                            Toast.LENGTH_LONG).show(); return
                    }
                    confirmImport(parsed, 0)
                }
                else -> {
                    val (parsed, failed) = ShareLink.parseSubscription(text)
                    if (parsed.isEmpty()) {
                        Toast.makeText(this,
                            "导入失败：没有可识别的 tsubasa:// 节点（失败 $failed 条）",
                            Toast.LENGTH_LONG).show(); return
                    }
                    confirmImport(parsed.map { it.toNode() }, failed)
                }
            }
        } catch (e: Exception) {
            Toast.makeText(this, "导入失败：${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    /** v33 导入确认：只显示节点名/服务器/模式，密码隐藏不显示。
     *  与已有节点同服务器（server+port）时给选择：替换旧节点（保留旧
     *  延迟，密码用导入自带的）或全部追加；无重复直接确认导入。 */
    private fun confirmImport(incoming: List<Node>, failed: Int, fromDeepLink: Boolean = false) {
        try { persistEditor() } catch (_: Exception) {}
        val existingKeys = nodes.map { NodeModeLogic.serverKey(it.server, it.port) }
        val incomingKeys = incoming.map { NodeModeLogic.serverKey(it.server, it.port) }
        val dup = ImportMergeLogic.duplicateCount(existingKeys, incomingKeys)
        val lines = incoming.take(12).joinToString("\n") { n ->
            "· ${n.name.ifBlank { "导入节点" }}  ${n.server}:${n.port}  " +
                NodeModeLogic.badgeText(n.look, n.obfs, n.lookName)
        } + if (incoming.size > 12) "\n…等共 ${incoming.size} 个" else ""
        val msg = (if (fromDeepLink) "通过链接导入节点：\n" else "将导入 ${incoming.size} 个节点：\n") +
            lines + "\n密码：••••••（已隐藏，导入节点自带）" +
            if (failed > 0) "\n另有 $failed 条无法识别，将跳过。" else "" +
            if (dup > 0) "\n其中 $dup 个与已有节点同服务器，可替换旧节点（保留延迟）或全部追加。" else ""
        val builder = AlertDialog.Builder(this, dialogTheme())
            .setTitle("确认导入")
            .setMessage(msg)
            .setNegativeButton("取消", null)
        if (dup > 0) {
            builder.setPositiveButton("替换同服务器旧节点") { _, _ ->
                applyImport(incoming, failed, replaceSame = true)
            }
            builder.setNeutralButton("全部追加") { _, _ ->
                applyImport(incoming, failed, replaceSame = false)
            }
        } else {
            builder.setPositiveButton("导入") { _, _ ->
                applyImport(incoming, failed, replaceSame = false)
            }
        }
        builder.show()
    }

    /** 落导入：按 ImportMergeLogic 计划替换/追加；替换保留旧节点延迟，
     *  追加同名自动改名。当前节点被替换且连接中则重连生效。 */
    private fun applyImport(incoming: List<Node>, failed: Int, replaceSame: Boolean) {
        val existingKeys = nodes.map { NodeModeLogic.serverKey(it.server, it.port) }
        val incomingKeys = incoming.map { NodeModeLogic.serverKey(it.server, it.port) }
        val plan = ImportMergeLogic.plan(existingKeys, incomingKeys, replaceSame)
        var added = 0; var replaced = 0; var currentReplaced = false
        for ((idx, n) in incoming.withIndex()) {
            when (val action = plan[idx]) {
                is ImportAction.Replace -> {
                    val old = nodes[action.existingIndex]
                    n.latencyMs = old.latencyMs; n.latencyKind = old.latencyKind
                    if (n.name.isBlank()) n.name = old.name
                    nodes[action.existingIndex] = n
                    if (action.existingIndex == currentNode) currentReplaced = true
                    replaced++
                }
                ImportAction.Append -> {
                    var name = n.name.ifBlank { "导入节点" }
                    if (nodes.any { it.name == name }) {
                        var k = 2
                        while (nodes.any { it.name == "$name-$k" }) k++
                        name = "$name-$k"
                    }
                    n.name = name
                    nodes.add(n); added++
                }
            }
        }
        if (currentNode !in nodes.indices && nodes.isNotEmpty()) currentNode = 0
        loadEditor()
        saveNodes(prefs(), nodes, currentNode)
        refreshNodeList()
        Toast.makeText(this,
            "导入完成：新增 $added 个" +
                (if (replaced > 0) "，替换同服务器 $replaced 个" else "") +
                (if (failed > 0) "，跳过失败 $failed 条" else ""),
            Toast.LENGTH_LONG).show()
        if (currentReplaced && YamabikoVpnService.running) {
            Toast.makeText(this, "当前节点已被替换，自动重连生效", Toast.LENGTH_SHORT).show()
            startVpn()
        }
    }

    /** v33 一键批量旧 look 转 plain：确认后全部 look 节点转 plain
     *  （obfs 保持关、look 域名保留）；当前节点被转且连接中自动重连。 */
    private fun convertLookBatch() {
        try { persistEditor() } catch (_: Exception) {}
        val lookNodes = nodes.filter { NodeModeLogic.isLook(it.look) }
        if (lookNodes.isEmpty()) {
            Toast.makeText(this, "没有 look 节点，无需转换", Toast.LENGTH_SHORT).show(); return
        }
        AlertDialog.Builder(this, dialogTheme())
            .setTitle("批量转 plain")
            .setMessage("把 ${lookNodes.size} 个 look 节点转成 plain？\n" +
                lookNodes.take(10).joinToString("\n") { "· ${it.name}（${it.lookName}）" } +
                "\n转后 obfs 保持关、look 域名保留，密码不变。" +
                if (YamabikoVpnService.running &&
                    nodes.getOrNull(currentNode)?.let { NodeModeLogic.isLook(it.look) } == true)
                    "\n当前连接节点在其中，转完自动重连。" else "")
            .setPositiveButton("全部转 plain") { _, _ ->
                var changed = 0; var currentChanged = false
                for ((i, n) in nodes.withIndex()) {
                    if (NodeModeLogic.isLook(n.look)) {
                        n.look = "none"; n.obfs = false; changed++
                        if (i == currentNode) currentChanged = true
                    }
                }
                loadEditor()
                saveNodes(prefs(), nodes, currentNode)
                refreshNodeList()
                DiagLog.init(this); DiagLog.log("批量 look 转 plain：$changed 个")
                Toast.makeText(this, "已把 $changed 个 look 节点转成 plain",
                    Toast.LENGTH_LONG).show()
                if (currentChanged && YamabikoVpnService.running) startVpn()
            }
            .setNegativeButton("取消", null)
            .show()
    }

    /** v33 诊断面板脱敏文本：节点名+模式、paths、流量、出口、最近重连；
     *  不含密码/服务器地址/完整链接。 */
    private fun diagPanelText(): String {
        val cur = nodes.getOrNull(currentNode)
        val reasonAt = if (YamabikoVpnService.lastReconnectAtMs > 0)
            java.text.SimpleDateFormat("MM-dd HH:mm:ss", java.util.Locale.US)
                .format(java.util.Date(YamabikoVpnService.lastReconnectAtMs)) else ""
        return DiagPanelLogic.build(
            appVersion = APP_VERSION, coreVersion = CORE_VERSION,
            nodeName = cur?.name ?: "",
            modeBadge = cur?.let { NodeModeLogic.badgeText(it.look, it.obfs, it.lookName) } ?: "—",
            status = YamabikoVpnService.status,
            pathsAlive = YamabikoVpnService.diagPathsAlive,
            pathsTotal = YamabikoVpnService.diagPathsTotal,
            probeOk = YamabikoVpnService.diagProbeOk,
            upTotal = fmtBytes(YamabikoVpnService.upBytes.get()),
            downTotal = fmtBytes(YamabikoVpnService.downBytes.get()),
            upDelta = fmtBytes(YamabikoVpnService.diagUpDelta),
            downDelta = fmtBytes(YamabikoVpnService.diagDownDelta),
            exitIp = exitIp,
            lastReconnectReason = YamabikoVpnService.lastReconnectReason,
            lastReconnectAt = reasonAt,
            autoFastest = prefs().getBoolean("autoSelectFastest", false),
            failover = prefs().getBoolean("failoverEnabled", false),
            blacklistedCount = YamabikoVpnService.blacklistedCount)
    }

    /** 导出全部节点为 tsubasa:// 订阅文本（一行一条，与桌面端互通）。含密码。 */
    private fun exportSubscription() {
        try {
            persistEditor()
            val text = nodes.joinToString("\n") { ShareLink.encode(it.toShare()) }
            showExportDialog("导出订阅（${nodes.size} 个节点）", text, "yamabiko-subscription", "yamabiko-subscription.txt")
        } catch (e: Exception) {
            Toast.makeText(this, "导出失败：${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    /** v33 导出 Bettbox/mihomo YAML（type: tsubasa + select/url-test/
     *  fallback 策略组）。含密码，可复制/分享/存文件。 */
    private fun exportMihomoYaml() {
        if (nodes.isEmpty()) {
            Toast.makeText(this, "暂无节点，先新增或导入", Toast.LENGTH_SHORT).show(); return
        }
        try {
            persistEditor()
            val text = MihomoYaml.export(nodes.map { it.toShare() })
            showExportDialog("导出 Bettbox YAML（${nodes.size} 个节点）", text,
                "yamabiko-bettbox-yaml", "yamabiko-bettbox.yaml")
        } catch (e: Exception) {
            Toast.makeText(this, "导出失败：${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    /** 导出当前节点为一条 tsubasa:// 链接。含密码。 */
    private fun exportCurrentLink() {
        if (nodes.getOrNull(currentNode) == null) {
            Toast.makeText(this, "暂无节点，先新增或导入", Toast.LENGTH_SHORT).show(); return
        }
        try {
            persistEditor()
            val text = ShareLink.encode(nodes[currentNode].toShare())
            showExportDialog("当前节点链接（${nodes[currentNode].name}）", text, "yamabiko-node-link")
        } catch (e: Exception) {
            Toast.makeText(this, "导出失败：${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun showExportDialog(title: String, text: String, clipLabel: String,
                                 fileName: String = "yamabiko-export.txt") {
        val input = EditText(this).apply {
            setText(text); setSelectAllOnFocus(true)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 4; maxLines = 14
        }
        AlertDialog.Builder(this, dialogTheme())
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
            .setNegativeButton("存文件") { _, _ ->
                pendingExportText = text
                try {
                    val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "text/plain"
                        putExtra(Intent.EXTRA_TITLE, fileName)
                    }
                    startActivityForResult(intent, 42)
                } catch (e: Exception) {
                    Toast.makeText(this, "打开存文件失败：${e.message}", Toast.LENGTH_LONG).show()
                }
            }
            .show()
    }

    /** v15 仪表盘点节点：弹出节点选择（与代理页同风格的卡片列表），
     *  点选走现有 selectNode（连接中自动重连），取消不切换。 */
    private fun showNodePicker() {
        if (nodes.isEmpty()) {
            Toast.makeText(this, "还没有节点，先到代理页新增", Toast.LENGTH_SHORT).show()
            return
        }
        val list = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(8))
        }
        val scroll = ScrollView(this).apply { addView(list) }
        val dialog = AlertDialog.Builder(this, dialogTheme())
            .setTitle("选择节点")
            .setView(scroll)
            .setNeutralButton("测延迟") { _, _ -> testLatencies() }
            .setPositiveButton("去代理页") { _, _ -> switchPage(2) }
            .setNegativeButton("取消", null)
            .create()
        for ((i, n) in nodes.withIndex()) {
            val selected = i == currentNode
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
                background = rounded(cCard, 24, if (selected) cTeal else cChip,
                    if (selected) 2 else 1)
                elevation = dp(2).toFloat()
                setPadding(dp(18), dp(14), dp(18), dp(14))
                layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
                    bottomMargin = dp(10) }
                isClickable = true
                setOnClickListener {
                    dialog.dismiss()
                    selectNode(i, restartIfRunning = true)
                }
            }
            row.addView(TextView(this).apply {
                text = if (selected) "●" else "○"; textSize = 18f
                setTextColor(if (selected) cTeal else cMuted)
                layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply {
                    rightMargin = dp(14) }
            })
            val col = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)
            }
            col.addView(TextView(this).apply {
                text = n.name + if (selected) "（当前）" else ""
                textSize = 16f; setTextColor(cInk)
                typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            })
            col.addView(mutedText("${n.server}:${n.port}", 13f))
            col.addView(modeBadge(n))
            row.addView(col)
            val (label, color) = latencyLabel(n)
            row.addView(TextView(this).apply {
                text = label; textSize = 13f; setTextColor(color)
                background = rounded(cChip, 20)
                setPadding(dp(12), dp(5), dp(12), dp(5))
            })
            if (isTv()) { row.isFocusable = true }
            list.addView(row)
        }
        dialog.show()
        if (isTv()) applyTvFocus(list)
    }


    /** 节点卡片手势（v24 修单击点不动：旧实现 postAtTime 传 epoch 毫秒，
     *  Handler 要 uptime 毫秒，回调排到极远未来永不触发）。
     *  单击立即切换、长按编辑、左滑露出删除；横向拖动占优时禁止父级滚动拦截。 */
    private fun attachNodeGestures(row: View, index: Int) {
        if (isTv()) {
            // TV 无触摸：OK 键切换，长按 OK 编辑；删除走「删除当前节点」按钮
            row.isClickable = true; row.isFocusable = true
            row.setOnClickListener { selectNode(index, restartIfRunning = true) }
            row.setOnLongClickListener { editNodeDialog(index); true }
            return
        }
        var downX = 0f; var downY = 0f; var downMs = 0L
        var dragging = false; var longFired = false
        val reveal = dp(96).toFloat()
        row.setOnTouchListener { v, e ->
            when (e.actionMasked) {
                android.view.MotionEvent.ACTION_DOWN -> {
                    downX = e.rawX; downY = e.rawY; dragging = false; longFired = false
                    downMs = android.os.SystemClock.uptimeMillis()
                    handler.postAtTime({
                        if (!dragging && v.translationX > -dp(8)) {
                            longFired = true; editNodeDialog(index)
                        }
                    }, "nodeLong$index", downMs + 500)
                    true
                }
                android.view.MotionEvent.ACTION_MOVE -> {
                    val dx = e.rawX - downX
                    val dy = e.rawY - downY
                    if (!dragging && kotlin.math.abs(dx) > dp(12) &&
                        kotlin.math.abs(dx) > kotlin.math.abs(dy) * 1.5f) {
                        dragging = true
                        handler.removeCallbacksAndMessages("nodeLong$index")
                        v.parent?.requestDisallowInterceptTouchEvent(true)
                    }
                    if (dragging) v.translationX = dx.coerceIn(-reveal, 0f)
                    true
                }
                android.view.MotionEvent.ACTION_UP,
                android.view.MotionEvent.ACTION_CANCEL -> {
                    handler.removeCallbacksAndMessages("nodeLong$index")
                    v.parent?.requestDisallowInterceptTouchEvent(false)
                    val dx = e.rawX - downX
                    if (dragging) {
                        v.animate().translationX(
                            if (dx < -reveal / 2) -reveal else 0f).setDuration(160).start()
                    } else if (e.actionMasked == android.view.MotionEvent.ACTION_UP && !longFired) {
                        if (v.translationX < -dp(8)) {
                            v.animate().translationX(0f).setDuration(160).start()
                        } else {
                            selectNode(index, restartIfRunning = true)
                        }
                    }
                    true
                }
                else -> false
            }
        }
    }

    /** 左滑删除确认：当前连接中的节点阻止删除（先断开）；允许删到零个，
     *  删空后 currentNode=-1 显示无节点状态。 */
    private fun confirmDeleteNode(index: Int) {
        if (index !in nodes.indices) return
        if (index == currentNode && YamabikoVpnService.running) {
            Toast.makeText(this, "「${nodes[index].name}」正在连接中，先断开再删除",
                Toast.LENGTH_LONG).show(); return
        }
        AlertDialog.Builder(this, dialogTheme())
            .setTitle("删除节点")
            .setMessage("确定删除「${nodes[index].name}」（${nodes[index].server}:${nodes[index].port}）？")
            .setPositiveButton("删除") { _, _ ->
                val sizeBefore = nodes.size
                nodes.removeAt(index)
                currentNode = currentAfterDelete(sizeBefore, index, currentNode)
                loadEditor()
                saveNodes(prefs(), nodes, currentNode)
                refreshNodeList()
                Toast.makeText(this, "已删除节点", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("取消") { _, _ -> refreshNodeList() }
            .setOnCancelListener { refreshNodeList() }
            .show()
    }

    /** v15 节点编辑弹窗（长按打开）：字段同节点配置；改当前连接节点参数自动重连。 */
    private fun editNodeDialog(index: Int) {
        if (index !in nodes.indices) return
        val n = nodes[index]
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), dp(8))
        }
        fun field(label: String, value: String, numeric: Boolean = false,
                  secret: Boolean = false): EditText {
            body.addView(mutedText(label).apply { setPadding(0, dp(8), 0, dp(4)) })
            val e = EditText(this).apply {
                setText(value); textSize = 15f; setTextColor(cInk)
                setHintTextColor(cMuted)
                background = rounded(cBg, 14)
                setPadding(dp(14), dp(10), dp(14), dp(10))
                layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)
                inputType = when {
                    secret -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                    numeric -> InputType.TYPE_CLASS_NUMBER
                    else -> InputType.TYPE_CLASS_TEXT
                }
            }
            body.addView(e)
            return e
        }
        fun switchRow(label: String, value: Boolean): Switch {
            val s = Switch(this).apply {
                text = label; isChecked = value; textSize = 15f; setTextColor(cInk)
                setPadding(0, dp(8), 0, dp(8))
            }
            body.addView(s)
            return s
        }
        val fName = field("节点名称", n.name)
        val fServer = field("服务器地址", n.server)
        val fPort = field("端口", n.port, numeric = true)
        val fPassword = field("密码", n.password, secret = true)
        val fTun = field("隧道地址 (tun-addr)", n.tunAddr)
        val fPaths = field("多路径数 (paths)", n.paths, numeric = true)
        val fFec = switchRow("FEC 前向纠错", n.fec)
        val fObfs = switchRow("obfs 混淆", n.obfs && n.look != "quic")
        val fLook = switchRow("look quic 伪装（与 obfs 互斥）", n.look == "quic")
        val fLookName = field("look 域名 (look-name / sni)", n.lookName)
        val fAlso = field("备用地址 also（双地址，逗号分隔 IP，可空）", n.also)
        body.addView(mutedText("look 与 obfs 互斥：开 look quic 自动关并禁用 obfs。", 12f))
        fun syncDialogLook() {
            if (fLook.isChecked) fObfs.isChecked = false
            fObfs.isEnabled = !fLook.isChecked
            fLookName.isEnabled = fLook.isChecked
        }
        fLook.setOnCheckedChangeListener { _, _ -> syncDialogLook() }
        syncDialogLook()
        val fChina = switchRow("国内直连分流（关=全局）", n.chinaDirect)
        val fStreams = switchRow("streams（TCP 走流）", n.streams)
        val scroll = ScrollView(this).apply { addView(body) }
        AlertDialog.Builder(this, dialogTheme())
            .setTitle("编辑节点")
            .setView(scroll)
            .setPositiveButton("保存") { _, _ ->
                val oldConn = listOf(n.server, n.port, n.password, n.tunAddr, n.paths,
                    n.fec.toString(), n.obfs.toString(), n.chinaDirect.toString(), n.streams.toString(),
                    n.look, n.lookName, n.also)
                n.name = fName.text.toString().trim().ifEmpty { "节点" }
                n.server = fServer.text.toString().trim()
                n.port = fPort.text.toString().trim()
                n.password = fPassword.text.toString()
                n.tunAddr = fTun.text.toString().trim()
                n.paths = fPaths.text.toString().trim()
                n.fec = fFec.isChecked
                n.chinaDirect = fChina.isChecked
                n.streams = fStreams.isChecked
                n.look = if (fLook.isChecked) "quic" else "none"
                n.lookName = fLookName.text.toString().trim().ifEmpty { "www.fastly.com" }
                n.also = fAlso.text.toString().trim()
                n.obfs = if (fLook.isChecked) false else fObfs.isChecked
                val newConn = listOf(n.server, n.port, n.password, n.tunAddr, n.paths,
                    n.fec.toString(), n.obfs.toString(), n.chinaDirect.toString(), n.streams.toString(),
                    n.look, n.lookName, n.also)
                saveNodes(prefs(), nodes, currentNode)
                if (index == currentNode) loadEditor()
                refreshNodeList()
                if (index == currentNode && YamabikoVpnService.running && oldConn != newConn) {
                    Toast.makeText(this, "连接参数已改，自动重连生效", Toast.LENGTH_SHORT).show()
                    startVpn()
                } else {
                    Toast.makeText(this, "已保存节点 ${n.name}", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun selectNode(i: Int, restartIfRunning: Boolean, auto: Boolean = false) {
        // v33：手动点选且任一自动开关开着 -> 本次会话不再自动选/切
        // （不打扰，不关开关本身；下次打开 App 恢复）。自动选走 auto=true。
        if (!auto && (prefs().getBoolean("autoSelectFastest", false) ||
                prefs().getBoolean("failoverEnabled", false)) &&
            !prefs().getBoolean("autoSelectSessionOff", false)) {
            prefs().edit().putBoolean("autoSelectSessionOff", true).apply()
            Toast.makeText(this, "已手动选节点，本次不再自动切换", Toast.LENGTH_SHORT).show()
        }
        if (i !in nodes.indices) return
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
        val copy = nodes.getOrNull(currentNode)?.copy(name = "新节点${nodes.size + 1}")
            ?: defaultNode("新节点1")
        nodes.add(copy)
        currentNode = nodes.size - 1
        loadEditor()
        saveNodes(prefs(), nodes, currentNode)
        refreshNodeList()
        Toast.makeText(this, "已新增 ${copy.name}，改好地址密码后启动", Toast.LENGTH_SHORT).show()
    }

    private fun deleteNode() {
        if (nodes.getOrNull(currentNode) == null) {
            Toast.makeText(this, "暂无节点可删除", Toast.LENGTH_SHORT).show(); return
        }
        if (YamabikoVpnService.running) {
            Toast.makeText(this, "「${nodes[currentNode].name}」正在连接中，先断开再删除",
                Toast.LENGTH_LONG).show(); return
        }
        val sizeBefore = nodes.size; val deletedIndex = currentNode
        val removed = nodes.removeAt(currentNode)
        currentNode = currentAfterDelete(sizeBefore, deletedIndex, currentNode)
            .let { if (nodes.isEmpty()) -1 else it.coerceIn(0, nodes.size - 1) }
        loadEditor()
        saveNodes(prefs(), nodes, currentNode)
        refreshNodeList()
        Toast.makeText(this, "已删除 ${removed.name}" +
            if (nodes.isEmpty()) "，暂无节点" else "", Toast.LENGTH_SHORT).show()
    }

    /** 编辑区快照 -> 共享配置构建（与服务断流切换同一份逻辑）。 */
    private fun buildConfig(): String {
        val snapshot = Node(
            name = nodeName.text.toString().trim().ifEmpty { "exit" },
            server = server.text.toString(), port = port.text.toString(),
            password = password.text.toString(), tunAddr = tunAddr.text.toString(),
            paths = paths.text.toString(), fec = fec.isChecked,
            obfs = obfs.isChecked, chinaDirect = chinaDirect.isChecked,
            streams = streams.isChecked,
            look = if (look.isChecked) "quic" else "none",
            lookName = lookName.text.toString(), also = also.text.toString())
        return buildNodeConfig(snapshot, isTv())
    }

    /** v26 连接前自动选最快：并行快速测全部节点（ping 1 包/TCP 1 次，
     *  单节点约 2 秒内），选延迟最低且连通的切换后连接；
     *  全失败用当前节点并提示。结果写回节点延迟供列表与断流切换排序。 */
    private fun autoSelectThenConnect() {
        if (autoSelecting) return
        try { persistEditor() } catch (_: Exception) {}
        autoSelecting = true
        Toast.makeText(this, "正在测全部节点，选最快的…", Toast.LENGTH_SHORT).show()
        val snapshot = nodes.toList()
        thread(name = "yamabiko-autoselect") {
            val lat = LongArray(snapshot.size) { -2L }
            val pool = java.util.concurrent.Executors.newFixedThreadPool(
                snapshot.size.coerceIn(1, 12))
            try {
                val futures = snapshot.mapIndexed { i, n ->
                    pool.submit {
                        val (ms, kind) = try { measureLatencyQuick(n.server) }
                            catch (_: Exception) { -2L to "超时" }
                        lat[i] = ms; n.latencyMs = ms; n.latencyKind = kind
                    }
                }
                futures.forEach {
                    try { it.get(6, java.util.concurrent.TimeUnit.SECONDS) }
                    catch (_: Exception) {}
                }
            } catch (_: Exception) {
            } finally { pool.shutdownNow() }
            val pick = AutoSelectLogic.pickFastest(lat.toList())
            handler.post {
                try {
                    if (pick != null && pick in nodes.indices) {
                        if (pick != currentNode) {
                            currentNode = pick; loadEditor()
                        }
                        saveNodes(prefs(), nodes, currentNode)
                        refreshNodeList()
                        Toast.makeText(this,
                            "已选最快节点 ${nodes[pick].name}（${lat[pick]}ms）",
                            Toast.LENGTH_SHORT).show()
                    } else {
                        saveNodes(prefs(), nodes, currentNode)
                        refreshNodeList()
                        Toast.makeText(this, "全部节点测速失败，用当前节点连接",
                            Toast.LENGTH_LONG).show()
                    }
                } catch (_: Exception) {}
                // autoSelecting 保持 true 穿过 saveAndConnect 防递归选节点
                try { saveAndConnect() } finally { autoSelecting = false }
            }
        }
    }

    /** 快速延迟：ping 1 包（1 秒超时），失败回退 TCP 1 次（1.5 秒）。
     *  只为选最快排序，不追求精确；精确测走「测试延迟」按钮。 */
    private fun measureLatencyQuick(serverRaw: String): Pair<Long, String> {
        val host = serverRaw.trim().removePrefix("[").removeSuffix("]")
        if (host.isEmpty()) return -2L to "超时"
        val isV6 = host.contains(':')
        val bin = if (isV6) "/system/bin/ping6" else "/system/bin/ping"
        try {
            val proc = ProcessBuilder(bin, "-c", "1", "-W", "1", host)
                .redirectErrorStream(true).start()
            val out = StringBuffer()
            val reader = thread(name = "yamabiko-ping-quick") {
                try { proc.inputStream.bufferedReader().forEachLine { out.append(it).append('\n') } }
                catch (_: Exception) {}
            }
            if (!proc.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) proc.destroyForcibly()
            reader.join(1000)
            Regex("time[=<]([0-9.]+)\\s*ms").find(out)?.let {
                return it.groupValues[1].toDouble().toLong().coerceAtLeast(1) to "ICMP"
            }
        } catch (_: Exception) {}
        // TCP 回退：绑底层网络，连 443 一次
        return try {
            val net = directNetwork()
            val addr = (if (net != null) net.getAllByName(host).firstOrNull()
                else java.net.InetAddress.getByName(host)) ?: return -2L to "超时"
            val sock: Socket = net?.socketFactory?.createSocket() ?: Socket()
            val t0 = System.nanoTime()
            sock.connect(InetSocketAddress(addr, 443), 1500)
            val ms = ((System.nanoTime() - t0) / 1_000_000).coerceAtLeast(1)
            sock.close()
            ms to "TCP"
        } catch (_: Exception) { -2L to "超时" }
    }

    private fun saveAndConnect() {
        if (nodes.getOrNull(currentNode) == null) {
            Toast.makeText(this, "暂无节点，先到代理页新增或导入", Toast.LENGTH_LONG).show(); return
        }
        // v26：自动开关开且本次未手动选过 -> 连接前并行快速测全部节点，
        // 选最快的再连；关/手动过/单节点行为与 v25 完全一致。
        if (FailoverLogic.initialPickAllowed(
                prefs().getBoolean("autoSelectFastest", false),
                prefs().getBoolean("autoSelectSessionOff", false)) &&
            nodes.size > 1 && !YamabikoVpnService.running && !autoSelecting) {
            autoSelectThenConnect(); return
        }
        persistEditor(); refreshNodeList()
        getSharedPreferences("config", MODE_PRIVATE).edit()
            .putString("server", server.text.toString().trim())
            .putString("port", port.text.toString().trim())
            .putString("password", password.text.toString())
            .putString("tunAddr", tunAddr.text.toString().trim())
            .putString("paths", paths.text.toString().trim())
            .putBoolean("fec", fec.isChecked)
            .putBoolean("obfs", !look.isChecked && obfs.isChecked)
            .putBoolean("chinaDirect", chinaDirect.isChecked)
            .putBoolean("streams", streams.isChecked)
            .putString("look", if (look.isChecked) "quic" else "none")
            .putString("lookName", lookName.text.toString().trim().ifEmpty { "www.fastly.com" })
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
        if (requestCode == 42 && resultCode == RESULT_OK) {
            val uri = data?.data
            if (uri == null) return
            try {
                contentResolver.openOutputStream(uri)?.use {
                    it.write(pendingExportText.toByteArray(Charsets.UTF_8))
                } ?: throw IllegalStateException("无法打开文件")
                Toast.makeText(this, "已存文件（含密码，勿外泄）", Toast.LENGTH_SHORT).show()
            } catch (e: Exception) {
                Toast.makeText(this, "存文件失败：${e.message}", Toast.LENGTH_LONG).show()
            } finally { pendingExportText = "" }
        }
    }

    private fun startVpn() {
        val cur = nodes.getOrNull(currentNode)
        if (cur == null) {
            Toast.makeText(this, "暂无节点，先到代理页新增或导入", Toast.LENGTH_LONG).show(); return
        }
        val intent = Intent(this, YamabikoVpnService::class.java)
            .putExtra("config", buildConfig())
            .putExtra("server", cur.name + " " + server.text.toString().trim() + ":" + port.text.toString().trim())
        startForegroundService(intent)
    }

    private fun stopVpn() {
        startService(Intent(this, YamabikoVpnService::class.java)
            .setAction(YamabikoVpnService.ACTION_STOP))
    }
}
