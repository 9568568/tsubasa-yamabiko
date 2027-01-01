// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package io.github.afk_in_rl.yamabiko

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import android.util.AtomicFile
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.util.Locale
import java.util.concurrent.Executors
import mobile.Answer
import mobile.Mobile

/** The configuration: this application's, which no other can read. */
val Context.kept get() = File(filesDir, "yamabiko.toml")

/** The panel, and what it asks of the application around it (gui/lib/phone.dart). */
class Panel : FlutterActivity() {
  private lateinit var channel: MethodChannel
  private var greeted = false
  private var line: String? = null // that the application was opened by, before the panel was there
  private var asked: MethodChannel.Result? = null // for the VPN, while the system asks whether it may be
  private var listed: MethodChannel.Result? = null // for the applications, likewise
  private val hears = { now: List<String> -> channel.invokeMethod("vpn", now) }

  override fun configureFlutterEngine(engine: FlutterEngine) {
    super.configureFlutterEngine(engine)
    channel = MethodChannel(engine.dartExecutor.binaryMessenger, "yamabiko")
    channel.setMethodCallHandler(::answer)
    Vpn.changed = hears
    if (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY == 0) line = intent.dataString
  }

  override fun cleanUpFlutterEngine(engine: FlutterEngine) {
    if (Vpn.changed === hears) Vpn.changed = {} // opened again at once, another panel is there before this one goes
    super.cleanUpFlutterEngine(engine)
  }

  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    val opened = intent.dataString ?: return
    if (greeted) channel.invokeMethod("opened", opened) else line = opened
  }

  private fun answer(call: MethodCall, result: MethodChannel.Result) {
    fun of(name: String) = call.argument<String>(name) ?: ""
    when (call.method) {
      "hello" -> {
        greeted = true
        result.success(
            mapOf(
                "folder" to filesDir.path,
                "name" to (Settings.Global.getString(contentResolver, "device_name") ?: Build.MODEL),
                "home" to Locale.getDefault().country,
                "vpn" to Vpn.now,
                "configured" to kept.exists(),
                "opened" to line))
      }
      "tunnel" -> away(result) { said(Mobile.tunnelControl(of("method"), of("target"), of("body"))) }
      "settings" -> away(result) { said(Mobile.settings(kept.path, of("method"), of("target"), of("body"))) }
      "first" -> away(result) { keep(Mobile.firstConfig(of("pasted"), of("home"))) }
      "apply" -> away(result) { if (Mobile.tunnelRunning()) apply() else null }
      "start" -> {
        val ask = VpnService.prepare(this)
        if (ask == null) begin(result)
        else {
          asked = result
          @Suppress("DEPRECATION") startActivityForResult(ask, MAY)
        }
      }
      "stop" -> {
        Tunnel.end(this)
        result.success(null)
      }
      "apps" ->
          if (hidden()) {
            listed = result
            requestPermissions(arrayOf(LISTED), MAY)
          } else away(result) { Apps(this).all() }
      "icon" -> away(result) { Apps(this).icon(call.arguments as String) }
      "choose" -> {
        Apps(this).choose(of("how"), call.argument<List<String>>("which")!!)
        Tunnel.again(this)
        result.success(null)
      }
      "open" ->
          result.success(
              runCatching { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(call.arguments as String))) }.isSuccess)
      else -> result.notImplemented()
    }
  }

  private fun begin(result: MethodChannel.Result) {
    startForegroundService(Intent(this, Tunnel::class.java))
    result.success(null)
  }

  @Deprecated("of the platform's Activity, which FlutterActivity is")
  override fun onActivityResult(what: Int, how: Int, data: Intent?) {
    if (what != MAY) return super.onActivityResult(what, how, data)
    val result = asked ?: return
    asked = null
    if (how == RESULT_OK) begin(result) else result.error("start", getString(R.string.denied), null)
  }

  /** Whether this is a phone that shows an application the others only when the person lets it, and that has not been. */
  private fun hidden() =
      runCatching { packageManager.getPermissionInfo(LISTED, 0) }.isSuccess &&
          checkSelfPermission(LISTED) != PackageManager.PERMISSION_GRANTED

  override fun onRequestPermissionsResult(what: Int, asked: Array<String>, how: IntArray) {
    super.onRequestPermissionsResult(what, asked, how)
    away(listed ?: return) { Apps(this).all() }
    listed = null
  }

  /** Does what may take a while beside the panel: a question may wait for news. */
  private fun away(result: MethodChannel.Result, what: () -> Any?) =
      others.execute {
        val did = runCatching(what)
        runOnUiThread {
          did.fold({ result.success(it) }, { result.error("core", it.message, null) })
        }
      }

  private fun said(answer: Answer) = mapOf("status" to answer.status.toInt(), "body" to (answer.body ?: ByteArray(0)))

  private fun keep(text: String): Any? {
    val file = AtomicFile(kept)
    val out = file.startWrite()
    out.write(text.toByteArray())
    file.finishWrite(out)
    return null
  }

  /** Has the tunnel that runs go by the configuration as it is now, and returns what of it waits for the next start. */
  private fun apply(): String {
    val answer = Mobile.tunnelControl("POST", "/take", kept.readText())
    val words = String(answer.body ?: ByteArray(0))
    check(answer.status < 300) { words }
    return words
  }

  private companion object {
    const val MAY = 1
    const val LISTED = "com.android.permission.GET_INSTALLED_APPS"
    val others = Executors.newCachedThreadPool()
  }
}
