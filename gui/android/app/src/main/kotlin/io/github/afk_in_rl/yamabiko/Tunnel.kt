// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package io.github.afk_in_rl.yamabiko

import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.system.OsConstants
import java.util.concurrent.Executors
import kotlin.concurrent.thread
import mobile.Mobile
import mobile.PacketFlow
import org.json.JSONArray
import org.json.JSONObject

/** How the VPN is and, where it has ended by itself, why; as the panel has it. */
object Vpn {
  private val main = Handler(Looper.getMainLooper())
  @Volatile
  var now = listOf("off", "")
    private set

  var changed: (List<String>) -> Unit = {}

  fun isNow(state: String, why: String = "") {
    now = listOf(state, why)
    main.post { changed(now) }
  }
}

/**
 * The system's VPN service for yamabiko. The Go core (package mobile) says what the adapter is to have, the system
 * makes it, and the core reads and writes it: the tunnel, the names, the streams and the lanes are the core's.
 */
class Tunnel : VpnService(), PacketFlow {
  private val turns = Executors.newSingleThreadExecutor() // one adapter after another, as the core wants them
  private val networks by lazy { getSystemService(ConnectivityManager::class.java) }
  private var wanted = ""
  private var last = 0 // of the starts
  private var begun = false // until it has ended
  private var latched = false // a start that came while it was ending
  @Volatile private var over = false // the person has turned it off, or the system

  override fun onStartCommand(intent: Intent?, flags: Int, id: Int): Int {
    last = id
    if (intent?.action == END) {
      end()
      return START_NOT_STICKY
    }
    startForeground(1, notice())
    if (!begun) begin() // the system may ask as well, where it is to be always on
    else if (intent?.action == AGAIN) again()
    else if (over) latched = true
    return START_STICKY
  }

  private fun begin() {
    begun = true
    over = false
    startService(Intent(this, Wake::class.java))
    Vpn.isNow("starting")
    networks.registerDefaultNetworkCallback(moves)
    turns.execute {
      try {
        adapt(Mobile.startTunnel(kept.readText(), filesDir.path, this))
        if (over) Mobile.stopTunnel() // while it began
        else Vpn.isNow("on")
        thread { hasEnded(Mobile.awaitEnd()) }
      } catch (e: Exception) {
        Mobile.stopTunnel()
        hasEnded(e.message ?: e.toString())
      }
    }
  }

  private fun hasEnded(why: String) {
    Handler(mainLooper).post {
      begun = false
      networks.unregisterNetworkCallback(moves)
      Vpn.isNow("off", if (over) "" else why)
      if (latched) {
        latched = false
        begin()
      } else {
        stopService(Intent(this, Wake::class.java))
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf(last) // unless another start is on its way
      }
    }
  }

  private fun end() {
    latched = false
    if (!begun) return stopSelf(last)
    if (over) return
    over = true
    Vpn.isNow("stopping")
    thread { Mobile.stopTunnel() }
  }

  override fun onRevoke() = end()

  override fun onDestroy() {
    end()
    super.onDestroy()
  }

  /** The way out is another: the core hears it from here, and nobody else. */
  private val moves =
      object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = Mobile.networkChanged()

        override fun onLost(network: Network) = Mobile.networkChanged()

        override fun onLinkPropertiesChanged(network: Network, now: LinkProperties) = Mobile.networkChanged()
      }

  /** Has the system make the adapter that is wanted, in place of the one there is, and gives it to the core. */
  private fun adapt(wanted: String) {
    this.wanted = wanted
    val of = JSONObject(wanted)
    val adapter = Builder().setMtu(of.getInt("mtu")).addAddress(of.getString("address"), of.getInt("prefix"))
    Apps(this).into(adapter)
    val inside = of.optJSONArray("inside") // without an exit only what is for the other machines comes in
    for (net in inside?.strings() ?: listOf("0.0.0.0/0")) {
      adapter.addRoute(net.substringBefore('/'), net.substringAfter('/').toInt())
    }
    if (of.getBoolean("ipv6")) {
      // Carried, or refused there: then any address will do.
      adapter.addAddress(of.optString("address6").ifEmpty { "fd79:616d:6162::2" }, of.optInt("prefix6", 64))
      adapter.addRoute("::", 0)
    } else {
      adapter.allowFamily(OsConstants.AF_INET6)
    }
    // A resolver is asked for every name here: one that is for the other machines' names alone is not given.
    val resolvers = if (of.has("names")) listOf() else of.getJSONArray("dns").strings()
    resolvers.forEach(adapter::addDnsServer)
    if (Build.VERSION.SDK_INT >= 29) adapter.setMetered(false) // as the network is that it goes by
    val file = adapter.establish() ?: throw IllegalStateException(getString(R.string.taken))
    // Unless the person has named one that is to be asked by TLS, those are asked in the clear.
    val named = Settings.Global.getString(contentResolver, "private_dns_mode") == "hostname"
    Mobile.attachTun(file.detachFd().toLong(), if (named) "" else resolvers.joinToString(","))
  }

  override fun changeSettings(wanted: String) = turns.execute { runCatching { adapt(wanted) } }

  /** Has the adapter made again, for other applications. */
  private fun again() = turns.execute { runCatching { if (!over) adapt(wanted) } }

  /** It is the last that the system would end for want of memory: there is always some to be had. */
  override fun memoryLeft(): Long {
    val memory = ActivityManager.MemoryInfo()
    getSystemService(ActivityManager::class.java).getMemoryInfo(memory)
    return maxOf(memory.availMem - memory.threshold, 256L shl 20)
  }

  override fun writePacket(packet: ByteArray) {} // the core writes them itself

  private fun notice(): Notification {
    getSystemService(NotificationManager::class.java)
        .createNotificationChannel(NotificationChannel("vpn", "VPN", NotificationManager.IMPORTANCE_LOW))
    fun pending(intent: Intent, service: Boolean) =
        if (service) PendingIntent.getService(this, 0, intent, PendingIntent.FLAG_IMMUTABLE)
        else PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE)
    return Notification.Builder(this, "vpn")
        .setSmallIcon(R.drawable.mark)
        .setContentTitle(getString(R.string.runs))
        .setContentIntent(pending(Intent(this, Panel::class.java), false))
        .setOngoing(true)
        .addAction(
            Notification.Action.Builder(null, getString(R.string.end), pending(told(this, END), true)).build())
        .build()
  }

  companion object {
    private const val END = "end"
    private const val AGAIN = "again"

    private fun told(of: Context, what: String) = Intent(of, Tunnel::class.java).setAction(what)

    fun end(of: Context) {
      of.startService(told(of, END))
    }

    /** Other applications are chosen. */
    fun again(of: Context) {
      if (Vpn.now.first() == "on") of.startService(told(of, AGAIN))
    }
  }
}

/**
 * Has the VPN begin again where its process has died. The system does that for a service, but not for the VPN's: the
 * adapter goes with the process, and with the adapter the system lets go of the service, before it knows of the death.
 */
class Wake : Service() {
  override fun onStartCommand(intent: Intent?, flags: Int, id: Int): Int {
    if (intent == null) startForegroundService(Intent(this, Tunnel::class.java))
    return START_STICKY
  }

  override fun onBind(intent: Intent) = null
}

private fun JSONArray.strings() = (0 until length()).map(::getString)
