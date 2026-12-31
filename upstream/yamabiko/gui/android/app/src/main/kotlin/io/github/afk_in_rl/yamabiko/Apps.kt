// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package io.github.afk_in_rl.yamabiko

import android.Manifest
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.net.VpnService
import java.io.ByteArrayOutputStream
import java.text.Collator

/** Which applications the system gives to the VPN. They are this phone's, and so in no configuration. */
class Apps(private val of: Context) {
  private val kept = of.getSharedPreferences("apps", Context.MODE_PRIVATE)
  private val packages = of.packageManager

  /** "all", "only" those that are chosen, or all "but" them. */
  private val how
    get() = kept.getString("how", "all")!!

  private val which
    get() =
        kept.getStringSet("which", emptySet())!!.filter {
          runCatching { packages.getApplicationInfo(it, 0) }.isSuccess // and has not been taken off since
        }

  fun choose(how: String, which: List<String>) {
    kept.edit().putString("how", how).putStringSet("which", which.toSet()).apply()
  }

  /** What was chosen, and all that may use the network, what a person opens before what works for itself. */
  fun all(): Map<String, Any> {
    val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    val opened = packages.queryIntentActivities(launcher, 0).map { it.activityInfo.packageName }.toSet()
    val there =
        packages
            .getPackagesHoldingPermissions(arrayOf(Manifest.permission.INTERNET), 0)
            .filter { it.packageName != of.packageName }
            .map { listOf(it.packageName, packages.getApplicationLabel(it.applicationInfo!!).toString()) }
            .sortedWith(compareBy<List<String>> { it[0] !in opened }.thenBy(Collator.getInstance()) { it[1] })
    return mapOf("how" to how, "which" to which, "there" to there)
  }

  fun icon(name: String): ByteArray {
    val drawn = packages.getApplicationIcon(name)
    val side = (36 * of.resources.displayMetrics.density).toInt()
    val picture = Bitmap.createBitmap(side, side, Bitmap.Config.ARGB_8888)
    drawn.setBounds(0, 0, side, side)
    drawn.draw(Canvas(picture))
    return ByteArrayOutputStream().also { picture.compress(Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()
  }

  /**
   * Has the adapter take those: all, where none is chosen. This application's own go beside it: the tunnel, and what
   * the core opens for a direct connection.
   */
  fun into(adapter: VpnService.Builder) {
    val which = which
    if (how == "only" && which.isNotEmpty()) return which.forEach { adapter.addAllowedApplication(it) }
    adapter.addDisallowedApplication(of.packageName)
    if (how == "but") which.forEach { adapter.addDisallowedApplication(it) }
  }
}
