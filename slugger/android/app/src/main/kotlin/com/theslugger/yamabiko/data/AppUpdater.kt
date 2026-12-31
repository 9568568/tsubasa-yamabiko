package com.theslugger.yamabiko.data

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import com.theslugger.yamabiko.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * 在线升级：查 GitHub Releases（9568568/tsubasa-yamabiko），
 * 手机版认 android-vNN、电视版认 android-tv-vNN，NN 大于当前 versionCode 即有新版。
 * 下载 APK 到缓存目录后走系统安装器覆盖安装（同签名，节点保留）。
 */
object AppUpdater {

    data class UpdateInfo(
        val versionCode: Int,
        val tag: String,
        val apkUrl: String,
        val apkName: String,
        val notes: String
    )

    private const val RELEASES_API =
        "https://api.github.com/repos/9568568/tsubasa-yamabiko/releases?per_page=30"

    fun isTv(context: Context): Boolean = context.packageName.endsWith(".tv")

    suspend fun checkUpdate(context: Context): UpdateInfo? = withContext(Dispatchers.IO) {
        val tv = isTv(context)
        val tagRegex = if (tv) Regex("""^android-tv-v(\d+)$""") else Regex("""^android-v(\d+)$""")
        val conn = (URL(RELEASES_API).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15000
            readTimeout = 15000
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "yamabiko-updater")
        }
        val body = conn.inputStream.bufferedReader().use { it.readText() }
        val releases = JSONArray(body)
        var best: UpdateInfo? = null
        for (i in 0 until releases.length()) {
            val rel = releases.getJSONObject(i)
            if (rel.optBoolean("draft") || rel.optBoolean("prerelease")) continue
            val tag = rel.optString("tag_name")
            val code = tagRegex.matchEntire(tag)?.groupValues?.get(1)?.toIntOrNull() ?: continue
            if (code <= BuildConfig.VERSION_CODE) continue
            if (best != null && code <= best.versionCode) continue
            val assets = rel.optJSONArray("assets") ?: continue
            for (j in 0 until assets.length()) {
                val asset = assets.getJSONObject(j)
                val name = asset.optString("name")
                if (name.endsWith(".apk", ignoreCase = true)) {
                    best = UpdateInfo(
                        versionCode = code,
                        tag = tag,
                        apkUrl = asset.optString("browser_download_url"),
                        apkName = name,
                        notes = rel.optString("body")
                    )
                    break
                }
            }
        }
        best
    }

    suspend fun downloadApk(
        context: Context,
        info: UpdateInfo,
        onProgress: (Int) -> Unit
    ): File = withContext(Dispatchers.IO) {
        val dir = File(context.cacheDir, "updates").apply { mkdirs() }
        val out = File(dir, info.apkName)
        var url = URL(info.apkUrl)
        var conn: HttpURLConnection
        var redirects = 0
        while (true) {
            conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 20000
                readTimeout = 60000
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", "yamabiko-updater")
            }
            val code = conn.responseCode
            if (code in 301..308) {
                val loc = conn.getHeaderField("Location") ?: throw IllegalStateException("下载重定向无地址")
                url = URL(url, loc)
                conn.disconnect()
                if (++redirects > 5) throw IllegalStateException("下载重定向过多")
            } else break
        }
        if (conn.responseCode != 200) throw IllegalStateException("下载失败 HTTP ${conn.responseCode}")
        val total = conn.contentLengthLong
        conn.inputStream.use { input ->
            out.outputStream().use { output ->
                val buf = ByteArray(64 * 1024)
                var done = 0L
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    output.write(buf, 0, n)
                    done += n
                    if (total > 0) onProgress((done * 100 / total).toInt())
                }
            }
        }
        onProgress(100)
        out
    }

    /** 返回 false 表示需要先去系统设置允许「安装未知应用」。 */
    fun installApk(context: Context, file: File): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            val intent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
            return false
        }
        val uri = FileProvider.getUriForFile(
            context, "${context.packageName}.fileprovider", file
        )
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
        return true
    }
}
