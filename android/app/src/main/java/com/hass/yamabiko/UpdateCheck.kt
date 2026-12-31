package com.hass.yamabiko

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import java.io.File

/** v15 新版本升级：查 GitHub 仓库 9568568/tsubasa-yamabiko 的 Releases，
 *  取 android-vN 里版本号最大的一条，与当前版本比较。
 *  解析用正则而非 org.json，纯逻辑可脱离 Android 单测（见仓库测试）。 */
data class ReleaseInfo(
    val version: Int,          // android-v15 -> 15
    val tag: String,           // android-v15
    val name: String,          // Release 标题
    val notes: String,         // 更新说明（已截断）
    val apkUrl: String,        // APK 下载直链（可能为空）
    val apkName: String,
    val pageUrl: String        // Release 页面
)

object UpdateCheck {
    const val RELEASES_API =
        "https://api.github.com/repos/9568568/tsubasa-yamabiko/releases?per_page=30"
    const val RELEASES_PAGE =
        "https://github.com/9568568/tsubasa-yamabiko/releases"

    /** 当前版本号：从 APP_VERSION "v15" 解析，解析失败回退 0。 */
    fun currentVersion(): Int = parseTagVersion(APP_VERSION) ?: 0

    /** "android-v15" / "v15" -> 15；不匹配返回 null。 */
    fun parseTagVersion(tag: String): Int? {
        val m = Regex("""^(?:android-)?(?:tv-)?v(\d+)$""").matchEntire(tag.trim()) ?: return null
        return m.groupValues[1].toIntOrNull()
    }

    /** 是否有新版：远端版本严格大于当前。 */
    fun isNewer(remote: Int, current: Int): Boolean = remote > current

    private fun unescapeJson(s: String): String {
        val sb = StringBuilder()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '\\' && i + 1 < s.length) {
                when (val n = s[i + 1]) {
                    'n' -> { sb.append('\n'); i += 2 }
                    'r' -> { sb.append('\r'); i += 2 }
                    't' -> { sb.append('\t'); i += 2 }
                    '"' -> { sb.append('"'); i += 2 }
                    '\\' -> { sb.append('\\'); i += 2 }
                    '/' -> { sb.append('/'); i += 2 }
                    'u' -> {
                        val hex = s.substring(i + 2, minOf(i + 6, s.length))
                        val code = hex.toIntOrNull(16)
                        if (code != null && hex.length == 4) { sb.append(code.toChar()); i += 6 }
                        else { sb.append(n); i += 2 }
                    }
                    else -> { sb.append(n); i += 2 }
                }
            } else { sb.append(c); i++ }
        }
        return sb.toString()
    }

    /** 手写提取 JSON 里 "key": "..." 的字符串值（处理转义），无正则回溯。 */
    private fun extractJsonString(json: String, key: String): String? {
        val keyIdx = json.indexOf("\"$key\"")
        if (keyIdx < 0) return null
        var i = json.indexOf(':', keyIdx + key.length + 2)
        if (i < 0) return null
        i++
        while (i < json.length && json[i].isWhitespace()) i++
        if (i >= json.length || json[i] != '"') return null
        i++
        val sb = StringBuilder()
        while (i < json.length) {
            val c = json[i]
            if (c == '\\' && i + 1 < json.length) {
                sb.append(c).append(json[i + 1]); i += 2
            } else if (c == '"') {
                return unescapeJson(sb.toString())
            } else { sb.append(c); i++ }
        }
        return null
    }

    /** 从 GitHub Releases API 的 JSON 文本里挑 android-vN 版本最大的一条。
     *  desktop/server 等其它 Release 忽略。找不到返回 null。 */
    fun parseReleases(json: String, tv: Boolean = false): ReleaseInfo? {
        // 手机版认 android-vN，TV 版认 android-tv-vN，互不串包
        val tagRe = if (tv) Regex(""""tag_name"\s*:\s*"(android-tv-v(\d+))"""")
                    else Regex(""""tag_name"\s*:\s*"(android-v(\d+))"""")
        val matches = tagRe.findAll(json).toList()
        if (matches.isEmpty()) return null
        var best: ReleaseInfo? = null
        for ((idx, m) in matches.withIndex()) {
            val version = m.groupValues[2].toIntOrNull() ?: continue
            if (best != null && version <= best.version) continue
            // 本条 Release 的 JSON 片段：从 tag_name 处到下一条 tag_name 前
            // （assets 在 tag_name 之后出现，body 也在之后，足够覆盖）。
            val start = m.range.first
            val end = if (idx + 1 < matches.size) matches[idx + 1].range.first else json.length
            val chunk = json.substring(start, end)
            // 草稿/预发布跳过
            if (Regex(""""draft"\s*:\s*true""").containsMatchIn(chunk)) continue
            if (Regex(""""prerelease"\s*:\s*true""").containsMatchIn(chunk)) continue
            // v33 修：长 body 用正则 ((?:[^"\\]|\\.)*) 会栈溢出
            // （真实 Releases 接口实测），改手写 JSON 字符串扫描。
            val name = extractJsonString(chunk, "name") ?: m.groupValues[1]
            val body = extractJsonString(chunk, "body") ?: ""
            val pageUrl = "$RELEASES_PAGE/tag/${m.groupValues[1]}"
            // APK 资产：browser_download_url 以 .apk 结尾
            var apkUrl = ""; var apkName = ""
            val assetRe = Regex(""""browser_download_url"\s*:\s*"(https://[^"]+\.apk)"""")
            val am = assetRe.find(chunk)
            if (am != null) {
                apkUrl = am.groupValues[1]
                apkName = apkUrl.substringAfterLast('/')
            }
            best = ReleaseInfo(
                version = version,
                tag = m.groupValues[1],
                name = name,
                notes = body.trim().take(600),
                apkUrl = apkUrl,
                apkName = apkName,
                pageUrl = pageUrl
            )
        }
        return best
    }
}

/** 把下载到 cacheDir/updates 的 APK 以 content:// 形式交给系统安装器。
 *  不引入 androidx FileProvider，自己实现最小只读 Provider；
 *  只允许访问 updates 目录内的文件，防路径穿越。 */
class UpdateFileProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    private fun fileFor(uri: Uri): File? {
        val ctx = context ?: return null
        val name = uri.lastPathSegment ?: return null
        if (name.contains('/') || name.contains('\\') || name.contains("..")) return null
        val f = File(File(ctx.cacheDir, "updates"), name)
        return if (f.isFile) f else null
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor? {
        val f = fileFor(uri) ?: return null
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun getType(uri: Uri): String = "application/vnd.android.package-archive"

    override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
                       selectionArgs: Array<out String>?, sortOrder: String?): Cursor {
        val f = fileFor(uri)
        val cursor = MatrixCursor(arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE))
        if (f != null) cursor.addRow(arrayOf(f.name, f.length()))
        return cursor
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?,
                        selectionArgs: Array<out String>?): Int = 0
}
