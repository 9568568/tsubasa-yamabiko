package com.hass.yamabiko

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** 本地诊断日志（tv-v3）：连接/断流/看门狗重启/进程重启带时间戳落盘，
 *  上限 256KB 自动截尾，界面设置页可查看最近记录，方便卡死时拍照定位。
 *  只记事件与状态，不记节点密码/配置内容。 */
object DiagLog {
    private var file: File? = null
    private val fmt = SimpleDateFormat("MM-dd HH:mm:ss", Locale.US)

    @Synchronized
    fun init(ctx: Context) {
        if (file == null) file = File(ctx.filesDir, "diag.log")
    }

    @Synchronized
    fun log(event: String) {
        val f = file ?: return
        try {
            f.appendText("${fmt.format(Date())} $event\n")
            if (f.length() > 256 * 1024) {
                val tail = f.readText().takeLast(128 * 1024)
                f.writeText(tail.substringAfter('\n', tail))
            }
        } catch (_: Exception) {}
    }

    @Synchronized
    fun tail(lines: Int = 60): String {
        val f = file ?: return "（诊断日志未初始化）"
        return try {
            if (!f.exists()) "（暂无诊断记录）"
            else f.readLines().takeLast(lines).joinToString("\n")
        } catch (e: Exception) { "（读取失败：$e）" }
    }
}
