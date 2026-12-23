package com.hass.yamabiko

import java.util.Base64

/**
 * tsubasa:// 分享链接 / 订阅文本编解码，与上游 yamabiko 的
 * internal/subscribe.ParseURI / Node.URI 格式一致：
 *
 *   tsubasa://PASSWORD@host:port?obfs=tls#节点名
 *
 * 上游参数：transport(udp/tcp/faketcp/faketcp-auto，缺省 udp)、
 * obfs(tls/none，缺省关)、sni、look(quic/tls)、via(中继链密码)。
 * 本安卓端只支持 UDP 且无 sni/look/via，带这些参数的链接导入时判失败跳过，
 * 不静默降级连错。
 *
 * 安卓端特有字段用扩展参数携带（上游解析器忽略未知参数，链接仍可被
 * 桌面端导入）：paths、fec(1/0)、chinaDirect(1/0)、tun(tun-addr)、streams(1/0，缺省开)。
 * 缺省值与 Node.fromJson 一致：paths=4、fec=开、chinaDirect=开、
 * tun=10.9.0.2/24；obfs 缺省关（与上游一致）。
 *
 * 订阅文本：一行一条链接；也接受上游的 base64 包裹形式。
 * 纯 Kotlin 无 Android 依赖，可独立编译做往返测试。
 */
data class ShareNode(
    var name: String,
    var server: String,
    var port: String,
    var password: String,
    var tunAddr: String,
    var paths: String,
    var fec: Boolean,
    var obfs: Boolean,
    var chinaDirect: Boolean,
    var streams: Boolean = true
)

object ShareLink {
    private const val HEX = "0123456789ABCDEF"

    /** RFC 3986 百分号编码：只放行 unreserved 字符。 */
    fun pctEncode(s: String): String {
        val sb = StringBuilder()
        for (b in s.toByteArray(Charsets.UTF_8)) {
            val c = b.toInt() and 0xFF
            val ch = c.toChar()
            if (ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' ||
                ch == '-' || ch == '.' || ch == '_' || ch == '~') {
                sb.append(ch)
            } else {
                sb.append('%').append(HEX[c shr 4]).append(HEX[c and 0xF])
            }
        }
        return sb.toString()
    }

    /** 百分号解码；plusAsSpace 仅用于 query（与 Go url.Query 语义一致），
     *  userinfo/fragment 里的 + 是字面加号。非法 % 序列原样保留。 */
    fun pctDecode(s: String, plusAsSpace: Boolean = false): String {
        val bytes = mutableListOf<Byte>()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            when {
                c == '%' && i + 2 < s.length -> {
                    val v = s.substring(i + 1, i + 3).toIntOrNull(16)
                    if (v != null) { bytes.add(v.toByte()); i += 3 }
                    else { bytes.addAll(c.toString().toByteArray(Charsets.UTF_8).toList()); i++ }
                }
                c == '+' && plusAsSpace -> { bytes.add(' '.code.toByte()); i++ }
                else -> { bytes.addAll(c.toString().toByteArray(Charsets.UTF_8).toList()); i++ }
            }
        }
        return String(bytes.toByteArray(), Charsets.UTF_8)
    }

    /** 节点 -> tsubasa:// 链接。server 可带或不带 IPv6 方括号。 */
    fun encode(n: ShareNode): String {
        val host = n.server.trim().removeSurrounding("[", "]")
        val hostPart = if (host.contains(':')) "[$host]" else host
        val sb = StringBuilder("tsubasa://")
        if (n.password.isNotEmpty()) sb.append(pctEncode(n.password)).append('@')
        sb.append(hostPart).append(':').append(n.port.trim())
        val q = mutableListOf<String>()
        if (n.obfs) q.add("obfs=tls")
        q.add("paths=" + pctEncode(n.paths))
        q.add("fec=" + if (n.fec) "1" else "0")
        q.add("chinaDirect=" + if (n.chinaDirect) "1" else "0")
        q.add("tun=" + pctEncode(n.tunAddr))
        q.add("streams=" + if (n.streams) "1" else "0")
        sb.append('?').append(q.joinToString("&"))
        if (n.name.isNotEmpty()) sb.append('#').append(pctEncode(n.name))
        return sb.toString()
    }

    /** 解析一条链接；失败返回 null（调用方计数跳过）。 */
    fun parse(raw: String): ShareNode? {
        val s = raw.trim()
        if (!s.startsWith("tsubasa://", ignoreCase = true)) return null
        var rest = s.substring("tsubasa://".length)
        var name = ""
        val hash = rest.indexOf('#')
        if (hash >= 0) { name = pctDecode(rest.substring(hash + 1)); rest = rest.substring(0, hash) }
        var query = ""
        val qm = rest.indexOf('?')
        if (qm >= 0) { query = rest.substring(qm + 1); rest = rest.substring(0, qm) }
        var password = ""
        val at = rest.lastIndexOf('@')
        if (at >= 0) {
            val userinfo = rest.substring(0, at)
            rest = rest.substring(at + 1)
            // 上游语义：user:pass 形式整体拼回为密码（冒号保留）。
            password = pctDecode(userinfo)
        }
        val host: String
        val port: String
        if (rest.startsWith("[")) {
            val close = rest.indexOf(']')
            if (close < 0 || close + 1 >= rest.length || rest[close + 1] != ':') return null
            host = rest.substring(0, close + 1) // 保留方括号，与现有节点 server 字段口径一致
            port = rest.substring(close + 2)
        } else {
            val colon = rest.lastIndexOf(':')
            if (colon <= 0) return null
            host = rest.substring(0, colon)
            port = rest.substring(colon + 1)
        }
        val pn = port.toIntOrNull() ?: return null
        if (pn <= 0 || pn > 65535 || host.isBlank()) return null

        val params = mutableMapOf<String, String>()
        if (query.isNotEmpty()) for (pair in query.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            if (eq < 0) params[pctDecode(pair, true).lowercase()] = ""
            else params[pctDecode(pair.substring(0, eq), true).lowercase()] =
                pctDecode(pair.substring(eq + 1), true)
        }
        // 本端不支持的上游参数：明确判失败，不静默降级。
        val transport = params["transport"]?.lowercase() ?: "udp"
        if (transport != "udp") return null
        if (!params["look"].isNullOrEmpty()) return null
        if (!params["via"].isNullOrEmpty()) return null
        if (!params["sni"].isNullOrEmpty()) return null
        val obfs = when (params["obfs"]?.lowercase()) {
            null, "", "none" -> false
            "tls" -> true
            else -> return null
        }
        fun boolParam(vararg keys: String, default: Boolean): Boolean {
            for (k in keys) params[k]?.let {
                return when (it.lowercase()) {
                    "1", "true", "yes", "on" -> true
                    "0", "false", "no", "off" -> false
                    else -> default
                }
            }
            return default
        }
        if (name.isBlank()) name = "$host:$port"
        return ShareNode(
            name = name,
            server = host,
            port = port,
            password = password,
            tunAddr = params["tun"] ?: params["tunaddr"] ?: "10.9.0.2/24",
            paths = params["paths"]?.takeIf { it.toIntOrNull() != null } ?: "4",
            fec = boolParam("fec", default = true),
            obfs = obfs,
            chinaDirect = boolParam("chinadirect", "china-direct", "domestic", default = true),
            streams = boolParam("streams", default = true)
        )
    }

    /**
     * 解析订阅文本（多行链接，或 base64 包裹）。返回 成功节点 to 失败行数；
     * 空行不计数，非 tsubasa:// 的非空行计失败。
     */
    fun parseSubscription(raw: String): Pair<List<ShareNode>, Int> {
        var text = raw.trim()
        if (!text.contains("tsubasa://")) {
            tryBase64(text)?.let { text = it }
        }
        val nodes = mutableListOf<ShareNode>()
        var failed = 0
        for (line in text.split('\n', '\r')) {
            val t = line.trim()
            if (t.isEmpty()) continue
            val n = parse(t)
            if (n == null) failed++ else nodes.add(n)
        }
        return nodes to failed
    }

    /** 与上游 tryBase64 一致：解出来含 tsubasa:// 才算数。 */
    private fun tryBase64(text: String): String? {
        val compact = text.filter { !it.isWhitespace() }
        if (compact.isEmpty()) return null
        val decoders = listOf(
            Base64.getDecoder(), Base64.getUrlDecoder(),
            Base64.getMimeDecoder()
        )
        for (d in decoders) {
            try {
                val s = String(d.decode(compact), Charsets.UTF_8)
                if (s.contains("tsubasa://")) return s
            } catch (_: Exception) { /* 试下一种 */ }
        }
        // 无填充 base64 补齐再试
        val padded = compact + "=".repeat((4 - compact.length % 4) % 4)
        for (d in decoders) {
            try {
                val s = String(d.decode(padded), Charsets.UTF_8)
                if (s.contains("tsubasa://")) return s
            } catch (_: Exception) { /* 试下一种 */ }
        }
        return null
    }
}
