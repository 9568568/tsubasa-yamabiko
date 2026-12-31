package com.hass.yamabiko

import java.util.Base64

/**
 * tsubasa:// 分享链接 / 订阅文本编解码，与上游 yamabiko 的
 * internal/subscribe.ParseURI / Node.URI 格式一致：
 *
 *   tsubasa://PASSWORD@host:port?look=quic&sni=www.fastly.com#节点名
 *
 * 上游参数：transport(udp/tcp/faketcp/faketcp-auto，缺省 udp)、
 * obfs(tls/none，缺省关)、sni、look(quic/tls，须配 sni，与 obfs 互斥)、
 * via(中继链密码)。本安卓端只支持 UDP + look=quic：transport 非 udp、
 * look=tls/未知值、look 缺 sni、sni 单独出现、look 与 obfs=tls 同现、
 * 带 via 的链接导入时判失败跳过，不静默降级连错（与上游口径一致）。
 * 无 look 的旧链接按 v25 口径默认 plain（look 关），obfs 按写明的值保留。
 * hello=browser（313 上游参数）表示服务端是新版、look 握手用浏览器式
 * hello：look=quic 导出恒带 hello=browser，解析识别并保存往返。
 *
 * 安卓端特有字段用扩展参数携带（上游解析器忽略未知参数，链接仍可被
 * 桌面端导入）：paths、fec(1/0)、chinaDirect(1/0)、tun(tun-addr)、streams(1/0，缺省开)、
 * nolook(1=look 关；上游链接 look 只认 quic/tls，写 look=none 会被桌面端
 * 判坏链接，故关 look 用扩展参数，桌面端忽略后按无 look 导入，语义一致)、
 * lookName(look 关时保留的域名)。
 * 缺省值与 Node.fromJson 一致：paths=4、fec=开、chinaDirect=开、
 * tun=10.9.0.2/24、look 关（plain）；obfs 缺省关（与上游一致），
 * plain+obfs 导出带 obfs=tls，quic 导出不带（互斥）。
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
    var streams: Boolean = true,
    /** look 伪装："none"（默认，plain）/ "quic"，与 obfs 互斥。 */
    var look: String = "none",
    /** look 域名（链接 sni），默认 www.fastly.com。 */
    var lookName: String = "www.fastly.com",
    /** also 双地址（312 上游参数）：逗号分隔 IP[:端口]，空=无。 */
    var also: String = "",
    /** hello 标记（313 上游参数）："browser"=服务端新版，空=未知。 */
    var hello: String = ""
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
        // look 与 obfs 互斥：quic 导出不带 obfs=tls；
        // plain+obfs 必须带 obfs=tls，否则往返丢 obfs。
        if (n.look != "quic" && n.obfs) q.add("obfs=tls")
        if (n.look == "quic") {
            q.add("look=quic")
            q.add("sni=" + pctEncode(n.lookName.trim().ifEmpty { "www.fastly.com" }))
            // 313：look 导出恒带 hello=browser（服务端新版标记）；
            // 已保存的其它 hello 值原样保留。
            q.add("hello=" + pctEncode(n.hello.trim().lowercase().ifEmpty { "browser" }))
        } else {
            if (n.hello.isNotBlank()) q.add("hello=" + pctEncode(n.hello.trim().lowercase()))
            q.add("nolook=1")
            q.add("lookName=" + pctEncode(n.lookName.trim().ifEmpty { "www.fastly.com" }))
        }
        q.add("paths=" + pctEncode(n.paths))
        q.add("fec=" + if (n.fec) "1" else "0")
        q.add("chinaDirect=" + if (n.chinaDirect) "1" else "0")
        q.add("tun=" + pctEncode(n.tunAddr))
        q.add("streams=" + if (n.streams) "1" else "0")
        if (n.also.isNotBlank()) q.add("also=" + pctEncode(n.also.trim()))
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
        if (!params["via"].isNullOrEmpty()) return null
        val obfsParam = when (params["obfs"]?.lowercase()) {
            null, "", "none" -> false
            "tls" -> true
            else -> return null
        }
        // look 解析（v25）：显式 look 只认 quic 且须配 sni、不得与 obfs=tls 同现
        // （上游同口径）；look=tls/none/未知值判失败。无 look 时 sni 单独出现判失败；
        // nolook=1 为安卓扩展的显式关；两者皆无的旧链接默认 plain（look 关），
        // obfs 按写明的值保留，不再默认开 quic。
        val lookParam = params["look"]?.trim()?.lowercase()
        val sni = params["sni"]?.trim().orEmpty()
        val look: String
        val lookName: String
        val obfs: Boolean
        when {
            !lookParam.isNullOrEmpty() -> {
                if (lookParam != "quic") return null
                if (sni.isEmpty()) return null
                if (obfsParam) return null
                look = "quic"; lookName = sni; obfs = false
            }
            sni.isNotEmpty() -> return null
            params["nolook"]?.trim()?.lowercase() in setOf("1", "true", "yes", "on") -> {
                look = "none"
                lookName = params["lookname"]?.trim()?.ifEmpty { "www.fastly.com" } ?: "www.fastly.com"
                obfs = obfsParam
            }
            else -> { look = "none"; lookName = "www.fastly.com"; obfs = obfsParam }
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
            streams = boolParam("streams", default = true),
            look = look,
            lookName = lookName,
            also = params["also"]?.trim().orEmpty(),
            hello = params["hello"]?.trim()?.lowercase().orEmpty()
        )
    }

    /**
     * v33 混排容错：从任意文本里提取 tsubasa:// 链接。说明文字、YAML 行
     * （如 "- tsubasa://..."）、Markdown 链接/代码块里混着的链接都能抽出；
     * 链接以空白/引号/尖括号/方括号为界，尾随中英文标点剥掉（链接本体
     * 百分号编码，不含这些字符）。顺序与出现顺序一致，不去重。
     */
    fun extractLinks(text: String): List<String> {
        val out = mutableListOf<String>()
        val lower = text.lowercase()
        var from = 0
        while (true) {
            val start = lower.indexOf("tsubasa://", from)
            if (start < 0) break
            var end = start
            while (end < text.length) {
                val c = text[end]
                if (c.isWhitespace() || c == '"' || c == '\'' || c == '<' || c == '>' ||
                    c == '`' || c == '|' || c == '】' || c == '」') break
                end++
            }
            var link = text.substring(start, end)
            // 剥尾随标点（句号/逗号/括号等是说明文字的一部分，不是链接）
            while (link.isNotEmpty() && link.last() in ".,;:!?。，；：！？、)）]】}》") {
                // IPv6 方括号在链接中段，尾随 ] 只可能是包裹标点
                link = link.dropLast(1)
            }
            if (link.length > "tsubasa://".length) out.add(link)
            from = maxOf(end, start + 1)
        }
        return out
    }

    /**
     * 解析订阅文本（多行链接、base64 包裹，或 v33 混排文本）。
     * 返回 成功节点 to 失败数：混排时只数抽出的链接里解析失败的，
     * 说明文字/YAML 行本身不计失败；完全没有链接时按旧口径逐行计。
     */
    fun parseSubscription(raw: String): Pair<List<ShareNode>, Int> {
        var text = raw.trim()
        if (!text.contains("tsubasa://", ignoreCase = true)) {
            tryBase64(text)?.let { text = it }
        }
        val links = extractLinks(text)
        val nodes = mutableListOf<ShareNode>()
        var failed = 0
        if (links.isNotEmpty()) {
            for (link in links) {
                val n = parse(link)
                if (n == null) failed++ else nodes.add(n)
            }
            return nodes to failed
        }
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
