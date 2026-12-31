package com.hass.yamabiko

/**
 * v33 Bettbox 互通导出：把节点导出为 mihomo YAML（type: tsubasa 出站 +
 * select/url-test/fallback 策略组）。字段格式按 Bettbox fork 公开文档
 * （docs/tsubasa.md 与配置模板）自研生成，未复制 Bettbox/mihomo 代码。
 *
 * 映射口径（与文档一致）：
 * - plain：不写 obfs（链接语义 obfs=none/不写为关；YAML 里 obfs: none
 *   另有含义，故 plain 直接省略，避免被误读）。
 * - obfs：obfs: tls。look：look: quic + look-name: 域名，不写 obfs。
 * - streams 恒 true（Bettbox streams 模式要求必须为 true）。
 * - also 双地址 Bettbox 暂不支持：不导出，YAML 注释里点名提醒。
 * - chinaDirect/tunAddr 是本 App 字段，Bettbox 无对应项，不导出。
 * 导出含全部节点密码，调用方必须提醒勿外泄。
 */
object MihomoYaml {

    /** YAML 双引号字符串转义。 */
    fun quote(s: String): String {
        val sb = StringBuilder("\"")
        for (c in s) when (c) {
            '"' -> sb.append("\\\"")
            '\\' -> sb.append("\\\\")
            '\n' -> sb.append("\\n")
            '\r' -> sb.append("\\r")
            '\t' -> sb.append("\\t")
            else -> if (c.code < 0x20) sb.append("\\u%04x".format(c.code)) else sb.append(c)
        }
        return sb.append('"').toString()
    }

    /** mihomo 节点名须唯一：重名自动加 -2/-3 后缀。 */
    fun uniqueNames(nodes: List<ShareNode>): List<String> {
        val seen = mutableMapOf<String, Int>()
        return nodes.map { n ->
            val base = n.name.trim().ifEmpty { "节点" }
            val k = (seen[base] ?: 0) + 1
            seen[base] = k
            if (k == 1) base else "$base-$k"
        }
    }

    fun export(nodes: List<ShareNode>): String {
        val names = uniqueNames(nodes)
        val sb = StringBuilder()
        sb.append("# yamabiko v33 导出：Bettbox/mihomo tsubasa 节点（含密码，勿外泄）\n")
        sb.append("# also 双地址 / 国内直连 / tun-addr 为 yamabiko 本地字段，Bettbox 无对应项，未导出。\n")
        sb.append("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nipv6: false\n\n")
        sb.append("proxies:\n")
        for ((i, n) in nodes.withIndex()) {
            if (n.also.isNotBlank())
                sb.append("  # 注意：${names[i]} 的 also 双地址 Bettbox 暂不支持，未导出\n")
            val server = n.server.trim().removeSurrounding("[", "]")
            sb.append("  - name: ").append(quote(names[i])).append('\n')
            sb.append("    type: tsubasa\n")
            sb.append("    server: ").append(quote(server)).append('\n')
            sb.append("    port: ").append(n.port.trim().toIntOrNull() ?: 55355).append('\n')
            sb.append("    password: ").append(quote(n.password)).append('\n')
            sb.append("    udp: true\n    transport: udp\n")
            when (NodeModeLogic.modeOf(n.look, n.obfs)) {
                NodeMode.OBFS -> sb.append("    obfs: tls\n")
                NodeMode.LOOK -> {
                    sb.append("    look: quic\n")
                    sb.append("    look-name: ")
                        .append(quote(n.lookName.trim().ifEmpty { "www.fastly.com" })).append('\n')
                }
                NodeMode.PLAIN -> { /* plain 省略 obfs/look */ }
            }
            sb.append("    fec: ").append(n.fec).append('\n')
            sb.append("    harq: ").append(n.fec).append('\n')
            sb.append("    streams: true\n")
            sb.append("    paths: ").append(n.paths.trim().toIntOrNull() ?: 4).append('\n')
        }
        val nameList = names.joinToString(", ") { quote(it) }
        sb.append("\nproxy-groups:\n")
        sb.append("  - name: \"PROXY\"\n    type: select\n")
        sb.append("    proxies: [").append(nameList)
            .append(if (names.isEmpty()) "\"DIRECT\"" else ", \"DIRECT\"").append("]\n")
        sb.append("  - name: \"AUTO\"\n    type: url-test\n")
        sb.append("    proxies: [").append(nameList).append("]\n")
        sb.append("    url: https://www.gstatic.com/generate_204\n    interval: 300\n    timeout: 10000\n")
        sb.append("  - name: \"FALLBACK\"\n    type: fallback\n")
        sb.append("    proxies: [").append(nameList).append("]\n")
        sb.append("    url: https://www.gstatic.com/generate_204\n    interval: 300\n    timeout: 10000\n")
        sb.append("\nrules:\n  - MATCH,PROXY\n")
        return sb.toString()
    }

    /**
     * 解析本 App 导出的 YAML 子集（proxies 段 type: tsubasa 条目），
     * 供往返单测与把导出 YAML 粘回导入。只认简单 key: value 行，
     * 不是通用 YAML 解析器；认不出的条目跳过。
     */
    fun parseProxies(yaml: String): List<ShareNode> {
        val out = mutableListOf<ShareNode>()
        var inProxies = false
        var cur: MutableMap<String, String>? = null
        fun flush() {
            val m = cur ?: return
            cur = null
            if (m["type"] != "tsubasa" && m["type"] != "tsubasa-tun") return
            val server = m["server"]?.trim().orEmpty()
            if (server.isEmpty()) return
            val look = if (m["look"]?.trim()?.lowercase() == "quic") "quic" else "none"
            out.add(ShareNode(
                name = m["name"]?.ifBlank { "节点" } ?: "节点",
                server = server,
                port = m["port"]?.trim()?.takeIf { it.toIntOrNull() != null } ?: "55355",
                password = m["password"] ?: "",
                tunAddr = "10.9.0.2/24",
                paths = m["paths"]?.trim()?.takeIf { it.toIntOrNull() != null } ?: "4",
                fec = m["fec"]?.trim()?.lowercase() != "false",
                obfs = look != "quic" && m["obfs"]?.trim()?.lowercase() == "tls",
                chinaDirect = true,
                streams = true,
                look = look,
                lookName = m["look-name"]?.trim()?.ifEmpty { "www.fastly.com" }
                    ?: "www.fastly.com",
                also = "",
                hello = if (look == "quic") "browser" else ""
            ))
        }
        for (rawLine in yaml.lines()) {
            val line = rawLine.trimEnd()
            val t = line.trim()
            when {
                t == "proxies:" -> { inProxies = true; continue }
                inProxies && t.isNotEmpty() && !line.startsWith(" ") && !line.startsWith("\t") -> {
                    flush(); inProxies = false
                }
            }
            if (!inProxies || t.isEmpty() || t.startsWith("#")) continue
            val body = if (t.startsWith("- ")) t.substring(2).trim() else t
            if (t.startsWith("- ")) { flush(); cur = mutableMapOf() }
            val colon = body.indexOf(':')
            if (colon <= 0) continue
            val key = body.substring(0, colon).trim()
            val value = unquote(body.substring(colon + 1).trim())
            cur?.put(key, value)
        }
        flush()
        return out
    }

    /** 去掉 YAML 双引号/单引号包裹并还原转义；无引号原样返回。 */
    fun unquote(s: String): String {
        if (s.length >= 2 && s.first() == '"' && s.last() == '"') {
            val inner = s.substring(1, s.length - 1)
            val sb = StringBuilder()
            var i = 0
            while (i < inner.length) {
                val c = inner[i]
                if (c == '\\' && i + 1 < inner.length) {
                    when (val e = inner[i + 1]) {
                        'n' -> { sb.append('\n'); i += 2 }
                        'r' -> { sb.append('\r'); i += 2 }
                        't' -> { sb.append('\t'); i += 2 }
                        '"' -> { sb.append('"'); i += 2 }
                        '\\' -> { sb.append('\\'); i += 2 }
                        'u' -> {
                            val hex = inner.substring(i + 2, minOf(i + 6, inner.length))
                            val v = hex.toIntOrNull(16)
                            if (v != null && hex.length == 4) { sb.append(v.toChar()); i += 6 }
                            else { sb.append(e); i += 2 }
                        }
                        else -> { sb.append(e); i += 2 }
                    }
                } else { sb.append(c); i++ }
            }
            return sb.toString()
        }
        if (s.length >= 2 && s.first() == '\'' && s.last() == '\'')
            return s.substring(1, s.length - 1).replace("''", "'")
        return s
    }
}
