package com.hass.yamabiko

/** 由节点字段构建核心配置（原 MainActivity.buildConfig 抽出，
 *  供服务断流自动切换时按候选节点直接生成配置）。 */
fun buildNodeConfig(n: Node, tv: Boolean): String {
    fun esc(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"")
    val sb = StringBuilder()
    sb.append("password = \"").append(esc(n.password)).append("\"\n")
    // 312 双地址：also 非空时 exits 形式带不了备用路，改用 nodes 链接形式
    // （核心 ParseURI 解析 also=，主地址不通走备用 IP）；also 空保持 exits。
    val alsoVal = n.also.trim()
    if (alsoVal.isNotEmpty()) {
        val host = n.server.trim().removeSurrounding("[", "]")
        val hostPart = if (host.contains(':')) "[$host]" else host
        val q = mutableListOf("also=" + ShareLink.pctEncode(alsoVal))
        if (n.look == "quic") {
            q.add("look=quic")
            q.add("sni=" + ShareLink.pctEncode(n.lookName.trim().ifEmpty { "www.fastly.com" }))
            q.add("hello=" + ShareLink.pctEncode(n.hello.trim().lowercase().ifEmpty { "browser" }))
        }
        val link = "tsubasa://" + ShareLink.pctEncode(n.password) + "@" +
            hostPart + ":" + n.port.trim() + "?" + q.joinToString("&") +
            "#" + ShareLink.pctEncode(n.name.trim().ifEmpty { "exit" })
        sb.append("nodes = [\"").append(esc(link)).append("\"]\n")
    } else {
        sb.append("exits = [\"exit=").append(n.server.trim())
            .append(':').append(n.port.trim()).append("\"]\n")
    }
    // 手机/TV 独立 tun-addr：手机 10.9.0.2/24、TV 10.9.0.3/24。
    var tunVal = n.tunAddr.trim()
    if (tv && tunVal == "10.9.0.2/24") tunVal = "10.9.0.3/24"
    sb.append("tun-addr = \"").append(esc(tunVal)).append("\"\n")
    sb.append("keepalive = \"").append(if (tv) "3s" else "10s").append("\"\n")
    var pathsN = n.paths.trim().toIntOrNull() ?: 1
    if (tv) pathsN = pathsN.coerceIn(2, 3)
    sb.append("paths = ").append(pathsN).append('\n')
    if (tv) sb.append("tun-mtu = 1280\n")
    // look/look-name 是顶层键，必须在任何 [section] 之前。
    // look=quic 写两行且 [obfs] 恒关（互斥）；look 关时不写 look、保留 look-name。
    val lookDomain = esc(n.lookName.trim().ifEmpty { "www.fastly.com" })
    if (n.look == "quic") sb.append("look = \"quic\"\n")
    sb.append("look-name = \"").append(lookDomain).append("\"\n")
    // 电视 FEC 强制普通 enabled（自适应冗余，见 tv-v8 说明）。
    if (tv) sb.append("[fec]\nenabled = true\n")
    else sb.append("[fec]\nenabled = ").append(n.fec).append('\n')
    sb.append("[obfs]\nenabled = ").append(n.look != "quic" && n.obfs).append('\n')
    sb.append("[streams]\ntcp = ").append(n.streams).append('\n')
    sb.append("[route]\nchina-direct = ").append(n.chinaDirect).append('\n')
    sb.append("ipv6 = \"block\"\n")
    sb.append("[names]\nenabled = ").append(n.chinaDirect).append('\n')
    if (n.chinaDirect) {
        sb.append("auto = true\ndomestic = [\"223.5.5.5\", \"119.29.29.29\"]\n")
    }
    return sb.toString()
}
