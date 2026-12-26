package com.hass.yamabiko

/**
 * tv-v6 出口 IP 双栈泄漏判定（纯逻辑，可单测）。
 *
 * 本客户端配置 route.ipv6 = "block"：IPv6 流量应被 VpnService 适配器
 * 全捕获（::/0）后由核心拒绝，应用回落 IPv4 经隧道。因此连接状态下
 * IPv6 出口查询只要成功拿到全局地址，就是泄漏（电视实测出口 IPv6 与
 * 直通同为家宽 2409 开头）；IPv4 出口与直通相同同样是泄漏。
 */
object IpLeak {
    /** 查询结果是否为该族的合法 IP 文本。 */
    fun isFamilyIp(body: String, v6: Boolean): Boolean {
        val s = body.trim()
        if (!s.matches(Regex("[0-9a-fA-F:.]{3,45}"))) return false
        return if (v6) s.contains(':') else s.contains('.') && !s.contains(':')
    }

    /** 连接中 IPv6 出口查询成功 = IPv6 没被拦住。 */
    fun ipv6Leaked(connected: Boolean, exitV6: String?): Boolean =
        connected && exitV6 != null && isFamilyIp(exitV6, v6 = true)

    /** 连接中 IPv4 出口与直通相同 = IPv4 也没进隧道。 */
    fun ipv4Leaked(connected: Boolean, exitV4: String?, directV4: String?): Boolean =
        connected && exitV4 != null && directV4 != null &&
            isFamilyIp(exitV4, v6 = false) && exitV4.trim() == directV4.trim()

    fun warning(connected: Boolean, exitV4: String?, exitV6: String?, directV4: String?): String? =
        when {
            ipv6Leaked(connected, exitV6) ->
                "⚠️ IPv6 泄漏：出口 IPv6 是本地宽带地址，没进隧道"
            ipv4Leaked(connected, exitV4, directV4) ->
                "⚠️ IPv4 泄漏：出口与直通相同，没进隧道"
            else -> null
        }
}
