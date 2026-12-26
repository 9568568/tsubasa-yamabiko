package com.hass.yamabiko

/**
 * 局域网导入的本机 IP 选择（纯逻辑，可单测）。
 *
 * 电视常同时有 WiFi、以太网、VPN/tun 等多个接口，旧实现随便取第一个
 * 私有地址，经常取到 tun 或没接网的那张卡，手机打不开。
 * 这里枚举全部候选，排除 loopback / VPN / tun / 链路本地，
 * 按「当前默认网络且已验证能上网 > WiFi/以太网 > 其他私有地址」排序，
 * 界面把候选全列出来，哪个能上网用哪个。
 */
data class LanCandidate(
    val iface: String,          // 接口名，如 wlan0 / eth0 / tun0
    val ip: String,             // IPv4 地址
    val isUp: Boolean = true,
    val isLoopback: Boolean = false,
    val isVirtual: Boolean = false,
    val isWifi: Boolean = false,
    val isEthernet: Boolean = false,
    val isVpn: Boolean = false, // ConnectivityManager TRANSPORT_VPN
    val isActiveNetwork: Boolean = false,   // 当前默认网络
    val hasInternet: Boolean = false,       // NET_CAPABILITY_INTERNET
    val isValidated: Boolean = false        // NET_CAPABILITY_VALIDATED（已验证能上网）
) {
    /** 界面显示的类型标签。 */
    val label: String get() = when {
        isWifi -> "WiFi"
        isEthernet -> "有线"
        else -> iface
    }
    val online: Boolean get() = isActiveNetwork && hasInternet && isValidated
}

object LanIpPicker {
    // VPN/隧道/虚拟接口名前缀：这些地址手机在局域网里够不着
    private val badPrefixes = listOf(
        "tun", "tap", "ppp", "dummy", "ipsec", "wg", "tailscale", "zt", "vbox", "docker", "br-"
    )

    fun isRfc1918(ip: String): Boolean {
        val p = ip.split('.').map { it.toIntOrNull() ?: return false }
        if (p.size != 4 || p.any { it !in 0..255 }) return false
        return p[0] == 10 ||
            (p[0] == 172 && p[1] in 16..31) ||
            (p[0] == 192 && p[1] == 168)
    }

    fun isLinkLocal(ip: String): Boolean = ip.startsWith("169.254.")

    private fun usable(c: LanCandidate): Boolean {
        if (!c.isUp || c.isLoopback || c.isVpn) return false
        val name = c.iface.lowercase()
        if (badPrefixes.any { name.startsWith(it) }) return false
        if (isLinkLocal(c.ip)) return false
        return isRfc1918(c.ip)
    }

    private fun score(c: LanCandidate): Int {
        var s = 0
        if (c.online) s += 1000                 // 默认网络 + 已验证能上网：最优先
        else if (c.isActiveNetwork && c.hasInternet) s += 600
        else if (c.hasInternet && c.isValidated) s += 400
        else if (c.hasInternet) s += 200
        if (c.isWifi) s += 50                   // 同等联网状态下 WiFi 略优先于有线
        if (c.isEthernet) s += 40               // （电视多为 WiFi 连、手机同 WiFi）
        if (c.isVirtual) s -= 100
        return s
    }

    /** 过滤 + 去重 + 按可用性排序，第一个就是推荐地址。 */
    fun pick(candidates: List<LanCandidate>): List<LanCandidate> =
        candidates.filter(::usable)
            .distinctBy { it.ip }
            .sortedWith(compareByDescending<LanCandidate> { score(it) }
                .thenBy { it.iface }.thenBy { it.ip })
}
