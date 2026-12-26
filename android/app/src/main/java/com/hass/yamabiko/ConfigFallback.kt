package com.hass.yamabiko

/**
 * tv-v5 连接失败降级阶梯（纯逻辑，可单测）。
 *
 * 根因：tv-v4 把 tun-mtu 降到 1180，但 VpnService 适配器带 IPv6 地址
 * （fd00::2/64）时 MTU 必须 >= IPv6 最小 MTU 1280，establish() 直接抛
 * 「Cannot set address」，反复重连都失败。tv-v3 的 1280 能连。
 *
 * 降级阶梯（连接失败时逐级退，保证至少回到 tv-v3 水平能连上）：
 *  level 1：tun-mtu 抬回 1280（修 Cannot set address）
 *  level 2：paths 回 2、去掉 fec min/harq 冗余（tv-v3 参数组合）
 */
object ConfigFallback {

    /** 适配器带 IPv6 地址时 MTU 下限（IPv6 最小 MTU）。 */
    const val IPV6_MIN_MTU = 1280

    fun clampMtu(mtu: Int, hasIpv6: Boolean): Int =
        if (hasIpv6 && mtu < IPV6_MIN_MTU) IPV6_MIN_MTU else mtu

    /** 按阶梯改写 TOML 配置；返回改写后文本（与原文本相同表示无可降）。 */
    fun downgrade(config: String, level: Int): String {
        var out = config
        if (level >= 1) {
            out = out.replace(Regex("""(?m)^tun-mtu\s*=\s*\d+"""), "tun-mtu = 1280")
        }
        if (level >= 2) {
            out = out.replace(Regex("""(?m)^paths\s*=\s*\d+"""), "paths = 2")
            out = out.replace(Regex("""(?m)^min\s*=\s*\d+\n?"""), "")
            out = out.replace(Regex("""(?m)^harq\s*=\s*\w+\n?"""), "")
        }
        return out
    }

    /** tv-v8：无条件去掉 fec min/harq（旧持久化配置也生效）。
     *  服务端实测 min=2+harq 修复开销 200%~1200%，洪泛打满电视 UDP。 */
    fun stripFecRedundancy(config: String): String =
        config.replace(Regex("""(?m)^min\s*=\s*\d+\n?"""), "")
            .replace(Regex("""(?m)^harq\s*=\s*\w+\n?"""), "")

    /** 日志用参数摘要（不含密码/地址）。 */
    fun summarize(config: String): String {
        fun grab(key: String): String =
            Regex("""(?m)^$key\s*=\s*(\S+)""").find(config)?.groupValues?.get(1) ?: "-"
        return "mtu=${grab("tun-mtu")} paths=${grab("paths")} " +
            "keepalive=${grab("keepalive")} fecMin=${grab("min")} harq=${grab("harq")}"
    }
}
