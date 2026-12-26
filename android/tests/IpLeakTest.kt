package com.hass.yamabiko

fun check(name: String, cond: Boolean) {
    println((if (cond) "PASS " else "FAIL ") + name)
    if (!cond) kotlin.system.exitProcess(1)
}

fun main() {
    // 电视实测场景：出口 IPv6 与直通同为家宽 2409 开头 -> 泄漏
    check("tv v6 leak", IpLeak.ipv6Leaked(true, "2409:8a34:4c14:4570:78b2:a185:f9b8:4dce"))
    check("tv v6 leak warn", IpLeak.warning(true, "1.2.3.4",
        "2409:8a34::1", "5.6.7.8")?.contains("IPv6 泄漏") == true)
    // IPv6 被拦截查不到 -> 正常
    check("v6 blocked ok", !IpLeak.ipv6Leaked(true, null))
    check("v6 blocked no warn", IpLeak.warning(true, "1.2.3.4", null, "5.6.7.8") == null)
    // 未连接时查到 IPv6 不算泄漏
    check("not connected no leak", !IpLeak.ipv6Leaked(false, "2409::1"))
    // IPv4 出口与直通相同 -> 泄漏
    check("v4 leak", IpLeak.ipv4Leaked(true, "5.6.7.8", "5.6.7.8"))
    check("v4 diff ok", !IpLeak.ipv4Leaked(true, "1.2.3.4", "5.6.7.8"))
    // 族校验：v4 服务返回 v6 文本不接受，反之亦然
    check("family v4", IpLeak.isFamilyIp("1.2.3.4", false) && !IpLeak.isFamilyIp("2409::1", false))
    check("family v6", IpLeak.isFamilyIp("2409::1", true) && !IpLeak.isFamilyIp("1.2.3.4", true))
    check("family junk", !IpLeak.isFamilyIp("error page", true) && !IpLeak.isFamilyIp("", false))
    println("ALL PASS")
}
