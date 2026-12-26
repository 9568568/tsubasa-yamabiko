package com.hass.yamabiko

fun checkFb(name: String, cond: Boolean) {
    println((if (cond) "PASS " else "FAIL ") + name)
    if (!cond) kotlin.system.exitProcess(1)
}

fun main() {
    val tv4 = """
        keepalive = "3s"
        paths = 3
        tun-mtu = 1180
        [fec]
        enabled = true
        min = 2
        harq = true
    """.trimIndent()
    // level1 只抬 mtu
    val l1 = ConfigFallback.downgrade(tv4, 1)
    checkFb("l1 mtu 1280", l1.contains("tun-mtu = 1280"))
    checkFb("l1 paths kept", l1.contains("paths = 3"))
    // level2 回 tv-v3 组合
    val l2 = ConfigFallback.downgrade(tv4, 2)
    checkFb("l2 paths 2", l2.contains("paths = 2"))
    checkFb("l2 fec min removed", !l2.contains("min ="))
    checkFb("l2 harq removed", !l2.contains("harq"))
    checkFb("l2 fec still enabled", l2.contains("enabled = true"))
    // 已是好参数不改（无可降时返回原文，服务层据此停降级）
    val good = "paths = 2\ntun-mtu = 1280\n"
    checkFb("good unchanged l1", ConfigFallback.downgrade(good, 1) == good)
    // clamp：带 IPv6 地址 mtu 下限 1280
    checkFb("clamp v6 1180->1280", ConfigFallback.clampMtu(1180, true) == 1280)
    checkFb("clamp v6 1380 kept", ConfigFallback.clampMtu(1380, true) == 1380)
    checkFb("clamp v4 1180 kept", ConfigFallback.clampMtu(1180, false) == 1180)
    checkFb("summary", ConfigFallback.summarize(tv4).contains("mtu=1180"))
    // tv-v8 stripFecRedundancy：无条件去 min/harq，其余不动
    val stripped = ConfigFallback.stripFecRedundancy(tv4)
    checkFb("strip min", !stripped.contains("min ="))
    checkFb("strip harq", !stripped.contains("harq"))
    checkFb("strip keeps fec enabled", stripped.contains("enabled = true"))
    checkFb("strip idempotent", ConfigFallback.stripFecRedundancy(stripped) == stripped)
    println("ALL PASS")
}
