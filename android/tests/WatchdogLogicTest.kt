package com.hass.yamabiko

fun check(name: String, cond: Boolean) {
    println((if (cond) "PASS " else "FAIL ") + name)
    if (!cond) kotlin.system.exitProcess(1)
}

fun main() {
    // 电视实测场景：1 次探测失败 + 路径已死 + 下行停滞 -> 提前自愈
    check("early heal", WatchdogLogic.shouldRestartNow(1, 1, 3, 0))
    check("early heal all dead", WatchdogLogic.shouldRestartNow(1, 3, 3, 100))
    // 探测失败但路径全活、下行还在走：可能是探测目标抖动，不误杀
    check("no kill flowing", !WatchdogLogic.shouldRestartNow(1, 0, 3, 5_000_000))
    check("no kill dead but flowing", !WatchdogLogic.shouldRestartNow(1, 1, 3, 5_000_000))
    check("no kill no path info", !WatchdogLogic.shouldRestartNow(1, 0, 0, 0))
    // 连续 2 次失败无条件重连（原口径）
    check("two fails restart", WatchdogLogic.shouldRestartNow(2, 0, 0, 5_000_000))
    // 探测成功不重连（空闲无流量）
    check("idle ok", !WatchdogLogic.shouldRestartNow(0, 2, 3, 0))

    // IPv6 地址变化
    check("v6 same", !WatchdogLogic.ipv6Changed(setOf("240e::1"), setOf("240e::1")))
    check("v6 rotated", WatchdogLogic.ipv6Changed(setOf("240e::1"), setOf("240e::2")))
    check("v6 lost", WatchdogLogic.ipv6Changed(setOf("240e::1"), emptySet()))
    check("v6 first snapshot", !WatchdogLogic.ipv6Changed(emptySet(), setOf("240e::1")))

    // 退避：TV 更快
    check("tv backoff fast", WatchdogLogic.backoffMs(1, true) == 1_000L)
    check("tv backoff cap", WatchdogLogic.backoffMs(99, true) == 15_000L)
    check("phone backoff unchanged", WatchdogLogic.backoffMs(1, false) == 2_000L)
    println("ALL PASS")
}
