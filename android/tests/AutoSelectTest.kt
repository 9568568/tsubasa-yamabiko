package com.hass.yamabiko

fun checkA(name: String, cond: Boolean) {
    println((if (cond) "PASS " else "FAIL ") + name)
    if (!cond) kotlin.system.exitProcess(1)
}

fun main() {
    // 排序：已测通按延迟升序，未测其后，超时不作候选
    checkA("order by latency",
        AutoSelectLogic.candidateOrder(listOf(300L, 35L, 150L)) == listOf(1, 2, 0))
    checkA("order unknown after measured, timeout excluded",
        AutoSelectLogic.candidateOrder(listOf(-1L, 50L, -2L, -1L)) == listOf(1, 0, 3))
    checkA("order tie keeps original",
        AutoSelectLogic.candidateOrder(listOf(50L, 50L)) == listOf(0, 1))

    // 选最快：只认实测通
    checkA("pick fastest", AutoSelectLogic.pickFastest(listOf(300L, 35L, 150L)) == 1)
    checkA("pick all fail -> null",
        AutoSelectLogic.pickFastest(listOf(-2L, -2L)) == null)
    checkA("pick all unknown -> null",
        AutoSelectLogic.pickFastest(listOf(-1L, -1L)) == null)
    checkA("pick empty -> null", AutoSelectLogic.pickFastest(emptyList()) == null)

    // 断流切换：选下一个最快、跳过当前
    val lat = listOf(35L, 150L, 300L)
    checkA("next after failure picks next fastest",
        AutoSelectLogic.nextAfterFailure(lat, 0, emptyMap(), 1_000_000L) == 1)
    // 冷却期内不切回刚失败的节点
    checkA("cooldown skips recently failed",
        AutoSelectLogic.nextAfterFailure(lat, 1,
            mapOf(0 to 1_000_000L), 1_060_000L) == 2)
    // 冷却期满可切回
    checkA("cooldown expired allows back",
        AutoSelectLogic.nextAfterFailure(lat, 1,
            mapOf(0 to 1_000_000L),
            1_000_000L + AutoSelectLogic.FAIL_COOLDOWN_MS) == 0)
    // 全在冷却/超时 -> null（退回重启当前）
    checkA("all cooling -> null",
        AutoSelectLogic.nextAfterFailure(listOf(35L, 150L), 0,
            mapOf(1 to 1_000_000L), 1_060_000L) == null)
    checkA("single node -> null",
        AutoSelectLogic.nextAfterFailure(listOf(35L), 0, emptyMap(), 0L) == null)
    // 未测节点可作断流候选（无延迟数据时按顺序试）
    checkA("unknown candidate after failure",
        AutoSelectLogic.nextAfterFailure(listOf(-1L, -1L, -1L), 0,
            emptyMap(), 0L) == 1)

    // 防抖：窗口内上限
    val now = 10_000_000L
    checkA("allow under cap",
        AutoSelectLogic.allowSwitch(listOf(now - 1000, now - 2000), now))
    checkA("block at cap",
        !AutoSelectLogic.allowSwitch(
            List(AutoSelectLogic.SWITCH_MAX_PER_WINDOW) { now - 1000 }, now))
    checkA("old switches outside window ignored",
        AutoSelectLogic.allowSwitch(
            List(AutoSelectLogic.SWITCH_MAX_PER_WINDOW) {
                now - AutoSelectLogic.SWITCH_WINDOW_MS - 1000
            }, now))
    println("ALL PASS")
}
