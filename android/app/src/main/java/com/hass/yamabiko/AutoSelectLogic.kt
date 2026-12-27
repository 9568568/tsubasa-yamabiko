package com.hass.yamabiko

/** v26 自动选最快节点 + 断流自动切换的纯逻辑（可单测）。
 *  开关默认关；关时调用方完全不走这里，行为与 v25 一致。 */
object AutoSelectLogic {
    /** 刚断流的节点冷却期：期内不再切回，避免两节点来回横跳。 */
    const val FAIL_COOLDOWN_MS = 10 * 60_000L
    /** 自动切换防抖：窗口内最多切几次，超限只重启当前节点。 */
    const val SWITCH_WINDOW_MS = 10 * 60_000L
    const val SWITCH_MAX_PER_WINDOW = 4

    /** 候选顺序：已测通（latency>0）按延迟升序（同延迟按原顺序）；
     *  未测（-1）按原顺序排其后（断流时可试）；超时（-2）不作候选。 */
    fun candidateOrder(latencies: List<Long>): List<Int> {
        val measured = latencies.indices
            .filter { latencies[it] > 0 }
            .sortedWith(compareBy({ latencies[it] }, { it }))
        val unknown = latencies.indices.filter { latencies[it] == -1L }
        return measured + unknown
    }

    /** 最快可用节点下标：只认实测通的；全失败/全未测返回 null
     *  （调用方用当前节点并提示，不乱切）。 */
    fun pickFastest(latencies: List<Long>): Int? =
        candidateOrder(latencies).firstOrNull { latencies[it] > 0 }

    /** 断流后下一个候选：候选顺序里第一个不是当前、且不在冷却期的；
     *  无候选返回 null（调用方退回重启当前节点）。 */
    fun nextAfterFailure(
        latencies: List<Long>,
        current: Int,
        failedAtMs: Map<Int, Long>,
        nowMs: Long,
        cooldownMs: Long = FAIL_COOLDOWN_MS
    ): Int? = candidateOrder(latencies).firstOrNull { i ->
        i != current && (failedAtMs[i]?.let { nowMs - it >= cooldownMs } ?: true)
    }

    /** 防抖：窗口内自动切换次数未超上限才允许再切。 */
    fun allowSwitch(
        switchTimesMs: List<Long>,
        nowMs: Long,
        windowMs: Long = SWITCH_WINDOW_MS,
        maxPerWindow: Int = SWITCH_MAX_PER_WINDOW
    ): Boolean = switchTimesMs.count { nowMs - it <= windowMs } < maxPerWindow
}
