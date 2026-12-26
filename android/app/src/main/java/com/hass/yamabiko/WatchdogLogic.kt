package com.hass.yamabiko

/** tv-v4 看门狗判定纯逻辑（可单测）：电视 IPv6 路径约 1 分钟全死，
 *  不能等 pathsDead=true 才重连。结合三路信号判真断流、防误判：
 *  隧道真实探测、核心 paths 存活、下行流量增量。 */
object WatchdogLogic {
    /** 下行增量低于此值视为停滞（探测本身的流量也远小于此）。 */
    const val STALL_DOWN_BYTES = 8_192L

    /**
     * 是否立即自愈重连：
     * - 连续 2 次探测失败：真断流（原口径）。
     * - 1 次探测失败 + 已有路径死亡 + 下行停滞：路径正在成片死，
     *   不等全死，提前重建（新源端口绕开被限速/状态过期的 UDP 流）。
     * - 探测成功一律不重连（空闲无流量不误杀）。
     */
    fun shouldRestartNow(
        failStreak: Int,
        deadPaths: Int,
        totalPaths: Int,
        downDelta: Long
    ): Boolean {
        if (failStreak >= 2) return true
        if (failStreak == 1 && totalPaths > 0 && deadPaths > 0 &&
            downDelta < STALL_DOWN_BYTES) return true
        return false
    }

    /** 本地全局 IPv6 集合变化（前缀/临时地址轮换）→ 旧 UDP 会话多半已死。
     *  初次快照为空集不算变化；从有到无（IPv6 掉线）算变化。 */
    fun ipv6Changed(before: Set<String>, after: Set<String>): Boolean =
        before.isNotEmpty() && before != after

    /** TV 重连退避：电视无人值守且 IPv4 无流量兜底，重连要快。 */
    fun backoffMs(attempt: Int, tv: Boolean): Long {
        val table = if (tv) longArrayOf(1_000, 2_000, 4_000, 8_000, 15_000)
            else longArrayOf(2_000, 5_000, 10_000, 20_000, 30_000)
        return table[(attempt - 1).coerceIn(0, table.size - 1)]
    }
}
