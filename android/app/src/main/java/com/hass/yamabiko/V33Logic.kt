package com.hass.yamabiko

/**
 * v33 纯逻辑（无 Android 依赖，可单测）：节点模式徽标、旧 look 批量转
 * plain、同服务器导入替换计划、真故障转移判定与候选、两开关协调、
 * 脱敏诊断文本。设计借鉴 Bettbox 的节点/策略组组织，自研实现，
 * 未复制 Bettbox/mihomo 代码。
 */

/** 节点连接模式：look=quic 优先于 obfs（两者互斥，look 开时 obfs 恒关）。 */
enum class NodeMode { PLAIN, OBFS, LOOK }

object NodeModeLogic {
    fun modeOf(look: String, obfs: Boolean): NodeMode = when {
        look.trim().lowercase() == "quic" -> NodeMode.LOOK
        obfs -> NodeMode.OBFS
        else -> NodeMode.PLAIN
    }

    /** 卡片徽标文案：look 带域名并醒目标注（用户线路 look 易被掐）。 */
    fun badgeText(look: String, obfs: Boolean, lookName: String): String =
        when (modeOf(look, obfs)) {
            NodeMode.PLAIN -> "plain"
            NodeMode.OBFS -> "obfs"
            NodeMode.LOOK -> "⚠ look quic · " +
                lookName.trim().ifEmpty { "www.fastly.com" } + "（易被掐）"
        }

    fun isLook(look: String): Boolean = look.trim().lowercase() == "quic"

    /** 旧 look 节点转 plain：look 关、obfs 保持关（不顺带开混淆），
     *  lookName 保留（日后想开 look 域名还在），其余字段原样。 */
    fun toPlain(n: ShareNode): ShareNode =
        n.copy(look = "none", obfs = false)

    fun countLook(nodes: List<ShareNode>): Int = nodes.count { isLook(it.look) }

    /** 批量转 plain，返回 新列表 to 实际转换数；非 look 节点原样保留。 */
    fun convertAllLookToPlain(nodes: List<ShareNode>): Pair<List<ShareNode>, Int> {
        var changed = 0
        val out = nodes.map {
            if (isLook(it.look)) { changed++; toPlain(it) } else it
        }
        return out to changed
    }

    /** 同服务器判定键：server 去方括号/大小写/空白 + port。 */
    fun serverKey(server: String, port: String): String =
        server.trim().removeSurrounding("[", "]").lowercase() + ":" + port.trim()
}

/** 导入计划动作：替换已有下标，或追加。 */
sealed class ImportAction {
    data class Replace(val existingIndex: Int) : ImportAction()
    object Append : ImportAction()
}

object ImportMergeLogic {
    /**
     * 导入合并计划（纯逻辑）：replaceSame=true 时，导入节点与已有节点
     * server+port 相同则替换该位置（导入节点自带密码，替换不丢密码；
     * 调用方保留旧节点延迟等本地字段）；同一批导入里同服务器多条，
     * 第一条替换、后续追加（不互相覆盖丢节点）。replaceSame=false
     * 全部追加（旧行为）。返回与 incoming 等长的动作表。
     */
    fun plan(
        existingKeys: List<String>,
        incomingKeys: List<String>,
        replaceSame: Boolean
    ): List<ImportAction> {
        if (!replaceSame) return incomingKeys.map { ImportAction.Append }
        val used = mutableSetOf<Int>()
        return incomingKeys.map { key ->
            val idx = existingKeys.indices.firstOrNull {
                it !in used && existingKeys[it] == key
            }
            if (idx == null) ImportAction.Append
            else { used.add(idx); ImportAction.Replace(idx) }
        }
    }

    /** 本批导入与已有同服务器的条数（确认框提示用）。 */
    fun duplicateCount(existingKeys: List<String>, incomingKeys: List<String>): Int {
        val existing = existingKeys.toSet()
        return incomingKeys.count { it in existing }
    }
}

/**
 * v33 真故障转移 + 两开关协调：
 * - 自动选最快（autoSelectFastest）：只管连接前测速选优（初始选节点）。
 * - 故障转移（failover）：只管连接中断流时切下一个节点。
 * 两开关独立、默认都关；任一开时手动选节点后本次会话不再自动切/选
 * （manualSessionOff），避免和用户选择打架；下次打开 App 恢复。
 */
object FailoverLogic {
    /** 坏节点临时拉黑冷却期（与 AutoSelectLogic 一致，10 分钟）。 */
    const val BLACKLIST_MS = AutoSelectLogic.FAIL_COOLDOWN_MS

    /** 连接前自动选最快是否允许。 */
    fun initialPickAllowed(autoFastest: Boolean, manualSessionOff: Boolean): Boolean =
        autoFastest && !manualSessionOff

    /** 断流自动切节点是否允许（只看故障转移开关，不看自动选最快）。 */
    fun disconnectSwitchAllowed(failover: Boolean, manualSessionOff: Boolean): Boolean =
        failover && !manualSessionOff

    /**
     * 故障转移触发判定（在看门狗经隧道真实探测的基础上）：
     * - 连续 2 次探测失败：真断流，触发。
     * - 1 次探测失败 + paths 全死 + 下行增量为 0：路径已全灭且无流量，
     *   不等第二拍，触发。
     * - 探测成功（failStreak=0）永不触发，空闲无流量不误切。
     * 注：看门狗 shouldRestartNow 决定是否重连，本函数决定这次重连
     * 是否顺带切节点；网络变化类重连不走故障转移（本地网络问题）。
     */
    fun triggered(failStreak: Int, deadPaths: Int, totalPaths: Int, downDelta: Long): Boolean {
        if (failStreak >= 2) return true
        if (failStreak == 1 && totalPaths > 0 && deadPaths >= totalPaths &&
            downDelta <= 0L) return true
        return false
    }

    /**
     * 故障转移候选：优先 plain，其次 obfs，跳过 look（易被掐，不作
     * 故障转移目标）、跳过当前、跳过冷却/拉黑期内、跳过测速超时(-2)；
     * 同模式内已测通按延迟升序，未测(-1)排其后按原顺序。
     * 无候选返回 null（调用方重启当前节点，不切 look）。
     */
    fun pickNext(
        modes: List<NodeMode>,
        latencies: List<Long>,
        current: Int,
        failedAtMs: Map<Int, Long>,
        nowMs: Long,
        blacklistMs: Long = BLACKLIST_MS
    ): Int? {
        fun order(mode: NodeMode): List<Int> {
            val idx = modes.indices.filter { i ->
                modes[i] == mode && i != current && latencies.getOrElse(i) { -1L } != -2L &&
                    (failedAtMs[i]?.let { nowMs - it >= blacklistMs } ?: true)
            }
            val measured = idx.filter { latencies[it] > 0 }
                .sortedWith(compareBy({ latencies[it] }, { it }))
            val unknown = idx.filter { latencies[it] == -1L }
            return measured + unknown
        }
        return (order(NodeMode.PLAIN) + order(NodeMode.OBFS)).firstOrNull()
    }

    /** 拉黑是否仍生效。 */
    fun isBlacklisted(failedAtMs: Long?, nowMs: Long, blacklistMs: Long = BLACKLIST_MS): Boolean =
        failedAtMs != null && nowMs - failedAtMs < blacklistMs
}

/** 脱敏诊断面板文本组装：入参只有节点名与模式，不含密码/服务器地址/
 *  完整链接，复制出去可直接发给人看。 */
object DiagPanelLogic {
    fun build(
        appVersion: String,
        coreVersion: String,
        nodeName: String,
        modeBadge: String,
        status: String,
        pathsAlive: Int,
        pathsTotal: Int,
        probeOk: Int, // -1 未探测 0 失败 1 成功
        upTotal: String,
        downTotal: String,
        upDelta: String,
        downDelta: String,
        exitIp: String,
        lastReconnectReason: String,
        lastReconnectAt: String,
        autoFastest: Boolean,
        failover: Boolean,
        blacklistedCount: Int
    ): String {
        val paths = if (pathsTotal > 0) "$pathsAlive/$pathsTotal 存活" else "未知（未连接或核心未报）"
        val probe = when (probeOk) {
            1 -> "成功"; 0 -> "失败"; else -> "未探测"
        }
        return listOf(
            "yamabiko $appVersion · 核心 $coreVersion 诊断（脱敏：无密码/地址）",
            "节点：${nodeName.ifBlank { "（无）" }} · 模式 $modeBadge",
            "状态：$status",
            "paths：$paths · 经隧道探测：$probe",
            "流量累计：↑ $upTotal · ↓ $downTotal",
            "最近探测间隔增量：↑ $upDelta · ↓ $downDelta",
            "出口 IP：${exitIp.ifBlank { "—" }}",
            "最近重连：${lastReconnectReason.ifBlank { "无" }}" +
                if (lastReconnectAt.isNotBlank()) "（$lastReconnectAt）" else "",
            "开关：自动选最快=${if (autoFastest) "开" else "关"} · " +
                "故障转移=${if (failover) "开" else "关"} · 拉黑冷却中节点 $blacklistedCount 个"
        ).joinToString("\n")
    }
}
