package com.hass.yamabiko

fun checkV(name: String, cond: Boolean) {
    println((if (cond) "PASS " else "FAIL ") + name)
    if (!cond) kotlin.system.exitProcess(1)
}

fun sn(name: String, server: String, look: String = "none", obfs: Boolean = false,
       pw: String = "pw-$name", port: String = "55355") = ShareNode(
    name, server, port, pw, "10.9.0.2/24", "4", true, obfs, true, true,
    look, "www.fastly.com", "", if (look == "quic") "browser" else "")

fun main() {
    // 1. 模式徽标
    checkV("mode plain", NodeModeLogic.modeOf("none", false) == NodeMode.PLAIN)
    checkV("mode obfs", NodeModeLogic.modeOf("none", true) == NodeMode.OBFS)
    checkV("mode look wins over obfs", NodeModeLogic.modeOf("quic", true) == NodeMode.LOOK)
    checkV("badge plain", NodeModeLogic.badgeText("none", false, "www.fastly.com") == "plain")
    checkV("badge obfs", NodeModeLogic.badgeText("none", true, "www.fastly.com") == "obfs")
    val lookBadge = NodeModeLogic.badgeText("quic", false, "www.intel.com")
    checkV("badge look warns with domain",
        lookBadge.contains("⚠") && lookBadge.contains("look quic") &&
            lookBadge.contains("www.intel.com"))
    checkV("badge look empty domain defaults",
        NodeModeLogic.badgeText("quic", false, "").contains("www.fastly.com"))

    // 批量旧 look 转 plain：密码/域名保留，obfs 不顺带开，非 look 不动
    val mixed = listOf(
        sn("a", "192.0.2.1", look = "quic"),
        sn("b", "192.0.2.2", obfs = true),
        sn("c", "192.0.2.3"),
        sn("d", "192.0.2.4", look = "quic"))
    val (converted, changed) = NodeModeLogic.convertAllLookToPlain(mixed)
    checkV("convert count", changed == 2 && NodeModeLogic.countLook(converted) == 0)
    checkV("converted plain obfs stays off",
        converted[0].look == "none" && !converted[0].obfs && !converted[3].obfs)
    checkV("converted keeps password and lookName",
        converted[0].password == "pw-a" && converted[0].lookName == "www.fastly.com")
    checkV("non-look untouched", converted[1].obfs && converted[2].look == "none")
    checkV("convert none -> 0",
        NodeModeLogic.convertAllLookToPlain(listOf(sn("x", "192.0.2.9"))).second == 0)

    // 同服务器导入替换计划
    checkV("serverKey normalizes brackets/case",
        NodeModeLogic.serverKey("[2001:DB8::1]", "55355") ==
            NodeModeLogic.serverKey("2001:db8::1", "55355"))
    val existing = listOf("192.0.2.1:55355", "192.0.2.2:55355")
    val planReplace = ImportMergeLogic.plan(existing,
        listOf("192.0.2.2:55355", "192.0.2.9:55355"), replaceSame = true)
    checkV("plan replace same server",
        planReplace[0] == ImportAction.Replace(1) && planReplace[1] == ImportAction.Append)
    checkV("plan append-all when not replacing",
        ImportMergeLogic.plan(existing, listOf("192.0.2.1:55355"), false)
            == listOf(ImportAction.Append))
    checkV("plan same-batch dup: first replaces, second appends",
        ImportMergeLogic.plan(existing,
            listOf("192.0.2.1:55355", "192.0.2.1:55355"), true)
            == listOf(ImportAction.Replace(0), ImportAction.Append))
    checkV("plan port differs -> append",
        ImportMergeLogic.plan(existing, listOf("192.0.2.1:9999"), true)
            == listOf(ImportAction.Append))
    checkV("duplicateCount",
        ImportMergeLogic.duplicateCount(existing,
            listOf("192.0.2.1:55355", "192.0.2.9:55355")) == 1)

    // 2. 两开关协调：自动选最快只管初始，故障转移只管断流
    checkV("coord both off", !FailoverLogic.initialPickAllowed(false, false) &&
        !FailoverLogic.disconnectSwitchAllowed(false, false))
    checkV("coord fastest only: initial yes, disconnect no",
        FailoverLogic.initialPickAllowed(true, false) &&
            !FailoverLogic.disconnectSwitchAllowed(false, false))
    checkV("coord failover only: initial no, disconnect yes",
        !FailoverLogic.initialPickAllowed(false, false) &&
            FailoverLogic.disconnectSwitchAllowed(true, false))
    checkV("coord manual session off blocks both",
        !FailoverLogic.initialPickAllowed(true, true) &&
            !FailoverLogic.disconnectSwitchAllowed(true, true))

    // 故障转移触发判定
    checkV("trigger 2 probe fails", FailoverLogic.triggered(2, 0, 4, 99999))
    checkV("trigger 1 fail + all paths dead + down 0",
        FailoverLogic.triggered(1, 4, 4, 0))
    checkV("no trigger 1 fail partial dead with traffic",
        !FailoverLogic.triggered(1, 2, 4, 5000))
    checkV("no trigger 1 fail all dead but traffic flowing",
        !FailoverLogic.triggered(1, 4, 4, 5000))
    checkV("no trigger probe ok idle", !FailoverLogic.triggered(0, 4, 4, 0))
    checkV("no trigger 1 fail no paths info down>0",
        !FailoverLogic.triggered(1, 0, 0, 100))

    // 候选：plain 优先于 obfs，跳过 look/冷却/超时/当前
    val modes = listOf(NodeMode.PLAIN, NodeMode.LOOK, NodeMode.OBFS,
        NodeMode.PLAIN, NodeMode.PLAIN)
    val lat = listOf(50L, 10L, 20L, 30L, -1L)
    checkV("pick plain fastest first (skip look/obfs)",
        FailoverLogic.pickNext(modes, lat, 0, emptyMap(), 1_000_000L) == 3)
    checkV("pick skips blacklisted plain -> unknown plain before obfs",
        FailoverLogic.pickNext(modes, lat, 0, mapOf(3 to 1_000_000L), 1_060_000L) == 4)
    checkV("pick falls to obfs when plain all cooling/unknown-timeout",
        FailoverLogic.pickNext(modes, listOf(50L, 10L, 20L, -2L, -2L), 0,
            emptyMap(), 1_000_000L) == 2)
    checkV("pick never look even if only look left",
        FailoverLogic.pickNext(listOf(NodeMode.PLAIN, NodeMode.LOOK),
            listOf(50L, 10L), 0, emptyMap(), 0L) == null)
    checkV("pick from look current goes plain",
        FailoverLogic.pickNext(modes, lat, 1, emptyMap(), 0L) == 3)
    checkV("blacklist expires after cooldown",
        FailoverLogic.pickNext(modes, lat, 0, mapOf(3 to 1_000_000L),
            1_000_000L + FailoverLogic.BLACKLIST_MS) == 3)
    checkV("isBlacklisted window",
        FailoverLogic.isBlacklisted(1000L, 2000L) &&
            !FailoverLogic.isBlacklisted(1000L, 1000L + FailoverLogic.BLACKLIST_MS) &&
            !FailoverLogic.isBlacklisted(null, 2000L))

    // 3. 脱敏诊断：含一屏信息，不含密码/地址（入参根本没有）
    val diag = DiagPanelLogic.build(
        "v33", "314.03", "节点甲", "plain", "已连接", 3, 4, 1,
        "1.0MB", "2.0MB", "0B", "0B", "203.0.113.9",
        "检测到断流", "12-31 15:00:00", autoFastest = false, failover = true,
        blacklistedCount = 1)
    checkV("diag has paths/mode/exit/reason",
        diag.contains("3/4 存活") && diag.contains("模式 plain") &&
            diag.contains("203.0.113.9") && diag.contains("检测到断流"))
    checkV("diag desensitized note", diag.contains("无密码/地址"))
    checkV("diag unknown paths", DiagPanelLogic.build(
        "v33", "314.03", "", "—", "未连接", -1, 0, -1, "0B", "0B", "0B", "0B",
        "", "", "", false, false, 0).contains("未知"))

    // 4. 混排链接提取
    val linkA = ShareLink.encode(sn("甲", "192.0.2.1"))
    val linkB = ShareLink.encode(sn("乙", "192.0.2.2", obfs = true))
    val messy = """
        这是我的节点，勿外泄：
        - name: 甲
          url: $linkA
        备用节点看这里（$linkB）。
        proxies:
          - $linkA
        说明文字没有链接的一行
    """.trimIndent()
    val extracted = ShareLink.extractLinks(messy)
    checkV("extract mixed count", extracted.size == 3)
    val (parsedMessy, failedMessy) = ShareLink.parseSubscription(messy)
    checkV("parse mixed ok, prose not counted failed",
        parsedMessy.size == 3 && failedMessy == 0 &&
            parsedMessy[0].name == "甲" && parsedMessy[1].obfs)
    val (parsedBad, failedBad) = ShareLink.parseSubscription(
        "说明\ntsubasa://pw@badhost:notaport#x\n$linkA\n")
    checkV("parse mixed bad link counted",
        parsedBad.size == 1 && failedBad == 1)
    checkV("extract markdown link",
        ShareLink.extractLinks("[点我导入]($linkA)").size == 1)
    checkV("extract quoted yaml",
        ShareLink.extractLinks("url: \"$linkB\"").first() == linkB)
    checkV("extract none", ShareLink.extractLinks("纯说明文字").isEmpty())
    // 深链本身就是一条链接，parse 直达（确认框隐藏密码由 UI 保证）
    checkV("deep link parse", ShareLink.parse(linkA)?.name == "甲")

    println("ALL PASS")
}
