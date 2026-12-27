package com.hass.yamabiko

fun checkN(name: String, cond: Boolean) {
    println((if (cond) "PASS " else "FAIL ") + name)
    if (!cond) kotlin.system.exitProcess(1)
}

fun main() {
    // 删到零个
    checkN("delete last -> -1", currentAfterDelete(1, 0, 0) == -1)
    // 删当前（非空）切剩余第一个
    checkN("delete current -> 0", currentAfterDelete(3, 1, 1) == 0)
    checkN("delete current last -> 0", currentAfterDelete(3, 2, 2) == 0)
    // 删当前之前的左移
    checkN("delete before current shifts", currentAfterDelete(3, 0, 2) == 1)
    // 删当前之后的不变
    checkN("delete after current keeps", currentAfterDelete(3, 2, 0) == 0)
    // 空列表默认节点
    val d = defaultNode("新节点1")
    checkN("default node blank server", d.server.isEmpty() && d.password.isEmpty())
    checkN("default node port/paths", d.port == "55355" && d.paths == "4")
    checkN("default node look none", d.look == "none" && !d.obfs)
    // v28 首次安装不预置：无旧配置/占位地址 -> 空列表
    checkN("first install no preset", legacyMigrationNode(null, null, null, null, null, true, false, true) == null)
    checkN("placeholder no preset", legacyMigrationNode("203.0.113.1", "15300", "", null, null, true, false, true) == null)
    checkN("blank no preset", legacyMigrationNode("  ", null, null, null, null, true, false, true) == null)
    // 旧单节点用户自填配置只迁移一个
    val legacy = legacyMigrationNode("192.0.2.9", "55355", "pw", null, null, true, false, true)
    checkN("legacy migrates one", legacy?.server == "192.0.2.9" && legacy.password == "pw" && legacy.look == "none")
    println("ALL PASS")
}
