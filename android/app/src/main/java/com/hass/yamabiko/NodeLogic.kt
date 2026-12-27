package com.hass.yamabiko

/** 删除后当前下标：删空返回 -1（无节点状态）；删当前切剩余第一个；
 *  删当前之前的节点下标左移；其余不变。 */
fun currentAfterDelete(sizeBefore: Int, deleted: Int, current: Int): Int {
    if (sizeBefore <= 1) return -1
    return when {
        deleted == current -> 0
        deleted < current -> current - 1
        else -> current
    }
}

/** 空列表新增时的默认节点（地址密码留空待填）。 */
fun defaultNode(name: String) = Node(
    name = name, server = "", port = "55355", password = "",
    tunAddr = "10.9.0.2/24", paths = "4",
    fec = true, obfs = false, chinaDirect = true,
    streams = true, look = "none", lookName = "www.fastly.com", also = "")

/** 旧版单节点迁移：只有用户自己填过真实地址才迁移为一个节点；
 *  无地址/占位地址（首次安装）返回 null，即空列表、不预置。 */
fun legacyMigrationNode(
    server: String?, port: String?, password: String?, tunAddr: String?,
    paths: String?, fec: Boolean, obfs: Boolean, chinaDirect: Boolean
): Node? {
    val addr = server?.trim().orEmpty()
    if (addr.isEmpty() || addr == "203.0.113.1") return null
    return Node(
        name = "节点", server = addr, port = port?.ifBlank { "55355" } ?: "55355",
        password = password ?: "", tunAddr = tunAddr?.ifBlank { "10.9.0.2/24" } ?: "10.9.0.2/24",
        paths = paths?.ifBlank { "4" } ?: "4",
        fec = fec, obfs = obfs, chinaDirect = chinaDirect,
        streams = true, look = "none", lookName = "www.fastly.com", also = "")
}
