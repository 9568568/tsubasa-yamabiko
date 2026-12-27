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
