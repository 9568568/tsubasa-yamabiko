package com.hass.yamabiko

import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject

/** 软件版本（与 AndroidManifest versionName 同步维护）。 */
const val APP_VERSION = "v21"
const val APP_VERSION_NAME = "310.34-android21"
const val CORE_VERSION = "310.34"

data class Node(
    var name: String,
    var server: String,
    var port: String,
    var password: String,
    var tunAddr: String,
    var paths: String,
    var fec: Boolean,
    var obfs: Boolean,
    var chinaDirect: Boolean,
    /** streams（TCP 走流）：默认开，与 v20 恒开行为一致；旧配置无此字段迁移为开。 */
    var streams: Boolean = true,
    /** 上次延迟测试结果：毫秒，-1=未测，-2=超时；latencyKind=ICMP/TCP/超时。 */
    var latencyMs: Long = -1,
    var latencyKind: String = ""
) {
    fun toJson(): JSONObject = JSONObject()
        .put("name", name).put("server", server).put("port", port)
        .put("password", password).put("tunAddr", tunAddr).put("paths", paths)
        .put("fec", fec).put("obfs", obfs).put("chinaDirect", chinaDirect).put("streams", streams)
        .put("latencyMs", latencyMs).put("latencyKind", latencyKind)

    companion object {
        fun fromJson(o: JSONObject) = Node(
            o.optString("name", "节点"), o.optString("server", ""),
            o.optString("port", "15300"), o.optString("password", ""),
            o.optString("tunAddr", "10.9.0.2/24"), o.optString("paths", "4"),
            o.optBoolean("fec", true), o.optBoolean("obfs", true),
            o.optBoolean("chinaDirect", true),
            o.optBoolean("streams", true),
            o.optLong("latencyMs", -1), o.optString("latencyKind", ""))
    }
}

/**
 * 节点持久化：SharedPreferences "config" 里的 nodes(JSON 数组) + currentNode(下标)。
 * 首次（无 nodes）从 v2 单节点配置迁移：现有配置变第一个节点 acck（密码不丢），
 * 再预置 acck-IPv6（其余同 acck，密码运行时复制已填密码）。
 * __IPV6_SERVER__ 在本地构建时由 build.sh 从 ipv6-server.txt 注入，公开源码只有占位符。
 */
fun loadNodes(prefs: SharedPreferences): Pair<MutableList<Node>, Int> {
    val raw = prefs.getString("nodes", null)
    if (raw != null) {
        try {
            val arr = JSONArray(raw)
            val list = mutableListOf<Node>()
            for (i in 0 until arr.length()) list.add(Node.fromJson(arr.getJSONObject(i)))
            if (list.isNotEmpty()) {
                val cur = prefs.getInt("currentNode", 0).coerceIn(0, list.size - 1)
                return list to cur
            }
        } catch (_: Exception) { /* 损坏则走迁移重建 */ }
    }
    val base = Node(
        name = "acck",
        server = prefs.getString("server", "203.0.113.1")!!,
        port = prefs.getString("port", "15300")!!,
        password = prefs.getString("password", "")!!,
        tunAddr = prefs.getString("tunAddr", "10.9.0.2/24")!!,
        paths = prefs.getString("paths", "4")!!,
        fec = prefs.getBoolean("fec", true),
        obfs = prefs.getBoolean("obfs", true),
        chinaDirect = prefs.getBoolean("chinaDirect", true))
    val v6 = base.copy(name = "acck-IPv6", server = "__IPV6_SERVER__")
    val list = mutableListOf(base, v6)
    saveNodes(prefs, list, 0)
    return list to 0
}

fun saveNodes(prefs: SharedPreferences, nodes: List<Node>, current: Int) {
    val arr = JSONArray()
    for (n in nodes) arr.put(n.toJson())
    prefs.edit().putString("nodes", arr.toString()).putInt("currentNode", current).apply()
}

/** Node <-> tsubasa:// 分享链接的中间模型转换（延迟结果不进链接）。 */
fun Node.toShare() = ShareNode(name, server, port, password, tunAddr, paths, fec, obfs, chinaDirect, streams)
fun ShareNode.toNode() = Node(name, server, port, password, tunAddr, paths, fec, obfs, chinaDirect, streams)
