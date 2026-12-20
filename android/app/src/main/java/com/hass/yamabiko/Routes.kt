package com.hass.yamabiko

import java.math.BigInteger

/**
 * 局域网直连（v7）：开关打开时这些网段不进隧道、走本地网络，
 * 这样连着 VPN 也能访问路由器（192.168.x.x）、局域网设备与组播发现。
 * 实现方式兼容 minSdk 26：不用 API 33 的 Builder.excludeRoute，
 * 而是把局域网网段并入核心返回的 outside 排除表，再算补集逐条 addRoute。
 */
val LAN_DIRECT_V4 = listOf(
    "10.0.0.0/8",        // 私有
    "172.16.0.0/12",     // 私有
    "192.168.0.0/16",    // 私有
    "169.254.0.0/16",    // 链路本地
    "224.0.0.0/4"        // 组播
)

/** IPv6 局域网段：本地链路 + ULA。全局 IPv6 仍进隧道被核心拒绝（ipv6=block）。 */
val LAN_DIRECT_V6 = listOf(
    "fe80::/10",         // 本地链路
    "fc00::/7"           // ULA（注意隧道自身 fd00::/64 在此范围内，靠 keep 保留）
)

/** 隧道自身 IPv6 网段（Builder.addAddress("fd00::2", 64) 的网络）。 */
const val TUN_V6_CIDR = "fd00::/64"

private data class IpRange(val lo: BigInteger, val hi: BigInteger)

private fun parseCidr(cidr: String, bits: Int): IpRange? {
    val parts = cidr.trim().split("/")
    if (parts.size != 2) return null
    val prefix = parts[1].toIntOrNull() ?: return null
    if (prefix !in 0..bits) return null
    val addr = if (bits == 32) parseV4(parts[0]) else parseV6(parts[0]) ?: return null
    if (addr == null) return null
    val size = BigInteger.ONE.shiftLeft(bits - prefix)
    val lo = addr.divide(size).multiply(size)
    return IpRange(lo, lo.add(size).subtract(BigInteger.ONE))
}

private fun parseV4(s: String): BigInteger? {
    val octets = s.split(".")
    if (octets.size != 4) return null
    var v = BigInteger.ZERO
    for (o in octets) {
        val n = o.toIntOrNull() ?: return null
        if (n !in 0..255) return null
        v = v.shiftLeft(8).or(BigInteger.valueOf(n.toLong()))
    }
    return v
}

private fun parseV6(s: String): BigInteger? {
    val halves = s.split("::")
    if (halves.size > 2) return null
    fun groups(part: String): List<Int>? {
        if (part.isEmpty()) return emptyList()
        val out = mutableListOf<Int>()
        for (g in part.split(":")) {
            if (g.isEmpty() || g.length > 4) return null
            val n = g.toIntOrNull(16) ?: return null
            if (n !in 0..0xFFFF) return null
            out.add(n)
        }
        return out
    }
    val head = groups(halves[0]) ?: return null
    val tail = if (halves.size == 2) groups(halves[1]) ?: return null else emptyList()
    val all: List<Int> = when {
        halves.size == 1 -> if (head.size == 8) head else return null
        head.size + tail.size > 7 -> return null
        else -> head + List(8 - head.size - tail.size) { 0 } + tail
    }
    var v = BigInteger.ZERO
    for (g in all) v = v.shiftLeft(16).or(BigInteger.valueOf(g.toLong()))
    return v
}

private fun subtractRanges(ranges: List<IpRange>, cuts: List<IpRange>): List<IpRange> {
    var out = ranges
    for (cut in cuts) {
        out = out.flatMap { r ->
            when {
                cut.hi < r.lo || cut.lo > r.hi -> listOf(r)
                cut.lo <= r.lo && cut.hi >= r.hi -> emptyList()
                cut.lo <= r.lo -> listOf(IpRange(cut.hi.add(BigInteger.ONE), r.hi))
                cut.hi >= r.hi -> listOf(IpRange(r.lo, cut.lo.subtract(BigInteger.ONE)))
                else -> listOf(
                    IpRange(r.lo, cut.lo.subtract(BigInteger.ONE)),
                    IpRange(cut.hi.add(BigInteger.ONE), r.hi))
            }
        }
        if (out.isEmpty()) break
    }
    return out
}

private fun mergeRanges(ranges: List<IpRange>): List<IpRange> {
    val sorted = ranges.filter { it.lo <= it.hi }.sortedBy { it.lo }
    val out = mutableListOf<IpRange>()
    for (r in sorted) {
        val last = out.lastOrNull()
        if (last != null && r.lo <= last.hi.add(BigInteger.ONE)) {
            if (r.hi > last.hi) out[out.lastIndex] = IpRange(last.lo, r.hi)
        } else out.add(r)
    }
    return out
}

/**
 * 全空间（0.0.0.0/0 或 ::/0）减去 excluded，再加回 keep（keep 里与
 * keepExclude 重叠的部分不加回），分解成 CIDR 列表供 Builder.addRoute。
 *
 * keep 的用途：局域网直连排除 10.0.0.0/8 时，隧道自身网段（如 10.9.0.0/24）
 * 必须仍进隧道，否则到隧道对端 10.9.0.1 的包会走物理网络；
 * 同理排除 fc00::/7 时保留 fd00::/64。keepExclude 传核心 outside 表，
 * 保证服务器地址等核心要求直连的网段不会被 keep 误加回隧道。
 */
private fun complement(
    bits: Int,
    excluded: List<String>,
    keep: List<String>,
    keepExclude: List<String>
): List<Pair<BigInteger, Int>> {
    val all = listOf(IpRange(BigInteger.ZERO, BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE)))
    var ranges = subtractRanges(all, excluded.mapNotNull { parseCidr(it, bits) })
    if (keep.isNotEmpty()) {
        val keepRanges = subtractRanges(
            keep.mapNotNull { parseCidr(it, bits) },
            keepExclude.mapNotNull { parseCidr(it, bits) })
        ranges = mergeRanges(ranges + keepRanges)
    }
    val out = mutableListOf<Pair<BigInteger, Int>>()
    for (r in ranges) {
        var a = r.lo
        while (a <= r.hi) {
            var maxSize = if (a.signum() == 0) BigInteger.ONE.shiftLeft(bits)
                else a.and(a.negate())
            while (a.add(maxSize).subtract(BigInteger.ONE) > r.hi) maxSize = maxSize.shiftRight(1)
            val prefix = bits - (maxSize.bitLength() - 1)
            out.add(a to prefix)
            a = a.add(maxSize)
        }
    }
    return out
}

private fun formatV4(v: BigInteger): String =
    listOf(24, 16, 8, 0).joinToString(".") {
        v.shiftRight(it).and(BigInteger.valueOf(0xFF)).toString()
    }

private fun formatV6(v: BigInteger): String =
    (7 downTo 0).joinToString(":") {
        v.shiftRight(it * 16).and(BigInteger.valueOf(0xFFFF)).toString(16)
    }

/** IPv4 CIDRs covering 0.0.0.0/0 minus excluded, plus keep (minus keepExclude). */
fun complementRoutes(
    excluded: List<String>,
    keep: List<String> = emptyList(),
    keepExclude: List<String> = emptyList()
): List<Pair<String, Int>> =
    complement(32, excluded, keep, keepExclude).map { (addr, prefix) -> formatV4(addr) to prefix }

/** IPv6 CIDRs covering ::/0 minus excluded, plus keep (minus keepExclude). */
fun complementRoutesV6(
    excluded: List<String>,
    keep: List<String> = emptyList(),
    keepExclude: List<String> = emptyList()
): List<Pair<String, Int>> =
    complement(128, excluded, keep, keepExclude).map { (addr, prefix) -> formatV6(addr) to prefix }
