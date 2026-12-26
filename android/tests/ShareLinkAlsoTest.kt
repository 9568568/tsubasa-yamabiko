package com.hass.yamabiko

fun checkA(name: String, cond: Boolean) {
    println((if (cond) "PASS " else "FAIL ") + name)
    if (!cond) kotlin.system.exitProcess(1)
}

fun main() {
    // also 双地址往返：IPv4 主 + IPv6 备
    val n = ShareNode("acck", "192.0.2.7", "15300", "pw", "10.9.0.2/24", "4",
        true, false, true, true, "quic", "www.intel.com", "2001:db8::7")
    val link = ShareLink.encode(n)
    checkA("encode also", link.contains("also=2001%3Adb8%3A%3A7"))
    val back = ShareLink.parse(link)
    checkA("parse also", back?.also == "2001:db8::7")
    checkA("parse look kept", back?.look == "quic" && back.lookName == "www.intel.com")
    // 上游形式：also 明文冒号
    val up = ShareLink.parse("tsubasa://pw@192.0.2.7:15300?also=2001:db8::7&look=quic&sni=www.intel.com#Home")
    checkA("upstream also", up?.also == "2001:db8::7")
    // 无 also 旧链接
    val old = ShareLink.parse("tsubasa://pw@192.0.2.7:15300?look=quic&sni=www.intel.com#x")
    checkA("old link also empty", old?.also == "")
    checkA("encode no also omitted", !ShareLink.encode(old!!).contains("also="))
    // 多 also 逗号分隔带端口
    val multi = ShareLink.parse("tsubasa://pw@[2001:db8::1]:15300?also=192.0.2.7:15301,198.51.100.9&look=quic&sni=www.intel.com#x")
    checkA("multi also", multi?.also == "192.0.2.7:15301,198.51.100.9")
    println("ALL PASS")
}
