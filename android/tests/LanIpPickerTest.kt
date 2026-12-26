package com.hass.yamabiko

fun check(name: String, cond: Boolean) {
    println((if (cond) "PASS " else "FAIL ") + name)
    if (!cond) kotlin.system.exitProcess(1)
}

fun main() {
    // 电视场景：VPN tun 在前、WiFi 能上网、有线没接默认路由
    val tv = LanIpPicker.pick(listOf(
        LanCandidate("tun0", "10.9.0.2", isVpn = true),
        LanCandidate("eth0", "192.168.1.50", isEthernet = true),
        LanCandidate("wlan0", "192.168.1.88", isWifi = true,
            isActiveNetwork = true, hasInternet = true, isValidated = true),
        LanCandidate("lo", "127.0.0.1", isLoopback = true)
    ))
    check("tun/lo excluded", tv.none { it.iface == "tun0" || it.iface == "lo" })
    check("wifi online first", tv.first().ip == "192.168.1.88")
    check("ethernet also listed", tv.map { it.ip }.contains("192.168.1.50"))
    check("online flag", tv.first().online)

    // 有线能上网、WiFi 只是连着：有线优先
    val eth = LanIpPicker.pick(listOf(
        LanCandidate("wlan0", "192.168.0.10", isWifi = true, hasInternet = true),
        LanCandidate("eth0", "192.168.0.20", isEthernet = true,
            isActiveNetwork = true, hasInternet = true, isValidated = true)
    ))
    check("ethernet online first", eth.first().ip == "192.168.0.20")

    // 链路本地/公网/down/虚拟隧道名排除
    val bad = LanIpPicker.pick(listOf(
        LanCandidate("wlan0", "169.254.1.2", isWifi = true),
        LanCandidate("eth0", "8.8.8.8", isEthernet = true),
        LanCandidate("wlan1", "192.168.2.5", isWifi = true, isUp = false),
        LanCandidate("wg0", "10.0.0.2"),
        LanCandidate("ppp0", "10.0.0.3")
    ))
    check("bad all excluded", bad.isEmpty())

    // 无 CM 信息时按 WiFi>有线，其余私有地址也保留；去重
    val plain = LanIpPicker.pick(listOf(
        LanCandidate("eth0", "172.16.0.5", isEthernet = true),
        LanCandidate("wlan0", "172.16.0.6", isWifi = true),
        LanCandidate("wlan0", "172.16.0.6", isWifi = true),
        LanCandidate("ap0", "192.168.43.1")
    ))
    check("wifi before ethernet no-cm", plain.first().ip == "172.16.0.6")
    check("dedup", plain.count { it.ip == "172.16.0.6" } == 1)
    check("other private kept", plain.size == 3)

    check("rfc1918", LanIpPicker.isRfc1918("10.1.2.3") &&
        LanIpPicker.isRfc1918("172.31.0.1") && !LanIpPicker.isRfc1918("172.32.0.1") &&
        !LanIpPicker.isRfc1918("1.2.3.4") && !LanIpPicker.isRfc1918("bad"))
    println("ALL PASS")
}
