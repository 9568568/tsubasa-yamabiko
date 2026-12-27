package com.hass.yamabiko

fun checkP(name: String, cond: Boolean) {
    println((if (cond) "PASS " else "FAIL ") + name)
    if (!cond) kotlin.system.exitProcess(1)
}

fun main() {
    // v25：无 look 字段的旧链接默认 plain，不再默认 quic
    val plain = ShareLink.parse("tsubasa://pw@192.0.2.7:55355?paths=4&fec=1#x")
    checkP("no look -> plain", plain?.look == "none" && !plain.obfs)
    // 无 look + obfs=tls：obfs 保留，不被 look 缺省顺带关掉
    val obfs = ShareLink.parse("tsubasa://pw@192.0.2.7:55355?obfs=tls&paths=4#x")
    checkP("no look + obfs=tls kept", obfs?.look == "none" && obfs.obfs)
    // 明确写 look=quic&sni 才开，obfs 恒关
    val quic = ShareLink.parse("tsubasa://pw@192.0.2.7:55355?look=quic&sni=www.example.com#x")
    checkP("explicit quic on", quic?.look == "quic" && quic.lookName == "www.example.com" && !quic.obfs)
    // nolook=1 显式关 + obfs 保留（opt4 形式）
    val nolook = ShareLink.parse("tsubasa://pw@192.0.2.7:55355?obfs=tls&nolook=1#x")
    checkP("nolook + obfs kept", nolook?.look == "none" && nolook.obfs)
    // 导出往返：plain / obfs / quic 三种都能表达
    val plainBack = ShareLink.parse(ShareLink.encode(plain!!))
    checkP("plain roundtrip", plainBack?.look == "none" && !plainBack.obfs)
    val obfsLink = ShareLink.encode(obfs!!)
    checkP("obfs export has obfs=tls", obfsLink.contains("obfs=tls"))
    val obfsBack = ShareLink.parse(obfsLink)
    checkP("obfs roundtrip", obfsBack?.look == "none" && obfsBack.obfs)
    val quicBack = ShareLink.parse(ShareLink.encode(quic!!))
    checkP("quic roundtrip", quicBack?.look == "quic" && !quicBack.obfs)
    // 新建默认节点 / ShareNode / Node 构造默认 plain
    checkP("defaultNode plain", defaultNode("n").look == "none")
    checkP("ShareNode default plain",
        ShareNode("n", "192.0.2.7", "55355", "pw", "10.9.0.2/24", "4", true, false, true).look == "none")
    checkP("Node default plain",
        Node("n", "192.0.2.7", "55355", "pw", "10.9.0.2/24", "4", true, false, true).look == "none")
    // v27/313.05：look 默认域名换 www.fastly.com（新默认；已存 intel 节点原样保留）
    checkP("defaultNode lookName fastly", defaultNode("n").lookName == "www.fastly.com")
    checkP("ShareNode default lookName fastly",
        ShareNode("n", "192.0.2.7", "55355", "pw", "10.9.0.2/24", "4", true, false, true).lookName == "www.fastly.com")
    checkP("Node default lookName fastly",
        Node("n", "192.0.2.7", "55355", "pw", "10.9.0.2/24", "4", true, false, true).lookName == "www.fastly.com")
    checkP("no-look link default lookName fastly", plain.lookName == "www.fastly.com")
    val savedIntel = ShareLink.parse("tsubasa://pw@192.0.2.7:55355?look=quic&sni=www.intel.com#x")
    checkP("saved intel sni kept as-is", savedIntel?.lookName == "www.intel.com")
    // hello=browser：look 导出恒带，解析识别保存、往返不丢；plain 不带
    val quicLink = ShareLink.encode(quic)
    checkP("quic export has hello=browser", quicLink.contains("hello=browser"))
    checkP("hello roundtrip", ShareLink.parse(quicLink)?.hello == "browser")
    val helloIn = ShareLink.parse("tsubasa://pw@192.0.2.7:55355?look=quic&sni=www.fastly.com&hello=browser#x")
    checkP("hello parse", helloIn?.hello == "browser" && helloIn.look == "quic")
    checkP("hello re-export kept", ShareLink.encode(helloIn!!).contains("hello=browser"))
    checkP("plain export no hello", !ShareLink.encode(plain).contains("hello="))
    checkP("no hello param -> empty", plain.hello == "")
    println("ALL PASS")
}
