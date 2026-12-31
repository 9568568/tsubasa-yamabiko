package com.hass.yamabiko

fun checkY(name: String, cond: Boolean) {
    println((if (cond) "PASS " else "FAIL ") + name)
    if (!cond) kotlin.system.exitProcess(1)
}

fun main() {
    val plain = ShareNode("甲 plain", "192.0.2.1", "55355", "p@ss\"w\\ord",
        "10.9.0.2/24", "4", true, false, true, true, "none", "www.fastly.com", "", "")
    val obfs = ShareNode("乙", "[2001:db8::2]", "55356", "pw2",
        "10.9.0.2/24", "4", false, true, true, true, "none", "www.fastly.com", "", "")
    val look = ShareNode("丙", "192.0.2.3", "55357", "pw3",
        "10.9.0.2/24", "2", true, false, true, true, "quic", "www.intel.com",
        "198.51.100.9", "browser")
    val dup = plain.copy(name = "乙", server = "192.0.2.4")
    val yaml = MihomoYaml.export(listOf(plain, obfs, look, dup))

    // YAML 结构断言
    checkY("yaml proxies tsubasa type",
        yaml.contains("proxies:") && yaml.split("type: tsubasa").size - 1 == 4)
    checkY("yaml groups select/url-test/fallback",
        yaml.contains("type: select") && yaml.contains("type: url-test") &&
            yaml.contains("type: fallback"))
    checkY("yaml rules match", yaml.contains("- MATCH,PROXY"))
    checkY("yaml plain omits obfs/look for plain node",
        !yaml.substringBefore("乙").contains("obfs:"))
    checkY("yaml obfs tls", yaml.contains("obfs: tls"))
    checkY("yaml look quic + look-name",
        yaml.contains("look: quic") && yaml.contains("look-name: \"www.intel.com\""))
    checkY("yaml streams forced true", yaml.split("streams: true").size - 1 == 4)
    checkY("yaml ipv6 server unbracketed", yaml.contains("server: \"2001:db8::2\""))
    checkY("yaml dup name suffixed", yaml.contains("\"乙-2\""))
    checkY("yaml also warning comment", yaml.contains("also 双地址 Bettbox 暂不支持"))
    checkY("yaml password warning header", yaml.contains("含密码，勿外泄"))
    checkY("yaml fec/harq mapped", yaml.contains("fec: false") && yaml.contains("harq: false"))

    // 往返：YAML 解析回节点，关键字段等（also/chinaDirect 不导出，预期丢）
    val back = MihomoYaml.parseProxies(yaml)
    checkY("yaml roundtrip count", back.size == 4)
    checkY("yaml roundtrip plain fields",
        back[0].name == "甲 plain" && back[0].server == "192.0.2.1" &&
            back[0].port == "55355" && back[0].password == plain.password &&
            back[0].look == "none" && !back[0].obfs && back[0].fec &&
            back[0].paths == "4" && back[0].streams)
    checkY("yaml roundtrip obfs fields",
        back[1].server == "2001:db8::2" && back[1].obfs && !back[1].fec)
    checkY("yaml roundtrip look fields",
        back[2].look == "quic" && back[2].lookName == "www.intel.com" &&
            !back[2].obfs && back[2].paths == "2")
    checkY("yaml parse ignores non-tsubasa",
        MihomoYaml.parseProxies(
            "proxies:\n  - name: x\n    type: ss\n    server: 192.0.2.1\n    port: 8388\n")
            .isEmpty())
    checkY("yaml empty export still valid groups",
        MihomoYaml.export(emptyList()).contains("type: select"))

    // 订阅文本往返：导出链接再导入字段等
    val nodes = listOf(plain, obfs, look)
    val sub = nodes.joinToString("\n") { ShareLink.encode(it) }
    val (reimported, failed) = ShareLink.parseSubscription(sub)
    checkY("subscription roundtrip count", reimported.size == 3 && failed == 0)
    checkY("subscription roundtrip fields equal",
        reimported.zip(nodes).all { (a, b) ->
            a.name == b.name && a.server == b.server && a.port == b.port &&
                a.password == b.password && a.look == b.look &&
                a.lookName == b.lookName && a.obfs == b.obfs &&
                a.fec == b.fec && a.paths == b.paths && a.also == b.also
        })

    println("ALL PASS")
}
