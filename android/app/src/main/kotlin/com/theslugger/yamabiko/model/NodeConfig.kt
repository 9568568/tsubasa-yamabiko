package com.theslugger.yamabiko.model

import com.theslugger.tsubasa.transport.ConfigParsers
import com.theslugger.tsubasa.transport.ServerEndpoint
import com.theslugger.tsubasa.transport.TunnelConfig
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import java.io.ByteArrayOutputStream
import java.net.URLEncoder
import java.util.Base64
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.ceil
import kotlin.math.roundToInt
import kotlin.random.Random

@Serializable
data class NodeConfig(
    val id: String = "node-${System.nanoTime()}",
    val name: String = "",
    val server: String = "",
    val password: String = "",
    @SerialName("tun_addr") val tunAddr: String = "",
    @SerialName("tun_addr6") val tunAddr6: String = "",
    @SerialName("tun_mtu") val tunMTU: Int = 1280,
    val transport: String = "auto",
    @SerialName("tcp_sni") val tcpSNI: String = "",
    @SerialName("tcp_insecure") val tcpInsecure: Boolean = false,
    @SerialName("port_hop") val portHop: String = "",
    @SerialName("port_hop_interval") val portHopInterval: String = "120s",
    val paths: Int = 4,
    @SerialName("obfs_enabled") val obfsEnabled: Boolean = false,
    @SerialName("obfs_prefix") val obfsPrefix: String = "",
    val look: String = if (obfsEnabled) "" else "quic",
    @SerialName("look_name") val lookName: String = "",
    val hello: String = if (look.equals("quic", ignoreCase = true) || look.equals("tls", ignoreCase = true)) "browser" else "",
    @SerialName("pq_enabled") val pqEnabled: Boolean = true,
    @SerialName("faketcp_port") val fakeTCPPort: String = "",
    @SerialName("fec_enabled") val fecEnabled: Boolean = true,
    @SerialName("fec_gen") val fecGen: Int = 16,
    @SerialName("fec_min") val fecMin: Int = 0,
    @SerialName("fec_target") val fecTarget: Double = 0.001,
    @SerialName("fec_harq") val fecHARQ: Boolean = true,
    val reorder: Boolean = true,
    val keepalive: String = "15s",
    val dns: List<String> = listOf("1.1.1.1", "8.8.8.8"),
    val also: List<String> = emptyList(),
    val ports: String = "",
    @SerialName("renew_flows") val renewFlows: Boolean = true
) {
    val isMimicMode: Boolean
        get() = look.equals("quic", ignoreCase = true) || look.equals("tls", ignoreCase = true)

    val effectiveCoverDomain: String
        get() = lookName.trim().ifEmpty { tcpSNI.trim() }

    val usesFakeTCPFallbackOnAndroid: Boolean
        get() = transport.equals("faketcp", ignoreCase = true) ||
            transport.equals("faketcp-auto", ignoreCase = true) ||
            fakeTCPPort.isNotBlank()

    val obfsDisplayName: String
        get() = when (look.trim().lowercase()) {
            "quic" -> "QUIC 浏览器拟态 (Chrome)"
            "tls" -> "TLS 浏览器拟态 (Chrome)"
            else -> if (!obfsEnabled) {
                "无混淆 (直连)"
            } else {
                when (obfsPrefix.lowercase()) {
                    "quic" -> "QUIC 伪装"
                    "dtls" -> "DTLS 伪装"
                    "tls" -> "随机流 (自适应)"
                    "none", "plain", "" -> "随机流"
                    else -> "随机流"
                }
            }
        }

    val obfsShortName: String
        get() = when (look.trim().lowercase()) {
            "quic" -> "Chrome QUIC"
            "tls" -> "Chrome TLS"
            else -> if (!obfsEnabled) {
                "无混淆"
            } else {
                when (obfsPrefix.lowercase()) {
                    "quic" -> "QUIC"
                    "dtls" -> "DTLS"
                    "tls" -> "自适应"
                    "none", "plain", "" -> "随机流"
                    else -> "随机流"
                }
            }
        }

    override fun toString(): String =
        "NodeConfig(id=$id, name=$name, server=$server, password=***, tunAddr=$tunAddr, tunAddr6=$tunAddr6, " +
            "tunMTU=$tunMTU, transport=$transport, tcpSNI=$tcpSNI, tcpInsecure=$tcpInsecure, " +
            "portHop=$portHop, portHopInterval=$portHopInterval, paths=$paths, " +
            "obfsEnabled=$obfsEnabled, obfsPrefix=$obfsPrefix, look=$look, lookName=$lookName, hello=$hello, " +
            "pqEnabled=$pqEnabled, fakeTCPPort=$fakeTCPPort, fecEnabled=$fecEnabled, " +
            "fecGen=$fecGen, fecMin=$fecMin, fecTarget=$fecTarget, fecHARQ=$fecHARQ, " +
            "reorder=$reorder, keepalive=$keepalive, dns=$dns, also=$also, ports=$ports, renewFlows=$renewFlows)"

    /** Lossless `tsubasa://` share URI interoperable across iOS, macOS, Windows, and Android Yamabiko clients. */
    val shareURI: String
        get() {
            val ep = ServerEndpoint.parse(server)
            val hostPart = if (ep != null) {
                if (ep.host.contains(":")) "[${ep.host}]:${ep.port}" else "${ep.host}:${ep.port}"
            } else server
            val userPart = if (password.isNotEmpty()) "${URLEncoder.encode(password, "UTF-8").replace("+", "%20")}@" else ""
            val params = ArrayList<String>()
            val effLook = look.trim().lowercase()
            if (effLook == "quic" || effLook == "tls") {
                params.add("look=$effLook")
                val cover = effectiveCoverDomain
                if (cover.isNotEmpty()) params.add("sni=${URLEncoder.encode(cover, "UTF-8")}")
                if (hello.trim().equals("browser", ignoreCase = true)) {
                    params.add("hello=browser")
                }
            } else {
                if (obfsEnabled) {
                    val p = obfsPrefix.trim().lowercase().ifEmpty { "tls" }
                    params.add("obfs=$p")
                }
                val sni = tcpSNI.trim()
                if (sni.isNotEmpty()) params.add("sni=${URLEncoder.encode(sni, "UTF-8")}")
            }
            val tr = transport.lowercase()
            if (tr == "tcp" || tr == "udp" || tr == "faketcp" || tr == "faketcp-auto") {
                params.add("transport=$tr")
            }
            val hop = portHop.trim()
            if (hop.isNotEmpty()) {
                params.add("hop=${URLEncoder.encode(hop, "UTF-8")}")
            }
            val ft = fakeTCPPort.trim()
            if (ft.isNotEmpty()) params.add("faketcp=${URLEncoder.encode(ft, "UTF-8")}")
            val tun = tunAddr.trim()
            val tun6 = tunAddr6.trim()
            val combinedTun = listOf(tun, tun6).filter { it.isNotEmpty() }.joinToString(",")
            if (combinedTun.isNotEmpty()) params.add("tun=${URLEncoder.encode(combinedTun, "UTF-8")}")
            val cleanAlso = also.map { it.trim() }.filter { it.isNotEmpty() }
            if (cleanAlso.isNotEmpty()) params.add("also=${URLEncoder.encode(cleanAlso.joinToString(","), "UTF-8")}")
            val cleanPorts = ports.trim()
            if (cleanPorts.isNotEmpty()) {
                val normalizedPorts = runCatching { ConfigParsers.parseServerPorts(cleanPorts).joinToString(",") }
                    .getOrDefault(cleanPorts)
                params.add("ports=$normalizedPorts")
            }
            if (paths in 1..8 && paths != 4) params.add("paths=$paths")
            if (!pqEnabled && effLook.isEmpty()) params.add("pq=0")
            val query = if (params.isEmpty()) "" else "?${params.joinToString("&")}"
            val frag = if (name.isNotEmpty()) "#${URLEncoder.encode(name, "UTF-8").replace("+", "%20")}" else ""
            return "tsubasa://$userPart$hostPart$query$frag"
        }

    fun toTunnelConfig(
        pskHex: String,
        deviceTunAddr: String,
        routingPolicy: RoutingPolicy = RoutingPolicy.RULE,
        strictPrivacyDNS: Boolean = false,
        allowHTTP3: Boolean = false,
        customDirectDomains: List<String> = emptyList(),
        customProxyDomains: List<String> = emptyList(),
        customRules: List<String> = emptyList()
    ): TunnelConfig {
        val rawTun = tunAddr.trim()
        val effTun = if (rawTun.isEmpty()) {
            deviceTunAddr.ifEmpty { "10.9.0.42/24" }
        } else {
            extractIPv4TunAddr(rawTun, fallbackDeviceTun = deviceTunAddr).ifEmpty {
                deviceTunAddr.ifEmpty { "10.9.0.42/24" }
            }
        }
        val effLook = look.trim().lowercase()
        val effLookName = effectiveCoverDomain
        // Non-root Android VpnService lacks CAP_NET_RAW for Fake-TCP -> map gracefully to TCP/TLS or auto.
        val rawTr = transport.trim().lowercase().ifEmpty { "auto" }
        val effTransport = when (rawTr) {
            "faketcp" -> "tcp"
            "faketcp-auto" -> "auto"
            else -> rawTr
        }
        return TunnelConfig(
            name = name.ifEmpty { server },
            server = server,
            pskHex = pskHex,
            tunAddr = effTun,
            tunAddr6 = tunAddr6.trim(),
            tunMTU = if (tunMTU in 1200..1500) tunMTU else 1280,
            transport = effTransport,
            tcpSNI = if (effLook.isNotEmpty()) effLookName else tcpSNI,
            tcpInsecure = tcpInsecure,
            portHop = portHop,
            portHopInterval = portHopInterval.ifEmpty { "120s" },
            paths = paths.coerceIn(1, 8),
            obfsEnabled = if (effLook.isNotEmpty()) false else obfsEnabled,
            obfsPrefix = obfsPrefix.trim().lowercase(),
            look = effLook,
            lookName = effLookName,
            hello = hello.trim().lowercase(),
            pqEnabled = if (effLook.isNotEmpty()) true else pqEnabled,
            fecEnabled = fecEnabled,
            fecGen = if (fecGen > 0) fecGen else 16,
            fecMin = maxOf(0, fecMin),
            fecMax = 4,
            fecTarget = if (fecTarget > 0.0) fecTarget else 0.001,
            fecHARQ = fecHARQ,
            reorder = reorder,
            keepalive = keepalive.ifEmpty { "15s" },
            dns = dns.ifEmpty { listOf("1.1.1.1", "8.8.8.8") },
            maxWire = 1360,
            routingPolicy = routingPolicy.wireValue,
            strictPrivacyDNS = strictPrivacyDNS,
            allowHTTP3 = allowHTTP3,
            customDirectDomains = customDirectDomains,
            customProxyDomains = customProxyDomains,
            customRules = customRules,
            also = also.map { it.trim() }.filter { it.isNotEmpty() },
            serverPorts = if (ports.isNotBlank()) runCatching { ConfigParsers.parseServerPorts(ports) }.getOrDefault(emptyList()) else emptyList(),
            renewFlows = renewFlows
        )
    }

    companion object {
        const val MAX_SUBSCRIPTION_NODES = 4096
        const val MAX_SERVER_PORTS = ConfigParsers.MAX_SERVER_PORTS
        private val idSeq = AtomicLong(0L)

        fun parsePorts(raw: String): List<Int> = ConfigParsers.parseServerPorts(raw)

        fun emptyTemplate(): NodeConfig = NodeConfig(
            id = "node-${System.currentTimeMillis()}-${idSeq.incrementAndGet()}-${Random.nextInt(1000, 9999)}"
        )

        /**
         * Extracts the IPv4 CIDR from a single or comma-separated dual-stack `ip=`/`tun=` parameter
         * (e.g. `10.9.0.2/24,fd09::2/64` -> `10.9.0.2/24`), resolving masked network prefixes like
         * `10.9.0.0/24` via [resolveSubnetTunAddr]. Returns `""` for IPv6-only values.
         */
        fun extractIPv4TunAddr(raw: String, fallbackDeviceTun: String = ""): String {
            for (part in raw.split(',')) {
                val token = part.trim()
                if (token.isEmpty() || token.contains(':')) continue
                val ipPart = token.substringBefore('/').trim()
                if (parseIPv4HostOrder(ipPart) != null) {
                    return resolveSubnetTunAddr(token, fallbackDeviceTun)
                }
            }
            return ""
        }

        /**
         * Extracts the IPv6 CIDR from a single or comma-separated dual-stack `ip=`/`tun=` parameter
         * (e.g. `10.9.0.0/24,fd09::/64` -> `fd09::<random>/64`, or `fd09::2/64` -> `fd09::2/64`).
         */
        fun extractIPv6TunAddr(raw: String): String {
            for (part in raw.split(',')) {
                val token = part.trim()
                if (token.isEmpty() || !token.contains(':')) continue
                val ipPart = token.substringBefore('/').trim()
                if (parseIPv6Bytes(ipPart) != null) {
                    return resolveSubnetTunAddr6(token)
                }
            }
            return ""
        }

        /**
         * Resolves a masked IPv6 prefix (host bits == 0, e.g. `fd09::/64`) to a concrete random
         * host address in the same prefix, leaving concrete host addresses (e.g. `fd09::2/64`) untouched.
         */
        fun resolveSubnetTunAddr6(raw: String): String {
            val s = raw.trim()
            val slash = s.indexOf('/')
            if (slash <= 0) return s
            val ipStr = s.substring(0, slash).trim()
            val bits = s.substring(slash + 1).trim().toIntOrNull() ?: return s
            if (bits !in 8..126) return s
            val bytes = parseIPv6Bytes(ipStr) ?: return s
            // Check whether all host bits (bits..127) are zero.
            var hasHostBit = false
            for (b in bits until 128) {
                val byteIdx = b ushr 3
                val bitMask = 1 shl (7 - (b and 7))
                if ((bytes[byteIdx].toInt() and bitMask) != 0) {
                    hasHostBit = true
                    break
                }
            }
            if (hasHostBit) return s
            // Fill host bits with a random non-zero host identifier.
            val out = bytes.copyOf()
            val rand = ByteArray(16)
            Random.nextBytes(rand)
            var anySet = false
            for (b in bits until 128) {
                val byteIdx = b ushr 3
                val bitMask = 1 shl (7 - (b and 7))
                if ((rand[byteIdx].toInt() and bitMask) != 0) {
                    out[byteIdx] = (out[byteIdx].toInt() or bitMask).toByte()
                    anySet = true
                }
            }
            if (!anySet) {
                out[15] = (out[15].toInt() or 1).toByte()
            }
            return "${formatIPv6(out)}/$bits"
        }

        private fun parseIPv6Bytes(raw: String): ByteArray? {
            val s = raw.trim()
            if (s.isEmpty() || !s.contains(':')) return null
            for (ch in s) {
                val ok = ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F' || ch == ':' || ch == '.'
                if (!ok) return null
            }
            return try {
                val addr = java.net.InetAddress.getByName(s)
                if (addr is java.net.Inet6Address) addr.address else null
            } catch (_: Exception) {
                null
            }
        }

        private fun formatIPv6(bytes: ByteArray): String {
            val groups = IntArray(8) { i ->
                ((bytes[2 * i].toInt() and 0xFF) shl 8) or (bytes[2 * i + 1].toInt() and 0xFF)
            }
            // RFC 5952 longest run of >= 2 zero groups compressed to "::".
            var bestStart = -1
            var bestLen = 0
            var curStart = -1
            var curLen = 0
            for (i in 0 until 8) {
                if (groups[i] == 0) {
                    if (curStart < 0) curStart = i
                    curLen += 1
                    if (curLen > bestLen) {
                        bestStart = curStart
                        bestLen = curLen
                    }
                } else {
                    curStart = -1
                    curLen = 0
                }
            }
            if (bestLen < 2) {
                bestStart = -1
                bestLen = 0
            }
            val sb = StringBuilder(39)
            var i = 0
            while (i < 8) {
                if (i == bestStart) {
                    sb.append("::")
                    i += bestLen
                } else {
                    if (sb.isNotEmpty() && sb[sb.length - 1] != ':') sb.append(':')
                    sb.append(Integer.toHexString(groups[i]))
                    i += 1
                }
            }
            return sb.toString()
        }

        /**
         * Matches upstream `yamabiko/internal/yamabiko/init.go:firstTunAddr`:
         * when an `ip=`/`tun=` CIDR has host bits == 0 (e.g. `10.9.0.0/24` emitted by `tsubasa-tun -multi -link`),
         * picks a valid random host address inside that prefix (or reuses `fallbackDeviceTun` when already in the same subnet)
         * instead of copying the `.0/24` network address verbatim.
         */
        fun resolveSubnetTunAddr(raw: String, fallbackDeviceTun: String = ""): String {
            val s = raw.trim()
            val slash = s.indexOf('/')
            if (slash <= 0) return s
            val ipStr = s.substring(0, slash).trim()
            val bits = s.substring(slash + 1).trim().toIntOrNull() ?: return s
            if (bits !in 8..29) return s
            val ip = parseIPv4HostOrder(ipStr) ?: return s
            val hostMask = (1L shl (32 - bits)) - 1L
            if ((ip and hostMask) != 0L) return s // already a concrete host address (e.g. 10.9.0.2/24)

            // If fallbackDeviceTun is a concrete host in the exact same subnet, reuse it.
            val fbSlash = fallbackDeviceTun.indexOf('/')
            if (fbSlash > 0) {
                val fbIp = parseIPv4HostOrder(fallbackDeviceTun.substring(0, fbSlash).trim())
                val fbBits = fallbackDeviceTun.substring(fbSlash + 1).trim().toIntOrNull()
                val netMask = hostMask.inv() and 0xFFFF_FFFFL
                if (fbIp != null && fbBits == bits && (fbIp and netMask) == ip && (fbIp and hostMask) != 0L && (fbIp and hostMask) != hostMask) {
                    return fallbackDeviceTun.trim()
                }
            }

            val size = 1L shl (32 - bits)
            val from = minOf(64L, size / 2L)
            val span = (size - 1L - from).toInt()
            if (span <= 0) return s
            val picked = (ip + from + Random.nextInt(span).toLong()) and 0xFFFF_FFFFL
            return "${(picked ushr 24) and 0xFF}.${(picked ushr 16) and 0xFF}.${(picked ushr 8) and 0xFF}.${picked and 0xFF}/$bits"
        }

        private fun parseIPv4HostOrder(s: String): Long? {
            val parts = s.split('.')
            if (parts.size != 4) return null
            var acc = 0L
            for (p in parts) {
                val n = p.toIntOrNull() ?: return null
                if (n !in 0..255) return null
                acc = (acc shl 8) or n.toLong()
            }
            return acc
        }

        private fun decodePercent(s: String, plusAsSpace: Boolean = false): String {
            if (!s.contains('%') && (!plusAsSpace || !s.contains('+'))) return s
            val out = ByteArrayOutputStream(s.length)
            var i = 0
            while (i < s.length) {
                val c = s[i]
                if (c == '%' && i + 2 < s.length) {
                    val hi = Character.digit(s[i + 1], 16)
                    val lo = Character.digit(s[i + 2], 16)
                    if (hi >= 0 && lo >= 0) {
                        out.write((hi shl 4) or lo)
                        i += 3
                        continue
                    }
                } else if (plusAsSpace && c == '+') {
                    out.write(' '.code)
                    i += 1
                    continue
                }
                val bytes = c.toString().toByteArray(Charsets.UTF_8)
                out.write(bytes)
                i += 1
            }
            return String(out.toByteArray(), Charsets.UTF_8)
        }

        /**
         * Parses a single `tsubasa://` URI (including `tsubasa-tun -link -peers` `<peerName>  tsubasa://...` lines)
         * or a `host:port` / `name=host:port` shorthand.
         */
        fun parseImport(raw: String, customName: String = ""): NodeConfig {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) throw IllegalArgumentException("请输入 tsubasa:// 节点链接或 主机:端口")
            val n = emptyTemplate()

            var peerPrefixName = ""
            var s = trimmed
            if (!s.lowercase().startsWith("tsubasa://")) {
                val idx = s.indexOf("tsubasa://", ignoreCase = true)
                if (idx > 0 && s[idx - 1].isWhitespace()) {
                    peerPrefixName = s.substring(0, idx).trim()
                    s = s.substring(idx).trim()
                }
            }

            if (s.lowercase().startsWith("tsubasa://")) {
                val afterScheme = s.substring("tsubasa://".length)
                val hashIdx = afterScheme.indexOf('#')
                val beforeFrag = if (hashIdx >= 0) afterScheme.substring(0, hashIdx) else afterScheme
                val fragName = if (hashIdx >= 0) decodePercent(afterScheme.substring(hashIdx + 1)).trim() else ""

                val qIdx = beforeFrag.indexOf('?')
                val authorityAndPath = if (qIdx >= 0) beforeFrag.substring(0, qIdx) else beforeFrag
                val queryStr = if (qIdx >= 0) beforeFrag.substring(qIdx + 1) else ""

                val slashIdx = authorityAndPath.indexOf('/')
                val authority = if (slashIdx >= 0) authorityAndPath.substring(0, slashIdx) else authorityAndPath
                val atIdx = authority.lastIndexOf('@')
                val pw = if (atIdx >= 0) decodePercent(authority.substring(0, atIdx)) else ""
                val hostPort = if (atIdx >= 0) authority.substring(atIdx + 1) else authority

                val ep = ServerEndpoint.parse(hostPort)
                    ?: throw IllegalArgumentException("无效的 tsubasa:// 链接，请检查主机与端口")
                val serverStr = if (ep.host.contains(":")) "[${ep.host}]:${ep.port}" else "${ep.host}:${ep.port}"

                // Official upstream subscribe.go semantics: omitted obfs= without look= means bare (obfsEnabled=false).
                var obfsEnabled = false
                var obfsPrefix = ""
                var look = ""
                var lookName = ""
                var hello = ""
                var pqEnabled = true
                var transport = "auto"
                var sni = ""
                var hop: String? = null
                var tunAddr = ""
                var tunAddr6 = ""
                var fakeTCPPort = ""
                var paths = 4
                var ports = ""
                val alsoList = ArrayList<String>()

                if (queryStr.isNotEmpty()) {
                    for (pair in queryStr.split('&')) {
                        if (pair.isEmpty()) continue
                        val eqIdx = pair.indexOf('=')
                        val k = decodePercent(if (eqIdx >= 0) pair.substring(0, eqIdx) else pair, plusAsSpace = true)
                            .trim().lowercase()
                        val v = if (eqIdx >= 0) decodePercent(pair.substring(eqIdx + 1), plusAsSpace = true).trim() else ""
                        when (k) {
                            "obfs" -> {
                                val ov = v.lowercase()
                                if (ov == "off" || ov == "0" || ov == "false") {
                                    obfsEnabled = false
                                    obfsPrefix = ""
                                } else if (ov.isNotEmpty()) {
                                    // Keep existing obfs=tls|quic|dtls|none|plain behavior intact.
                                    obfsEnabled = true
                                    obfsPrefix = ov
                                }
                            }
                            "look" -> when (val lv = v.lowercase()) {
                                "quic", "tls" -> {
                                    look = lv
                                    obfsEnabled = false
                                    obfsPrefix = ""
                                }
                                "", "none", "off" -> look = ""
                                else -> throw IllegalArgumentException("不支持的 look 模式: $v（仅支持 quic 或 tls）")
                            }
                            "look_name", "lookname" -> if (v.isNotEmpty()) lookName = v
                            "hello" -> if (v.equals("browser", ignoreCase = true)) hello = "browser"
                            "via" -> if (v.isNotEmpty()) {
                                throw IllegalArgumentException("暂不支持多跳中继链参数 via=")
                            }
                            "pq" -> when (v.lowercase()) {
                                "0", "false", "off", "no" -> pqEnabled = false
                                "1", "true", "on", "yes" -> pqEnabled = true
                            }
                            "transport" -> if (v.isNotEmpty()) transport = v.lowercase()
                            "sni" -> if (v.isNotEmpty()) sni = v
                            "hop" -> hop = if (v.equals("none", true) || v.equals("off", true)) "" else v
                            "tun", "ip" -> if (v.isNotEmpty()) {
                                tunAddr = extractIPv4TunAddr(v)
                                tunAddr6 = extractIPv6TunAddr(v)
                            }
                            "also" -> if (v.isNotEmpty()) {
                                for (part in v.split(',')) {
                                    val item = part.trim()
                                    if (item.isEmpty()) continue
                                    if (ServerEndpoint.parseWithDefaultPort(item, ep.port) == null) {
                                        throw IllegalArgumentException("无效的备用地址参数 also=")
                                    }
                                    if (!alsoList.contains(item)) {
                                        alsoList.add(item)
                                    }
                                }
                            }
                            "ports" -> if (v.isNotEmpty()) {
                                val parsed = parsePorts(v)
                                ports = parsed.joinToString(",")
                            }
                            "faketcp", "faketcp_port" -> if (v.isNotEmpty()) fakeTCPPort = v
                            "paths" -> v.toIntOrNull()?.let { if (it in 1..8) paths = it }
                        }
                    }
                }

                if (ports.isNotEmpty() && transport !in setOf("auto", "udp", "faketcp-auto")) {
                    throw IllegalArgumentException("ports= 仅支持 UDP 传输（不支持 transport=$transport）")
                }

                // v313.70: look=quic and look=tls do NOT require sni=; empty lookName activates the 29-site SNI pool.
                // Never overwrite lookName with the server domain when omitted!
                val resolvedLookName = lookName.ifEmpty { sni }
                if (look.isNotEmpty()) {
                    obfsEnabled = false
                    obfsPrefix = ""
                    pqEnabled = true
                }
                // Never inject a default hop range when hop= is omitted in any tsubasa:// URI.
                val finalHop = hop ?: ""

                val prefName = customName.trim()
                val finalName = when {
                    prefName.isNotEmpty() -> prefName
                    fragName.isNotEmpty() -> fragName
                    peerPrefixName.isNotEmpty() -> peerPrefixName
                    else -> ep.host
                }
                return n.copy(
                    name = finalName,
                    server = serverStr,
                    password = pw,
                    tunAddr = tunAddr,
                    tunAddr6 = tunAddr6,
                    transport = transport,
                    tcpSNI = if (look.isNotEmpty()) resolvedLookName else sni,
                    tcpInsecure = false,
                    portHop = finalHop,
                    paths = paths,
                    obfsEnabled = obfsEnabled,
                    obfsPrefix = obfsPrefix,
                    look = look,
                    lookName = if (look.isNotEmpty()) resolvedLookName else "",
                    hello = hello,
                    pqEnabled = pqEnabled,
                    fakeTCPPort = fakeTCPPort,
                    also = alsoList,
                    ports = ports
                )
            }

            val eq = s.indexOf('=')
            val serverStr: String
            val nameStr: String
            if (eq > 0) {
                nameStr = s.substring(0, eq).trim()
                serverStr = s.substring(eq + 1).trim()
            } else {
                serverStr = s
                val prefName = customName.trim()
                nameStr = prefName.ifEmpty { ServerEndpoint.parse(s)?.host ?: s }
            }
            if (ServerEndpoint.parse(serverStr) == null) {
                throw IllegalArgumentException("格式错误：需要包含 主机:端口")
            }
            return n.copy(name = nameStr, server = serverStr)
        }

        /**
         * Parses a single URI, multi-line `tsubasa://` list (including `tsubasa-tun -link -peers`
         * lines and skipping blank/comment/non-tsubasa lines), OR a Base64-encoded subscription
         * (Std / RawStd / URL / RawURL, matching upstream `subscribe.ParseSubscription`).
         */
        fun parseImportBatch(raw: String, customName: String = ""): List<NodeConfig> {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) throw IllegalArgumentException("请输入 tsubasa:// 节点链接或 主机:端口")

            val text = tryDecodeBase64Subscription(trimmed) ?: trimmed
            val lines = text.split('\n', '\r')
            val tsubasaLines = ArrayList<String>()
            for (line in lines) {
                val l = line.trim()
                if (l.isEmpty() || l.startsWith("#") || l.startsWith("//")) continue
                val idx = l.indexOf("tsubasa://", ignoreCase = true)
                if (idx == 0 || (idx > 0 && l[idx - 1].isWhitespace())) {
                    tsubasaLines.add(l)
                }
            }

            if (tsubasaLines.isEmpty()) {
                // Single-line host:port or name=host:port shorthand fallback
                val nonEmpty = lines.map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
                if (nonEmpty.size == 1) {
                    return listOf(parseImport(nonEmpty[0], customName))
                }
                throw IllegalArgumentException("未找到有效的 tsubasa:// 节点链接")
            }
            if (tsubasaLines.size > MAX_SUBSCRIPTION_NODES) {
                throw IllegalArgumentException("订阅节点数量超过上限 ($MAX_SUBSCRIPTION_NODES)")
            }

            val singleCustom = if (tsubasaLines.size == 1) customName else ""
            return tsubasaLines.map { line -> parseImport(line, singleCustom) }
        }

        private fun tryDecodeBase64Subscription(text: String): String? {
            if (text.contains("tsubasa://", ignoreCase = true)) return null
            val compact = buildString(text.length) {
                for (ch in text) {
                    if (!ch.isWhitespace()) append(ch)
                }
            }
            if (compact.length < 12) return null
            val padded = when (compact.length % 4) {
                2 -> "$compact=="
                3 -> "$compact="
                else -> compact
            }
            val decoders = listOf(Base64.getDecoder(), Base64.getUrlDecoder())
            for (dec in decoders) {
                for (candidate in listOf(compact, padded)) {
                    try {
                        val decoded = String(dec.decode(candidate), Charsets.UTF_8)
                        if (decoded.contains("tsubasa://", ignoreCase = true)) {
                            return decoded
                        }
                    } catch (_: Exception) {}
                }
            }
            return null
        }
    }
}

@Serializable
enum class RoutingPolicy(val wireValue: String, val title: String, val subtitle: String) {
    @SerialName("rule") RULE("rule", "规则模式", "智能分流本地直连与远端隧道流量"),
    @SerialName("global") GLOBAL("global", "全局模式", "所有公网流量均经隧道传输")
}

@Serializable
enum class AppRoutingMode(val wireValue: String, val title: String, val subtitle: String) {
    @SerialName("proxy_selected") PROXY_SELECTED(
        "proxy_selected",
        "仅代理勾选",
        "仅勾选的应用经隧道转发，其余全部应用（含未收录国内 App）原生直连"
    ),
    @SerialName("bypass_selected") BYPASS_SELECTED(
        "bypass_selected",
        "绕过勾选",
        "勾选的应用原生直连，其余应用经规则分流"
    )
}

@Serializable
enum class AppearancePreference(val title: String) {
    @SerialName("system") SYSTEM("自动"),
    @SerialName("light") LIGHT("浅色"),
    @SerialName("dark") DARK("深色")
}

@Serializable
data class LookTheme(
    val line: Int = 0,
    val appearance: AppearancePreference = AppearancePreference.SYSTEM
)

@Serializable
data class AppConfig(
    @SerialName("active_id") val activeID: String = "",
    @SerialName("device_tun_addr") val deviceTunAddr: String = generateDeviceTunAddr(),
    @SerialName("routing_policy") val routingPolicy: RoutingPolicy = RoutingPolicy.RULE,
    @SerialName("strict_privacy_dns") val strictPrivacyDNS: Boolean = false,
    @SerialName("app_routing_mode") val appRoutingMode: AppRoutingMode = AppRoutingMode.PROXY_SELECTED,
    @SerialName("proxy_common_apps") val proxyCommonApps: Boolean = true,
    @SerialName("custom_proxy_apps") val customProxyApps: List<String> = emptyList(),
    @SerialName("excluded_proxy_apps") val excludedProxyApps: List<String> = emptyList(),
    @SerialName("bypass_common_apps") val bypassCommonApps: Boolean = true,
    @SerialName("custom_bypass_apps") val customBypassApps: List<String> = emptyList(),
    @SerialName("excluded_common_apps") val excludedCommonApps: List<String> = emptyList(),
    @SerialName("custom_direct_domains") val customDirectDomains: List<String> = emptyList(),
    @SerialName("custom_proxy_domains") val customProxyDomains: List<String> = emptyList(),
    @SerialName("custom_rules") val customRules: List<String> = emptyList(),
    @SerialName("allow_http3") val allowHTTP3: Boolean = false,
    val nodes: List<NodeConfig> = emptyList(),
    val look: LookTheme = LookTheme()
) {
    val activeNode: NodeConfig?
        get() = nodes.firstOrNull { it.id == activeID } ?: nodes.firstOrNull()

    fun effectiveProxyPackages(preset: Set<String>): List<String> {
        if (routingPolicy != RoutingPolicy.RULE) return emptyList()
        val set = LinkedHashSet<String>()
        if (proxyCommonApps) {
            set.addAll(preset)
            set.removeAll(excludedProxyApps.toSet())
        }
        set.addAll(customProxyApps)
        return set.toList()
    }

    fun effectiveBypassPackages(preset: Set<String>): List<String> {
        if (routingPolicy != RoutingPolicy.RULE) return emptyList()
        val set = LinkedHashSet<String>()
        if (bypassCommonApps) {
            set.addAll(preset)
            set.removeAll(excludedCommonApps.toSet())
        }
        set.addAll(customBypassApps)
        return set.toList()
    }

    fun effectiveAppPackages(proxyPreset: Set<String>, bypassPreset: Set<String>): List<String> {
        return when (appRoutingMode) {
            AppRoutingMode.PROXY_SELECTED -> effectiveProxyPackages(proxyPreset)
            AppRoutingMode.BYPASS_SELECTED -> effectiveBypassPackages(bypassPreset)
        }
    }

    companion object {
        fun generateDeviceTunAddr(): String = "10.9.0.${Random.nextInt(16, 251)}/24"
    }
}

data class ShinkansenLine(
    val id: Int,
    val name: String,
    val kana: String,
    val lightHex: Long,
    val darkHex: Long
) {
    companion object {
        val all = listOf(
            ShinkansenLine(0, "Yamabiko", "やまびこ", 0xFF008803L, 0xFF30D158L),
            ShinkansenLine(1, "Tsubasa",  "つばさ",   0xFF6A3D9AL, 0xFFBF5AF2L),
            ShinkansenLine(2, "Hayabusa", "はやぶさ", 0xFF00866BL, 0xFF40C8E0L),
            ShinkansenLine(3, "Komachi",  "こまち",   0xFFC8102EL, 0xFFFF375FL),
            ShinkansenLine(4, "Kagayaki", "かがやき", 0xFF0071E3L, 0xFF0A84FFL),
            ShinkansenLine(5, "Toki",     "とき",     0xFFD9457AL, 0xFFFF6482L)
        )

        fun line(at: Int): ShinkansenLine = all.getOrElse(at) { all[0] }
    }
}

data class ScorecardSample(
    val timestampMs: Long,
    val rttMs: Double,
    val minRttMs: Double,
    val lossRatio: Double,
    val delivered: Long,
    val recovered: Long
)

data class ScorecardSummary(
    val modeText: String = "未连接",
    val rawLossPct: Double = 0.0,
    val maskedPct: Double = 0.0,
    val residualLossPct: Double = 0.0,
    val recoveredCount: Long = 0L,
    val score: Int = 100,
    val grade: String = "A",
    val verdict: String = "链路健康",
    val jitterMs: Double = 0.0,
    val hasSamples: Boolean = false
) {
    companion object {
        fun compute(samples: List<ScorecardSample>): ScorecardSummary {
            val first = samples.firstOrNull() ?: return ScorecardSummary()
            val last = samples.last()
            val avgLoss = samples.sumOf { it.lossRatio } / samples.size.toDouble()
            val dDel = maxOf(0L, last.delivered - first.delivered)
            val dRec = maxOf(0L, last.recovered - first.recovered)

            val masked: Double
            val modeText: String
            when {
                dDel >= 10L -> {
                    masked = minOf(1.0, dRec.toDouble() / dDel.toDouble())
                    modeText = "60s Δ${Formatters.compactCount(dRec)}/${Formatters.compactCount(dDel)}"
                }
                last.delivered > 0L -> {
                    masked = minOf(1.0, last.recovered.toDouble() / last.delivered.toDouble())
                    modeText = "累计 ${Formatters.compactCount(last.recovered)}/${Formatters.compactCount(last.delivered)}"
                }
                else -> {
                    masked = 0.0
                    modeText = "采样中…"
                }
            }

            val residual = maxOf(0.0, avgLoss - masked)
            val rtts = samples.map { it.rttMs }.filter { it > 0.0 }.sorted()
            val p95 = if (rtts.isEmpty()) last.rttMs else rtts[minOf(rtts.size - 1, (rtts.size * 0.95).toInt())]
            var winMin = last.minRttMs
            for (s in samples) {
                if (s.minRttMs > 0.0 && (winMin == 0.0 || s.minRttMs < winMin)) winMin = s.minRttMs
            }

            var scoreDouble = 100.0 - minOf(60.0, residual * 100.0 * 12.0)
            var jitter = 0.0
            if (winMin > 0.0 && p95 > winMin) {
                jitter = p95 - winMin
                scoreDouble -= minOf(25.0, (jitter / winMin) * 100.0 * 0.5)
            }
            val score = maxOf(0, scoreDouble.roundToInt())
            val (grade, verdict) = when {
                score >= 90 -> "A" to "链路健康"
                score >= 75 -> "B" to "链路良好"
                score >= 60 -> "C" to "链路可用"
                score >= 40 -> "D" to "链路降级"
                else -> "F" to "链路较差"
            }

            return ScorecardSummary(
                modeText = modeText,
                rawLossPct = avgLoss * 100.0,
                maskedPct = masked * 100.0,
                residualLossPct = residual * 100.0,
                recoveredCount = last.recovered,
                score = score,
                grade = grade,
                verdict = verdict,
                jitterMs = jitter,
                hasSamples = true
            )
        }
    }
}

data class ThroughputPoint(
    val timestampMs: Long,
    val downMbps: Double,
    val upMbps: Double
)

object Formatters {
    fun bytes(n: Long): String {
        val units = arrayOf("B", "KB", "MB", "GB", "TB")
        var v = maxOf(0L, n).toDouble()
        var i = 0
        while (v >= 1024.0 && i < units.lastIndex) {
            v /= 1024.0
            i++
        }
        return if (i == 0 || v >= 100.0) String.format(Locale.US, "%.0f %s", v, units[i])
        else String.format(Locale.US, "%.1f %s", v, units[i])
    }

    fun compactCount(n: Long): String {
        if (n < 10_000L) return n.toString()
        val d = n.toDouble()
        return when {
            d < 1_000_000.0 -> String.format(Locale.US, if (d >= 100_000.0) "%.0fK" else "%.1fK", d / 1_000.0)
            d < 1_000_000_000.0 -> String.format(Locale.US, if (d >= 100_000_000.0) "%.0fM" else "%.2fM", d / 1_000_000.0)
            else -> String.format(Locale.US, "%.2fB", d / 1_000_000_000.0)
        }
    }

    fun rtt(ms: Double): String = when {
        ms <= 0.0 -> "-- ms"
        ms >= 10_000.0 -> String.format(Locale.US, "%.1f s", ms / 1000.0)
        else -> "${ms.roundToInt()} ms"
    }

    fun duration(sec: Int): String {
        if (sec <= 0) return "--"
        val d = sec / 86400
        val h = (sec % 86400) / 3600
        val m = (sec % 3600) / 60
        val s = sec % 60
        return when {
            d > 0 -> "${d}d ${h}h"
            h > 0 -> "${h}h ${m}m"
            m > 0 -> "${m}m ${s}s"
            else -> "${s}s"
        }
    }

    fun speedMbps(mbps: Double): String = when {
        mbps < 0.001 -> "0 Kbps"
        mbps < 1.0 -> "${(mbps * 1000.0).roundToInt()} Kbps"
        mbps < 10.0 -> String.format(Locale.US, "%.2f Mbps", mbps)
        mbps < 100.0 -> String.format(Locale.US, "%.1f Mbps", mbps)
        else -> String.format(Locale.US, "%.0f Mbps", mbps)
    }

    fun niceCeiling(peak: Double): Double {
        val padded = maxOf(0.1, peak * 1.25)
        val steps = doubleArrayOf(0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0)
        for (s in steps) if (padded <= s) return s
        return ceil(padded / 100.0) * 100.0
    }

    fun axisSpeedLabel(mbps: Double): String = when {
        mbps <= 0.0001 -> "0"
        mbps < 1.0 -> "${(mbps * 1000.0).roundToInt()}K"
        mbps < 10.0 -> String.format(Locale.US, "%.1fM", mbps)
        else -> "${mbps.roundToInt()}M"
    }
}
