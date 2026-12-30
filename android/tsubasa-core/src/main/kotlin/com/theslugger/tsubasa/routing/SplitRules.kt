// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.routing

import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

data class IPv4CIDR(
    val network: Long,   // unsigned 32-bit in lower 32 bits (host order)
    val prefixLen: Int
) {
    val mask: Long = if (prefixLen <= 0) 0L else (0xFFFF_FFFFL shl (32 - prefixLen)) and 0xFFFF_FFFFL
    val start: Long = network and mask
    val end: Long = start or (mask.inv() and 0xFFFF_FFFFL)

    val addressString: String get() = SplitRules.formatIPv4(start)
    val cidrString: String get() = "$addressString/$prefixLen"

    fun toInetAddress(): InetAddress = InetAddress.getByAddress(
        byteArrayOf(
            ((start ushr 24) and 0xFF).toByte(),
            ((start ushr 16) and 0xFF).toByte(),
            ((start ushr 8) and 0xFF).toByte(),
            (start and 0xFF).toByte()
        )
    )
}

enum class RoutingAction(val wireValue: String, val displayTitle: String) {
    DIRECT("direct", "直连"),
    PROXY("proxy", "代理"),
    BLOCK("block", "拦截")
}

enum class CustomRuleKind(val wireValue: String) {
    DOMAIN("domain"),
    SUFFIX("suffix"),
    KEYWORD("keyword"),
    CIDR("cidr"),
    PORT("port")
}

/** Unified 3-field routing rule (`kind,what,action`), aligned with Swift `SplitRules.swift` & upstream `v313.70 docs/routing.md`. */
data class CustomRule(
    val kind: CustomRuleKind,
    val what: String,
    val action: RoutingAction,
    val cidr: IPv4CIDR? = null,
    val portRange: IntRange? = null
) {
    val canonicalLine: String get() = "${kind.wireValue},$what,${action.wireValue}"

    companion object {
        fun parse(raw: String): CustomRule? {
            var line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) return null
            val hashIdx = line.indexOf('#')
            if (hashIdx >= 0) {
                line = line.substring(0, hashIdx).trim()
                if (line.isEmpty()) return null
            }
            val parts = line.split(',').map { it.trim() }
            if (parts.size != 3) return null
            val rawKind = parts[0].lowercase()
            val rawWhat = parts[1].lowercase()
            val rawAction = parts[2].lowercase()
            if (rawWhat.isEmpty()) return null

            val action = when (rawAction) {
                "direct" -> RoutingAction.DIRECT
                "proxy" -> RoutingAction.PROXY
                "block", "reject" -> RoutingAction.BLOCK
                else -> return null
            }

            return when (rawKind) {
                "domain", "full" -> {
                    val norm = SplitRules.normalizeDomainRule(rawWhat) ?: return null
                    CustomRule(CustomRuleKind.DOMAIN, norm, action)
                }
                "suffix", "domain-suffix" -> {
                    val norm = SplitRules.normalizeDomainRule(rawWhat) ?: return null
                    CustomRule(CustomRuleKind.SUFFIX, norm, action)
                }
                "keyword", "domain-keyword" -> {
                    if (rawWhat.contains(' ') || rawWhat.contains('/')) return null
                    CustomRule(CustomRuleKind.KEYWORD, rawWhat, action)
                }
                "cidr", "ip-cidr", "ip" -> {
                    val parsed = SplitRules.parseIPv4CIDR(rawWhat) ?: return null
                    CustomRule(CustomRuleKind.CIDR, parsed.cidrString, action, cidr = parsed)
                }
                "port" -> {
                    val dash = rawWhat.indexOf('-')
                    if (dash >= 0) {
                        val lo = rawWhat.substring(0, dash).trim().toIntOrNull() ?: return null
                        val hi = rawWhat.substring(dash + 1).trim().toIntOrNull() ?: return null
                        if (lo !in 1..65535 || hi !in lo..65535) return null
                        CustomRule(CustomRuleKind.PORT, "$lo-$hi", action, portRange = lo..hi)
                    } else {
                        val p = rawWhat.toIntOrNull() ?: return null
                        if (p !in 1..65535) return null
                        CustomRule(CustomRuleKind.PORT, "$p", action, portRange = p..p)
                    }
                }
                else -> null
            }
        }
    }
}

data class RuleMatchResult(
    val action: RoutingAction?,
    val matchedRule: String
)

/**
 * Pure Kotlin rule-mode IPv4 CIDR (gaoyifan/china-operator-ip, MIT License)
 * and direct/proxy domain matcher with hot-reload & remote refresh support,
 * 1:1 parity with Swift `SplitRules` and Rust `tsubasa-core::routing`.
 */
object SplitRules {
    val domesticDNSServers: List<String> = listOf("223.5.5.5", "119.29.29.29")
    val ruleUpdateURLs: List<String> = listOf(
        "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt",
        "https://cdn.jsdelivr.net/gh/gaoyifan/china-operator-ip@ip-lists/china.txt"
    )

    /**
     * Canonical overseas/proxy suffix fast-path shared across Apple, Android, and Windows
     * (generated by `scripts/update-rules.py` into `SplitRuleData.proxyDomainSuffixes`).
     * Queries matching these suffixes go directly through encrypted tunnel DNS with zero plaintext
     * domestic UDP:53 probing.
     */
    val proxyDomainSuffixes: List<String> = SplitRuleData.proxyDomainSuffixes.asList()

    /**
     * Local-network DNS suffixes matching upstream `yamabiko/internal/names/kept.go:Kept` (`v313.90`).
     * Resolved locally unless overridden by an explicit custom `block`/`proxy` rule or matched first
     * by Mesh `*.internal`.
     */
    val localNetworkSuffixes: Set<String> = setOf(
        "lan",
        "home",
        "corp",
        "local",
        "intranet",
        "private",
        "localdomain",
        "home.arpa"
    )

    fun isLocalNetworkDomain(rawHost: String): Boolean {
        var host = rawHost.trim().lowercase()
        while (host.endsWith('.')) host = host.dropLast(1)
        if (host.isEmpty()) return false
        for (suffix in localNetworkSuffixes) {
            if (host == suffix || host.endsWith(".$suffix")) return true
        }
        return false
    }

    // Reserved / non-public IPv4 blocks that must never appear in a downloaded direct-route table.
    private val reservedIPv4Ranges: List<IPv4CIDR> = listOf(
        IPv4CIDR(0x0000_0000L, 8),  // 0.0.0.0/8     ("this network" / default)
        IPv4CIDR(0x0A00_0000L, 8),  // 10.0.0.0/8    (RFC 1918)
        IPv4CIDR(0x6440_0000L, 10), // 100.64.0.0/10 (RFC 6598 CGNAT)
        IPv4CIDR(0x7F00_0000L, 8),  // 127.0.0.0/8   (loopback)
        IPv4CIDR(0xA9FE_0000L, 16), // 169.254.0.0/16 (RFC 3927 link-local)
        IPv4CIDR(0xAC10_0000L, 12), // 172.16.0.0/12 (RFC 1918)
        IPv4CIDR(0xC0A8_0000L, 16), // 192.168.0.0/16 (RFC 1918)
        IPv4CIDR(0xC612_0000L, 15), // 198.18.0.0/15 (RFC 2544 benchmark)
        IPv4CIDR(0xE000_0000L, 4),  // 224.0.0.0/4   (multicast)
        IPv4CIDR(0xF000_0000L, 4)   // 240.0.0.0/4   (reserved / broadcast)
    )

    private class TableSnapshot(
        val allCIDRs: List<IPv4CIDR>,
        val starts: LongArray,
        val ends: LongArray,
        val version: String,
        val packedBase64: String
    )

    private class CustomRuleSet(
        val rawRules: List<String> = emptyList(),
        val legacyDirect: HashSet<String> = HashSet(),
        val legacyProxy: HashSet<String> = HashSet(),
        val exactDomains: HashMap<String, Pair<RoutingAction, String>> = HashMap(),
        val suffixes: HashMap<String, Pair<RoutingAction, String>> = HashMap(),
        val keywords: List<Triple<String, RoutingAction, String>> = emptyList(),
        val cidrs: List<Triple<IPv4CIDR, RoutingAction, String>> = emptyList(), // narrowest first (prefixLen desc)
        val ports: List<Triple<IntRange, RoutingAction, String>> = emptyList()
    ) {
        val hasIPOrPortBlock: Boolean =
            cidrs.any { it.second == RoutingAction.BLOCK } || ports.any { it.second == RoutingAction.BLOCK }
    }

    private val lock = ReentrantLock()
    @Volatile
    private var snapshot: TableSnapshot = loadBundledSnapshot()

    @Volatile
    private var customSet: CustomRuleSet = CustomRuleSet()

    private val directDomains: HashSet<String> by lazy {
        HashSet<String>(SplitRuleData.directDomainSuffixes.size * 2).apply {
            for (d in SplitRuleData.directDomainSuffixes) add(d.lowercase())
        }
    }

    private val proxyDomains: HashSet<String> by lazy {
        HashSet<String>(proxyDomainSuffixes.size * 2).apply {
            for (d in proxyDomainSuffixes) add(d.lowercase())
        }
    }

    val ruleVersion: String get() = snapshot.version
    val cidrCount: Int get() = snapshot.allCIDRs.size
    val allCIDRs: List<IPv4CIDR> get() = snapshot.allCIDRs
    val currentPackedBase64: String get() = snapshot.packedBase64
    val directDomainCount: Int get() = directDomains.size
    val proxyDomainCount: Int get() = proxyDomains.size
    val customRuleCount: Int get() = customSet.let { it.rawRules.size + it.legacyDirect.size + it.legacyProxy.size }
    val hasIPOrPortBlockRules: Boolean get() = customSet.hasIPOrPortBlock

    /** Parses an IPv4 CIDR (`a.b.c.d/p`) or plain IPv4 (`a.b.c.d` -> `/32`). */
    fun parseIPv4CIDR(raw: String): IPv4CIDR? {
        val trimmed = raw.trim()
        val slash = trimmed.indexOf('/')
        if (slash >= 0) {
            val ip = parseIPv4HostOrder(trimmed.substring(0, slash)) ?: return null
            val pref = trimmed.substring(slash + 1).trim().toIntOrNull() ?: return null
            if (pref !in 0..32) return null
            return IPv4CIDR(ip, pref)
        }
        val ip = parseIPv4HostOrder(trimmed) ?: return null
        return IPv4CIDR(ip, 32)
    }

    /** Parses newline-delimited unified rules (`kind,what,action`) and reports any invalid lines. */
    fun parseRulesText(raw: String): Pair<List<String>, List<String>> {
        val seen = LinkedHashSet<String>()
        val valid = ArrayList<String>()
        val invalid = ArrayList<String>()
        for (rawLine in raw.split('\n', '\r')) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("//")) continue
            val rule = CustomRule.parse(trimmed)
            if (rule != null) {
                val canon = rule.canonicalLine
                if (seen.add(canon)) valid.add(canon)
            } else {
                invalid.add(trimmed)
            }
        }
        return valid to invalid
    }

    fun normalizeDomainRule(raw: String): String? {
        var s = raw.trim().lowercase()
        while (s.startsWith("*.")) s = s.drop(2)
        while (s.startsWith(".")) s = s.drop(1)
        while (s.endsWith(".")) s = s.dropLast(1)
        if (s.isEmpty() || s.contains(' ') || s.contains('/') || s.contains(':')) return null
        return s
    }

    fun parseDomainRuleList(raw: String): List<String> {
        val out = LinkedHashSet<String>()
        for (tok in raw.split('\n', '\r', ',', ';', ' ')) {
            normalizeDomainRule(tok)?.let { out.add(it) }
        }
        return out.toList()
    }

    /** Installs unified 3-field custom rules alongside optional legacy direct/proxy domain lists. */
    fun setCustomRules(
        lines: List<String>,
        legacyDirect: List<String> = emptyList(),
        legacyProxy: List<String> = emptyList()
    ) {
        val dSet = HashSet<String>(legacyDirect.size * 2)
        for (d in legacyDirect) normalizeDomainRule(d)?.let { dSet.add(it) }
        val pSet = HashSet<String>(legacyProxy.size * 2)
        for (p in legacyProxy) normalizeDomainRule(p)?.let { pSet.add(it) }
        customSet = compileCustomRuleSet(lines, dSet, pSet)
    }

    /** Installs legacy user-defined direct/proxy domain overrides while preserving any unified `customRules`. */
    fun setCustomDomains(direct: List<String>, proxy: List<String>) {
        val existingRules = customSet.rawRules
        setCustomRules(existingRules, legacyDirect = direct, legacyProxy = proxy)
    }

    private fun compileCustomRuleSet(
        lines: List<String>,
        legacyDirect: HashSet<String>,
        legacyProxy: HashSet<String>
    ): CustomRuleSet {
        val rawRules = ArrayList<String>()
        val exactDomains = HashMap<String, Pair<RoutingAction, String>>()
        val suffixes = HashMap<String, Pair<RoutingAction, String>>()
        val keywords = ArrayList<Triple<String, RoutingAction, String>>()
        val cidrs = ArrayList<Triple<IPv4CIDR, RoutingAction, String>>()
        val ports = ArrayList<Triple<IntRange, RoutingAction, String>>()

        val seen = HashSet<String>()
        for (line in lines) {
            val r = CustomRule.parse(line) ?: continue
            val canon = r.canonicalLine
            if (!seen.add(canon)) continue
            rawRules.add(canon)
            when (r.kind) {
                CustomRuleKind.DOMAIN -> {
                    if (!exactDomains.containsKey(r.what)) {
                        exactDomains[r.what] = r.action to canon
                    }
                }
                CustomRuleKind.SUFFIX -> {
                    if (!suffixes.containsKey(r.what)) {
                        suffixes[r.what] = r.action to canon
                    }
                }
                CustomRuleKind.KEYWORD -> {
                    keywords.add(Triple(r.what, r.action, canon))
                }
                CustomRuleKind.CIDR -> {
                    r.cidr?.let { cidrs.add(Triple(it, r.action, canon)) }
                }
                CustomRuleKind.PORT -> {
                    r.portRange?.let { ports.add(Triple(it, r.action, canon)) }
                }
            }
        }
        // Narrowest CIDR wins first (prefixLen desc), preserving written order on ties.
        cidrs.sortWith(compareByDescending { it.first.prefixLen })
        return CustomRuleSet(
            rawRules = rawRules,
            legacyDirect = legacyDirect,
            legacyProxy = legacyProxy,
            exactDomains = exactDomains,
            suffixes = suffixes,
            keywords = keywords,
            cidrs = cidrs,
            ports = ports
        )
    }

    private fun loadBundledSnapshot(): TableSnapshot {
        val sb = StringBuilder(SplitRuleData.packedCIDRChunks.sumOf { it.length })
        for (c in SplitRuleData.packedCIDRChunks) sb.append(c)
        val b64 = sb.toString()
        val list = decodePackedBase64(b64)
        return TableSnapshot(
            allCIDRs = list,
            starts = LongArray(list.size) { list[it].start },
            ends = LongArray(list.size) { list[it].end },
            version = SplitRuleData.RULE_VERSION,
            packedBase64 = b64
        )
    }

    private fun decodePackedBase64(b64: String): List<IPv4CIDR> {
        val raw = try { Base64.getDecoder().decode(b64) } catch (_: Exception) { return emptyList() }
        val count = raw.size / 5
        val list = ArrayList<IPv4CIDR>(count)
        for (i in 0 until count) {
            val off = i * 5
            val ip = ((raw[off].toLong() and 0xFF) shl 24) or
                ((raw[off + 1].toLong() and 0xFF) shl 16) or
                ((raw[off + 2].toLong() and 0xFF) shl 8) or
                (raw[off + 3].toLong() and 0xFF)
            val prefix = raw[off + 4].toInt() and 0xFF
            list.add(IPv4CIDR(ip, prefix))
        }
        return list
    }

    /**
     * Validates a CIDR for inclusion in the remote direct-route table:
     * rejects default routes, overly broad prefixes (< /8), and any range overlapping
     * RFC 1918 / loopback / link-local / CGNAT / multicast / reserved blocks.
     */
    fun isSafeRemoteCIDR(cidr: IPv4CIDR): Boolean {
        if (cidr.prefixLen !in 8..32) return false
        return !overlapsReservedIPv4(cidr)
    }

    private fun overlapsReservedIPv4(cidr: IPv4CIDR): Boolean {
        for (res in reservedIPv4Ranges) {
            if (cidr.start <= res.end && res.start <= cidr.end) return true
        }
        return false
    }

    /** Hot-reloads the IPv4 CIDR table from a verified packed Base64 blob. */
    fun applyPackedBase64(b64: String, version: String): Int? {
        val decoded = decodePackedBase64(b64)
        if (decoded.any { it.prefixLen !in 8..32 }) return null
        val safe = decoded.filter { isSafeRemoteCIDR(it) }
        if (safe.size < 2000 || safe.size > 25000) return null
        val sorted = safe.sortedBy { it.start }
        val ver = version.ifBlank { todayISO() }
        val next = TableSnapshot(
            allCIDRs = sorted,
            starts = LongArray(sorted.size) { sorted[it].start },
            ends = LongArray(sorted.size) { sorted[it].end },
            version = ver,
            packedBase64 = b64
        )
        lock.withLock { snapshot = next }
        return sorted.size
    }

    fun parseAndPackCIDRText(text: String): Pair<String, Int>? {
        val cidrs = ArrayList<IPv4CIDR>(4500)
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.contains(':')) continue
            val slash = line.indexOf('/')
            if (slash <= 0) continue
            val ip = parseIPv4HostOrder(line.substring(0, slash)) ?: continue
            val pref = line.substring(slash + 1).toIntOrNull() ?: continue
            // Fail-closed: reject entire downloaded rule list if it contains default routes or prefixes < /8.
            if (pref !in 8..32) return null
            val cidr = IPv4CIDR(ip, pref)
            if (overlapsReservedIPv4(cidr)) continue
            cidrs.add(cidr)
        }
        if (cidrs.size < 2000 || cidrs.size > 25000) return null
        cidrs.sortBy { it.start }
        val raw = ByteArray(cidrs.size * 5)
        for (i in cidrs.indices) {
            val c = cidrs[i]
            val off = i * 5
            raw[off] = ((c.start ushr 24) and 0xFF).toByte()
            raw[off + 1] = ((c.start ushr 16) and 0xFF).toByte()
            raw[off + 2] = ((c.start ushr 8) and 0xFF).toByte()
            raw[off + 3] = (c.start and 0xFF).toByte()
            raw[off + 4] = c.prefixLen.toByte()
        }
        return Base64.getEncoder().encodeToString(raw) to cidrs.size
    }

    data class RefreshResult(val version: String, val count: Int, val packedBase64: String)

    /** Blocking remote fetch from GitHub Raw / jsDelivr CDN mirror; call off main thread. */
    fun refreshFromRemoteBlocking(): RefreshResult {
        var lastErr: Exception? = null
        for (urlStr in ruleUpdateURLs) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 10_000
                    readTimeout = 15_000
                    setRequestProperty("User-Agent", "Yamabiko/3.1")
                }
                if (conn.responseCode != 200) continue
                val text = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                val (b64, _) = parseAndPackCIDRText(text) ?: continue
                val ver = todayISO()
                val applied = applyPackedBase64(b64, ver) ?: continue
                return RefreshResult(ver, applied, b64)
            } catch (e: Exception) {
                lastErr = e
            } finally {
                conn?.disconnect()
            }
        }
        throw lastErr ?: IllegalStateException("规则拉取失败，请检查网络")
    }

    /**
     * Evaluates a hostname against unified rules + built-in suffix sets with exact upstream v313.70 specificity:
     * `domain` (exact) > longest `suffix` (custom) > legacy custom overrides > `keyword` (written order) > built-in.
     */
    fun evaluateDomain(rawHost: String): RuleMatchResult = evaluateDomain(rawHost, customSet)

    private fun evaluateDomain(rawHost: String, custom: CustomRuleSet): RuleMatchResult {
        var host = rawHost.trim().lowercase()
        while (host.endsWith('.')) host = host.dropLast(1)
        if (host.isEmpty()) return RuleMatchResult(null, "无效域名")

        // 1. Exact domain rule
        custom.exactDomains[host]?.let { (act, canon) ->
            return RuleMatchResult(act, canon)
        }

        // 2. Longest suffix rule in unified customRules (walking full host -> shortest parent)
        if (custom.suffixes.isNotEmpty()) {
            custom.suffixes[host]?.let { (act, canon) ->
                return RuleMatchResult(act, canon)
            }
            var idx = 0
            while (true) {
                val dot = host.indexOf('.', idx)
                if (dot < 0 || dot + 1 >= host.length) break
                val suffix = host.substring(dot + 1)
                custom.suffixes[suffix]?.let { (act, canon) ->
                    return RuleMatchResult(act, canon)
                }
                idx = dot + 1
            }
        }

        // 3. Legacy custom domain overrides (proxy > direct)
        if (custom.legacyProxy.isNotEmpty()) {
            matchedDomainSuffix(host, custom.legacyProxy)?.let { matched ->
                return RuleMatchResult(RoutingAction.PROXY, "suffix,$matched,proxy")
            }
        }
        if (custom.legacyDirect.isNotEmpty()) {
            matchedDomainSuffix(host, custom.legacyDirect)?.let { matched ->
                return RuleMatchResult(RoutingAction.DIRECT, "suffix,$matched,direct")
            }
        }

        // 4. First matching keyword rule in written order
        for ((kw, act, canon) in custom.keywords) {
            if (host.contains(kw)) {
                return RuleMatchResult(act, canon)
            }
        }

        // 5. Built-in curated proxy / direct suffix lists
        matchedDomainSuffix(host, proxyDomains)?.let { matched ->
            return RuleMatchResult(RoutingAction.PROXY, "内置代理后缀 ($matched)")
        }
        matchedDomainSuffix(host, directDomains)?.let { matched ->
            return RuleMatchResult(RoutingAction.DIRECT, "内置直连后缀 ($matched)")
        }

        // 6. Local-network suffixes (`names.Kept`, v313.90): always direct unless overridden above
        if (isLocalNetworkDomain(host)) {
            return RuleMatchResult(RoutingAction.DIRECT, "本地局域网域名")
        }

        return RuleMatchResult(null, "默认智能分流")
    }

    /** Evaluates an IPv4 address + optional port against custom CIDR (narrowest first), custom port, and built-in CN CIDRs. */
    fun evaluateIPv4(hostIP: Long, port: Int = 0): RuleMatchResult =
        evaluateIPv4(hostIP, port, customSet)

    private fun evaluateIPv4(hostIP: Long, port: Int, custom: CustomRuleSet): RuleMatchResult {
        val ip = hostIP and 0xFFFF_FFFFL
        for ((cidr, act, canon) in custom.cidrs) {
            if (ip in cidr.start..cidr.end) {
                return RuleMatchResult(act, canon)
            }
        }
        if (port > 0) {
            for ((pr, act, canon) in custom.ports) {
                if (port in pr) {
                    return RuleMatchResult(act, canon)
                }
            }
        }
        if (isLocalOrPrivateIPv4(ip)) {
            return RuleMatchResult(RoutingAction.DIRECT, "本地/私有网段")
        }
        if (isBuiltInCNIPv4(ip)) {
            return RuleMatchResult(RoutingAction.DIRECT, "内置中国 IP 段")
        }
        return RuleMatchResult(RoutingAction.PROXY, "默认走代理")
    }

    /** Evaluates a host (domain or IPv4 literal) + optional port; returns `BLOCK`, `DIRECT`, `PROXY`, or `null` (smart). */
    fun evaluateHost(rawHost: String, port: Int = 0): RoutingAction? {
        val host = rawHost.trim().removePrefix("[").removeSuffix("]").trim().lowercase()
        val ip = parseIPv4HostOrder(host)
        if (ip != null) {
            return evaluateIPv4(ip, port).action
        }
        val dom = evaluateDomain(host)
        if (dom.action != null) return dom.action
        if (port > 0) {
            for ((pr, act, _) in customSet.ports) {
                if (port in pr) return act
            }
        }
        return null
    }

    /**
     * Interactive rule tester accepting URL (`https://...`), `host:port`, `ipv4:port`, domain, or IPv4.
     * Pass [draftRules] to preview unsaved editor lines live before saving.
     */
    fun testTarget(rawInput: String, draftRules: List<String>? = null): RuleMatchResult {
        var s = rawInput.trim()
        if (s.isEmpty()) return RuleMatchResult(null, "请输入域名或 IP")
        if (s.contains("://")) {
            val parsedUrl = try { URL(s) } catch (_: Exception) { null }
            val h = parsedUrl?.host
            if (!h.isNullOrBlank()) {
                val p = if (parsedUrl.port in 1..65535) {
                    parsedUrl.port
                } else if (parsedUrl.protocol.equals("http", ignoreCase = true)) {
                    80
                } else {
                    443
                }
                s = "$h:$p"
            }
        }
        var host = s
        var port = 0
        val colon = s.lastIndexOf(':')
        if (colon > 0 && !s.contains(']')) {
            val p = s.substring(colon + 1).toIntOrNull()
            if (p != null && p in 1..65535) {
                host = s.substring(0, colon)
                port = p
            }
        }
        val custom = if (draftRules != null) {
            compileCustomRuleSet(draftRules, HashSet(), HashSet())
        } else {
            customSet
        }
        val ip = parseIPv4HostOrder(host)
        if (ip != null) {
            return evaluateIPv4(ip, port, custom)
        }
        val dom = evaluateDomain(host, custom)
        if (dom.action != null) return dom
        if (port > 0) {
            for ((pr, act, canon) in custom.ports) {
                if (port in pr) return RuleMatchResult(act, canon)
            }
        }
        return dom
    }

    fun isBlockedDomain(rawHost: String): Boolean =
        evaluateDomain(rawHost).action == RoutingAction.BLOCK

    fun isBlockedIPv4(hostIP: Long, port: Int = 0): Boolean {
        val custom = customSet
        if (!custom.hasIPOrPortBlock) return false
        val ip = hostIP and 0xFFFF_FFFFL
        for ((cidr, act, _) in custom.cidrs) {
            if (ip in cidr.start..cidr.end) {
                return act == RoutingAction.BLOCK
            }
        }
        if (port > 0) {
            for ((pr, act, _) in custom.ports) {
                if (port in pr) {
                    return act == RoutingAction.BLOCK
                }
            }
        }
        return false
    }

    private fun isBuiltInCNIPv4(hostIP: Long): Boolean {
        val ip = hostIP and 0xFFFF_FFFFL
        if (isLocalOrPrivateIPv4(ip)) return false
        val snap = snapshot
        val s = snap.starts
        val e = snap.ends
        var lo = 0
        var hi = s.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            when {
                ip < s[mid] -> hi = mid - 1
                ip > e[mid] -> lo = mid + 1
                else -> return true
            }
        }
        return false
    }

    /** O(log n) binary search against all merged IPv4 CIDRs (~50 ns), honoring custom `cidr` overrides. */
    fun isDirectPublicIPv4(hostIP: Long): Boolean {
        val ip = hostIP and 0xFFFF_FFFFL
        if (isLocalOrPrivateIPv4(ip)) return false
        for ((cidr, act, _) in customSet.cidrs) {
            if (ip in cidr.start..cidr.end) {
                return act == RoutingAction.DIRECT
            }
        }
        return isBuiltInCNIPv4(ip)
    }

    fun isDirectDomain(rawHost: String): Boolean =
        evaluateDomain(rawHost).action == RoutingAction.DIRECT

    /** Returns `true` if `host` matches custom proxy or the canonical overseas/proxy suffix list. */
    fun matchesProxyDomain(host: String): Boolean =
        evaluateDomain(host).action == RoutingAction.PROXY

    private fun matchedDomainSuffix(host: String, set: HashSet<String>): String? {
        if (set.contains(host)) return host
        var idx = 0
        while (true) {
            val dot = host.indexOf('.', idx)
            if (dot < 0 || dot + 1 >= host.length) break
            val suffix = host.substring(dot + 1)
            if (set.contains(suffix)) return suffix
            idx = dot + 1
        }
        return null
    }

    /** Subtracts [excluding] from [base] via binary prefix splitting (returns 0..32 non-overlapping CIDRs). */
    fun subtractCIDR(base: IPv4CIDR, excluding: IPv4CIDR): List<IPv4CIDR> {
        if (base.end < excluding.start || excluding.end < base.start) return listOf(base)
        if (excluding.start <= base.start && excluding.end >= base.end) return emptyList()
        if (base.prefixLen >= 32) return emptyList()
        val nextPrefix = base.prefixLen + 1
        val halfSize = 1L shl (32 - nextPrefix)
        val left = IPv4CIDR(base.start, nextPrefix)
        val right = IPv4CIDR((base.start + halfSize) and 0xFFFF_FFFFL, nextPrefix)
        val out = ArrayList<IPv4CIDR>(8)
        out.addAll(subtractCIDR(left, excluding))
        out.addAll(subtractCIDR(right, excluding))
        return out
    }

    /**
     * Zero-false-positive subset of bypass CIDRs with `prefixLen <= maxPrefixLen`, applying custom
     * `cidr` `proxy`/`block` carve-outs and public `direct` additions while strictly enforcing
     * [maxRoutes] (e.g. Android's <= 1,400 async Binder route budget) and always keeping domestic DNS bypassed.
     */
    fun bypassCIDRs(maxPrefixLen: Int = 32, maxRoutes: Int? = null): List<IPv4CIDR> {
        val base = snapshot.allCIDRs
        val customBroadToNarrow = customSet.cidrs.asReversed()
        val dnsIPs = domesticDNSServers.mapNotNull { parseIPv4HostOrder(it) }

        fun buildWithPrefix(effPrefix: Int): MutableList<IPv4CIDR> {
            var out: MutableList<IPv4CIDR> = when {
                effPrefix <= 0 -> ArrayList()
                effPrefix >= 32 -> base.toMutableList()
                else -> base.filter { it.prefixLen <= effPrefix }.toMutableList()
            }
            if (customBroadToNarrow.isNotEmpty()) {
                for ((cidr, act, _) in customBroadToNarrow) {
                    if (act != RoutingAction.DIRECT) {
                        val split = ArrayList<IPv4CIDR>(out.size + 16)
                        for (c in out) {
                            split.addAll(subtractCIDR(c, cidr))
                        }
                        out = split
                    } else if (isSafeRemoteCIDR(cidr)) {
                        if (out.none { cidr.start >= it.start && cidr.end <= it.end }) {
                            out.add(cidr)
                        }
                    }
                }
            }
            for (ip in dnsIPs) {
                if (out.none { ip in it.start..it.end }) {
                    out.add(IPv4CIDR(ip, 32))
                }
            }
            return out
        }

        var effPrefix = maxPrefixLen
        var out = buildWithPrefix(effPrefix)
        if (maxRoutes != null && maxRoutes > 0) {
            while (out.size > maxRoutes && effPrefix > 8) {
                effPrefix = if (effPrefix >= 24) 23 else effPrefix - 1
                out = buildWithPrefix(effPrefix)
            }
            if (out.size > maxRoutes && effPrefix > 0) {
                out = buildWithPrefix(0)
            }
            if (out.size > maxRoutes) {
                // Hard Binder cap: always retain domestic DNS /32s within the cap.
                val dnsCidrs = dnsIPs.map { IPv4CIDR(it, 32) }
                val keepCount = maxOf(0, maxRoutes - dnsCidrs.size)
                val trimmed = ArrayList<IPv4CIDR>(maxRoutes)
                for (c in out) {
                    if (trimmed.size >= keepCount) break
                    if (dnsCidrs.none { it.start == c.start && it.prefixLen == c.prefixLen }) {
                        trimmed.add(c)
                    }
                }
                for (d in dnsCidrs) {
                    if (trimmed.size < maxRoutes && trimmed.none { d.start in it.start..it.end }) {
                        trimmed.add(d)
                    }
                }
                out = trimmed
            }
        }
        return out
    }

    /** Exact IPv4 CIDR complement `0.0.0.0/0 \ excluded` for Android API 26–32. */
    fun complementCIDRs(excluded: List<IPv4CIDR>): List<IPv4CIDR> {
        if (excluded.isEmpty()) return listOf(IPv4CIDR(0L, 0))
        val sorted = excluded.sortedBy { it.start }
        val merged = ArrayList<Pair<Long, Long>>(sorted.size)
        for (c in sorted) {
            if (merged.isEmpty() || c.start > merged.last().second + 1L) {
                merged.add(c.start to c.end)
            } else if (c.end > merged.last().second) {
                merged[merged.lastIndex] = merged.last().first to c.end
            }
        }
        val out = ArrayList<IPv4CIDR>(merged.size * 2)
        var cursor = 0L
        val maxIP = 0xFFFF_FFFFL
        for ((s, e) in merged) {
            if (cursor < s) appendRangeAsCIDRs(cursor, s - 1L, out)
            if (e >= maxIP) return out
            cursor = e + 1L
        }
        if (cursor <= maxIP) appendRangeAsCIDRs(cursor, maxIP, out)
        return out
    }

    private fun appendRangeAsCIDRs(from: Long, to: Long, out: MutableList<IPv4CIDR>) {
        var cur = from
        while (cur <= to) {
            val maxSizeByAlign = if (cur == 0L) 32 else java.lang.Long.numberOfTrailingZeros(cur)
            val remaining = to - cur + 1L
            val maxSizeByRem = 63 - java.lang.Long.numberOfLeadingZeros(remaining)
            val blockBits = minOf(maxSizeByAlign, maxSizeByRem)
            val prefix = 32 - blockBits
            out.add(IPv4CIDR(cur, prefix))
            cur += (1L shl blockBits)
        }
    }

    fun virtualDNSIP(tunAddrCIDR: String): String {
        val parts = tunAddrCIDR.split("/")
        val localIPStr = parts.firstOrNull()?.takeIf { it.isNotBlank() } ?: "10.9.0.42"
        val prefix = parts.getOrNull(1)?.toIntOrNull()?.coerceIn(8, 30) ?: 24
        val localIP = parseIPv4HostOrder(localIPStr) ?: return "10.9.0.254"
        val mask = (0xFFFF_FFFFL shl (32 - prefix)) and 0xFFFF_FFFFL
        val net = localIP and mask
        val bcast = net or (mask.inv() and 0xFFFF_FFFFL)
        val cand = bcast - 1L
        return if (cand != localIP && cand != (net or 1L)) formatIPv4(cand) else formatIPv4(bcast - 2L)
    }

    fun isLocalOrPrivateIPv4(ip: Long): Boolean {
        val a = (ip ushr 24) and 0xFF
        val b = (ip ushr 16) and 0xFF
        if (a == 0L || a == 127L) return true
        if (a == 10L) return true
        if (a == 172L && b in 16L..31L) return true
        if (a == 192L && b == 168L) return true
        if (a == 169L && b == 254L) return true
        if (a == 100L && b in 64L..127L) return true
        if (a == 198L && (b == 18L || b == 19L)) return true
        if (a >= 224L) return true
        return false
    }

    fun parseIPv4HostOrder(s: String): Long? {
        val parts = s.trim().split(".")
        if (parts.size != 4) return null
        var acc = 0L
        for (p in parts) {
            val v = p.toIntOrNull() ?: return null
            if (v !in 0..255) return null
            acc = (acc shl 8) or v.toLong()
        }
        return acc
    }

    fun formatIPv4(ip: Long): String =
        "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"

    private fun todayISO(): String = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
}
