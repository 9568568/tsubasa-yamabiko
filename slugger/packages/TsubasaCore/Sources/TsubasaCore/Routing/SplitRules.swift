// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

public struct IPv4CIDR: Equatable, Hashable, Sendable {
    public let network: UInt32     // host byte order
    public let prefixLen: UInt8
    public let mask: UInt32        // host byte order
    public let end: UInt32         // inclusive end IP in host byte order

    public init(network: UInt32, prefixLen: UInt8) {
        let p = min(UInt8(32), prefixLen)
        let m: UInt32 = p == 0 ? 0 : (~UInt32(0) << UInt32(32 - p))
        let net = network & m
        self.network = net
        self.prefixLen = p
        self.mask = m
        self.end = net | ~m
    }

    public var addressString: String { SplitRules.formatIPv4(network) }
    public var maskString: String { SplitRules.formatIPv4(mask) }
    public var cidrString: String { "\(addressString)/\(prefixLen)" }
}

public enum RoutingAction: String, Codable, CaseIterable, Sendable {
    case direct
    case proxy
    case block

    public var displayTitle: String {
        switch self {
        case .direct: return "直连"
        case .proxy: return "代理"
        case .block: return "拦截"
        }
    }
}

public enum CustomRuleKind: String, Codable, CaseIterable, Sendable {
    case domain
    case suffix
    case keyword
    case cidr
    case port
}

/// Unified 3-field routing rule (`kind,what,action`), aligned with upstream `yamabiko v313.70` `docs/routing.md`.
public struct CustomRule: Equatable, Hashable, Sendable {
    public let kind: CustomRuleKind
    public let what: String
    public let action: RoutingAction
    public let cidr: IPv4CIDR?
    public let portRange: ClosedRange<UInt16>?

    public var canonicalLine: String {
        "\(kind.rawValue),\(what),\(action.rawValue)"
    }

    public static func parse(_ raw: String) -> CustomRule? {
        var line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("//") { return nil }
        if let hashIdx = line.firstIndex(of: "#") {
            line = String(line[..<hashIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty { return nil }
        }
        let parts = line.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        guard parts.count == 3 else { return nil }
        let rawKind = parts[0].lowercased()
        let rawWhat = parts[1].lowercased()
        let rawAction = parts[2].lowercased()
        guard !rawWhat.isEmpty else { return nil }

        let action: RoutingAction
        switch rawAction {
        case "direct": action = .direct
        case "proxy": action = .proxy
        case "block", "reject": action = .block
        default: return nil
        }

        switch rawKind {
        case "domain", "full":
            guard let norm = SplitRules.normalizeDomainRule(rawWhat) else { return nil }
            return CustomRule(kind: .domain, what: norm, action: action, cidr: nil, portRange: nil)
        case "suffix", "domain-suffix":
            guard let norm = SplitRules.normalizeDomainRule(rawWhat) else { return nil }
            return CustomRule(kind: .suffix, what: norm, action: action, cidr: nil, portRange: nil)
        case "keyword", "domain-keyword":
            guard !rawWhat.contains(" "), !rawWhat.contains("/") else { return nil }
            return CustomRule(kind: .keyword, what: rawWhat, action: action, cidr: nil, portRange: nil)
        case "cidr", "ip-cidr", "ip":
            guard let parsed = SplitRules.parseIPv4CIDR(rawWhat) else { return nil }
            return CustomRule(kind: .cidr, what: parsed.cidrString, action: action, cidr: parsed, portRange: nil)
        case "port":
            if let dash = rawWhat.firstIndex(of: "-") {
                let loStr = String(rawWhat[..<dash]).trimmingCharacters(in: .whitespaces)
                let hiStr = String(rawWhat[rawWhat.index(after: dash)...]).trimmingCharacters(in: .whitespaces)
                guard let lo = UInt16(loStr), let hi = UInt16(hiStr), lo > 0, lo <= hi else { return nil }
                return CustomRule(kind: .port, what: "\(lo)-\(hi)", action: action, cidr: nil, portRange: lo...hi)
            } else {
                guard let p = UInt16(rawWhat), p > 0 else { return nil }
                return CustomRule(kind: .port, what: "\(p)", action: action, cidr: nil, portRange: p...p)
            }
        default:
            return nil
        }
    }
}

public struct RuleMatchResult: Equatable, Sendable {
    public let action: RoutingAction?
    public let matchedRule: String

    public init(action: RoutingAction?, matchedRule: String) {
        self.action = action
        self.matchedRule = matchedRule
    }
}

/// Pure Swift rule-mode IPv4 CIDR (gaoyifan/china-operator-ip, MIT)
/// and unified `domain`/`suffix`/`keyword`/`cidr`/`port` rule engine (`direct`/`proxy`/`block`),
/// shared by iOS and macOS.
public final class SplitRules: @unchecked Sendable {
    public static let shared = SplitRules()

    public static let domesticDNSServers: [String] = ["223.5.5.5", "119.29.29.29"]
    public static let ruleUpdateURLs: [URL] = [
        URL(string: "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt")!,
        URL(string: "https://cdn.jsdelivr.net/gh/gaoyifan/china-operator-ip@ip-lists/china.txt")!,
    ]

    /// Canonical overseas/proxy suffix list shared across Swift, Kotlin, and Rust
    /// (generated by `scripts/update-rules.py` into `SplitRuleData.proxyDomainSuffixes`).
    /// Matching domains route directly through the encrypted tunnel with zero plaintext
    /// domestic DNS queries and zero probe latency.
    public static let proxyDomainSuffixes: [String] = SplitRuleData.proxyDomainSuffixes

    private static let reservedBypassRanges: [(start: UInt32, end: UInt32)] = [
        (0x0000_0000, 0x00FF_FFFF), // 0.0.0.0/8 (unspecified / default route)
        (0x0A00_0000, 0x0AFF_FFFF), // 10.0.0.0/8 (RFC 1918)
        (0x6440_0000, 0x647F_FFFF), // 100.64.0.0/10 (RFC 6598 CGNAT)
        (0x7F00_0000, 0x7FFF_FFFF), // 127.0.0.0/8 (loopback)
        (0xA9FE_0000, 0xA9FE_FFFF), // 169.254.0.0/16 (RFC 3927 link-local)
        (0xAC10_0000, 0xAC1F_FFFF), // 172.16.0.0/12 (RFC 1918)
        (0xC0A8_0000, 0xC0A8_FFFF), // 192.168.0.0/16 (RFC 1918)
        (0xC612_0000, 0xC613_FFFF), // 198.18.0.0/15 (RFC 2544 benchmark / fake-ip)
        (0xE000_0000, 0xFFFF_FFFF), // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
    ]

    private struct TableSnapshot {
        let allCIDRs: [IPv4CIDR]
        let starts: [UInt32]
        let ends: [UInt32]
        let version: String
        let packedBase64: String
    }

    private struct CustomRuleSet {
        var rawRules: [String] = []
        var legacyDirect: Set<String> = []
        var legacyProxy: Set<String> = []
        var exactDomains: [String: (RoutingAction, String)] = [:]
        var suffixes: [String: (RoutingAction, String)] = [:]
        var keywords: [(String, RoutingAction, String)] = []
        var cidrs: [(IPv4CIDR, RoutingAction, String)] = [] // sorted narrowest-first (prefixLen desc)
        var ports: [(ClosedRange<UInt16>, RoutingAction, String)] = []
    }

    private let tableLock: OSAllocatedUnfairLock<TableSnapshot>
    private let customRulesLock = OSAllocatedUnfairLock(initialState: CustomRuleSet())
    private let directDomains: Set<String>
    private let proxyDomains: Set<String>

    public var ruleVersion: String { tableLock.withLock { $0.version } }
    public var cidrCount: Int { tableLock.withLock { $0.allCIDRs.count } }
    public var currentPackedBase64: String { tableLock.withLock { $0.packedBase64 } }
    public var allCIDRs: [IPv4CIDR] { tableLock.withLock { $0.allCIDRs } }
    public var directDomainCount: Int { directDomains.count }
    public var proxyDomainCount: Int { proxyDomains.count }
    public var customRuleCount: Int { customRulesLock.withLock { $0.rawRules.count + $0.legacyDirect.count + $0.legacyProxy.count } }
    public var hasIPOrPortBlockRules: Bool {
        customRulesLock.withLock { st in
            st.cidrs.contains(where: { $0.1 == .block }) || st.ports.contains(where: { $0.1 == .block })
        }
    }

    /// Parses an IPv4 CIDR (`a.b.c.d/p`) or plain IPv4 (`a.b.c.d` -> `/32`).
    public static func parseIPv4CIDR(_ raw: String) -> IPv4CIDR? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let slash = trimmed.firstIndex(of: "/") {
            let ipStr = String(trimmed[..<slash])
            let prefStr = String(trimmed[trimmed.index(after: slash)...])
            guard let ip = parseIPv4HostOrder(ipStr), let pref = UInt8(prefStr), pref <= 32 else { return nil }
            return IPv4CIDR(network: ip, prefixLen: pref)
        }
        guard let ip = parseIPv4HostOrder(trimmed) else { return nil }
        return IPv4CIDR(network: ip, prefixLen: 32)
    }

    /// Parses newline-delimited unified rules (`kind,what,action`) and reports any invalid lines.
    public static func parseRulesText(_ raw: String) -> (rules: [String], invalidLines: [String]) {
        var seen = Set<String>()
        var valid: [String] = []
        var invalid: [String] = []
        for rawLine in raw.components(separatedBy: .newlines) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix("//") { continue }
            if let rule = CustomRule.parse(trimmed) {
                let canon = rule.canonicalLine
                if seen.insert(canon).inserted {
                    valid.append(canon)
                }
            } else {
                invalid.append(trimmed)
            }
        }
        return (valid, invalid)
    }

    /// Normalizes a user-entered domain pattern (e.g. `" *.Example.COM. "` -> `"example.com"`).
    public static func normalizeDomainRule(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while s.hasPrefix("*.") { s.removeFirst(2) }
        while s.hasPrefix(".") { s.removeFirst() }
        while s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty, !s.contains(" "), !s.contains("/"), !s.contains(":") else { return nil }
        return s
    }

    /// Parses newline/comma/semicolon-separated domain rules into a deduplicated sorted list.
    public static func parseDomainRuleList(_ raw: String) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for token in raw.components(separatedBy: CharacterSet(charactersIn: "\r\n,; ")) {
            if let norm = normalizeDomainRule(token), seen.insert(norm).inserted {
                out.append(norm)
            }
        }
        return out
    }

    /// Installs user-defined unified rules (`kind,what,action`) alongside legacy direct/proxy domain lists.
    public func setCustomRules(_ lines: [String], legacyDirect: [String] = [], legacyProxy: [String] = []) {
        let normDirect = Set(legacyDirect.compactMap(Self.normalizeDomainRule))
        let normProxy = Set(legacyProxy.compactMap(Self.normalizeDomainRule))
        let set = Self.compileCustomRuleSet(lines, legacyDirect: normDirect, legacyProxy: normProxy)
        customRulesLock.withLock { $0 = set }
    }

    private static func compileCustomRuleSet(
        _ lines: [String],
        legacyDirect: Set<String>,
        legacyProxy: Set<String>
    ) -> CustomRuleSet {
        var set = CustomRuleSet()
        set.legacyDirect = legacyDirect
        set.legacyProxy = legacyProxy

        var seen = Set<String>()
        for line in lines {
            guard let r = CustomRule.parse(line) else { continue }
            let canon = r.canonicalLine
            guard seen.insert(canon).inserted else { continue }
            set.rawRules.append(canon)
            switch r.kind {
            case .domain:
                if set.exactDomains[r.what] == nil {
                    set.exactDomains[r.what] = (r.action, canon)
                }
            case .suffix:
                if set.suffixes[r.what] == nil {
                    set.suffixes[r.what] = (r.action, canon)
                }
            case .keyword:
                set.keywords.append((r.what, r.action, canon))
            case .cidr:
                if let cidr = r.cidr {
                    set.cidrs.append((cidr, r.action, canon))
                }
            case .port:
                if let pr = r.portRange {
                    set.ports.append((pr, r.action, canon))
                }
            }
        }
        // Narrowest CIDR wins first (matching upstream v313.70 `docs/routing.md`).
        set.cidrs.sort { $0.0.prefixLen > $1.0.prefixLen }
        return set
    }

    /// Installs legacy user-defined direct/proxy domain overrides while preserving any unified `customRules`.
    public func setCustomDomains(direct: [String], proxy: [String]) {
        let existingRules = customRulesLock.withLock { $0.rawRules }
        setCustomRules(existingRules, legacyDirect: direct, legacyProxy: proxy)
    }

    private init() {
        let cidrs = Self.decodePackedBase64(SplitRuleData.packedCIDRsBase64)
            .filter { Self.isValidPublicBypassCIDR($0) }
        let snap = TableSnapshot(
            allCIDRs: cidrs,
            starts: cidrs.map(\.network),
            ends: cidrs.map(\.end),
            version: SplitRuleData.ruleVersion,
            packedBase64: SplitRuleData.packedCIDRsBase64
        )
        self.tableLock = OSAllocatedUnfairLock(initialState: snap)
        self.directDomains = Set(SplitRuleData.directDomainSuffixes.map { $0.lowercased() })
        self.proxyDomains = Set(Self.proxyDomainSuffixes.map { $0.lowercased() })
    }

    /// Returns `true` iff `cidr` is a public routable bypass prefix (`8 <= prefixLen <= 32`)
    /// that does not overlap default routes, RFC 1918, loopback, link-local, CGNAT, benchmark, or multicast/reserved space.
    public static func isValidPublicBypassCIDR(_ cidr: IPv4CIDR) -> Bool {
        guard cidr.prefixLen >= 8 && cidr.prefixLen <= 32 else { return false }
        for range in reservedBypassRanges {
            if cidr.network <= range.end && range.start <= cidr.end {
                return false
            }
        }
        return true
    }

    /// Hot-reloads the IPv4 CIDR table from a verified packed Base64 blob (used on startup cache load & live updates).
    @discardableResult
    public func applyPackedBase64(_ b64: String, version: String) -> Int? {
        let cidrs = Self.decodePackedBase64(b64)
        guard cidrs.count >= 2000 && cidrs.count <= 25000 else { return nil }
        guard cidrs.allSatisfy(Self.isValidPublicBypassCIDR) else { return nil }
        let sorted = cidrs.sorted { $0.network < $1.network }
        let snap = TableSnapshot(
            allCIDRs: sorted,
            starts: sorted.map(\.network),
            ends: sorted.map(\.end),
            version: version.isEmpty ? Self.todayISO() : version,
            packedBase64: b64
        )
        tableLock.withLock { $0 = snap }
        return sorted.count
    }

    /// Parses raw CIDR text (`a.b.c.d/p` per line, ignoring comments and IPv6), rejecting
    /// prefixes < 8, default routes, and RFC 1918/loopback/link-local/CGNAT/reserved ranges,
    /// then packs valid public CIDRs into compact Base64.
    public static func parseAndPackCIDRText(_ text: String) -> (packedBase64: String, count: Int)? {
        var cidrs: [IPv4CIDR] = []
        cidrs.reserveCapacity(4500)
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.contains(":") { continue }
            guard let slash = line.firstIndex(of: "/") else { continue }
            let ipStr = String(line[..<slash])
            let prefStr = String(line[line.index(after: slash)...])
            guard let ip = parseIPv4HostOrder(ipStr), let pref = UInt8(prefStr), pref >= 8 && pref <= 32 else { continue }
            let cidr = IPv4CIDR(network: ip, prefixLen: pref)
            guard isValidPublicBypassCIDR(cidr) else { continue }
            cidrs.append(cidr)
        }
        guard cidrs.count >= 2000 && cidrs.count <= 25000 else { return nil }
        cidrs.sort { $0.network < $1.network }
        var bytes = Data(capacity: cidrs.count * 5)
        for c in cidrs {
            bytes.append(UInt8((c.network >> 24) & 0xFF))
            bytes.append(UInt8((c.network >> 16) & 0xFF))
            bytes.append(UInt8((c.network >> 8) & 0xFF))
            bytes.append(UInt8(c.network & 0xFF))
            bytes.append(c.prefixLen)
        }
        return (bytes.base64EncodedString(), cidrs.count)
    }

    /// Fetches the latest rule text from GitHub Raw / jsDelivr CDN, validates & hot-reloads into `SplitRules.shared`.
    public func refreshFromRemote(using session: URLSession? = nil) async throws -> (version: String, count: Int, packedBase64: String) {
        let sess: URLSession
        if let session {
            sess = session
        } else {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.timeoutIntervalForRequest = 12
            cfg.timeoutIntervalForResource = 18
            sess = URLSession(configuration: cfg)
        }
        var lastError: Error?
        for url in Self.ruleUpdateURLs {
            do {
                var req = URLRequest(url: url)
                req.setValue("Yamabiko/3.1", forHTTPHeaderField: "User-Agent")
                let (data, resp) = try await sess.data(for: req)
                guard let http = resp as? HTTPURLResponse, http.statusCode == 200,
                      let text = String(data: data, encoding: .utf8),
                      let packed = Self.parseAndPackCIDRText(text) else {
                    continue
                }
                let ver = Self.todayISO()
                guard let applied = applyPackedBase64(packed.packedBase64, version: ver) else { continue }
                return (ver, applied, packed.packedBase64)
            } catch {
                lastError = error
            }
        }
        throw lastError ?? NSError(domain: "SplitRules", code: 1, userInfo: [NSLocalizedDescriptionKey: "规则拉取失败，请检查网络"])
    }

    /// v313.90 (`yamabiko/internal/names/kept.go:Kept`): reports whether `rawHost` belongs to a
    /// private/local-network TLD that cannot exist on the public Internet (RFC 6762 Appendix G, RFC 8375).
    /// Note: `.internal` is intentionally handled separately by the Mesh resolver first so Mesh `*.internal`
    /// hosts resolve to Mesh IPs before falling back to local DNS.
    public static func isLocalNetworkDomain(_ rawHost: String) -> Bool {
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while host.hasSuffix(".") { host.removeLast() }
        guard !host.isEmpty else { return false }
        let last: Substring
        let rest: Substring
        if let dot = host.lastIndex(of: ".") {
            rest = host[..<dot]
            last = host[host.index(after: dot)...]
        } else {
            rest = ""
            last = host[...]
        }
        switch last {
        case "lan", "home", "corp", "local", "intranet", "private", "localdomain":
            return true
        case "arpa":
            return rest == "home" || rest.hasSuffix(".home")
        default:
            return false
        }
    }

    /// Evaluates a hostname against unified rules + built-in suffix sets using upstream v313.70 specificity:
    /// `domain` (exact) > longest `suffix` (custom) > legacy custom overrides > `keyword` > built-in proxy/direct.
    public func evaluateDomain(_ rawHost: String) -> RuleMatchResult {
        evaluateDomain(rawHost, using: customRulesLock.withLock { $0 })
    }

    private func evaluateDomain(_ rawHost: String, using custom: CustomRuleSet) -> RuleMatchResult {
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while host.hasSuffix(".") { host.removeLast() }
        guard !host.isEmpty else { return RuleMatchResult(action: nil, matchedRule: "无效域名") }

        // 1. Exact domain rule
        if let hit = custom.exactDomains[host] {
            return RuleMatchResult(action: hit.0, matchedRule: hit.1)
        }

        // 2. Longest suffix rule in unified customRules (walking full host -> shortest parent)
        if !custom.suffixes.isEmpty {
            if let hit = custom.suffixes[host] {
                return RuleMatchResult(action: hit.0, matchedRule: hit.1)
            }
            var idx = host.startIndex
            while let dot = host[idx...].firstIndex(of: ".") {
                let next = host.index(after: dot)
                if next >= host.endIndex { break }
                if let hit = custom.suffixes[String(host[next...])] {
                    return RuleMatchResult(action: hit.0, matchedRule: hit.1)
                }
                idx = next
            }
        }

        // 3. Legacy custom domain overrides (proxy > direct)
        if !custom.legacyProxy.isEmpty, let matched = Self.matchedDomainSuffix(host, in: custom.legacyProxy) {
            return RuleMatchResult(action: .proxy, matchedRule: "suffix,\(matched),proxy")
        }
        if !custom.legacyDirect.isEmpty, let matched = Self.matchedDomainSuffix(host, in: custom.legacyDirect) {
            return RuleMatchResult(action: .direct, matchedRule: "suffix,\(matched),direct")
        }

        // 4. First matching keyword rule in written order
        for (kw, act, canon) in custom.keywords {
            if host.contains(kw) {
                return RuleMatchResult(action: act, matchedRule: canon)
            }
        }

        // 5. Built-in curated proxy / direct suffix lists
        if let matched = Self.matchedDomainSuffix(host, in: proxyDomains) {
            return RuleMatchResult(action: .proxy, matchedRule: "内置代理后缀 (\(matched))")
        }
        if let matched = Self.matchedDomainSuffix(host, in: directDomains) {
            return RuleMatchResult(action: .direct, matchedRule: "内置直连后缀 (\(matched))")
        }

        return RuleMatchResult(action: nil, matchedRule: "默认智能分流")
    }

    /// Evaluates an IPv4 address + optional port against custom CIDR (narrowest first), custom port, and built-in CN CIDRs.
    public func evaluateIPv4(_ hostIP: UInt32, port: UInt16 = 0) -> RuleMatchResult {
        evaluateIPv4(hostIP, port: port, using: customRulesLock.withLock { $0 })
    }

    private func evaluateIPv4(_ hostIP: UInt32, port: UInt16, using custom: CustomRuleSet) -> RuleMatchResult {
        for (cidr, act, canon) in custom.cidrs {
            if hostIP >= cidr.network && hostIP <= cidr.end {
                return RuleMatchResult(action: act, matchedRule: canon)
            }
        }
        if port > 0 {
            for (pr, act, canon) in custom.ports {
                if pr.contains(port) {
                    return RuleMatchResult(action: act, matchedRule: canon)
                }
            }
        }
        if Self.isLocalOrPrivateIPv4(hostIP) {
            return RuleMatchResult(action: .direct, matchedRule: "本地/私有网段")
        }
        if isBuiltInCNIPv4(hostIP) {
            return RuleMatchResult(action: .direct, matchedRule: "内置中国 IP 段")
        }
        return RuleMatchResult(action: .proxy, matchedRule: "默认走代理")
    }

    /// Evaluates a host (domain or IPv4 literal) + optional port; returns `.block`, `.direct`, `.proxy`, or `nil` (smart).
    public func evaluateHost(_ rawHost: String, port: UInt16 = 0) -> RoutingAction? {
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[] \t\r\n")).lowercased()
        if let ip = Self.parseIPv4HostOrder(host) {
            return evaluateIPv4(ip, port: port).action
        }
        let dom = evaluateDomain(host)
        if let act = dom.action {
            return act
        }
        if port > 0 {
            let customPorts = customRulesLock.withLock { $0.ports }
            for (pr, act, _) in customPorts where pr.contains(port) {
                return act
            }
        }
        return nil
    }

    /// Interactive rule tester (`Settings -> Rules`): accepts URL, `host:port`, `ipv4:port`, domain, or IPv4.
    /// Pass `draftRules` to preview unsaved editor lines live before saving.
    public func testTarget(_ rawInput: String, draftRules: [String]? = nil) -> RuleMatchResult {
        var s = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return RuleMatchResult(action: nil, matchedRule: "请输入域名或 IP") }
        if s.contains("://"), let url = URL(string: s), let h = url.host {
            let p = UInt16(url.port ?? (url.scheme?.lowercased() == "http" ? 80 : 443))
            s = "\(h):\(p)"
        }
        var host = s
        var port: UInt16 = 0
        if let colon = s.lastIndex(of: ":"), !s.contains("]"),
           let p = UInt16(s[s.index(after: colon)...]) {
            host = String(s[..<colon])
            port = p
        }
        let custom: CustomRuleSet
        if let draftRules {
            custom = Self.compileCustomRuleSet(draftRules, legacyDirect: [], legacyProxy: [])
        } else {
            custom = customRulesLock.withLock { $0 }
        }
        if let ip = Self.parseIPv4HostOrder(host) {
            return evaluateIPv4(ip, port: port, using: custom)
        }
        let dom = evaluateDomain(host, using: custom)
        if dom.action != nil { return dom }
        if port > 0 {
            for (pr, act, canon) in custom.ports where pr.contains(port) {
                return RuleMatchResult(action: act, matchedRule: canon)
            }
        }
        return dom
    }

    public func isBlockedDomain(_ rawHost: String) -> Bool {
        evaluateDomain(rawHost).action == .block
    }

    public func isBlockedIPv4(_ hostIP: UInt32, port: UInt16 = 0) -> Bool {
        let custom = customRulesLock.withLock { $0 }
        if custom.cidrs.isEmpty && custom.ports.isEmpty { return false }
        for (cidr, act, _) in custom.cidrs {
            if hostIP >= cidr.network && hostIP <= cidr.end {
                return act == .block
            }
        }
        if port > 0 {
            for (pr, act, _) in custom.ports {
                if pr.contains(port) {
                    return act == .block
                }
            }
        }
        return false
    }

    private func isBuiltInCNIPv4(_ hostIP: UInt32) -> Bool {
        if Self.isLocalOrPrivateIPv4(hostIP) { return false }
        return tableLock.withLock { st in
            let n = st.starts.count
            if n == 0 { return false }
            var lo = 0
            var hi = n - 1
            while lo <= hi {
                let mid = (lo + hi) >> 1
                if hostIP < st.starts[mid] {
                    if mid == 0 { return false }
                    hi = mid - 1
                } else if hostIP > st.ends[mid] {
                    lo = mid + 1
                } else {
                    return true
                }
            }
            return false
        }
    }

    /// O(log n) binary search against all merged IPv4 CIDRs (~50 ns), honoring custom `cidr` overrides.
    /// Explicitly rejects loopback/private/unspecified/multicast so Smart-DNS never accepts poisoned answers.
    public func isDirectPublicIPv4(_ hostIP: UInt32) -> Bool {
        if Self.isLocalOrPrivateIPv4(hostIP) { return false }
        let customCIDRs = customRulesLock.withLock { $0.cidrs }
        for (cidr, act, _) in customCIDRs {
            if hostIP >= cidr.network && hostIP <= cidr.end {
                return act == .direct
            }
        }
        return isBuiltInCNIPv4(hostIP)
    }

    public func isDirectPublicIPv4(networkOrder addr: in_addr) -> Bool {
        isDirectPublicIPv4(UInt32(bigEndian: addr.s_addr))
    }

    /// Matches exact domain or any parent suffix, honoring unified custom rules (`block` returns `false`).
    public func isDirectDomain(_ rawHost: String) -> Bool {
        evaluateDomain(rawHost).action == .direct
    }

    /// Matches exact domain or any parent suffix in proxy rules, honoring unified custom rules (`block` returns `false`).
    public func matchesProxyDomain(_ rawHost: String) -> Bool {
        evaluateDomain(rawHost).action == .proxy
    }

    private static func matchedDomainSuffix(_ host: String, in set: Set<String>) -> String? {
        if set.contains(host) { return host }
        var idx = host.startIndex
        while let dot = host[idx...].firstIndex(of: ".") {
            let next = host.index(after: dot)
            if next >= host.endIndex { break }
            let suffix = String(host[next...])
            if set.contains(suffix) { return suffix }
            idx = next
        }
        return nil
    }

    /// Subtracts `exclude` from `base` via binary prefix splitting (returns 0..32 non-overlapping CIDRs).
    public static func subtractCIDR(_ base: IPv4CIDR, excluding exclude: IPv4CIDR) -> [IPv4CIDR] {
        if base.end < exclude.network || exclude.end < base.network { return [base] }
        if exclude.network <= base.network && exclude.end >= base.end { return [] }
        guard base.prefixLen < 32 else { return [] }
        let nextPrefix = base.prefixLen + 1
        let halfSize: UInt32 = 1 << UInt32(32 - nextPrefix)
        let left = IPv4CIDR(network: base.network, prefixLen: nextPrefix)
        let right = IPv4CIDR(network: base.network &+ halfSize, prefixLen: nextPrefix)
        return subtractCIDR(left, excluding: exclude) + subtractCIDR(right, excluding: exclude)
    }

    /// Returns zero-false-positive subset of bypass CIDRs with `prefixLen <= maxPrefixLen`,
    /// stepping `prefixLen` down automatically if `maxRoutes` is set and exceeded, applying custom
    /// `cidr` direct/proxy/block overrides broad-to-narrow, and always guaranteeing domestic DNS resolvers are bypassed.
    public func bypassCIDRs(maxPrefixLen: UInt8 = 32, maxRoutes: Int? = nil) -> [IPv4CIDR] {
        let base = tableLock.withLock { $0.allCIDRs }
        let customBroadToNarrow = Array(customRulesLock.withLock { $0.cidrs }.reversed())
        let dnsIPs = Self.domesticDNSServers.compactMap(Self.parseIPv4HostOrder)

        func buildWithPrefix(_ effPrefix: UInt8) -> [IPv4CIDR] {
            var out: [IPv4CIDR]
            if effPrefix == 0 {
                out = []
            } else if effPrefix >= 32 {
                out = base
            } else {
                out = base.filter { $0.prefixLen <= effPrefix }
            }
            if !customBroadToNarrow.isEmpty {
                for (cidr, act, _) in customBroadToNarrow {
                    if act != .direct {
                        out = out.flatMap { Self.subtractCIDR($0, excluding: cidr) }
                    } else if Self.isValidPublicBypassCIDR(cidr) {
                        let covered = out.contains { cidr.network >= $0.network && cidr.end <= $0.end }
                        if !covered {
                            out.append(cidr)
                        }
                    }
                }
            }
            for ip in dnsIPs {
                let alreadyCovered = out.contains { ip >= $0.network && ip <= $0.end }
                if !alreadyCovered {
                    out.append(IPv4CIDR(network: ip, prefixLen: 32))
                }
            }
            return out
        }

        var effectivePrefix = maxPrefixLen
        var out = buildWithPrefix(effectivePrefix)
        if let limit = maxRoutes, limit > 0 {
            while out.count > limit && effectivePrefix > 8 {
                effectivePrefix = effectivePrefix >= 24 ? 23 : (effectivePrefix - 1)
                out = buildWithPrefix(effectivePrefix)
            }
            if out.count > limit && effectivePrefix > 0 {
                out = buildWithPrefix(0)
            }
            if out.count > limit {
                let dnsCidrs = dnsIPs.map { IPv4CIDR(network: $0, prefixLen: 32) }
                let keepCount = max(0, limit - dnsCidrs.count)
                var trimmed: [IPv4CIDR] = []
                trimmed.reserveCapacity(limit)
                for c in out {
                    if trimmed.count >= keepCount { break }
                    if !dnsCidrs.contains(c) {
                        trimmed.append(c)
                    }
                }
                for d in dnsCidrs where !trimmed.contains(d) {
                    trimmed.append(d)
                }
                out = trimmed
            }
        }
        return out
    }

    /// Computes a collision-free virtual DNS IP inside the TUN subnet (e.g. `10.9.0.254`).
    public static func virtualDNSIP(for tunAddrCIDR: String) -> String {
        let parts = tunAddrCIDR.split(separator: "/")
        let localIPStr = parts.first.map(String.init) ?? "10.9.0.42"
        let prefix = parts.count == 2 ? max(8, min(30, Int(parts[1]) ?? 24)) : 24
        guard let localIP = parseIPv4HostOrder(localIPStr) else { return "10.9.0.254" }
        let mask: UInt32 = ~UInt32(0) << UInt32(32 - prefix)
        let net = localIP & mask
        let bcast = net | ~mask
        let candidate = bcast - 1
        if candidate != localIP && candidate != (net | 1) {
            return formatIPv4(candidate)
        }
        return formatIPv4(bcast - 2)
    }

    public static func isLocalOrPrivateIPv4(_ ip: UInt32) -> Bool {
        let a = (ip >> 24) & 0xFF
        let b = (ip >> 16) & 0xFF
        if a == 0 || a == 127 { return true }
        if a == 10 { return true }
        if a == 172 && (b >= 16 && b <= 31) { return true }
        if a == 192 && b == 168 { return true }
        if a == 169 && b == 254 { return true }
        if a == 100 && (b >= 64 && b <= 127) { return true }
        if a == 198 && (b == 18 || b == 19) { return true }
        if a >= 224 { return true }
        return false
    }

    public static func parseIPv4HostOrder(_ s: String) -> UInt32? {
        var addr = in_addr()
        guard s.withCString({ inet_pton(AF_INET, $0, &addr) == 1 }) else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    public static func formatIPv4(_ ip: UInt32) -> String {
        "\((ip >> 24) & 0xFF).\((ip >> 16) & 0xFF).\((ip >> 8) & 0xFF).\(ip & 0xFF)"
    }

    private static func decodePackedBase64(_ b64: String) -> [IPv4CIDR] {
        guard let raw = Data(base64Encoded: b64) else { return [] }
        let count = raw.count / 5
        var decoded: [IPv4CIDR] = []
        decoded.reserveCapacity(count)
        raw.withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            for i in 0..<count {
                let off = i * 5
                let ip = (UInt32(base[off]) << 24)
                    | (UInt32(base[off + 1]) << 16)
                    | (UInt32(base[off + 2]) << 8)
                    | UInt32(base[off + 3])
                decoded.append(IPv4CIDR(network: ip, prefixLen: base[off + 4]))
            }
        }
        return decoded
    }

    private static func todayISO() -> String {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd"
        return df.string(from: Date())
    }
}
