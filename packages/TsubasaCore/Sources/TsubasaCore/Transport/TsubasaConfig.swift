// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

/// Configuration serialized from the Main App into `PacketTunnelProvider`.
/// `pskHex` is pre-derived via Argon2id in the Main App so the 50 MiB iOS
/// Network Extension NEVER allocates 64 MiB for key derivation.
public struct TunnelConfig: Codable, Equatable, Sendable {
    public var name: String
    public var server: String
    public var also: [String]           // optional extra server addresses (`also=` multi-addr)
    public var pskHex: String
    public var tunAddr: String
    public var tunMTU: Int
    public var transport: String        // "auto" | "udp" | "tcp" | "faketcp" | "faketcp-auto"
    public var tcpSNI: String
    public var tcpInsecure: Bool
    public var portHop: String
    public var portHopInterval: String
    public var paths: Int
    public var obfsEnabled: Bool
    public var obfsPrefix: String       // "" (wire-adaptive: plain on UDP, tls on Fake-TCP) | "quic" | "dtls" | "tls" | "none"
    public var look: String             // "" | "quic" | "tls"
    public var lookName: String         // cover domain for -look (e.g. "www.fastly.com")
    public var hello: String            // "" | "browser" (v313.05 CapTwoKeys independent X25519 ClientHello)
    public var pqEnabled: Bool          // post-quantum ML-KEM-768 (CapPQ), default true
    public var fakeTCPPort: Int         // optional separate Fake-TCP server port (0 = reuse server port)
    public var fecEnabled: Bool
    public var fecGen: Int
    public var fecMin: Int
    public var fecMax: Int
    public var fecTarget: Double
    public var fecHARQ: Bool
    public var reorder: Bool
    public var keepalive: String
    public var dns: [String]
    public var maxWire: Int
    public var routingPolicy: String    // "rule" | "global"
    public var strictPrivacyDNS: Bool
    public var allowHTTP3: Bool         // false = refuse UDP:443 QUIC Initials via RFC 9000 VN (noHTTP3)
    public var customDirectDomains: [String]
    public var customProxyDomains: [String]
    public var customRules: [String]

    public var isRuleMode: Bool {
        routingPolicy.lowercased() != "global"
    }

    enum CodingKeys: String, CodingKey {
        case name
        case server
        case also
        case pskHex = "psk_hex"
        case tunAddr = "tun_addr"
        case tunMTU = "tun_mtu"
        case transport
        case tcpSNI = "tcp_sni"
        case tcpInsecure = "tcp_insecure"
        case portHop = "port_hop"
        case portHopInterval = "port_hop_interval"
        case paths
        case obfsEnabled = "obfs_enabled"
        case obfsPrefix = "obfs_prefix"
        case look
        case lookName = "look_name"
        case hello
        case pqEnabled = "pq_enabled"
        case fakeTCPPort = "faketcp_port"
        case fecEnabled = "fec_enabled"
        case fecGen = "fec_gen"
        case fecMin = "fec_min"
        case fecMax = "fec_max"
        case fecTarget = "fec_target"
        case fecHARQ = "fec_harq"
        case reorder
        case keepalive
        case dns
        case maxWire = "max_wire"
        case routingPolicy = "routing_policy"
        case strictPrivacyDNS = "strict_privacy_dns"
        case allowHTTP3 = "allow_http3"
        case customDirectDomains = "custom_direct_domains"
        case customProxyDomains = "custom_proxy_domains"
        case customRules = "custom_rules"
    }

    public init(
        name: String = "",
        server: String,
        also: [String] = [],
        pskHex: String,
        tunAddr: String = "10.9.0.42/24",
        tunMTU: Int = 1280,
        transport: String = "auto",
        tcpSNI: String = "",
        tcpInsecure: Bool = false,
        portHop: String = "15000-15999",
        portHopInterval: String = "120s",
        paths: Int = 4,
        obfsEnabled: Bool = true,
        obfsPrefix: String = "",
        look: String = "",
        lookName: String = "",
        hello: String = "",
        pqEnabled: Bool = true,
        fakeTCPPort: Int = 0,
        fecEnabled: Bool = true,
        fecGen: Int = 16,
        fecMin: Int = 0,
        fecMax: Int = 4,
        fecTarget: Double = 0.001,
        fecHARQ: Bool = true,
        reorder: Bool = true,
        keepalive: String = "15s",
        dns: [String] = ["1.1.1.1", "8.8.8.8"],
        maxWire: Int = 1360,
        routingPolicy: String = "rule",
        strictPrivacyDNS: Bool = false,
        allowHTTP3: Bool = false,
        customDirectDomains: [String] = [],
        customProxyDomains: [String] = [],
        customRules: [String] = []
    ) {
        self.name = name
        self.server = server
        self.also = also
        self.pskHex = pskHex
        self.tunAddr = tunAddr
        self.tunMTU = tunMTU
        self.transport = transport
        self.tcpSNI = tcpSNI
        self.tcpInsecure = tcpInsecure
        self.portHop = portHop
        self.portHopInterval = portHopInterval
        self.paths = paths
        self.obfsEnabled = obfsEnabled
        self.obfsPrefix = obfsPrefix
        self.look = look
        self.lookName = lookName
        self.hello = hello
        self.pqEnabled = pqEnabled
        self.fakeTCPPort = fakeTCPPort
        self.fecEnabled = fecEnabled
        self.fecGen = fecGen
        self.fecMin = fecMin
        self.fecMax = fecMax
        self.fecTarget = fecTarget
        self.fecHARQ = fecHARQ
        self.reorder = reorder
        self.keepalive = keepalive
        self.dns = dns
        self.maxWire = maxWire
        self.routingPolicy = routingPolicy
        self.strictPrivacyDNS = strictPrivacyDNS
        self.allowHTTP3 = allowHTTP3
        self.customDirectDomains = customDirectDomains
        self.customProxyDomains = customProxyDomains
        self.customRules = customRules
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        server = try c.decode(String.self, forKey: .server)
        also = try c.decodeIfPresent([String].self, forKey: .also) ?? []
        pskHex = try c.decode(String.self, forKey: .pskHex)
        tunAddr = try c.decodeIfPresent(String.self, forKey: .tunAddr) ?? "10.9.0.42/24"
        tunMTU = try c.decodeIfPresent(Int.self, forKey: .tunMTU) ?? 1280
        transport = try c.decodeIfPresent(String.self, forKey: .transport) ?? "auto"
        tcpSNI = try c.decodeIfPresent(String.self, forKey: .tcpSNI) ?? ""
        tcpInsecure = try c.decodeIfPresent(Bool.self, forKey: .tcpInsecure) ?? false
        portHop = try c.decodeIfPresent(String.self, forKey: .portHop) ?? ""
        portHopInterval = try c.decodeIfPresent(String.self, forKey: .portHopInterval) ?? "120s"
        paths = try c.decodeIfPresent(Int.self, forKey: .paths) ?? 4
        obfsEnabled = try c.decodeIfPresent(Bool.self, forKey: .obfsEnabled) ?? true
        obfsPrefix = try c.decodeIfPresent(String.self, forKey: .obfsPrefix) ?? ""
        look = try c.decodeIfPresent(String.self, forKey: .look) ?? ""
        lookName = try c.decodeIfPresent(String.self, forKey: .lookName) ?? ""
        hello = try c.decodeIfPresent(String.self, forKey: .hello) ?? ""
        pqEnabled = try c.decodeIfPresent(Bool.self, forKey: .pqEnabled) ?? true
        fakeTCPPort = try c.decodeIfPresent(Int.self, forKey: .fakeTCPPort) ?? 0
        fecEnabled = try c.decodeIfPresent(Bool.self, forKey: .fecEnabled) ?? true
        fecGen = try c.decodeIfPresent(Int.self, forKey: .fecGen) ?? 16
        fecMin = try c.decodeIfPresent(Int.self, forKey: .fecMin) ?? 0
        fecMax = try c.decodeIfPresent(Int.self, forKey: .fecMax) ?? 4
        fecTarget = try c.decodeIfPresent(Double.self, forKey: .fecTarget) ?? 0.001
        fecHARQ = try c.decodeIfPresent(Bool.self, forKey: .fecHARQ) ?? true
        reorder = try c.decodeIfPresent(Bool.self, forKey: .reorder) ?? true
        keepalive = try c.decodeIfPresent(String.self, forKey: .keepalive) ?? "15s"
        dns = try c.decodeIfPresent([String].self, forKey: .dns) ?? ["1.1.1.1", "8.8.8.8"]
        maxWire = try c.decodeIfPresent(Int.self, forKey: .maxWire) ?? 1360
        routingPolicy = try c.decodeIfPresent(String.self, forKey: .routingPolicy) ?? "rule"
        strictPrivacyDNS = try c.decodeIfPresent(Bool.self, forKey: .strictPrivacyDNS) ?? false
        allowHTTP3 = try c.decodeIfPresent(Bool.self, forKey: .allowHTTP3) ?? false
        customDirectDomains = try c.decodeIfPresent([String].self, forKey: .customDirectDomains) ?? []
        customProxyDomains = try c.decodeIfPresent([String].self, forKey: .customProxyDomains) ?? []
        customRules = try c.decodeIfPresent([String].self, forKey: .customRules) ?? []
    }
}

extension TunnelConfig: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { debugDescription }

    public var debugDescription: String {
        let pskState = pskHex.isEmpty ? "<empty>" : "<redacted>"
        return "TunnelConfig(name: \(name), server: \(server), also: \(also), pskHex: \(pskState), tunAddr: \(tunAddr), tunMTU: \(tunMTU), transport: \(transport), tcpSNI: \(tcpSNI), tcpInsecure: \(tcpInsecure), portHop: \(portHop), paths: \(paths), obfs: \(obfsEnabled ? (obfsPrefix.isEmpty ? "auto" : obfsPrefix) : "off"), look: \(look.isEmpty ? "off" : "\(look)(\(lookName))"), hello: \(hello.isEmpty ? "auto" : hello), pq: \(pqEnabled), fakeTCPPort: \(fakeTCPPort), fec: \(fecEnabled)(min=\(fecMin)), routingPolicy: \(routingPolicy), strictPrivacyDNS: \(strictPrivacyDNS), allowHTTP3: \(allowHTTP3))"
    }
}

public struct ServerEndpoint: Equatable, Sendable {
    public let host: String
    public let port: UInt16

    public static func parse(_ raw: String) -> ServerEndpoint? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        if s.hasPrefix("[") {
            guard let closeIdx = s.firstIndex(of: "]") else { return nil }
            let host = String(s[s.index(after: s.startIndex)..<closeIdx])
            let rest = s[s.index(after: closeIdx)...]
            guard !host.isEmpty, rest.hasPrefix(":"), let port = UInt16(rest.dropFirst()), port > 0 else { return nil }
            return ServerEndpoint(host: host, port: port)
        }
        guard let colon = s.lastIndex(of: ":") else { return nil }
        let host = String(s[..<colon])
        let portStr = String(s[s.index(after: colon)...])
        // Reject unbracketed IPv6 literals (multiple colons) so "2001:db8::2" isn't split into ("2001:db8:", 2).
        guard !host.isEmpty, !host.contains(":"), let port = UInt16(portStr), port > 0 else { return nil }
        return ServerEndpoint(host: host, port: port)
    }

    /// Parses either `host:port`, `[ipv6]:port`, or a portless `host` / `ipv6` / `[ipv6]`
    /// entry (matching upstream `also=` syntax) using `defaultPort` when no port is given.
    public static func parseWithDefaultPort(_ raw: String, defaultPort: UInt16) -> ServerEndpoint? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        if let ep = parse(s) {
            return ep
        }
        guard defaultPort > 0 else { return nil }
        if s.hasPrefix("[") {
            guard s.hasSuffix("]") else { return nil }
            let host = String(s.dropFirst().dropLast()).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !host.isEmpty, !host.contains("["), !host.contains("]") else { return nil }
            return ServerEndpoint(host: host, port: defaultPort)
        }
        if s.contains("[") || s.contains("]") {
            return nil
        }
        // Single colon without a valid port (e.g. "1.2.3.4:99999" or "host:0") is malformed;
        // bare IPv6 literals always contain >= 2 colons.
        let colonCount = s.reduce(0) { $0 + ($1 == ":" ? 1 : 0) }
        if colonCount == 1 {
            return nil
        }
        return ServerEndpoint(host: s, port: defaultPort)
    }
}

public enum ConfigParsers {
    public static func decodeHex(_ hex: String) -> Data? {
        let s = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.count % 2 == 0 else { return nil }
        var out = Data(capacity: s.count / 2)
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            guard let byte = UInt8(s[idx..<next], radix: 16) else { return nil }
            out.append(byte)
            idx = next
        }
        return out
    }

    public static func parsePortRange(_ raw: String) throws -> (lo: UInt16, hi: UInt16)? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return nil }
        let parts = s.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let lo = UInt16(parts[0].trimmingCharacters(in: .whitespaces)),
              let hi = UInt16(parts[1].trimmingCharacters(in: .whitespaces)),
              lo > 0, hi >= lo else {
            throw TsubasaEngineError.invalidConfig("端口跳跃范围格式应为 起始端口-结束端口（如 15000-15999）")
        }
        return (lo, hi)
    }

    public static func parseDurationSeconds(_ raw: String, defaultSeconds: Double) -> Double {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.isEmpty { return defaultSeconds }
        if s.hasSuffix("ms"), let v = Double(s.dropLast(2)) { return v / 1000.0 }
        if s.hasSuffix("s"), let v = Double(s.dropLast()) { return v }
        if s.hasSuffix("m"), let v = Double(s.dropLast()) { return v * 60.0 }
        if let v = Double(s) { return v }
        return defaultSeconds
    }
}

// MARK: - v313.05 `tsubasa://` Link URI Parser & `CapTwoKeys` (`hello=browser`) Cache

/// Parsed fields of a `tsubasa://` share URI (`v313.05` `subscribe/subscribe.go`).
/// - Treats `?obfs=tls` as "obfs enabled, wire-adaptive prefix" (`obfsEnabled = true, obfsPrefix = ""`)
///   so UDP sends `ModePlain` (random stream, no fingerprintable `17 03 03` prefix) while Fake-TCP sends `ModeTLS`.
/// - Supports `?hello=browser` (`CapTwoKeys` independent X25519 share).
/// - Error descriptions NEVER quote the raw URI or password (PR #56 secret redaction).
public struct ParsedTsubasaURI: Equatable, Sendable {
    public var name: String
    public var server: String
    public var also: [String]
    public var password: String
    public var tunAddr: String
    public var transport: String
    public var look: String
    public var lookName: String
    public var hello: String
    public var obfsEnabled: Bool
    public var obfsPrefix: String
    public var portHop: String
    public var fakeTCPPort: Int
    public var pqEnabled: Bool
    public var paths: Int

    public init(
        name: String = "",
        server: String,
        also: [String] = [],
        password: String = "",
        tunAddr: String = "",
        transport: String = "auto",
        look: String = "",
        lookName: String = "",
        hello: String = "",
        obfsEnabled: Bool = true,
        obfsPrefix: String = "",
        portHop: String = "",
        fakeTCPPort: Int = 0,
        pqEnabled: Bool = true,
        paths: Int = 4
    ) {
        self.name = name
        self.server = server
        self.also = also
        self.password = password
        self.tunAddr = tunAddr
        self.transport = transport
        self.look = look
        self.lookName = lookName
        self.hello = hello
        self.obfsEnabled = obfsEnabled
        self.obfsPrefix = obfsPrefix
        self.portHop = portHop
        self.fakeTCPPort = fakeTCPPort
        self.pqEnabled = pqEnabled
        self.paths = paths
    }

    public static func parse(_ raw: String) throws -> ParsedTsubasaURI {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        var peerLabel = ""
        if !s.lowercased().hasPrefix("tsubasa://"),
           let range = s.range(of: "tsubasa://", options: .caseInsensitive) {
            peerLabel = String(s[..<range.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
            s = String(s[range.lowerBound...])
        }
        guard s.lowercased().hasPrefix("tsubasa://"),
              let comps = URLComponents(string: s),
              let rawHost = comps.host, !rawHost.isEmpty,
              let port = comps.port, port > 0 && port <= 65535 else {
            throw TsubasaEngineError.invalidConfig("invalid tsubasa:// link")
        }
        let bareHost: String
        if rawHost.hasPrefix("[") && rawHost.hasSuffix("]") {
            bareHost = String(rawHost.dropFirst().dropLast())
        } else {
            bareHost = rawHost
        }
        guard !bareHost.isEmpty else {
            throw TsubasaEngineError.invalidConfig("invalid tsubasa:// link host")
        }
        let server = bareHost.contains(":") ? "[\(bareHost)]:\(port)" : "\(bareHost):\(port)"
        var password = ""
        if let user = comps.user {
            password = comps.password.map { "\(user):\($0)" } ?? user
        }
        let fragName = (comps.fragment?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 }
        var out = ParsedTsubasaURI(
            name: fragName ?? (peerLabel.isEmpty ? bareHost : peerLabel),
            server: server,
            password: password,
            obfsEnabled: false,
            obfsPrefix: ""
        )
        var sawLook = false
        var sawTransport = false
        for item in comps.queryItems ?? [] {
            let k = item.name.lowercased()
            let v = (item.value ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            switch k {
            case "look":
                let lv = v.lowercased()
                if lv == "quic" || lv == "tls" {
                    out.look = lv
                    out.obfsEnabled = false
                    out.obfsPrefix = ""
                    sawLook = true
                } else if !lv.isEmpty {
                    throw TsubasaEngineError.invalidConfig("unsupported look mode")
                }
            case "hello":
                let hv = v.lowercased()
                if hv == "browser" || hv == "legacy" || hv == "onekey" {
                    out.hello = hv
                }
            case "obfs":
                guard !sawLook else { break }
                let ov = v.lowercased()
                if ov == "off" || ov == "0" || ov == "false" {
                    out.obfsEnabled = false
                    out.obfsPrefix = ""
                } else if ov == "tls" || ov == "1" || ov == "true" || ov == "on" || ov == "none" || ov == "plain" || ov.isEmpty {
                    // v313.05 §4.3: `?obfs=tls` means "obfs enabled, wire-adaptive prefix" (`""`: ModePlain on UDP, ModeTLS on Fake-TCP).
                    out.obfsEnabled = true
                    out.obfsPrefix = ""
                } else if ov == "quic" || ov == "dtls" {
                    out.obfsEnabled = true
                    out.obfsPrefix = ov
                }
            case "transport":
                let tv = v.lowercased()
                if tv == "auto" || tv == "udp" || tv == "tcp" || tv == "faketcp" || tv == "faketcp-auto" {
                    out.transport = tv
                    sawTransport = true
                }
            case "faketcp":
                if let fp = Int(v), fp >= 1, fp <= 65535 {
                    out.fakeTCPPort = fp
                }
            case "pq":
                let pv = v.lowercased()
                if pv == "0" || pv == "false" || pv == "off" || pv == "no" {
                    out.pqEnabled = false
                } else if pv == "1" || pv == "true" || pv == "on" || pv == "yes" {
                    out.pqEnabled = true
                }
            case "sni", "look_name", "lookname":
                if !v.isEmpty { out.lookName = v }
            case "hop":
                out.portHop = (v.lowercased() == "none" || v.lowercased() == "off") ? "" : v
            case "tun", "ip":
                if !v.isEmpty {
                    let parts = v.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                    if let v4 = parts.first(where: { !$0.contains(":") }) {
                        out.tunAddr = v4
                    } else if let first = parts.first {
                        out.tunAddr = first
                    }
                }
            case "also":
                let extras = v.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                if !extras.isEmpty { out.also = extras }
            case "paths":
                if let p = Int(v), p >= 1, p <= TsubasaCrypto.maxPaths { out.paths = p }
            case "via":
                if !v.isEmpty {
                    throw TsubasaEngineError.invalidConfig("relay chain via= is not supported")
                }
            default:
                break
            }
        }
        if out.look == "tls" && !sawTransport {
            out.transport = "tcp"
        }
        return out
    }
}

/// Per-server `CapTwoKeys` (`hello=browser`) capability memory matching `relay/hellos.go` (`v313.05`).
/// Tracks which servers announced `CapTwoKeys` (bit 16) so subsequent handshakes omit the duplicate
/// X25519 key share, falling back to legacy `oneKey = true` after `hellosUnanswered = 20` failures.
public final class HelloCapabilityCache: @unchecked Sendable {
    public static let shared = HelloCapabilityCache()
    public static let unansweredThreshold = 20

    private struct Entry {
        var supportsTwoKeys: Bool = false
        var unanswered: Int = 0
    }

    private let lock = OSAllocatedUnfairLock<[String: Entry]>(initialState: [:])

    public init() {}

    /// Returns `true` if the client should send a legacy duplicate X25519 share (`oneKey = true`),
    /// or `false` to send the Chrome 159 independent X25519 key share (`hello=browser` / `CapTwoKeys`).
    public func useLegacyOneKey(server: String, helloParam: String = "") -> Bool {
        let h = helloParam.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if h == "legacy" || h == "onekey" {
            return true
        }
        if h == "browser" {
            return lock.withLock { st in
                if let e = st[server], e.unanswered >= Self.unansweredThreshold {
                    return true
                }
                return false
            }
        }
        return lock.withLock { st in
            guard let e = st[server] else { return true }
            if e.unanswered >= Self.unansweredThreshold { return true }
            return !e.supportsTwoKeys
        }
    }

    /// Records the negotiated peer `CapTwoKeys` support after a successful handshake.
    public func recordHandshakeSuccess(server: String, peerAnnouncedTwoKeys: Bool) {
        lock.withLock { st in
            var e = st[server] ?? Entry()
            e.supportsTwoKeys = peerAnnouncedTwoKeys
            e.unanswered = 0
            st[server] = e
        }
    }

    /// Records an unanswered browser-hello attempt; after 20 consecutive misses falls back to `oneKey = true`.
    public func recordUnanswered(server: String) {
        lock.withLock { st in
            var e = st[server] ?? Entry()
            e.unanswered += 1
            if e.unanswered >= Self.unansweredThreshold {
                e.supportsTwoKeys = false
            }
            st[server] = e
        }
    }

    public func reset() {
        lock.withLock { $0.removeAll() }
    }
}

// MARK: - Split Telemetry vs Logs IPC Payloads

public struct TunnelStatsSnapshot: Codable, Equatable, Sendable {
    public var rttMs: Double
    public var minRttMs: Double
    public var btlBwMbps: Double
    public var lossPct: Double
    public var maxWire: Int
    public var delivered: UInt64
    public var recovered: UInt64
    public var bytesUp: UInt64
    public var bytesDown: UInt64
    public var harqNacks: UInt64
    public var harqAnswered: UInt64

    enum CodingKeys: String, CodingKey {
        case rttMs = "rtt_ms"
        case minRttMs = "min_rtt_ms"
        case btlBwMbps = "btlbw_mbps"
        case lossPct = "loss_pct"
        case maxWire = "max_wire"
        case delivered
        case recovered
        case bytesUp = "bytes_up"
        case bytesDown = "bytes_down"
        case harqNacks = "harq_nacks"
        case harqAnswered = "harq_answered"
    }

    public init(
        rttMs: Double = 0,
        minRttMs: Double = 0,
        btlBwMbps: Double = 0,
        lossPct: Double = 0,
        maxWire: Int = 0,
        delivered: UInt64 = 0,
        recovered: UInt64 = 0,
        bytesUp: UInt64 = 0,
        bytesDown: UInt64 = 0,
        harqNacks: UInt64 = 0,
        harqAnswered: UInt64 = 0
    ) {
        self.rttMs = rttMs
        self.minRttMs = minRttMs
        self.btlBwMbps = btlBwMbps
        self.lossPct = lossPct
        self.maxWire = maxWire
        self.delivered = delivered
        self.recovered = recovered
        self.bytesUp = bytesUp
        self.bytesDown = bytesDown
        self.harqNacks = harqNacks
        self.harqAnswered = harqAnswered
    }
}

/// Compact telemetry IPC payload (NO logs array!) sent at ~1 Hz while foregrounded.
public struct TelemetrySnapshot: Codable, Equatable, Sendable {
    public var running: Bool
    public var active: String
    public var transport: String
    public var uptimeSeconds: Int
    public var engineVersion: String
    public var memoryHeadroomMB: Double
    public var stats: TunnelStatsSnapshot
    public var paths: [PathStat]
    public var logSeq: UInt64
    public var logCount: Int
    public var logCap: Int
    public var pqSecured: Bool = false

    enum CodingKeys: String, CodingKey {
        case running
        case active
        case transport
        case uptimeSeconds = "uptime_s"
        case engineVersion = "version"
        case memoryHeadroomMB = "mem_headroom_mb"
        case stats
        case paths
        case logSeq = "log_seq"
        case logCount = "log_count"
        case logCap = "log_cap"
        case pqSecured = "pq_secured"
    }

    public init(
        running: Bool,
        active: String,
        transport: String,
        uptimeSeconds: Int,
        engineVersion: String,
        memoryHeadroomMB: Double,
        stats: TunnelStatsSnapshot,
        paths: [PathStat],
        logSeq: UInt64,
        logCount: Int,
        logCap: Int,
        pqSecured: Bool = false
    ) {
        self.running = running
        self.active = active
        self.transport = transport
        self.uptimeSeconds = uptimeSeconds
        self.engineVersion = engineVersion
        self.memoryHeadroomMB = memoryHeadroomMB
        self.stats = stats
        self.paths = paths
        self.logSeq = logSeq
        self.logCount = logCount
        self.logCap = logCap
        self.pqSecured = pqSecured
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        running = try c.decode(Bool.self, forKey: .running)
        active = try c.decode(String.self, forKey: .active)
        transport = try c.decode(String.self, forKey: .transport)
        uptimeSeconds = try c.decode(Int.self, forKey: .uptimeSeconds)
        engineVersion = try c.decode(String.self, forKey: .engineVersion)
        memoryHeadroomMB = try c.decode(Double.self, forKey: .memoryHeadroomMB)
        stats = try c.decode(TunnelStatsSnapshot.self, forKey: .stats)
        paths = try c.decode([PathStat].self, forKey: .paths)
        logSeq = try c.decode(UInt64.self, forKey: .logSeq)
        logCount = try c.decode(Int.self, forKey: .logCount)
        logCap = try c.decode(Int.self, forKey: .logCap)
        pqSecured = try c.decodeIfPresent(Bool.self, forKey: .pqSecured) ?? false
    }
}

/// Separate diagnostics logs IPC payload — fetched on-demand when Settings/Logs is opened.
public struct LogsSnapshot: Codable, Equatable, Sendable {
    public var logs: [String]
    public var logSeq: UInt64
    public var logCap: Int

    enum CodingKeys: String, CodingKey {
        case logs
        case logSeq = "log_seq"
        case logCap = "log_cap"
    }
}

// MARK: - Circular Ring Logger + os.Logger

public final class RingLogger: @unchecked Sendable {
    public static let defaultCapacity = 120
    private static let maxLineLength = 320

    private struct State {
        var buf: [String]
        var head: Int = 0
        var count: Int = 0
        var seq: UInt64 = 0
    }

    public let capacity: Int
    private let lock: OSAllocatedUnfairLock<State>
    private let osLog = Logger(subsystem: "com.theslugger.yamabiko", category: "TsubasaCore")
    private let formatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    public init(capacity: Int = RingLogger.defaultCapacity) {
        let cap = max(16, capacity)
        self.capacity = cap
        self.lock = OSAllocatedUnfairLock(initialState: State(buf: [String](repeating: "", count: cap)))
    }

    public func log(_ message: String) {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        osLog.notice("\(trimmed, privacy: .private)")

        let ts = formatter.string(from: Date())
        var line = "\(ts) \(trimmed)"
        if line.count > Self.maxLineLength {
            line = String(line.prefix(Self.maxLineLength)) + "…"
        }
        let finalLine = line
        lock.withLock { st in
            st.buf[st.head] = finalLine
            st.head = (st.head + 1) % capacity
            if st.count < capacity {
                st.count += 1
            }
            st.seq &+= 1
        }
    }

    public func meta() -> (count: Int, seq: UInt64, cap: Int) {
        lock.withLock { ($0.count, $0.seq, capacity) }
    }

    public func snapshot() -> LogsSnapshot {
        lock.withLock { st in
            var out: [String] = []
            out.reserveCapacity(st.count)
            let start = (st.head - st.count + capacity) % capacity
            for i in 0..<st.count {
                out.append(st.buf[(start + i) % capacity])
            }
            return LogsSnapshot(logs: out, logSeq: st.seq, logCap: capacity)
        }
    }
}

public enum TsubasaEngineError: Error, LocalizedError {
    case invalidConfig(String)
    case dnsFailed(String)
    case socketFailed(String)
    case handshakeTimeout
    case handshakeFailed(String)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .invalidConfig(let m): return m
        case .dnsFailed(let m): return "DNS 解析失败: \(m)"
        case .socketFailed(let m): return "套接字初始化失败: \(m)"
        case .handshakeTimeout: return "握手超时，服务器无响应"
        case .handshakeFailed(let m): return "握手失败: \(m)"
        case .cancelled: return "连接已取消"
        }
    }
}

/// Available memory headroom before iOS Jetsam terminates the Network Extension (in MB).
/// On macOS returns 0.0 (unconstrained).
public func currentProcessMemoryHeadroomMB() -> Double {
    #if os(iOS)
    let bytes = os_proc_available_memory()
    return Double(bytes) / (1024.0 * 1024.0)
    #else
    return 0
    #endif
}
