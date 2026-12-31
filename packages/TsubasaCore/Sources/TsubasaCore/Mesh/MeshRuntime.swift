// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Darwin
import Foundation
import os

// MARK: - Snapshot DTOs (shared between Core, macOS Daemon HTTP API, iOS IPC & SwiftUI UI)

public struct MeshLinkSnapshot: Codable, Equatable, Hashable, Sendable {
    public var to: String
    public var name: String
    public var rttMs: Double
    public var loss: Double
    public var rateMbps: Double
    public var via: Bool
    public var by: String?

    public init(
        to: String,
        name: String,
        rttMs: Double,
        loss: Double,
        rateMbps: Double,
        via: Bool,
        by: String? = nil
    ) {
        self.to = to
        self.name = name
        self.rttMs = rttMs
        self.loss = loss
        self.rateMbps = rateMbps
        self.via = via
        self.by = by
    }
}

public struct MeshPeerSnapshot: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var can: String
    public var rank: UInt32
    public var by: String
    public var inside: String
    public var behind: [String]
    public var signedAt: [String]
    public var at: [String]
    public var runs: String
    public var said: UInt32
    public var online: Bool
    public var direct: Bool
    public var viaRelay: String?
    public var rttMs: Double
    public var loss: Double
    public var guest: Bool
    public var only: [MeshGiven]
    public var links: [MeshLinkSnapshot]
    public var isSelf: Bool
    public var sharedID: String?
    /// Upstream v313.70 `Lost` diagnostic reason (`"network"` | `"other"` | `"routers"` | `nil`).
    public var lost: String?

    public init(
        id: String,
        name: String,
        can: String,
        rank: UInt32,
        by: String,
        inside: String,
        behind: [String] = [],
        signedAt: [String] = [],
        at: [String] = [],
        runs: String = "",
        said: UInt32 = 0,
        online: Bool = false,
        direct: Bool = false,
        viaRelay: String? = nil,
        rttMs: Double = 0,
        loss: Double = 0,
        guest: Bool = false,
        only: [MeshGiven] = [],
        links: [MeshLinkSnapshot] = [],
        isSelf: Bool = false,
        sharedID: String? = nil,
        lost: String? = nil
    ) {
        self.id = id
        self.name = name
        self.can = can
        self.rank = rank
        self.by = by
        self.inside = inside
        self.behind = behind
        self.signedAt = signedAt
        self.at = at
        self.runs = runs
        self.said = said
        self.online = online
        self.direct = direct
        self.viaRelay = viaRelay
        self.rttMs = rttMs
        self.loss = loss
        self.guest = guest
        self.only = only
        self.links = links
        self.isSelf = isSelf
        self.sharedID = sharedID
        self.lost = lost
    }

    public var dnsName: String { "\(name).internal" }
    public var canExit: Bool { can.split(separator: ",").contains("exit") }
    public var canRelay: Bool { can.split(separator: ",").contains("relay") }
    public var canManage: Bool { can.split(separator: ",").contains("manage") }
    public var canAdmit: Bool { can.split(separator: ",").contains("admit") }
    public var isRevoked: Bool { can == "out" }
}

public struct MeshInvitationSnapshot: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String
    public var can: String
    public var until: String
    public var guest: Bool
    public var only: [MeshGiven]
    public var lost: String?

    public init(id: String, can: String, until: String, guest: Bool, only: [MeshGiven] = [], lost: String? = nil) {
        self.id = id
        self.can = can
        self.until = until
        self.guest = guest
        self.only = only
        self.lost = lost
    }
}

public struct MeshSharedGroupSnapshot: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String
    public var state: String
    public var selfID: String
    public var peers: [MeshPeerSnapshot]

    public init(id: String, state: String, selfID: String, peers: [MeshPeerSnapshot]) {
        self.id = id
        self.state = state
        self.selfID = selfID
        self.peers = peers
    }
}

public struct MeshStatusSnapshot: Codable, Equatable, Sendable {
    public var state: String // "off" | "coming" | "in" | "out" | "late"
    public var selfID: String
    public var selfName: String
    public var selfInside: String
    public var digest: String
    public var networkLine: String
    public var findEnabled: Bool
    public var activeExit: String // "" | "NAME.internal" | "BY>NAME.internal"
    public var handedOnBytes: UInt64
    public var mapSent: UInt64
    public var nodes: [MeshPeerSnapshot]
    public var invitations: [MeshInvitationSnapshot]
    public var shared: [MeshSharedGroupSnapshot]
    public var insideCIDRs: [String]
    /// Diagnostic reason when joining (`state == "coming"`) stalls >15s (`"network"` | `"other"` | `"routers"`).
    public var selfLost: String?

    public init(
        state: String = "off",
        selfID: String = "",
        selfName: String = "",
        selfInside: String = "",
        digest: String = "",
        networkLine: String = "",
        findEnabled: Bool = true,
        activeExit: String = "",
        handedOnBytes: UInt64 = 0,
        mapSent: UInt64 = 0,
        nodes: [MeshPeerSnapshot] = [],
        invitations: [MeshInvitationSnapshot] = [],
        shared: [MeshSharedGroupSnapshot] = [],
        insideCIDRs: [String] = [],
        selfLost: String? = nil
    ) {
        self.state = state
        self.selfID = selfID
        self.selfName = selfName
        self.selfInside = selfInside
        self.digest = digest
        self.networkLine = networkLine
        self.findEnabled = findEnabled
        self.activeExit = activeExit
        self.handedOnBytes = handedOnBytes
        self.mapSent = mapSent
        self.nodes = nodes
        self.invitations = invitations
        self.shared = shared
        self.insideCIDRs = insideCIDRs
        self.selfLost = selfLost
    }
}

// MARK: - Mesh Relay & Talk Token Helpers (`relay/via.go`, `relay/talk.go`)

public enum MeshWireHelpers {
    public static let aTalk: UInt32 = 1 << 31
    public static let besideIt: UInt32 = 1 << 30
    public static let wayRoom: Int = TsubasaLink.wayRoom // 80
    public static let wayLossCostSeconds: Double = PathSet.wayLossCostSeconds // 0.100
    public static let maxWays: Int = 2
    public static let openEverySeconds: TimeInterval = 10.0

    /// Synthetic IPv6 address representing relay `r` (`[fd 76 69 61 00 00 00 00 || r[0..7]]:1`).
    public static func byWay(_ r: MeshID) -> MeshAddrPort {
        var bytes = Data([0xFD, 0x76, 0x69, 0x61, 0x00, 0x00, 0x00, 0x00])
        bytes.append(r.raw)
        return MeshAddrPort(ip: MeshIP(bytes: bytes)!, port: 1)
    }

    public static func wayOf(_ addr: MeshAddrPort) -> MeshID? {
        guard addr.ip.isIPv6 else { return nil }
        let b = addr.ip.bytes
        let prefix = Data([0xFD, 0x76, 0x69, 0x61, 0x00, 0x00, 0x00, 0x00])
        guard b.prefix(8) == prefix else { return nil }
        return MeshID(data: Data(b.suffix(8)))
    }

    /// Computes canonical talk token from `bits` (`aTalk` set, `besideIt` clear, low byte in `1...255`).
    public static func tokenOf(_ bits: UInt32) -> UInt32 {
        let masked = aTalk | (bits & ~(aTalk | besideIt | 0xFF))
        return masked | (1 + (bits & 0xFF) % 255)
    }

    /// Computes the main pairwise talk token (`named(lower, higher)` in `relay/talk.go`).
    public static func talkToken(selfID: MeshID, peerID: MeshID, selfHalf: UInt32, peerHalf: UInt32) -> UInt32 {
        let (lo, hi) = selfID < peerID ? (selfHalf, peerHalf) : (peerHalf, selfHalf)
        var buf = Data(capacity: 8)
        MeshWireWriter.appendBE32(&buf, lo)
        MeshWireWriter.appendBE32(&buf, hi)
        let h = Array(SHA256.hash(data: buf))
        let bits = (UInt32(h[0]) << 24) | (UInt32(h[1]) << 16) | (UInt32(h[2]) << 8) | UInt32(h[3])
        return tokenOf(bits)
    }

    /// Computes a `beside` talk token for forced 2-hop relay exits (`BY>NAME.internal`).
    public static func besideToken(half: UInt32) -> UInt32 {
        let rnd = UInt32.random(in: 0...UInt32.max)
        return tokenOf(((half & 0x3FFF) << 16) | (rnd & 0xFFFF)) | besideIt
    }

    public static func isBeside(_ token: UInt32) -> Bool {
        (token & besideIt) != 0
    }

    public static func isBesideOf(token: UInt32, half: UInt32) -> Bool {
        ((token >> 16) & 0x3FFF) == (half & 0x3FFF)
    }

    /// Evaluates reflexive NAT address & port consensus (`agreed()` in v313.70 `relay/door.go`).
    /// Returns the majority IP:port, how many voters agreed on the IP (`says`), and how many agreed on the exact IP:port (`port`).
    public static func agreed(_ all: [MeshAddrPort]) -> (addr: MeshAddrPort, says: Int, port: Int)? {
        guard !all.isEmpty else { return nil }
        var hosts: [MeshIP: Int] = [:]
        var ports: [MeshAddrPort: Int] = [:]
        for a in all {
            hosts[a.ip, default: 0] += 1
            ports[a, default: 0] += 1
        }
        var best: MeshAddrPort?
        var bestSays = 0
        var bestPort = 0
        for (a, n) in ports {
            let h = hosts[a.ip] ?? 0
            if h > bestSays || (h == bestSays && (n > bestPort || (n == bestPort && (best == nil || a < best!)))) {
                best = a
                bestSays = h
                bestPort = n
            }
        }
        guard let best else { return nil }
        return (best, bestSays, bestPort)
    }

    /// Evaluates reflexive NAT address consensus (`doorAt()` in v313.70 `relay/door.go`).
    public static func agreedReflexive(_ seen: [MeshID: MeshAddrPort]) -> MeshAddrPort? {
        guard !seen.isEmpty else { return nil }
        let hasOutside = seen.values.contains { $0.ip.isPubliclyReachable }
        let filtered = seen.values.filter { $0.ip.isPubliclyReachable || !hasOutside }
        guard let (best, says, _) = agreed(filtered), says > 1 || says == filtered.count else { return nil }
        return best
    }

    /// Generates an 8..16-byte cryptographically random UDP knock packet (`knock()` in `relay/door.go`).
    public static func randomKnockPacket() -> Data {
        let len = Int.random(in: 8...16)
        var buf = [UInt8](repeating: 0, count: len)
        _ = SecRandomCopyBytes(kSecRandomDefault, len, &buf)
        return Data(buf)
    }

    /// RFC 1624 incremental IPv4 header checksum update when rewriting `srcIP` or `dstIP` (`readdress` in `relay/adapter.go`).
    public static func rewriteIPv4Address(in pkt: inout Data, offset: Int, newIP: MeshIP) {
        guard pkt.count >= 20, offset == 12 || offset == 16, newIP.isIPv4 else { return }
        let b = [UInt8](newIP.bytes)
        pkt.withUnsafeMutableBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            var sum = UInt32(~((UInt16(p[10]) << 8) | UInt16(p[11])))
            for i in stride(from: 0, to: 4, by: 2) {
                let oldWord = (UInt16(p[offset + i]) << 8) | UInt16(p[offset + i + 1])
                let newWord = (UInt16(b[i]) << 8) | UInt16(b[i + 1])
                sum &+= UInt32(~oldWord) &+ UInt32(newWord)
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16)
            }
            let finalSum = ~UInt16(sum & 0xFFFF)
            p[offset] = b[0]
            p[offset + 1] = b[1]
            p[offset + 2] = b[2]
            p[offset + 3] = b[3]
            p[10] = UInt8(truncatingIfNeeded: finalSum >> 8)
            p[11] = UInt8(truncatingIfNeeded: finalSum)
        }
    }

    /// Parses an exit selector string: `""` -> direct, `"NAME.internal"` -> `(name, nil)`, `"BY>NAME.internal"` -> `(name, by)`.
    public static func parseExitSpec(_ raw: String) -> (target: String, relay: String?)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return nil }
        let suffix = ".internal"
        let body = trimmed.hasSuffix(suffix) ? String(trimmed.dropLast(suffix.count)) : trimmed
        guard !body.isEmpty else { return nil }
        if let gt = body.firstIndex(of: ">") {
            let by = String(body[..<gt]).trimmingCharacters(in: .whitespaces)
            let to = String(body[body.index(after: gt)...]).trimmingCharacters(in: .whitespaces)
            guard MeshCert.isGoodName(by), MeshCert.isGoodName(to) else { return nil }
            return (to, by)
        }
        guard MeshCert.isGoodName(body) else { return nil }
        return (body, nil)
    }
}

// MARK: - Single Lazy UDP Door Socket (`relay/door.go`)

/// Single lazy UDP socket shared by outbound mesh dials, inbound peer handshakes, UDP knocks, and BEP 5/44 DHT.
public final class MeshDoor: @unchecked Sendable {
    private struct State {
        var fd: Int32 = -1
        var boundPort: UInt16 = 0
        var isIPv6: Bool = false
        var boundIfIndex: UInt32? = nil
        var boundLocalIP: MeshIP? = nil
        var closed: Bool = false
        var readSource: DispatchSourceRead?
    }

    private let lock = OSAllocatedUnfairLock(initialState: State())
    private let queue: DispatchQueue
    private let bindInterfaceIndex: (@Sendable () -> UInt32?)?
    private let onPacket: @Sendable (Data, MeshAddrPort) -> Void

    public init(
        queue: DispatchQueue,
        bindInterfaceIndex: (@Sendable () -> UInt32?)? = nil,
        onPacket: @escaping @Sendable (Data, MeshAddrPort) -> Void
    ) {
        self.queue = queue
        self.bindInterfaceIndex = bindInterfaceIndex
        self.onPacket = onPacket
    }

    public var localPort: UInt16 {
        lock.withLock { $0.boundPort }
    }

    public var isOpen: Bool {
        lock.withLock { $0.fd >= 0 && !$0.closed }
    }

    /// Lazily binds the door socket (reusing it once open). Optionally binds a specific forwarded port.
    @discardableResult
    public func ensureOpen(port: UInt16 = 0) throws -> UInt16 {
        try lock.withLock { st in
            if st.closed { throw MeshError.notInNetwork }
            if st.fd >= 0 && (port == 0 || st.boundPort == port) {
                return st.boundPort
            }
            if st.fd >= 0 {
                st.readSource?.cancel()
                st.readSource = nil
                st.fd = -1
            }

            // Dual-stack IPv6 wildcard socket (IPV6_V6ONLY = 0) handles both IPv4-mapped & IPv6 packets on Darwin.
            var fd = Darwin.socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
            var isV6 = true
            if fd >= 0 {
                var zero: Int32 = 0
                _ = Darwin.setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, socklen_t(MemoryLayout<Int32>.size))
            } else {
                fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
                isV6 = false
            }
            guard fd >= 0 else {
                throw NSError(domain: "MeshDoor", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "socket() failed (errno=\(errno))"])
            }

            var one: Int32 = 1
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
            #if os(iOS)
            var bufSize: Int32 = 1 * 1024 * 1024
            #else
            var bufSize: Int32 = 4 * 1024 * 1024
            #endif
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))

            let chosenIfIdx = bindInterfaceIndex?()
            if let ifIdx = chosenIfIdx, ifIdx > 0 {
                var idx = ifIdx
                _ = Darwin.setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                if isV6 {
                    _ = Darwin.setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                }
            }

            let bindRC: Int32
            if isV6 {
                var sa6 = sockaddr_in6()
                sa6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
                sa6.sin6_family = sa_family_t(AF_INET6)
                sa6.sin6_port = port.bigEndian
                sa6.sin6_addr = in6addr_any
                bindRC = withUnsafePointer(to: &sa6) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                    }
                }
            } else {
                var sa4 = sockaddr_in()
                sa4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                sa4.sin_family = sa_family_t(AF_INET)
                sa4.sin_port = port.bigEndian
                sa4.sin_addr = in_addr(s_addr: INADDR_ANY)
                bindRC = withUnsafePointer(to: &sa4) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            guard bindRC == 0 else {
                let e = errno
                Darwin.close(fd)
                throw NSError(domain: "MeshDoor", code: Int(e), userInfo: [NSLocalizedDescriptionKey: "bind() failed (errno=\(e))"])
            }

            var actualPort: UInt16 = port
            if isV6 {
                var sa6 = sockaddr_in6()
                var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
                _ = withUnsafeMutablePointer(to: &sa6) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(fd, $0, &len) }
                }
                actualPort = UInt16(bigEndian: sa6.sin6_port)
            } else {
                var sa4 = sockaddr_in()
                var len = socklen_t(MemoryLayout<sockaddr_in>.size)
                _ = withUnsafeMutablePointer(to: &sa4) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(fd, $0, &len) }
                }
                actualPort = UInt16(bigEndian: sa4.sin_port)
            }

            let flags = fcntl(fd, F_GETFL, 0)
            if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }

            let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
            let callback = self.onPacket
            final class BufBox: @unchecked Sendable {
                var bytes = [UInt8](repeating: 0, count: 2048)
            }
            let bufBox = BufBox()
            src.setEventHandler {
                for _ in 0..<64 {
                    var storage = sockaddr_storage()
                    var slen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                    let n = bufBox.bytes.withUnsafeMutableBytes { raw in
                        withUnsafeMutablePointer(to: &storage) { sp in
                            sp.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                                Darwin.recvfrom(fd, raw.baseAddress, raw.count, 0, sa, &slen)
                            }
                        }
                    }
                    if n <= 0 { break }
                    guard let from = Self.parseSockaddr(storage) else { continue }
                    let pkt = Data(bufBox.bytes[0..<n])
                    callback(pkt, from)
                }
            }
            src.setCancelHandler {
                Darwin.close(fd)
            }
            src.resume()

            st.fd = fd
            st.boundPort = actualPort
            st.isIPv6 = isV6
            st.boundIfIndex = chosenIfIdx
            st.boundLocalIP = Self.probeLocalIPv4(ifIndex: chosenIfIdx)
            st.readSource = src
            return actualPort
        }
    }

    /// Rebinds the door socket after an OS network transition (Wi-Fi <-> 5G / Ethernet).
    /// Matches upstream `lateDoor.follows()` (`isHere(here)`): when `force == false`, skips
    /// rotating the live UDP socket & port if both the physical interface index and bound local
    /// IPv4 address are unchanged (preventing VPN `setTunnelNetworkSettings` refreshes from
    /// dropping active Mesh sessions).
    @discardableResult
    public func rebindAfterNetworkChange(force: Bool = false) -> Bool {
        let curIfIdx = bindInterfaceIndex?()
        let curLocalIP = Self.probeLocalIPv4(ifIndex: curIfIdx)
        let shouldRebind = lock.withLock { st -> Bool in
            guard st.fd >= 0 && !st.closed else { return false }
            if !force {
                let sameIf = (curIfIdx == st.boundIfIndex)
                let stillHere: Bool = {
                    guard let prev = st.boundLocalIP else { return curLocalIP == nil }
                    if let cur = curLocalIP, cur == prev { return true }
                    return Self.isLocalIPv4Assigned(prev)
                }()
                if sameIf && stillHere {
                    return false
                }
            }
            st.readSource?.cancel()
            st.readSource = nil
            st.fd = -1
            st.boundIfIndex = nil
            st.boundLocalIP = nil
            return true
        }
        if shouldRebind {
            _ = try? ensureOpen(port: 0)
        }
        return shouldRebind
    }

    private static func probeLocalIPv4(ifIndex: UInt32?) -> MeshIP? {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }
        if let ifIndex, ifIndex > 0 {
            var idx = ifIndex
            _ = Darwin.setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
        }
        var dst = sockaddr_in()
        dst.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dst.sin_family = sa_family_t(AF_INET)
        dst.sin_port = UInt16(9).bigEndian
        _ = "192.0.2.1".withCString { inet_pton(AF_INET, $0, &dst.sin_addr) }
        let rc = withUnsafePointer(to: &dst) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else { return nil }
        var local = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        guard withUnsafeMutablePointer(to: &local, {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(fd, $0, &len) }
        }) == 0 else { return nil }
        let ip = MeshIP(ipv4HostOrder: UInt32(bigEndian: local.sin_addr.s_addr))
        return (!ip.isUnspecified && !ip.isLoopback) ? ip : nil
    }

    private static func isLocalIPv4Assigned(_ target: MeshIP) -> Bool {
        guard let targetU32 = target.ipv4HostOrder else { return false }
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return false }
        defer { freeifaddrs(ifap) }
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let node = cur {
            if let sa = node.pointee.ifa_addr, sa.pointee.sa_family == sa_family_t(AF_INET) {
                let ipU32 = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
                }
                if ipU32 == targetU32 { return true }
            }
            cur = node.pointee.ifa_next
        }
        return false
    }

    @discardableResult
    public func send(_ data: Data, to addr: MeshAddrPort) -> Bool {
        let (fd, isV6) = lock.withLock { ($0.fd, $0.isIPv6) }
        guard fd >= 0 else { return false }

        if isV6 {
            var sa6 = sockaddr_in6()
            sa6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            sa6.sin6_family = sa_family_t(AF_INET6)
            sa6.sin6_port = addr.port.bigEndian
            if addr.ip.isIPv4 {
                // IPv4-mapped IPv6 `::ffff:a.b.c.d`
                var mapped = [UInt8](repeating: 0, count: 16)
                mapped[10] = 0xFF
                mapped[11] = 0xFF
                let v4 = [UInt8](addr.ip.bytes)
                mapped[12] = v4[0]; mapped[13] = v4[1]; mapped[14] = v4[2]; mapped[15] = v4[3]
                withUnsafeMutableBytes(of: &sa6.sin6_addr) { dst in
                    dst.copyBytes(from: mapped)
                }
            } else {
                let v6 = [UInt8](addr.ip.bytes)
                withUnsafeMutableBytes(of: &sa6.sin6_addr) { dst in
                    dst.copyBytes(from: v6)
                }
            }
            let sent = data.withUnsafeBytes { raw in
                withUnsafePointer(to: &sa6) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.sendto(fd, raw.baseAddress, raw.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                    }
                }
            }
            return sent == data.count
        } else {
            guard addr.ip.isIPv4, let v4 = addr.ip.ipv4HostOrder else { return false }
            var sa4 = sockaddr_in()
            sa4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sa4.sin_family = sa_family_t(AF_INET)
            sa4.sin_port = addr.port.bigEndian
            sa4.sin_addr = in_addr(s_addr: v4.bigEndian)
            let sent = data.withUnsafeBytes { raw in
                withUnsafePointer(to: &sa4) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.sendto(fd, raw.baseAddress, raw.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            return sent == data.count
        }
    }

    public func close() {
        lock.withLock { st in
            st.closed = true
            st.readSource?.cancel()
            st.readSource = nil
            st.fd = -1
        }
    }

    private static func parseSockaddr(_ storage: sockaddr_storage) -> MeshAddrPort? {
        let fam = Int32(storage.ss_family)
        var copy = storage
        return withUnsafePointer(to: &copy) { ptr -> MeshAddrPort? in
            if fam == AF_INET {
                return ptr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    let ip = MeshIP(ipv4HostOrder: UInt32(bigEndian: sin.pointee.sin_addr.s_addr))
                    return MeshAddrPort(ip: ip, port: UInt16(bigEndian: sin.pointee.sin_port))
                }
            } else if fam == AF_INET6 {
                return ptr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                    let raw = withUnsafeBytes(of: sin6.pointee.sin6_addr) { Data($0) }
                    guard let ip = MeshIP(bytes: raw) else { return nil }
                    return MeshAddrPort(ip: ip, port: UInt16(bigEndian: sin6.pointee.sin6_port))
                }
            }
            return nil
        }
    }
}

// MARK: - Live Peer-to-Peer Mesh Runtime (`relay/{mesh,door,talk,via,find,asked,nodeexit,adapter}.go`)

/// Live Mesh runtime for a single network (`MeshDir` + `MeshMap` + `MeshDoor` + `MeshDHTNode` + Talks + Via Relay).
///
/// **iOS 50 MiB Jetsam Discipline (`#if os(iOS)`)**:
/// - Lazy per-peer `StreamConn` allocation: gossip runs on lightweight `TsubasaLink` (~20 KiB),
///   and a `StreamConn` talk is allocated ONLY when traffic opens or arrives;
/// - Non-exit talks cap windows at `1 MiB connWindow / 512 KiB streamWindow / 4096 maxRecvSpan / 128 maxRecvSets`;
/// - Idle non-exit talks with 0 open streams are automatically reaped after 60s.
public final class MeshRuntime: @unchecked Sendable {
    public static let meshCaps: UInt64 =
        TsubasaCrypto.capPQ
        | TsubasaCrypto.capStream
        | TsubasaCrypto.capDatagram
        | TsubasaCrypto.cap310
        | TsubasaCrypto.cap312
        | TsubasaCrypto.capWaits
        | TsubasaCrypto.capDatagramPacket
        | TsubasaCrypto.capAnyCut
        | TsubasaCrypto.capProbed

    #if os(iOS)
    public static let nonExitConnWindow: UInt64 = 1 << 20    // 1 MiB
    public static let nonExitStreamWindow: UInt64 = 512 << 10 // 512 KiB
    public static let nonExitMaxRecvSpan: Int = 4096
    public static let nonExitMaxRecvSets: Int = 128
    public static let nonExitSendBuffer: Int = 256 << 10
    public static let nonExitDatagramBytes: Int = 128 << 10
    public static let idleTalkReapSeconds: TimeInterval = 60.0
    #else
    public static let nonExitConnWindow: UInt64 = 16 << 20
    public static let nonExitStreamWindow: UInt64 = 8 << 20
    public static let nonExitMaxRecvSpan: Int = 65536
    public static let nonExitMaxRecvSets: Int = 1024
    public static let nonExitSendBuffer: Int = 2 << 20
    public static let nonExitDatagramBytes: Int = 2 << 20
    public static let idleTalkReapSeconds: TimeInterval = 300.0
    #endif

    private final class PeerSession: @unchecked Sendable {
        let peerID: MeshID
        let psk: Data
        let mine: Bool
        let link: TsubasaLink
        let shaper: any WireShaper
        var remoteAddr: MeshAddrPort? // nil for relayed-only sessions
        var relayBy: MeshID?
        let createdAt: Date = Date()
        var lastRX: Date = Date()
        var lastTX: Date = Date()
        var lastPQTickAt: Date = Date()
        var sentPostPQKeepalive: Bool = false
        var peerHaveDigest: MeshDigest?
        var peerHalf: UInt32 = 0
        var peerHasSaidHave: Bool = false
        var lastKnockAt: Date = Date(timeIntervalSince1970: 0)
        var isDirect: Bool { relayBy == nil }

        init(peerID: MeshID, psk: Data, mine: Bool, link: TsubasaLink, shaper: any WireShaper, remoteAddr: MeshAddrPort?, relayBy: MeshID?) {
            self.peerID = peerID
            self.psk = psk
            self.mine = mine
            self.link = link
            self.shaper = shaper
            self.remoteAddr = remoteAddr
            self.relayBy = relayBy
        }
    }

    private final class PendingDial: @unchecked Sendable {
        let peerID: MeshID
        let psk: Data
        let obfs: Obfuscator
        let initiator: TsubasaInitiator
        let targetAddrs: [MeshAddrPort]
        let relayBy: MeshID?
        let startedAt: Date = Date()
        var lastSentAt: Date = Date(timeIntervalSince1970: 0)

        init(peerID: MeshID, psk: Data, obfs: Obfuscator, initiator: TsubasaInitiator, targetAddrs: [MeshAddrPort], relayBy: MeshID?) {
            self.peerID = peerID
            self.psk = psk
            self.obfs = obfs
            self.initiator = initiator
            self.targetAddrs = targetAddrs
            self.relayBy = relayBy
        }
    }

    private final class TalkBox: @unchecked Sendable {
        let peerID: MeshID
        let token: UInt32
        let isClient: Bool
        let isBeside: Bool
        let isExitBudget: Bool
        let forcedRelayBy: MeshID?
        let conn: StreamConn
        var peerHalf: UInt32
        var lastActiveAt: Date = Date()

        init(
            peerID: MeshID,
            token: UInt32,
            isClient: Bool,
            isBeside: Bool,
            isExitBudget: Bool,
            forcedRelayBy: MeshID? = nil,
            conn: StreamConn,
            peerHalf: UInt32
        ) {
            self.peerID = peerID
            self.token = token
            self.isClient = isClient
            self.isBeside = isBeside
            self.isExitBudget = isExitBudget
            self.forcedRelayBy = forcedRelayBy
            self.conn = conn
            self.peerHalf = peerHalf
        }
    }

    private final class WholeStreamBox: @unchecked Sendable {
        let lock = OSAllocatedUnfairLock(initialState: WholeState())
        struct WholeState {
            var stream: TsubasaStream? = nil
            var opening: Bool = false
            var closed: Bool = false
            var pending: [Data] = []
            var seq: UInt8 = 0
            var lastActive: Date = Date()
        }
    }

    private struct MissedPeer {
        var since: Date
        var next: Date
        var again: Date = Date.distantPast
        var near: Bool = false
        var leftPlaces: [MeshPlace] = []
        var until: Date = Date.distantPast
    }

    private struct TalkKey: Hashable {
        let peerID: MeshID
        let token: UInt32
    }

    private struct DialKey: Hashable {
        let peerID: MeshID
        let relayBy: MeshID?
    }

    private static let missedForSeconds: TimeInterval = 3.0
    private static let lookLeastSeconds: TimeInterval = 5.0
    private static let lookSoonSeconds: TimeInterval = 10.0
    private static let lookAgainSeconds: TimeInterval = 30.0
    private static let lookMostSeconds: TimeInterval = 600.0
    private static let wordForSeconds: TimeInterval = 3000.0
    private static let lostAfterSeconds: TimeInterval = 15.0
    private static let dhtLooksAt: Int = 3

    private struct State {
        var running: Bool = false
        var map: MeshMap
        var sessionsBySID: [UInt32: PeerSession] = [:]
        var peerSessions: [MeshID: [PeerSession]] = [:]
        var pendingDials: [DialKey: PendingDial] = [:]
        var responders: [MeshID: (psk: Data, obfs: Obfuscator, short: ShortObfuscator, resp: TsubasaResponder)] = [:]
        var halves: [MeshID: UInt32] = [:]
        var talks: [MeshID: TalkBox] = [:]
        var besideTalks: [TalkKey: TalkBox] = [:]
        var wholeStreams: [MeshID: WholeStreamBox] = [:]
        var seenReflexive: [MeshID: MeshAddrPort] = [:]
        var dhtSeen: MeshPlace?
        var dhtAlone: Bool = false
        var myPlaces: [MeshPlace] = []
        var dhtFound: [MeshID: MeshWhereabouts] = [:]
        var missed: [MeshID: MissedPeer] = [:]
        var lastKeepDigest: MeshDigest = .zero
        var lastKeepSigned: Int = 0
        var keepDueAt: Date?
        var findEnabled: Bool = true
        var activeExitPeerID: MeshID?
        var activeExitRelayID: MeshID?
        var handedOnBytes: UInt64 = 0
        var mapSent: UInt64 = 0
        var adapterIP: MeshIP = MeshIP(v4: 10, 9, 0, 2)
    }

    public let dir: MeshDir
    public let runsName: String
    private let stateLock: OSAllocatedUnfairLock<State>
    private let ioQueue = DispatchQueue(label: "com.yamabiko.mesh.io", qos: .userInitiated)
    private let dhtQueue = DispatchQueue(label: "com.yamabiko.mesh.dht", qos: .utility)
    private let acceptQueue = DispatchQueue(label: "com.yamabiko.mesh.accept", qos: .utility, attributes: .concurrent)
    private var door: MeshDoor!
    private var tickTimer: DispatchSourceTimer?
    private var dhtNode: MeshDHTNode?
    private let thingsFinder = MeshThingsFinder()
    private let onMapChanged: (@Sendable () -> Void)?
    private let onWholePacket: (@Sendable (Data) -> Void)?
    private let localKeeperHandler: (@Sendable (_ method: String, _ path: String, _ body: Data) -> (Int, Data))?
    private let bindInterfaceIndex: (@Sendable () -> UInt32?)?
    private let canUseDHTNow: (@Sendable () -> Bool)?
    private let advertiseSeen: Bool
    private let seldom: Bool

    public init(
        dir: MeshDir,
        map: MeshMap,
        runsName: String = "yamabiko 314.03",
        findEnabled: Bool = true,
        advertiseSeen: Bool = true,
        seldom: Bool = false,
        bindInterfaceIndex: (@Sendable () -> UInt32?)? = nil,
        canUseDHTNow: (@Sendable () -> Bool)? = nil,
        localKeeperHandler: (@Sendable (_ method: String, _ path: String, _ body: Data) -> (Int, Data))? = nil,
        onWholePacket: (@Sendable (Data) -> Void)? = nil,
        onMapChanged: (@Sendable () -> Void)? = nil
    ) {
        self.dir = dir
        self.runsName = runsName
        self.advertiseSeen = advertiseSeen
        self.seldom = seldom
        self.bindInterfaceIndex = bindInterfaceIndex
        self.canUseDHTNow = canUseDHTNow
        self.localKeeperHandler = localKeeperHandler
        self.onWholePacket = onWholePacket
        self.onMapChanged = onMapChanged

        map.setFinds(findEnabled)
        map.setRuns(runsName, now: Date())
        var initial = State(map: map)
        initial.findEnabled = findEnabled
        initial.lastKeepDigest = map.digest
        initial.lastKeepSigned = map.signed
        self.stateLock = OSAllocatedUnfairLock(initialState: initial)

        self.door = MeshDoor(queue: ioQueue, bindInterfaceIndex: bindInterfaceIndex) { [weak self] pkt, from in
            self?.handleDoorDatagram(pkt, from: from)
        }
    }

    public func setAdapterIP(_ ip: MeshIP) {
        stateLock.withLock { $0.adapterIP = ip }
    }

    public func setFindEnabled(_ enabled: Bool) {
        stateLock.withLock { st in
            st.findEnabled = enabled
            st.map.setFinds(enabled)
        }
    }

    public func setTakenCallback(_ fn: ((MeshIP, MeshID) -> Bool)?) {
        stateLock.withLock { $0.map.setTaken(fn) }
    }

    /// Starts the Mesh runtime (opens lazy door only when peers exist, starts 500ms maintenance loop).
    public func start(bindPort: UInt16 = 0) throws {
        let shouldStart = stateLock.withLock { st -> Bool in
            if st.running { return false }
            st.running = true
            return true
        }
        guard shouldStart else { return }

        rebuildPeerKeys()
        let needDoorNow = stateLock.withLock { st -> Bool in
            let now = Date()
            let nodes = st.map.allNodes()
            let hasInv = !st.map.invitations(now: now).isEmpty
            let hasAt = !(st.map.node(st.map.selfID)?.cert.at.isEmpty ?? true)
            return nodes.count > 1 || !st.map.isIn || hasInv || hasAt || bindPort > 0
        }
        if needDoorNow {
            _ = try? door.ensureOpen(port: bindPort)
        }

        let timer = DispatchSource.makeTimerSource(queue: ioQueue)
        timer.schedule(deadline: .now() + .milliseconds(100), repeating: .milliseconds(500), leeway: .milliseconds(50))
        timer.setEventHandler { [weak self] in
            self?.maintenanceTick()
        }
        self.tickTimer = timer
        timer.resume()
    }

    public func stop() {
        let (talksToClose, besideToClose, wholeToClose, finalMap) = stateLock.withLock { st -> ([TalkBox], [TalkBox], [WholeStreamBox], MeshMap?) in
            guard st.running else { return ([], [], [], nil) }
            st.running = false
            let t1 = Array(st.talks.values)
            let t2 = Array(st.besideTalks.values)
            let w1 = Array(st.wholeStreams.values)
            st.talks.removeAll()
            st.besideTalks.removeAll()
            st.wholeStreams.removeAll()
            st.sessionsBySID.removeAll()
            st.peerSessions.removeAll()
            st.pendingDials.removeAll()
            st.missed.removeAll()
            return (t1, t2, w1, st.map)
        }
        tickTimer?.cancel()
        tickTimer = nil
        for w in wholeToClose {
            let s = w.lock.withLock { st -> TsubasaStream? in
                st.closed = true
                st.pending.removeAll()
                let cur = st.stream
                st.stream = nil
                return cur
            }
            s?.close()
        }
        for t in talksToClose { t.conn.close() }
        for t in besideToClose { t.conn.close() }
        if let dhtNode {
            dir.keepTable(dhtNode.knownNodes())
        }
        door.close()
        if let finalMap {
            try? dir.keep(finalMap)
        }
    }

    public func handleNetworkPathChange() {
        ioQueue.async { [weak self] in
            guard let self else { return }
            let rebound = self.door.rebindAfterNetworkChange(force: false)
            let now = Date()
            self.stateLock.withLock { st in
                if rebound {
                    st.seenReflexive.removeAll()
                    st.dhtSeen = nil
                }
                for pid in Array(st.missed.keys) {
                    st.missed[pid]?.since = now
                    st.missed[pid]?.next = now
                    st.missed[pid]?.until = now
                }
                self.recomputePlacesLocked(&st, now: now)
                // Probe existing sessions so dead sockets fail fast while live ones survive smoothly.
                for (_, list) in st.peerSessions {
                    for s in list where !s.link.isPQPending {
                        for wire in s.link.ask() {
                            self.sendSealed(wire, on: s)
                        }
                    }
                }
            }
            self.maintenanceTick()
        }
    }

    public var doorPort: UInt16 { door.localPort }

    @discardableResult
    public func ensureDoorOpen(port: UInt16 = 0) throws -> UInt16 {
        try door.ensureOpen(port: port)
    }

    // MARK: - Map Queries, Actions & Snapshots

    public func withMap<T>(_ body: (MeshMap) throws -> T) rethrows -> T {
        try stateLock.withLock { try body($0.map) }
    }

    public func doAsk(_ ask: MeshAsk) throws -> MeshAnswer {
        let ans = try stateLock.withLock { st -> MeshAnswer in
            st.map.setFinds(st.findEnabled)
            let out = try st.map.doAsk(ask, now: Date())
            try? dir.keep(st.map)
            return out
        }
        rebuildPeerKeys()
        ioQueue.async { [weak self] in self?.maintenanceTick() }
        onMapChanged?()
        return ans
    }

    public func resolveInsideIP(forHost host: String) -> MeshIP? {
        let lower = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let label: String
        if lower.hasSuffix(".internal") {
            label = String(lower.dropLast(".internal".count))
        } else if !lower.contains(".") {
            label = lower
        } else {
            return nil
        }
        guard !label.isEmpty else { return nil }
        return stateLock.withLock { st in
            guard let n = st.map.findNode(namedOrID: label) else { return nil }
            if n.id == st.map.selfID { return st.adapterIP }
            return n.inside
        }
    }

    public func peerForInsideIP(_ ip: MeshIP) -> (peerID: MeshID, behind: Bool)? {
        stateLock.withLock { st in
            let (ids, behind) = st.map.at(ip)
            guard !ids.isEmpty else { return nil }
            // Pick fastest online peer among candidates.
            var bestID = ids[0]
            var bestRTT = Int64.max
            for id in ids {
                if let s = bestSessionLocked(&st, for: id) {
                    let rtt = Int64(s.link.minRTTSeconds() * 1e9)
                    if rtt > 0 && rtt < bestRTT {
                        bestRTT = rtt
                        bestID = id
                    } else if bestRTT == Int64.max {
                        bestID = id
                    }
                }
            }
            return (bestID, behind)
        }
    }

    public func isStraight(peerID: MeshID) -> Bool {
        stateLock.withLock { st in
            (st.peerSessions[peerID] ?? []).contains { $0.isDirect }
        }
    }

    /// Selects an exit peer (`NAME.internal` or `BY>NAME.internal`), promoting its talk window budget on iOS.
    public func selectExit(targetName: String?, relayName: String?) throws {
        try stateLock.withLock { st in
            guard let targetName, !targetName.isEmpty else {
                st.activeExitPeerID = nil
                st.activeExitRelayID = nil
                return
            }
            guard let target = st.map.findNode(namedOrID: targetName) else {
                throw MeshError.noMachine(targetName)
            }
            guard target.cert.can.contains(.exit) && !target.cert.can.contains(.revoked) else {
                throw MeshError.notExit(target.cert.name)
            }
            guard st.map.has(of: target.id, kind: .outOfIt, what: "") else {
                throw MeshError.notPermitted("this node may not use \(target.cert.name) as an exit")
            }
            var relayID: MeshID? = nil
            if let relayName, !relayName.isEmpty {
                guard let rel = st.map.findNode(namedOrID: relayName) else {
                    throw MeshError.noMachine(relayName)
                }
                guard rel.cert.can.contains(.relay) && !rel.cert.can.contains(.revoked) else {
                    throw MeshError.notPermitted("\(rel.cert.name) is not a relay")
                }
                relayID = rel.id
            }
            st.activeExitPeerID = target.id
            st.activeExitRelayID = relayID
        }
    }

    /// Opens a bidirectional stream to peer `to` for target `what` (`:port`, `udp::port`, `host:port`, `tsubasa:`, `:`, `ip:`).
    public func openStream(to peerID: MeshID, what: String, viaRelay relayID: MeshID? = nil, timeoutSeconds: Double = 8.0) throws -> TsubasaStream {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while true {
            if let relayID, relayID != .zero {
                ensureRelayedSession(to: peerID, via: relayID)
            }
            if let conn = getOrCreateTalk(for: peerID, viaRelay: relayID) {
                if let s = try? conn.open(addr: what) {
                    stateLock.withLock { st in
                        if let t = st.talks[peerID], t.conn === conn {
                            t.lastActiveAt = Date()
                        } else if let bt = st.besideTalks.values.first(where: { $0.conn === conn }) {
                            bt.lastActiveAt = Date()
                        }
                    }
                    return s
                }
            }
            if Date() >= deadline {
                throw StreamError.unavailable
            }
            Thread.sleep(forTimeInterval: 0.050)
        }
    }

    /// Sends a raw connectionless IPv4 packet (e.g. ICMP `ping`) to `peerID` over the cached `"ip:"` stream (`relay/adapter.go:sendWhole`).
    public func sendWholePacket(to peerID: MeshID, packet: Data) {
        guard packet.count >= 20, (packet[packet.startIndex] >> 4) == 4 else { return }
        let (adapterIP, meInside) = stateLock.withLock { ($0.adapterIP, $0.map.inside($0.map.selfID)) }
        var rewritten = packet
        let srcIP = MeshIP(bytes: Data(rewritten[(rewritten.startIndex + 12)..<(rewritten.startIndex + 16)]))
        if srcIP == adapterIP, let meInside {
            MeshWireHelpers.rewriteIPv4Address(in: &rewritten, offset: 12, newIP: meInside)
        }
        let finalPkt = rewritten

        let (box, shouldOpen): (WholeStreamBox, Bool) = stateLock.withLock { st in
            let b: WholeStreamBox
            if let existing = st.wholeStreams[peerID] {
                b = existing
            } else {
                b = WholeStreamBox()
                st.wholeStreams[peerID] = b
            }
            let openNow = b.lock.withLock { ws -> Bool in
                if ws.closed { return false }
                ws.lastActive = Date()
                if ws.stream != nil { return false }
                if ws.pending.count >= 64 { ws.pending.removeFirst() }
                ws.pending.append(finalPkt)
                if ws.opening { return false }
                ws.opening = true
                return true
            }
            return (b, openNow)
        }

        if shouldOpen {
            acceptQueue.async { [weak self] in
                guard let self else { return }
                guard let stream = try? self.openStream(to: peerID, what: "ip:", timeoutSeconds: 8.0) else {
                    self.stateLock.withLock { st in
                        if st.wholeStreams[peerID] === box { st.wholeStreams.removeValue(forKey: peerID) }
                    }
                    box.lock.withLock { ws in
                        ws.opening = false
                        ws.closed = true
                        ws.pending.removeAll()
                    }
                    return
                }
                self.attachAndRunWholeStream(peerID: peerID, box: box, stream: stream)
            }
            return
        }

        let liveStream: (TsubasaStream, [Data])? = box.lock.withLock { ws in
            guard let s = ws.stream, !ws.closed else { return nil }
            ws.lastActive = Date()
            guard let pieces = MeshDatagramCodec.encode(finalPkt, maxDatagram: 1000, nextSeq: &ws.seq) else { return nil }
            return (s, pieces)
        }
        if let (s, pieces) = liveStream {
            for piece in pieces {
                try? s.sendDatagram(piece)
            }
        }
    }

    private func attachAndRunWholeStream(peerID: MeshID, box: WholeStreamBox, stream: TsubasaStream) {
        let initialBatch: [Data] = box.lock.withLock { ws in
            ws.opening = false
            ws.stream = stream
            ws.lastActive = Date()
            let queued = ws.pending
            ws.pending.removeAll()
            var encoded: [Data] = []
            for p in queued {
                if let pieces = MeshDatagramCodec.encode(p, maxDatagram: 1000, nextSeq: &ws.seq) {
                    encoded.append(contentsOf: pieces)
                }
            }
            return encoded
        }
        for piece in initialBatch {
            if (try? stream.sendDatagram(piece)) == nil { break }
        }

        var reasm = MeshDatagramCodec.Reassembler()
        while let raw = try? stream.readDatagram(timeoutSeconds: 120.0), !raw.isEmpty {
            box.lock.withLock { $0.lastActive = Date() }
            if let pkt = reasm.push(raw) {
                deliverWholePacket(from: peerID, rawPacket: pkt)
            }
        }
        stream.close()
        box.lock.withLock { ws in
            if ws.stream === stream {
                ws.stream = nil
                ws.closed = true
            }
            ws.pending.removeAll()
        }
        stateLock.withLock { st in
            if st.wholeStreams[peerID] === box {
                st.wholeStreams.removeValue(forKey: peerID)
            }
        }
    }

    /// Ensures a `TypeVia` relayed session to `peerID` strictly via `relayID` exists (for forced `BY>NAME.internal` exits).
    private func ensureRelayedSession(to peerID: MeshID, via relayID: MeshID) {
        let dialPSK: Data? = stateLock.withLock { st in
            let hasLive = (st.peerSessions[peerID] ?? []).contains { $0.relayBy == relayID && !$0.link.isSilent }
            if hasLive { return nil }
            let dk = DialKey(peerID: peerID, relayBy: relayID)
            if let pd = st.pendingDials[dk], Date().timeIntervalSince(pd.lastSentAt) < 1.5 {
                return nil
            }
            return st.map.shared(with: peerID)
        }
        if let psk = dialPSK {
            initiateDial(peerID: peerID, psk: psk, addrs: [], relayBy: relayID)
        }
    }

    /// Fetches discovered services (`Things`) from peer `to` over the `:` stream.
    public func fetchThings(of peerID: MeshID, timeoutSeconds: Double = 6.0) throws -> [MeshThing] {
        let isSelf = stateLock.withLock { $0.map.selfID == peerID }
        if isSelf {
            let ip = stateLock.withLock { $0.adapterIP.description }
            return thingsFinder.discover(adapterIP: ip)
        }
        let s = try openStream(to: peerID, what: MeshHTTPClient.thingsAddr, timeoutSeconds: timeoutSeconds)
        defer { s.close() }
        var raw = Data()
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while raw.count < (1 << 20) {
            let rem = deadline.timeIntervalSinceNow
            if rem <= 0 { break }
            do {
                let chunk = try s.read(maxBytes: 16384, timeoutSeconds: min(rem, 2.0))
                if chunk.isEmpty { break }
                raw.append(chunk)
            } catch {
                break
            }
        }
        return (try? JSONDecoder().decode([MeshThing].self, from: raw)) ?? []
    }

    /// Performs an HTTP/1.1 remote management request to peer `to` over `tsubasa:`.
    public func remoteRequest(
        to peerID: MeshID,
        method: String,
        path: String,
        body: Data? = nil,
        timeoutSeconds: Double = 15.0
    ) throws -> MeshHTTPResponse {
        try MeshHTTPClient.request(
            openStream: { what in try self.openStream(to: peerID, what: what, timeoutSeconds: 8.0) },
            method: method,
            path: path,
            body: body,
            timeoutSeconds: timeoutSeconds
        )
    }

    /// Builds a complete JSON-serializable snapshot of this Mesh network.
    public func snapshot(sharedID: String? = nil) -> MeshStatusSnapshot {
        stateLock.withLock { st in
            let now = Date()
            let m = st.map
            let me = m.node(m.selfID)
            let stateStr: String
            if m.isLate(now: now) {
                stateStr = "late"
            } else if !m.isIn {
                stateStr = "coming"
            } else if me?.cert.can.contains(.revoked) == true {
                stateStr = "out"
            } else {
                stateStr = "in"
            }

            let nodes = m.allNodes()
            var namesByID: [MeshID: String] = [:]
            for n in nodes { namesByID[n.id] = n.cert.name }
            let losses = lossesLocked(&st, now: now)

            var peerSnaps: [MeshPeerSnapshot] = []
            var insideCIDRs: [String] = []
            let iso = ISO8601DateFormatter()

            for n in nodes {
                let isSelf = (n.id == m.selfID)
                let activeSess = bestSessionLocked(&st, for: n.id)
                let online = isSelf || (activeSess != nil)
                let direct = isSelf || (activeSess?.isDirect ?? false)
                let viaRelayName: String? = activeSess?.relayBy.map { namesByID[$0] ?? $0.hexString }
                let rttMs: Double = {
                    if let s = activeSess {
                        let r = s.link.minRTTSeconds() * 1000.0
                        return r > 0 ? r : s.link.handshakeRTTSeconds() * 1000.0
                    }
                    return m.way(from: m.selfID, to: n.id)?.rttMs ?? 0
                }()
                let loss = activeSess?.link.inboundLoss() ?? m.way(from: m.selfID, to: n.id)?.loss ?? 0
                let linksSrc = isSelf ? m.currentLinks() : n.said.links
                let linkSnaps: [MeshLinkSnapshot] = linksSrc.map { l in
                    let byName = isSelf ? (bestSessionLocked(&st, for: l.to)?.relayBy.map { namesByID[$0] ?? $0.hexString }) : nil
                    return MeshLinkSnapshot(
                        to: l.to.hexString,
                        name: namesByID[l.to] ?? l.to.hexString,
                        rttMs: l.rttMs,
                        loss: l.loss,
                        rateMbps: l.rate * 8.0 / 1_000_000.0,
                        via: l.via,
                        by: byName
                    )
                }
                let onlyGivens = n.cert.only.map { MeshGiven(of: namesByID[$0.of] ?? $0.of.hexString, what: $0.what) }
                var atAll = n.cert.at.map(\.description)
                for p in n.said.at where !atAll.contains(p.addr.description) {
                    atAll.append(p.addr.description)
                }
                if !isSelf, let insideIP = n.inside, !n.cert.can.contains(.revoked) {
                    insideCIDRs.append("\(insideIP.description)/32")
                    for p in n.cert.behind {
                        insideCIDRs.append(p.description)
                    }
                }
                peerSnaps.append(MeshPeerSnapshot(
                    id: n.id.hexString,
                    name: n.cert.name,
                    can: n.cert.can.stringValue,
                    rank: n.cert.rank,
                    by: namesByID[n.cert.by] ?? (n.cert.by == .zero ? "owner" : n.cert.by.hexString),
                    inside: n.inside?.description ?? "",
                    behind: n.cert.behind.map(\.description),
                    signedAt: n.cert.at.map(\.description),
                    at: atAll,
                    runs: n.said.runs,
                    said: n.said.version,
                    online: online,
                    direct: direct,
                    viaRelay: viaRelayName,
                    rttMs: rttMs,
                    loss: loss,
                    guest: n.cert.isGuest,
                    only: onlyGivens,
                    links: linkSnaps,
                    isSelf: isSelf,
                    sharedID: sharedID,
                    lost: isSelf ? nil : losses[n.id]
                ))
            }

            let invSnaps: [MeshInvitationSnapshot] = m.invitations(now: now).map { inv in
                MeshInvitationSnapshot(
                    id: inv.id.hexString,
                    can: inv.cert.can.stringValue,
                    until: iso.string(from: inv.cert.until),
                    guest: inv.cert.isGuest,
                    only: inv.cert.only.map { MeshGiven(of: namesByID[$0.of] ?? $0.of.hexString, what: $0.what) },
                    lost: losses[inv.id]
                )
            }

            let selfLost: String? = !m.isIn ? losses.values.first : nil

            var exitLabel = ""
            if let exitID = st.activeExitPeerID {
                let toName = namesByID[exitID] ?? exitID.hexString
                if let byID = st.activeExitRelayID {
                    let byName = namesByID[byID] ?? byID.hexString
                    exitLabel = "\(byName)>\(toName).internal"
                } else {
                    exitLabel = "\(toName).internal"
                }
            }

            return MeshStatusSnapshot(
                state: stateStr,
                selfID: m.selfID.hexString,
                selfName: me?.cert.name ?? "",
                selfInside: me?.inside?.description ?? "",
                digest: m.digest.hexString,
                networkLine: m.network.lineString,
                findEnabled: st.findEnabled,
                activeExit: exitLabel,
                handedOnBytes: st.handedOnBytes,
                mapSent: st.mapSent,
                nodes: peerSnaps,
                invitations: invSnaps,
                shared: [],
                insideCIDRs: Array(Set(insideCIDRs)).sorted(),
                selfLost: selfLost
            )
        }
    }

    // MARK: - Internal Peer Key Management & Maintenance Loop

    private func rebuildPeerKeys() {
        let staleTalks: [TalkBox] = stateLock.withLock { st in
            let now = Date()
            let m = st.map
            var desired: [MeshID: Data] = [:]
            for n in m.allNodes() where n.id != m.selfID {
                if let psk = m.shared(with: n.id) { desired[n.id] = psk }
            }
            for inv in m.invitations(now: now) {
                if let psk = m.shared(with: inv.id) { desired[inv.id] = psk }
            }
            for (oid, psk) in m.outs(now: now) where desired[oid] == nil {
                desired[oid] = psk
            }

            // Update responders map
            var nextResp: [MeshID: (psk: Data, obfs: Obfuscator, short: ShortObfuscator, resp: TsubasaResponder)] = [:]
            for (pid, psk) in desired {
                if let existing = st.responders[pid], existing.psk == psk {
                    nextResp[pid] = existing
                } else if let resp = try? TsubasaResponder(psk: psk, caps: Self.meshCaps) {
                    let obf = Obfuscator(psk: psk, mode: .plain)
                    nextResp[pid] = (psk, obf, obf.short(), resp)
                }
            }
            st.responders = nextResp

            // Drop sessions & pending dials whose PSK changed (e.g. invitation door.key -> permanent self.key after enter())
            // or whose peer was removed/unshared.
            var closedTalks: [TalkBox] = []
            for (pid, list) in st.peerSessions {
                let wantPSK = desired[pid]
                var kept: [PeerSession] = []
                for s in list {
                    if let wantPSK, s.psk == wantPSK {
                        kept.append(s)
                    } else {
                        st.sessionsBySID.removeValue(forKey: s.link.id)
                    }
                }
                if kept.isEmpty {
                    st.peerSessions.removeValue(forKey: pid)
                    if let tb = st.talks.removeValue(forKey: pid) {
                        closedTalks.append(tb)
                    }
                    m.down(pid, now: now)
                } else if kept.count != list.count {
                    st.peerSessions[pid] = kept
                }
            }
            for (dk, pending) in st.pendingDials {
                if desired[dk.peerID] != pending.psk {
                    st.pendingDials.removeValue(forKey: dk)
                }
            }
            return closedTalks
        }
        for tb in staleTalks {
            tb.conn.close()
        }
    }

    private func flushDueMapsNow() {
        let now = Date()
        let outWires: [(Data, PeerSession)] = stateLock.withLock { st in
            var wires: [(Data, PeerSession)] = []
            let dueOuts = st.map.due(now: now) { _ in FrameCodec.mapRoom }
            for out in dueOuts {
                guard let s = bestSessionLocked(&st, for: out.to) else { continue }
                let msgs = Self.unpackLengthPrefixed(out.msgs)
                if !msgs.isEmpty, let wire = try? s.link.encodeMap(msgs) {
                    wires.append((wire, s))
                    st.mapSent &+= 1
                }
            }
            return wires
        }
        for (wire, sess) in outWires {
            sendSealed(wire, on: sess)
        }
    }

    private func bestSessionLocked(_ st: inout State, for peerID: MeshID) -> PeerSession? {
        guard let list = st.peerSessions[peerID], !list.isEmpty else { return nil }
        let makes = shouldInitiateLocked(&st, peerID: peerID)
        var best: PeerSession?
        var bestScore = -1
        for s in list.reversed() where !s.link.isSilent {
            var score = s.isDirect ? 2 : 0
            if s.mine == makes { score += 1 }
            if !s.link.isPQPending {
                score += 4
                if s.peerHasSaidHave { score += 4 }
            }
            if score > bestScore {
                bestScore = score
                best = s
            }
        }
        return best ?? list.last
    }

    private func shouldInitiateLocked(_ st: inout State, peerID: MeshID) -> Bool {
        let me = st.map.node(st.map.asID)
        let peer = st.map.node(peerID)
        let myPublic = !(me?.cert.at.isEmpty ?? true)
        let peerPublic = !(peer?.cert.at.isEmpty ?? true)
        if myPublic != peerPublic {
            return !myPublic // NATted node initiates to public node
        }
        return st.map.asID < peerID
    }

    private func halfLocked(_ st: inout State, for peerID: MeshID) -> UInt32 {
        if let h = st.halves[peerID] { return h }
        let h = UInt32.random(in: 1...UInt32.max)
        st.halves[peerID] = h
        return h
    }

    private struct TickWork {
        var openDoor: Bool = false
        var toSend: [(Data, PeerSession)] = []
        var knocks: [MeshAddrPort] = []
        var dialJobs: [(MeshID, Data, [MeshAddrPort], MeshID?)] = []
        var dhtLookPeers: [MeshID] = []
        var dhtAgainPeers: [MeshID] = []
        var dhtLeavePeers: [MeshID] = []
        var shouldKeepMap: MeshMap? = nil
        var expiredTalks: [TalkBox] = []
    }

    /// Discovers this machine's local outbound IP paired with `door.localPort` via a non-sending UDP `connect` (`relay/mesh.go:atHome`).
    private func localDoorPlace(ipv6: Bool) -> (addr: MeshAddrPort, isPublic: Bool)? {
        let port = door.localPort
        guard port > 0 else { return nil }
        let fam = ipv6 ? AF_INET6 : AF_INET
        let fd = Darwin.socket(fam, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        if let ifIdx = bindInterfaceIndex?(), ifIdx > 0 {
            var idx = ifIdx
            if ipv6 {
                _ = Darwin.setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
            } else {
                _ = Darwin.setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
            }
        }

        if ipv6 {
            var dst = sockaddr_in6()
            dst.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            dst.sin6_family = sa_family_t(AF_INET6)
            dst.sin6_port = UInt16(9).bigEndian
            _ = "2001:db8::1".withCString { inet_pton(AF_INET6, $0, &dst.sin6_addr) }
            let rc = withUnsafePointer(to: &dst) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
            guard rc == 0 else { return nil }
            var local = sockaddr_in6()
            var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
            guard withUnsafeMutablePointer(to: &local, {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(fd, $0, &len) }
            }) == 0 else { return nil }
            let raw = withUnsafeBytes(of: local.sin6_addr) { Data($0) }
            guard let ip = MeshIP(bytes: raw), !ip.isUnspecified, !ip.isLoopback else { return nil }
            return (MeshAddrPort(ip: ip, port: port), ip.isPubliclyReachable)
        } else {
            var dst = sockaddr_in()
            dst.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            dst.sin_family = sa_family_t(AF_INET)
            dst.sin_port = UInt16(9).bigEndian
            _ = "192.0.2.1".withCString { inet_pton(AF_INET, $0, &dst.sin_addr) }
            let rc = withUnsafePointer(to: &dst) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard rc == 0 else { return nil }
            var local = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            guard withUnsafeMutablePointer(to: &local, {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(fd, $0, &len) }
            }) == 0 else { return nil }
            let ip = MeshIP(ipv4HostOrder: UInt32(bigEndian: local.sin_addr.s_addr))
            guard !ip.isUnspecified, !ip.isLoopback else { return nil }
            return (MeshAddrPort(ip: ip, port: port), ip.isPubliclyReachable)
        }
    }

    /// Computes this node's external reflexive `MeshPlace` (including `moves: true` for symmetric NAT),
    /// matching upstream `v313.70` `relay/door.go:doorAt()`.
    private func doorAtLocked(_ st: inout State) -> MeshPlace? {
        var all = Array(st.seenReflexive.values)
        if all.contains(where: { $0.ip.isPubliclyReachable }) {
            all.removeAll { !$0.ip.isPubliclyReachable }
        }
        if all.isEmpty {
            return st.dhtSeen
        }
        guard let (a, says, port) = MeshWireHelpers.agreed(all), says > 1 || says == all.count else {
            return nil
        }
        return MeshPlace(addr: a, seen: true, near: false, moves: says > 1 && port == 1)
    }

    /// Recomputes `st.myPlaces` (public NAT `Seen`/`Moves` + same-router LAN `Near` + global IPv6 `Seen`) and publishes into `MeshMap` (`relay/door.go:reach`).
    private func recomputePlacesLocked(_ st: inout State, now: Date) {
        var places: [MeshPlace] = []
        let me = st.map.node(st.map.selfID)
        let hasStaticAt = !(me?.cert.at.isEmpty ?? true)
        let near4 = localDoorPlace(ipv6: false)

        if !hasStaticAt {
            guard advertiseSeen else { return }
            if let seen = doorAtLocked(&st) {
                places.append(seen)
                if let near4, near4.addr.ip != seen.addr.ip, !near4.addr.ip.isLoopback {
                    places.append(MeshPlace(addr: near4.addr, seen: false, near: true))
                }
            } else if let near4, !near4.addr.ip.isLoopback {
                // Advertise LAN address immediately so same-Wi-Fi peers connect even before reflexive STUN/DHT completes.
                places.append(MeshPlace(addr: near4.addr, seen: false, near: true))
            }
            if let v6 = localDoorPlace(ipv6: true), v6.isPublic {
                places.append(MeshPlace(addr: v6.addr, seen: true, near: false))
            }
        } else if let near4, !near4.isPublic, !near4.addr.ip.isLoopback {
            places.append(MeshPlace(addr: near4.addr, seen: false, near: true))
        }

        if places != st.myPlaces {
            st.myPlaces = places
            st.map.setReached(places, now: now)
        }
    }

    /// Evaluates upstream `v313.70` `relay/find.go:losses()` diagnostics (`"network"` | `"other"` | `"routers"`).
    private func lossesLocked(_ st: inout State, now: Date) -> [MeshID: String] {
        var out: [MeshID: String] = [:]
        let myHas6 = st.myPlaces.contains { $0.addr.ip.isIPv6 }
        let myMoves = st.myPlaces.contains { $0.moves }
        for (id, mp) in st.missed {
            guard now.timeIntervalSince(mp.since) >= Self.lostAfterSeconds else { continue }
            if st.dhtAlone {
                out[id] = "network"
            } else if let found = st.dhtFound[id], !found.at.isEmpty,
                      (myMoves || found.at.contains(where: { $0.moves })),
                      !(myHas6 && found.at.contains(where: { $0.addr.ip.isIPv6 })) {
                out[id] = "routers"
            } else {
                out[id] = "other"
            }
        }
        return out
    }

    /// Upstream-parity `v313.70` `relay/find.go:misses()` scheduler for regular peers + invitations + 30s `again` checks.
    private func missesLocked(_ st: inout State, now: Date) -> (look: [MeshID], again: [MeshID], leave: [MeshID]) {
        guard st.findEnabled else {
            st.missed.removeAll()
            return ([], [], [])
        }
        let m = st.map
        let meets: (MeshID) -> Bool = { id in !(m.node(id)?.cert.at.isEmpty ?? true) }
        let selfRevoked = m.node(m.selfID)?.cert.can.contains(.revoked) == true
        var there = selfRevoked || m.isLate(now: now) || (!st.peerSessions.isEmpty && meets(m.selfID))
        for pid in st.peerSessions.keys where meets(pid) {
            there = true
            break
        }
        let may = m.allNodes().contains { meets($0.id) }

        var gone = Set<MeshID>()
        if !there {
            for n in m.allNodes() where n.id != m.selfID && !n.cert.can.contains(.revoked) {
                if st.peerSessions[n.id] == nil && m.shared(with: n.id) != nil {
                    gone.insert(n.id)
                }
            }
            for inv in m.invitations(now: now) {
                let ownsOrGuest = inv.cert.by == m.selfID || inv.cert.by == .zero || (inv.cert.isGuest && m.deal(a: m.selfID, b: inv.id))
                if ownsOrGuest && st.peerSessions[inv.id] == nil && m.shared(with: inv.id) != nil {
                    gone.insert(inv.id)
                }
            }
            for id in Array(gone) {
                for other in st.peerSessions.keys {
                    if m.way(from: other, to: id) != nil {
                        gone.remove(id)
                        break
                    }
                }
            }
        }

        for id in Array(st.missed.keys) where !gone.contains(id) {
            st.missed.removeValue(forKey: id)
        }

        var look: [MeshID] = []
        var again: [MeshID] = []
        var leave: [MeshID] = []
        for id in gone.sorted() {
            var mp = st.missed[id] ?? {
                let initNext = (may || !meetAddrsLocked(&st, peerID: id).isEmpty)
                    ? now.addingTimeInterval(Self.missedForSeconds)
                    : now
                return MissedPeer(since: now, next: initNext)
            }()
            if mp.next.timeIntervalSince(now) > Self.lookMostSeconds
                || mp.again.timeIntervalSince(now) > Self.lookMostSeconds
                || mp.until.timeIntervalSince(now) > Self.wordForSeconds {
                mp.since = now
                mp.next = now
                mp.again = now
                mp.until = now
            }
            let between = mp.near && !seldom
            let due = now >= mp.next
            if due || (between && now >= mp.again) {
                let againStep = min(max(now.timeIntervalSince(mp.since) / 1000.0, Self.lookAgainSeconds), Self.lookMostSeconds)
                mp.again = now.addingTimeInterval(againStep)
                if !due {
                    again.append(id)
                }
            }
            if due {
                let isInv = (m.node(id)?.cert.can.contains(.invited) == true) || !m.isIn
                let most = (isInv && now.timeIntervalSince(mp.since) < Self.lookMostSeconds) ? Self.lookSoonSeconds : Self.lookMostSeconds
                let step = min(max(now.timeIntervalSince(mp.since) / 4.0, Self.lookLeastSeconds), most)
                look.append(id)
                mp.next = now.addingTimeInterval(step)
            }
            if (due || mp.until != .distantPast) && (now >= mp.until || mp.leftPlaces != st.myPlaces) {
                leave.append(id)
                mp.leftPlaces = st.myPlaces
                mp.until = now.addingTimeInterval(Self.wordForSeconds)
            }
            st.missed[id] = mp
        }
        return (Array(look.prefix(Self.dhtLooksAt)), Array(again.prefix(Self.dhtLooksAt)), Array(leave.prefix(Self.dhtLooksAt)))
    }

    private func maintenanceTick() {
        let now = Date()
        let work: TickWork = stateLock.withLock { st in
            var w = TickWork()
            guard st.running else { return w }
            let m = st.map
            if !door.isOpen {
                let hasPeers = m.allNodes().count > 1 || !m.isIn
                let hasInv = !m.invitations(now: now).isEmpty
                let hasAt = !(m.node(m.selfID)?.cert.at.isEmpty ?? true)
                if hasPeers || hasInv || hasAt {
                    w.openDoor = true
                }
            } else if st.myPlaces.isEmpty {
                recomputePlacesLocked(&st, now: now)
            }

            // 1. Prune dead sessions (>30s silence, isSilent, or stalled >8s in PQ handshake)
            for (pid, list) in st.peerSessions {
                var alive: [PeerSession] = []
                for s in list {
                    let pqStalled = s.link.isPQPending && now.timeIntervalSince(s.createdAt) > TsubasaLink.pqTimeoutSeconds
                    let silent = s.link.isSilent || now.timeIntervalSince(s.lastRX) > 30.0 || pqStalled
                    if silent {
                        st.sessionsBySID.removeValue(forKey: s.link.id)
                    } else {
                        alive.append(s)
                    }
                }
                if alive.isEmpty {
                    st.peerSessions.removeValue(forKey: pid)
                    st.seenReflexive.removeValue(forKey: pid)
                    m.down(pid, now: now)
                } else {
                    st.peerSessions[pid] = alive
                }
            }

            // 2. Retransmit pending PQ KEM flights + keepalive / declarations / TypeMap gossip
            for (pid, list) in st.peerSessions {
                for s in list where s.link.isPQPending && s.mine {
                    if now.timeIntervalSince(s.lastPQTickAt) >= 0.5 {
                        s.lastPQTickAt = now
                        for f in s.link.pqTick() {
                            w.toSend.append((f, s))
                        }
                    }
                }
                guard let s = bestSessionLocked(&st, for: pid), !s.link.isPQPending else { continue }
                let digest = m.digestFor(pid)
                let half = halfLocked(&st, for: pid)
                s.link.sayHave(digest: digest.raw, half: half)

                let rttNs = Int64(max(s.link.minRTTSeconds(), s.link.handshakeRTTSeconds()) * 1e9)
                m.measured(MeshLink(to: pid, rttNs: rttNs, loss: s.link.inboundLoss(), rate: s.link.btlBwBytesPerSec(), via: !s.isDirect), now: now)

                for pkt in s.link.tell() {
                    w.toSend.append((pkt, s))
                }
                if now.timeIntervalSince(s.lastTX) >= 10.0 {
                    w.toSend.append((s.link.keepalive(), s))
                }
                // NAT hole-punching knock every 10s when relayed-only and active
                if !s.isDirect && !s.mine && now.timeIntervalSince(s.lastKnockAt) >= MeshWireHelpers.openEverySeconds {
                    s.lastKnockAt = now
                    w.knocks.append(contentsOf: meetAddrsLocked(&st, peerID: pid))
                }
            }

            let dueOuts = m.due(now: now) { _ in FrameCodec.mapRoom }
            for out in dueOuts {
                guard let s = bestSessionLocked(&st, for: out.to) else { continue }
                let msgs = Self.unpackLengthPrefixed(out.msgs)
                if !msgs.isEmpty, let wire = try? s.link.encodeMap(msgs) {
                    w.toSend.append((wire, s))
                    st.mapSent &+= 1
                }
            }

            // 3. Dial missing peers & DHT-discovered invitations concurrently across all direct/LAN/NAT endpoints + top relay via TypeVia
            let dialCandidates = m.allNodes() + m.invitations(now: now)
            for n in dialCandidates where n.id != m.selfID && !n.cert.can.contains(.revoked) {
                guard let psk = m.shared(with: n.id) else { continue }
                let isInvitation = n.cert.can.contains(.invited)
                let existingSessions = st.peerSessions[n.id] ?? []
                let hasDirect = existingSessions.contains { $0.isDirect }
                if hasDirect {
                    st.pendingDials.removeValue(forKey: DialKey(peerID: n.id, relayBy: nil))
                    continue
                }
                var directTargets: [MeshAddrPort] = []
                for a in reachedAddrs(for: n) + meetAddrsLocked(&st, peerID: n.id) where !directTargets.contains(a) {
                    directTargets.append(a)
                }
                if isInvitation && directTargets.isEmpty {
                    continue
                }
                if !directTargets.isEmpty {
                    let dk = DialKey(peerID: n.id, relayBy: nil)
                    let throttled = st.pendingDials[dk].map { now.timeIntervalSince($0.lastSentAt) < 2.0 } ?? false
                    if !throttled {
                        w.dialJobs.append((n.id, psk, Array(directTargets.prefix(4)), nil))
                    }
                }
                if !isInvitation && existingSessions.isEmpty, let relayID = bestRelaysLocked(&st, to: n.id).first {
                    let rk = DialKey(peerID: n.id, relayBy: relayID)
                    let throttled = st.pendingDials[rk].map { now.timeIntervalSince($0.lastSentAt) < 2.0 } ?? false
                    if !throttled {
                        w.dialJobs.append((n.id, psk, [], relayID))
                    }
                }
            }

            // 3b. Upstream-parity v313.70 DHT rendezvous (invitations + missed peers + 30s again checks)
            let (dhtLook, dhtAgain, dhtLeave) = missesLocked(&st, now: now)
            w.dhtLookPeers = dhtLook
            w.dhtAgainPeers = dhtAgain
            w.dhtLeavePeers = dhtLeave

            // 4. iOS Jetsam idle talk reaper (reap non-exit talks idle > 60s with 0 open streams)
            for (pid, tb) in st.talks {
                let isExit = (pid == st.activeExitPeerID)
                if !isExit && tb.conn.activeStreamCount <= 0 && now.timeIntervalSince(tb.lastActiveAt) >= Self.idleTalkReapSeconds {
                    st.talks.removeValue(forKey: pid)
                    w.expiredTalks.append(tb)
                }
            }

            // 5. Persist map immediately on cert change or debounced 60s on record change
            if m.signed != st.lastKeepSigned {
                st.lastKeepSigned = m.signed
                st.lastKeepDigest = m.digest
                st.keepDueAt = nil
                w.shouldKeepMap = m
            } else if m.digest != st.lastKeepDigest {
                if st.keepDueAt == nil {
                    st.keepDueAt = now.addingTimeInterval(60.0)
                }
                if let due = st.keepDueAt, now >= due {
                    st.lastKeepDigest = m.digest
                    st.keepDueAt = nil
                    w.shouldKeepMap = m
                }
            }
            return w
        }

        if work.openDoor {
            _ = try? door.ensureOpen()
            stateLock.withLock { st in
                recomputePlacesLocked(&st, now: now)
            }
        }
        for (wire, sess) in work.toSend {
            sendSealed(wire, on: sess)
        }
        for addr in work.knocks {
            _ = try? door.ensureOpen()
            door.send(MeshWireHelpers.randomKnockPacket(), to: addr)
        }
        for (pid, psk, addrs, relay) in work.dialJobs {
            initiateDial(peerID: pid, psk: psk, addrs: addrs, relayBy: relay)
        }
        for tb in work.expiredTalks {
            tb.conn.close()
        }
        if let mapToSave = work.shouldKeepMap {
            try? dir.keep(mapToSave)
        }
        if !work.dhtLookPeers.isEmpty || !work.dhtAgainPeers.isEmpty || !work.dhtLeavePeers.isEmpty {
            runDHTRendezvous(lookPeers: work.dhtLookPeers, againPeers: work.dhtAgainPeers, leavePeers: work.dhtLeavePeers)
        }
    }

    private func reachedAddrs(for n: MeshNode) -> [MeshAddrPort] {
        var out = n.cert.at
        // Upstream v314.03 (`relay/mesh.go:reachedAt`): owner-signed `cert.at` is trusted as written,
        // while self-reported `said.at` must be publicly routable (`open`: non-private, non-CGNAT, non-metadata).
        for p in n.said.at where !p.seen && !p.near && p.addr.ip.isPubliclyReachable && !out.contains(p.addr) {
            out.append(p.addr)
        }
        return out
    }

    private func outsideIPsLocked(_ st: inout State, for n: MeshNode?) -> [MeshIP] {
        guard let n else { return [] }
        var out: [MeshIP] = []
        for a in n.cert.at where !out.contains(a.ip) { out.append(a.ip) }
        for p in n.said.at where !p.near && !out.contains(p.addr.ip) { out.append(p.addr.ip) }
        return out
    }

    private func myOutsideIPsLocked(_ st: inout State) -> [MeshIP] {
        var mine = outsideIPsLocked(&st, for: st.map.node(st.map.selfID))
        for ap in st.seenReflexive.values where !mine.contains(ap.ip) { mine.append(ap.ip) }
        if let d = st.dhtSeen, !mine.contains(d.addr.ip) { mine.append(d.addr.ip) }
        return mine
    }

    /// Checks whether `ip` lies on the same active non-TUN LAN IPv4 subnet as this host.
    /// Prevents dropping same-Wi-Fi `Near` peers when one side has learned a public IP via DHT
    /// while the other side has not yet (or sits behind dual-WAN / CGNAT).
    private func isOnSameLocalSubnet(_ ip: MeshIP) -> Bool {
        guard ip.isIPv4, !ip.isLoopback, !ip.isPubliclyReachable,
              let targetU32 = ip.ipv4HostOrder else { return false }
        var ifap: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&ifap) == 0, let first = ifap {
            defer { freeifaddrs(ifap) }
            var cur: UnsafeMutablePointer<ifaddrs>? = first
            while let node = cur {
                let flags = Int32(node.pointee.ifa_flags)
                let name = String(cString: node.pointee.ifa_name)
                let isUp = (flags & IFF_UP) != 0 && (flags & IFF_LOOPBACK) == 0
                let isVirtual = name.hasPrefix("utun") || name.hasPrefix("lo") || name.hasPrefix("awdl") || name.hasPrefix("llw") || name.hasPrefix("anpi") || name.hasPrefix("gif") || name.hasPrefix("stf")
                if isUp && !isVirtual,
                   let sa = node.pointee.ifa_addr, sa.pointee.sa_family == sa_family_t(AF_INET),
                   let nm = node.pointee.ifa_netmask, nm.pointee.sa_family == sa_family_t(AF_INET) {
                    let ifIP = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                        UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
                    }
                    let mask = nm.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                        UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
                    }
                    if mask != 0 && (ifIP & mask) == (targetU32 & mask) {
                        return true
                    }
                }
                cur = node.pointee.ifa_next
            }
        }
        if let local = localDoorPlace(ipv6: false)?.addr.ip.ipv4HostOrder {
            return (local & 0xFFFF_FF00) == (targetU32 & 0xFFFF_FF00)
        }
        return false
    }

    /// Returns candidate NAT (`Seen`) and same-router LAN (`Near`) meeting addresses (`relay/door.go:meet`).
    /// Prefers same-router `Near` LAN addresses first so local Wi-Fi peers connect in <1ms without Hairpin NAT.
    private func meetAddrsLocked(_ st: inout State, peerID: MeshID) -> [MeshAddrPort] {
        let n = st.map.node(peerID)
        let reached = n.map { !reachedAddrs(for: $0).isEmpty } ?? false
        let mine = myOutsideIPsLocked(&st)
        let peerOut = outsideIPsLocked(&st, for: n)
        let sameFromNode = peerOut.contains { mine.contains($0) } || (mine.isEmpty && peerOut.isEmpty)

        var nearOut: [MeshAddrPort] = []
        var seenOut: [MeshAddrPort] = []
        if let n {
            for p in n.said.at {
                if p.near && (sameFromNode || isOnSameLocalSubnet(p.addr.ip)) {
                    if !nearOut.contains(p.addr) { nearOut.append(p.addr) }
                } else if p.seen && !reached {
                    if !seenOut.contains(p.addr) { seenOut.append(p.addr) }
                }
            }
        }
        if let found = st.dhtFound[peerID] {
            let foundOutside = found.at.filter { !$0.near }.map(\.addr.ip)
            let behindOne = foundOutside.contains { mine.contains($0) } || (mine.isEmpty && foundOutside.isEmpty)
            for p in found.at {
                if p.near && (behindOne || isOnSameLocalSubnet(p.addr.ip)) {
                    if !nearOut.contains(p.addr) { nearOut.append(p.addr) }
                } else if !p.near {
                    if !seenOut.contains(p.addr) { seenOut.append(p.addr) }
                }
            }
        }
        return nearOut + seenOut
    }

    /// Selects up to `maxWays = 2` relays ranked by `RTT_self_R + RTT_R_to + (Loss_self_R + Loss_R_to) * 100ms`.
    private func bestRelaysLocked(_ st: inout State, to target: MeshID) -> [MeshID] {
        var candidates: [(id: MeshID, cost: Double)] = []
        for n in st.map.allNodes() {
            guard n.id != target,
                  n.cert.can.contains(.relay),
                  !n.cert.can.contains(.revoked),
                  let directSess = (st.peerSessions[n.id] ?? []).first(where: { $0.isDirect }),
                  let hop2 = st.map.way(from: n.id, to: target),
                  !hop2.via else {
                continue
            }
            let rtt1 = max(directSess.link.minRTTSeconds(), directSess.link.handshakeRTTSeconds())
            let loss1 = directSess.link.inboundLoss()
            let rtt2 = Double(hop2.rttNs) / 1e9
            let cost = rtt1 + rtt2 + (loss1 + hop2.loss) * MeshWireHelpers.wayLossCostSeconds
            candidates.append((n.id, cost))
        }
        candidates.sort { $0.cost < $1.cost }
        return Array(candidates.prefix(MeshWireHelpers.maxWays).map(\.id))
    }

    // MARK: - Handshake Dialing, Inbound Demux & TypeVia Relay

    private func initiateDial(peerID: MeshID, psk: Data, addrs: [MeshAddrPort], relayBy: MeshID?) {
        guard let initr = try? TsubasaInitiator(psk: psk, caps: Self.meshCaps) else { return }
        guard let hello = try? initr.makeHello() else { return }
        let obfs = Obfuscator(psk: psk, mode: .plain)
        let pending = PendingDial(peerID: peerID, psk: psk, obfs: obfs, initiator: initr, targetAddrs: addrs, relayBy: relayBy)
        pending.lastSentAt = Date()
        stateLock.withLock { $0.pendingDials[DialKey(peerID: peerID, relayBy: relayBy)] = pending }

        if !addrs.isEmpty {
            _ = try? door.ensureOpen()
            let wrapped = obfs.wrap(hello)
            for addr in addrs {
                door.send(wrapped, to: addr)
            }
        } else if let relayBy {
            // Bare handshake inside TypeVia (`ViaToMaker = 0` from initiator -> relay -> responder).
            sendVia(relayID: relayBy, targetID: peerID, how: 0, bareDatagram: hello)
        }
    }

    private func sendSealed(_ wire: Data, on sess: PeerSession) {
        sess.lastTX = Date()
        if let relayID = sess.relayBy {
            // Bare datagram over TypeVia; responder sends with ViaToMaker, initiator sends without.
            let how: UInt8 = sess.mine ? 0 : FrameCodec.viaToMaker
            sendVia(relayID: relayID, targetID: sess.peerID, how: how, bareDatagram: wire)
        } else if let addr = sess.remoteAddr {
            let shaped = sess.shaper.wrap(wire)
            door.send(shaped, to: addr)
        }
    }

    @discardableResult
    private func sendVia(relayID: MeshID, targetID: MeshID, how: UInt8, bareDatagram: Data) -> Bool {
        let directRelay: PeerSession? = stateLock.withLock { st in
            (st.peerSessions[relayID] ?? []).first { $0.isDirect }
        }
        guard let directRelay,
              let viaWire = try? directRelay.link.encodeVia(node: targetID.raw, how: how, datagram: bareDatagram) else {
            return false
        }
        sendSealed(viaWire, on: directRelay)
        return true
    }

    private func handleDoorDatagram(_ pkt: Data, from: MeshAddrPort) {
        // 1. Check BEP 5/43/44 DHT packets first (bencoded dict starting with 'd').
        if let dht = dhtNode, !pkt.isEmpty, pkt[pkt.startIndex] == UInt8(ascii: "d"), dht.take(from: from, packet: pkt) {
            return
        }
        // Ignore 8..16B NAT hole-punching knock packets.
        if pkt.count < Obfuscator.overhead { return }

        // 2. Check existing sessions (try Cap312 short shaper first, then full obfs).
        let sessions = stateLock.withLock { Array($0.sessionsBySID.values) }
        for s in sessions where s.isDirect {
            if let inner = try? s.shaper.unwrap(pkt),
               inner.count >= 4 {
                let sid = (UInt32(inner[inner.startIndex]) << 24)
                    | (UInt32(inner[inner.startIndex + 1]) << 16)
                    | (UInt32(inner[inner.startIndex + 2]) << 8)
                    | UInt32(inner[inner.startIndex + 3])
                if sid == s.link.id {
                    s.remoteAddr = from
                    processSessionInner(inner, on: s)
                    return
                }
            }
        }

        // 3. Check pending outbound handshake replies.
        let pendings = stateLock.withLock { Array($0.pendingDials.values) }
        for p in pendings where p.relayBy == nil {
            if let inner = try? p.obfs.unwrap(pkt),
               let session = try? p.initiator.finish(response: inner) {
                completeOutboundSession(pending: p, session: session, remoteAddr: from, relayBy: nil)
                return
            }
        }

        // 4. Check inbound peer handshakes across known peer PSKs.
        let resps = stateLock.withLock { Array($0.responders) }
        for (pid, entry) in resps {
            if let inner = try? entry.obfs.unwrap(pkt), TsubasaCrypto.isInit(inner),
               let (responses, maybeSess) = try? entry.resp.acceptPieces(hello: inner, from: from.ip.description) {
                for r in responses {
                    door.send(entry.obfs.wrap(r), to: from)
                }
                if let sess = maybeSess {
                    completeInboundSession(peerID: pid, psk: entry.psk, obfs: entry.obfs, session: sess, remoteAddr: from, relayBy: nil)
                }
                return
            }
        }
    }

    private func handleInboundVia(from relayID: MeshID, node otherRaw: Data, how: UInt8, datagram: Data) {
        guard let otherID = MeshID(data: otherRaw) else { return }
        if (how & FrameCodec.viaPassedOn) == 0 {
            // Strict 1-hop blind relay forwarding (`relay/via.go`).
            let canForward = stateLock.withLock { st -> Bool in
                guard let me = st.map.node(st.map.selfID),
                      me.cert.can.contains(.relay),
                      !me.cert.can.contains(.revoked),
                      st.map.deal(a: relayID, b: otherID) else {
                    return false
                }
                return true
            }
            if canForward && sendVia(relayID: otherID, targetID: relayID, how: how | FrameCodec.viaPassedOn, bareDatagram: datagram) {
                stateLock.withLock { $0.handedOnBytes &+= UInt64(datagram.count) }
            }
            return
        }

        // Packet was relayed once (`ViaPassedOn` set) and is destined for US from `otherID` via `relayID`.
        let toMaker = (how & FrameCodec.viaToMaker) != 0
        if toMaker {
            // Deliver to our pending outbound dial or active initiator session.
            let pending = stateLock.withLock { $0.pendingDials[DialKey(peerID: otherID, relayBy: relayID)] }
            if let p = pending, let sess = try? p.initiator.finish(response: datagram) {
                completeOutboundSession(pending: p, session: sess, remoteAddr: nil, relayBy: relayID)
                return
            }
            if datagram.count >= 4 {
                let sid = (UInt32(datagram[datagram.startIndex]) << 24)
                    | (UInt32(datagram[datagram.startIndex + 1]) << 16)
                    | (UInt32(datagram[datagram.startIndex + 2]) << 8)
                    | UInt32(datagram[datagram.startIndex + 3])
                if let sess = stateLock.withLock({ $0.sessionsBySID[sid] }), sess.peerID == otherID {
                    processSessionInner(datagram, on: sess)
                }
            }
        } else {
            // Inbound from initiator `otherID` via `relayID` -> server/responder side.
            if TsubasaCrypto.isInit(datagram) {
                if let entry = stateLock.withLock({ $0.responders[otherID] }),
                   let (responses, maybeSess) = try? entry.resp.acceptPieces(hello: datagram, from: "via:\(relayID.hexString)") {
                    for r in responses {
                        sendVia(relayID: relayID, targetID: otherID, how: FrameCodec.viaToMaker, bareDatagram: r)
                    }
                    if let sess = maybeSess {
                        completeInboundSession(peerID: otherID, psk: entry.psk, obfs: entry.obfs, session: sess, remoteAddr: nil, relayBy: relayID)
                    }
                }
            } else if datagram.count >= 4 {
                let sid = (UInt32(datagram[datagram.startIndex]) << 24)
                    | (UInt32(datagram[datagram.startIndex + 1]) << 16)
                    | (UInt32(datagram[datagram.startIndex + 2]) << 8)
                    | UInt32(datagram[datagram.startIndex + 3])
                if let sess = stateLock.withLock({ $0.sessionsBySID[sid] }), sess.peerID == otherID {
                    processSessionInner(datagram, on: sess)
                }
            }
        }
    }

    private func completeOutboundSession(pending: PendingDial, session: TsubasaSession, remoteAddr: MeshAddrPort?, relayBy: MeshID?) {
        let baseWire = relayBy == nil ? 1360 : (1360 - MeshWireHelpers.wayRoom)
        let maxWire = max(PathReach.reachMin, baseWire)
        guard let link = try? TsubasaLink(session: session, maxWire: maxWire) else { return }
        let shaper: any WireShaper = session.hasCapability(TsubasaCrypto.cap312) ? pending.obfs.short() : pending.obfs
        link.setObfsOverhead(relayBy == nil ? shaper.overhead : 0)
        link.setPathByWay(0, isRelay: relayBy != nil)
        link.wantReports(PathSet.reportEverySeconds)
        link.setHandshakeRTT(Date().timeIntervalSince(pending.startedAt))

        let ps = PeerSession(peerID: pending.peerID, psk: pending.psk, mine: true, link: link, shaper: shaper, remoteAddr: remoteAddr, relayBy: relayBy)
        let initWires: [Data] = stateLock.withLock { st in
            st.pendingDials.removeValue(forKey: DialKey(peerID: pending.peerID, relayBy: relayBy))
            st.sessionsBySID[link.id] = ps
            st.peerSessions[pending.peerID, default: []].append(ps)
            st.map.up(pending.peerID, now: Date())
            let digest = st.map.digestFor(pending.peerID)
            let half = halfLocked(&st, for: pending.peerID)
            link.sayHave(digest: digest.raw, half: half)
            return link.tell()
        }
        if let pqFrames = try? link.pqInitiate(), !pqFrames.isEmpty {
            for f in pqFrames { sendSealed(f, on: ps) }
        } else {
            for w in initWires { sendSealed(w, on: ps) }
        }
        onMapChanged?()
    }

    private func completeInboundSession(peerID: MeshID, psk: Data, obfs: Obfuscator, session: TsubasaSession, remoteAddr: MeshAddrPort?, relayBy: MeshID?) {
        let baseWire = relayBy == nil ? 1360 : (1360 - MeshWireHelpers.wayRoom)
        let maxWire = max(PathReach.reachMin, baseWire)
        guard let link = try? TsubasaLink(session: session, maxWire: maxWire) else { return }
        let shaper: any WireShaper = session.hasCapability(TsubasaCrypto.cap312) ? obfs.short() : obfs
        link.setObfsOverhead(relayBy == nil ? shaper.overhead : 0)
        link.setPathByWay(0, isRelay: relayBy != nil)
        link.wantReports(PathSet.reportEverySeconds)
        if let remoteAddr {
            link.sayFrom(ip: remoteAddr.ip.bytes, port: remoteAddr.port)
        }

        let ps = PeerSession(peerID: peerID, psk: psk, mine: false, link: link, shaper: shaper, remoteAddr: remoteAddr, relayBy: relayBy)
        let initWires: [Data] = stateLock.withLock { st in
            st.sessionsBySID[link.id] = ps
            st.peerSessions[peerID, default: []].append(ps)
            st.map.up(peerID, now: Date())
            let digest = st.map.digestFor(peerID)
            let half = halfLocked(&st, for: peerID)
            link.sayHave(digest: digest.raw, half: half)
            return link.tell()
        }
        for w in initWires { sendSealed(w, on: ps) }
        onMapChanged?()
    }

    private func processSessionInner(_ inner: Data, on ps: PeerSession) {
        let wasPQPending = ps.link.isPQPending
        guard let (path, events) = try? ps.link.decodeWithPath(inner) else { return }
        ps.lastRX = Date()
        let now = Date()

        for ev in events {
            switch ev {
            case .reply(let frames):
                for f in frames { sendSealed(f, on: ps) }

            case .answer(let p):
                if let rep = ps.link.tellOn(path: p) {
                    sendSealed(rep, on: ps)
                }

            case .have(let digestRaw, let peerHalf):
                guard let d = MeshDigest(data: digestRaw) else { continue }
                let (enteredNow, existingTalk) = stateLock.withLock { st -> (Bool, TalkBox?) in
                    let wasIn = st.map.isIn
                    ps.peerHaveDigest = d
                    ps.peerHalf = peerHalf
                    ps.peerHasSaidHave = true
                    // Upstream `neighbour.other()` (`relay/mesh.go:636`): if the peer just spoke
                    // `FieldHave` on `ps`, prune any older silent/stale session so traffic switches
                    // immediately instead of blackholing into a dead session for 30s.
                    if let curList = st.peerSessions[ps.peerID], curList.count > 1 {
                        var kept: [PeerSession] = []
                        for s in curList {
                            let staleOther = (s !== ps)
                                && (ps.isDirect || !s.isDirect)
                                && (now.timeIntervalSince(s.lastRX) >= 3.0 || s.link.isPQPending)
                            if staleOther {
                                st.sessionsBySID.removeValue(forKey: s.link.id)
                            } else {
                                kept.append(s)
                            }
                        }
                        if kept.count != curList.count {
                            st.peerSessions[ps.peerID] = kept
                        }
                    }
                    st.map.have(from: ps.peerID, digest: d, now: now)
                    let justEntered = !wasIn && st.map.isIn
                    // If an existing talk has a mismatched token (peer restarted), tear it down so it re-establishes cleanly.
                    let expectedTok = MeshWireHelpers.talkToken(
                        selfID: st.map.selfID,
                        peerID: ps.peerID,
                        selfHalf: halfLocked(&st, for: ps.peerID),
                        peerHalf: peerHalf
                    )
                    if let cur = st.talks[ps.peerID], cur.token != expectedTok {
                        st.talks.removeValue(forKey: ps.peerID)
                        return (justEntered, cur)
                    }
                    return (justEntered, nil)
                }
                existingTalk?.conn.close()
                if enteredNow {
                    rebuildPeerKeys()
                    onMapChanged?()
                }
                // Immediately flush any due map sync frames.
                ioQueue.async { [weak self] in self?.maintenanceTick() }

            case .from(let ipBytes, let port):
                if advertiseSeen, let ip = MeshIP(bytes: ipBytes), ip.isIPv4 {
                    stateLock.withLock { st in
                        st.seenReflexive[ps.peerID] = MeshAddrPort(ip: ip, port: port)
                        recomputePlacesLocked(&st, now: now)
                    }
                }

            case .map(let msgs):
                let changed = stateLock.withLock { st -> Bool in
                    let wasIn = st.map.isIn
                    let ch = (try? st.map.hear(from: ps.peerID, messages: msgs, now: now)) ?? false
                    if !wasIn && st.map.isIn { return true }
                    return ch
                }
                if changed {
                    // Flush any due TypeMap frames (e.g. newly admitted peer's Cert) BEFORE tearing down stale-PSK sessions!
                    flushDueMapsNow()
                    rebuildPeerKeys()
                    onMapChanged?()
                    ioQueue.async { [weak self] in self?.maintenanceTick() }
                }

            case .via(let node, let how, let dgram):
                handleInboundVia(from: ps.peerID, node: node, how: how, datagram: dgram)

            case .stream(let token, let data):
                if let conn = receiveTalk(for: ps.peerID, token: token, session: ps) {
                    conn.receive(data, path: path)
                }

            case .data(let payload, _, _):
                // CapDatagramPacket direct UDP stream datagram demux (`0x01 | token | streamID | payload`).
                if let dg = DatagramPacketCodec.decode(payload),
                   let conn = receiveTalk(for: ps.peerID, token: dg.token, session: ps) {
                    conn.deliverDatagram(streamID: dg.streamID, payload: dg.payload)
                }

            default:
                break
            }
        }

        // Emit initial FieldHave & RTT-seeding keepalive AFTER `.reply` KEM frames have been sent!
        if wasPQPending && !ps.link.isPQPending {
            for w in ps.link.tell() { sendSealed(w, on: ps) }
            if !ps.sentPostPQKeepalive {
                ps.sentPostPQKeepalive = true
                sendSealed(ps.link.keepalive(), on: ps)
            }
        }
    }

    // MARK: - Lazy Bidirectional StreamConn Talks (`relay/talk.go`, `relay/asked.go`)

    private struct TalkSpec {
        let peerID: MeshID
        let token: UInt32
        let isClient: Bool
        let isBeside: Bool
        let isExit: Bool
        let forcedRelayBy: MeshID?
        let peerHalf: UInt32
        let overhead: Int
    }

    private func getOrCreateTalk(for peerID: MeshID, viaRelay: MeshID? = nil) -> StreamConn? {
        enum Lookup {
            case existing(TalkBox)
            case create(TalkSpec)
            case unavailable
        }
        let lookup: Lookup = stateLock.withLock { st in
            guard st.map.isIn, st.map.knows(peerID), let wantPSK = st.map.shared(with: peerID) else { return .unavailable }
            if let viaRelay, viaRelay != .zero {
                guard let relaySess = (st.peerSessions[peerID] ?? []).last(where: { $0.relayBy == viaRelay && !$0.link.isSilent && $0.psk == wantPSK }) else {
                    return .unavailable
                }
                if let existing = st.besideTalks.values.first(where: { $0.peerID == peerID && $0.forcedRelayBy == viaRelay }) {
                    existing.lastActiveAt = Date()
                    return .existing(existing)
                }
                let tok = MeshWireHelpers.besideToken(half: halfLocked(&st, for: peerID))
                return .create(TalkSpec(peerID: peerID, token: tok, isClient: true, isBeside: true, isExit: true, forcedRelayBy: viaRelay, peerHalf: relaySess.peerHalf, overhead: relaySess.link.streamOverhead()))
            }
            guard let sess = bestSessionLocked(&st, for: peerID), sess.psk == wantPSK else { return .unavailable }
            if let existing = st.talks[peerID] {
                existing.lastActiveAt = Date()
                return .existing(existing)
            }
            guard sess.peerHasSaidHave else { return .unavailable }
            let selfHalf = halfLocked(&st, for: peerID)
            let tok = MeshWireHelpers.talkToken(selfID: st.map.selfID, peerID: peerID, selfHalf: selfHalf, peerHalf: sess.peerHalf)
            let isClient = st.map.selfID < peerID
            let isExit = (peerID == st.activeExitPeerID)
            return .create(TalkSpec(peerID: peerID, token: tok, isClient: isClient, isBeside: false, isExit: isExit, forcedRelayBy: nil, peerHalf: sess.peerHalf, overhead: sess.link.streamOverhead()))
        }

        switch lookup {
        case .unavailable:
            return nil
        case .existing(let box):
            return box.conn
        case .create(let spec):
            // Construct StreamConn OUTSIDE stateLock because StreamConn.init synchronously invokes config.path()!
            let candidate = buildTalk(spec: spec)
            let (winner, won): (TalkBox, Bool) = stateLock.withLock { st in
                if spec.isBeside {
                    let k = TalkKey(peerID: spec.peerID, token: spec.token)
                    if let cur = st.besideTalks[k] { return (cur, false) }
                    st.besideTalks[k] = candidate
                    return (candidate, true)
                } else {
                    if let cur = st.talks[spec.peerID], cur.token == spec.token { return (cur, false) }
                    st.talks[spec.peerID] = candidate
                    return (candidate, true)
                }
            }
            if won {
                startAcceptLoop(for: winner)
            } else {
                candidate.conn.close()
            }
            return winner.conn
        }
    }

    private func receiveTalk(for peerID: MeshID, token: UInt32, session: PeerSession) -> StreamConn? {
        enum Lookup {
            case existing(TalkBox)
            case create(TalkSpec)
            case unavailable
        }
        let lookup: Lookup = stateLock.withLock { st in
            // Upstream v313.43: ignore streams on temporary invitation sessions even after this node enters.
            guard st.map.isIn, let wantPSK = st.map.shared(with: peerID), session.psk == wantPSK else {
                return .unavailable
            }
            if MeshWireHelpers.isBeside(token) {
                let k = TalkKey(peerID: peerID, token: token)
                if let existing = st.besideTalks[k] {
                    existing.lastActiveAt = Date()
                    return .existing(existing)
                }
                guard st.map.knows(peerID) else { return .unavailable }
                return .create(TalkSpec(peerID: peerID, token: token, isClient: false, isBeside: true, isExit: false, forcedRelayBy: session.relayBy, peerHalf: session.peerHalf, overhead: session.link.streamOverhead()))
            }
            if let existing = st.talks[peerID], existing.token == token {
                existing.lastActiveAt = Date()
                return .existing(existing)
            }
            guard st.map.knows(peerID), session.peerHasSaidHave else { return .unavailable }
            let expected = MeshWireHelpers.talkToken(
                selfID: st.map.selfID,
                peerID: peerID,
                selfHalf: halfLocked(&st, for: peerID),
                peerHalf: session.peerHalf
            )
            guard token == expected else { return .unavailable }
            let isClient = st.map.selfID < peerID
            let isExit = (peerID == st.activeExitPeerID)
            return .create(TalkSpec(peerID: peerID, token: token, isClient: isClient, isBeside: false, isExit: isExit, forcedRelayBy: nil, peerHalf: session.peerHalf, overhead: session.link.streamOverhead()))
        }

        switch lookup {
        case .unavailable:
            return nil
        case .existing(let box):
            return box.conn
        case .create(let spec):
            let candidate = buildTalk(spec: spec)
            let (winner, won): (TalkBox, Bool) = stateLock.withLock { st in
                if spec.isBeside {
                    let k = TalkKey(peerID: spec.peerID, token: spec.token)
                    if let cur = st.besideTalks[k] { return (cur, false) }
                    st.besideTalks[k] = candidate
                    return (candidate, true)
                } else {
                    if let cur = st.talks[spec.peerID], cur.token == spec.token { return (cur, false) }
                    st.talks[spec.peerID] = candidate
                    return (candidate, true)
                }
            }
            if won {
                startAcceptLoop(for: winner)
            } else {
                candidate.conn.close()
            }
            return winner.conn
        }
    }

    private func buildTalk(spec: TalkSpec) -> TalkBox {
        let peerID = spec.peerID
        let token = spec.token
        let isClient = spec.isClient
        let isBeside = spec.isBeside
        let isExit = spec.isExit
        let forcedRelayBy = spec.forcedRelayBy
        let pickSession: @Sendable (inout State) -> PeerSession? = { s in
            if let forcedRelayBy {
                return (s.peerSessions[peerID] ?? []).last { $0.relayBy == forcedRelayBy && !$0.link.isSilent }
            }
            return self.bestSessionLocked(&s, for: peerID)
        }
        let cfg = StreamConfig(
            client: isClient,
            send: { [weak self] pkt, filler in
                guard let self else { return false }
                return self.sendTalkPacket(peerID: peerID, token: token, forcedRelayBy: forcedRelayBy, packet: pkt, filler: filler)
            },
            overhead: spec.overhead,
            path: { [weak self] in
                guard let self else { return PathEstimator() }
                return self.stateLock.withLock { s in
                    pickSession(&s)?.link.steadyEstimator() ?? PathEstimator()
                }
            },
            reads310: { true },
            reads312: { true },
            reporting: { [weak self] again in
                guard let self else { return }
                self.stateLock.withLock { s in
                    pickSession(&s)?.link.reportNow(again: again)
                }
            },
            owed: { [weak self] in
                guard let self else { return 0 }
                return self.stateLock.withLock { s in
                    pickSession(&s)?.link.owedBytes() ?? 0
                }
            },
            maxPacket: { [weak self] in
                guard let self else { return 1100 }
                return self.stateLock.withLock { s in
                    let p = pickSession(&s)?.link.maxStreamPayload(token: token) ?? 1100
                    return max(256, p)
                }
            },
            streamWindow: isExit ? nil : Self.nonExitStreamWindow,
            connWindow: isExit ? nil : Self.nonExitConnWindow,
            sendBuffer: isExit ? nil : Self.nonExitSendBuffer,
            maxRecvSpan: isExit ? nil : Self.nonExitMaxRecvSpan,
            maxRecvSets: isExit ? nil : Self.nonExitMaxRecvSets,
            maxDatagramsInBytes: isExit ? nil : Self.nonExitDatagramBytes,
            maxDatagramsYetBytes: isExit ? nil : min(64 << 10, Self.nonExitDatagramBytes),
            idleTimeoutSeconds: isBeside && !isClient ? 120.0 : 0.0
        )
        let conn = StreamConn(config: cfg)
        return TalkBox(peerID: peerID, token: token, isClient: isClient, isBeside: isBeside, isExitBudget: isExit, forcedRelayBy: forcedRelayBy, conn: conn, peerHalf: spec.peerHalf)
    }

    private func sendTalkPacket(peerID: MeshID, token: UInt32, forcedRelayBy: MeshID?, packet: Data, filler: Bool) -> Bool {
        let pair: (PeerSession, Data)? = stateLock.withLock { st in
            let sess: PeerSession?
            if let forcedRelayBy {
                sess = (st.peerSessions[peerID] ?? []).last { $0.relayBy == forcedRelayBy && !$0.link.isSilent }
            } else {
                sess = bestSessionLocked(&st, for: peerID)
            }
            guard let sess,
                  let wire = try? sess.link.encodeStream(token: token, packet: packet, filler: filler) else {
                return nil
            }
            return (sess, wire)
        }
        guard let (sess, wire) = pair else { return false }
        sendSealed(wire, on: sess)
        return true
    }

    private func startAcceptLoop(for box: TalkBox) {
        acceptQueue.async { [weak self, weak box] in
            while let self, let box {
                do {
                    let stream = try box.conn.accept()
                    self.acceptQueue.async {
                        self.handleAcceptedStream(from: box.peerID, stream: stream)
                    }
                } catch {
                    break
                }
            }
        }
    }

    /// Handles inbound mesh streams (`:`, `tsubasa:`, `ip:`, `:port`, `udp::port`, `behind:port`, `host:port`).
    /// Denies unauthorized callers with `StreamResetCode.notGiven (5)`.
    private func handleAcceptedStream(from peerID: MeshID, stream: TsubasaStream) {
        let what = stream.addr
        if what == MeshHTTPClient.thingsAddr {
            let adapterIP = stateLock.withLock { $0.adapterIP.description }
            let all = thingsFinder.discover(adapterIP: adapterIP)
            let filtered = stateLock.withLock { st in
                all.filter { st.map.may(from: peerID, kind: .itsOwn, what: ":\($0.port)") }
            }
            if let data = try? JSONEncoder().encode(filtered) {
                try? stream.write(data)
            }
            stream.close()
            return
        }

        if what == MeshHTTPClient.keeperAddr {
            let allowed = stateLock.withLock { $0.map.may(from: peerID, kind: .itsKeeper, what: what) }
            handleKeeperStream(stream: stream, allowed: allowed)
            return
        }

        if what == "ip:" {
            handleWholePacketStream(from: peerID, stream: stream)
            return
        }

        // TCP/UDP port or behind/exit dial
        let isUDP = what.hasPrefix("udp:")
        let target = isUDP ? String(what.dropFirst(4)) : what
        if target.hasPrefix(":") {
            // Local host port (`:port` / `udp::port`)
            let allowed = stateLock.withLock { $0.map.may(from: peerID, kind: .itsOwn, what: what) }
            guard allowed, let port = UInt16(target.dropFirst()), port > 0 else {
                stream.reset(code: StreamResetCode.notGiven)
                return
            }
            #if os(macOS)
            let host = stateLock.withLock { $0.adapterIP.description }
            if isUDP {
                bridgeUDPStream(stream: stream, host: host, port: port)
            } else {
                bridgeTCPStream(stream: stream, host: host, port: port)
            }
            #else
            // iOS sandbox is consumer-only (cannot originate local host connections).
            _ = port
            stream.reset(code: StreamResetCode.notGiven)
            #endif
            return
        }

        // Host:port (`Behind` or `Exit`)
        guard let ep = ServerEndpoint.parse(target) else {
            stream.reset(code: StreamResetCode.dialFailed)
            return
        }
        let allowed = stateLock.withLock { st -> Bool in
            if let ip = MeshIP.parse(ep.host) {
                let behind = st.map.node(st.map.selfID)?.cert.behind.contains(where: { $0.contains(ip) }) ?? false
                if behind {
                    return st.map.may(from: peerID, kind: .behindIt, what: what)
                }
                if !ip.isPubliclyReachable { return false }
            }
            return st.map.may(from: peerID, kind: .outOfIt, what: what)
        }
        guard allowed else {
            stream.reset(code: StreamResetCode.notGiven)
            return
        }
        if isUDP {
            bridgeUDPStream(stream: stream, host: ep.host, port: ep.port)
        } else {
            bridgeTCPStream(stream: stream, host: ep.host, port: ep.port)
        }
    }

    private func handleKeeperStream(stream: TsubasaStream, allowed: Bool) {
        defer { stream.close() }
        guard let raw = try? stream.read(maxBytes: 65536, timeoutSeconds: 5.0), !raw.isEmpty else { return }
        if !allowed {
            let body = Data("the machine that asks is not one that may see to this one\n".utf8)
            let resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
            try? stream.write(Data(resp.utf8) + body)
            return
        }
        guard let handler = localKeeperHandler else {
            let body = Data("{\"error\":\"not found\"}\n".utf8)
            let resp = "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
            try? stream.write(Data(resp.utf8) + body)
            return
        }
        let sep = Data("\r\n\r\n".utf8)
        let headerData: Data
        let bodyData: Data
        if let r = raw.range(of: sep) {
            headerData = Data(raw[raw.startIndex..<r.lowerBound])
            bodyData = Data(raw[r.upperBound..<raw.endIndex])
        } else {
            headerData = raw
            bodyData = Data()
        }
        let firstLine = String(data: headerData, encoding: .utf8)?.components(separatedBy: "\r\n").first ?? ""
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2 else { return }
        let method = String(parts[0]).uppercased()
        let path = String(parts[1])
        let (code, respBody) = handler(method, path, bodyData)
        let reason = (code == 200) ? "OK" : ((code == 403) ? "Forbidden" : ((code == 404) ? "Not Found" : "Error"))
        let hdr = "HTTP/1.1 \(code) \(reason)\r\nContent-Type: application/json\r\nContent-Length: \(respBody.count)\r\nConnection: close\r\n\r\n"
        try? stream.write(Data(hdr.utf8) + respBody)
    }

    private func handleWholePacketStream(from peerID: MeshID, stream: TsubasaStream) {
        let (box, prevStream): (WholeStreamBox, TsubasaStream?) = stateLock.withLock { st in
            let fresh = WholeStreamBox()
            let prev = st.wholeStreams.updateValue(fresh, forKey: peerID)
            let oldStream = prev?.lock.withLock { ws -> TsubasaStream? in
                ws.closed = true
                ws.pending.removeAll()
                let cur = ws.stream
                ws.stream = nil
                return cur
            }
            return (fresh, oldStream)
        }
        prevStream?.close()
        attachAndRunWholeStream(peerID: peerID, box: box, stream: stream)
    }

    /// When enabled (default `true` on iOS, `false` on macOS where kernel utun replies natively),
    /// synthesizes an RFC 792 ICMP Echo Reply (type 0) directly in userspace for allowed ICMP Echo Requests
    /// addressed to this node's Mesh IP so `ping <ios-node>.internal` succeeds reliably inside `NEPacketTunnelProvider`.
    public var synthesizeICMPEchoReply: Bool = {
        #if os(iOS)
        return true
        #else
        return false
        #endif
    }()

    /// Validates & delivers a connectionless IPv4 packet (e.g., ICMP Echo Request/Reply) received on `"ip:"` (`relay/adapter.go:tookWhole`).
    private func deliverWholePacket(from peerID: MeshID, rawPacket: Data) {
        var pkt = rawPacket
        guard pkt.count >= 20, (pkt[pkt.startIndex] >> 4) == 4 else { return }
        let base = pkt.startIndex
        let proto = pkt[base + 9]
        if proto == 6 || proto == 17 { return }
        let src = MeshIP(bytes: Data(pkt[(base + 12)..<(base + 16)]))!
        let dst = MeshIP(bytes: Data(pkt[(base + 16)..<(base + 20)]))!

        let isICMPAnswer: Bool = {
            guard proto == 1 else { return false }
            let frag = ((UInt16(pkt[base + 6]) << 8) | UInt16(pkt[base + 7])) & 0x1FFF
            guard frag == 0 else { return false }
            let ihl = Int(pkt[base] & 0x0F) * 4
            guard ihl >= 20, pkt.count > ihl else { return false }
            let kind = pkt[base + ihl]
            return kind == 0 || kind == 3 || kind == 11
        }()

        let (meInside, adapterIP, allowed) = stateLock.withLock { st -> (MeshIP?, MeshIP, Bool) in
            let meIn = st.map.inside(st.map.selfID)
            let theirs = st.map.inside(peerID)
            let kind: MeshAccessKind
            if let meIn, dst == meIn {
                kind = .itsOwn
            } else if st.map.node(st.map.selfID)?.cert.behind.contains(where: { $0.contains(dst) }) == true {
                kind = .behindIt
            } else if dst.isPubliclyReachable {
                kind = .outOfIt
            } else {
                return (meIn, st.adapterIP, false)
            }
            let byRule = (theirs == src) && st.map.may(from: peerID, kind: kind, what: "ip:")
            let byAnswer = (meIn == dst) && isICMPAnswer && (theirs == src || st.map.at(src).0.isEmpty)
            return (meIn, st.adapterIP, byRule || byAnswer)
        }
        guard allowed else { return }
        if synthesizeICMPEchoReply, let meInside, dst == meInside, proto == 1,
           let reply = Self.synthesizeICMPEchoReplyPacket(for: pkt)
        {
            sendWholePacket(to: peerID, packet: reply)
            return
        }
        if let meInside, dst == meInside {
            MeshWireHelpers.rewriteIPv4Address(in: &pkt, offset: 16, newIP: adapterIP)
        }
        onWholePacket?(pkt)
    }

    /// Builds an RFC 792 IPv4 ICMP Echo Reply (type 0) for an unfragmented IPv4 ICMP Echo Request (type 8, code 0).
    public static func synthesizeICMPEchoReplyPacket(for request: Data) -> Data? {
        guard request.count >= 28 else { return nil }
        let base = request.startIndex
        guard (request[base] >> 4) == 4, request[base + 9] == 1 else { return nil }
        let frag = ((UInt16(request[base + 6]) << 8) | UInt16(request[base + 7])) & 0x3FFF
        guard frag == 0 else { return nil }
        let ihl = Int(request[base] & 0x0F) * 4
        guard ihl >= 20, request.count >= ihl + 8 else { return nil }
        let totalLen = Int((UInt16(request[base + 2]) << 8) | UInt16(request[base + 3]))
        guard totalLen >= ihl + 8, totalLen <= request.count else { return nil }
        // ICMP Echo Request: type == 8, code == 0
        guard request[base + ihl] == 8, request[base + ihl + 1] == 0 else { return nil }

        var out = [UInt8](request[base..<(base + totalLen)])
        // Swap src (12..15) and dst (16..19) IPv4 addresses
        for i in 0..<4 {
            let tmp = out[12 + i]
            out[12 + i] = out[16 + i]
            out[16 + i] = tmp
        }
        out[8] = 64 // fresh TTL
        // Recompute IPv4 header checksum
        out[10] = 0; out[11] = 0
        let ipCsum = ipv4OnesComplementChecksum(out, offset: 0, length: ihl)
        out[10] = UInt8(ipCsum >> 8)
        out[11] = UInt8(ipCsum & 0xFF)
        // Flip ICMP type 8 -> 0 (Echo Reply) and recompute ICMP checksum
        out[ihl] = 0
        out[ihl + 2] = 0; out[ihl + 3] = 0
        let icmpCsum = ipv4OnesComplementChecksum(out, offset: ihl, length: totalLen - ihl)
        out[ihl + 2] = UInt8(icmpCsum >> 8)
        out[ihl + 3] = UInt8(icmpCsum & 0xFF)
        return Data(out)
    }

    private static func ipv4OnesComplementChecksum(_ buf: [UInt8], offset: Int, length: Int) -> UInt16 {
        var sum: UInt32 = 0
        var i = offset
        let end = offset + length
        while i + 1 < end {
            sum &+= (UInt32(buf[i]) << 8) | UInt32(buf[i + 1])
            i += 2
        }
        if i < end {
            sum &+= UInt32(buf[i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        return ~UInt16(truncatingIfNeeded: sum)
    }

    private func bridgeTCPStream(stream: TsubasaStream, host: String, port: UInt16) {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else {
            stream.reset(code: StreamResetCode.dialFailed)
            return
        }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &res) == 0, let ai = res else {
            Darwin.close(fd)
            stream.reset(code: StreamResetCode.dialFailed)
            return
        }
        defer { freeaddrinfo(res) }
        guard Darwin.connect(fd, ai.pointee.ai_addr, ai.pointee.ai_addrlen) == 0 else {
            Darwin.close(fd)
            stream.reset(code: StreamResetCode.dialFailed)
            return
        }
        let closedFlag = OSAllocatedUnfairLock(initialState: false)
        acceptQueue.async {
            var buf = [UInt8](repeating: 0, count: 16384)
            while true {
                let n = buf.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, $0.count, 0) }
                if n <= 0 { break }
                do {
                    try stream.write(Data(buf[0..<n]))
                } catch {
                    break
                }
            }
            stream.closeWrite()
        }
        while true {
            do {
                let data = try stream.read(maxBytes: 16384, timeoutSeconds: 60.0)
                if data.isEmpty { break }
                let ok = data.withUnsafeBytes { raw -> Bool in
                    guard let base = raw.baseAddress else { return true }
                    var sent = 0
                    while sent < raw.count {
                        let n = Darwin.send(fd, base.advanced(by: sent), raw.count - sent, 0)
                        if n <= 0 { return false }
                        sent += n
                    }
                    return true
                }
                if !ok { break }
            } catch StreamError.timeout {
                continue
            } catch {
                break
            }
        }
        if closedFlag.withLock({ let w = $0; $0 = true; return !w }) {
            Darwin.close(fd)
        }
        stream.close()
    }

    private func bridgeUDPStream(stream: TsubasaStream, host: String, port: UInt16) {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            stream.reset(code: StreamResetCode.dialFailed)
            return
        }
        defer { Darwin.close(fd); stream.close() }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &res) == 0, let ai = res else {
            stream.reset(code: StreamResetCode.dialFailed)
            return
        }
        defer { freeaddrinfo(res) }
        guard Darwin.connect(fd, ai.pointee.ai_addr, ai.pointee.ai_addrlen) == 0 else {
            stream.reset(code: StreamResetCode.dialFailed)
            return
        }
        var tv = timeval(tv_sec: 30, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        acceptQueue.async {
            var buf = [UInt8](repeating: 0, count: 4096)
            var seq: UInt8 = 0
            while true {
                let n = buf.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, $0.count, 0) }
                if n <= 0 { break }
                if let pieces = MeshDatagramCodec.encode(Data(buf[0..<n]), maxDatagram: 1000, nextSeq: &seq) {
                    for p in pieces {
                        try? stream.sendDatagram(p)
                    }
                }
            }
        }
        var reasm = MeshDatagramCodec.Reassembler()
        while let raw = try? stream.readDatagram(timeoutSeconds: 60.0), !raw.isEmpty {
            if let payload = reasm.push(raw) {
                _ = payload.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }
            }
        }
    }

    // MARK: - BEP 5/43/44 DHT Rendezvous (`relay/find.go` v313.70)

    private func absorbDHTSeen(_ node: MeshDHTNode) {
        let all = node.seenAddresses()
        guard let (at, says, port) = MeshWireHelpers.agreed(all) else { return }
        let most: (Int) -> Bool = { n in n > 2 && 2 * n > all.count }
        guard most(says) else { return }
        let place = MeshPlace(addr: at, seen: true, near: false, moves: !most(port))
        stateLock.withLock { st in
            if st.dhtSeen == place { return }
            if let cur = st.dhtSeen, place.moves && cur.moves && place.addr.ip == cur.addr.ip { return }
            st.dhtSeen = place
            recomputePlacesLocked(&st, now: Date())
        }
    }

    private func runDHTRendezvous(lookPeers: [MeshID], againPeers: [MeshID], leavePeers: [MeshID]) {
        if let canUse = canUseDHTNow, !canUse() {
            stateLock.withLock { $0.dhtAlone = true }
            return
        }
        dhtQueue.async { [weak self] in
            guard let self else { return }
            let node = self.ensureDHTNode()
            self.stateLock.withLock { st in
                self.recomputePlacesLocked(&st, now: Date())
            }

            var anyAlone = false
            var foundAnyNew = false

            func lookupPeer(_ pid: MeshID, useAgain: Bool) {
                let spots = self.stateLock.withLock { $0.map.spotsWhereabouts(of: pid, now: Date()) }
                var sawAlone = false
                var sawAnswer = false
                for pub in spots {
                    let result: (value: Data, seq: Int64)?
                    do {
                        if useAgain {
                            do {
                                result = try node.again(publicKey: pub)
                            } catch MeshDHTError.alone {
                                result = try node.get(publicKey: pub)
                            }
                        } else {
                            result = try node.get(publicKey: pub)
                        }
                        sawAnswer = true
                    } catch MeshDHTError.none {
                        sawAnswer = true
                        result = nil
                    } catch MeshDHTError.alone {
                        sawAlone = true
                        result = nil
                    } catch {
                        result = nil
                    }
                    if let (val, _) = result {
                        let updated = self.stateLock.withLock { st -> Bool in
                            guard let w = try? st.map.foundWhereabouts(of: pid, word: val, now: Date()) else { return false }
                            if let cur = st.dhtFound[pid], w.when <= cur.when {
                                return false
                            }
                            st.dhtFound[pid] = w
                            st.pendingDials[DialKey(peerID: pid, relayBy: nil)]?.lastSentAt = .distantPast
                            return true
                        }
                        if updated { foundAnyNew = true }
                        break
                    }
                }
                if sawAlone && !sawAnswer { anyAlone = true }
                let hasNear = sawAnswer
                self.stateLock.withLock { st in
                    if var mp = st.missed[pid] {
                        mp.near = hasNear
                        st.missed[pid] = mp
                    }
                }
                self.absorbDHTSeen(node)
            }

            for pid in lookPeers { lookupPeer(pid, useAgain: false) }
            for pid in againPeers { lookupPeer(pid, useAgain: true) }

            if foundAnyNew {
                self.ioQueue.async { [weak self] in self?.maintenanceTick() }
            }

            for pid in leavePeers {
                let signKey = self.stateLock.withLock { st -> Curve25519.Signing.PrivateKey? in
                    st.map.leaveWhereabouts(to: pid, at: [], now: Date())?.signingKey
                }
                guard let signKey else { continue }
                let kept: Int
                do {
                    kept = try node.put(signingKey: signKey, say: { [weak self] in
                        guard let self else { return nil }
                        self.absorbDHTSeen(node)
                        return self.stateLock.withLock { st -> (Int64, Data?)? in
                            let now = Date()
                            self.recomputePlacesLocked(&st, now: now)
                            guard !st.myPlaces.isEmpty else { return nil }
                            guard let (_, word) = st.map.leaveWhereabouts(to: pid, at: st.myPlaces, now: now) else { return nil }
                            st.missed[pid]?.leftPlaces = st.myPlaces
                            return (Int64(now.timeIntervalSince1970 * 1000.0), word)
                        }
                    })
                } catch MeshDHTError.alone {
                    anyAlone = true
                    kept = 0
                } catch {
                    kept = 0
                }
                if kept == 0 {
                    self.stateLock.withLock { st in
                        if var mp = st.missed[pid] {
                            mp.until = mp.next
                            st.missed[pid] = mp
                        }
                    }
                }
            }

            self.absorbDHTSeen(node)
            let known = node.knownNodes()
            let isAloneNow = anyAlone || known.isEmpty
            self.stateLock.withLock { $0.dhtAlone = isAloneNow }
            if !known.isEmpty {
                self.dir.keepTable(known)
            } else {
                self.dhtNode = nil
            }
        }
    }

    private func ensureDHTNode() -> MeshDHTNode {
        if let existing = dhtNode { return existing }
        _ = try? door.ensureOpen()
        var seeds = dir.loadTable()
        for fallback in MeshDHTNode.bootstrapFallbackIPs where !seeds.contains(fallback) {
            seeds.append(fallback)
        }
        // Resolve official DHT bootstrap hostnames in parallel with a 3s ceiling (matching `relay/find.go:286`)
        // so poisoned or slow system DNS never stalls DHT rendezvous for 60+ seconds.
        let resolvedBox = OSAllocatedUnfairLock<[MeshAddrPort]>(initialState: [])
        let group = DispatchGroup()
        for entry in MeshDHTNode.bootstrapEntries {
            guard let ep = ServerEndpoint.parse(entry) else { continue }
            group.enter()
            DispatchQueue.global(qos: .utility).async {
                defer { group.leave() }
                var hints = addrinfo()
                hints.ai_family = AF_INET
                hints.ai_socktype = SOCK_DGRAM
                var res: UnsafeMutablePointer<addrinfo>?
                if getaddrinfo(ep.host, nil, &hints, &res) == 0, let first = res {
                    var found: [MeshAddrPort] = []
                    var cur: UnsafeMutablePointer<addrinfo>? = first
                    while let node = cur {
                        if let sa = node.pointee.ai_addr {
                            sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                                let ip = MeshIP(ipv4HostOrder: UInt32(bigEndian: sin.pointee.sin_addr.s_addr))
                                if ip.isDHTPublicIPv4 {
                                    found.append(MeshAddrPort(ip: ip, port: ep.port))
                                }
                            }
                        }
                        cur = node.pointee.ai_next
                    }
                    freeaddrinfo(res)
                    if !found.isEmpty {
                        let resolved = found
                        resolvedBox.withLock { $0.append(contentsOf: resolved) }
                    }
                }
            }
        }
        _ = group.wait(timeout: .now() + .seconds(3))
        for ap in resolvedBox.withLock({ $0 }) where !seeds.contains(ap) {
            seeds.append(ap)
        }
        let d = MeshDHTNode(send: { [weak self] to, pkt in
            _ = self?.door.send(pkt, to: to)
        }, known: seeds)
        self.dhtNode = d
        return d
    }

    private static func unpackLengthPrefixed(_ data: Data) -> [Data] {
        var out: [Data] = []
        var idx = data.startIndex
        while data.endIndex - idx >= 2 {
            let n = (Int(data[idx]) << 8) | Int(data[idx + 1])
            if n == 0 || idx + 2 + n > data.endIndex { break }
            out.append(Data(data[(idx + 2)..<(idx + 2 + n)]))
            idx += 2 + n
        }
        return out
    }
}

// MARK: - Lightweight IPv4 UDP Flow Proxy over Mesh `udp:` Streams (`relay/adapter.go`)

/// Maps local TUN IPv4 UDP flows (`srcIP:srcPort -> dstIP:dstPort`) onto bidirectional
/// `TsubasaStream` datagram channels (`udp::port` / `udp:host:port`), reassembling replies
/// via `MeshDatagramCodec` and injecting IPv4+UDP packets back into TUN.
private final class MeshUDPProxy: @unchecked Sendable {
    #if os(iOS)
    private static let maxFlows = 128
    #else
    private static let maxFlows = 512
    #endif
    private static let idleTimeoutSeconds: TimeInterval = 60.0

    private struct FlowKey: Hashable {
        let srcIP: UInt32
        let srcPort: UInt16
        let dstIP: UInt32
        let dstPort: UInt16
    }

    private final class Flow: @unchecked Sendable {
        let key: FlowKey
        let lock = OSAllocatedUnfairLock(initialState: FlowState())
        struct FlowState {
            var stream: TsubasaStream? = nil
            var opening: Bool = false
            var closed: Bool = false
            var pending: [Data] = []
            var seq: UInt8 = 0
            var lastActive: Date = Date()
        }
        init(key: FlowKey) { self.key = key }
    }

    private let flowsLock = OSAllocatedUnfairLock<[FlowKey: Flow]>(initialState: [:])
    private let stoppedLock = OSAllocatedUnfairLock<Bool>(initialState: false)
    private let workQueue = DispatchQueue(label: "com.yamabiko.mesh.udp", qos: .userInitiated, attributes: .concurrent)
    private let openUDPStream: @Sendable (_ dstIP: MeshIP, _ dstPort: UInt16) throws -> TsubasaStream
    private let deliverToTUN: @Sendable ([Data]) -> Void

    init(
        openUDPStream: @escaping @Sendable (_ dstIP: MeshIP, _ dstPort: UInt16) throws -> TsubasaStream,
        deliverToTUN: @escaping @Sendable ([Data]) -> Void
    ) {
        self.openUDPStream = openUDPStream
        self.deliverToTUN = deliverToTUN
    }

    func stop() {
        stoppedLock.withLock { $0 = true }
        let all = flowsLock.withLock { dict -> [Flow] in
            let vals = Array(dict.values)
            dict.removeAll()
            return vals
        }
        for f in all {
            let s = f.lock.withLock { st -> TsubasaStream? in
                st.closed = true
                st.pending.removeAll()
                let cur = st.stream
                st.stream = nil
                return cur
            }
            s?.close()
        }
    }

    func handleOutbound(_ pkt: Data) {
        guard !stoppedLock.withLock({ $0 }) else { return }
        guard pkt.count >= 28 else { return }
        let base = pkt.startIndex
        guard (pkt[base] >> 4) == 4, pkt[base + 9] == 17 else { return }
        let frag = ((UInt16(pkt[base + 6]) << 8) | UInt16(pkt[base + 7])) & 0x1FFF
        guard frag == 0 else { return }
        let ihl = Int(pkt[base] & 0x0F) * 4
        guard ihl >= 20, pkt.count >= ihl + 8 else { return }

        let srcIP = (UInt32(pkt[base + 12]) << 24) | (UInt32(pkt[base + 13]) << 16) | (UInt32(pkt[base + 14]) << 8) | UInt32(pkt[base + 15])
        let dstIP = (UInt32(pkt[base + 16]) << 24) | (UInt32(pkt[base + 17]) << 16) | (UInt32(pkt[base + 18]) << 8) | UInt32(pkt[base + 19])
        let srcPort = (UInt16(pkt[base + ihl]) << 8) | UInt16(pkt[base + ihl + 1])
        let dstPort = (UInt16(pkt[base + ihl + 2]) << 8) | UInt16(pkt[base + ihl + 3])
        let udpLen = Int((UInt16(pkt[base + ihl + 4]) << 8) | UInt16(pkt[base + ihl + 5]))
        guard udpLen >= 8, ihl + udpLen <= pkt.count else { return }
        let payload = Data(pkt[(base + ihl + 8)..<(base + ihl + udpLen)])

        let key = FlowKey(srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort)
        let now = Date()
        let (flow, evicted): (Flow, [Flow]) = flowsLock.withLock { dict in
            if let existing = dict[key] {
                return (existing, [])
            }
            var toEvict: [Flow] = []
            if dict.count >= Self.maxFlows {
                for (k, f) in dict {
                    let idle = f.lock.withLock { now.timeIntervalSince($0.lastActive) > Self.idleTimeoutSeconds }
                    if idle {
                        dict.removeValue(forKey: k)
                        toEvict.append(f)
                    }
                }
                if dict.count >= Self.maxFlows, let oldest = dict.min(by: {
                    $0.value.lock.withLock(\.lastActive) < $1.value.lock.withLock(\.lastActive)
                }) {
                    dict.removeValue(forKey: oldest.key)
                    toEvict.append(oldest.value)
                }
            }
            let created = Flow(key: key)
            dict[key] = created
            return (created, toEvict)
        }
        for f in evicted {
            let s = f.lock.withLock { st -> TsubasaStream? in
                st.closed = true
                st.pending.removeAll()
                let cur = st.stream
                st.stream = nil
                return cur
            }
            s?.close()
        }

        let (shouldOpen, live): (Bool, (TsubasaStream, [Data])?) = flow.lock.withLock { st in
            if st.closed { return (false, nil) }
            st.lastActive = now
            if let s = st.stream {
                let pieces = MeshDatagramCodec.encode(payload, maxDatagram: 1000, nextSeq: &st.seq) ?? []
                return (false, (s, pieces))
            }
            if st.pending.count >= 32 { st.pending.removeFirst() }
            st.pending.append(payload)
            if st.opening { return (false, nil) }
            st.opening = true
            return (true, nil)
        }

        if let (s, pieces) = live {
            for p in pieces { try? s.sendDatagram(p) }
            return
        }
        guard shouldOpen else { return }

        workQueue.async { [weak self] in
            guard let self else { return }
            let dstMeshIP = MeshIP(ipv4HostOrder: key.dstIP)
            guard let stream = try? self.openUDPStream(dstMeshIP, key.dstPort) else {
                self.removeFlow(key: key, flow: flow)
                return
            }
            let initialPieces: [Data] = flow.lock.withLock { st in
                st.opening = false
                if st.closed { return [] }
                st.stream = stream
                st.lastActive = Date()
                let queued = st.pending
                st.pending.removeAll()
                var out: [Data] = []
                for p in queued {
                    if let pieces = MeshDatagramCodec.encode(p, maxDatagram: 1000, nextSeq: &st.seq) {
                        out.append(contentsOf: pieces)
                    }
                }
                return out
            }
            if flow.lock.withLock(\.closed) {
                stream.close()
                return
            }
            for piece in initialPieces {
                if (try? stream.sendDatagram(piece)) == nil { break }
            }
            var reasm = MeshDatagramCodec.Reassembler()
            while !self.stoppedLock.withLock({ $0 }),
                  let raw = try? stream.readDatagram(timeoutSeconds: Self.idleTimeoutSeconds),
                  !raw.isEmpty {
                flow.lock.withLock { $0.lastActive = Date() }
                if let replyPayload = reasm.push(raw) {
                    let replyPkt = Self.buildIPv4UDP(
                        srcIP: key.dstIP, srcPort: key.dstPort,
                        dstIP: key.srcIP, dstPort: key.srcPort,
                        payload: replyPayload
                    )
                    self.deliverToTUN([replyPkt])
                }
            }
            stream.close()
            self.removeFlow(key: key, flow: flow)
        }
    }

    private func removeFlow(key: FlowKey, flow: Flow) {
        flow.lock.withLock { st in
            st.closed = true
            st.opening = false
            st.stream = nil
            st.pending.removeAll()
        }
        flowsLock.withLock { dict in
            if dict[key] === flow { dict.removeValue(forKey: key) }
        }
    }

    private static func buildIPv4UDP(
        srcIP: UInt32,
        srcPort: UInt16,
        dstIP: UInt32,
        dstPort: UInt16,
        payload: Data
    ) -> Data {
        let udpLen = 8 + payload.count
        let totalLen = 20 + udpLen
        var pkt = Data(count: totalLen)
        pkt.withUnsafeMutableBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            p[0] = 0x45
            p[2] = UInt8((totalLen >> 8) & 0xFF)
            p[3] = UInt8(totalLen & 0xFF)
            p[6] = 0x40
            p[8] = 64
            p[9] = 17
            p[12] = UInt8((srcIP >> 24) & 0xFF)
            p[13] = UInt8((srcIP >> 16) & 0xFF)
            p[14] = UInt8((srcIP >> 8) & 0xFF)
            p[15] = UInt8(srcIP & 0xFF)
            p[16] = UInt8((dstIP >> 24) & 0xFF)
            p[17] = UInt8((dstIP >> 16) & 0xFF)
            p[18] = UInt8((dstIP >> 8) & 0xFF)
            p[19] = UInt8(dstIP & 0xFF)

            var ipSum: UInt32 = 0
            for i in stride(from: 0, to: 20, by: 2) {
                ipSum &+= (UInt32(p[i]) << 8) | UInt32(p[i + 1])
            }
            while (ipSum >> 16) != 0 { ipSum = (ipSum & 0xFFFF) &+ (ipSum >> 16) }
            let ipCS = ~UInt16(ipSum & 0xFFFF)
            p[10] = UInt8(ipCS >> 8)
            p[11] = UInt8(ipCS & 0xFF)

            p[20] = UInt8(srcPort >> 8)
            p[21] = UInt8(srcPort & 0xFF)
            p[22] = UInt8(dstPort >> 8)
            p[23] = UInt8(dstPort & 0xFF)
            p[24] = UInt8((udpLen >> 8) & 0xFF)
            p[25] = UInt8(udpLen & 0xFF)
            if !payload.isEmpty {
                payload.withUnsafeBytes { src in
                    if let base = src.baseAddress {
                        memcpy(p.advanced(by: 28), base, payload.count)
                    }
                }
            }
            var udpSum: UInt32 = ((srcIP >> 16) & 0xFFFF) &+ (srcIP & 0xFFFF)
                &+ ((dstIP >> 16) & 0xFFFF) &+ (dstIP & 0xFFFF)
                &+ 17 &+ UInt32(udpLen)
            var idx = 20
            while idx + 1 < totalLen {
                udpSum &+= (UInt32(p[idx]) << 8) | UInt32(p[idx + 1])
                idx += 2
            }
            if idx < totalLen {
                udpSum &+= UInt32(p[idx]) << 8
            }
            while (udpSum >> 16) != 0 { udpSum = (udpSum & 0xFFFF) &+ (udpSum >> 16) }
            var udpCS = ~UInt16(udpSum & 0xFFFF)
            if udpCS == 0 { udpCS = 0xFFFF }
            p[26] = UInt8(udpCS >> 8)
            p[27] = UInt8(udpCS & 0xFF)
        }
        return pkt
    }
}

// MARK: - Multi-Network Mesh Manager + TUN Packet Router (`internal/yamabiko/{meshes,meshnode}.go`)

/// Coordinates 0–1 owner network (`mesh/`) + unlimited isolated guest shares (`shared/*`),
/// `*.internal` DNS lookup, full L3 TUN outbound interception (`10.a.b.c` & `Behind` -> TCP / UDP / ICMP `ip:`),
/// and `NAME.internal` / `BY>NAME.internal` exit switching (both proxy AND TUN).
public final class MeshManager: @unchecked Sendable {
    private struct State {
        var primary: MeshRuntime?
        var shared: [String: MeshRuntime] = [:]
        var activeExit: String = "" // "" | "NAME.internal" | "BY>NAME.internal"
        var findEnabled: Bool = true
        var adapterIP: MeshIP = MeshIP(v4: 10, 9, 0, 2)
        var virtualDNSIP: UInt32 = 0
        var tcpBridge: LocalTCPBridge?
        var udpProxy: MeshUDPProxy?
        var exitTcpBridge: LocalTCPBridge?
        var exitUDPProxy: MeshUDPProxy?
        var deliverToTUN: (@Sendable ([Data]) -> Void)?
    }

    public let store: MeshDirectoryStore
    private let runsName: String
    private let lock = OSAllocatedUnfairLock(initialState: State())
    private let bindInterfaceIndex: (@Sendable () -> UInt32?)?
    private let canUseDHTNow: (@Sendable () -> Bool)?
    private let onChanged: (@Sendable () -> Void)?

    public init(
        rootURL: URL,
        runsName: String = "yamabiko 314.03",
        bindInterfaceIndex: (@Sendable () -> UInt32?)? = nil,
        canUseDHTNow: (@Sendable () -> Bool)? = nil,
        onChanged: (@Sendable () -> Void)? = nil
    ) {
        self.store = MeshDirectoryStore(rootURL: rootURL)
        self.runsName = runsName
        self.bindInterfaceIndex = bindInterfaceIndex
        self.canUseDHTNow = canUseDHTNow
        self.onChanged = onChanged
    }

    /// Loads and starts any persisted primary network and guest shares from disk.
    public func loadAndStart() {
        let findEnabled = lock.withLock { $0.findEnabled }
        if store.primaryDir.isIn, let map = try? store.primaryDir.open() {
            let rt = makeRuntime(dir: store.primaryDir, map: map, findEnabled: findEnabled)
            lock.withLock { $0.primary = rt }
            try? rt.start()
        }
        for (sid, sdir) in store.sharedDirs() {
            if let map = try? sdir.open() {
                let rt = makeRuntime(dir: sdir, map: map, findEnabled: findEnabled)
                lock.withLock { $0.shared[sid] = rt }
                try? rt.start()
            }
        }
        refreshTakenCallbacks()
    }

    public func stop() {
        let (p, sh, br, up, ebr, eup) = lock.withLock { st -> (MeshRuntime?, [MeshRuntime], LocalTCPBridge?, MeshUDPProxy?, LocalTCPBridge?, MeshUDPProxy?) in
            let out = (st.primary, Array(st.shared.values), st.tcpBridge, st.udpProxy, st.exitTcpBridge, st.exitUDPProxy)
            st.primary = nil
            st.shared.removeAll()
            st.tcpBridge = nil
            st.udpProxy = nil
            st.exitTcpBridge = nil
            st.exitUDPProxy = nil
            st.deliverToTUN = nil
            return out
        }
        br?.stop()
        up?.stop()
        ebr?.stop()
        eup?.stop()
        p?.stop()
        for r in sh { r.stop() }
    }

    public func handleNetworkPathChange() {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        for rt in runtimes { rt.handleNetworkPathChange() }
    }

    /// Attaches a TUN adapter for outbound `10.a.b.c` / `Behind` & Mesh Exit TCP/UDP/ICMP delivery.
    public func attachTUN(
        adapterIP: String,
        mtu: Int,
        virtualDNSIP: String? = nil,
        deliverToTUN: @escaping @Sendable ([Data]) -> Void
    ) {
        let ip = MeshIP.parse(adapterIP) ?? MeshIP(v4: 10, 9, 0, 2)
        let vdnsStr = virtualDNSIP ?? SplitRules.virtualDNSIP(for: "\(ip.description)/24")
        let vdnsU32 = SplitRules.parseIPv4HostOrder(vdnsStr) ?? 0
        let (oldBr, oldUp, oldEbr, oldEup) = lock.withLock { st -> (LocalTCPBridge?, MeshUDPProxy?, LocalTCPBridge?, MeshUDPProxy?) in
            st.adapterIP = ip
            st.virtualDNSIP = vdnsU32
            st.deliverToTUN = deliverToTUN
            st.primary?.setAdapterIP(ip)
            for r in st.shared.values { r.setAdapterIP(ip) }
            let prev = (st.tcpBridge, st.udpProxy, st.exitTcpBridge, st.exitUDPProxy)
            st.tcpBridge = LocalTCPBridge(
                tunMTU: mtu,
                openStream: { [weak self] addr in
                    guard let self else { throw StreamError.closed }
                    return try self.openMeshDestinationStream(addr: addr)
                },
                deliverToTUN: deliverToTUN
            )
            st.udpProxy = MeshUDPProxy(
                openUDPStream: { [weak self] dstIP, dstPort in
                    guard let self else { throw StreamError.closed }
                    return try self.openMeshDestinationUDPStream(dstIP: dstIP, dstPort: dstPort)
                },
                deliverToTUN: deliverToTUN
            )
            st.exitTcpBridge = LocalTCPBridge(
                tunMTU: mtu,
                openStream: { [weak self] addr in
                    guard let self else { throw StreamError.closed }
                    return try self.openExitStream(addr: addr)
                },
                deliverToTUN: deliverToTUN
            )
            st.exitUDPProxy = MeshUDPProxy(
                openUDPStream: { [weak self] dstIP, dstPort in
                    guard let self else { throw StreamError.closed }
                    return try self.openExitUDPStream(addr: "\(dstIP.description):\(dstPort)")
                },
                deliverToTUN: deliverToTUN
            )
            return prev
        }
        oldBr?.stop()
        oldUp?.stop()
        oldEbr?.stop()
        oldEup?.stop()
    }

    public func detachTUN() {
        let (oldBr, oldUp, oldEbr, oldEup) = lock.withLock { st -> (LocalTCPBridge?, MeshUDPProxy?, LocalTCPBridge?, MeshUDPProxy?) in
            let prev = (st.tcpBridge, st.udpProxy, st.exitTcpBridge, st.exitUDPProxy)
            st.tcpBridge = nil
            st.udpProxy = nil
            st.exitTcpBridge = nil
            st.exitUDPProxy = nil
            st.deliverToTUN = nil
            return prev
        }
        oldBr?.stop()
        oldUp?.stop()
        oldEbr?.stop()
        oldEup?.stop()
    }

    public var hasActiveExit: Bool {
        lock.withLock { !$0.activeExit.isEmpty }
    }

    /// Returns all known non-LAN IPv4 endpoints of Mesh peers (for excluding from Exit default TUN routes).
    public func peerEndpointIPs() -> [String] {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        var seen = Set<String>()
        var out: [String] = []
        for rt in runtimes {
            rt.withMap { m in
                for n in m.allNodes() where n.id != m.selfID && !n.cert.can.contains(.revoked) {
                    for a in n.cert.at where a.ip.isIPv4 && a.ip.isPubliclyReachable {
                        let s = a.ip.description
                        if seen.insert(s).inserted { out.append(s) }
                    }
                    for p in n.said.at where !p.near && p.addr.ip.isIPv4 && p.addr.ip.isPubliclyReachable {
                        let s = p.addr.ip.description
                        if seen.insert(s).inserted { out.append(s) }
                    }
                }
            }
        }
        return out
    }

    /// Forwards a single IPv4 UDP DNS query packet (from `PacketDNSInterceptor`) over the active Mesh Exit.
    @discardableResult
    public func routeTunnelDNSQueryOverExit(_ pkt: Data) -> Bool {
        let (hasExit, exitUDP) = lock.withLock { (!$0.activeExit.isEmpty, $0.exitUDPProxy) }
        guard hasExit, let exitUDP else { return false }
        exitUDP.handleOutbound(pkt)
        return true
    }

    /// Intercepts outbound TUN IPv4 packets destined to any Mesh `10.a.b.c` peer or `Behind` subnet
    /// (handling TCP, UDP, and ICMP `ping`), and optionally routes remaining non-DNS internet packets
    /// via the active Mesh Exit (`NAME.internal` / `BY>NAME.internal`) when `routeExit == true`.
    /// Returns remaining packets to pass to `PacketDNSInterceptor` / regular VPN `TsubasaEngine`.
    public func interceptTUNOutbound(_ packets: [Data], routeExit: Bool = false) -> [Data] {
        let (bridge, udpProxy, exitBridge, exitUDP, vdnsU32, hasAnyMesh, hasExit) = lock.withLock {
            ($0.tcpBridge, $0.udpProxy, $0.exitTcpBridge, $0.exitUDPProxy, $0.virtualDNSIP, $0.primary != nil || !$0.shared.isEmpty, !$0.activeExit.isEmpty)
        }
        guard hasAnyMesh, !packets.isEmpty else { return packets }

        let doExit = routeExit && hasExit
        let exitTarget: (MeshRuntime, MeshID, MeshID?)? = doExit ? activeExitTarget() : nil

        var meshTCP: [Data] = []
        var exitTCP: [Data] = []
        var passthrough: [Data] = []
        passthrough.reserveCapacity(packets.count)

        for pkt in packets {
            guard pkt.count >= 20, (pkt[pkt.startIndex] >> 4) == 4 else {
                passthrough.append(pkt)
                continue
            }
            let base = pkt.startIndex
            let proto = pkt[base + 9]
            let dstU32 = (UInt32(pkt[base + 16]) << 24)
                | (UInt32(pkt[base + 17]) << 16)
                | (UInt32(pkt[base + 18]) << 8)
                | UInt32(pkt[base + 19])
            // Always leave virtual DNS queries (`vdns:53`) for `PacketDNSInterceptor`.
            if vdnsU32 != 0 && dstU32 == vdnsU32 {
                passthrough.append(pkt)
                continue
            }

            let dstIP = MeshIP(ipv4HostOrder: dstU32)
            if let (rt, pid, _) = resolvePeer(forInsideIP: dstIP) {
                if proto == 6 {
                    meshTCP.append(pkt)
                } else if proto == 17 {
                    udpProxy?.handleOutbound(pkt)
                } else {
                    rt.sendWholePacket(to: pid, packet: pkt)
                }
                continue
            }

            if doExit, let (exitRt, exitPID, _) = exitTarget {
                if proto == 6 {
                    exitTCP.append(pkt)
                } else if proto == 17 {
                    exitUDP?.handleOutbound(pkt)
                } else if proto == 1 {
                    exitRt.sendWholePacket(to: exitPID, packet: pkt)
                }
                continue
            }

            passthrough.append(pkt)
        }

        if !meshTCP.isEmpty, let bridge {
            _ = bridge.interceptOutbound(meshTCP, allowNewStreams: true)
        }
        if !exitTCP.isEmpty, let exitBridge {
            _ = exitBridge.interceptOutbound(exitTCP, allowNewStreams: true)
        }
        return passthrough
    }

    /// Resolves `NAME.internal` (or single-label `NAME`) to host-order IPv4 `10.a.b.c` for `PacketDNSInterceptor`.
    public func resolveInternalIPv4(_ qname: String) -> UInt32? {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        for rt in runtimes {
            if let ip = rt.resolveInsideIP(forHost: qname), let v4 = ip.ipv4HostOrder {
                return v4
            }
        }
        return nil
    }

    public var isActive: Bool {
        lock.withLock { $0.primary != nil || !$0.shared.isEmpty }
    }

    public var primaryDoorPort: UInt16 {
        lock.withLock { $0.primary?.doorPort ?? 0 }
    }

    public func statusSnapshot() -> MeshStatusSnapshot {
        let (primary, sharedMap, activeExit, findEnabled) = lock.withLock {
            ($0.primary, $0.shared, $0.activeExit, $0.findEnabled)
        }
        var snap = primary?.snapshot() ?? MeshStatusSnapshot(state: "off", findEnabled: findEnabled)
        snap.activeExit = activeExit
        snap.findEnabled = findEnabled
        var allCIDRs = Set(snap.insideCIDRs)
        var groups: [MeshSharedGroupSnapshot] = []
        for (sid, rt) in sharedMap.sorted(by: { $0.key < $1.key }) {
            let sSnap = rt.snapshot(sharedID: sid)
            for c in sSnap.insideCIDRs { allCIDRs.insert(c) }
            groups.append(MeshSharedGroupSnapshot(
                id: sid,
                state: sSnap.state,
                selfID: sSnap.selfID,
                peers: sSnap.nodes.filter { !$0.isSelf }
            ))
        }
        snap.shared = groups
        snap.insideCIDRs = allCIDRs.sorted()
        return snap
    }

    // MARK: - Network Lifecycle Operations

    public func createNetwork(name: String) throws -> String {
        let safeName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? MeshDir.defaultHostName()
            : MeshCert.sanitizeName(name)
        let owner = try store.primaryDir.found(name: safeName, can: .own)
        let map = try store.primaryDir.open()
        let findEnabled = lock.withLock { $0.findEnabled }
        let rt = makeRuntime(dir: store.primaryDir, map: map, findEnabled: findEnabled)
        let old = lock.withLock { st -> MeshRuntime? in
            let prev = st.primary
            st.primary = rt
            return prev
        }
        old?.stop()
        try rt.start()
        refreshTakenCallbacks()
        onChanged?()
        return owner.lineString
    }

    public func join(line: String, name: String = "") throws {
        let cleaned = line.trimmingCharacters(in: .whitespacesAndNewlines)
        let safeName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? MeshDir.defaultHostName()
            : MeshCert.sanitizeName(name)
        let findEnabled = lock.withLock { $0.findEnabled }

        if MeshText.isShare(cleaned) {
            let (sid, sdir) = try store.addShared(line: cleaned, name: safeName)
            let map = try sdir.open()
            let rt = makeRuntime(dir: sdir, map: map, findEnabled: findEnabled)
            lock.withLock { $0.shared[sid] = rt }
            try rt.start()
        } else {
            try store.primaryDir.join(invitation: cleaned, name: safeName)
            let map = try store.primaryDir.open()
            let rt = makeRuntime(dir: store.primaryDir, map: map, findEnabled: findEnabled)
            let old = lock.withLock { st -> MeshRuntime? in
                let prev = st.primary
                st.primary = rt
                return prev
            }
            old?.stop()
            try rt.start()
        }
        refreshTakenCallbacks()
        onChanged?()
    }

    public func leave(sharedID: String? = nil) throws {
        if let sharedID, !sharedID.isEmpty {
            let rt = lock.withLock { $0.shared.removeValue(forKey: sharedID) }
            rt?.stop()
            try store.removeShared(id: sharedID)
        } else {
            let rt = lock.withLock { st -> MeshRuntime? in
                let prev = st.primary
                st.primary = nil
                st.activeExit = ""
                return prev
            }
            rt?.stop()
            try store.primaryDir.leave()
        }
        refreshTakenCallbacks()
        onChanged?()
    }

    public func doAsk(_ ask: MeshAsk) throws -> MeshAnswer {
        guard let primary = lock.withLock({ $0.primary }) else {
            throw MeshError.notInNetwork
        }
        return try primary.doAsk(ask)
    }

    public func setFindEnabled(_ enabled: Bool) {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            st.findEnabled = enabled
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        for rt in runtimes { rt.setFindEnabled(enabled) }
        onChanged?()
    }

    public func selectExit(_ spec: String) throws {
        let trimmed = spec.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            lock.withLock { st in
                st.activeExit = ""
                try? st.primary?.selectExit(targetName: nil, relayName: nil)
                for r in st.shared.values { try? r.selectExit(targetName: nil, relayName: nil) }
            }
            onChanged?()
            return
        }
        guard let parsed = MeshWireHelpers.parseExitSpec(trimmed) else {
            throw MeshError.invalidAsk("invalid exit name \"\(trimmed)\" (use NAME.internal or BY>NAME.internal)")
        }
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        var lastErr: Error = MeshError.noMachine(parsed.target)
        for rt in runtimes {
            do {
                try rt.selectExit(targetName: parsed.target, relayName: parsed.relay)
                let canonical = parsed.relay.map { "\($0)>\(parsed.target).internal" } ?? "\(parsed.target).internal"
                lock.withLock { $0.activeExit = canonical }
                onChanged?()
                return
            } catch {
                lastErr = error
            }
        }
        throw lastErr
    }

    private func activeExitTarget() -> (MeshRuntime, MeshID, MeshID?)? {
        let (spec, runtimes) = lock.withLock { st -> (String, [MeshRuntime]) in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return (st.activeExit, arr)
        }
        guard let parsed = MeshWireHelpers.parseExitSpec(spec) else { return nil }
        for rt in runtimes {
            if let target = rt.withMap({ $0.findNode(namedOrID: parsed.target) }) {
                let relayID = parsed.relay.flatMap { r in rt.withMap { $0.findNode(namedOrID: r)?.id } }
                return (rt, target.id, relayID)
            }
        }
        return nil
    }

    /// Opens an internet TCP egress stream via the currently selected mesh exit (`NAME.internal` or `BY>NAME.internal`).
    public func openExitStream(addr: String) throws -> TsubasaStream {
        guard let (rt, targetID, relayID) = activeExitTarget() else {
            throw StreamError.unavailable
        }
        return try rt.openStream(to: targetID, what: addr, viaRelay: relayID)
    }

    /// Opens an internet UDP egress stream (`udp:<host>:<port>`) via the currently selected mesh exit.
    public func openExitUDPStream(addr: String) throws -> TsubasaStream {
        guard let (rt, targetID, relayID) = activeExitTarget() else {
            throw StreamError.unavailable
        }
        return try rt.openStream(to: targetID, what: "udp:\(addr)", viaRelay: relayID)
    }

    public func inspectRemoteNode(nameOrID: String) -> RemoteNodeInspectSnapshot {
        guard let (rt, peerID) = locatePeer(nameOrID: nameOrID) else {
            return RemoteNodeInspectSnapshot(error: "未找到机器「\(nameOrID)」")
        }
        let dec = JSONDecoder()
        var about: RemoteAbout?
        var update: RemoteUpdateInfo?
        var settings: RemoteSettingsView?
        var users: [RemoteUserItem] = []
        var flows: [RemoteFlowItem] = []
        var logs: [String] = []
        var errMsg: String?

        if let r = try? rt.remoteRequest(to: peerID, method: "GET", path: "/v1/about", timeoutSeconds: 6.0) {
            if r.statusCode == 200 {
                about = try? dec.decode(RemoteAbout.self, from: r.body)
            } else {
                errMsg = "HTTP \(r.statusCode): \(r.bodyString)"
            }
        }
        if let r = try? rt.remoteRequest(to: peerID, method: "GET", path: "/v1/update", timeoutSeconds: 6.0), r.statusCode == 200 {
            update = try? dec.decode(RemoteUpdateInfo.self, from: r.body)
        }
        if let r = try? rt.remoteRequest(to: peerID, method: "GET", path: "/v1/settings", timeoutSeconds: 6.0), r.statusCode == 200 {
            settings = try? dec.decode(RemoteSettingsView.self, from: r.body)
        }
        if let r = try? rt.remoteRequest(to: peerID, method: "GET", path: "/v1/users", timeoutSeconds: 6.0), r.statusCode == 200 {
            users = (try? dec.decode([RemoteUserItem].self, from: r.body)) ?? []
        }
        if let r = try? rt.remoteRequest(to: peerID, method: "GET", path: "/v1/flows", timeoutSeconds: 6.0), r.statusCode == 200 {
            flows = (try? dec.decode([RemoteFlowItem].self, from: r.body)) ?? []
        }
        if let r = try? rt.remoteRequest(to: peerID, method: "GET", path: "/v1/logs", timeoutSeconds: 6.0), r.statusCode == 200 {
            logs = r.bodyString.components(separatedBy: .newlines).filter { !$0.isEmpty }
        }
        let things = (try? rt.fetchThings(of: peerID, timeoutSeconds: 4.0)) ?? []
        return RemoteNodeInspectSnapshot(
            about: about,
            update: update,
            settings: settings,
            users: users,
            flows: flows,
            logs: logs,
            things: things,
            error: errMsg
        )
    }

    public func triggerRemoteUpdate(nameOrID: String) throws -> RemoteTrialResult {
        guard let (rt, peerID) = locatePeer(nameOrID: nameOrID) else {
            throw MeshError.noMachine(nameOrID)
        }
        return try MeshHTTPClient.tryAfar(
            openStream: { what in try rt.openStream(to: peerID, what: what, timeoutSeconds: 10.0) },
            isStraight: { rt.isStraight(peerID: peerID) },
            actionPath: "/v1/update",
            body: Data("{}".utf8),
            requestTimeoutSeconds: 180.0
        )
    }

    public func applyRemoteSettings(nameOrID: String, changes: [String: String?]) throws -> RemoteTrialResult {
        guard let (rt, peerID) = locatePeer(nameOrID: nameOrID) else {
            throw MeshError.noMachine(nameOrID)
        }
        let body = try JSONEncoder().encode(changes)
        return try MeshHTTPClient.tryAfar(
            openStream: { what in try rt.openStream(to: peerID, what: what, timeoutSeconds: 10.0) },
            isStraight: { rt.isStraight(peerID: peerID) },
            actionPath: "/v1/settings",
            body: body,
            requestTimeoutSeconds: 30.0
        )
    }

    public func triggerRemoteRestart(nameOrID: String) throws {
        guard let (rt, peerID) = locatePeer(nameOrID: nameOrID) else {
            throw MeshError.noMachine(nameOrID)
        }
        let resp = try rt.remoteRequest(to: peerID, method: "POST", path: "/v1/restart", body: Data("{}".utf8), timeoutSeconds: 10.0)
        guard resp.statusCode >= 200 && resp.statusCode < 300 else {
            throw MeshRemoteError.httpStatus(resp.statusCode, resp.bodyString)
        }
    }

    // MARK: - Helpers

    private func makeRuntime(dir: MeshDir, map: MeshMap, findEnabled: Bool) -> MeshRuntime {
        #if os(iOS)
        let isMobile = true
        let systemTag = "ios/arm64"
        #else
        let isMobile = false
        let systemTag = "darwin/arm64"
        #endif
        let startedAt = ISO8601DateFormatter().string(from: Date())
        let versionStr = TsubasaEngine.engineVersion
        let defaultKeeper: @Sendable (_ method: String, _ path: String, _ body: Data) -> (Int, Data) = { method, path, _ in
            // Upstream v314.03 (`cmd/tsubasa-tun/control.go`): remote `manage` peers must never mutate mesh membership via `/v1/map` or `/v1/ask`.
            if (method == "POST" && (path == "/v1/map" || path == "/v1/ask")) {
                return (403, Data("{\"error\":\"remote membership mutations are forbidden\"}\n".utf8))
            }
            if method == "GET" && path == "/v1/about" {
                let about = RemoteAbout(
                    program: "yamabiko",
                    version: versionStr,
                    system: systemTag,
                    began: startedAt,
                    onTrial: false
                )
                if let encoded = try? JSONEncoder().encode(about) {
                    return (200, encoded)
                }
            }
            return (404, Data("{\"error\":\"not found\"}\n".utf8))
        }
        let rt = MeshRuntime(
            dir: dir,
            map: map,
            runsName: runsName,
            findEnabled: findEnabled,
            seldom: isMobile,
            bindInterfaceIndex: bindInterfaceIndex,
            canUseDHTNow: canUseDHTNow,
            localKeeperHandler: defaultKeeper,
            onWholePacket: { [weak self] pkt in
                let deliver = self?.lock.withLock { $0.deliverToTUN }
                deliver?([pkt])
            },
            onMapChanged: onChanged
        )
        let ip = lock.withLock { $0.adapterIP }
        rt.setAdapterIP(ip)
        return rt
    }

    private func refreshTakenCallbacks() {
        let (primary, sharedList) = lock.withLock { ($0.primary, Array($0.shared.values)) }
        guard let primary else { return }
        for s in sharedList {
            s.setTakenCallback { ip, _ in
                primary.withMap { m in
                    let (ids, behind) = m.at(ip)
                    return !behind && !ids.isEmpty
                }
            }
        }
    }

    private func locatePeer(nameOrID: String) -> (MeshRuntime, MeshID)? {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        for rt in runtimes {
            if let n = rt.withMap({ $0.findNode(namedOrID: nameOrID) }) {
                return (rt, n.id)
            }
        }
        return nil
    }

    private func resolvePeer(forInsideIP ip: MeshIP) -> (MeshRuntime, MeshID, Bool)? {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        for rt in runtimes {
            if let (pid, behind) = rt.peerForInsideIP(ip) {
                return (rt, pid, behind)
            }
        }
        return nil
    }

    private func openMeshDestinationStream(addr: String) throws -> TsubasaStream {
        guard let ep = ServerEndpoint.parse(addr), let ip = MeshIP.parse(ep.host),
              let (rt, pid, behind) = resolvePeer(forInsideIP: ip) else {
            throw StreamError.unavailable
        }
        let what = behind ? addr : ":\(ep.port)"
        return try rt.openStream(to: pid, what: what)
    }

    private func openMeshDestinationUDPStream(dstIP: MeshIP, dstPort: UInt16) throws -> TsubasaStream {
        guard let (rt, pid, behind) = resolvePeer(forInsideIP: dstIP) else {
            throw StreamError.unavailable
        }
        let what = behind ? "udp:\(dstIP.description):\(dstPort)" : "udp::\(dstPort)"
        return try rt.openStream(to: pid, what: what)
    }
}
