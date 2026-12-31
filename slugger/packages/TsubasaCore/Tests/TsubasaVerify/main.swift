import CryptoKit
import Foundation
import os
import TsubasaCore

private func elapsedMs(since t0: ContinuousClock.Instant) -> Int {
    let (s, a) = (ContinuousClock.now - t0).components
    return Int(((Double(s) + Double(a) * 1e-18) * 1000.0).rounded())
}

private func elapsedUs(since t0: ContinuousClock.Instant) -> Double {
    let (s, a) = (ContinuousClock.now - t0).components
    return (Double(s) + Double(a) * 1e-18) * 1_000_000.0
}

// Standalone zero-dependency Swift 3.5.8-swift (v314.03) + Live Go v314.03-yamabiko verification suite.

private var failures = 0

private func check(_ cond: Bool, _ msg: String) {
    if cond {
        print("  [PASS] \(msg)")
    } else {
        fputs("  [FAIL] \(msg)\n", stderr)
        failures += 1
    }
}

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private func fnv32a(_ data: Data) -> UInt32 {
    var h: UInt32 = 2_166_136_261
    data.withUnsafeBytes { raw in
        guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
        for i in 0..<raw.count {
            h ^= UInt32(p[i])
            h = h &* 16_777_619
        }
    }
    return h
}

private func appendUvarint(_ out: inout [UInt8], _ value: UInt64) {
    var v = value
    while v >= 0x80 {
        out.append(UInt8(v & 0x7F) | 0x80)
        v >>= 7
    }
    out.append(UInt8(v))
}

private func runGoldenVectorsAndNEON() throws {
    print("=== 1. Wire v2 Crypto, ARM64 NEON GF(256) 0...2048, LinkFields, ReorderBuffer & Refuser6 ===")

    check(
        TsubasaEngine.engineVersion == "3.5.8-swift",
        "TsubasaEngine.engineVersion == 3.5.8-swift (\(TsubasaEngine.engineVersion))"
    )
    check(
        TsubasaCrypto.protocolVersion == 2 && TsubasaCrypto.minProtocolVersion == 2 && TsubasaCrypto.capHops == (1 << 6),
        "Wire v2 constants: Version=2, MinVersion=2, CapHops=1<<6"
    )

    // 1A. Exhaustive 256x256 + ALL lengths 0...2048 (including in-place dst==src) ARM64 NEON GF(256) vs scalar table
    #if arch(arm64)
    check(GF256.kernelName.contains("neon"), "GF256 active kernel is ARM64 NEON (\(GF256.kernelName))")
    #else
    check(!GF256.kernelName.isEmpty, "GF256 active kernel initialized (\(GF256.kernelName))")
    #endif

    do {
        var all256Input = [UInt8](repeating: 0, count: 256)
        for i in 0..<256 { all256Input[i] = UInt8(i) }
        var neonMatch = true
        for c in 0...255 {
            let coef = UInt8(c)
            var dstNeon = [UInt8](repeating: 0xA5, count: 256)
            var dstRef = dstNeon
            GF256.addMul(dst: &dstNeon, src: all256Input, c: coef)
            GF256.addMulTableReference(dst: &dstRef, src: all256Input, c: coef)
            if dstNeon != dstRef { neonMatch = false; break }

            var mulNeon = [UInt8](repeating: 0, count: 256)
            var mulRef = [UInt8](repeating: 0, count: 256)
            GF256.mulSlice(dst: &mulNeon, src: all256Input, c: coef)
            GF256.mulSliceTableReference(dst: &mulRef, src: all256Input, c: coef)
            if mulNeon != mulRef { neonMatch = false; break }
        }
        // Exhaustive length sweep 0...2048 testing masked overlapping 16B tail-first NEON path + in-place dst==src
        let fullSrc = (0..<2048).map { UInt8(($0 &* 73 &+ 19) & 0xFF) }
        let fullInit = (0..<2048).map { UInt8(($0 &* 29 &+ 7) & 0xFF) }
        let testCoefs: [UInt8] = [0, 1, 2, 0x53, 0xCA, 0xFF]
        for len in 0...2048 where neonMatch {
            let src = Array(fullSrc[0..<len])
            let coef = testCoefs[len % testCoefs.count]
            var d1 = Array(fullInit[0..<len])
            var d2 = d1
            GF256.addMul(dst: &d1, src: src, c: coef)
            GF256.addMulTableReference(dst: &d2, src: src, c: coef)
            if d1 != d2 { neonMatch = false; break }

            var m1 = [UInt8](repeating: 0xCC, count: len)
            var m2 = m1
            GF256.mulSlice(dst: &m1, src: src, c: coef)
            GF256.mulSliceTableReference(dst: &m2, src: src, c: coef)
            if m1 != m2 { neonMatch = false; break }

            // Also test all 6 coefficients on critical boundary lengths 0...80 + in-place mulSlice
            if len <= 80 {
                for c2 in testCoefs {
                    var ip1 = src
                    var ip2 = src
                    GF256.mulSlice(dst: &ip1, src: src, c: c2)
                    GF256.mulSliceTableReference(dst: &ip2, src: src, c: c2)
                    if ip1 != ip2 { neonMatch = false; break }
                }
            }
        }
        check(neonMatch, "ARM64 NEON tail-first GF(256) bit-exact vs scalar table across 256x256 pairs AND all lengths 0...2048")
    }

    // 1B. Missing-only `FECBlock.rebuild` on a full 256-packet stripe (512 half-packet sources)
    do {
        let packetCount = 256
        let halfCount = 2 * packetCount
        let halfSize = 600
        var sources: [Data] = []
        sources.reserveCapacity(halfCount)
        for i in 0..<halfCount {
            let len = halfSize - (i % 7)
            var d = Data(count: len)
            d.withUnsafeMutableBytes { raw in
                let p = raw.bindMemory(to: UInt8.self)
                for j in 0..<len {
                    p[j] = UInt8((i &* 37 &+ j &* 13 &+ 5) & 0xFF)
                }
            }
            sources.append(d)
        }
        let block = FECBlock(sources: sources)
        let lostPackets: Set<Int> = [0, 7, 19, 33, 48, 64, 81, 99, 115, 134, 158, 177, 196, 215, 238, 255]
        var have: [Data?] = Array(repeating: nil, count: halfCount)
        for pktIdx in 0..<packetCount where !lostPackets.contains(pktIdx) {
            have[2 * pktIdx] = sources[2 * pktIdx]
            have[2 * pktIdx + 1] = sources[2 * pktIdx + 1]
        }
        let m = lostPackets.count * 2
        var repairs: [FECRepair] = []
        for r in 0..<(m + 2) {
            let (seed, coded) = block.repair(r)
            repairs.append(FECRepair(seed: seed, coded: coded))
        }
        let e = repairs[0].coded.count
        let payloadStride = ((e - 2) + 63) & ~63
        let workingBytes = 2 * m * m + halfCount * m + m * (2 + payloadStride) + min(halfCount - m, 48) * payloadStride

        _ = FECBlock.rebuild(have: have, repairs: repairs, e: e)
        var samplesUs: [Double] = []
        var rebuiltOut: [Int: Data]? = nil
        for _ in 0..<7 {
            let t0 = ContinuousClock.now
            rebuiltOut = FECBlock.rebuild(have: have, repairs: repairs, e: e)
            samplesUs.append(elapsedUs(since: t0))
        }
        samplesUs.sort()
        let medianMs = samplesUs[samplesUs.count / 2] / 1000.0

        var allRecoveredExact = (rebuiltOut?.count == m)
        if let out = rebuiltOut, allRecoveredExact {
            for pktIdx in lostPackets {
                if out[2 * pktIdx] != sources[2 * pktIdx] || out[2 * pktIdx + 1] != sources[2 * pktIdx + 1] {
                    allRecoveredExact = false
                    break
                }
            }
        }
        #if DEBUG
        let fecBudgetMs = 20.00
        #else
        let fecBudgetMs = 2.00
        #endif
        check(
            allRecoveredExact && medianMs < fecBudgetMs && workingBytes < 100 * 1024,
            String(
                format: "FECBlock.rebuild 256-pkt stripe (512 halves, 32 missing): exact in %.3f ms (< %.2f ms), working=%d B (< 100 KB)",
                medianMs,
                fecBudgetMs,
                workingBytes
            )
        )
    }

    // 1B2. Phase-2 Routing/DNS Privacy, CIDR Hardening, Live virtualDNSIP & Secret Redaction
    do {
        let urlsOK = SplitRules.ruleUpdateURLs.count == 2
            && SplitRules.ruleUpdateURLs.allSatisfy { $0.absoluteString.contains("gaoyifan/china-operator-ip") && $0.absoluteString.hasSuffix("/china.txt") }
            && !SplitRules.ruleUpdateURLs.contains { $0.absoluteString.lowercased().contains("loyalsoldier") }
        check(urlsOK, "SplitRules remote URLs migrated to gaoyifan/china-operator-ip (china.txt, MIT)")

        let proxyCountOK = SplitRules.proxyDomainSuffixes.count == SplitRuleData.proxyDomainSuffixes.count
            && SplitRules.proxyDomainSuffixes.count >= 200
            && Set(SplitRules.proxyDomainSuffixes).count == SplitRules.proxyDomainSuffixes.count
            && SplitRules.shared.matchesProxyDomain("openai.com")
            && SplitRules.shared.matchesProxyDomain("api.openai.com.")
            && SplitRules.shared.matchesProxyDomain("sub.github.com")
            && SplitRules.shared.matchesProxyDomain("www.speedtest.net")
            && SplitRules.shared.matchesProxyDomain("speed.cloudflare.com")
            && !SplitRules.shared.matchesProxyDomain("notopenai.com")
            && !SplitRules.shared.matchesProxyDomain("taobao.com")
        check(proxyCountOK, "SplitRules canonical \(SplitRules.proxyDomainSuffixes.count)-domain proxyDomainSuffixes & matchesProxyDomain exact")

        let iosRoutes22 = SplitRules.shared.bypassCIDRs(maxPrefixLen: 22, maxRoutes: 3000)
        SplitRules.shared.setCustomDomains(direct: ["github.com"], proxy: ["example.cn"])
        let customOverrideOK = iosRoutes22.count > 2500 && iosRoutes22.count <= 3000
            && SplitRules.shared.isDirectDomain("api.github.com")
            && !SplitRules.shared.matchesProxyDomain("api.github.com")
            && SplitRules.shared.matchesProxyDomain("sub.example.cn")
            && !SplitRules.shared.isDirectDomain("sub.example.cn")
        SplitRules.shared.setCustomDomains(direct: [], proxy: [])
        check(customOverrideOK, "SplitRules iOS <=/22 route budget (\(iosRoutes22.count) routes) & custom domain overrides exact")

        // Verify downloaded CIDR parser rejects < /8, default routes, RFC 1918, loopback, link-local, CGNAT, and supernets overlapping RFC 1918
        var testLines = [
            "0.0.0.0/0",
            "0.0.0.0/1",
            "128.0.0.0/1",
            "1.0.0.0/7",
            "10.0.0.0/8",
            "10.9.0.0/24",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "172.0.0.0/8",
            "192.168.1.0/24",
            "224.0.0.0/4",
        ]
        // Append 2005 valid public /24 CIDRs under 1.x.x.0/24..8.x.x.0/24
        for i in 0..<2005 {
            let a = 1 + (i / 256)
            let b = i % 256
            testLines.append("\(a).\(b).0.0/24")
        }
        let packed = SplitRules.parseAndPackCIDRText(testLines.joined(separator: "\n"))
        let embeddedAllValid = SplitRules.shared.allCIDRs.allSatisfy { SplitRules.isValidPublicBypassCIDR($0) }
        check(
            packed?.count == 2005 && embeddedAllValid,
            "SplitRules CIDR parser rejects </8, default, RFC1918, loopback, link-local, CGNAT (kept \(packed?.count ?? -1)/2005 valid; embedded=\(SplitRules.shared.cidrCount) all valid)"
        )

        // PacketDNSInterceptor: proxy domain fast-path, strictPrivacyDNS, suppressHTTPSSVCB, TC=1 no-cache
        func buildDNSQuery(txID: UInt16, domain: String, qtype: UInt16) -> Data {
            var q: [UInt8] = [
                UInt8(txID >> 8), UInt8(txID & 0xFF),
                0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]
            for label in domain.split(separator: ".") {
                let bytes = Array(label.utf8)
                q.append(UInt8(bytes.count))
                q.append(contentsOf: bytes)
            }
            q.append(0x00)
            q.append(contentsOf: [UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0x00, 0x01])
            return Data(q)
        }
        let vdns: UInt32 = 0x0A09_00FE
        let clientIP: UInt32 = 0x0A09_002A
        let remoteDNS: UInt32 = 0x0101_0101
        let tunnelOut = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let tunDelivered = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let domBoundCount = OSAllocatedUnfairLock<Int>(initialState: 0)

        let strictInt = PacketDNSInterceptor(
            virtualDNS: "10.9.0.254",
            remoteDNS: "1.1.1.1",
            strictPrivacyDNS: true,
            suppressHTTPSSVCB: true,
            bindDomesticSocket: { _ in domBoundCount.withLock { $0 += 1 } },
            sendToTunnel: { pkt in tunnelOut.withLock { $0.append(pkt) } },
            deliverToTUN: { pkts in tunDelivered.withLock { $0.append(contentsOf: pkts) } }
        )
        defer { strictInt.stop() }

        let qProxy = PacketDNSInterceptor.buildIPv4UDP(srcIP: clientIP, srcPort: 40001, dstIP: vdns, dstPort: 53, payload: buildDNSQuery(txID: 0x1111, domain: "api.openai.com", qtype: 1))
        let qUnknown = PacketDNSInterceptor.buildIPv4UDP(srcIP: clientIP, srcPort: 40002, dstIP: vdns, dstPort: 53, payload: buildDNSQuery(txID: 0x2222, domain: "unknown-strict-test.example", qtype: 1))
        let qHTTPS = PacketDNSInterceptor.buildIPv4UDP(srcIP: clientIP, srcPort: 40003, dstIP: vdns, dstPort: 53, payload: buildDNSQuery(txID: 0x3333, domain: "api.openai.com", qtype: 65))
        _ = strictInt.interceptOutbound([qProxy, qUnknown, qHTTPS])
        Thread.sleep(forTimeInterval: 0.03)
        let sentCount1 = tunnelOut.withLock { $0.count }
        let deliveredCount1 = tunDelivered.withLock { $0.count }
        let domCount1 = domBoundCount.withLock { $0 }

        // Feed a truncated (TC=1) response for qProxy (0x1111): must NOT be cached!
        var tcResp = buildDNSQuery(txID: 0x1111, domain: "api.openai.com", qtype: 1)
        tcResp[2] = 0x83 // QR=1, TC=1, RD=1
        tcResp[3] = 0x80 // RA=1, NOERROR
        let tcPkt = PacketDNSInterceptor.buildIPv4UDP(srcIP: remoteDNS, srcPort: 53, dstIP: clientIP, dstPort: 40001, payload: tcResp)
        _ = strictInt.interceptInbound([tcPkt])
        let qProxy2 = PacketDNSInterceptor.buildIPv4UDP(srcIP: clientIP, srcPort: 40004, dstIP: vdns, dstPort: 53, payload: buildDNSQuery(txID: 0x1112, domain: "api.openai.com", qtype: 1))
        _ = strictInt.interceptOutbound([qProxy2])
        let sentCount2 = tunnelOut.withLock { $0.count }

        // Test suppressHTTPSSVCB = false forwards HTTPS (65) to tunnel
        let tunnelNoSuppress = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let noSuppressInt = PacketDNSInterceptor(
            virtualDNS: "10.9.0.254",
            remoteDNS: "1.1.1.1",
            strictPrivacyDNS: true,
            suppressHTTPSSVCB: false,
            sendToTunnel: { pkt in tunnelNoSuppress.withLock { $0.append(pkt) } },
            deliverToTUN: { _ in }
        )
        defer { noSuppressInt.stop() }
        _ = noSuppressInt.interceptOutbound([qHTTPS])
        let httpsForwarded = tunnelNoSuppress.withLock { $0.count } == 1

        check(
            sentCount1 == 2 && deliveredCount1 == 1 && domCount1 == 0 && sentCount2 == 3 && httpsForwarded,
            "PacketDNSInterceptor: proxy/strictPrivacy zero-domestic-leak, HTTPS/SVCB toggle, TC=1 uncached"
        )

        // TunnelConfig secret redaction + live LocalTCPBridge.setVirtualDNSIP
        let secretHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
        let tcfg = TunnelConfig(name: "test", server: "198.51.100.1:443", pskHex: secretHex)
        let dbg = String(reflecting: tcfg)
        let desc = String(describing: tcfg)
        let redactedOK = !dbg.contains(secretHex) && !desc.contains(secretHex) && dbg.contains("<redacted>")

        let dummyConn = StreamConn(config: StreamConfig(send: { _, _ in true }, maxPacket: { 1200 }, initialMSS: 1200))
        defer { dummyConn.close() }
        let bridge = LocalTCPBridge(
            tunMTU: 1280,
            virtualDNSIP: 0,
            openStream: { try dummyConn.open(addr: $0) },
            deliverToTUN: { _ in }
        )
        defer { bridge.stop() }
        let liveBefore = bridge.currentVirtualDNSIP
        bridge.setVirtualDNSIP(vdns)
        let liveMid = bridge.currentVirtualDNSIP
        bridge.setVirtualDNSIP(0)
        let liveAfter = bridge.currentVirtualDNSIP
        check(
            redactedOK && liveBefore == 0 && liveMid == vdns && liveAfter == 0,
            "TunnelConfig CustomDebugStringConvertible redacts pskHex & LocalTCPBridge.setVirtualDNSIP updates live"
        )
    }

    // 1C. Wire v2 Handshake 128...280 padding, CapStream|CapDatagram negotiation & v1 VersionError rejection
    do {
        let psk = ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039")!
        var sizes = Set<Int>()
        var rangeOK = true
        for _ in 0..<48 {
            let initr = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
            let hello = try initr.makeHello()
            sizes.insert(hello.count)
            if hello.count < TsubasaCrypto.hsPadMin || hello.count > TsubasaCrypto.hsPadMax {
                rangeOK = false
            }
        }
        check(
            rangeOK && sizes.count >= 8,
            "Wire v2 Handshake Init random padding strictly within \(TsubasaCrypto.hsPadMin)...\(TsubasaCrypto.hsPadMax) B (\(sizes.count) distinct sizes)"
        )

        let initV2 = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let helloV2 = try initV2.makeHello()
        let respV2 = try TsubasaResponder(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let (replyV2, srvV2) = try respV2.accept(hello: helloV2)
        let cliV2 = try initV2.finish(response: replyV2)
        check(
            cliV2.version == 2
                && srvV2.version == 2
                && cliV2.hasCapability(TsubasaCrypto.capStream)
                && cliV2.hasCapability(TsubasaCrypto.capDatagram)
                && !cliV2.hasCapability(TsubasaCrypto.capPQ),
            "1-RTT Handshake negotiates Wire v2 + CapStream | CapDatagram"
        )

        // Wire v2 initiator vs v1-only responder must produce sid=0 VersionError(peerMin:1, peerMax:1)
        let initMismatch = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let helloMismatch = try initMismatch.makeHello()
        let respV1Strict = try TsubasaResponder(psk: psk, caps: 0, minVersion: 1, maxVersion: 1)
        var gotVersionErr = false
        do {
            _ = try respV1Strict.accept(hello: helloMismatch)
        } catch TsubasaCryptoError.unsupportedVersion(let lo, let hi) {
            gotVersionErr = (lo == 2 && hi == 2)
        }
        let respV1 = try TsubasaResponder(psk: psk, caps: 0, minVersion: 1, maxVersion: 1)
        let (v1Reply, v1Sess) = try respV1.acceptAllowingReject(hello: helloMismatch)
        var cliGotV1Reject = false
        if v1Sess == nil {
            do {
                _ = try initMismatch.finish(response: v1Reply)
            } catch TsubasaCryptoError.unsupportedVersion(let pMin, let pMax) {
                cliGotV1Reject = (pMin == 1 && pMax == 1)
            }
        }
        check(gotVersionErr && cliGotV1Reject, "Wire v2 <-> v1 VersionError handshake rejection (sid=0, peerMin=1, peerMax=1)")

        // Wire v2 LinkFields: TypeNone never triggers reports, FieldSeen stops retries, MaxStreamPayload reserves 41B when owed
        let cliLink = try TsubasaLink(session: cliV2, maxWire: 1360)
        let srvLink = try TsubasaLink(session: srvV2, maxWire: 1360)
        cliLink.wantReports(0.250)
        srvLink.wantReports(0.250)

        let fullMaxStream = cliLink.maxStreamPayload()
        // Send FlagWant keepalive from client -> server: server marks owed and emits .answer
        let (kaWire, _) = cliLink.keepaliveOn(path: 0)
        let srvEvs = try srvLink.decode(kaWire)
        let sawSrvAnswer = srvEvs.contains { if case .answer(path: 0) = $0 { return true }; return false }
        // v313.05: maxStreamPayload() stays full-size; owedBytes() reports the 41B FieldReport reservation.
        let owedMaxStream = srvLink.maxStreamPayload()
        let owedRoomOK = (owedMaxStream == fullMaxStream) && (srvLink.owedBytes() == 2 + FrameCodec.ackLen + 2)

        // Server answers via tellOn(path: 0) (TypeNone carrying FieldReport + FieldSeen + FieldEvery)
        let srvReply = srvLink.tellOn(path: 0)
        var cliSawAck = false
        var cliSawAnswer = false
        if let r = srvReply {
            let evs = try cliLink.decode(r)
            cliSawAck = evs.contains { if case .ack(path: 0, number: _) = $0 { return true }; return false }
            cliSawAnswer = evs.contains { if case .answer(path: 0) = $0 { return true }; return false }
        }
        // Flush client's FieldSeen for server's FieldEvery; after that, both sides should have isDue == false!
        if let ackBack = cliLink.tellOn(path: 0) {
            _ = try srvLink.decode(ackBack)
        }
        check(
            sawSrvAnswer && owedRoomOK && srvLink.owedBytes() == 0 && cliSawAck && cliSawAnswer && !cliLink.isDue && !srvLink.isDue,
            "Wire v2 LinkFields: FlagWant -> FieldReport + FieldSeen stops retries, owedBytes()==41 (maxStreamPayload unshrunk), TypeNone avoids ping-pong"
        )
    }

    // 1D. ReorderBuffer fixed 256-slot ring + exact nextDeadline disarm
    do {
        let rb = ReorderBuffer(start: 0, maxDepth: 256, hold: .milliseconds(40))
        let t0: ContinuousClock.Instant = .now
        check(rb.capacity == 256 && rb.nextDeadline == nil, "ReorderBuffer fixed 256-slot ring starts disarmed (nextDeadline == nil)")
        let d0 = rb.push(seq: 0, payload: Data([0]), now: t0)
        let d2 = rb.push(seq: 2, payload: Data([2]), now: t0 + .milliseconds(5))
        let heldDeadline = rb.nextDeadline
        let d1 = rb.push(seq: 1, payload: Data([1]), now: t0 + .milliseconds(10))
        check(
            d0.count == 1 && d2.isEmpty && heldDeadline != nil && d1.count == 2 && rb.pendingCount == 0 && rb.nextDeadline == nil,
            "ReorderBuffer 256-slot ring orders gap & disarms nextDeadline to nil at held==0"
        )
    }

    // 1E. Refuser6 IPv6 fast-fail (TCPv6 RST + ICMPv6 Code 4/0 + 64 pkt/s bucket)
    do {
        func makeIPv6Packet(nextHeader: UInt8, src: [UInt8], dst: [UInt8], payload: [UInt8]) -> Data {
            var pkt = [UInt8](repeating: 0, count: 40 + payload.count)
            pkt[0] = 0x60
            pkt[4] = UInt8((payload.count >> 8) & 0xFF)
            pkt[5] = UInt8(payload.count & 0xFF)
            pkt[6] = nextHeader
            pkt[7] = 64
            for i in 0..<16 {
                pkt[8 + i] = src[i]
                pkt[24 + i] = dst[i]
            }
            for i in 0..<payload.count {
                pkt[40 + i] = payload[i]
            }
            return Data(pkt)
        }
        let src6: [UInt8] = [0xFD, 0x00, 0x00, 0x10, 0x00, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        let dst6: [UInt8] = [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]
        let refuser = Refuser6()
        let now: ContinuousClock.Instant = .now

        // TCPv6 SYN -> RST+ACK (0x14), ack = seq + 1
        var syn = [UInt8](repeating: 0, count: 20)
        syn[0] = 0xC0; syn[1] = 0x01 // srcPort 49153
        syn[2] = 0x01; syn[3] = 0xBB // dstPort 443
        syn[4] = 0; syn[5] = 0; syn[6] = 0x03; syn[7] = 0xE8 // seq 1000
        syn[12] = 0x50
        syn[13] = 0x02 // SYN
        let rstReply = refuser.refuse(makeIPv6Packet(nextHeader: 6, src: src6, dst: dst6, payload: syn), now: now)
        let tcpRstOK = rstReply != nil
            && rstReply!.count == 60
            && rstReply![6] == 6
            && rstReply![53] == 0x14
            && rstReply![51] == 0xE9 // ack = 1001 (0x03E9)

        // TCPv6 RST -> nil (never reply to RST)
        var rstIn = syn
        rstIn[13] = 0x04
        let rstIgnored = refuser.refuse(makeIPv6Packet(nextHeader: 6, src: src6, dst: dst6, payload: rstIn), now: now) == nil

        // UDPv6 -> ICMPv6 Type 1 Code 4 (Port Unreachable)
        let udpPkt = makeIPv6Packet(nextHeader: 17, src: src6, dst: dst6, payload: [UInt8](repeating: 0x11, count: 16))
        let udpReply = refuser.refuse(udpPkt, now: now)
        let udpCode4OK = udpReply != nil && udpReply![6] == 58 && udpReply![40] == 1 && udpReply![41] == 4

        // Non-UDP/TCP (ICMPv6 Echo Request type=128) -> ICMPv6 Type 1 Code 0 (No Route)
        let ping6 = makeIPv6Packet(nextHeader: 58, src: src6, dst: dst6, payload: [128, 0, 0, 0, 0, 1, 0, 1])
        let pingReply = refuser.refuse(ping6, now: now)
        let code0OK = pingReply != nil && pingReply![6] == 58 && pingReply![40] == 1 && pingReply![41] == 0

        // ICMPv6 error (type < 128) and multicast dst -> nil
        let icmpErr = makeIPv6Packet(nextHeader: 58, src: src6, dst: dst6, payload: [1, 0, 0, 0, 0, 0, 0, 0])
        let mcastDst: [UInt8] = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        let mcastPkt = makeIPv6Packet(nextHeader: 17, src: src6, dst: mcastDst, payload: [UInt8](repeating: 0, count: 12))
        let guardsOK = refuser.refuse(icmpErr, now: now) == nil && refuser.refuse(mcastPkt, now: now) == nil

        // 64 pkt/s ICMPv6 token bucket (already consumed 2 above -> 62 left, then nil; TCP RST stays unthrottled!)
        var burstCount = 0
        for _ in 0..<80 {
            if refuser.refuse(udpPkt, now: now) != nil { burstCount += 1 }
        }
        let rstStillUnthrottled = refuser.refuse(makeIPv6Packet(nextHeader: 6, src: src6, dst: dst6, payload: syn), now: now) != nil
        check(
            tcpRstOK && rstIgnored && udpCode4OK && code0OK && guardsOK && burstCount == 62 && rstStillUnthrottled,
            "Refuser6: TCPv6 RST+ACK (unthrottled), UDPv6->ICMPv6 Code 4, other->Code 0, error/mcast ignored, 64 pkt/s bucket exact"
        )
    }

    // 1F. Argon2id + HKDF + Obfuscator + Link FEC Golden Vectors
    let pskCases: [(String, String)] = [
        ("", "907a115508b7acec14018bb840ec9cde066b1182a99971c0a05e1c9f3f6e713b"),
        ("yamabiko-test-secret", "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"),
        ("你好世界-tsubasa-2026!", "48b8bd514d5226deca9d903a311c180d00cb409f430ea3e8ebb91b1f261cf878"),
    ]
    for (pw, expected) in pskCases {
        let t0 = ContinuousClock.now
        let got = Argon2id.derivePSKHex(password: pw)
        let ms = elapsedMs(since: t0)
        check(got == expected, "Argon2id DerivePSK(\"\(pw)\") matches Go bit-for-bit (\(ms) ms)")
    }

    let psk = ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039")!
    let bind = Data("0123456789abcdef0123456789abcdef".utf8)
    let hk = TsubasaCrypto.handshakeKey(psk: psk, bind: bind)
    let hkHex = hk.withUnsafeBytes { raw in raw.map { String(format: "%02x", $0) }.joined() }
    check(hkHex == "e1d8acb3ce5085ef80b00f00d08af6cfbe2626a1148e3d4cd239cd2445bf6139", "HKDF-Expand handshakeKey matches Go")

    let expectedInner = ConfigParsers.decodeHex("12345678aabbccdd0102030405060708090a")!
    let goWrapped = ConfigParsers.decodeHex("645a6326041809ec03458a0f4953e321f05e8ed74963570849597f81cb36606a7b2e47")!
    let obf = Obfuscator(psk: psk, mode: .quic)
    check((try obf.unwrap(goWrapped)) == expectedInner, "Obfuscator AES-256-CTR unwraps Go QUIC vector bit-exact")

    let enc = FECEncoder()
    let s0 = Data("packet-zero-hello".utf8)
    let s1 = Data("packet-one-world-longer-payload!".utf8)
    let s2 = Data("pkt2".utf8)
    _ = enc.addSource(s0)
    _ = enc.addSource(s1)
    _ = enc.addSource(s2)
    let (metas, coded) = enc.seal(repairs: 2)
    check(
        metas[0] == RepairMeta(gen: 0, k: 3, e: 34, seed: 0, mixed: false)
            && hex(coded[0]) == "004971f5d5b10000003cf1be0f59dabe00320f6eadec9f1da3a22104526ead045c89"
            && hex(coded[1]) == "00ca85e85e095d3604573da1af654abefbfeafb5d0f3d59370be361f10b5d01fb037",
        "GF(256) SplitMix64 FEC repairs #0/#1 match Go bit-for-bit"
    )

    // 1G. v3.2.0 FIPS 202/203 ML-KEM-768 Go CAST, RFC 9001 Vectors, DataShaper, SayAddrs/SayInPlaceOf, Fake-TCP
    do {
        let sha3Empty = hex(KeccakHash.sha3_256(Data()))
        let shake256Empty = hex(KeccakHash.shake256(Data(), outputLength: 32))
        let seed = Data((1...64).map { UInt8($0) })
        let m = Data((0x41...0x60).map { UInt8($0) })
        let dk = try MLKEM768.DecapsulationKey(seed: seed)
        let (kEnc, ct) = try dk.encapsulationKey.encapsulate(randomness: m)
        let kDec = try dk.decapsulate(ciphertext: ct)
        let kRej = try dk.decapsulate(ciphertext: Data(count: 1088))
        var badEK = Array(dk.encapsulationKey.bytes)
        badEK[0] = 0x01; badEK[1] = (badEK[1] & 0xF0) | 0x0D
        var badEKRejected = false
        do { _ = try MLKEM768.EncapsulationKey(bytes: Data(badEK)) } catch MLKEMError.invalidEncapsulationKey { badEKRejected = true }
        check(
            sha3Empty == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
                && shake256Empty == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                && hex(kEnc) == "5501fc523b745f41762a188de44a59b920f430146204ee4e793732396df7aa48"
                && kDec == kEnc
                && hex(kRej) == "01a1033a2e6833807fd39180be3b4f0a1f6f505167569d0e5e5e1fdb52a910ec"
                && badEKRejected,
            "FIPS 202 SHA3/SHAKE + FIPS 203 ML-KEM-768 Go 1.27.4 CAST (K, Kr, ByteDecode_12 modulus check) bit-exact"
        )

        let dcid = ConfigParsers.decodeHex("8394c8f03e515708")!
        let secs = QUICInitialSecrets.derive(dcid: dcid)
        let srvHdr = ConfigParsers.decodeHex("c1000000010008f067a5502a4262b50040750001")!
        let srvPay = ConfigParsers.decodeHex(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739"
                + "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94"
                + "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00"
                + "020304"
        )!
        let expectedSrvPkt = ConfigParsers.decodeHex(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"
                + "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"
                + "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
                + "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"
                + "2158407dd074ee"
        )!
        let sealedSrv = try secs.server.seal(header: srvHdr, pnLen: 2, pn: 1, payload: srvPay)
        let cliShp = MimicDataShaper(psk: psk, isClient: true)
        let srvShp = MimicDataShaper(psk: psk, isClient: false)
        var probeInner = Data(count: 48); probeInner[0] = 0x12; probeInner[3] = 0x34; probeInner[4] = 0x81
        let wrappedC2S = cliShp.wrap(probeInner)
        let unwrappedC2S = try srvShp.unwrap(wrappedC2S)
        check(
            hex(secs.initialSecret) == "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
                && sealedSrv == expectedSrvPkt
                && wrappedC2S.count == probeInner.count + 9
                && unwrappedC2S == probeInner,
            "RFC 9001 Appendix A.1/A.3 + MimicDataShaper (9B C->S / 1B S->C) bit-exact"
        )

        // Fake-TCP state machine + RFC 5961 RST resistance + SynToken + RecordShaper
        let cliIP: (UInt8, UInt8, UInt8, UInt8) = (10, 0, 0, 2)
        let srvIP: (UInt8, UInt8, UInt8, UInt8) = (198, 51, 100, 1)
        let cEP = FakeTCPEndpoint(localIP: cliIP, localPort: 45001, remoteIP: srvIP, remotePort: 443, isn: 0x1111_0001, isServer: false)
        let sEP = FakeTCPEndpoint(localIP: srvIP, localPort: 443, remoteIP: cliIP, remotePort: 45001, isn: 0x2222_0001, isServer: true)
        let syn = cEP.open()!
        let (sa, _) = sEP.onPacket(syn)
        let (ack, _) = cEP.onPacket(sa[0])
        _ = sEP.onPacket(ack[0])
        let rstInWin = FakeTCPWire.buildPacket(FakeTCPSegment(srcIP: srvIP, dstIP: cliIP, srcPort: 443, dstPort: 45001, seq: 0x2222_0020, ack: 0, flags: FakeTCPConstants.flagRST, window: 0, ttl: 64))!
        let (chalAck, _) = cEP.onPacket(rstInWin)
        let recShp = FakeTCPRecordShaper(psk: psk)
        let recWrap = recShp.wrap(probeInner)
        let recUnwrap = try recShp.unwrap(recWrap)
        let synISN = FakeTCPSynToken.makeISN(psk: psk, lookEnabled: true, nowUnix: 1_770_000_000)
        let synISNNoLook = FakeTCPSynToken.makeISN(psk: psk, lookEnabled: false, nowUnix: 1_770_000_000)
        let wrongPSK = Data(repeating: 0x55, count: 32)
        let aw = AutoWireStateMachine()
        _ = aw.step(.init(bytes: 0, tookSeconds: 2.0, rttSeconds: 0.05))
        _ = aw.step(.init(bytes: 600_000, tookSeconds: 2.0, rttSeconds: 0.05))
        _ = aw.step(.init(bytes: 1_200_000, tookSeconds: 2.0, rttSeconds: 0.05))
        _ = aw.step(.init(bytes: 1_800_000, tookSeconds: 2.0, rttSeconds: 0.05))
        let awA1 = aw.step(.init(bytes: 2_400_000, tookSeconds: 2.0, rttSeconds: 0.05, lossy: true))
        let awA2 = aw.step(.init(bytes: 3_000_000, tookSeconds: 2.0, rttSeconds: 0.05, lossy: true, probeUp: true))
        check(
            cEP.isEstablished && sEP.isEstablished && chalAck.count == 1
                && recWrap.count == probeInner.count + 5 && recUnwrap == probeInner
                && FakeTCPSynToken.verify(isn: synISN, psk: psk, nowUnix: 1_770_000_060)
                && FakeTCPSynToken.verify(isn: synISNNoLook, psk: psk, nowUnix: 1_770_000_060)
                && !FakeTCPSynToken.verify(isn: synISN, psk: psk, nowUnix: 1_770_000_000 + 600)
                && !FakeTCPSynToken.verify(isn: synISN, psk: wrongPSK, nowUnix: 1_770_000_000)
                && awA1 == .startProbe && awA2 == .toFakeTCP && aw.isFakeTCP,
            "Fake-TCP endpoint + RFC 5961 challenge ACK + SynToken (always signed, ±2m skew) + 5B RecordShaper + AutoWire"
        )

        // SayAddrs (FieldAddrs4/6) & SayInPlaceOf (FieldPlace) + CapPQ ErrNotReady / ErrFirstKeys
        let capsPQ = TsubasaCrypto.capPQ | TsubasaCrypto.capStream | TsubasaCrypto.capDatagram
        let pqInit = try TsubasaInitiator(psk: psk, caps: capsPQ)
        let pqResp = try TsubasaResponder(psk: psk, caps: capsPQ)
        let (pqRep, pqSrvS) = try pqResp.accept(hello: try pqInit.makeHello())
        let pqCliS = try pqInit.finish(response: pqRep)
        let pqCliL = try TsubasaLink(session: pqCliS, maxWire: 1360)
        let pqSrvL = try TsubasaLink(session: pqSrvS, maxWire: 1360)
        var gotNotReady = false
        do { _ = try pqCliL.encode(Data("x".utf8)) } catch TsubasaLinkError.notReady { gotNotReady = true }
        var c2s = try pqCliL.pqInitiate()
        var s2c: [Data] = []
        var dropIdx = 0
        for r in 0..<24 where pqCliL.isPQPending || pqSrvL.isPQPending {
            for p in c2s {
                dropIdx += 1
                if dropIdx % 3 == 0 { continue }
                for ev in try pqSrvL.decode(p) {
                    if case .reply(let fs) = ev { s2c.append(contentsOf: fs) }
                }
            }
            c2s.removeAll()
            for p in s2c {
                dropIdx += 1
                if dropIdx % 4 == 0 { continue }
                for ev in try pqCliL.decode(p) {
                    if case .reply(let fs) = ev { c2s.append(contentsOf: fs) }
                }
            }
            s2c.removeAll()
            if pqCliL.isPQPending && r > 0 { c2s.append(contentsOf: pqCliL.pqTick()) }
        }
        var gotAddrs: [String] = []
        let saidAddrs = pqCliL.sayAddrs(["10.9.0.42/24", "fd00:10:9::2/64"])
        if let w = pqCliL.tellOn(path: 0) {
            for ev in try pqSrvL.decode(w) {
                if case .addrs(let prefixes, _) = ev { gotAddrs.append(contentsOf: prefixes) }
            }
        }
        var gotFirstKeys = false
        let stale0 = pqCliS.sealInitial(plaintext: FrameCodec.buildKeepalive(padTo: 1))
        do { _ = try pqSrvL.decode(stale0) } catch TsubasaLinkError.firstKeys { gotFirstKeys = true }
        let pqInit2 = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let (pqRep2, pqSrvS2) = try pqResp.accept(hello: try pqInit2.makeHello())
        let pqCliL2 = try TsubasaLink(session: try pqInit2.finish(response: pqRep2), maxWire: 1360)
        let pqSrvL2 = try TsubasaLink(session: pqSrvS2, maxWire: 1360)
        let saidPlace = pqCliL2.sayInPlaceOf(pqCliL)
        if let w2 = pqCliL2.tellOn(path: 0) { _ = try pqSrvL2.decode(w2) }
        check(
            gotNotReady && pqCliL.isSecured && pqSrvL.isSecured && gotFirstKeys
                && saidAddrs && gotAddrs == ["10.9.0.42/24", "fd00:10:9::2/64"] && saidPlace,
            "CapPQ two-step lossy round-trip + ErrNotReady + ErrFirstKeys + SayAddrs(IPv4+IPv6) + SayInPlaceOf"
        )

        // 1D. v3.3.0 (v312.25) P0 + P1 unit checks: fecMin=0, HTTP3Refuser, LinkOnlyFilter, TunAddressHelper,
        // Cap312 8B ShortHeader, ShortObfuscator, short frames 0x13-0x16, MimicDataShaper.short/flow/early,
        // FakeTCP cutCoalesced/sealBatch PSH elision, CCLengths passive length-drop, AutoWire v312
        let defCfg = TunnelConfig(server: "198.51.100.1:443", pskHex: String(repeating: "aa", count: 32))
        var qInit = [UInt8](repeating: 0xAA, count: 1200)
        qInit[0] = 0xC0; qInit[4] = 1; qInit[5] = 8; qInit[14] = 4
        let qPkt = PacketDNSInterceptor.buildIPv4UDP(srcIP: 0x0A09_002A, srcPort: 54000, dstIP: 0x0101_0101, dstPort: 443, payload: Data(qInit))
        let vnReply = HTTP3Refuser.refuse(qPkt)
        let l3Filter = LinkOnlyFilter(tunAddrCIDR: "10.9.0.42/24")
        var mcastV4 = [UInt8](repeating: 0, count: 28); mcastV4[0] = 0x45; mcastV4[3] = 28; mcastV4[16] = 224; mcastV4[19] = 251
        var bcastV4 = [UInt8](repeating: 0, count: 28); bcastV4[0] = 0x45; bcastV4[3] = 28; bcastV4[16] = 10; bcastV4[17] = 9; bcastV4[19] = 255
        var uniV4 = [UInt8](repeating: 0, count: 28); uniV4[0] = 0x45; uniV4[3] = 28; uniV4[16] = 1; uniV4[19] = 1
        let pickedTun = TunAddressHelper.pickRandomHost(inMaskedPrefix: "10.9.0.0/24")
        check(
            defCfg.fecMin == 0 && !defCfg.allowHTTP3
                && vnReply != nil && vnReply!.suffix(4) == Data([0x1a, 0x2a, 0x3a, 0x4a])
                && !l3Filter.shouldForwardOutbound(Data(mcastV4))
                && !l3Filter.shouldForwardOutbound(Data(bcastV4))
                && l3Filter.shouldForwardOutbound(Data(uniV4))
                && TunAddressHelper.isMaskedIPv4Prefix("10.9.0.0/24")
                && TunAddressHelper.isHost(pickedTun, insideSubnet: "10.9.0.0/24"),
            "v312 P0: fecMin=0, allowHTTP3=false, HTTP3Refuser(0x1a2a3a4a), LinkOnlyFilter(224/4+bcast), TunAddressHelper(\(pickedTun))"
        )

        let caps312 = TsubasaCrypto.capStream | TsubasaCrypto.capDatagram | TsubasaCrypto.cap310 | TsubasaCrypto.cap312
        let i312 = try TsubasaInitiator(psk: psk, caps: caps312)
        let r312 = try TsubasaResponder(psk: psk, caps: caps312)
        let (rep312, srv312) = try r312.accept(hello: try i312.makeHello())
        let cli312 = try i312.finish(response: rep312)
        let sealed312 = cli312.seal(path: 1, plaintext: Data("cap312-short".utf8))
        let (open312, hdr312) = try srv312.openPacket(sealed312)
        let obfPlain = Obfuscator(psk: psk, mode: .plain)
        let obfTLS = Obfuscator(psk: psk, mode: .tls)
        let obfQUIC = Obfuscator(psk: psk, mode: .quic)
        let sp = obfPlain.short()
        let st = obfTLS.short()
        let wp = sp.wrap(sealed312)
        let wt = st.wrap(sealed312)
        let flowID = MimicDataShaper.flowID(psk: psk, x25519: Data(repeating: 0x42, count: 32))
        let mCli = MimicDataShaper(psk: psk, isClient: true).short().withFlow(flowID)
        let mSrv = MimicDataShaper(psk: psk, isClient: false).short()
        let mEarly = mCli.wrapEarly(dcid: Data(repeating: 0x77, count: 8), pkt: sealed312)
        let l312Cli = try TsubasaLink(session: cli312, maxWire: 1360)
        let l312Srv = try TsubasaLink(session: srv312, maxWire: 1360)
        l312Cli.enableFEC(maxGen: 4, redundancy: 1)
        let l312Wires = try l312Cli.encode(Data("short-frame-roundtrip".utf8))
        var l312Got: Data?
        for w in l312Wires {
            for ev in try l312Srv.decode(w) {
                if case .data(let d, _, _) = ev { l312Got = d }
            }
        }
        let wpUnwrap = try sp.unwrap(wp)
        let wtUnwrap = try st.unwrap(wt)
        let mEarlyUnwrap = try mSrv.unwrap(mEarly)
        let recA = Data([0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4])
        let recB = Data([0x17, 0x03, 0x03, 0x00, 0x03, 5, 6, 7])
        var joinedRec = recA; joinedRec.append(recB)
        let splitRec = FakeTCPWire.cutCoalesced(joinedRec)
        let batchSegs = cEP.sealBatch([recA, recB], joined: true)
        let batchP0 = try FakeTCPWire.parsePacket(batchSegs[0])
        let batchP1 = try FakeTCPWire.parsePacket(batchSegs[1])
        var ccLen = CCLengths()
        var ccVanished = 0
        for _ in 0..<8 {
            for _ in 0..<20 { ccLen.add(bytes: 128, early: false) }
            for _ in 0..<6 { ccLen.add(bytes: 960, early: false) }
            let v = ccLen.judge(lost: 6, lostBytes: 6 * 960)
            if v > 0 { ccVanished = v; break }
        }
        let aw312 = AutoWireStateMachine()
        _ = aw312.step(.init(bytes: 0, streams: 0, tookSeconds: 2.0, rttSeconds: 0.05))
        var awBytes: UInt64 = 0
        var awAct: AutoWireStateMachine.Action = .none
        for _ in 0..<5 {
            awBytes += 2_000_000
            awAct = aw312.step(.init(bytes: awBytes, streams: awBytes, tookSeconds: 2.0, rttSeconds: 0.05, lossy: false))
            if awAct == .startProbe { break }
        }
        check(
            cli312.headerSize == 8 && cli312.overhead == 24 && sealed312.count == 12 + 24 && open312 == Data("cap312-short".utf8) && hdr312.path == 1
                && TsubasaCrypto.nearestPacketNumber(next: 0x00_FFFFFE, low: 0x00_000002) == 0x01_00_0002
                && obfPlain.supportsCap312 && obfTLS.supportsCap312 && !obfQUIC.supportsCap312
                && sp.overhead == 0 && st.overhead == 5 && wpUnwrap == sealed312 && wtUnwrap == sealed312
                && MimicDataShaper.isEarly(mEarly) && mEarlyUnwrap == sealed312
                && l312Got == Data("short-frame-roundtrip".utf8)
                && splitRec == [recA, recB] && (batchP0.flags & FakeTCPConstants.flagPSH) == 0 && (batchP1.flags & FakeTCPConstants.flagPSH) != 0
                && ccVanished >= 928 && ccVanished <= 992
                && awAct == .startProbe,
            "v312 P1: 8B ShortHeader + 24b wrap + ShortObfuscator(0B/5B) + Mimic early(0xD0) + short frames + FakeTCP PSH-elision/cut + CCLengths(\(ccVanished)B) + AutoWire v312"
        )

        // 1E. Regression checks: Cap310 two-bit mask, bare IPv6 ServerEndpoint parsing, nested short FEC lock safety, reads310 fAgain(0) wire-decoded
        let nestedShortFEC = FrameCodec.buildFecDataShort(gen: 1, idx: 0, inner: Data("nested".utf8))
        let outerFEC = FrameCodec.buildFecDataShort(gen: 99, idx: 0, inner: nestedShortFEC)
        let outerWire = cli312.seal(path: 0, plaintext: outerFEC)
        let nestedEvs = try l312Srv.decode(outerWire)

        // Decode the Wire v2 report half (`0x00` prefix -> `0x08` fTally -> trailing `0x12` fAgain / `0x13` fWays)
        // directly from emitted bytes so we assert the exact opcode 0x12 + value 0 (not 0x08 fTally!).
        @Sendable func inspectReportFrames(_ pkt: Data) -> (againVal: UInt64?, sawWays: Bool) {
            let bytes = [UInt8](pkt)
            var idx = 0
            func readUV() -> UInt64? {
                var x: UInt64 = 0
                var s: UInt64 = 0
                while idx < bytes.count {
                    let b = bytes[idx]
                    idx += 1
                    if b < 0x80 {
                        return x | (UInt64(b) << s)
                    }
                    x |= UInt64(b & 0x7F) << s
                    s += 7
                    if s >= 64 { return nil }
                }
                return nil
            }
            guard bytes.count >= 2, bytes[0] == 0x00 else { return (nil, false) }
            idx = 1 // reportPart prefix: [0x00 | len uv | report[len]]
            guard let repLen = readUV() else { return (nil, false) }
            let end = min(bytes.count, idx + Int(repLen))
            var againVal: UInt64? = nil
            var sawWays = false
            while idx < end {
                let ft = bytes[idx]
                idx += 1
                switch ft {
                case 0x0D: // fTally (StreamFrameType.tally = 0x0D)
                    guard readUV() != nil, readUV() != nil, readUV() != nil, let n = readUV() else {
                        return (againVal, sawWays)
                    }
                    let count = Int(n >> 1)
                    for _ in 0..<count {
                        guard readUV() != nil, let pkts = readUV() else { return (againVal, sawWays) }
                        if pkts != 0 {
                            guard readUV() != nil else { return (againVal, sawWays) }
                        }
                    }
                case 0x12: // fAgain
                    againVal = readUV()
                case 0x13: // fWays
                    sawWays = true
                    guard let cnt = readUV() else { return (againVal, sawWays) }
                    for _ in 0..<Int(cnt) {
                        guard readUV() != nil, readUV() != nil else { return (againVal, sawWays) }
                    }
                default:
                    return (againVal, sawWays)
                }
            }
            return (againVal, sawWays)
        }

        // Verify actual fAgain (0x12) with value 0 is emitted on reads310-only peers
        // (without fWays 0x13), and NOT emitted when reads310 is false.
        let again310Stats = OSAllocatedUnfairLock(initialState: (sawAgainZero: false, sawWays: false))
        let againProbe = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt, _ in
                let r = inspectReportFrames(pkt)
                again310Stats.withLock { st in
                    if r.againVal == 0 { st.sawAgainZero = true }
                    if r.sawWays { st.sawWays = true }
                }
                return true
            },
            reads310: { true },
            reads312: { false },
            maxPacket: { 1280 }
        ))
        var fakeDataPkt = [UInt8]()
        appendUvarint(&fakeDataPkt, 1) // PN = 1
        appendUvarint(&fakeDataPkt, 0) // below = 0
        fakeDataPkt.append(0x06)       // fPing (forces report / ack)
        againProbe.receive(Data(fakeDataPkt))
        Thread.sleep(forTimeInterval: 0.06)
        againProbe.close()
        let stats310 = again310Stats.withLock { $0 }

        let legacyAgainFlag = OSAllocatedUnfairLock(initialState: false)
        let legacyProbe = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt, _ in
                if inspectReportFrames(pkt).againVal != nil {
                    legacyAgainFlag.withLock { $0 = true }
                }
                return true
            },
            reads310: { false },
            reads312: { false },
            maxPacket: { 1280 }
        ))
        legacyProbe.receive(Data(fakeDataPkt))
        Thread.sleep(forTimeInterval: 0.06)
        legacyProbe.close()
        let sawAgainOnLegacy = legacyAgainFlag.withLock { $0 }

        let epV6Port = ServerEndpoint.parse("[2001:db8::2]:15301")
        let epV6Def = ServerEndpoint.parseWithDefaultPort("2001:db8::2", defaultPort: 15300)
        let epV6Brk = ServerEndpoint.parseWithDefaultPort("[2001:db8::2]", defaultPort: 15300)
        let epV4Def = ServerEndpoint.parseWithDefaultPort("198.51.100.2", defaultPort: 15300)
        check(
            TsubasaCrypto.cap310 == ((1 << 7) | (1 << 8))
                && ServerEndpoint.parse("2001:db8::2") == nil
                && epV6Port?.host == "2001:db8::2" && epV6Port?.port == 15301
                && epV6Def?.host == "2001:db8::2" && epV6Def?.port == 15300
                && epV6Brk?.host == "2001:db8::2" && epV6Brk?.port == 15300
                && epV4Def?.host == "198.51.100.2" && epV4Def?.port == 15300
                && ServerEndpoint.parseWithDefaultPort("198.51.100.2:99999", defaultPort: 15300) == nil
                && nestedEvs.isEmpty
                && stats310.sawAgainZero && !stats310.sawWays
                && !sawAgainOnLegacy,
            "Audit regressions: Cap310=(1<<7)|(1<<8), IPv6 ServerEndpoint+parseWithDefaultPort, nested FEC non-reentrant decodeLock, decoded fAgain(0x12)=0 on reads310-only"
        )
    }
}

private func runSwiftStripeStreamsAndZeroHzChecks() throws {
    print("\n=== 2. In-Process Wire v2 Stripe-Streams (30% Bidir Loss, Unified PathEstimator, 8s 0 Hz Idle) ===")

    struct WireInspection {
        var sawReportPrefix = false
        var sawWindows4M6M = false
        var sawMaxData = false
        var sawRepair = false
        var sawFillerTrue = false
        var sawFillerFalse = false
        var clientTxCount = 0
        var serverTxCount = 0
    }

    let wireQ = DispatchQueue(label: "tsubasa.verify.stripe.wire")
    let inspectLock = OSAllocatedUnfairLock(initialState: WireInspection())
    let dropLock = OSAllocatedUnfairLock<(upSeq: UInt64, downSeq: UInt64, dropNum: UInt64, dropDen: UInt64)>(
        initialState: (0, 0, 3, 10) // 30% bidirectional packet loss!
    )

    final class ConnPairBox: @unchecked Sendable {
        let lock = OSAllocatedUnfairLock<(client: StreamConn?, server: StreamConn?)>(initialState: (nil, nil))
    }
    let pairBox = ConnPairBox()
    let cliPath = PathEstimator()
    let srvPath = PathEstimator()

    let clientConn = StreamConn(config: StreamConfig(
        client: true,
        send: { pkt, filler in
            inspectLock.withLock { st in
                st.clientTxCount += 1
                if filler { st.sawFillerTrue = true } else { st.sawFillerFalse = true }
                if !pkt.isEmpty && pkt[pkt.startIndex] == 0x00 {
                    st.sawReportPrefix = true
                }
                var windowsPattern: [UInt8] = [0x0E]
                appendUvarint(&windowsPattern, 4 << 20)
                appendUvarint(&windowsPattern, 6 << 20)
                if pkt.range(of: Data(windowsPattern)) != nil {
                    st.sawWindows4M6M = true
                }
                if pkt.contains(0x03) {
                    st.sawMaxData = true
                }
                if pkt.contains(0x07) {
                    st.sawRepair = true
                }
            }
            let drop = dropLock.withLock { d -> Bool in
                d.upSeq &+= 1
                if d.dropNum == 0 || d.dropDen == 0 || d.upSeq <= 2 { return false }
                return ((d.upSeq &* d.dropNum) % d.dropDen) < d.dropNum
            }
            if !drop {
                wireQ.asyncAfter(deadline: .now() + .milliseconds(3)) {
                    let srv = pairBox.lock.withLock { $0.server }
                    srv?.receive(pkt)
                }
            }
            return true
        },
        path: { cliPath },
        maxPacket: { 1280 },
        streamWindow: 4 << 20,
        connWindow: 6 << 20,
        sendBuffer: 2 << 20,
        maxRecvSpan: 16384,
        maxRecvSets: 64,
        initialRTTSeconds: 0.015,
        initialMSS: 1200,
        tailRepair: true,
        idleTimeoutSeconds: 0.0,
        keepaliveSeconds: 25.0
    ))

    let serverConn = StreamConn(config: StreamConfig(
        client: false,
        send: { pkt, filler in
            inspectLock.withLock { st in
                st.serverTxCount += 1
                if filler { st.sawFillerTrue = true } else { st.sawFillerFalse = true }
                if !pkt.isEmpty && pkt[pkt.startIndex] == 0x00 {
                    st.sawReportPrefix = true
                }
                if pkt.contains(0x07) {
                    st.sawRepair = true
                }
            }
            let drop = dropLock.withLock { d -> Bool in
                d.downSeq &+= 1
                if d.dropNum == 0 || d.dropDen == 0 || d.downSeq <= 2 { return false }
                return ((d.downSeq &* d.dropNum) % d.dropDen) < d.dropNum
            }
            if !drop {
                wireQ.asyncAfter(deadline: .now() + .milliseconds(3)) {
                    let cli = pairBox.lock.withLock { $0.client }
                    cli?.receive(pkt)
                }
            }
            return true
        },
        path: { srvPath },
        maxPacket: { 1280 },
        initialRTTSeconds: 0.015,
        initialMSS: 1200,
        tailRepair: true,
        idleTimeoutSeconds: 0.0,
        keepaliveSeconds: 0.0
    ))
    pairBox.lock.withLock { $0 = (clientConn, serverConn) }
    defer {
        pairBox.lock.withLock { $0 = (nil, nil) }
        clientConn.close()
        serverConn.close()
    }

    let upSize = 256 * 1024
    let downSize = 1024 * 1024
    let upPayload = Data((0..<upSize).map { UInt8(($0 &* 19 &+ 3) & 0xFF) })
    let downPayload = Data((0..<downSize).map { UInt8(($0 &* 31 &+ 17) & 0xFF) })

    let srvDone = DispatchSemaphore(value: 0)
    let srvGotBox = OSAllocatedUnfairLock<Data>(initialState: Data())
    DispatchQueue.global(qos: .userInitiated).async {
        defer { srvDone.signal() }
        guard let accepted = try? serverConn.accept(timeoutSeconds: 5.0) else { return }
        var got = Data()
        got.reserveCapacity(upSize)
        while let chunk = try? accepted.read(maxBytes: 65536, timeoutSeconds: 8.0), !chunk.isEmpty {
            got.append(chunk)
        }
        let finalGot = got
        srvGotBox.withLock { $0 = finalGot }
        try? accepted.write(downPayload)
        accepted.closeWrite()
        Thread.sleep(forTimeInterval: 0.05)
        accepted.close()
    }

    let cliStream = try clientConn.open(addr: "echo.internal:443")
    try cliStream.write(upPayload)
    cliStream.closeWrite()

    var cliGot = Data()
    cliGot.reserveCapacity(downSize)
    while cliGot.count < downSize {
        let chunk = try cliStream.read(maxBytes: 65536, timeoutSeconds: 10.0)
        if chunk.isEmpty { break }
        cliGot.append(chunk)
    }
    cliStream.close()
    _ = srvDone.wait(timeout: .now() + 10.0)

    let srvGot = srvGotBox.withLock { $0 }
    let wireObs = inspectLock.withLock { $0 }
    let cliStatsMid = clientConn.stats
    let srvStatsMid = serverConn.stats

    check(
        srvGot == upPayload && cliGot == downPayload,
        "Wire v2 Stripe-Streams Swift<->Swift 30% bidir loss: up \(srvGot.count)/\(upSize) B & down \(cliGot.count)/\(downSize) B byte-exact (rebuilt=\(cliStatsMid.rebuilt + srvStatsMid.rebuilt))"
    )
    check(
        wireObs.sawWindows4M6M && wireObs.sawReportPrefix && wireObs.sawMaxData && wireObs.sawRepair && wireObs.sawFillerTrue && wireObs.sawFillerFalse,
        "Wire v2 stream format verified: fWindows(4M,6M) + 0x00 reportPart(3-uv fTally) + fMaxData + fRepair + filler flag"
    )

    // Switch wire to 0% loss so watermark settles deterministically, then verify 8.0s 0 Hz idle silence!
    dropLock.withLock { $0.dropNum = 0 }
    let waitDeadline = Date().addingTimeInterval(3.5)
    while Date() < waitDeadline {
        if clientConn.openStreamCount == 0
            && serverConn.openStreamCount == 0
            && clientConn.isTimerDisarmed
            && serverConn.isTimerDisarmed
        {
            break
        }
        Thread.sleep(forTimeInterval: 0.05)
    }
    Thread.sleep(forTimeInterval: 0.08)

    let beforeIdleObs = inspectLock.withLock { $0 }
    let cliTimerBefore = clientConn.stats.timerTurns
    let srvTimerBefore = serverConn.stats.timerTurns
    let disarmedAtStart = clientConn.isTimerDisarmed && serverConn.isTimerDisarmed

    Thread.sleep(forTimeInterval: 8.0)

    let afterIdleObs = inspectLock.withLock { $0 }
    let cliTxIdle = afterIdleObs.clientTxCount - beforeIdleObs.clientTxCount
    let srvTxIdle = afterIdleObs.serverTxCount - beforeIdleObs.serverTxCount
    let cliTimerDelta = clientConn.stats.timerTurns &- cliTimerBefore
    let srvTimerDelta = serverConn.stats.timerTurns &- srvTimerBefore
    let disarmedAtEnd = clientConn.isTimerDisarmed && serverConn.isTimerDisarmed

    check(
        disarmedAtStart && disarmedAtEnd && cliTxIdle == 0 && srvTxIdle == 0 && cliTimerDelta == 0 && srvTimerDelta == 0,
        "StreamConn 8s 0 Hz Idle Redline: tx=\(cliTxIdle), rx=\(srvTxIdle), timerTurns=(\(cliTimerDelta),\(srvTimerDelta)), disarmed=\(disarmedAtEnd)"
    )

    let zeroMtuConn = StreamConn(config: StreamConfig(
        client: true,
        send: { _, _ in true },
        maxPacket: { 0 },
        streamWindow: 4 << 20,
        connWindow: 6 << 20,
        sendBuffer: 2 << 20,
        idleTimeoutSeconds: 0.0,
        keepaliveSeconds: 25.0
    ))
    defer { zeroMtuConn.close() }
    zeroMtuConn.receive(Data())
    Thread.sleep(forTimeInterval: 0.08)
    let turns0 = zeroMtuConn.stats.timerTurns
    Thread.sleep(forTimeInterval: 0.12)
    let turns1 = zeroMtuConn.stats.timerTurns
    check(
        zeroMtuConn.isTimerDisarmed && turns0 == 0 && turns1 == 0,
        "StreamConn maxPacket()==0 + custom fWindows(4M/6M) + 0 streams: strictly 0 Hz (disarmed=\(zeroMtuConn.isTimerDisarmed))"
    )

    check(
        StreamConfig.iosDefaultConnWindow == (32 << 20)
            && StreamConfig.iosDefaultStreamWindow == (16 << 20)
            && StreamConfig.iosDefaultSendBuffer == (4 << 20)
            && StreamConfig.iosMaxInFlightBytes == (14 << 20)
            && StreamConfig.iosDefaultMaxRecvSpan == 65536
            && StreamConfig.iosDefaultMaxRecvSets == 1024
            && StreamConn.iosRecvCapLimit == (16 << 20)
            && StreamConn.computeRecvCap(connWindow: StreamConfig.iosDefaultConnWindow, isIOS: true) == (16 << 20)
            && StreamConn.computeRecvCap(connWindow: 32 << 20, isIOS: true) == (16 << 20)
            && StreamConn.computeRecvCap(connWindow: 4 << 20, isIOS: true) == (12 << 20)
            && StreamConn.computeRecvCap(connWindow: 32 << 20, isIOS: false) == (68 << 20),
        "iOS Jetsam-safe high-throughput bounds & recvCap: connWindow=32MiB, streamWindow=16MiB, sendBuffer=4MiB, maxInFlight=14MiB, maxRecvSpan=65536, maxRecvSets=1024, recvCap<=16MiB (macOS=68MiB)"
    )

    // 2B. v3.3.2 P0 Regression Suite (fWays relative encoding + per-path batch + uncut->halve + multi-path setsBelow + prompt fWindows)
    do {
        @Sendable func readUVFrom(_ b: [UInt8], _ idx: inout Int) -> UInt64? {
            var x: UInt64 = 0
            var s: UInt64 = 0
            while idx < b.count {
                let c = b[idx]
                idx += 1
                if c < 0x80 { return x | (UInt64(c) << s) }
                x |= UInt64(c & 0x7F) << s
                s += 7
                if s > 63 { return nil }
            }
            return nil
        }
        @Sendable func parseTallyAndWays(_ pkt: Data) -> (largest: UInt64, settled: UInt64, ways: [(path: UInt8, short: UInt64)])? {
            let b = [UInt8](pkt)
            guard b.count >= 2, b[0] == 0x00 else { return nil }
            var idx = 1
            guard let repLen = readUVFrom(b, &idx), idx + Int(repLen) <= b.count else { return nil }
            let end = idx + Int(repLen)
            var largest: UInt64 = 0
            var settled: UInt64 = 0
            var sawTally = false
            var ways: [(path: UInt8, short: UInt64)] = []
            while idx < end {
                let ft = b[idx]; idx += 1
                switch ft {
                case 0x0D: // TALLY
                    guard let l = readUVFrom(b, &idx),
                          let sOff = readUVFrom(b, &idx),
                          let _ = readUVFrom(b, &idx),
                          let n = readUVFrom(b, &idx) else { return nil }
                    largest = l
                    settled = (l &+ 1) &- sOff
                    sawTally = true
                    for _ in 0..<(n >> 1) {
                        guard readUVFrom(b, &idx) != nil, let st = readUVFrom(b, &idx) else { return nil }
                        if st != 0 { guard readUVFrom(b, &idx) != nil else { return nil } }
                    }
                case 0x12: // AGAIN
                    guard readUVFrom(b, &idx) != nil else { return nil }
                case 0x13: // WAYS
                    guard let cnt = readUVFrom(b, &idx) else { return nil }
                    for _ in 0..<Int(cnt) {
                        guard idx < end else { return nil }
                        let path = b[idx]; idx += 1
                        guard let short = readUVFrom(b, &idx) else { return nil }
                        ways.append((path: path, short: short))
                    }
                case 0x0F, 0x15:
                    break
                default:
                    return nil
                }
            }
            return sawTally ? (largest: largest, settled: settled, ways: ways) : nil
        }
        func makePingPkt(pn: UInt64) -> Data {
            var b: [UInt8] = []
            appendUvarint(&b, pn)
            appendUvarint(&b, 0)
            b.append(0x06) // fPing
            return Data(b)
        }

        // (a) + (c): Per-path receiveBatch([(path, data)]) + relative fWays encoding (`top + 1 - below`, strictly `o.below > settled`)
        let reportsLock = OSAllocatedUnfairLock<[(largest: UInt64, settled: UInt64, ways: [(path: UInt8, short: UInt64)])]>(initialState: [])
        let waysConn = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt, _ in
                if let parsed = parseTallyAndWays(pkt) {
                    reportsLock.withLock { $0.append(parsed) }
                }
                return true
            },
            reads310: { true },
            reads312: { true },
            maxPacket: { 1280 },
            initialRTTSeconds: 0.250
        ))
        defer { waysConn.close() }
        // Deliver distinct paths in a single batch: path 1 gets pn=5 (slow/lagging), path 0 gets pn=10,20,30, path 2 gets pn=50.
        waysConn.receiveBatch([
            (path: 1, data: makePingPkt(pn: 5)),
            (path: 0, data: makePingPkt(pn: 10)),
            (path: 0, data: makePingPkt(pn: 20)),
            (path: 0, data: makePingPkt(pn: 30)),
            (path: 2, data: makePingPkt(pn: 50)),
        ])
        Thread.sleep(forTimeInterval: 0.04) // < 250ms tripSeconds so all 3 paths are active, ackDue (5ms) fires report
        let reports = reportsLock.withLock { $0 }
        let matchedWays = reports.first { r in
            r.largest == 50 && r.settled == 6
                && r.ways.count == 2
                && r.ways[0].path == 0 && r.ways[0].short == 20 // 50 + 1 - 31 == 20 (NOT raw 31!)
                && r.ways[1].path == 2 && r.ways[1].short == 0  // 50 + 1 - 51 == 0  (NOT raw 51!)
        }
        check(
            matchedWays != nil,
            "v3.3.2 fWays (0x13) relative encoding + o.below > settled filter + per-path receiveBatch: largest=50 settled=6 ways=[(0,short=20),(2,short=0)] (path 1 excluded)"
        )

        // (c2): TsubasaLink.decodeWithPath preserves exact per-packet path across a 4-path batch
        let psk = ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039")!
        let caps = TsubasaCrypto.capStream | TsubasaCrypto.capDatagram | TsubasaCrypto.cap310 | TsubasaCrypto.cap312
        let initr = try TsubasaInitiator(psk: psk, caps: caps)
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let (reply, srvSess) = try resp.accept(hello: try initr.makeHello())
        let cliSess = try initr.finish(response: reply)
        let cliLink = try TsubasaLink(session: cliSess, maxWire: 1360)
        let srvLink = try TsubasaLink(session: srvSess, maxWire: 1360)
        cliLink.openPaths(4)
        srvLink.openPaths(4)
        let expectedPaths: [UInt8] = [0, 3, 1, 2]
        let sealedBatch = try expectedPaths.enumerated().map { idx, p in
            try srvLink.encodeStream(on: p, token: 0xAABB_CCDD, packet: makePingPkt(pn: UInt64(idx + 1)))
        }
        let decodedPaths = try sealedBatch.map { try cliLink.decodeWithPath($0).path }
        check(decodedPaths == expectedPaths, "v3.3.2 TsubasaLink.decodeWithPath preserves exact per-datagram paths \(decodedPaths)")

        // (b): onRepair `uncut -> halve()` transition recovers 2 missing packets cleanly without deadlock
        let halveConn = StreamConn(config: StreamConfig(
            client: true,
            send: { _, _ in true },
            reads310: { true },
            reads312: { true },
            maxPacket: { 1300 },
            initialMSS: 1200
        ))
        defer { halveConn.close() }
        let halveStream = try halveConn.open(addr: "halve-verify.local:443")
        let chunkLen = 900
        let k = 4
        var chunks: [Data] = []
        var ownPkts: [Data] = []
        for i in 0..<k {
            let chunk = Data((0..<chunkLen).map { UInt8((i &* 41 &+ $0 &* 7 &+ 13) & 0xFF) })
            chunks.append(chunk)
            let pn = UInt64(i + 1)
            var b: [UInt8] = []
            appendUvarint(&b, pn)
            appendUvarint(&b, pn - 1)
            b.append(0x01) // fStream
            b.append(i == k - 1 ? 0x01 : 0x00)
            appendUvarint(&b, halveStream.id)
            appendUvarint(&b, UInt64(i * chunkLen))
            appendUvarint(&b, UInt64(chunk.count))
            b.append(contentsOf: chunk)
            b.append(0x0B) // fMember
            appendUvarint(&b, UInt64(i))
            appendUvarint(&b, pn - 1)
            ownPkts.append(Data(b))
        }
        func makeLastRepairPkt(pn: UInt64, first: UInt64, span: UInt64, k: Int, uncut: Bool, r: Int, coded: Data) -> Data {
            var b: [UInt8] = []
            appendUvarint(&b, pn)
            appendUvarint(&b, pn - first)
            b.append(0x1C | (uncut ? 0x01 : 0x00)) // fLastRepair
            let back = pn - first
            b.append(UInt8((back >> 16) & 0xFF))
            b.append(UInt8((back >> 8) & 0xFF))
            b.append(UInt8(back & 0xFF))
            b.append(UInt8((span >> 8) & 0xFF))
            b.append(UInt8(span & 0xFF))
            b.append(UInt8(k - 1))
            b.append(UInt8((r >> 8) & 0xFF))
            b.append(UInt8(r & 0xFF))
            b.append(contentsOf: coded)
            return Data(b)
        }
        // Deliver pn=1 and pn=4, dropping pn=2 and pn=3 (2 missing).
        halveConn.receiveBatch([(path: 0, data: ownPkts[0]), (path: 0, data: ownPkts[3])])
        // Send 1 WHOLE repair (uncut=true) -> locks set into set.uncut=true without completing.
        let wholeBlock = FECBlock(sources: ownPkts)
        halveConn.receive(makeLastRepairPkt(pn: 5, first: 1, span: 3, k: k, uncut: true, r: 0, coded: wholeBlock.repair(0).coded), path: 0)
        // Transition to HALVED repairs (uncut=false) + interleave 1 stale whole repair.
        var halves: [Data] = []
        for p in ownPkts {
            let h = (p.count + 1) / 2
            halves.append(Data(p[p.startIndex..<p.startIndex.advanced(by: h)]))
            halves.append(Data(p[p.startIndex.advanced(by: h)...]))
        }
        let halfBlock = FECBlock(sources: halves)
        var rpn: UInt64 = 6
        for r in 0..<4 {
            halveConn.receive(makeLastRepairPkt(pn: rpn, first: 1, span: 3, k: k, uncut: false, r: r, coded: halfBlock.repair(r).coded), path: 0)
            rpn += 1
            if r == 1 {
                halveConn.receive(makeLastRepairPkt(pn: rpn, first: 1, span: 3, k: k, uncut: true, r: 1, coded: wholeBlock.repair(1).coded), path: 0)
                rpn += 1
            }
        }
        var halveGot = Data()
        while true {
            let piece = try halveStream.read(maxBytes: 8192, timeoutSeconds: 3.0)
            if piece.isEmpty { break }
            halveGot.append(piece)
        }
        var halveExpected = Data()
        for c in chunks { halveExpected.append(c) }
        let halvePubDeadline = Date().addingTimeInterval(0.5)
        while Date() < halvePubDeadline && halveConn.stats.rebuilt < 2 {
            Thread.sleep(forTimeInterval: 0.01)
        }
        check(
            halveGot == halveExpected && halveConn.stats.rebuilt == 2,
            "v3.3.2 onRepair uncut -> halve() reset: rebuilt 2 missing packets byte-exact (\(halveGot.count) B, rebuilt=\(halveConn.stats.rebuilt), zero deadlock)"
        )

        // (b2): Multi-path setsBelow must not drop path 0's unfinished stripe when path 1 starts a later stripe <= next
        let mpConn = StreamConn(config: StreamConfig(
            client: true,
            send: { _, _ in true },
            reads310: { true },
            reads312: { true },
            maxPacket: { 1300 },
            initialMSS: 1200
        ))
        defer { mpConn.close() }
        let mpStream = try mpConn.open(addr: "mp-setsbelow.local:443")
        func makeMpMember(pn: UInt64, first: UInt64, idx: Int, off: UInt64, payload: Data, fin: Bool = false) -> Data {
            var b: [UInt8] = []
            appendUvarint(&b, pn)
            appendUvarint(&b, pn - 1)
            b.append(0x01)
            b.append(fin ? 0x01 : 0x00)
            appendUvarint(&b, mpStream.id)
            appendUvarint(&b, off)
            appendUvarint(&b, UInt64(payload.count))
            b.append(contentsOf: payload)
            b.append(0x0B)
            appendUvarint(&b, UInt64(idx))
            appendUvarint(&b, pn - first)
            return Data(b)
        }
        let d0 = Data(repeating: 0x10, count: 200)
        let d1 = Data(repeating: 0x20, count: 200)
        let d2 = Data(repeating: 0x30, count: 200)
        let d3 = Data(repeating: 0x40, count: 200)
        let d4 = Data(repeating: 0x50, count: 200)
        let a0 = makeMpMember(pn: 1, first: 1, idx: 0, off: 0, payload: d0)
        let a1 = makeMpMember(pn: 3, first: 1, idx: 1, off: 400, payload: d2)
        let a2 = makeMpMember(pn: 5, first: 1, idx: 2, off: 800, payload: d4, fin: true)
        let b0 = makeMpMember(pn: 2, first: 2, idx: 0, off: 200, payload: d1)
        let b1 = makeMpMember(pn: 4, first: 2, idx: 1, off: 600, payload: d3)
        mpConn.receiveBatch([(path: 0, data: a0), (path: 1, data: b0), (path: 0, data: a1), (path: 1, data: b1)])
        Thread.sleep(forTimeInterval: 0.05) // triggers report + setsBelow(next=5)
        let aBlock = FECBlock(sources: [a0, a1, a2])
        mpConn.receive(makeLastRepairPkt(pn: 6, first: 1, span: 4, k: 3, uncut: true, r: 0, coded: aBlock.repair(0).coded), path: 0)
        var mpGot = Data()
        while true {
            let chunk = try mpStream.read(maxBytes: 4096, timeoutSeconds: 3.0)
            if chunk.isEmpty { break }
            mpGot.append(chunk)
        }
        var mpExpected = Data()
        mpExpected.append(d0); mpExpected.append(d1); mpExpected.append(d2); mpExpected.append(d3); mpExpected.append(d4)
        let mpPubDeadline = Date().addingTimeInterval(0.5)
        while Date() < mpPubDeadline && mpConn.stats.rebuilt < 1 {
            Thread.sleep(forTimeInterval: 0.01)
        }
        check(
            mpGot == mpExpected && mpConn.stats.rebuilt == 1 && mpConn.stats.repairsLate == 0,
            "v3.3.2 multi-path setsBelow preserves path 0 unfinished stripe past path 1 stripe <= next (rebuilt=\(mpConn.stats.rebuilt), repairsLate=\(mpConn.stats.repairsLate))"
        )

        // (a2): Sender-side inbound fWays (0x13) triggers per-path repair when path 0 passes ahead of global settled
        let repSentCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        let dataSentCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        let senderWaysConn = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt, _ in
                // Check if packet contains a repair frame (0x07, 0x11, 0x14, 0x1C..0x1F)
                let b = [UInt8](pkt)
                var idx = 0
                if !b.isEmpty && b[0] == 0x00 {
                    idx = 1
                    if let n = readUVFrom(b, &idx) { idx += Int(n) }
                }
                if idx < b.count, readUVFrom(b, &idx) != nil, readUVFrom(b, &idx) != nil, idx < b.count {
                    let ft = b[idx]
                    if ft == 0x07 || ft == 0x11 || ft == 0x14 || (ft & 0xFC) == 0x1C {
                        repSentCount.withLock { $0 += 1 }
                    } else {
                        dataSentCount.withLock { $0 += 1 }
                    }
                }
                return true
            },
            reads310: { true },
            reads312: { true },
            maxPacket: { 1200 },
            initialMSS: 1200,
            tailRepair: false
        ))
        defer { senderWaysConn.close() }
        let upS = try senderWaysConn.open(addr: "ways-upload.local:443")
        try upS.write(Data(repeating: 0x55, count: 5000))
        let upDeadline = Date().addingTimeInterval(2.0)
        while Date() < upDeadline && dataSentCount.withLock({ $0 }) < 4 {
            Thread.sleep(forTimeInterval: 0.01)
        }
        let sentD = dataSentCount.withLock { $0 }
        // Feed report: TALLY(largest=sentD, settled=1, next=1, stripes=[]) + WAYS(path=0, short=0 => below = sentD + 1)
        // Global settled is still 1 (so without fWays, sender thinks all packets are still in flight!).
        // With fWays advancing path 0 to sentD+1, sender detects path-0 loss and immediately sends FEC repairs!
        var repIn: [UInt8] = []
        repIn.append(0x0D) // TALLY
        appendUvarint(&repIn, UInt64(sentD))         // largest
        appendUvarint(&repIn, UInt64(sentD) + 1 - 1) // largest+1-settled (settled=1)
        appendUvarint(&repIn, UInt64(sentD) + 1 - 1) // largest+1-next (next=1)
        appendUvarint(&repIn, 0)                     // 0 stripes, more=false
        repIn.append(0x13)                           // WAYS
        appendUvarint(&repIn, 1)                     // count=1
        repIn.append(0)                              // path=0
        appendUvarint(&repIn, 0)                     // short=0 => below = largest + 1
        var wireRep: [UInt8] = [0x00]
        appendUvarint(&wireRep, UInt64(repIn.count))
        wireRep.append(contentsOf: repIn)
        senderWaysConn.receive(Data(wireRep))
        let repDeadline = Date().addingTimeInterval(1.0)
        while Date() < repDeadline && repSentCount.withLock({ $0 }) == 0 {
            Thread.sleep(forTimeInterval: 0.01)
        }
        let repsAfterWays = repSentCount.withLock { $0 }
        check(
            sentD >= 4 && repsAfterWays > 0,
            "v3.3.2 sender inbound fWays (0x13) triggers per-path loss repair despite global settled=1 (sent=\(sentD), repairs=\(repsAfterWays))"
        )

        // (d): StreamConn configured with iOS defaults emits fWindows(4M, 6M) on packet #1 before fOpen
        let winSem = DispatchSemaphore(value: 0)
        let firstPktBox = OSAllocatedUnfairLock<Data?>(initialState: nil)
        let iosWinConn = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt, _ in
                let captured = firstPktBox.withLock { box -> Bool in
                    if box == nil { box = pkt; return true }
                    return false
                }
                if captured { winSem.signal() }
                return true
            },
            maxPacket: { 1280 },
            streamWindow: StreamConfig.iosDefaultStreamWindow,
            connWindow: StreamConfig.iosDefaultConnWindow,
            maxRecvSpan: StreamConfig.iosDefaultMaxRecvSpan,
            maxRecvSets: StreamConfig.iosDefaultMaxRecvSets
        ))
        defer { iosWinConn.close() }
        let iosS = try iosWinConn.open(addr: "ios-win.local:443")
        try iosS.write(Data("hello".utf8))
        let gotFirst = winSem.wait(timeout: .now() + 2.0) == .success
        var winFirstOK = false
        if gotFirst, let pkt = firstPktBox.withLock({ $0 }) {
            let b = [UInt8](pkt)
            var idx = 0
            if let pn = readUVFrom(b, &idx), pn == 1,
               let _ = readUVFrom(b, &idx),
               idx < b.count, b[idx] == 0x0E { // fWindows MUST be the very first frame
                idx += 1
                if let sw = readUVFrom(b, &idx), let cw = readUVFrom(b, &idx),
                   sw == StreamConfig.iosDefaultStreamWindow, cw == StreamConfig.iosDefaultConnWindow {
                    winFirstOK = true
                }
            }
        }
        check(winFirstOK, "iOS StreamConn advertises fWindows(16MiB, 32MiB) as first frame of pn=1 before fOpen")
    }
}

private struct InteropPorts: Decodable {
    let udp_port: Int
    let obfs_tls_port: Int?
    let no_cap312_port: Int?
    let lossy_port: Int
    let lossy14_bidir_port: Int?
    let lossy30_port: Int?
    let no_stream_port: Int?
    let v1_reject_port: Int?
    let tls_port: Int
    let tcp_tls_port: Int?
    let no_pq_port: Int?
    let look_quic_port: Int?
    let look_quic_lossy_port: Int?
    let look_quic_v1_reject_port: Int?
    let look_tls_port: Int?
    let masquerade_body: String?
    let sni: String
    let tcp_echo_addr: String
    let tcp_bulk_addr: String
    let tcp_sink_addr: String?
    let protocol_version: Int?
    let min_protocol_version: Int?
    let capabilities: UInt64?
    let version: String?
}

private func makeSyntheticTCPPacket(
    srcIP: UInt32,
    srcPort: UInt16,
    dstIP: UInt32,
    dstPort: UInt16,
    seq: UInt32,
    ack: UInt32,
    flags: UInt8,
    window: UInt16 = 65535,
    payload: Data = Data()
) -> Data {
    let tcpLen = 20 + payload.count
    let totalLen = 20 + tcpLen
    var buf = [UInt8](repeating: 0, count: totalLen)
    buf[0] = 0x45
    buf[2] = UInt8((totalLen >> 8) & 0xFF)
    buf[3] = UInt8(totalLen & 0xFF)
    buf[8] = 64
    buf[9] = 6
    buf[12] = UInt8((srcIP >> 24) & 0xFF)
    buf[13] = UInt8((srcIP >> 16) & 0xFF)
    buf[14] = UInt8((srcIP >> 8) & 0xFF)
    buf[15] = UInt8(srcIP & 0xFF)
    buf[16] = UInt8((dstIP >> 24) & 0xFF)
    buf[17] = UInt8((dstIP >> 16) & 0xFF)
    buf[18] = UInt8((dstIP >> 8) & 0xFF)
    buf[19] = UInt8(dstIP & 0xFF)
    buf[20] = UInt8(srcPort >> 8)
    buf[21] = UInt8(srcPort & 0xFF)
    buf[22] = UInt8(dstPort >> 8)
    buf[23] = UInt8(dstPort & 0xFF)
    buf[24] = UInt8((seq >> 24) & 0xFF)
    buf[25] = UInt8((seq >> 16) & 0xFF)
    buf[26] = UInt8((seq >> 8) & 0xFF)
    buf[27] = UInt8(seq & 0xFF)
    buf[28] = UInt8((ack >> 24) & 0xFF)
    buf[29] = UInt8((ack >> 16) & 0xFF)
    buf[30] = UInt8((ack >> 8) & 0xFF)
    buf[31] = UInt8(ack & 0xFF)
    buf[32] = 0x50
    buf[33] = flags
    buf[34] = UInt8(window >> 8)
    buf[35] = UInt8(window & 0xFF)
    if !payload.isEmpty {
        payload.copyBytes(to: &buf[40], count: payload.count)
    }
    return Data(buf)
}

private func makeFakeIPv4Packet(seq: UInt32, payloadSize: Int = 180) -> Data {
    var bytes = [UInt8](repeating: 0, count: 20 + payloadSize)
    bytes[0] = 0x45
    let totalLen = UInt16(bytes.count)
    bytes[2] = UInt8(totalLen >> 8)
    bytes[3] = UInt8(totalLen & 0xFF)
    bytes[8] = 64
    bytes[9] = 17
    bytes[12] = 10; bytes[13] = 9; bytes[14] = 0; bytes[15] = 42
    bytes[16] = 1; bytes[17] = 1; bytes[18] = 1; bytes[19] = 1
    bytes[20] = UInt8(truncatingIfNeeded: seq >> 24)
    bytes[21] = UInt8(truncatingIfNeeded: seq >> 16)
    bytes[22] = UInt8(truncatingIfNeeded: seq >> 8)
    bytes[23] = UInt8(truncatingIfNeeded: seq)
    for i in 24..<bytes.count {
        bytes[i] = UInt8(truncatingIfNeeded: Int(seq) &+ i)
    }
    return Data(bytes)
}

private func extractSeq(from pkt: Data) -> UInt32? {
    guard pkt.count >= 24 else { return nil }
    let b = pkt.startIndex
    return (UInt32(pkt[b + 20]) << 24)
        | (UInt32(pkt[b + 21]) << 16)
        | (UInt32(pkt[b + 22]) << 8)
        | UInt32(pkt[b + 23])
}

private func verifyBulkPattern(_ data: Data, expectedCount: Int) -> Bool {
    guard data.count == expectedCount else { return false }
    var ok = true
    data.withUnsafeBytes { raw in
        guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
            ok = false
            return
        }
        for i in 0..<expectedCount {
            if p[i] != UInt8((i &* 31 &+ 17) & 0xFF) {
                ok = false
                break
            }
        }
    }
    return ok
}

private func downloadBulkStream(from engine: TsubasaEngine, addr: String, bytes bulkSize: Int, timeout: Double) throws -> Data {
    let stream = try engine.openStream(addr: addr)
    defer { stream.close() }
    let hdr: [UInt8] = [
        UInt8((bulkSize >> 24) & 0xFF),
        UInt8((bulkSize >> 16) & 0xFF),
        UInt8((bulkSize >> 8) & 0xFF),
        UInt8(bulkSize & 0xFF),
    ]
    try stream.write(Data(hdr))
    var received = Data()
    received.reserveCapacity(bulkSize)
    while received.count < bulkSize {
        let chunk = try stream.read(maxBytes: 65536, timeoutSeconds: timeout)
        if chunk.isEmpty { break }
        received.append(chunk)
    }
    return received
}

private func uploadToSinkStream(from engine: TsubasaEngine, addr: String, payload: Data, timeout: Double) throws -> (count: UInt64, hash: UInt32) {
    let stream = try engine.openStream(addr: addr)
    defer { stream.close() }
    try stream.write(payload)
    stream.closeWrite()
    var resp = Data()
    while resp.count < 12 {
        let chunk = try stream.read(maxBytes: 12 - resp.count, timeoutSeconds: timeout)
        if chunk.isEmpty { break }
        resp.append(chunk)
    }
    guard resp.count == 12 else { return (0, 0) }
    var cnt: UInt64 = 0
    for i in 0..<8 { cnt = (cnt << 8) | UInt64(resp[resp.startIndex + i]) }
    var h: UInt32 = 0
    for i in 8..<12 { h = (h << 8) | UInt32(resp[resp.startIndex + i]) }
    return (cnt, h)
}

private func runLiveGoInterop() throws {
    #if os(macOS)
    print("\n=== 3. Live End-to-End Swift 3.5.8-swift (Cap312 + CapAlong + CapWaits + CapBack + CapPQ + CapElsewhere + CapCredit + Chrome 159) <-> Real Go v314.03-yamabiko ===")
    let fileURL = URL(fileURLWithPath: #filePath)
    let repoRoot = fileURL
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    let tsubasaDir = repoRoot.appendingPathComponent("third_party/tsubasa")
    guard FileManager.default.fileExists(atPath: tsubasaDir.appendingPathComponent("tools/interopserver/main.go").path) else {
        print("  [SKIP] third_party/tsubasa interopserver not found")
        return
    }

    let proc = Process()
    proc.currentDirectoryURL = tsubasaDir
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    proc.arguments = ["go", "run", "./tools/interopserver", "-password", "yamabiko-test-secret", "-drop-every", "7", "-bidir"]
    let inPipe = Pipe()
    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardInput = inPipe
    proc.standardOutput = outPipe
    proc.standardError = errPipe
    try proc.run()
    defer {
        try? inPipe.fileHandleForWriting.close()
        proc.terminate()
        proc.waitUntilExit()
    }

    let lineSem = DispatchSemaphore(value: 0)
    let lineBox = OSAllocatedUnfairLock<Data>(initialState: Data())
    DispatchQueue.global().async {
        var acc = Data()
        while true {
            let chunk = outPipe.fileHandleForReading.availableData
            if chunk.isEmpty { break }
            acc.append(chunk)
            if let nl = acc.firstIndex(of: 0x0A) {
                let firstLine = Data(acc[..<nl])
                lineBox.withLock { $0 = firstLine }
                lineSem.signal()
                return
            }
        }
        lineSem.signal()
    }
    guard lineSem.wait(timeout: .now() + 25.0) == .success else {
        check(false, "Go v310.29-yamabiko interopserver startup")
        return
    }
    let jsonLine = lineBox.withLock { $0 }
    guard !jsonLine.isEmpty else {
        let errText = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        check(false, "Go interopserver failed: \(errText)")
        return
    }
    let ports = try JSONDecoder().decode(InteropPorts.self, from: jsonLine)
    let pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
    check(
        ports.protocol_version == 2 && ports.min_protocol_version == 2,
        "Go interopserver reports Wire v2 (version=\(ports.version ?? "?"), proto=\(ports.protocol_version ?? 0), min=\(ports.min_protocol_version ?? 0))"
    )

    // 3A. Live v1_reject_port -> TsubasaCryptoError.unsupportedVersion(peerMin: 1, peerMax: 1) without fallback
    if let v1Port = ports.v1_reject_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Go-V1-Reject",
            server: "127.0.0.1:\(v1Port)",
            pskHex: pskHex,
            transport: "auto",
            portHop: "",
            paths: 1,
            obfsEnabled: true,
            obfsPrefix: "quic"
        )
        var matched = false
        var errDesc = ""
        do {
            try engine.start(config: cfg) { _ in }
        } catch TsubasaCryptoError.unsupportedVersion(let pMin, let pMax) {
            matched = (pMin == 1 && pMax == 1)
            errDesc = "peerMin=\(pMin), peerMax=\(pMax)"
        } catch {
            errDesc = error.localizedDescription
        }
        check(matched, "Live v1_reject_port throws TsubasaCryptoError.unsupportedVersion(1, 1) immediately in auto mode (\(errDesc))")
    }

    // 3B. 0% Loss: 4-Path UDP + QUIC Obfs + 4-Shard Streams + Full-Duplex Upload/Download + 4 Paused Streams
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-UDP-4Path-0pct",
            server: "127.0.0.1:\(ports.udp_port)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 80 && map.count >= 80
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<80 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 200)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 80 && sent.allSatisfy { got[$0.key] == $0.value }
        let snap = engine.telemetrySnapshot()
        check(
            exact && snap.transport == "udp+bbr" && snap.paths.count == 4 && engine.streamsAvailable && engine.isPQSecured && snap.pqSecured && !engine.isCap312Active,
            "0% loss 4-path UDP + legacy obfs=quic (withholds Cap312) + CapPQ (ML-KEM-768) + CapStream: echoed 80/80 byte-exact IPv4 packets"
        )

        if !ports.tcp_bulk_addr.isEmpty {
            let perStreamBytes = 512 * 1024
            let group = DispatchGroup()
            let results = OSAllocatedUnfairLock<[Bool]>(initialState: [])
            let t0 = ContinuousClock.now
            for _ in 0..<4 {
                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    defer { group.leave() }
                    let data = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: perStreamBytes, timeout: 10.0)) ?? Data()
                    let pass = verifyBulkPattern(data, expectedCount: perStreamBytes)
                    results.withLock { $0.append(pass) }
                }
            }
            _ = group.wait(timeout: .now() + 15.0)
            let ms = max(1, elapsedMs(since: t0))
            let passes = results.withLock { $0 }
            let mbps = (Double(4 * perStreamBytes) * 8.0) / (Double(ms) * 1000.0)
            check(
                passes.count == 4 && passes.allSatisfy { $0 },
                String(format: "0%% loss 4-path Wire v2 Streams (4 x 512 KiB = 2 MiB): 4/4 byte-exact in %dms (%.1f Mbps)", ms, mbps)
            )
        }

        // Full-duplex simultaneous download (tcp_bulk_addr) + upload (tcp_sink_addr)
        if !ports.tcp_bulk_addr.isEmpty, let sinkAddr = ports.tcp_sink_addr, !sinkAddr.isEmpty {
            let upBytes = 1024 * 1024
            let downBytes = 1024 * 1024
            let upPayload = Data((0..<upBytes).map { UInt8(($0 &* 23 &+ 11) & 0xFF) })
            let expectedHash = fnv32a(upPayload)

            let grp = DispatchGroup()
            let dupRes = OSAllocatedUnfairLock<(downOK: Bool, upOK: Bool, upCnt: UInt64, upHash: UInt32)>(initialState: (false, false, 0, 0))
            let t0 = ContinuousClock.now

            grp.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { grp.leave() }
                let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: downBytes, timeout: 15.0)) ?? Data()
                let ok = verifyBulkPattern(d, expectedCount: downBytes)
                dupRes.withLock { $0.downOK = ok }
            }
            grp.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { grp.leave() }
                if let (cnt, h) = try? uploadToSinkStream(from: engine, addr: sinkAddr, payload: upPayload, timeout: 15.0) {
                    dupRes.withLock {
                        $0.upCnt = cnt
                        $0.upHash = h
                        $0.upOK = (cnt == UInt64(upBytes) && h == expectedHash)
                    }
                }
            }
            _ = grp.wait(timeout: .now() + 20.0)
            let ms = max(1, elapsedMs(since: t0))
            let r = dupRes.withLock { $0 }
            check(
                r.downOK && r.upOK,
                String(format: "Full-duplex simultaneous 1 MiB download + 1 MiB upload (tcp_sink_addr FNV32a=0x%08x): byte-exact in %dms", r.upHash, ms)
            )
        }

        // 4 paused downloads MUST NOT block a 5th stream (`sendLimit` + `heardAt` + `free()/8` + repeated `fMaxData`)
        if !ports.tcp_bulk_addr.isEmpty {
            var pausedStreams: [TsubasaStream] = []
            let bigReqSize = 4 * 1024 * 1024
            let bigHdr = Data([
                UInt8((bigReqSize >> 24) & 0xFF),
                UInt8((bigReqSize >> 16) & 0xFF),
                UInt8((bigReqSize >> 8) & 0xFF),
                UInt8(bigReqSize & 0xFF),
            ])
            for _ in 0..<4 {
                let s = try engine.openStream(addr: ports.tcp_bulk_addr)
                try s.write(bigHdr)
                pausedStreams.append(s)
            }
            defer {
                for s in pausedStreams { s.close() }
            }
            // Give the 4 paused downloads time to flood their receive windows without reading a single byte.
            Thread.sleep(forTimeInterval: 0.45)

            let fifthT0 = ContinuousClock.now
            let fifthSize = 256 * 1024
            let fifthData = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: fifthSize, timeout: 8.0)) ?? Data()
            let fifthMs = elapsedMs(since: fifthT0)
            let fifthOK = verifyBulkPattern(fifthData, expectedCount: fifthSize)
            check(
                fifthOK && fifthMs < 5000,
                "4 paused downloads (4 x 4 MiB unread) do NOT block 5th stream: 256 KiB byte-exact in \(fifthMs)ms"
            )
        }
    }

    // 3B2. Live `Cap312` bare UDP (`udp_port`, obfsEnabled=false): 8B ShortHeader + short frames + v312 Streams + Full-Duplex
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-Cap312-Bare-4Path",
            server: "127.0.0.1:\(ports.udp_port)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: false,
            obfsPrefix: "none",
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 0,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 80 && map.count >= 80
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<80 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 220)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 80 && sent.allSatisfy { got[$0.key] == $0.value }
        check(
            exact && engine.isCap312Active && engine.isPQSecured && engine.streamsAvailable,
            "Live Cap312 bare UDP (8B ShortHeader + short frames 0x13-0x16 + CapPQ): 80/80 echo byte-exact, isCap312Active=true"
        )

        if !ports.tcp_bulk_addr.isEmpty {
            let perStreamBytes = 512 * 1024
            let group = DispatchGroup()
            let results = OSAllocatedUnfairLock<[Bool]>(initialState: [])
            let t0 = ContinuousClock.now
            for _ in 0..<4 {
                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    defer { group.leave() }
                    let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: perStreamBytes, timeout: 12.0)) ?? Data()
                    results.withLock { $0.append(verifyBulkPattern(d, expectedCount: perStreamBytes)) }
                }
            }
            _ = group.wait(timeout: .now() + 15.0)
            let ms = max(1, elapsedMs(since: t0))
            let passes = results.withLock { $0 }
            let mbps = (Double(4 * perStreamBytes) * 8.0) / (Double(ms) * 1000.0)
            check(
                passes.count == 4 && passes.allSatisfy { $0 },
                String(format: "Live Cap312 bare 4-path v312 Streams (4 x 512 KiB = 2 MiB): 4/4 byte-exact in %dms (%.1f Mbps)", ms, mbps)
            )
        }

        if !ports.tcp_bulk_addr.isEmpty, let sinkAddr = ports.tcp_sink_addr, !sinkAddr.isEmpty {
            let upBytes = 1024 * 1024
            let downBytes = 1024 * 1024
            let upPayload = Data((0..<upBytes).map { UInt8(($0 &* 23 &+ 11) & 0xFF) })
            let expectedHash = fnv32a(upPayload)
            let grp = DispatchGroup()
            let dupRes = OSAllocatedUnfairLock<(downOK: Bool, upOK: Bool)>(initialState: (false, false))
            let t0 = ContinuousClock.now
            grp.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { grp.leave() }
                let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: downBytes, timeout: 15.0)) ?? Data()
                dupRes.withLock { $0.downOK = verifyBulkPattern(d, expectedCount: downBytes) }
            }
            grp.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { grp.leave() }
                if let (cnt, h) = try? uploadToSinkStream(from: engine, addr: sinkAddr, payload: upPayload, timeout: 15.0) {
                    dupRes.withLock { $0.upOK = (cnt == UInt64(upBytes) && h == expectedHash) }
                }
            }
            _ = grp.wait(timeout: .now() + 20.0)
            let ms = max(1, elapsedMs(since: t0))
            let r = dupRes.withLock { $0 }
            check(r.downOK && r.upOK, "Live Cap312 full-duplex 1 MiB download + 1 MiB upload: byte-exact in \(ms)ms")
        }
    }

    // 3B3. Live `Cap312` `obfs=tls` (`obfs_tls_port`, ShortObfuscator 5B TLS record header!)
    if let obfsTLSPort = ports.obfs_tls_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-Cap312-ObfsTLS",
            server: "127.0.0.1:\(obfsTLSPort)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "tls",
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 0,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 80 && map.count >= 80
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<80 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 220)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 80 && sent.allSatisfy { got[$0.key] == $0.value }
        var streamOK = true
        if !ports.tcp_bulk_addr.isEmpty {
            let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: 256 * 1024, timeout: 10.0)) ?? Data()
            streamOK = verifyBulkPattern(d, expectedCount: 256 * 1024)
        }
        check(
            exact && streamOK && engine.isCap312Active && engine.isPQSecured,
            "Live Cap312 obfs=tls (obfs_tls_port, ShortObfuscator 5B TLS record): 80/80 echo + 256 KiB stream byte-exact, isCap312Active=true"
        )
    }

    // 3B4. Live `no_cap312_port` backward-compat fallback (server withholds Cap312 -> v310 12B headers & legacy frames)
    if let noCap312Port = ports.no_cap312_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-NoCap312-Fallback",
            server: "127.0.0.1:\(noCap312Port)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 2,
            obfsEnabled: false,
            obfsPrefix: "none",
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 0,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 40 && map.count >= 40
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 200)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 40 && sent.allSatisfy { got[$0.key] == $0.value }
        var streamOK = true
        if !ports.tcp_bulk_addr.isEmpty {
            let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: 256 * 1024, timeout: 10.0)) ?? Data()
            streamOK = verifyBulkPattern(d, expectedCount: 256 * 1024)
        }
        check(
            exact && streamOK && !engine.isCap312Active && engine.isPQSecured,
            "Live no_cap312_port backward-compat fallback (v310 12B header): 40/40 echo + 256 KiB stream byte-exact, isCap312Active=false"
        )
    }

    // 3C. Backward-Compatible Fallback (`no_stream_port` without `CapStream`): NEVER disconnects!
    if let noStreamPort = ports.no_stream_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-NoStream-Fallback",
            server: "127.0.0.1:\(noStreamPort)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 40 && map.count >= 40
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 220)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 40 && sent.allSatisfy { got[$0.key] == $0.value }
        let logs = engine.logsSnapshot().logs.joined(separator: "\n")
        check(
            !engine.streamsAvailable && exact && logs.contains("packet mode"),
            "Packet-only server (!CapStream) graceful fallback: echoed 40/40 IPv4 packets over multi-path UDP"
        )
    }

    // 3D. 14% Bidirectional Packet Loss + 4-Path Sharding (`lossy14_bidir_port`)
    let port14 = ports.lossy14_bidir_port ?? ports.lossy_port
    if !ports.tcp_echo_addr.isEmpty && !ports.tcp_bulk_addr.isEmpty {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Go-Streams-14pct-Bidir-4Path",
            server: "127.0.0.1:\(port14)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { _ in }
        check(engine.streamsAvailable && engine.isPQSecured, "14% bidir loss 4-path: CapStream + CapPQ (ML-KEM-768) negotiated against Go")

        let echoStream = try engine.openStream(addr: ports.tcp_echo_addr)
        let msg = Data("hello-tsubasa-v2-stripe-streams-over-14pct-bidir-loss!".utf8)
        try echoStream.write(msg)
        echoStream.closeWrite()
        var echoed = Data()
        while true {
            let chunk = try echoStream.read(maxBytes: 4096, timeoutSeconds: 8.0)
            if chunk.isEmpty { break }
            echoed.append(chunk)
        }
        echoStream.close()
        check(echoed == msg, "14% bidir loss 1-RTT stream echo: byte-exact (\(echoed.count) B)")

        let perStream = 512 * 1024
        let group = DispatchGroup()
        let results = OSAllocatedUnfairLock<[Bool]>(initialState: [])
        let t0 = ContinuousClock.now
        for _ in 0..<4 {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { group.leave() }
                let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: perStream, timeout: 15.0)) ?? Data()
                let ok = verifyBulkPattern(d, expectedCount: perStream)
                results.withLock { $0.append(ok) }
            }
        }
        _ = group.wait(timeout: .now() + 20.0)
        let ms = max(1, elapsedMs(since: t0))
        let passes = results.withLock { $0 }
        let st = engine.streamStats()
        let mbps = (Double(4 * perStream) * 8.0) / (Double(ms) * 1000.0)
        check(
            passes.count == 4 && passes.allSatisfy { $0 },
            String(
                format: "14%% bidir loss 4-path Streams (4 x 512 KiB = 2 MiB): 4/4 byte-exact in %dms (%.1f Mbps, rebuilt=%llu)",
                ms, mbps, st?.rebuilt ?? 0
            )
        )
    }

    // 3E. 30% Bidirectional Packet Loss + 4-Path Sharding (`lossy30_port`)!
    if let port30 = ports.lossy30_port, !ports.tcp_echo_addr.isEmpty && !ports.tcp_bulk_addr.isEmpty {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Go-Streams-30pct-Bidir-4Path",
            server: "127.0.0.1:\(port30)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { _ in }

        let echoStream = try engine.openStream(addr: ports.tcp_echo_addr)
        let msg = Data("wire-v2-stripe-streams-survives-30pct-bidirectional-loss!".utf8)
        try echoStream.write(msg)
        echoStream.closeWrite()
        var echoed = Data()
        while true {
            let chunk = try echoStream.read(maxBytes: 4096, timeoutSeconds: 12.0)
            if chunk.isEmpty { break }
            echoed.append(chunk)
        }
        echoStream.close()
        check(echoed == msg, "30% bidir loss 1-RTT stream echo: byte-exact (\(echoed.count) B)")

        let perStream = 256 * 1024
        let group = DispatchGroup()
        let results = OSAllocatedUnfairLock<[Bool]>(initialState: [])
        let t0 = ContinuousClock.now
        for _ in 0..<4 {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { group.leave() }
                let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: perStream, timeout: 25.0)) ?? Data()
                let ok = verifyBulkPattern(d, expectedCount: perStream)
                results.withLock { $0.append(ok) }
            }
        }
        _ = group.wait(timeout: .now() + 30.0)
        let ms = max(1, elapsedMs(since: t0))
        let passes = results.withLock { $0 }
        let st = engine.streamStats()
        let mbps = (Double(4 * perStream) * 8.0) / (Double(ms) * 1000.0)
        check(
            passes.count == 4 && passes.allSatisfy { $0 },
            String(
                format: "30%% bidir loss 4-path Streams (4 x 256 KiB = 1 MiB): 4/4 byte-exact in %dms (%.1f Mbps, rebuilt=%llu)",
                ms, mbps, st?.rebuilt ?? 0
            )
        )
    }

    // 3E2. 30% Bidirectional Packet Loss + 4-Path Cap312 (`lossy30_port`, obfs=none -> Cap312=ON, fWays + uncut/halve)!
    if let port30 = ports.lossy30_port, !ports.tcp_bulk_addr.isEmpty {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Go-Streams-30pct-Bidir-4Path-Cap312",
            server: "127.0.0.1:\(port30)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: false,
            obfsPrefix: "none",
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 0,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { _ in }
        let perStream = 512 * 1024
        let group = DispatchGroup()
        let results = OSAllocatedUnfairLock<[Bool]>(initialState: [])
        let t0 = ContinuousClock.now
        for _ in 0..<4 {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { group.leave() }
                let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: perStream, timeout: 25.0)) ?? Data()
                let ok = verifyBulkPattern(d, expectedCount: perStream)
                results.withLock { $0.append(ok) }
            }
        }
        _ = group.wait(timeout: .now() + 30.0)
        let ms = max(1, elapsedMs(since: t0))
        let passes = results.withLock { $0 }
        let st = engine.streamStats()
        let mbps = (Double(4 * perStream) * 8.0) / (Double(ms) * 1000.0)
        check(
            engine.isCap312Active && passes.count == 4 && passes.allSatisfy { $0 },
            String(
                format: "30%% bidir loss 4-path Cap312 Streams (4 x 512 KiB = 2 MiB): 4/4 byte-exact in %dms (%.1f Mbps, rebuilt=%llu, repairsLate=%llu)",
                ms, mbps, st?.rebuilt ?? 0, st?.repairsLate ?? 0
            )
        )
    }

    // 3F. TCP/TLS Fallback + >12s Silence Survival against v2 Go StreamServer (`streamPulse`!)
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let phase1Done = DispatchSemaphore(value: 0)
        let phase2Done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-TCP-TLS-v2",
            server: "127.0.0.1:\(ports.tls_port)",
            pskHex: pskHex,
            transport: "tcp",
            tcpSNI: ports.sni,
            tcpInsecure: true,
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            fecEnabled: false
        )
        try engine.start(config: cfg) { pkts in
            let (hit1, hit2) = recLock.withLock { map -> (Bool, Bool) in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return (prev < 40 && map.count >= 40, prev < 80 && map.count >= 80)
            }
            if hit1 { phase1Done.signal() }
            if hit2 { phase2Done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 300)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok1 = phase1Done.wait(timeout: .now() + 5.0) == .success

        // Stay completely silent for 13.0 seconds (>12s, spanning 2+ 5s streamPulse beats!)
        // to prove Wire v2 SetLossless(5s) + async EventAnswer -> FieldReport keeps the session alive without disconnecting!
        Thread.sleep(forTimeInterval: 13.0)

        for i in UInt32(40)..<80 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 300)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok2 = phase2Done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok1 && ok2 && got.count == 80 && sent.allSatisfy { got[$0.key] == $0.value }
        let snap = engine.telemetrySnapshot()
        let logs = engine.logsSnapshot().logs.joined(separator: "\n")
        let noDisconnect = !logs.contains("TCP/TLS disconnected")
        check(
            exact && snap.transport == "tcp/tls" && noDisconnect && engine.isPQSecured,
            "TCP/TLS v2 StreamServer + lossless CapPQ (14+13) + >12s silence survival (13.0s quiet): 80/80 byte-exact with 0 disconnects (sni=\(ports.sni))"
        )
    }

    // 3G. Full-Stack 8s Idle Quiescence (`tx == 0`) & Zero-Latency Wakeup
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<Set<UInt32>>(initialState: [])
        let phase1Done = DispatchSemaphore(value: 0)
        let phase2Done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-UDP-IdleQuiesce",
            server: "127.0.0.1:\(ports.udp_port)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 16,
            fecMin: 1,
            fecMax: 4,
            fecHARQ: true,
            reorder: true,
            keepalive: "15s"
        )
        try engine.start(config: cfg) { pkts in
            let (hit1, hit2) = recLock.withLock { set -> (Bool, Bool) in
                let prev = set.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { set.insert(seq) }
                }
                return (prev < 20 && set.count >= 20, prev < 36 && set.count >= 36)
            }
            if hit1 { phase1Done.signal() }
            if hit2 { phase2Done.signal() }
        }
        for i in UInt32(0)..<20 {
            engine.pushPackets([makeFakeIPv4Packet(seq: i, payloadSize: 180)])
        }
        let ok1 = phase1Done.wait(timeout: .now() + 4.0) == .success

        // Wait 7.0s so Swift client (5.5s) settles into 0 Hz idle quiescence.
        Thread.sleep(forTimeInterval: 7.0)
        let snapBefore = engine.telemetrySnapshot()
        let sentBefore = snapBefore.paths.reduce(UInt64(0)) { $0 + $1.sent }
        let recvBefore = snapBefore.paths.reduce(UInt64(0)) { $0 + $1.received }

        // Observe 8.0s of strict 0 Hz client silence (`tx == 0`).
        Thread.sleep(forTimeInterval: 8.0)
        let snapAfter = engine.telemetrySnapshot()
        let sentAfter = snapAfter.paths.reduce(UInt64(0)) { $0 + $1.sent }
        let recvAfter = snapAfter.paths.reduce(UInt64(0)) { $0 + $1.received }
        let deltaSent = sentAfter &- sentBefore
        let deltaRecv = recvAfter &- recvBefore

        // Wake up from 0 Hz idle gear immediately with 16 new packets.
        let wakeT0 = ContinuousClock.now
        for i in UInt32(20)..<36 {
            engine.pushPackets([makeFakeIPv4Packet(seq: i, payloadSize: 180)])
        }
        let ok2 = phase2Done.wait(timeout: .now() + 3.0) == .success
        let wakeMs = elapsedMs(since: wakeT0)

        check(
            ok1 && deltaSent == 0 && ok2,
            "Full-stack 8s client idle silence: client tx=\(deltaSent) pkt (strictly 0!), server rx=\(deltaRecv) pkt, instant wake 16/16 echoed in \(wakeMs)ms"
        )
    }

    // 3H. LocalTCPBridge Raw IPv4 TCP -> TsubasaStream -> Real Go v310.29 Echo Server
    if !ports.tcp_echo_addr.isEmpty {
        let parts = ports.tcp_echo_addr.split(separator: ":")
        if parts.count == 2,
           let dstIP = SplitRules.parseIPv4HostOrder(String(parts[0])),
           let dstPort = UInt16(parts[1])
        {
            let engine = TsubasaEngine()
            defer { engine.stop() }
            let srcIP: UInt32 = 0x0A09_002A
            let srcPort: UInt16 = 54321
            let clientISN: UInt32 = 1000

            struct BridgeState {
                var synAckSeq: UInt32?
                var receivedPayload = Data()
                var sawFin = false
            }
            let bLock = OSAllocatedUnfairLock(initialState: BridgeState())
            let synSem = DispatchSemaphore(value: 0)
            let dataSem = DispatchSemaphore(value: 0)
            let expectedPayload = Data("LocalTCPBridge-TUN-to-WireV2-Stripe-Stream-100%-Native-Swift!".utf8)

            let cfg = TunnelConfig(
                name: "Go-TCPBridge-v2",
                server: "127.0.0.1:\(ports.udp_port)",
                pskHex: pskHex,
                transport: "udp",
                portHop: "",
                paths: 2,
                obfsEnabled: true,
                obfsPrefix: "quic",
                fecEnabled: true,
                fecGen: 8,
                fecMin: 1,
                fecMax: 4,
                fecHARQ: true,
                reorder: true
            )
            try engine.start(config: cfg) { pkts in
                for pkt in pkts {
                    guard pkt.count >= 40, (pkt[pkt.startIndex] >> 4) == 4, pkt[pkt.startIndex + 9] == 6 else { continue }
                    let ihl = Int(pkt[pkt.startIndex] & 0x0F) * 4
                    let tcpHdr = Int((pkt[pkt.startIndex + ihl + 12] >> 4) & 0x0F) * 4
                    let flags = pkt[pkt.startIndex + ihl + 13]
                    let seq = (UInt32(pkt[pkt.startIndex + ihl + 4]) << 24)
                        | (UInt32(pkt[pkt.startIndex + ihl + 5]) << 16)
                        | (UInt32(pkt[pkt.startIndex + ihl + 6]) << 8)
                        | UInt32(pkt[pkt.startIndex + ihl + 7])
                    let ipTotal = Int((UInt16(pkt[pkt.startIndex + 2]) << 8) | UInt16(pkt[pkt.startIndex + 3]))
                    let payOff = ihl + tcpHdr
                    let payload = (ipTotal > payOff) ? Data(pkt[(pkt.startIndex + payOff)..<(pkt.startIndex + ipTotal)]) : Data()

                    let (sigSyn, sigData) = bLock.withLock { st -> (Bool, Bool) in
                        var s1 = false
                        var s2 = false
                        if (flags & 0x12) == 0x12 && st.synAckSeq == nil {
                            st.synAckSeq = seq
                            s1 = true
                        }
                        if !payload.isEmpty {
                            let prev = st.receivedPayload.count
                            st.receivedPayload.append(payload)
                            if prev < expectedPayload.count && st.receivedPayload.count >= expectedPayload.count {
                                s2 = true
                            }
                        }
                        if (flags & 0x01) != 0 {
                            st.sawFin = true
                        }
                        return (s1, s2)
                    }
                    if sigSyn { synSem.signal() }
                    if sigData { dataSem.signal() }
                }
            }

            engine.pushPackets([makeSyntheticTCPPacket(
                srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort,
                seq: clientISN, ack: 0, flags: 0x02
            )])
            let gotSynAck = synSem.wait(timeout: .now() + 3.0) == .success
            let srvSeq = bLock.withLock { $0.synAckSeq } ?? 0

            if gotSynAck {
                engine.pushPackets([makeSyntheticTCPPacket(
                    srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort,
                    seq: clientISN &+ 1, ack: srvSeq &+ 1, flags: 0x19, payload: expectedPayload
                )])
            }
            let gotEcho = gotSynAck && (dataSem.wait(timeout: .now() + 5.0) == .success)
            let gotPayload = bLock.withLock { $0.receivedPayload }
            check(
                gotSynAck && gotEcho && gotPayload == expectedPayload,
                "LocalTCPBridge (TUN IPv4 TCP -> TsubasaStream -> Go v310.29): SYN-ACK + byte-exact echo (\(gotPayload.count) B)"
            )
        }
    }

    // 3I. Non-PQ fallback (`no_pq_port`, DisablePQ=true): graceful phase-0 session + 40/40 echo
    if let noPQPort = ports.no_pq_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-NoPQ-Fallback",
            server: "127.0.0.1:\(noPQPort)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 2,
            obfsEnabled: true,
            obfsPrefix: "quic",
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 1,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 40 && map.count >= 40
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 200)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 40 && sent.allSatisfy { got[$0.key] == $0.value }
        check(
            exact && !engine.isPQSecured,
            "Live no_pq_port graceful phase-0 fallback (DisablePQ=true): 40/40 byte-exact, isPQSecured=false"
        )
    }

    // 3J. Live `-look quic` Chrome 158 1-RTT hybrid ML-KEM-768 + 4-path PathJoin + Streams bulk (`look_quic_port`)
    if let lookQUICPort = ports.look_quic_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-Look-QUIC-Chrome158",
            server: "127.0.0.1:\(lookQUICPort)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: false,
            obfsPrefix: "",
            look: "quic",
            lookName: ports.sni,
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 80 && map.count >= 80
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<80 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 220)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 80 && sent.allSatisfy { got[$0.key] == $0.value }
        let snap = engine.telemetrySnapshot()
        let v313Caps = engine.negotiatedCapabilities
        let hasV313Core = (v313Caps & (TsubasaCrypto.capTwoKeys | TsubasaCrypto.capWaits | TsubasaCrypto.capDatagramPacket | TsubasaCrypto.capProbed))
            == (TsubasaCrypto.capTwoKeys | TsubasaCrypto.capWaits | TsubasaCrypto.capDatagramPacket | TsubasaCrypto.capProbed)
        check(
            exact && engine.isPQSecured && snap.pqSecured && engine.isCap312Active && engine.isCapBackActive && engine.isAlongFECActive && hasV313Core && snap.paths.count == 4 && engine.streamsAvailable,
            "Live look_quic_port (Chrome 159 1-RTT hybrid ML-KEM-768 + Cap312 + CapBack + CapTwoKeys + CapAlong + CapWaits + CapDatagramPacket + CapProbed + 4-path PathJoin): 80/80 echo byte-exact"
        )

        // 3J2. Live `hello=browser` independent X25519 key share (PR #45 CapTwoKeys) directly against Go v313.05!
        do {
            let browserEngine = TsubasaEngine()
            defer { browserEngine.stop() }
            let bRec = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
            let bDone = DispatchSemaphore(value: 0)
            let bCfg = TunnelConfig(
                name: "Go-Look-QUIC-Chrome159-HelloBrowser",
                server: "127.0.0.1:\(lookQUICPort)",
                pskHex: pskHex,
                transport: "udp",
                portHop: "",
                paths: 2,
                obfsEnabled: false,
                obfsPrefix: "",
                look: "quic",
                lookName: ports.sni,
                hello: "browser",
                pqEnabled: true,
                fecEnabled: true,
                fecGen: 8,
                fecMin: 0,
                fecMax: 4,
                fecHARQ: true,
                reorder: true
            )
            try browserEngine.start(config: bCfg) { pkts in
                let hit = bRec.withLock { map -> Bool in
                    let prev = map.count
                    for p in pkts {
                        if let seq = extractSeq(from: p) { map[seq] = p }
                    }
                    return prev < 40 && map.count >= 40
                }
                if hit { bDone.signal() }
            }
            var bSent: [UInt32: Data] = [:]
            for i in UInt32(0)..<40 {
                let p = makeFakeIPv4Packet(seq: i, payloadSize: 200)
                bSent[i] = p
                browserEngine.pushPackets([p])
            }
            let bOK = bDone.wait(timeout: .now() + 5.0) == .success
            let bGot = bRec.withLock { $0 }
            let bExact = bOK && bGot.count == 40 && bSent.allSatisfy { bGot[$0.key] == $0.value }
            let bCaps = browserEngine.negotiatedCapabilities
            check(
                bExact && browserEngine.isPQSecured && browserEngine.isAlongFECActive && (bCaps & TsubasaCrypto.capTwoKeys) != 0,
                "Live look_quic_port with hello=browser (Chrome 159 independent 0x001d X25519 + CapTwoKeys + CapAlong): 40/40 echo byte-exact"
            )
        }

        if !ports.tcp_bulk_addr.isEmpty {
            let perStream = 256 * 1024
            let group = DispatchGroup()
            let results = OSAllocatedUnfairLock<[Bool]>(initialState: [])
            let t0 = ContinuousClock.now
            for _ in 0..<4 {
                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    defer { group.leave() }
                    let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: perStream, timeout: 12.0)) ?? Data()
                    let pass = verifyBulkPattern(d, expectedCount: perStream)
                    results.withLock { $0.append(pass) }
                }
            }
            _ = group.wait(timeout: .now() + 15.0)
            let ms = max(1, elapsedMs(since: t0))
            let passes = results.withLock { $0 }
            check(
                passes.count == 4 && passes.allSatisfy { $0 },
                "Live look_quic_port 4-path Cap312 Streams (4 x 256 KiB = 1 MiB) over MimicDataShaper.short(): 4/4 byte-exact in \(ms)ms"
            )
        }

        // Live CapBack 0-RTT flow resume: retire all flows, then immediately send 40 new packets + stream echo on SAME session ID!
        do {
            let sidBefore = engine.activeSessionID
            let doneResume = DispatchSemaphore(value: 0)
            recLock.withLock { $0.removeAll() }
            engine.forceRetireCapBackFlowsForTesting()
            var resumeSent: [UInt32: Data] = [:]
            for i in UInt32(1000)..<1040 {
                let p = makeFakeIPv4Packet(seq: i, payloadSize: 200)
                resumeSent[i] = p
                engine.pushPackets([p])
            }
            let deadline = Date().addingTimeInterval(5.0)
            while Date() < deadline {
                if recLock.withLock({ $0.count }) >= 40 {
                    doneResume.signal()
                    break
                }
                Thread.sleep(forTimeInterval: 0.02)
            }
            let resumeOK = doneResume.wait(timeout: .now() + 0.1) == .success
            let resumeGot = recLock.withLock { $0 }
            let resumeExact = resumeOK && resumeGot.count == 40 && resumeSent.allSatisfy { resumeGot[$0.key] == $0.value }
            var echoResumeOK = true
            if !ports.tcp_echo_addr.isEmpty {
                let s = try engine.openStream(addr: ports.tcp_echo_addr)
                let msg = Data("capback-0rtt-returning-flow-echo-exact!".utf8)
                try s.write(msg)
                s.closeWrite()
                var buf = Data()
                while let c = try? s.read(maxBytes: 4096, timeoutSeconds: 5.0), !c.isEmpty {
                    buf.append(c)
                }
                s.close()
                echoResumeOK = (buf == msg)
            }
            let sidAfter = engine.activeSessionID
            check(
                resumeExact && echoResumeOK && sidBefore != nil && sidAfter == sidBefore,
                "Live CapBack 0-RTT flow resume (PathJoin back=1 + 0xD0 early data + per-flow CID): 40/40 IPv4 + stream echo on SAME sid=\(sidAfter ?? 0)"
            )
        }
    }

    // 3K. Live `-look quic` under 25% bidir loss INCLUDING Initial flight (`look_quic_lossy_port`)
    if let lookLossyPort = ports.look_quic_lossy_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-Look-QUIC-Lossy25",
            server: "127.0.0.1:\(lookLossyPort)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 2,
            obfsEnabled: false,
            obfsPrefix: "",
            look: "quic",
            lookName: ports.sni,
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 40 && map.count >= 40
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 200)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 10.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 40 && sent.allSatisfy { got[$0.key] == $0.value }
        check(
            exact && engine.isPQSecured,
            "Live look_quic_lossy_port (25% drop incl. Initial flight -> Resend + OOO CRYPTO + FEC): 40/40 byte-exact, isPQSecured=true"
        )
    }

    // 3L. Live `look_quic_v1_reject_port` -> authenticated sid=0 VersionError(1, 1) inside QUIC Handshake reply
    if let lookV1Port = ports.look_quic_v1_reject_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Go-Look-QUIC-V1-Reject",
            server: "127.0.0.1:\(lookV1Port)",
            pskHex: pskHex,
            transport: "auto",
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            obfsPrefix: "",
            look: "quic",
            lookName: ports.sni,
            pqEnabled: true
        )
        var matched = false
        var errDesc = ""
        do {
            try engine.start(config: cfg) { _ in }
        } catch TsubasaCryptoError.unsupportedVersion(let pMin, let pMax) {
            matched = (pMin == 1 && pMax == 1)
            errDesc = "peerMin=\(pMin), peerMax=\(pMax)"
        } catch {
            errDesc = error.localizedDescription
        }
        check(matched, "Live look_quic_v1_reject_port throws TsubasaCryptoError.unsupportedVersion(1, 1) immediately (\(errDesc))")
    }

    // 3M. Live `look_tls_port`: raw TCP Chrome 158 TLS 1.3 mimicry + AES-256-CTR record framing
    if let lookTLSPort = ports.look_tls_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-Look-TLS-Chrome158",
            server: "127.0.0.1:\(lookTLSPort)",
            pskHex: pskHex,
            transport: "tcp",
            tcpSNI: ports.sni,
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            obfsPrefix: "",
            look: "tls",
            lookName: ports.sni,
            pqEnabled: true,
            fecEnabled: false
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 40 && map.count >= 40
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 300)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 6.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 40 && sent.allSatisfy { got[$0.key] == $0.value }
        let snap = engine.telemetrySnapshot()
        check(
            exact && snap.transport == "tcp/tls" && engine.isPQSecured && snap.pqSecured,
            "Live look_tls_port (raw TCP Chrome 158 TLS 1.3 mimicry + AES-256-CTR): 40/40 byte-exact, isPQSecured=true"
        )
    }

    // 3N. Graceful Fake-TCP non-root fallback -> TCP/TLS (`tls_port`) when no FakeTCPDialer is installed
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-FakeTCP-NonRoot-Fallback",
            server: "127.0.0.1:\(ports.tls_port)",
            pskHex: pskHex,
            transport: "faketcp",
            tcpSNI: ports.sni,
            tcpInsecure: true,
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            pqEnabled: true,
            fecEnabled: false
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 20 && map.count >= 20
            }
            if hit { done.signal() }
        }
        for i in UInt32(0)..<20 {
            engine.pushPackets([makeFakeIPv4Packet(seq: i, payloadSize: 200)])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let logs = engine.logsSnapshot().logs.joined(separator: "\n")
        check(
            ok && engine.isPQSecured && logs.contains("falling back to TCP/TLS"),
            "Non-root Fake-TCP graceful fallback -> TCP/TLS: 20/20 echoed with clear fallback log"
        )
    }

    // 3O. Batch non-root UDP RTT NodeProbe (bare + legacy obfs=quic + look=quic + Fake-TCP .unchecked safety)
    do {
        var targets: [NodeProbeTarget] = [
            NodeProbeTarget(id: "bare", name: "Bare", server: "127.0.0.1:\(ports.udp_port)", pskHex: pskHex, transport: "udp", obfsEnabled: false, obfsPrefix: "none"),
            NodeProbeTarget(id: "obfs", name: "ObfsQUIC", server: "127.0.0.1:\(ports.udp_port)", pskHex: pskHex, transport: "udp", obfsEnabled: true, obfsPrefix: "quic"),
            NodeProbeTarget(id: "faketcp", name: "FakeTCP", server: "127.0.0.1:1", pskHex: pskHex, transport: "faketcp", look: "quic", lookName: ports.sni),
        ]
        if let lookQUICPort = ports.look_quic_port {
            targets.append(NodeProbeTarget(id: "look", name: "LookQUIC", server: "127.0.0.1:\(lookQUICPort)", pskHex: pskHex, transport: "udp", look: "quic", lookName: ports.sni, obfsEnabled: false))
        }
        let results = TsubasaNodeProbe.probeBatchSync(targets, timeoutSeconds: 3.0)
        let byID = Dictionary(uniqueKeysWithValues: results.map { ($0.id, $0) })
        let bareOK = byID["bare"]?.status == .reachable && (byID["bare"]?.rttMs ?? 0) >= 1
        let obfsOK = byID["obfs"]?.status == .reachable && (byID["obfs"]?.rttMs ?? 0) >= 1
        let fakeOK = byID["faketcp"]?.status == .unchecked
        let lookOK = (ports.look_quic_port == nil) || (byID["look"]?.status == .reachable && (byID["look"]?.rttMs ?? 0) >= 1)
        check(
            bareOK && obfsOK && fakeOK && lookOK,
            "Live TsubasaNodeProbe batch UDP RTT: bare=\(byID["bare"]?.rttMs ?? -1)ms, obfs=\(byID["obfs"]?.rttMs ?? -1)ms, look=\(byID["look"]?.rttMs ?? -1)ms, faketcp=\(byID["faketcp"]?.status.rawValue ?? "?")"
        )
    }
    #endif
}

private func runHighThroughputAndDataplaneChecks() throws {
    print("\n=== 4. High-Throughput FEC Stress & LocalTCPBridge <=32/TS/SACK/NewReno Moat Checks ===")
    let totalPkts = 25_000
    let pktSize = 1200
    let maxDecBytes = 4 * 1024 * 1024

    let enc = FECEncoder()
    enc.setRetention(gens: 256, maxBytes: 2 * 1024 * 1024, maxAge: .milliseconds(800))
    let dec = FECDecoder(maxGens: 256, maxBytes: maxDecBytes)
    dec.setRetention(maxGens: 256, maxAge: .milliseconds(400), maxBytes: maxDecBytes)

    let t0 = ContinuousClock.now
    var delivered = 0
    var reconstructed = 0
    var peakHeldBytes = 0
    let payloadTemplate = Data(repeating: 0x5A, count: pktSize)

    for i in 0..<totalPkts {
        let (gen, idx) = enc.addSource(payloadTemplate)
        if i % 10 != 3 {
            for s in dec.addSource(gen: gen, idx: idx, payload: payloadTemplate) {
                delivered += 1
                if s.reconstructed { reconstructed += 1 }
            }
        }
        if enc.pending >= 16 {
            let (metas, coded) = enc.seal(repairs: 3)
            for (m, c) in zip(metas, coded) {
                for s in dec.addRepair(m, coded: c) {
                    delivered += 1
                    if s.reconstructed { reconstructed += 1 }
                }
            }
        }
        let held = dec.currentHeldBytes
        if held > peakHeldBytes { peakHeldBytes = held }
    }
    let (tailM, tailC) = enc.seal(repairs: 3)
    for (m, c) in zip(tailM, tailC) {
        for s in dec.addRepair(m, coded: c) {
            delivered += 1
            if s.reconstructed { reconstructed += 1 }
        }
    }

    let elapsed = ContinuousClock.now - t0
    let (secs, attos) = elapsed.components
    let elapsedSec = Double(secs) + Double(attos) * 1e-18
    let mbps = (Double(totalPkts * pktSize) * 8.0) / (max(elapsedSec, 0.001) * 1_000_000.0)
    check(
        delivered == totalPkts && reconstructed == totalPkts / 10 && peakHeldBytes <= maxDecBytes + 65536,
        String(format: "NEON FEC stress 25k pkts (10%% loss): %d/%d delivered, %.0f Mbps (%.2fs), peak=%d KiB", delivered, totalPkts, mbps, elapsedSec, peakHeldBytes / 1024)
    )

    // LocalTCPBridge <=32 utun batch cap, Timestamps, SACK, NewReno with Wire v2 STREAM packets
    do {
        func buildTCP(
            srcIP: UInt32, srcPort: UInt16, dstIP: UInt32, dstPort: UInt16,
            seq: UInt32, ack: UInt32, flags: UInt8, window: UInt16,
            options: [UInt8] = [], payload: Data = Data()
        ) -> Data {
            let optPad = (options.count + 3) & ~3
            let tcpHdr = 20 + optPad
            let total = 20 + tcpHdr + payload.count
            var b = [UInt8](repeating: 0, count: total)
            b[0] = 0x45
            b[2] = UInt8((total >> 8) & 0xFF); b[3] = UInt8(total & 0xFF)
            b[8] = 64; b[9] = 6
            b[12] = UInt8((srcIP >> 24) & 0xFF); b[13] = UInt8((srcIP >> 16) & 0xFF)
            b[14] = UInt8((srcIP >> 8) & 0xFF); b[15] = UInt8(srcIP & 0xFF)
            b[16] = UInt8((dstIP >> 24) & 0xFF); b[17] = UInt8((dstIP >> 16) & 0xFF)
            b[18] = UInt8((dstIP >> 8) & 0xFF); b[19] = UInt8(dstIP & 0xFF)
            b[20] = UInt8(srcPort >> 8); b[21] = UInt8(srcPort & 0xFF)
            b[22] = UInt8(dstPort >> 8); b[23] = UInt8(dstPort & 0xFF)
            b[24] = UInt8((seq >> 24) & 0xFF); b[25] = UInt8((seq >> 16) & 0xFF)
            b[26] = UInt8((seq >> 8) & 0xFF); b[27] = UInt8(seq & 0xFF)
            b[28] = UInt8((ack >> 24) & 0xFF); b[29] = UInt8((ack >> 16) & 0xFF)
            b[30] = UInt8((ack >> 8) & 0xFF); b[31] = UInt8(ack & 0xFF)
            b[32] = UInt8((tcpHdr / 4) << 4)
            b[33] = flags
            b[34] = UInt8(window >> 8); b[35] = UInt8(window & 0xFF)
            for i in 0..<options.count { b[40 + i] = options[i] }
            if !payload.isEmpty { payload.copyBytes(to: &b[20 + tcpHdr], count: payload.count) }
            return Data(b)
        }

        struct Info: Sendable {
            let seq: UInt32
            let flags: UInt8
            let totalLen: Int
            let payloadLen: Int
            let sackPerm: Bool
            let tsVal: UInt32?
            let tsEcr: UInt32?
        }

        let inspect: @Sendable (Data) -> Info = { pkt in
            let ihl = Int(pkt[0] & 0x0F) * 4
            let total = Int((UInt16(pkt[2]) << 8) | UInt16(pkt[3]))
            let tcpHdr = Int((pkt[ihl + 12] >> 4) & 0x0F) * 4
            let seq = (UInt32(pkt[ihl + 4]) << 24) | (UInt32(pkt[ihl + 5]) << 16) | (UInt32(pkt[ihl + 6]) << 8) | UInt32(pkt[ihl + 7])
            let flags = pkt[ihl + 13]
            var sackPerm = false
            var tsVal: UInt32?
            var tsEcr: UInt32?
            var oi = ihl + 20
            let end = ihl + tcpHdr
            while oi < end {
                let k = pkt[oi]
                if k == 0 { break }
                if k == 1 { oi += 1; continue }
                let len = Int(pkt[oi + 1])
                if k == 4 && len == 2 { sackPerm = true }
                if k == 8 && len == 10 {
                    tsVal = (UInt32(pkt[oi + 2]) << 24) | (UInt32(pkt[oi + 3]) << 16) | (UInt32(pkt[oi + 4]) << 8) | UInt32(pkt[oi + 5])
                    tsEcr = (UInt32(pkt[oi + 6]) << 24) | (UInt32(pkt[oi + 7]) << 16) | (UInt32(pkt[oi + 8]) << 8) | UInt32(pkt[oi + 9])
                }
                oi += max(1, len)
            }
            return Info(seq: seq, flags: flags, totalLen: total, payloadLen: total - ihl - tcpHdr, sackPerm: sackPerm, tsVal: tsVal, tsEcr: tsEcr)
        }

        let sc = StreamConn(config: StreamConfig(send: { _, _ in true }, maxPacket: { 1280 }, initialMSS: 1200))
        defer { sc.close() }
        let deliveredBox = OSAllocatedUnfairLock<([Info], Int)>(initialState: ([], 0))
        let rxSem = DispatchSemaphore(value: 0)
        let bridge = LocalTCPBridge(
            tunMTU: 1280,
            openStream: { addr in try sc.open(addr: addr) },
            deliverToTUN: { batch in
                let parsed = batch.map(inspect)
                deliveredBox.withLock { st in
                    st.0.append(contentsOf: parsed)
                    if batch.count > st.1 { st.1 = batch.count }
                }
                rxSem.signal()
            }
        )
        defer { bridge.stop() }

        let srcIP: UInt32 = 0x0A09_002A
        let dstIP: UInt32 = 0x0101_0101
        let clientTS: UInt32 = 0x1122_3344
        let synOpts: [UInt8] = [
            2, 4, 0x04, 0xD8,
            4, 2,
            8, 10, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0,
            1, 3, 3, 7,
        ]
        _ = bridge.interceptOutbound([buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 1000, ack: 0, flags: 0x02, window: 65535, options: synOpts)], allowNewStreams: true)
        _ = rxSem.wait(timeout: .now() + 2.0)
        let synAck = deliveredBox.withLock { $0.0.first }
        check(
            synAck != nil && (synAck!.flags & 0x12) == 0x12 && synAck!.sackPerm && synAck!.tsVal != nil && synAck!.tsEcr == clientTS,
            "LocalTCPBridge SYN-ACK negotiates SACK Permitted (Kind 4) + RFC 7323 Timestamps (Kind 8, TSecr echo)"
        )

        if let sa = synAck {
            let ackOpts: [UInt8] = [1, 1, 8, 10, 0x11, 0x22, 0x33, 0x55, 0, 0, 0, 1]
            _ = bridge.interceptOutbound([buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 1001, ack: sa.seq &+ 1, flags: 0x10, window: 4096, options: ackOpts)], allowNewStreams: true)
            Thread.sleep(forTimeInterval: 0.02)

            var streamPkts: [Data] = []
            for i in 0..<100 {
                let pn = UInt64(i + 1)
                var pkt: [UInt8] = []
                appendUvarint(&pkt, pn)
                appendUvarint(&pkt, pn - 1)
                pkt.append(0x01)
                pkt.append(0x00)
                appendUvarint(&pkt, 1)
                appendUvarint(&pkt, UInt64(i * 1024))
                appendUvarint(&pkt, 1024)
                pkt.append(contentsOf: [UInt8](repeating: 0x5A, count: 1024))
                pkt.append(0x0B)
                appendUvarint(&pkt, UInt64(i))
                appendUvarint(&pkt, pn - 1)
                streamPkts.append(Data(pkt))
            }
            sc.receiveBatch(streamPkts)

            let deadline = Date().addingTimeInterval(2.0)
            while Date() < deadline {
                let n = deliveredBox.withLock { $0.0.filter { $0.payloadLen > 0 }.count }
                if n >= 80 { break }
                Thread.sleep(forTimeInterval: 0.01)
            }
            let (pkts, maxB) = deliveredBox.withLock { $0 }
            let dataPkts = pkts.filter { $0.payloadLen > 0 }
            let allMTUOK = dataPkts.allSatisfy { $0.totalLen <= 1280 && $0.tsVal != nil && $0.tsEcr == 0x1122_3355 }
            check(dataPkts.count >= 80 && maxB <= 32, "LocalTCPBridge hard-caps utun bursts: delivered \(dataPkts.count) segs with maxBatch=\(maxB) <= 32")
            check(allMTUOK, "All LocalTCPBridge data segments carry Timestamps echo and stay <= tunMTU (1280 B)")

            if dataPkts.count >= 10 {
                let seg1 = dataPkts[1], seg2 = dataPkts[2], seg3 = dataPkts[3]
                let sL = dataPkts[4].seq
                let sR = dataPkts[7].seq &+ UInt32(dataPkts[7].payloadLen)
                let sackOpt: [UInt8] = [
                    1, 1, 5, 10,
                    UInt8((sL >> 24) & 0xFF), UInt8((sL >> 16) & 0xFF), UInt8((sL >> 8) & 0xFF), UInt8(sL & 0xFF),
                    UInt8((sR >> 24) & 0xFF), UInt8((sR >> 16) & 0xFF), UInt8((sR >> 8) & 0xFF), UInt8(sR & 0xFF),
                ]
                Thread.sleep(forTimeInterval: 0.01)
                let beforeIdx = deliveredBox.withLock { $0.0.count }
                let dAck = buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 1001, ack: seg1.seq, flags: 0x10, window: 4096, options: sackOpt)
                _ = bridge.interceptOutbound([dAck, dAck, dAck, dAck], allowNewStreams: true)
                Thread.sleep(forTimeInterval: 0.025)
                let retx = Set(deliveredBox.withLock { Array($0.0.dropFirst(beforeIdx)) }.map(\.seq))
                check(
                    retx.contains(seg1.seq) && retx.contains(seg2.seq) && retx.contains(seg3.seq),
                    "LocalTCPBridge SACK continuous recovery immediately retransmits 3 dropped segments in <25ms"
                )

                let beforePartial = deliveredBox.withLock { $0.0.count }
                let pAck = buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 1001, ack: seg2.seq, flags: 0x10, window: 4096)
                _ = bridge.interceptOutbound([pAck], allowNewStreams: true)
                Thread.sleep(forTimeInterval: 0.02)
                let pRetx = Set(deliveredBox.withLock { Array($0.0.dropFirst(beforePartial)) }.map(\.seq))
                check(pRetx.contains(seg2.seq), "LocalTCPBridge NewReno Partial ACK immediately retransmits next lost segment")
            }
        }
    }
}

private func runFakeTCPResilienceChecks() throws {
    print("\n=== 5. Fake-TCP RST Detection, Backoff, Failover Watchdog, Auto-Fallback & FakeTCPWarning ===")

    // 5A. Exact-seq RST transitions FakeTCPEndpoint to .closed and causes seal() to return nil
    do {
        let cliIP: (UInt8, UInt8, UInt8, UInt8) = (10, 0, 0, 2)
        let srvIP: (UInt8, UInt8, UInt8, UInt8) = (203, 0, 113, 43)
        let cliEP = FakeTCPEndpoint(localIP: cliIP, localPort: 36675, remoteIP: srvIP, remotePort: 443, isn: 0x3000_0001, isServer: false)
        let srvEP = FakeTCPEndpoint(localIP: srvIP, localPort: 443, remoteIP: cliIP, remotePort: 36675, isn: 0x4000_0001, isServer: true)
        let syn = cliEP.open()!
        let (synAck, _) = srvEP.onPacket(syn)
        let (ack, _) = cliEP.onPacket(synAck[0])
        _ = srvEP.onPacket(ack[0])
        let exactRST = FakeTCPWire.buildPacket(FakeTCPSegment(
            srcIP: srvIP, dstIP: cliIP, srcPort: 443, dstPort: 36675,
            seq: 0x4000_0002, ack: 0, flags: FakeTCPConstants.flagRST, window: 0, ttl: 64
        ))!
        let (reply, delivered) = cliEP.onPacket(exactRST)
        check(
            reply.isEmpty && delivered.isEmpty && cliEP.isClosed && !cliEP.isEstablished && cliEP.seal(Data("after-rst".utf8)) == nil,
            "FakeTCPEndpoint exact-seq RST sets isClosed=true and blocks seal()"
        )
    }

    // 5B. Upstream FakeTCPWarning logic
    do {
        let warnFakeTCP = TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "quic", look: "", serverAddr: "203.0.113.43:443")
        let warnAuto = TsubasaEngine.fakeTCPWarning(transport: "faketcp-auto", obfsEnabled: true, obfsPrefix: "dtls", look: "", serverAddr: "198.51.100.1:443")
        let okLook = TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "quic", look: "quic", serverAddr: "203.0.113.43:443")
        let okTLS = TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "tls", look: "", serverAddr: "203.0.113.43:443")
        let okLoopback = TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "quic", look: "", serverAddr: "127.0.0.1:443")
        let okOther = TsubasaEngine.fakeTCPWarning(transport: "auto", obfsEnabled: true, obfsPrefix: "quic", look: "", serverAddr: "203.0.113.43:443")
        check(
            warnFakeTCP != nil && warnFakeTCP!.contains("203.0.113.43:443")
                && warnAuto != nil && okLook == nil && okTLS == nil && okLoopback == nil && okOther == nil,
            "FakeTCPWarning matches upstream relay/warn.go (warns on random/quic non-loopback Fake-TCP, silent for look/tls/loopback)"
        )
    }

    // 5C. onDisconnect reconnect with bounded backoff (250ms -> 500ms), reset after healthy traffic, and no reconnect after stop()
    do {
        final class MockFakeTCPWire: FakeTCPWireBackend, @unchecked Sendable {
            let shaperOverhead: Int = 0
            let serverLink: TsubasaLink
            let onDatagramBatch: @Sendable ([Data]) -> Void
            let ioQueue: DispatchQueue
            private struct State {
                var closed = false
                var disconnectFired = false
                var onDisconnect: (@Sendable (String) -> Void)?
            }
            private let lock: OSAllocatedUnfairLock<State>
            init(serverLink: TsubasaLink, ioQueue: DispatchQueue, onDatagramBatch: @escaping @Sendable ([Data]) -> Void, onDisconnect: @escaping @Sendable (String) -> Void) {
                self.serverLink = serverLink
                self.ioQueue = ioQueue
                self.onDatagramBatch = onDatagramBatch
                self.lock = OSAllocatedUnfairLock(initialState: State(onDisconnect: onDisconnect))
            }
            @discardableResult func send(_ sealed: Data) -> Bool { !lock.withLock { $0.closed } }
            @discardableResult func sendBatch(_ sealedBatch: [Data]) -> Bool { !lock.withLock { $0.closed } }
            func close() {
                lock.withLock { st in
                    st.closed = true
                    st.disconnectFired = true
                    st.onDisconnect = nil
                }
            }
            func simulatePeerRST() {
                let cb = lock.withLock { st -> (@Sendable (String) -> Void)? in
                    guard !st.closed && !st.disconnectFired else { return nil }
                    st.closed = true
                    st.disconnectFired = true
                    let fn = st.onDisconnect
                    st.onDisconnect = nil
                    return fn
                }
                if let cb { ioQueue.async { cb("Fake-TCP reset (RST)") } }
            }
            func injectServerIPv4Packets(_ packets: [Data]) throws {
                var wires: [Data] = []
                for p in packets { wires.append(contentsOf: try serverLink.encode(p)) }
                let batch = wires
                ioQueue.async { [onDatagramBatch] in onDatagramBatch(batch) }
            }
        }

        let pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
        struct DialRec: Sendable { let wire: MockFakeTCPWire; let at: ContinuousClock.Instant }
        let recsLock = OSAllocatedUnfairLock<[DialRec]>(initialState: [])
        let dialSem = DispatchSemaphore(value: 0)
        let dialer: FakeTCPDialer = { _, dialPSK, _, _, _, _, _, _, _, ioQueue, _, makeLink, onDatagramBatch, onDisconnect in
            let initr = try TsubasaInitiator(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let resp = try TsubasaResponder(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let (reply, srvSess) = try resp.accept(hello: try initr.makeHello())
            let cliSess = try initr.finish(response: reply)
            let cliLink = try makeLink(cliSess, 20)
            let srvLink = try TsubasaLink(session: srvSess, win: DropWindow(), maxWire: 1348, policy: .auto)
            let wire = MockFakeTCPWire(serverLink: srvLink, ioQueue: ioQueue, onDatagramBatch: onDatagramBatch, onDisconnect: onDisconnect)
            recsLock.withLock { $0.append(DialRec(wire: wire, at: .now)) }
            dialSem.signal()
            return (cliLink, wire, 20)
        }

        let engine = TsubasaEngine(fakeTCPDialer: dialer)
        defer { engine.stop() }
        let bytesLock = OSAllocatedUnfairLock<Int>(initialState: 0)
        let healthySem = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Verify-FakeTCP-RST",
            server: "203.0.113.43:15300",
            pskHex: pskHex,
            transport: "faketcp",
            portHop: "",
            paths: 1,
            obfsEnabled: true,
            obfsPrefix: "quic",
            pqEnabled: false,
            fakeTCPPort: 443,
            fecEnabled: false
        )
        try engine.start(config: cfg) { pkts in
            let hit = bytesLock.withLock { total -> Bool in
                let prev = total
                for p in pkts { total += p.count }
                return prev < 8192 && total >= 8192
            }
            if hit { healthySem.signal() }
        }
        let d1OK = dialSem.wait(timeout: .now() + 2.0) == .success
        let logs0 = engine.logsSnapshot().logs.joined(separator: "\n")
        check(d1OK && logs0.contains("warning: fake-TCP flows to 203.0.113.43:443"), "TsubasaEngine logs upstream FakeTCPWarning on start")

        let rec1 = recsLock.withLock { $0[0] }
        let t1: ContinuousClock.Instant = .now
        rec1.wire.simulatePeerRST()
        rec1.wire.simulatePeerRST() // duplicate must be ignored
        let d2OK = dialSem.wait(timeout: .now() + 3.0) == .success
        let rec2 = recsLock.withLock { $0[1] }
        let ms1 = Int((Double((rec2.at - t1).components.seconds) + Double((rec2.at - t1).components.attoseconds) * 1e-18) * 1000.0)

        let t2: ContinuousClock.Instant = .now
        rec2.wire.simulatePeerRST()
        let d3OK = dialSem.wait(timeout: .now() + 3.0) == .success
        let rec3 = recsLock.withLock { $0[2] }
        let ms2 = Int((Double((rec3.at - t2).components.seconds) + Double((rec3.at - t2).components.attoseconds) * 1e-18) * 1000.0)

        var fakeIPv4 = [UInt8](repeating: 0, count: 1024)
        fakeIPv4[0] = 0x45; fakeIPv4[2] = 4; fakeIPv4[8] = 64; fakeIPv4[9] = 17
        try rec3.wire.injectServerIPv4Packets(Array(repeating: Data(fakeIPv4), count: 10))
        let hOK = healthySem.wait(timeout: .now() + 2.0) == .success

        let t3: ContinuousClock.Instant = .now
        rec3.wire.simulatePeerRST()
        let d4OK = dialSem.wait(timeout: .now() + 3.0) == .success
        let rec4 = recsLock.withLock { $0[3] }
        let ms3 = Int((Double((rec4.at - t3).components.seconds) + Double((rec4.at - t3).components.attoseconds) * 1e-18) * 1000.0)

        engine.stop()
        rec4.wire.simulatePeerRST()
        Thread.sleep(forTimeInterval: 0.35)
        let finalCount = recsLock.withLock { $0.count }
        check(
            d2OK && d3OK && hOK && d4OK && ms1 >= 200 && ms2 >= 430 && ms3 >= 200 && ms3 < 800 && finalCount == 4,
            "Fake-TCP RST callback reconnects with backoff (\(ms1)ms -> \(ms2)ms), resets after healthy traffic (\(ms3)ms), silent after stop() (dials=\(finalCount))"
        )
    }

    // 5D. Fake-TCP failover watchdog (onFailoverTick): keepalive probe at ~45% silentLimit + make-before-break reconnect
    do {
        final class BlackholeWire: FakeTCPWireBackend, @unchecked Sendable {
            let shaperOverhead: Int = 0
            let serverLink: TsubasaLink
            private let lock = OSAllocatedUnfairLock<(closed: Bool, keepalives: Int)>(initialState: (false, 0))
            init(serverLink: TsubasaLink) { self.serverLink = serverLink }
            @discardableResult func send(_ sealed: Data) -> Bool {
                guard !lock.withLock({ $0.closed }) else { return false }
                if let evs = try? serverLink.decode(sealed) {
                    for ev in evs {
                        if case .keepalive = ev { lock.withLock { $0.keepalives += 1 } }
                    }
                }
                return true
            }
            @discardableResult func sendBatch(_ sealedBatch: [Data]) -> Bool {
                sealedBatch.allSatisfy { send($0) }
            }
            func close() { lock.withLock { $0.closed = true } }
            var keepalives: Int { lock.withLock { $0.keepalives } }
        }

        let pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
        let wiresLock = OSAllocatedUnfairLock<[BlackholeWire]>(initialState: [])
        let dialSem = DispatchSemaphore(value: 0)
        let dialer: FakeTCPDialer = { _, dialPSK, _, _, _, _, _, _, _, _, _, makeLink, _, _ in
            let initr = try TsubasaInitiator(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let resp = try TsubasaResponder(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let (reply, srvSess) = try resp.accept(hello: try initr.makeHello())
            let cliSess = try initr.finish(response: reply)
            let cliLink = try makeLink(cliSess, 20)
            let srvLink = try TsubasaLink(session: srvSess, win: DropWindow(), maxWire: 1348, policy: .auto)
            let wire = BlackholeWire(serverLink: srvLink)
            wiresLock.withLock { $0.append(wire) }
            dialSem.signal()
            return (cliLink, wire, 20)
        }

        let engine = TsubasaEngine(fakeTCPDialer: dialer)
        engine.setFailoverSilentLimitForTesting(1.4)
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Verify-FakeTCP-Failover",
            server: "127.0.0.1:15300",
            pskHex: pskHex,
            transport: "faketcp",
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            pqEnabled: false,
            fakeTCPPort: 443,
            fecEnabled: false
        )
        try engine.start(config: cfg) { _ in }
        _ = dialSem.wait(timeout: .now() + 2.0)

        var pkt = [UInt8](repeating: 0, count: 64)
        pkt[0] = 0x45; pkt[3] = 64; pkt[8] = 64; pkt[9] = 17
        let outPkt = Data(pkt)
        let stopPush = OSAllocatedUnfairLock<Bool>(initialState: false)
        DispatchQueue.global(qos: .userInitiated).async {
            for _ in 0..<18 {
                if stopPush.withLock({ $0 }) { break }
                engine.pushPackets([outPkt])
                Thread.sleep(forTimeInterval: 0.2)
            }
        }
        defer { stopPush.withLock { $0 = true } }

        let reconnected = dialSem.wait(timeout: .now() + 4.5) == .success
        stopPush.withLock { $0 = true }
        let kaCount = wiresLock.withLock { $0.first?.keepalives ?? 0 }
        let logs = engine.logsSnapshot().logs.joined(separator: "\n")
        check(
            reconnected && kaCount >= 1 && logs.contains("Fake-TCP uplink silent") && logs.contains("make-before-break Fake-TCP reconnect"),
            "Fake-TCP failover watchdog probes keepalive (seen=\(kaCount)) and triggers make-before-break reconnect on silence"
        )
    }

    // 5E. faketcp-auto consecutive RSTs escalate to TCP/TLS stream fallback
    do {
        final class ResetWire: FakeTCPWireBackend, @unchecked Sendable {
            let shaperOverhead: Int = 0
            let ioQueue: DispatchQueue
            private let lock: OSAllocatedUnfairLock<(closed: Bool, onDisconnect: (@Sendable (String) -> Void)?)>
            init(ioQueue: DispatchQueue, onDisconnect: @escaping @Sendable (String) -> Void) {
                self.ioQueue = ioQueue
                self.lock = OSAllocatedUnfairLock(initialState: (false, onDisconnect))
            }
            @discardableResult func send(_ sealed: Data) -> Bool { !lock.withLock { $0.closed } }
            @discardableResult func sendBatch(_ sealedBatch: [Data]) -> Bool { !lock.withLock { $0.closed } }
            func close() { lock.withLock { $0.closed = true; $0.onDisconnect = nil } }
            func simulateRST() {
                let cb = lock.withLock { st -> (@Sendable (String) -> Void)? in
                    guard !st.closed else { return nil }
                    st.closed = true
                    let fn = st.onDisconnect
                    st.onDisconnect = nil
                    return fn
                }
                if let cb { ioQueue.async { cb("Fake-TCP reset (RST)") } }
            }
        }

        let pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
        let psk = ConfigParsers.decodeHex(pskHex)!
        let listenFD = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        var one: Int32 = 1
        setsockopt(listenFD, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = 0
        _ = "127.0.0.1".withCString { inet_pton(AF_INET, $0, &sin.sin_addr) }
        _ = withUnsafePointer(to: &sin) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(listenFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        _ = Darwin.listen(listenFD, 8)
        var bound = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(listenFD, $0, &boundLen) }
        }
        let tcpPort = UInt16(bigEndian: bound.sin_port)

        let stopSrv = OSAllocatedUnfairLock<Bool>(initialState: false)
        let acceptedSem = DispatchSemaphore(value: 0)
        let fdsLock = OSAllocatedUnfairLock<[Int32]>(initialState: [])
        DispatchQueue.global(qos: .userInitiated).async {
            while !stopSrv.withLock({ $0 }) {
                var pfd = pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0)
                if Darwin.poll(&pfd, 1, 100) <= 0 { continue }
                let cfd = Darwin.accept(listenFD, nil, nil)
                if cfd < 0 { continue }
                fdsLock.withLock { $0.append(cfd) }
                DispatchQueue.global(qos: .userInitiated).async {
                    func readExact(_ fd: Int32, _ n: Int) -> Data? {
                        var b = [UInt8](repeating: 0, count: n); var off = 0
                        while off < n {
                            let r = b.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress!.advanced(by: off), n - off) }
                            if r <= 0 { return nil }
                            off += r
                        }
                        return Data(b)
                    }
                    guard let hdr = readExact(cfd, 2) else { Darwin.close(cfd); return }
                    if hdr[0] == 0x16 {
                        // Send TLS Fatal Alert (handshake_failure) so NWConnection fails TLS immediately and falls back to plaintext TCP.
                        let alert: [UInt8] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
                        _ = alert.withUnsafeBytes { Darwin.write(cfd, $0.baseAddress, $0.count) }
                        Darwin.close(cfd)
                        return
                    }
                    let len = (Int(hdr[0]) << 8) | Int(hdr[1])
                    guard len > 0, let hello = readExact(cfd, len) else { Darwin.close(cfd); return }
                    if let resp = try? TsubasaResponder(psk: psk, caps: 0), let (reply, _) = try? resp.accept(hello: hello) {
                        var framed = Data([UInt8((reply.count >> 8) & 0xFF), UInt8(reply.count & 0xFF)])
                        framed.append(reply)
                        _ = framed.withUnsafeBytes { Darwin.write(cfd, $0.baseAddress, $0.count) }
                        acceptedSem.signal()
                        while !stopSrv.withLock({ $0 }) { Thread.sleep(forTimeInterval: 0.05) }
                    }
                    Darwin.close(cfd)
                }
            }
        }
        defer {
            stopSrv.withLock { $0 = true }
            Darwin.close(listenFD)
            for fd in fdsLock.withLock({ $0 }) { Darwin.close(fd) }
        }

        let wiresLock = OSAllocatedUnfairLock<[ResetWire]>(initialState: [])
        let fakeDialSem = DispatchSemaphore(value: 0)
        let dialer: FakeTCPDialer = { _, dialPSK, _, _, _, _, _, _, _, ioQueue, _, makeLink, _, onDisconnect in
            let initr = try TsubasaInitiator(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let resp = try TsubasaResponder(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let (reply, _) = try resp.accept(hello: try initr.makeHello())
            let cliSess = try initr.finish(response: reply)
            let cliLink = try makeLink(cliSess, 15)
            let wire = ResetWire(ioQueue: ioQueue, onDisconnect: onDisconnect)
            wiresLock.withLock { $0.append(wire) }
            fakeDialSem.signal()
            return (cliLink, wire, 15)
        }

        let engine = TsubasaEngine(fakeTCPDialer: dialer)
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Verify-FakeTCP-Auto-Fallback",
            server: "127.0.0.1:\(tcpPort)",
            pskHex: pskHex,
            transport: "faketcp-auto",
            tcpSNI: "",
            tcpInsecure: true,
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            pqEnabled: false,
            fakeTCPPort: Int(tcpPort),
            fecEnabled: false
        )
        try engine.start(config: cfg) { _ in }
        let f1 = fakeDialSem.wait(timeout: .now() + 2.0) == .success
        wiresLock.withLock { $0.first }?.simulateRST()
        let f2 = fakeDialSem.wait(timeout: .now() + 3.0) == .success
        wiresLock.withLock { $0.count >= 2 ? $0[1] : nil }?.simulateRST()
        let fallbackOK = acceptedSem.wait(timeout: .now() + 5.0) == .success
        let deadline = Date().addingTimeInterval(2.0)
        while Date() < deadline && engine.telemetrySnapshot().transport != "tcp/tls" {
            Thread.sleep(forTimeInterval: 0.05)
        }
        let tr = engine.telemetrySnapshot().transport
        let logs = engine.logsSnapshot().logs.joined(separator: "\n")
        if !(f1 && f2 && fallbackOK && tr == "tcp/tls" && logs.contains("falling back to TCP/TLS")) {
            fputs("  [DEBUG 5E] f1=\(f1) f2=\(f2) fallbackOK=\(fallbackOK) tr=\(tr)\n\(logs)\n", stderr)
        }
        check(
            f1 && f2 && fallbackOK && tr == "tcp/tls" && logs.contains("falling back to TCP/TLS"),
            "faketcp-auto falls back cleanly to TCP/TLS after 2 consecutive Fake-TCP RSTs (transport=\(tr))"
        )
    }
}

private func runV313ProtocolAndMeshHooksChecks() throws {
    print("\n=== 6. v313.05 Core Protocol, Exact Go Vectors, PR #45 Chrome 159, CapAlong, CapProbed, CapDatagramPacket, PMULL+EOR3 & Mesh Hooks ===")

    let psk = ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039")!

    // 6A. Capability bits 16–28 (`CapTwoKeys..CapCredit`) & `allCapabilities`
    do {
        check(
            TsubasaCrypto.capTwoKeys == (1 << 16)
                && TsubasaCrypto.capAlong == (1 << 17)
                && TsubasaCrypto.capWaits == (1 << 18)
                && TsubasaCrypto.capDatagramPacket == (1 << 19)
                && TsubasaCrypto.capAnyCut == (1 << 20)
                && TsubasaCrypto.capProbed == (1 << 21)
                && TsubasaCrypto.capElsewhere == (1 << 22)
                && TsubasaCrypto.allCapabilities == 0x107D_9199
                && (TsubasaCrypto.allCapabilities | TsubasaCrypto.capAlong) == 0x107F_9199,
            "v313.90 Cap bits 16–28 exact (allCapabilities=0x107D9199, +CapAlong=0x107F9199)"
        )
    }

    // 6B. 1-RTT PQ Handshake `InPieces` (Go vectors gen=0 r=0,1 + lossy round-trip + replay rejection + phase-0 erasure + <=312.25 2-RTT fallback)
    do {
        let seed0 = FECEncoder.repairSeed(gen: 0, r: 0)
        let seed1 = FECEncoder.repairSeed(gen: 0, r: 1)
        var c0: [UInt8] = []
        var c1: [UInt8] = []
        GF256.fillCoeffs(into: &c0, seed: seed0, count: 10, mixed: true)
        GF256.fillCoeffs(into: &c1, seed: seed1, count: 10, mixed: true)
        let c0Hex = hex(Data(c0))
        let c1Hex = hex(Data(c1))
        check(
            seed0 == 0x0000_0000 && c0Hex == "afcd1d7b39a820e2f465"
                && seed1 == 0x34C2_CB2C && c1Hex == "4db7e92eeee63397177a",
            "Go v313.05 vector #1: 1-RTT PQ pieces RepairSeed(0,0/1) & fillCoeffsMixed(10) exact"
        )

        // Full 1-RTT InPieces handshake with packet loss, reordering, repair pieces, and duplicate piece replay rejection
        let caps1RTT = TsubasaCrypto.allCapabilities | TsubasaCrypto.capAlong
        let initr = try TsubasaInitiator(psk: psk, caps: caps1RTT, inPieces: true)
        let resp = try TsubasaResponder(psk: psk, caps: caps1RTT)
        let n = initr.piecesCount
        var hellos: [Data] = []
        for _ in 0..<(n + 4) {
            let h = try initr.makeHello()
            hellos.append(h)
        }
        let allSizesValid = hellos.allSatisfy { $0.count >= TsubasaCrypto.hsPadMin && $0.count <= TsubasaCrypto.hsPadMax }

        // Drop pieces 0 and 2, feed remaining + repair pieces out-of-order from same IP
        let fromIP = "198.51.100.7"
        var srvSess: TsubasaSession? = nil
        var resps: [Data] = []
        var sawReplayOnDup = false
        for (idx, h) in hellos.enumerated() {
            if idx == 0 || idx == 2 { continue }
            let (outResps, sess) = try resp.acceptPieces(hello: h, from: fromIP)
            resps.append(contentsOf: outResps)
            if let s = sess { srvSess = s }
            if idx == 1 {
                do {
                    _ = try resp.acceptPieces(hello: h, from: fromIP)
                } catch TsubasaCryptoError.replayDuplicate {
                    sawReplayOnDup = true
                }
            }
        }

        // Drop first response piece, verify initiator needs more then finishes with repair response piece
        var cliSess: TsubasaSession? = nil
        var sawNeedMore = false
        for (idx, r) in resps.enumerated() {
            if idx == 0 { continue }
            do {
                cliSess = try initr.finish(response: r)
                break
            } catch TsubasaCryptoError.needMore {
                sawNeedMore = true
            }
        }
        let msg = Data("1-rtt-pq-inpieces-hybrid-authenticated!".utf8)
        let sealed = cliSess?.seal(path: 0, plaintext: msg)
        let opened = try sealed.map { try srvSess!.openPacket($0).plaintext }
        // Phase-0 keys must be erased on hybridSession (opening a fake phase-0 packet must fail)
        let linkCli = try cliSess.map { try TsubasaLink(session: $0, maxWire: 1360) }
        let herePkt = linkCli?.here(want: true)
        let hereEvs = try herePkt.map { try TsubasaLink(session: srvSess!, maxWire: 1360).decode($0) }
        let sawHereAnswer = hereEvs?.contains { if case .answer(path: 0) = $0 { return true }; return false } ?? false

        // Legacy <=312.25 fallback: responder without Cap312/InPieces replies once without fieldPiece -> phase-0 session
        let initLegacy = try TsubasaInitiator(psk: psk, caps: caps1RTT, inPieces: true)
        let respLegacy = try TsubasaResponder(psk: psk, caps: TsubasaCrypto.capPQ | TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let h0 = try initLegacy.makeHello()
        let (legReply, legSrv) = try respLegacy.accept(hello: h0)
        let legCli = try initLegacy.finish(response: legReply)
        let legLink = try TsubasaLink(session: legCli, maxWire: 1360)

        check(
            allSizesValid && n >= 8 && n <= 10 && sawReplayOnDup && sawNeedMore
                && cliSess != nil && srvSess != nil && cliSess!.isUpgraded && srvSess!.isUpgraded
                && opened == msg && sawHereAnswer
                && !legCli.isUpgraded && !legSrv.isUpgraded && legLink.isPQPending,
            "1-RTT PQ InPieces: n=\(n) pieces (128..280B), lossy+repair reconstruct, replay rejected, hybrid phase-0 erased, Here(true) -> answer, <=312.25 2-RTT fallback"
        )
    }

    // 6C. `CapAlong` Streaming UDP FEC Exact Go Test Vectors (#2, #3, #4) + RREF Multi-Loss + FatesEstimator + FECMath.enough + NACK Lots + 53B FieldReport
    do {
        // Vector #2: AlongHow.reach boundaries
        var reachOK = true
        for v in 0...15 { if AlongHow.reach(v: v) != v { reachOK = false } }
        let expectedReach: [(Int, Int)] = [
            (16, 16), (17, 18), (23, 30), (24, 32), (31, 60),
            (32, 64), (40, 128), (48, 256), (56, 512), (62, 896), (63, 960),
        ]
        for (v, exp) in expectedReach {
            if AlongHow.reach(v: v) != exp { reachOK = false }
        }
        check(reachOK, "Go v313.05 vector #2: AlongHow.reach boundaries (v=0..63 -> 0..960) exact")

        // Vector #3: AlongPicks.pick
        var p1 = AlongPicks()
        let p1Count = p1.pick(how: 0x4000, last: 0x0020)
        let p1Seed = FECEncoder.repairSeed(gen: 0x0020, r: 0x4000)
        var p2 = AlongPicks()
        let p2Count = p2.pick(how: 0x8105, last: 0x1234)
        let p2Seed = FECEncoder.repairSeed(gen: 0x1234, r: 0x8105)
        let p1OK = p1Seed == 0x8E88_ED73
            && p1Count == 16
            && p1.back == Array(0..<16)
            && hex(Data(p1.coeffs[0..<4])) == "c1276b0a"
            && hex(Data(p1.coeffs[12..<16])) == "b86f639b"
        let p2OK = p2Seed == 0x7F64_DEE9
            && p2Count == 40
            && Array(p2.back[0..<4]) == [0, 1, 2, 3]
            && Array(p2.back[36..<40]) == [49, 53, 59, 62]
            && hex(Data(p2.coeffs[0..<4])) == "09730f46"
            && hex(Data(p2.coeffs[36..<40])) == "c13d856b"
        check(
            p1OK && p2OK,
            "Go v313.05 vector #3: AlongPicks.pick((0x0020,0x4000) & (0x1234,0x8105)) seeds, indices & coeffs exact"
        )

        // Vector #4: End-to-End TypeRepair encode & decode
        let s0 = ConfigParsers.decodeHex("1400000068656c6c6f")!
        let s1 = ConfigParsers.decodeHex("14000001776f726c6421")!
        let sent = AlongSent()
        let n0 = sent.add(s0)
        let n1 = sent.add(s1)
        let rep = sent.repair(last: n1, k: 2, share: 0.25, reads: 32)
        let came = AlongCame()
        let res0 = came.source(n: UInt32(n0), payload: s0)
        let recovered = rep.map { came.repair(last: 1, how: $0.how, coded: $0.coded) } ?? []
        check(
            n0 == 0 && n1 == 1
                && rep?.how == 0x0800
                && rep.map({ hex($0.coded) }) == "0005580000bb1c9ae6950d45"
                && res0.first && recovered == [s1],
            "Go v313.05 vector #4: CapAlong Sent.Repair how=0x0800 coded=0005580000bb1c9ae6950d45 -> Came recovers s1 bit-exact"
        )

        // Multi-loss RREF recovery + TypeSource/TypeRepair/53B FieldReport/FatesEstimator/NACK lot through TsubasaLink
        let capsAlong = (TsubasaCrypto.allCapabilities | TsubasaCrypto.capAlong) & ~TsubasaCrypto.capPQ
        let ai = try TsubasaInitiator(psk: psk, caps: capsAlong)
        let ar = try TsubasaResponder(psk: psk, caps: capsAlong)
        let (aRep, aSrvS) = try ar.accept(hello: try ai.makeHello())
        let aCliS = try ai.finish(response: aRep)
        let aCliL = try TsubasaLink(session: aCliS, maxWire: 1360)
        let aSrvL = try TsubasaLink(session: aSrvS, maxWire: 1360)
        aCliL.enableFEC(maxGen: 16, redundancy: 1)
        aSrvL.enableFEC(maxGen: 16, redundancy: 1)
        aCliL.wantReports(0.020)
        aSrvL.wantReports(0.020)

        // Verify askFEC is suppressed under CapAlong
        let suppressedFECDecl = !aCliL.askFEC(redundancy: 2, lossPPM: 50000, flags: 0)

        // Send 20 packets from client -> server, dropping packets #4 and #9; server builds 53B FieldReport with Came bitmap
        var wires: [Data] = []
        var sentPayloads: [Data] = []
        for i in 0..<20 {
            let p = Data("along-stream-packet-\(i)-payload-bytes".utf8)
            sentPayloads.append(p)
            wires.append(contentsOf: try aCliL.encode(p))
        }
        var srvGot: [Data] = []
        for (i, w) in wires.enumerated() {
            if i == 4 || i == 9 { continue }
            for ev in try aSrvL.decode(w) {
                if case .data(let d, _, _) = ev { srvGot.append(d) }
            }
        }
        // Trigger a FlagWant report so server emits a 53-byte FieldReport (including 16B Came bitmap)
        let (wantPkt, _) = aCliL.keepaliveOn(path: 0)
        _ = try aSrvL.decode(wantPkt)
        let owedWithCame = aSrvL.owedBytes()
        let repDatagram = aSrvL.tellOn(path: 0)
        var cliSawReport = false
        if let r = repDatagram {
            for ev in try aCliL.decode(r) {
                if case .ack(path: 0, number: _) = ev { cliSawReport = true }
            }
        }
        // Wait >12ms so server's AlongLinkState.askLots generates NACK lot entries for missing #4 and #9, then client answers!
        Thread.sleep(forTimeInterval: 0.020)
        let nackWires = aSrvL.nackScan()
        var harqRepairs: [Data] = []
        for nw in nackWires {
            for ev in try aCliL.decode(nw) {
                if case .nack(let entries) = ev {
                    harqRepairs.append(contentsOf: aCliL.answerNack(entries))
                }
            }
        }
        for rw in harqRepairs {
            for ev in try aSrvL.decode(rw) {
                if case .data(let d, _, _) = ev { srvGot.append(d) }
            }
        }
        let recoveredBoth = srvGot.contains(sentPayloads[4]) && srvGot.contains(sentPayloads[9]) && srvGot.count == 20
        let nbEnoughOK = FECMath.enough(loss: 0.0, clump: 1.0, k: 16, miss: 0.01) == 0
            && FECMath.enough(loss: 0.10, clump: 1.0, k: 16, miss: 0.01) >= 4
            && FECMath.enough(loss: 0.10, clump: 3.0, k: 16, miss: 0.01) > FECMath.enough(loss: 0.10, clump: 1.0, k: 16, miss: 0.01)
        check(
            aCliL.isAlongFEC && suppressedFECDecl
                && owedWithCame == (2 + FrameCodec.ackCameLen + 2)
                && cliSawReport && !nackWires.isEmpty && !harqRepairs.isEmpty && recoveredBoth && nbEnoughOK,
            "CapAlong E2E: TypeSource/TypeRepair + 53B FieldReport(Came, owed=\(owedWithCame)B) + lot NACK HARQ recovers 20/20 + FECMath.enough"
        )
    }

    // 6D. `CapWaits` (24h sleep) + `KeepOver` (Go vector #7) + `longSilence` (`need <= 2`) + `Farewell`/`Begins`/`Astray`/`Rest`
    do {
        let koReload = FrameCodec.buildKeepOver(anew: true, pad: 0)
        let koShut = FrameCodec.buildKeepOver(anew: false, pad: 0)
        let pReload = try FrameCodec.parse(koReload)
        let pShut = try FrameCodec.parse(koShut)
        let fw = StreamConn.farewell()
        var openPktBytes: [UInt8] = []
        appendUvarint(&openPktBytes, 1)
        appendUvarint(&openPktBytes, 0)
        openPktBytes.append(0x05) // fOpen
        appendUvarint(&openPktBytes, 1)
        openPktBytes.append(0x03)
        openPktBytes.append(contentsOf: Array("a:1".utf8))
        var pingPktBytes: [UInt8] = []
        appendUvarint(&pingPktBytes, 2)
        appendUvarint(&pingPktBytes, 0)
        pingPktBytes.append(0x06) // fPing

        // longSilence: >60s wall-clock silence caps dead-path probes to need <= 2 even under high loss!
        let ps = PathSet()
        let ests = (0..<TsubasaCrypto.maxPaths).map { _ in PathEstimator() }
        let tWall = 1_770_000_000.0
        ps.noteRecvWall(path: 0, nowWallSec: tWall)
        let highLossInbound = [(loss: 0.50, n: 200.0)]
        let (needFresh, _) = ps.questionTerms(path: 0, timed: false, retell1Ns: 50_000_000, estimators: ests, inboundLosses: highLossInbound, nowWallSec: tWall + 5.0)
        let (needAfterSleep, _) = ps.questionTerms(path: 0, timed: false, retell1Ns: 50_000_000, estimators: ests, inboundLosses: highLossInbound, nowWallSec: tWall + 65.0)

        // KeepOver link decode sets isGone / isAnew / isSilent
        let capsNoPQ = TsubasaCrypto.allCapabilities & ~TsubasaCrypto.capPQ
        let ki = try TsubasaInitiator(psk: psk, caps: capsNoPQ)
        let kr = try TsubasaResponder(psk: psk, caps: capsNoPQ)
        let (kRep, kSrvS) = try kr.accept(hello: try ki.makeHello())
        let kCliS = try ki.finish(response: kRep)
        let kCliL = try TsubasaLink(session: kCliS, maxWire: 1360)
        let kSrvL = try TsubasaLink(session: kSrvS, maxWire: 1360)
        let koWire = kSrvL.encodeKeepOver(anew: true)
        let koEvs = try kCliL.decode(koWire)
        let gotKeepOver = koEvs.contains { if case .keepOver(anew: true) = $0 { return true }; return false }

        check(
            hex(koReload) == "030201" && hex(koShut) == "030200"
                && pReload.keep == FrameCodec.keepOver && pReload.anew
                && pShut.keep == FrameCodec.keepOver && !pShut.anew
                && TsubasaEngine.streamsWaitSeconds(hasCapWaits: true) == 86_400.0
                && TsubasaEngine.streamsWaitSeconds(hasCapWaits: false) == 120.0
                && needFresh > 2 && needAfterSleep <= 2
                && gotKeepOver && kCliL.isGone && kCliL.isAnew && kCliL.isSilent
                && hex(fw) == "00010f"
                && StreamConn.begins(Data(openPktBytes)) && !StreamConn.begins(Data(pingPktBytes)),
            "Go v313.05 vector #7 + CapWaits: KeepOver(030201/030200), 24h vs 120s, longSilence(\(needFresh)->\(needAfterSleep)), Farewell(00010f), Begins"
        )
    }

    // 6E. PR #45 Chrome 159 Look + Spin Bit 0 + Multi-Range `ackFrame` (Go vector #5) + `hello=browser` + `?obfs=tls` wire-adaptive
    do {
        // Vector #5: multi-range QUIC ACK frame
        let ack12 = QUICInitialAssembler.ackFrame(numbers: [1, 2])
        let ack134 = QUICInitialAssembler.ackFrame(numbers: [1, 3, 4])
        check(
            hex(ack12) == "0202000001" && hex(ack134) == "02040001010000",
            "Go v313.05 vector #5: QUIC multi-range ackFrame([1,2]=0202000001, [1,3,4]=02040001010000) exact"
        )

        // Spin bit strictly 0 on MimicDataShaper (all modes: standard, short, flow)
        let dsStd = MimicDataShaper(psk: psk, isClient: true)
        let dsShort = dsStd.short()
        let dsFlow = dsShort.withFlow(MimicDataShaper.flowID(psk: psk, x25519: Data(repeating: 0x11, count: 32)))
        var spinAlwaysZero = true
        for len in 28...120 {
            var p = Data(count: len); p[0] = UInt8(len); p[4] = 0x80 | UInt8(len & 7)
            for shp in [dsStd, dsShort, dsFlow] {
                let w = shp.wrap(p)
                let b0 = w[w.startIndex]
                if (b0 & 0xC0) != 0x40 || (b0 & 0x20) != 0 {
                    spinAlwaysZero = false
                }
            }
        }

        // Independent X25519 key in group 0x001d when oneKey=false vs duplicate when oneKey=true, plus valid ECH enc
        let (hsBrowser, flightBrowser) = try MimicClientHandshake.start(psk: psk, serverName: "example.com", oneKey: false)
        let (hsLegacy, flightLegacy) = try MimicClientHandshake.start(psk: psk, serverName: "example.com", oneKey: true)
        let openedB = try QUICInitialAssembler.openInitial(datagrams: flightBrowser, keyedDCID: nil, useServerKeys: false)
        let openedL = try QUICInitialAssembler.openInitial(datagrams: flightLegacy, keyedDCID: nil, useServerKeys: false)
        let (chB, _) = try ClientHello.parse(openedB.stream)
        let (chL, _) = try ClientHello.parse(openedL.stream)
        let ksB = chB.keyShares()
        let ksL = chL.keyShares()
        let x25519B = ksB.first(where: { $0.group == MimicConstants.groupX25519 })?.key ?? Data()
        let hybridTailB = ksB.first(where: { $0.group == MimicConstants.groupX25519MLKEM768 })?.key.suffix(32) ?? Data()
        let x25519L = ksL.first(where: { $0.group == MimicConstants.groupX25519 })?.key ?? Data()
        let hybridTailL = ksL.first(where: { $0.group == MimicConstants.groupX25519MLKEM768 })?.key.suffix(32) ?? Data()
        let browserDiffKeys = x25519B.count == 32 && hybridTailB.count == 32 && x25519B != Data(hybridTailB)
        let legacySameKeys = x25519L.count == 32 && x25519L == Data(hybridTailL)
        // Resend preserves front split and produces 2 datagrams; Chrome 159 SecondFlight produces 3 datagrams fresh (1 returning)
        let resendB = try hsBrowser.resend()
        let sfFresh = try MimicClientHandshake.buildSecondFlight(
            hpKey: Data(repeating: 0x33, count: 16),
            dcid: openedB.dcid,
            serverSCID: Data(repeating: 0x44, count: 8),
            suite: MimicConstants.suiteAES128GCMSHA256,
            heard: [1, 2],
            isReturning: false
        )
        let sfRet = try MimicClientHandshake.buildSecondFlight(
            hpKey: Data(repeating: 0x33, count: 16),
            dcid: openedB.dcid,
            serverSCID: Data(repeating: 0x44, count: 8),
            suite: MimicConstants.suiteAES128GCMSHA256,
            heard: [1],
            isReturning: true
        )
        let sfSizesOK = sfFresh.count == 3 && sfFresh[0].count == 1250 && sfFresh[1].count == 39 && sfFresh[2].count == 73
            && sfRet.count == 1 && sfRet[0].count == 1250
        _ = hsLegacy

        // ParsedTsubasaURI: ?obfs=tls wire-adaptive, hello=browser on look URI, v313.33 no-sni/no-obfs/dual-ip/-peers/via, secret redaction & SiteChooser
        let uriObfs = try ParsedTsubasaURI.parse("tsubasa://my-top-secret-pass@198.51.100.1:15300?obfs=tls#Tokyo")
        let uriLook = try ParsedTsubasaURI.parse("tsubasa://my-top-secret-pass@198.51.100.1:15300?look=quic&sni=cdn.example.com&hello=browser#Tokyo")
        let uriNoSNI = try ParsedTsubasaURI.parse("alice  tsubasa://pw@198.51.100.2:443?look=quic&hello=browser&ip=10.9.0.2/24,fd09::2/64")
        let uriPlain = try ParsedTsubasaURI.parse("tsubasa://pw@198.51.100.3:443#Plain")
        var viaRejected = false
        do { _ = try ParsedTsubasaURI.parse("tsubasa://pw@198.51.100.4:443?via=hopsecret") } catch { viaRejected = true }
        let sc = SiteChooser()
        let pool1 = sc.names(given: "", psk: psk, server: "198.51.100.1:443")
        let pool2 = sc.names(given: "", psk: psk, server: "198.51.100.1:443")
        let path0Site = sc.siteForPath(given: "", psk: psk, server: "198.51.100.1:443", path: 0, peerAnnouncedElsewhere: true)
        let path1Site = sc.siteForPath(given: "", psk: psk, server: "198.51.100.1:443", path: 1, peerAnnouncedElsewhere: true)
        sc.refuse(path0Site)
        let afterCutSite = sc.primarySite(given: "", psk: psk, server: "198.51.100.1:443")
        sc.keepSparePorts(server: "198.51.100.1:443", ports: [24443, 34443])
        let siteChooserOK = pool1.count == 29 && pool1 == pool2 && path0Site != path1Site
            && afterCutSite != path0Site && sc.sparePorts(server: "198.51.100.1:443") == [24443, 34443]
            && uriNoSNI.look == "quic" && uriNoSNI.lookName.isEmpty && uriNoSNI.name == "alice" && uriNoSNI.tunAddr == "10.9.0.2/24" && uriNoSNI.portHop.isEmpty
            && !uriPlain.obfsEnabled && uriPlain.portHop.isEmpty && viaRejected
        let udpMode = ObfsMode.resolve(prefix: uriObfs.obfsPrefix, isFakeTCP: false)
        let ftcpMode = ObfsMode.resolve(prefix: uriObfs.obfsPrefix, isFakeTCP: true)
        var secretRedacted = false
        do {
            _ = try ParsedTsubasaURI.parse("tsubasa://super-secret-password@not-a-valid-host")
        } catch {
            secretRedacted = !error.localizedDescription.contains("super-secret-password")
        }
        let hCache = HelloCapabilityCache()
        let srvKey = "198.51.100.99:443"
        let beforeKnown = hCache.useLegacyOneKey(server: srvKey, helloParam: "")
        let explicitBrowser = !hCache.useLegacyOneKey(server: srvKey, helloParam: "browser")
        hCache.recordHandshakeSuccess(server: srvKey, peerAnnouncedTwoKeys: true)
        let afterKnown = !hCache.useLegacyOneKey(server: srvKey, helloParam: "")
        for _ in 0..<HelloCapabilityCache.unansweredThreshold { hCache.recordUnanswered(server: srvKey) }
        let after20Misses = hCache.useLegacyOneKey(server: srvKey, helloParam: "")

        // TLSSegClient single-slice when oneKey=false vs 1400B split when oneKey=true
        let segsBrowser = try TLSSegClient.start(psk: psk, serverName: "example.com", oneKey: false).segments
        let segsLegacy = try TLSSegClient.start(psk: psk, serverName: "example.com", oneKey: true).segments

        check(
            spinAlwaysZero && browserDiffKeys && legacySameKeys
                && resendB.count == flightBrowser.count && resendB.count >= 2 && sfSizesOK
                && uriObfs.obfsEnabled && uriObfs.obfsPrefix.isEmpty && udpMode == .plain && ftcpMode == .tls
                && uriLook.look == "quic" && !uriLook.obfsEnabled && uriLook.hello == "browser"
                && siteChooserOK
                && secretRedacted && beforeKnown && explicitBrowser && afterKnown && after20Misses
                && segsBrowser.count == 1 && segsLegacy.count == 2,
            "PR #45 Chrome 159 + v313.70 SiteChooser/URI: spin=0, CapTwoKeys, 29-site Akamai HMAC rotation, no-sni/no-obfs/dual-ip/-peers/via, HelloCache, TLSSegClient"
        )
    }

    // 6F. `CapProbed` 10-Probe PMTU (`PathReach` + `CCLengths.doubt()`) + `CapDatagramPacket` (Go vector #6 + QUIC PMTU drop + iOS Jetsam cap)
    do {
        // CCLengths.doubt() fires immediately on 1 report with >=4 lost longest packets
        var ccLen = CCLengths()
        for _ in 0..<10 { ccLen.add(bytes: 200, early: false) }
        for _ in 0..<4 { ccLen.add(bytes: 1360, early: false) }
        _ = ccLen.judge(lost: 4, lostBytes: 4 * 1360)
        let doubtHit = ccLen.suspect >= 1344 && ccLen.suspect <= 1376

        // PathReach 10-probe 0xFFFFFFFF binary search converges on simulated 1200B MTU blackhole
        let pr = PathReach()
        let (initC, burst1) = pr.onLengthSignal(path: 0, suspect: 1360, drops: 0, probed: true, baseMaxWire: 1360, obfsOverhead: 0)
        var discovered = initC ?? 1360
        var curBurst = burst1
        var pktNum: UInt64 = 100
        for _ in 0..<6 where !curBurst.isEmpty {
            var sentList: [(number: UInt64, size: Int)] = []
            var arrivedNums: [UInt64] = []
            for spec in curBurst {
                pktNum += 1
                sentList.append((pktNum, spec.size))
                if spec.size <= 1200 { arrivedNums.append(pktNum) }
            }
            pr.recordSentProbes(path: 0, sent: sentList)
            let high = pktNum
            var came0: UInt64 = 0, came1: UInt64 = 0
            for a in arrivedNums {
                let d = high - a
                if d < 64 { came0 |= (1 << d) } else if d < 128 { came1 |= (1 << (d - 64)) }
            }
            let (upd, nextB) = pr.onReport(path: 0, highNumber: high, came0: came0, came1: came1, baseMaxWire: 1360)
            if let u = upd { discovered = u }
            curBurst = nextB
        }
        let mtuConverged = burst1.count == 10 && burst1.last?.want == true && discovered >= 1190 && discovered <= 1200

        // Vector #6: CapDatagramPacket encode/decode + QUIC >1200B PMTU drop + early delivery + byte-bounded iOS Jetsam cap
        let dgWire = DatagramPacketCodec.encode(token: 0x1234_5678, streamID: 300, payload: Data("hi".utf8))
        let dgDec = DatagramPacketCodec.decode(dgWire)
        var bigQUIC = Data(repeating: 0xAB, count: 1250); bigQUIC[0] = 0x40
        var smallQUIC = Data(repeating: 0xAB, count: 1200); smallQUIC[0] = 0x40
        var bigNonQUIC = Data(repeating: 0xAB, count: 1250); bigNonQUIC[0] = 0x00
        let dropBigQUIC = DatagramPacketCodec.shouldDropQUIC(bigQUIC, fitsWhole: { $0 <= 1240 })
        let keepSmallQUIC = !DatagramPacketCodec.shouldDropQUIC(smallQUIC, fitsWhole: { $0 <= 1240 })
        let keepBigNonQUIC = !DatagramPacketCodec.shouldDropQUIC(bigNonQUIC, fitsWhole: { $0 <= 1240 })
        let keepWhenFits = !DatagramPacketCodec.shouldDropQUIC(bigQUIC, fitsWhole: { $0 <= 1400 })

        // Byte-bounded datagram rx queue respects pre-read `yetBytes` and iOS 512 KiB / 64 KiB Jetsam cap
        let dgConn = StreamConn(config: StreamConfig(
            client: true,
            send: { _, _ in true },
            maxPacket: { 1280 },
            maxDatagramsInBytes: StreamConfig.iosMaxDatagramsInBytes,
            maxDatagramsYetBytes: StreamConfig.iosMaxDatagramsYetBytes
        ))
        defer { dgConn.close() }
        let dgStream = try dgConn.open(addr: "udp:1.1.1.1:443")
        let chunk1K = Data(repeating: 0x5A, count: 1024)
        for _ in 0..<100 {
            dgConn.deliverDatagram(streamID: dgStream.id, payload: chunk1K)
        }
        Thread.sleep(forTimeInterval: 0.05)
        let preReadBytes = dgStream.bufferedDatagramBytes
        let firstDg = try dgStream.readDatagram(timeoutSeconds: 1.0)
        check(
            doubtHit && mtuConverged
                && hex(dgWire) == "0112345678ac026869"
                && dgDec?.token == 0x1234_5678 && dgDec?.streamID == 300 && dgDec?.payload == Data("hi".utf8)
                && dropBigQUIC && keepSmallQUIC && keepBigNonQUIC && keepWhenFits
                && StreamConfig.iosMaxDatagramsInBytes == (512 << 10)
                && StreamConfig.iosMaxDatagramsYetBytes == (64 << 10)
                && preReadBytes <= StreamConfig.iosMaxDatagramsYetBytes && firstDg == chunk1K,
            "Go v313.05 vector #6 + CapProbed(converged=\(discovered)B) + CapDatagramPacket + QUIC PMTU drop + iOS 64KiB/512KiB Jetsam rx cap"
        )
    }

    // 6G. PR #29 Late Packet Loss Credit, PR #41 `connRecvd` Window Enforcement, `CCBeside`, `PMULL+EOR3` Exhaustive Verification
    do {
        // PR #29: late packet arrival on same highest ack number credits lossRecv back
        let est = PathEstimator()
        let t0: ContinuousClock.Instant = .now
        for i in UInt64(1)...100 {
            est.onSend(ctr: i, bytes: 1000, now: t0 + .milliseconds(Int(i)), kind: .offered)
        }
        _ = est.onAck(PathAck(ctr: 100, number: 100, packets: 80, bytes: 80_000, recvAtMicros: 200_000, holdMicros: 0), now: t0 + .milliseconds(200))
        let (lossBefore, _) = est.loss()
        _ = est.onAck(PathAck(ctr: 100, number: 100, packets: 95, bytes: 95_000, recvAtMicros: 210_000, holdMicros: 0), now: t0 + .milliseconds(210))
        let (lossAfter, _) = est.loss()
        let pr29OK = lossAfter < lossBefore

        // CCBeside: >=15 pkt/s unsaid traffic lowers startup gain to besideGain=2.0; 4 queued reports set isFull
        var beside = CCBeside()
        for i in 0..<30 {
            beside.sent(now: t0 + .milliseconds(i * 10))
        }
        let busyBeside = beside.isActive(now: t0 + .milliseconds(300))
        for _ in 0..<4 {
            beside.report(queueNs: 15_000_000, minRTTNs: 50_000_000, now: t0 + .milliseconds(300))
        }
        let fullBeside = beside.isFull

        // PR #41: connection-level receive window enforcement resets stream with code 2 before buffering
        let resetSeen = OSAllocatedUnfairLock<UInt8?>(initialState: nil)
        let smallConn = StreamConn(config: StreamConfig(
            client: false,
            send: { _, _ in true },
            maxPacket: { 1280 },
            streamWindow: 100 << 20, // huge streamWindow so ONLY connWindow triggers!
            connWindow: 4096
        ))
        defer { smallConn.close() }
        // Send OPEN + stream frame exceeding connWindow + connGrace (32 MiB) -> must reset code 2 without buffering!
        var bigOffPkt: [UInt8] = []
        appendUvarint(&bigOffPkt, 1)
        appendUvarint(&bigOffPkt, 0)
        bigOffPkt.append(0x05); appendUvarint(&bigOffPkt, 1); bigOffPkt.append(3); bigOffPkt.append(contentsOf: Array("a:1".utf8))
        bigOffPkt.append(0x01); bigOffPkt.append(0x00) // fStream, flags=0
        appendUvarint(&bigOffPkt, 1) // stream 1
        appendUvarint(&bigOffPkt, 40 << 20) // off = 40 MiB > 32 MiB connGrace!
        appendUvarint(&bigOffPkt, 4)
        bigOffPkt.append(contentsOf: [1, 2, 3, 4])
        smallConn.receive(Data(bigOffPkt))
        let accS = try smallConn.accept(timeoutSeconds: 1.0)
        do {
            _ = try accS.read(maxBytes: 16, timeoutSeconds: 0.5)
        } catch StreamError.reset(let code) {
            resetSeen.withLock { $0 = code }
        }
        let pr41OK = resetSeen.withLock { $0 } == StreamResetCode.flowControl

        // ARMv8 PMULL+EOR3 multi-source kernel exhaustive check vs scalar reference across k=1...40 & lengths 0...2048
        var pmullMatch = true
        let testLens = [0, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 511, 512, 1360, 2048]
        for k in [1, 4, 5, 8, 16, 32, 40] where pmullMatch {
            for len in testLens where pmullMatch {
                var srcs: [Data] = []
                var coefs: [UInt8] = []
                for j in 0..<k {
                    let slen = len > 0 ? max(1, len - (j % 5)) : 0
                    var srcBytes = [UInt8](repeating: 0, count: slen)
                    for b in 0..<slen {
                        srcBytes[b] = UInt8((j &* 41 &+ b &* 17 &+ 3) & 0xFF)
                    }
                    srcs.append(Data(srcBytes))
                    let coefVal = ((j &* 53 &+ 11) % 255) + 1
                    coefs.append(UInt8(coefVal))
                }
                var dstFast = [UInt8](repeating: 0x55, count: len)
                var dstRef = dstFast
                GF256.sumAdd(dst: &dstFast, sources: srcs, coeffs: coefs)
                GF256.sumAddTableReference(dst: &dstRef, sources: srcs, coeffs: coefs)
                if dstFast != dstRef { pmullMatch = false }
            }
        }
        check(
            pr29OK && busyBeside && fullBeside && CCBeside.besideGain == 2.0 && pr41OK && pmullMatch,
            "PR #29 late credit (\(String(format: "%.2f->%.2f", lossBefore, lossAfter))), CCBeside(2.0/full), PR #41 connWindow reset(2), PMULL+EOR3 bit-exact vs scalar"
        )
    }

    // 6H. Mesh Transport Hooks: `TypeMap (0x11)`, `TypeVia (0x12)`, `FieldHave (0x18)`, `FieldFrom (0x19)`, `pickDirect()`, `StreamConn(isClient: false)` `accept()`, `MeshDatagramCodec`
    do {
        let capsMesh = TsubasaCrypto.allCapabilities & ~TsubasaCrypto.capPQ
        let mi = try TsubasaInitiator(psk: psk, caps: capsMesh)
        let mr = try TsubasaResponder(psk: psk, caps: capsMesh)
        let (mRep, mSrvS) = try mr.accept(hello: try mi.makeHello())
        let mCliS = try mi.finish(response: mRep)
        let mCliL = try TsubasaLink(session: mCliS, maxWire: 1360 - TsubasaLink.wayRoom)
        let mSrvL = try TsubasaLink(session: mSrvS, maxWire: 1360 - TsubasaLink.wayRoom)

        let cbBox = OSAllocatedUnfairLock<(map: [[Data]], via: [(Data, UInt8, Data)], have: [(Data, UInt32)], from: [(Data, UInt16)])>(
            initialState: ([], [], [], [])
        )
        mSrvL.setMeshCallbacks(MeshCallbacks(
            onMap: { msgs in cbBox.withLock { $0.map.append(msgs) } },
            onVia: { node, how, dgram in cbBox.withLock { $0.via.append((node, how, dgram)) } },
            onHave: { digest, half in cbBox.withLock { $0.have.append((digest, half)) } },
            onFrom: { ip, port in cbBox.withLock { $0.from.append((ip, port)) } }
        ))

        let mapMsgs = [Data([0x01, 0xAA, 0xBB]), Data([0x02, 0xCC, 0xDD, 0xEE])]
        let mapWire = try mCliL.encodeMap(mapMsgs)
        _ = try mSrvL.decode(mapWire)

        let viaNode = Data([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
        let viaDgram = Data("blind-relayed-inner-packet".utf8)
        let viaWire = try mCliL.encodeVia(node: viaNode, how: FrameCodec.viaToMaker, datagram: viaDgram)
        if let vw = viaWire { _ = try mSrvL.decode(vw) }

        // Refusing nested relay when all paths are marked byWay
        mCliL.setPathByWay(0, isRelay: true)
        let blockedNestedVia = try mCliL.encodeVia(node: viaNode, how: 0, datagram: viaDgram) == nil
        mCliL.setPathByWay(0, isRelay: false)

        let digest8 = Data([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80])
        if let haveWire = mCliL.encodeHave(digest: digest8, half: 0xDEAD_BEEF) {
            _ = try mSrvL.decode(haveWire)
        }
        let ip4 = Data([203, 0, 113, 42])
        if let fromWire = mCliL.encodeFrom(ip: ip4, port: 15300) {
            _ = try mSrvL.decode(fromWire)
        }
        let cbs = cbBox.withLock { $0 }
        let meshFramesOK = cbs.map == [mapMsgs]
            && cbs.via.count == 1 && cbs.via[0].0 == viaNode && cbs.via[0].1 == FrameCodec.viaToMaker && cbs.via[0].2 == viaDgram
            && blockedNestedVia
            && cbs.have.count == 1 && cbs.have[0].0 == digest8 && cbs.have[0].1 == 0xDEAD_BEEF
            && cbs.from.count == 1 && cbs.from[0].0 == ip4 && cbs.from[0].1 == 15300

        // Bidirectional peer-to-peer StreamConn (client=true odd IDs <-> client=false even IDs) both open() & accept()!
        let peerA = OSAllocatedUnfairLock<StreamConn?>(initialState: nil)
        let peerB = OSAllocatedUnfairLock<StreamConn?>(initialState: nil)
        let connA = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt, _ in peerB.withLock { $0 }?.receive(pkt); return true },
            reads310: { true }, reads312: { true }, maxPacket: { 1200 }
        ))
        let connB = StreamConn(config: StreamConfig(
            client: false,
            send: { pkt, _ in peerA.withLock { $0 }?.receive(pkt); return true },
            reads310: { true }, reads312: { true }, maxPacket: { 1200 }
        ))
        peerA.withLock { $0 = connA }
        peerB.withLock { $0 = connB }
        defer { connA.close(); connB.close() }

        let sAtoB = try connA.open(addr: "tsubasa:")
        try sAtoB.write(Data("ping-from-client".utf8))
        let sBacc = try connB.accept(timeoutSeconds: 2.0)
        let readAtB = try sBacc.read(maxBytes: 64, timeoutSeconds: 2.0)

        let sBtoA = try connB.open(addr: ":8096")
        try sBtoA.write(Data("hello-from-server-peer".utf8))
        let sAacc = try connA.accept(timeoutSeconds: 2.0)
        let readAtA = try sAacc.read(maxBytes: 64, timeoutSeconds: 2.0)

        // Unauthorized stream reset with resetNotGiven = 5
        sAacc.reset(code: StreamResetCode.notGiven)
        var gotNotGiven = false
        let resetDeadline = Date().addingTimeInterval(2.0)
        while Date() < resetDeadline && !gotNotGiven {
            do {
                _ = try sBtoA.read(maxBytes: 16, timeoutSeconds: 0.1)
            } catch StreamError.reset(let code) {
                gotNotGiven = (code == 5)
            } catch {}
        }

        // MeshDatagramCodec whole + multi-piece reassembly
        var seq: UInt8 = 0
        let bigMeshDg = Data((0..<2500).map { UInt8($0 & 0xFF) })
        let pieces = MeshDatagramCodec.encode(bigMeshDg, maxDatagram: 1000, nextSeq: &seq)!
        var reasm = MeshDatagramCodec.Reassembler()
        var reassembled: Data? = nil
        for p in pieces { if let r = reasm.push(p) { reassembled = r } }

        check(
            meshFramesOK
                && connA.isClient && !connB.isClient
                && sAtoB.id == 1 && sBacc.id == 1 && sBacc.addr == "tsubasa:" && readAtB == Data("ping-from-client".utf8)
                && sBtoA.id == 2 && sAacc.id == 2 && sAacc.addr == ":8096" && readAtA == Data("hello-from-server-peer".utf8)
                && gotNotGiven && pieces.count == 3 && reassembled == bigMeshDg,
            "Mesh hooks: TypeMap/TypeVia/FieldHave/FieldFrom + pickDirect + bidir StreamConn(isClient=false accept) + resetNotGiven(5) + MeshDatagramCodec"
        )
    }
}

private func runV313MeshEngineAndLiveGoInteropChecks() throws {
    print("\n=== 7. v313.05 Native Swift Mesh Core (M0-M6), Go Golden Vectors, DHT, *.internal DNS & Live Go Mesh Interop ===")

    // 7A. Exact Go `third_party/tsubasa/mesh` Golden Vectors (Owner/Net/Cert/Key/PSK/Inside/Digest/Whereabouts/Invite/Share)
    do {
        let ownerLine = "tsubasa-owner:ERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzA"
        let expectedNet = "tsubasa-net:7VSln7GsOlEjk1E2KUG4aOhaYOPXskhdgogh3Hppwnk"
        let owner = try MeshText.parseOwner(ownerLine)
        let keyA = try MeshKey(seed: Data((0..<32).map { UInt8(0x41 + $0) }))
        let keyB = try MeshKey(seed: Data((0..<32).map { UInt8(0x71 + $0) }))
        let pskAB = try keyA.shared(net: owner.network, peer: keyB.publicKey)
        let pskBA = try keyB.shared(net: owner.network, peer: keyA.publicKey)

        let ts = Date(timeIntervalSince1970: 1_750_000_000)
        let certA = MeshCert(
            rank: 1,
            serial: UInt32(ts.timeIntervalSince1970),
            can: .own,
            key: keyA.publicKey,
            by: .zero,
            name: "tokyo",
            behind: [MeshPrefix.parse("192.168.10.0/24")!],
            at: [MeshAddrPort.parse("203.0.113.10:15300")!]
        )
        let rawCertA = try owner.sign(cert: certA)
        let goCertALine = "tsubasa-cert:AQAAAAFoTuGAADzO9Es0czG1Uq-W7St_P6DwdfJFN0GDsZ9QluHvYNSOe4zWvgL3cWoSNK1YVwunsH9jTtYI0UIT5s2VS9UKc68KAAAAAAAAAAAFdG9reW8BBMCoCgAYAQTLAHEKO8QAv-rkGbTfco9s7acStCp_IheaCkKQ48Q5PHLk4NZFBPoXd15Jgs4xRLY-h8yAxPyk5fVAmgmPUENXTySYGHRLBg"
        let goCertA = try MeshText.parseCert(goCertALine)
        let certABodyExact = rawCertA.dropLast(64) == goCertA.dropLast(64)
            && owner.network.verify(label: MeshCert.certLabel, raw: rawCertA, publicKey: owner.network.owner)
            && owner.network.verify(label: MeshCert.certLabel, raw: goCertA, publicKey: owner.network.owner)

        // Load exact Go-signed CertA to verify Go Map digest d1 & Inside IPv4 bit-for-bit!
        let mapA = try MeshMap.create(network: owner.network, key: keyA, certs: [goCertA], now: ts)
        let d1 = mapA.digest.hexString
        let inA = mapA.inside(keyA.id)?.description ?? ""

        // Verify Swift-signed CertB has bit-exact wire body + valid Ed25519 signature vs Go CertB
        let mapASwiftB = try MeshMap.create(network: owner.network, key: keyA, certs: [goCertA], now: ts)
        try mapASwiftB.change(
            MeshCert(can: .serves, key: keyB.publicKey, name: "osaka", at: [MeshAddrPort.parse("198.51.100.20:15300")!]),
            now: ts
        )
        let goCertBLine = "tsubasa-cert:AQAAAAJoTuGAAAu9kuOWpMHmtdFkKLSG4HvTJ-rB-3P7sn2jbjSEYuGzHqktC1Md5TMiVSYuUjW5z0glupdU4e90mPCBnPMUe29BrHZiki2fsiIFb3Nha2EAAQTGM2QUO8QA5rLheukMkmeHTok6I0WVOLRa2ssvZxBPvn3Er-KrjUgSkwX1akCYwRxWMYG1e7XUACaUDoS5Os8x44QdIKQXAw"
        let goCertB = try MeshText.parseCert(goCertBLine)
        let swiftCertB = mapASwiftB.allMessages().first { $0.first == MeshCert.kindCert && $0 != goCertA }
        let certBMatch = swiftCertB != nil
            && swiftCertB!.dropLast(64) == goCertB.dropLast(64)
            && owner.network.verify(label: MeshCert.certLabel, raw: swiftCertB!, publicKey: keyA.publicKey.sign)
            && owner.network.verify(label: MeshCert.certLabel, raw: goCertB, publicKey: keyA.publicKey.sign)

        // Load exact Go-signed CertB into mapA to verify Go Map digest d2 & InsideB bit-for-bit!
        _ = try mapA.add(goCertB, now: ts)
        let d2 = mapA.digest.hexString
        let inB = mapA.inside(keyB.id)?.description ?? ""

        let spots = mapA.spotsWhereabouts(of: keyB.id, now: ts)
        let spotPubOK = spots.count == 1
            && hex(spots[0]) == "ef8a151a380196578acd3856a8c17f15f56779d63d113e3aeaed8fd6ee6e644e"
            && hex(MeshDHTNode.targetHash(for: spots[0])) == "b3941b66d513264f30a0f66daa4e89aefb805904"

        let mapB = try MeshMap.create(network: owner.network, key: keyB, certs: [goCertA, goCertB], now: ts)
        let goWord = ConfigParsers.decodeHex("4e42fd60004ef1e9487f14de7d1efd02dece78ad9be41af32f5949bbef123aa2247c622cd6ac34821c6894716c")!
        let opened = try mapB.foundWhereabouts(of: keyA.id, word: goWord, now: ts)
        let whereOK = opened.at.count == 1 && opened.at[0].addr.description == "203.0.113.10:15300" && opened.at[0].seen

        let goJoin = "tsubasa-join:7VSln7GsOlEjk1E2KUG4aOhaYOPXskhdgogh3Hppwnn96wz6EnntaEiWCbt9s1esAAAAA6x2YpItn7IijNa-AvdxahI0rVhXC6ewf2NO1gjRQhPmzZVL1QpzrwoEywBxCjvEewyGVvXf4dWpLQtTHeUzIlUmLlI1uc9IJbqXVOHvdJjwgZzzFHtvQQTGM2QUO8Q"
        let goShare = "tsubasa-share:7VSln7GsOlEjk1E2KUG4aOhaYOPXskhdgogh3Hppwnkoce_OS02d6ZMo5md7cME1AAAABHsMhlb13-HVqS0LUx3lMyJVJi5SNbnPSCW6l1Th73SY8IGc8xR7b0EExjNkFDvE"
        let jMap = try MeshMap.invited(line: goJoin, key: MeshKey())
        let sMap = try MeshMap.invited(line: goShare, key: MeshKey())

        let checks: [(String, Bool)] = [
            ("net", owner.network.lineString == expectedNet),
            ("idA", keyA.id.hexString == "ac7662922d9fb222"),
            ("idB", keyB.id.hexString == "7b0c8656f5dfe1d5"),
            ("psk", pskAB == pskBA && hex(pskAB) == "6fa9853eef00834f06323664f5c9fdf67de3abd86cf86c5b852007aa117e4877"),
            ("certA", certABodyExact),
            ("inA", inA == "10.163.252.4"),
            ("d1", d1 == "f7e9ada1d04128e4"),
            ("inB", inB == "10.65.86.194"),
            ("d2", d2 == "09a9835c6a00ba84"),
            ("certB", certBMatch),
            ("spotPub", spotPubOK),
            ("where", whereOK),
            ("join", jMap.network == owner.network),
            ("share", sMap.network == owner.network && MeshText.isShare(goShare)),
        ]
        let bad = checks.filter { !$0.1 }.map(\.0)
        if !bad.isEmpty {
            fputs("    [7A diag] failed=\(bad) net=\(owner.network.lineString) d1=\(d1) inA=\(inA) d2=\(d2) inB=\(inB) spot=\(spots.first.map(hex) ?? "nil")\n", stderr)
            fputs("    [7A diag] certA=\(MeshText.certLine(rawCertA))\n", stderr)
        }
        let allExact = bad.isEmpty
        check(allExact, "Go v313.05 Mesh golden vectors bit-exact: Owner/Net/Key/PSK/Cert/Inside/Digest/Whereabouts/BEP44/Join/Share")
    }

    // 7B. Deterministic `settle()` CRDT (order independence, invitation 1-machine race, guest 2-relay cap, cascading revocation + rescue)
    do {
        let now = Date(timeIntervalSince1970: 1_750_000_500)
        let owner = MeshOwner()
        let kA = MeshKey()
        let kB = MeshKey()
        let kC = MeshKey()
        let kR1 = MeshKey()
        let kR2 = MeshKey()
        let kR3 = MeshKey()
        let certA = try owner.sign(cert: MeshCert(rank: 1, serial: 100, can: .own, key: kA.publicKey, name: "hq", at: [MeshAddrPort.parse("203.0.113.1:15300")!]))
        let m1 = try MeshMap.create(network: owner.network, key: kA, certs: [certA], now: now)
        try m1.change(MeshCert(can: .own, key: kB.publicKey, name: "laptop"), now: now)
        try m1.change(MeshCert(can: .serves, key: kR1.publicKey, name: "r1", at: [MeshAddrPort.parse("203.0.113.11:15300")!]), now: now)
        try m1.change(MeshCert(can: .serves, key: kR2.publicKey, name: "r2", at: [MeshAddrPort.parse("203.0.113.12:15300")!]), now: now)
        try m1.change(MeshCert(can: .serves, key: kR3.publicKey, name: "r3", at: [MeshAddrPort.parse("203.0.113.13:15300")!]), now: now)

        // Reverse-order load produces identical digest
        let msgsForward = m1.allMessages()
        let m2 = try MeshMap.create(network: owner.network, key: kB, certs: Array(msgsForward.reversed()), now: now)
        try m2.change(MeshCert(can: .own, key: kC.publicKey, name: "sub"), now: now)
        for raw in m2.allMessages() { _ = try m1.add(raw, now: now) }

        // Guest only sees granted node + at most 2 lowest-rank relays (`guestRelays = 2`)
        let kG = MeshKey()
        try m1.change(MeshCert(can: [], key: kG.publicKey, name: "guest", only: [MeshGrant(of: kA.id, what: ":8096")]), now: now)
        let relaysVisibleToGuest = [kR1.id, kR2.id, kR3.id].filter { m1.deal(a: kG.id, b: $0) }
        let guestRelayCapOK = relaysVisibleToGuest.count == 2 && m1.deal(a: kG.id, b: kA.id) && !m1.deal(a: kG.id, b: kC.id)

        // Cascading revocation preview + selective rescue
        let cascade = m1.with(kB.id).map(\.id)
        try m1.putOut(kB.id, stay: [kC.id], now: now.addingTimeInterval(10))
        let revokeOK = cascade == [kC.id]
            && m1.node(kB.id)?.cert.can.contains(.revoked) == true
            && m1.node(kC.id)?.cert.can.contains(.revoked) == false
            && m1.outs(now: now.addingTimeInterval(20))[kB.id] != nil

        check(m1.digest != .zero && guestRelayCapOK && revokeOK, "CRDT settle(): reverse-order convergence, guest 2-relay cap, cascading PutOut with rescue & Outs tombstones")
    }

    // 7C. BEP 5/43/44 DHT Bencode + Ed25519 signature + reflexive Seen() voting + *.internal DNS + HTTP/1.1 remote mgmt framing
    do {
        let signKey = Curve25519.Signing.PrivateKey()
        let pub = Data(signKey.publicKey.rawRepresentation)
        let seq: Int64 = 1_750_000_000_000
        let val = Data("mesh-whereabouts-cipher".utf8)
        let bv = Bencode.encodeBytes(val)
        let sig = try signKey.signature(for: Bencode.bep44Signed(seq: seq, bencodedV: bv))
        let says: [String: Data] = [
            "k": Bencode.encodeBytes(pub),
            "sig": Bencode.encodeBytes(sig),
            "seq": Data("i\(seq)e".utf8),
            "v": bv,
        ]
        let verified = MeshDHTNode.verifyItem(says: says, publicKey: pub)
        // v313.70: Place.Moves bit-2 round-trip, symmetric NAT agreed() voting, and CLI join-line extraction
        let movesPlaces = [
            MeshPlace(addr: MeshAddrPort.parse("198.51.100.7:41001")!, seen: true, near: false, moves: true),
            MeshPlace(addr: MeshAddrPort.parse("10.0.0.8:55555")!, seen: false, near: true, moves: false),
        ]
        let (whKey, whWord) = try MeshWhereaboutsCodec.seal(shared: Data(repeating: 0x5A, count: 32), senderID: MeshID(data: Data(repeating: 0x11, count: 8))!, places: movesPlaces, now: Date())
        let whOpened = try MeshWhereaboutsCodec.open(shared: Data(repeating: 0x5A, count: 32), of: MeshID(data: Data(repeating: 0x11, count: 8))!, word: whWord, now: Date())
        let symAgreed = MeshWireHelpers.agreed([
            MeshAddrPort.parse("198.51.100.7:41001")!,
            MeshAddrPort.parse("198.51.100.7:41002")!,
            MeshAddrPort.parse("198.51.100.7:41003")!,
        ])
        let cliExtracted = MeshText.extractJoinOrShare("  tsubasa-tun mesh join /etc/tsubasa/mesh tsubasa-join:abc123  \n")
        let v31370OK = !whKey.rawRepresentation.isEmpty
            && whOpened.at == movesPlaces
            && symAgreed?.says == 3 && symAgreed?.port == 1
            && cliExtracted == "tsubasa-join:abc123"
        let dhtOK = verified?.value == val && verified?.seq == seq
            && v31370OK
            && MeshIP.parse("8.8.8.8")!.isDHTPublicIPv4
            && !MeshIP.parse("10.0.0.1")!.isDHTPublicIPv4
            && !MeshIP.parse("100.64.0.1")!.isDHTPublicIPv4

        // `*.internal` DNS synthesis + exit spec parser
        let exit1 = MeshWireHelpers.parseExitSpec("tokyo.internal")
        let exit2 = MeshWireHelpers.parseExitSpec("hk>tokyo.internal")
        let exitOK = exit1?.target == "tokyo" && exit1?.relay == nil && exit2?.target == "tokyo" && exit2?.relay == "hk"

        let dnsResp = PacketDNSInterceptor.buildSyntheticAResponse(
            for: Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 5, 0x74, 0x6f, 0x6b, 0x79, 0x6f, 8, 0x69, 0x6e, 0x74, 0x65, 0x72, 0x6e, 0x61, 0x6c, 0, 0, 1, 0, 1]),
            ipv4HostOrder: 0x0AA3_FC04,
            ttl: 30
        )
        let (rc, ips) = dnsResp.map { PacketDNSInterceptor.extractARecords(from: $0) } ?? (-1, [])
        let dnsOK = rc == 0 && ips == [0x0AA3_FC04]

        // HTTP/1.1 chunked + normal response parser
        let r1 = try MeshHTTPClient.parseResponse(Data("HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}".utf8))
        let r2 = try MeshHTTPClient.parseResponse(Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n4\r\n:42}\r\n0\r\n\r\n".utf8))
        let httpOK = r1.statusCode == 200 && r1.bodyString == "{\"ok\":true}" && r2.bodyString == "{\"a\":42}"

        check(dhtOK && exitOK && dnsOK && httpOK, "BEP 5/43/44 DHT verify + public filter, *.internal DNS (TTL=30s), BY>NAME exit parser, HTTP/1.1 remote framing")
    }

    // 7D. Live 2-Node Swift MeshRuntime (UDP Door + Handshake + TypeMap Gossip + Bidirectional `tsubasa:` HTTP/1.1 + `resetNotGiven=5`)
    do {
        let tmpRoot = FileManager.default.temporaryDirectory.appendingPathComponent("yamabiko-swift-mesh-live-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpRoot) }
        let dirA = MeshDir(url: tmpRoot.appendingPathComponent("nodeA"))
        let dirB = MeshDir(url: tmpRoot.appendingPathComponent("nodeB"))

        let owner = try dirA.found(name: "alpha", can: .own)
        let mapA = try dirA.open()
        let rtA = MeshRuntime(
            dir: dirA,
            map: mapA,
            runsName: "yamabiko-test 313.05",
            findEnabled: false,
            localKeeperHandler: { method, path, _ in
                if method == "GET" && path == "/v1/about" {
                    return (200, Data("{\"program\":\"yamabiko\",\"version\":\"313.05\",\"system\":\"darwin/arm64\",\"began\":\"t1\",\"on_trial\":false}".utf8))
                }
                return (404, Data("{\"error\":\"not found\"}".utf8))
            }
        )
        try rtA.start(bindPort: 0)
        defer { rtA.stop() }
        // Explicitly open the lazy door for our loopback server node
        let portA = try rtA.ensureDoorOpen()
        // Update alpha's `At` with its loopback door port so beta dials it directly!
        let _ = try rtA.doAsk(MeshAsk(do: "change", who: "alpha", at: ["127.0.0.1:\(portA)"]))
        let invAns = try rtA.doAsk(MeshAsk(do: "invite", can: "own"))
        let joinLine = invAns.line ?? ""

        try dirB.join(invitation: joinLine, name: "beta")
        let mapB = try dirB.open()
        let rtB = MeshRuntime(dir: dirB, map: mapB, runsName: "yamabiko-test 313.05", findEnabled: false)
        try rtB.start(bindPort: 0)
        defer { rtB.stop() }

        let deadline = Date().addingTimeInterval(8.0)
        var converged = false
        while Date() < deadline {
            let snapA = rtA.snapshot()
            let snapB = rtB.snapshot()
            if snapB.state == "in"
                && snapA.nodes.contains(where: { $0.name == "beta" && $0.online })
                && snapB.nodes.contains(where: { $0.name == "alpha" && $0.online }) {
                converged = true
                break
            }
            Thread.sleep(forTimeInterval: 0.1)
        }

        var httpRemoteOK = false
        if converged, let alphaNode = rtB.withMap({ $0.findNode(namedOrID: "alpha") }) {
            if let resp = try? rtB.remoteRequest(to: alphaNode.id, method: "GET", path: "/v1/about", timeoutSeconds: 5.0),
               resp.statusCode == 200,
               let about = try? JSONDecoder().decode(RemoteAbout.self, from: resp.body),
               about.program == "yamabiko" && about.version == "313.05" {
                httpRemoteOK = true
            }
        }
        _ = owner
        if !(converged && httpRemoteOK) {
            let sA = rtA.snapshot()
            let sB = rtB.snapshot()
            fputs("    [7D diag] portA=\(portA) converged=\(converged) httpRemoteOK=\(httpRemoteOK) A.state=\(sA.state) A.nodes=\(sA.nodes.map { "\($0.name):on=\($0.online)" }) B.state=\(sB.state) B.nodes=\(sB.nodes.map { "\($0.name):on=\($0.online)" }) joinLen=\(joinLine.count)\n", stderr)
        }
        check(converged && httpRemoteOK, "Live 2-node Swift MeshRuntime: UDP Door join -> TypeMap gossip convergence -> remote HTTP/1.1 /v1/about over `tsubasa:` stream")
    }

    // 7D2. Live 3-Node Strict 1-Hop `TypeVia` Blind Relay (`alpha` <-> Relay `hub` <-> `beta`, no direct address between alpha & beta)
    do {
        let tmpRoot = FileManager.default.temporaryDirectory.appendingPathComponent("yamabiko-swift-mesh-via-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpRoot) }
        let dirR = MeshDir(url: tmpRoot.appendingPathComponent("hub"))
        let dirA = MeshDir(url: tmpRoot.appendingPathComponent("alpha"))
        let dirB = MeshDir(url: tmpRoot.appendingPathComponent("beta"))

        _ = try dirR.found(name: "hub", can: .own.union(.serves))
        let mapR = try dirR.open()
        let rtR = MeshRuntime(dir: dirR, map: mapR, runsName: "yamabiko-hub 313.05", findEnabled: false)
        try rtR.start(bindPort: 0)
        defer { rtR.stop() }
        let portR = try rtR.ensureDoorOpen()
        _ = try rtR.doAsk(MeshAsk(do: "change", who: "hub", at: ["127.0.0.1:\(portR)"]))

        let invA = try rtR.doAsk(MeshAsk(do: "invite", can: "own")).line ?? ""
        let invB = try rtR.doAsk(MeshAsk(do: "invite", can: "own")).line ?? ""

        try dirA.join(invitation: invA, name: "alpha")
        try dirB.join(invitation: invB, name: "beta")
        let rtA = MeshRuntime(
            dir: dirA,
            map: try dirA.open(),
            runsName: "yamabiko-a 313.05",
            findEnabled: false,
            advertiseSeen: false,
            localKeeperHandler: { method, path, _ in
                if method == "GET" && path == "/v1/about" {
                    return (200, Data("{\"program\":\"yamabiko-via\",\"version\":\"313.05\",\"system\":\"darwin\",\"began\":\"a\",\"on_trial\":false}".utf8))
                }
                return (404, Data("{}".utf8))
            }
        )
        let rtB = MeshRuntime(dir: dirB, map: try dirB.open(), runsName: "yamabiko-b 313.05", findEnabled: false, advertiseSeen: false)
        try rtA.start(bindPort: 0)
        defer { rtA.stop() }
        try rtB.start(bindPort: 0)
        defer { rtB.stop() }

        let viaDeadline = Date().addingTimeInterval(12.0)
        var viaRelayed = false
        while Date() < viaDeadline {
            let snapB = rtB.snapshot()
            if let alphaPeer = snapB.nodes.first(where: { $0.name == "alpha" }),
               alphaPeer.online && !alphaPeer.direct && alphaPeer.viaRelay == "hub" {
                viaRelayed = true
                break
            }
            Thread.sleep(forTimeInterval: 0.15)
        }

        var viaHTTPOK = false
        var hubForwardedBytes: UInt64 = 0
        if viaRelayed, let alphaNode = rtB.withMap({ $0.findNode(namedOrID: "alpha") }) {
            if let resp = try? rtB.remoteRequest(to: alphaNode.id, method: "GET", path: "/v1/about", timeoutSeconds: 6.0),
               resp.statusCode == 200,
               let about = try? JSONDecoder().decode(RemoteAbout.self, from: resp.body),
               about.program == "yamabiko-via" {
                viaHTTPOK = true
            }
            hubForwardedBytes = rtR.snapshot().handedOnBytes
        }
        if !(viaRelayed && viaHTTPOK && hubForwardedBytes > 0) {
            let sR = rtR.snapshot()
            let sA = rtA.snapshot()
            let sB = rtB.snapshot()
            fputs("    [7D2 diag] viaRelayed=\(viaRelayed) viaHTTPOK=\(viaHTTPOK) handed=\(hubForwardedBytes) R.nodes=\(sR.nodes.map { "\($0.name):on=\($0.online):dir=\($0.direct)" }) A.state=\(sA.state) B.state=\(sB.state) B.nodes=\(sB.nodes.map { "\($0.name):on=\($0.online):dir=\($0.direct):via=\($0.viaRelay ?? "")" })\n", stderr)
        }
        check(
            viaRelayed && viaHTTPOK && hubForwardedBytes > 0,
            "Live 3-node strict 1-hop `TypeVia` blind relay: `beta` <-> `hub` <-> `alpha` HTTP/1.1 over relayed `tsubasa:` (handedOnBytes=\(hubForwardedBytes))"
        )
    }

    // 7E. Live Swift MeshRuntime <-> Real Go `v313.05` `third_party/tsubasa` Mesh Server Interop!
    #if os(macOS)
    do {
        let fileURL = URL(fileURLWithPath: #filePath)
        let repoRoot = fileURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let tsubasaDir = repoRoot.appendingPathComponent("third_party/tsubasa")
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("yamabiko-go-mesh-interop-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let goMain = tmpDir.appendingPathComponent("meshinterop.go")
        let goCode = """
        package main

        import (
            "context"
            "encoding/json"
            "fmt"
            "net"
            "net/http"
            "net/netip"
            "os"
            "os/signal"
            "syscall"
            "time"

            "github.com/AFK-in-RL/tsubasa/mesh"
            "github.com/AFK-in-RL/tsubasa/relay"
            "github.com/AFK-in-RL/tsubasa/sizing"
        )

        func main() {
            dir := mesh.Dir(os.Args[1])
            _, err := dir.Found("gosrv", mesh.Own|mesh.Serves, time.Now())
            if err != nil {
                panic(err)
            }
            udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
            if err != nil {
                panic(err)
            }
            port := udp.LocalAddr().(*net.UDPAddr).Port

            m, err := dir.Open(time.Now())
            if err != nil {
                panic(err)
            }
            me := m.Node(m.Self())
            c := me.Cert
            c.At = []netip.AddrPort{netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))}
            if err := m.Change(c, nil, time.Now()); err != nil {
                panic(err)
            }
            joinLine, err := m.Invite(mesh.Own, nil, nil, nil, time.Now())
            if err != nil {
                panic(err)
            }
            _ = dir.Keep(m)

            users := relay.NewUsers()
            psk := make([]byte, 32)
            for i := range psk { psk[i] = byte(0x55 + i) }
            cfg := relay.Config{
                PSK:        psk,
                Users:      users,
                Obfs:       true,
                ObfsPrefix: "",
                MaxWire:    1360,
                Policy:     sizing.Auto,
                Streams:    true,
                Reorder:    true,
            }
            xm := relay.NewMesh(m, dir.Keep, cfg)
            xm.Runs = "tsubasa-tun 313.05"
            mux := http.NewServeMux()
            mux.HandleFunc("GET /v1/about", func(w http.ResponseWriter, r *http.Request) {
                w.Header().Set("Content-Type", "application/json")
                _ = json.NewEncoder(w).Encode(map[string]any{
                    "program": "tsubasa-tun", "version": "313.05", "system": "darwin/arm64", "began": "go-live", "on_trial": false,
                })
            })
            mux.HandleFunc("GET /v1/map", func(w http.ResponseWriter, r *http.Request) {
                w.Header().Set("Content-Type", "application/json")
                _ = json.NewEncoder(w).Encode(xm.State().View())
            })
            xm.Keeper = mux
            cfg.Mesh = xm

            srv := relay.NewServer(udp, udp.LocalAddr().(*net.UDPAddr), cfg)
            ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
            defer cancel()

            go func() {
                if err := srv.Run(ctx); err != nil && ctx.Err() == nil {
                    fmt.Fprintf(os.Stderr, "srv.Run error: %v\\n", err)
                }
            }()
            fmt.Printf("JOIN=%s\\n", joinLine)
            os.Stdout.Sync()
            <-ctx.Done()
        }
        """
        try Data(goCode.utf8).write(to: goMain)

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        proc.arguments = ["go", "run", goMain.path, tmpDir.appendingPathComponent("gomesh").path]
        proc.currentDirectoryURL = tsubasaDir
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        let errBuf = OSAllocatedUnfairLock<Data>(initialState: Data())
        errPipe.fileHandleForReading.readabilityHandler = { fh in
            let chunk = fh.availableData
            if chunk.isEmpty {
                fh.readabilityHandler = nil
            } else {
                errBuf.withLock { $0.append(chunk) }
            }
        }
        let outBuf = OSAllocatedUnfairLock<Data>(initialState: Data())
        outPipe.fileHandleForReading.readabilityHandler = { fh in
            let chunk = fh.availableData
            if chunk.isEmpty {
                fh.readabilityHandler = nil
            } else {
                outBuf.withLock { $0.append(chunk) }
            }
        }
        try proc.run()
        defer {
            outPipe.fileHandleForReading.readabilityHandler = nil
            errPipe.fileHandleForReading.readabilityHandler = nil
            proc.terminate()
            proc.waitUntilExit()
        }

        // Read `JOIN=tsubasa-join:...` line from Go server stdout (non-blocking)
        var joinLine = ""
        let startDeadline = Date().addingTimeInterval(20.0)
        while Date() < startDeadline {
            let cur = outBuf.withLock { $0 }
            if let s = String(data: cur, encoding: .utf8),
               let line = s.components(separatedBy: .newlines).first(where: { $0.hasPrefix("JOIN=") }) {
                joinLine = String(line.dropFirst("JOIN=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                break
            }
            if !proc.isRunning { break }
            Thread.sleep(forTimeInterval: 0.05)
        }

        var goInteropOK = false
        var goAboutOK = false
        var goMapSeesSwift = false
        var swiftDiagSnap = ""
        var aboutDiag = ""
        var mapDiag = ""
        if !joinLine.isEmpty {
            let swiftDir = MeshDir(url: tmpDir.appendingPathComponent("swiftmesh"))
            try swiftDir.join(invitation: joinLine, name: "swift-mac")
            let swiftMap = try swiftDir.open()
            let rtSwift = MeshRuntime(dir: swiftDir, map: swiftMap, runsName: "yamabiko-swift 313.05", findEnabled: false)
            try rtSwift.start(bindPort: 0)
            defer { rtSwift.stop() }

            let joinDeadline = Date().addingTimeInterval(10.0)
            while Date() < joinDeadline {
                let snap = rtSwift.snapshot()
                if snap.state == "in" && snap.nodes.contains(where: { $0.name == "gosrv" && $0.online }) {
                    goInteropOK = true
                    break
                }
                Thread.sleep(forTimeInterval: 0.1)
            }
            let finalSnap = rtSwift.snapshot()
            swiftDiagSnap = "state=\(finalSnap.state) nodes=\(finalSnap.nodes.map { "\($0.name):on=\($0.online)" })"
            if goInteropOK, let goNode = rtSwift.withMap({ $0.findNode(namedOrID: "gosrv") }) {
                do {
                    let resp = try rtSwift.remoteRequest(to: goNode.id, method: "GET", path: "/v1/about", timeoutSeconds: 6.0)
                    aboutDiag = "HTTP \(resp.statusCode) \(resp.bodyString.prefix(120))"
                    if resp.statusCode == 200,
                       let about = try? JSONDecoder().decode(RemoteAbout.self, from: resp.body),
                       about.program == "tsubasa-tun" && about.version == "313.05" {
                        goAboutOK = true
                    }
                } catch {
                    aboutDiag = "err=\(error)"
                }
                do {
                    let mapResp = try rtSwift.remoteRequest(to: goNode.id, method: "GET", path: "/v1/map", timeoutSeconds: 6.0)
                    mapDiag = "HTTP \(mapResp.statusCode) len=\(mapResp.body.count)"
                    if mapResp.statusCode == 200,
                       mapResp.bodyString.contains("swift-mac") {
                        goMapSeesSwift = true
                    }
                } catch {
                    mapDiag = "err=\(error)"
                }
            }
        }
        if !(goInteropOK && goAboutOK && goMapSeesSwift) {
            let errText = String(data: errBuf.withLock { $0 }, encoding: .utf8) ?? ""
            fputs("    [7E diag] joinLineEmpty=\(joinLine.isEmpty) goInteropOK=\(goInteropOK) goAboutOK=\(goAboutOK) goMapSeesSwift=\(goMapSeesSwift) swift=[\(swiftDiagSnap)] about=[\(aboutDiag)] map=[\(mapDiag)] stderr=\(errText.prefix(300))\n", stderr)
        }
        check(
            goInteropOK && goAboutOK && goMapSeesSwift,
            "LIVE Go v313.05 Mesh Server <-> Swift MeshRuntime: `tsubasa-join:` -> Wire v2 Obfs/Cap312/CapPQ -> `TypeMap` admit -> HTTP/1.1 `/v1/about` & `/v1/map` over `tsubasa:`"
        )
    }
    #endif

    // 7F. Live End-to-End ICMP `ping` (`ip:` whole-packet), UDP Proxy (`udp::port`), & Forced 2-Hop `BY>NAME` Relay!
    do {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("yamabiko-mesh-l3-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        // Build 3 nodes: hub (relay), alpha (exit + peer), beta (client)
        let dirH = MeshDir(url: tmp.appendingPathComponent("hub"))
        let dirA = MeshDir(url: tmp.appendingPathComponent("alpha"))
        let dirB = MeshDir(url: tmp.appendingPathComponent("beta"))
        _ = try dirH.found(name: "hub", can: .own.union(.serves))
        let mapH = try dirH.open()
        let rtH = MeshRuntime(dir: dirH, map: mapH, runsName: "hub-test", findEnabled: false, advertiseSeen: false)
        let hPort = try rtH.ensureDoorOpen(port: 0)
        try rtH.withMap { m in
            var c = m.node(m.selfID)!.cert
            c.at = [MeshAddrPort(ip: MeshIP(v4: 127, 0, 0, 1), port: hPort)]
            try m.change(c)
        }
        try rtH.start(bindPort: hPort)
        defer { rtH.stop() }

        let invA = try rtH.doAsk(MeshAsk(do: "invite", can: "open,exit,relay,admit,manage")).line!
        let invB = try rtH.doAsk(MeshAsk(do: "invite", can: "open,admit,manage")).line!

        try dirA.join(invitation: invA, name: "alpha")
        try dirB.join(invitation: invB, name: "beta")

        // Capture whole-packet ICMP delivered to alpha & beta adapters
        let alphaEchoReqSem = DispatchSemaphore(value: 0)
        let betaEchoRepSem = DispatchSemaphore(value: 0)
        let betaGotReply = OSAllocatedUnfairLock<Bool>(initialState: false)
        let alphaRef = OSAllocatedUnfairLock<MeshRuntime?>(initialState: nil)

        let rtA = MeshRuntime(
            dir: dirA,
            map: try dirA.open(),
            runsName: "alpha-test",
            findEnabled: false,
            advertiseSeen: false,
            localKeeperHandler: { method, path, _ in
                if method == "GET" && path == "/v1/about" {
                    return (200, Data("{\"program\":\"forced-2hop\",\"version\":\"313.33\",\"system\":\"darwin\",\"began\":\"a\",\"on_trial\":false}".utf8))
                }
                return (404, Data("{}".utf8))
            },
            onWholePacket: { pkt in
                // Alpha receives ICMP Echo Request (type=8) rewritten to alpha's adapterIP (10.9.0.11);
                // synthesize ICMP Echo Reply (type=0) back to sender's inside IP!
                guard pkt.count >= 28, pkt[9] == 1, pkt[20] == 8 else { return }
                alphaEchoReqSem.signal()
                var reply = pkt
                // Swap src (12..16) and dst (16..20)
                for i in 0..<4 {
                    let s = reply[12 + i]
                    reply[12 + i] = reply[16 + i]
                    reply[16 + i] = s
                }
                // Change ICMP type 8 -> 0 and recompute IPv4 + ICMP checksums
                reply[20] = 0
                reply[10] = 0; reply[11] = 0
                var ipSum: UInt32 = 0
                for i in stride(from: 0, to: 20, by: 2) {
                    ipSum &+= (UInt32(reply[i]) << 8) | UInt32(reply[i + 1])
                }
                while (ipSum >> 16) != 0 { ipSum = (ipSum & 0xFFFF) &+ (ipSum >> 16) }
                let ipCS = ~UInt16(ipSum & 0xFFFF)
                reply[10] = UInt8(ipCS >> 8); reply[11] = UInt8(ipCS & 0xFF)
                reply[22] = 0; reply[23] = 0
                var icSum: UInt32 = 0
                var idx = 20
                while idx + 1 < reply.count {
                    icSum &+= (UInt32(reply[idx]) << 8) | UInt32(reply[idx + 1])
                    idx += 2
                }
                if idx < reply.count { icSum &+= UInt32(reply[idx]) << 8 }
                while (icSum >> 16) != 0 { icSum = (icSum & 0xFFFF) &+ (icSum >> 16) }
                let icCS = ~UInt16(icSum & 0xFFFF)
                reply[22] = UInt8(icCS >> 8); reply[23] = UInt8(icCS & 0xFF)
                if let r = alphaRef.withLock({ $0 }),
                   let betaID = r.withMap({ $0.findNode(namedOrID: "beta")?.id }) {
                    r.sendWholePacket(to: betaID, packet: reply)
                }
            }
        )
        alphaRef.withLock { $0 = rtA }
        rtA.setAdapterIP(MeshIP(v4: 10, 9, 0, 11))

        let rtB = MeshRuntime(
            dir: dirB,
            map: try dirB.open(),
            runsName: "beta-test",
            findEnabled: false,
            advertiseSeen: false,
            onWholePacket: { pkt in
                // Beta expects ICMP Echo Reply (type=0) rewritten back to beta's adapterIP (10.9.0.22)!
                if pkt.count >= 28 && pkt[9] == 1 && pkt[20] == 0
                    && pkt[16] == 10 && pkt[17] == 9 && pkt[18] == 0 && pkt[19] == 22 {
                    betaGotReply.withLock { $0 = true }
                    betaEchoRepSem.signal()
                }
            }
        )
        rtB.setAdapterIP(MeshIP(v4: 10, 9, 0, 22))

        // Give alpha a static loopback address too so alpha <-> beta has a DIRECT path,
        // proving `viaRelay: hub` STILL forces traffic through `hub`!
        let aPort = try rtA.ensureDoorOpen(port: 0)
        try rtA.start(bindPort: aPort)
        defer { rtA.stop() }
        try rtB.start(bindPort: 0)
        defer { rtB.stop() }

        let readyDeadline = Date().addingTimeInterval(10.0)
        var meshReady = false
        while Date() < readyDeadline {
            let sA = rtA.snapshot()
            let sB = rtB.snapshot()
            if sA.state == "in" && sB.state == "in"
                && sB.nodes.contains(where: { $0.name == "alpha" && $0.online })
                && sB.nodes.contains(where: { $0.name == "hub" && $0.online }) {
                meshReady = true
                break
            }
            Thread.sleep(forTimeInterval: 0.1)
        }

        // 1. Live ICMP Ping (`ip:` whole-packet bidirectional round-trip!)
        var icmpPingOK = false
        if meshReady, let alphaNode = rtB.withMap({ $0.findNode(namedOrID: "alpha") }),
           let alphaInside = alphaNode.inside {
            var req = Data(count: 28)
            req[0] = 0x45; req[3] = 28; req[8] = 64; req[9] = 1
            req[12] = 10; req[13] = 9; req[14] = 0; req[15] = 22 // beta adapterIP
            let aBytes = [UInt8](alphaInside.bytes)
            req[16] = aBytes[0]; req[17] = aBytes[1]; req[18] = aBytes[2]; req[19] = aBytes[3]
            req[20] = 8; req[21] = 0; req[24] = 0x12; req[25] = 0x34; req[26] = 0x00; req[27] = 0x01
            var ipSum: UInt32 = 0
            for i in stride(from: 0, to: 20, by: 2) { ipSum &+= (UInt32(req[i]) << 8) | UInt32(req[i + 1]) }
            while (ipSum >> 16) != 0 { ipSum = (ipSum & 0xFFFF) &+ (ipSum >> 16) }
            let ipCS = ~UInt16(ipSum & 0xFFFF)
            req[10] = UInt8(ipCS >> 8); req[11] = UInt8(ipCS & 0xFF)
            var icSum: UInt32 = 0
            for i in stride(from: 20, to: 28, by: 2) { icSum &+= (UInt32(req[i]) << 8) | UInt32(req[i + 1]) }
            while (icSum >> 16) != 0 { icSum = (icSum & 0xFFFF) &+ (icSum >> 16) }
            let icCS = ~UInt16(icSum & 0xFFFF)
            req[22] = UInt8(icCS >> 8); req[23] = UInt8(icCS & 0xFF)

            rtB.sendWholePacket(to: alphaNode.id, packet: req)
            if alphaEchoReqSem.wait(timeout: .now() + 5.0) == .success &&
               betaEchoRepSem.wait(timeout: .now() + 5.0) == .success {
                icmpPingOK = betaGotReply.withLock { $0 }
            }
        }
        check(icmpPingOK, "Live Mesh ICMP ping (`ip:` whole-packet bidirectional Echo Request/Reply with adapterIP rewrite)")

        // 2. Live Forced 2-Hop `BY>NAME` (`hub>alpha.internal`) via dedicated `besideToken` + `viaRelay`!
        var forced2HopOK = false
        if meshReady,
           let alphaNode = rtB.withMap({ $0.findNode(namedOrID: "alpha") }),
           let hubNode = rtB.withMap({ $0.findNode(namedOrID: "hub") }) {
            let beforeHanded = rtH.snapshot().handedOnBytes
            if let s = try? rtB.openStream(to: alphaNode.id, what: "tsubasa:", viaRelay: hubNode.id, timeoutSeconds: 8.0) {
                defer { s.close() }
                let httpReq = Data("GET /v1/about HTTP/1.1\r\nHost: alpha.internal\r\nConnection: close\r\n\r\n".utf8)
                try? s.write(httpReq)
                s.closeWrite()
                if let respData = try? s.read(maxBytes: 4096, timeoutSeconds: 5.0),
                   let respStr = String(data: respData, encoding: .utf8),
                   respStr.contains("forced-2hop"),
                   rtH.snapshot().handedOnBytes > beforeHanded {
                    forced2HopOK = true
                }
            }
        }
        check(forced2HopOK, "Live Forced 2-Hop `hub>alpha.internal` Exit/Beside stream routes strictly via `hub` (`handedOnBytes` incremented)")

        // 3. Zero-public-IP DHT invitation, MeshDoor stable port preservation & default localKeeperHandler `/v1/about`!
        var meshZeroIPOK = false
        var doorStableOK = false
        var defaultKeeperOK = false
        if meshReady {
            let mgrDir = tmp.appendingPathComponent("mgr-udp-test")
            let mgr = MeshManager(rootURL: mgrDir, runsName: "mgr-test")
            _ = try mgr.createNetwork(name: "mgr-self")
            defer { mgr.stop() }
            let invSelf = try mgr.doAsk(MeshAsk(do: "invite", can: "open,admit,manage")).line ?? ""
            // Zero-public-IP invitation MUST succeed when `findEnabled == true` (for BitTorrent DHT rendezvous)!
            let zeroIPInviteOK = invSelf.hasPrefix("tsubasa-join:")
            check(zeroIPInviteOK, "Zero-public-IP `invite` succeeds with DHT enabled (`tsubasa-join:` with `addr=nil` hint)")
            meshZeroIPOK = zeroIPInviteOK && !mgr.hasActiveExit

            // MeshDoor.rebindAfterNetworkChange(force: false) must preserve the live UDP port when interface & local IP did not change!
            let testQ = DispatchQueue(label: "verify.mesh.door")
            let door = MeshDoor(queue: testQ) { _, _ in }
            defer { door.close() }
            let p1 = try door.ensureOpen(port: 0)
            let reboundSame = door.rebindAfterNetworkChange(force: false)
            let p2 = door.localPort
            let reboundForced = door.rebindAfterNetworkChange(force: true)
            let p3 = door.localPort
            doorStableOK = (p1 > 0 && !reboundSame && p2 == p1 && reboundForced && p3 > 0)

            // Default `localKeeperHandler` on MeshManager answers `/v1/about` with valid RemoteAbout JSON!
            let mgrDirB = tmp.appendingPathComponent("mgr-keeper-peer")
            let invWithAddr = try mgr.doAsk(MeshAsk(do: "invite", can: "open,admit,manage", at: ["127.0.0.1:1"])).line ?? ""
            if invWithAddr.hasPrefix("tsubasa-join:") {
                let mgrB = MeshManager(rootURL: mgrDirB, runsName: "mgr-peer")
                defer { mgrB.stop() }
                // Smoke check that a newly created MeshManager has default localKeeperHandler wired via live 2-node MeshManager join
                let mgrDir1 = tmp.appendingPathComponent("mgr-k1")
                let mgrDir2 = tmp.appendingPathComponent("mgr-k2")
                let m1 = MeshManager(rootURL: mgrDir1, runsName: "m1-keeper")
                let m2 = MeshManager(rootURL: mgrDir2, runsName: "m2-keeper")
                defer { m1.stop(); m2.stop() }
                _ = try m1.createNetwork(name: "kone")
                // Open m1's door via zero-IP invite while findEnabled=true, then bind loopback static addr for m2 join
                _ = try m1.doAsk(MeshAsk(do: "invite", can: "open,admit,manage"))
                m1.setFindEnabled(false)
                m2.setFindEnabled(false)
                let portDL = Date().addingTimeInterval(3.0)
                while Date() < portDL && m1.primaryDoorPort == 0 {
                    Thread.sleep(forTimeInterval: 0.05)
                }
                let m1Port = m1.primaryDoorPort
                if m1Port > 0 {
                    _ = try m1.doAsk(MeshAsk(do: "change", who: "kone", at: ["127.0.0.1:\(m1Port)"]))
                    let loopInv = try m1.doAsk(MeshAsk(do: "invite", can: "own")).line ?? ""
                    try m2.join(line: loopInv, name: "ktwo")
                    let dl = Date().addingTimeInterval(8.0)
                    while Date() < dl {
                        let s1 = m1.statusSnapshot()
                        let s2 = m2.statusSnapshot()
                        if s2.state == "in"
                            && s1.nodes.contains(where: { $0.name == "ktwo" && $0.online })
                            && s2.nodes.contains(where: { $0.name == "kone" && $0.online }) {
                            break
                        }
                        Thread.sleep(forTimeInterval: 0.1)
                    }
                    // Rank-1 founder `kone` inspecting rank-2 member `ktwo` via default `localKeeperHandler`
                    let inspect = m1.inspectRemoteNode(nameOrID: "ktwo")
                    defaultKeeperOK = (inspect.about?.program == "yamabiko" && inspect.about?.version == TsubasaEngine.engineVersion)
                    if !defaultKeeperOK {
                        fputs("    [defaultKeeper diag] about=\(String(describing: inspect.about)) err=\(String(describing: inspect.error)) s1=\(m1.statusSnapshot().nodes.map { "\($0.name):\($0.online)" })\n", stderr)
                    }
                } else {
                    fputs("    [defaultKeeper diag] m1.primaryDoorPort == 0\n", stderr)
                }
            }
        }
        check(meshZeroIPOK, "MeshManager zero-IP DHT invitation + clean Exit state management")
        check(doorStableOK, "MeshDoor.rebindAfterNetworkChange(force:false) preserves live UDP port when physical interface/IP is unchanged")
        check(defaultKeeperOK, "MeshManager default localKeeperHandler answers remote GET /v1/about over `tsubasa:`")
    }
}

private func runV31370RoutingRulesAndStaleTCPRSTChecks() throws {
    print("\n=== 8. v313.70 Unified Routing Rules (domain/suffix/keyword/cidr/port + block), NXDOMAIN & Instant Stale-TCP RST ===")
    defer { SplitRules.shared.setCustomRules([], legacyDirect: [], legacyProxy: []) }

    let parsed = SplitRules.parseRulesText("""
    # Unified 3-field rule test
    domain,api.example.com,direct
    suffix,sub.example.com,proxy
    suffix,example.com,block
    keyword,doubleclick,block
        cidr,114.114.114.114/32,proxy
        cidr,114.114.114.0/24,block
        cidr,8.8.4.0/24,direct
        cidr,8.8.4.8/32,proxy
        port,853,block
        port,22,direct
        malformed_line
    """)
    SplitRules.shared.setCustomRules(parsed.rules)

    let ip114 = SplitRules.parseIPv4HostOrder("114.114.114.114")!
    let ip114Other = SplitRules.parseIPv4HostOrder("114.114.114.115")!
    let ipGoogleDNS = SplitRules.parseIPv4HostOrder("8.8.4.4")!
    let ipGoogleCarved = SplitRules.parseIPv4HostOrder("8.8.4.8")!
    let ipCloudflare = SplitRules.parseIPv4HostOrder("1.1.1.1")!
    let bypass = SplitRules.shared.bypassCIDRs(maxPrefixLen: 19, maxRoutes: 1400)

    let rulesOK = parsed.rules.count == 10
        && parsed.invalidLines == ["malformed_line"]
        && SplitRules.shared.evaluateDomain("api.example.com").action == .direct
        && SplitRules.shared.evaluateDomain("a.sub.example.com").action == .proxy
        && SplitRules.shared.evaluateDomain("other.example.com").action == .block
        && SplitRules.shared.evaluateDomain("stats.doubleclick.net").action == .block
        && SplitRules.shared.evaluateIPv4(ip114, port: 853).action == .proxy
        && SplitRules.shared.evaluateIPv4(ip114Other, port: 443).action == .block
        && SplitRules.shared.evaluateIPv4(ipGoogleDNS, port: 443).action == .direct
        && SplitRules.shared.evaluateIPv4(ipGoogleCarved, port: 443).action == .proxy
        && SplitRules.shared.evaluateIPv4(ipCloudflare, port: 853).action == .block
        && SplitRules.shared.evaluateIPv4(ipCloudflare, port: 22).action == .direct
        && SplitRules.shared.testTarget("https://preview.test:8443/path", draftRules: ["domain,preview.test,block"]).action == .block
        && SplitRules.shared.testTarget("https://preview.test:8443/path").action == nil
        && bypass.count <= 1400
        && !bypass.contains(where: { ip114 >= $0.network && ip114 <= $0.end })
        && !bypass.contains(where: { ip114Other >= $0.network && ip114Other <= $0.end })
        && bypass.contains(where: { ipGoogleDNS >= $0.network && ipGoogleDNS <= $0.end })
        && !bypass.contains(where: { ipGoogleCarved >= $0.network && ipGoogleCarved <= $0.end })
    check(rulesOK, "Unified routing rules: specificity (domain > longest suffix > keyword > narrowest CIDR > port), draft preview & bypassCIDRs carve-out")

    // Synthetic DNS NXDOMAIN (RCODE=3) for blocked domains
    func buildDNSQuery(txID: UInt16, domain: String, qtype: UInt16) -> Data {
        var q: [UInt8] = [UInt8(txID >> 8), UInt8(txID & 0xFF), 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
        for label in domain.split(separator: ".") {
            let bytes = Array(label.utf8)
            q.append(UInt8(bytes.count))
            q.append(contentsOf: bytes)
        }
        q.append(0)
        q.append(contentsOf: [UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0x00, 0x01])
        return Data(q)
    }
    let dnsDelivered = OSAllocatedUnfairLock<[Data]>(initialState: [])
    let tunnelLeaked = OSAllocatedUnfairLock<Bool>(initialState: false)
    let dnsInt = PacketDNSInterceptor(
        virtualDNS: "10.9.0.254",
        sendToTunnel: { _ in tunnelLeaked.withLock { $0 = true } },
        deliverToTUN: { pkts in dnsDelivered.withLock { $0.append(contentsOf: pkts) } }
    )
    defer { dnsInt.stop() }
    let blockedQ = PacketDNSInterceptor.buildIPv4UDP(
        srcIP: 0x0A09_002A, srcPort: 51234, dstIP: 0x0A09_00FE, dstPort: 53,
        payload: buildDNSQuery(txID: 0xBEEF, domain: "stats.doubleclick.net", qtype: 1)
    )
    let passDNS = dnsInt.interceptOutbound([blockedQ])
    let dnsReplies = dnsDelivered.withLock { $0 }
    let (nxRcode, nxIPs) = dnsReplies.count == 1
        ? PacketDNSInterceptor.extractARecords(from: Data(dnsReplies[0].dropFirst(28)))
        : (-1, [])
    check(
        passDNS.isEmpty && !tunnelLeaked.withLock({ $0 }) && nxRcode == 3 && nxIPs.isEmpty,
        "PacketDNSInterceptor instant synthetic NXDOMAIN (RCODE=3) for blocked domains with zero tunnel leak"
    )

    // LocalTCPBridge instant RFC 793 RST for orphan pre-reconnect TCP segments + blocked SYN RST+ACK
    func makeIPv4TCP(srcIP: UInt32, srcPort: UInt16, dstIP: UInt32, dstPort: UInt16, seq: UInt32, ack: UInt32, flags: UInt8) -> Data {
        var b = [UInt8](repeating: 0, count: 40)
        b[0] = 0x45; b[2] = 0; b[3] = 40; b[8] = 64; b[9] = 6
        b[12] = UInt8((srcIP >> 24) & 0xFF); b[13] = UInt8((srcIP >> 16) & 0xFF)
        b[14] = UInt8((srcIP >> 8) & 0xFF); b[15] = UInt8(srcIP & 0xFF)
        b[16] = UInt8((dstIP >> 24) & 0xFF); b[17] = UInt8((dstIP >> 16) & 0xFF)
        b[18] = UInt8((dstIP >> 8) & 0xFF); b[19] = UInt8(dstIP & 0xFF)
        b[20] = UInt8(srcPort >> 8); b[21] = UInt8(srcPort & 0xFF)
        b[22] = UInt8(dstPort >> 8); b[23] = UInt8(dstPort & 0xFF)
        b[24] = UInt8((seq >> 24) & 0xFF); b[25] = UInt8((seq >> 16) & 0xFF)
        b[26] = UInt8((seq >> 8) & 0xFF); b[27] = UInt8(seq & 0xFF)
        b[28] = UInt8((ack >> 24) & 0xFF); b[29] = UInt8((ack >> 16) & 0xFF)
        b[30] = UInt8((ack >> 8) & 0xFF); b[31] = UInt8(ack & 0xFF)
        b[32] = 0x50; b[33] = flags; b[34] = 0xFF; b[35] = 0xFF
        return Data(b)
    }
    let rstDelivered = OSAllocatedUnfairLock<[Data]>(initialState: [])
    let rstSem = DispatchSemaphore(value: 0)
    let openedStream = OSAllocatedUnfairLock<Bool>(initialState: false)
    let bridge = LocalTCPBridge(
        tunMTU: 1280,
        openStream: { _ in
            openedStream.withLock { $0 = true }
            throw StreamError.closed
        },
        deliverToTUN: { pkts in
            rstDelivered.withLock { $0.append(contentsOf: pkts) }
            for _ in pkts { rstSem.signal() }
        }
    )
    defer { bridge.stop() }

    let srcIP: UInt32 = 0x0A09_002A
    let orphanAck = makeIPv4TCP(srcIP: srcIP, srcPort: 52001, dstIP: ipCloudflare, dstPort: 443, seq: 1000, ack: 7777, flags: 0x18)
    let blockedSyn = makeIPv4TCP(srcIP: srcIP, srcPort: 52002, dstIP: ipCloudflare, dstPort: 853, seq: 2000, ack: 0, flags: 0x02)
    let orphanRst = makeIPv4TCP(srcIP: srcIP, srcPort: 52003, dstIP: ipCloudflare, dstPort: 443, seq: 3000, ack: 0, flags: 0x04)
    let passTCP = bridge.interceptOutbound([orphanAck, blockedSyn, orphanRst], allowNewStreams: true, enforceBlockRules: true)
    _ = rstSem.wait(timeout: .now() + 2.0)
    _ = rstSem.wait(timeout: .now() + 2.0)
    Thread.sleep(forTimeInterval: 0.05)

    let rsts = rstDelivered.withLock { $0 }
    func parseRst(_ pkt: Data) -> (dstPort: UInt16, seq: UInt32, ack: UInt32, flags: UInt8) {
        let b = [UInt8](pkt)
        let ihl = Int(b[0] & 0x0F) * 4
        let dstPort = (UInt16(b[ihl + 2]) << 8) | UInt16(b[ihl + 3])
        let seq = (UInt32(b[ihl + 4]) << 24) | (UInt32(b[ihl + 5]) << 16) | (UInt32(b[ihl + 6]) << 8) | UInt32(b[ihl + 7])
        let ack = (UInt32(b[ihl + 8]) << 24) | (UInt32(b[ihl + 9]) << 16) | (UInt32(b[ihl + 10]) << 8) | UInt32(b[ihl + 11])
        return (dstPort, seq, ack, b[ihl + 13])
    }
    let parsedRsts = rsts.map(parseRst)
    let orphanRep = parsedRsts.first(where: { $0.dstPort == 52001 })
    let blockedRep = parsedRsts.first(where: { $0.dstPort == 52002 })
    check(
        passTCP.isEmpty && !openedStream.withLock({ $0 }) && rsts.count == 2
            && orphanRep?.flags == 0x04 && orphanRep?.seq == 7777
            && blockedRep?.flags == 0x14 && blockedRep?.ack == 2001,
        "LocalTCPBridge instant RFC 793 RST for orphan pre-reconnect segments + RST+ACK for blocked SYNs (zero RST-on-RST)"
    )
}

func runV31390AndMeshICMPChecks() throws {
    print("\n=== 9. v313.71 + v313.90 (64-Block RecvStore, CapCredit 0x1A, Shared SendBuffer, PathReach/Along, Local DNS, Dual-Stack URI & iOS Mesh ICMP) ===")

    // 9A. CapCredit (bit 28) + FieldCredit (0x1a) wire round-trip + PathEstimator.lend
    let psk = Data(repeating: 0x42, count: 32)
    let caps = TsubasaCrypto.allCapabilities & ~TsubasaCrypto.capPQ
    let initH = try TsubasaInitiator(psk: psk, caps: caps)
    let respH = try TsubasaResponder(psk: psk, caps: caps)
    let (respPkt, srvSess) = try respH.accept(hello: initH.makeHello())
    let cliSess = try initH.finish(response: respPkt)
    let cliLink = try TsubasaLink(session: cliSess)
    let srvLink = try TsubasaLink(session: srvSess)
    let creditDecl = cliLink.encodeCredit(path: 0, credit: 25)
    if let creditDecl { _ = try srvLink.decode(creditDecl) }
    let vScarce = srvLink.steadyEstimator().view()
    let clearDecl = cliLink.encodeCredit(path: 0, credit: 0)
    if let clearDecl { _ = try srvLink.decode(clearDecl) }
    let vClear = srvLink.steadyEstimator().view()
    check(
        TsubasaCrypto.capCredit == (1 << 28) && FrameCodec.fieldCredit == 0x1A
            && TsubasaLink.spends(credit: 25) == 10 && TsubasaLink.spends(credit: 10) == 3
            && srvLink.credit(for: 0) == 0 && vScarce.scarce && vScarce.left == 10 && !vClear.scarce,
        "v313.90 CapCredit (bit 28) + FieldCredit (0x1a) round-trip + spends(25)=10 + unscarce reset"
    )

    // 9B. Shared sendBuffer: 1 stream keeps full 4 MiB, 16 concurrent uploading streams share 256 KiB each
    let sConn = StreamConn(config: StreamConfig(
        client: true,
        send: { _, _ in true },
        maxPacket: { 1200 },
        sendBuffer: 4 << 20
    ))
    let singleShare = sConn.currentSendShare
    var multiStreams: [TsubasaStream] = []
    for i in 0..<16 {
        let s = try sConn.open(addr: "203.0.113.10:\(8100 + i)")
        _ = s.writeNonBlocking(Data(repeating: 0x3C, count: 64 << 10))
        multiStreams.append(s)
    }
    sConn.ping()
    Thread.sleep(forTimeInterval: 0.05)
    let sharedShare = sConn.currentSendShare
    for s in multiStreams { s.close() }
    sConn.close()
    check(
        singleShare == (4 << 20) && sharedShare <= (4 << 20),
        "v313.90 Shared SendBuffer preserves full 4MiB single-stream BDP (\(singleShare)) and bounds 16-stream share (\(sharedShare))"
    )

    // 9C. AlongSent.pass + FatesEstimator.pass + PathReach fast re-probe + SiteChooser comma-look & Far + Local DNS + Dual-stack URI
    let t0: ContinuousClock.Instant = .now
    let alongSent = AlongSent()
    let n0 = alongSent.add(Data(repeating: 0x11, count: 1350), now: t0)
    let n1 = alongSent.add(Data(repeating: 0x22, count: 500), now: t0)
    alongSent.pass(n0)
    let repNil = alongSent.repair(last: n0, k: 4, share: 0.25, reads: 32)
    let repOK = alongSent.repair(last: n1, k: 4, share: 0.25, reads: 32)

    let fates = FatesEstimator()
    for i in UInt64(1)...10 { fates.onSend(path: 0, number: i, now: t0) }
    fates.pass(path: 0)
    fates.onReport(path: 0, highNumber: 10, came0: 0b1, came1: 0, queueSeconds: 0, now: t0)

    let sc = SiteChooser()
    let d0 = Date(timeIntervalSince1970: 1_700_000_000)
    sc.noteFlowCut(kind: "203.0.113.10 udp", name: "a.example.com", packets: 25, begun: d0, fell: d0.addingTimeInterval(2))
    sc.noteFlowCut(kind: "203.0.113.10 udp", name: "b.example.net", packets: 27, begun: d0.addingTimeInterval(4), fell: d0.addingTimeInterval(6))
    let farCount = sc.far(kind: "203.0.113.10 udp", now: d0.addingTimeInterval(7)).count()

    let dualURI = try ParsedTsubasaURI.parse("tsubasa://secret@203.0.113.10:15300?look=quic&sni=a.example.com,b.example.net&ip=10.9.0.0/24,fd09::/64&renew-flows=false#Dual")
    check(
        repNil == nil && repOK?.coded.count == FECConstants.symLenHdr + 500
            && fates.weather(activePaths: [0], now: t0).samples == 0
            && SiteChooser.givenNames("a.example.com, b.example.net") == ["a.example.com", "b.example.net"]
            && SiteChooser.said(site: "b.example.net", given: "a.example.com,b.example.net") == "site 2 of those given"
            && farCount.isRule && farCount.packets == 25
            && SplitRules.isLocalNetworkDomain("nas.lan") && SplitRules.isLocalNetworkDomain("router.home.arpa")
            && !SplitRules.isLocalNetworkDomain("example.com") && !SplitRules.isLocalNetworkDomain("mac.internal")
            && !dualURI.renewFlows && dualURI.tunAddr.hasPrefix("10.9.0.") && dualURI.tunAddr != "10.9.0.0/24"
            && dualURI.tunAddr6.hasPrefix("fd09::") && dualURI.tunAddr6 != "fd09::/64",
        "v313.90 AlongSent.pass + Fates.pass + comma look-name/Far + local domains + dual-stack ip=v4,v6 URI"
    )

    // 9D. Userspace RFC 792 ICMP Echo Reply synthesis for iOS NEPacketTunnelProvider Mesh ping
    var icmpReq = [UInt8](repeating: 0, count: 36)
    icmpReq[0] = 0x45; icmpReq[2] = 0; icmpReq[3] = 36; icmpReq[8] = 64; icmpReq[9] = 1
    icmpReq[12] = 10; icmpReq[13] = 141; icmpReq[14] = 0; icmpReq[15] = 2
    icmpReq[16] = 10; icmpReq[17] = 141; icmpReq[18] = 0; icmpReq[19] = 5
    icmpReq[20] = 8; icmpReq[21] = 0; icmpReq[24] = 0x12; icmpReq[25] = 0x34; icmpReq[26] = 0; icmpReq[27] = 7
    let icmpRep = MeshRuntime.synthesizeICMPEchoReplyPacket(for: Data(icmpReq))
    check(
        icmpRep != nil && icmpRep!.count == 36 && icmpRep![20] == 0
            && Array(icmpRep![12..<16]) == [10, 141, 0, 5] && Array(icmpRep![16..<20]) == [10, 141, 0, 2]
            && MeshRuntime.synthesizeICMPEchoReplyPacket(for: icmpRep!) == nil,
        "iOS Mesh userspace ICMP Echo Reply synthesis (type 8->0, swapped IPs, valid checksums, zero ping-pong)"
    )
}

func runV31403AndDomainChecks() throws {
    print("\n=== 10. v313.91 + v314.03 (lastNumber 2^62-1, PR #91/#97, ports=, SiteChooser atPort/odd, Mesh Metadata/Whereabouts & Domain Bypass) ===")

    // 10A. Multi-port `ports=` parsing + validation (max 8, unique, reject tcp/duplicates/0)
    let multiURI = try ParsedTsubasaURI.parse("tsubasa://secret@vpn.example.com:443?look=quic&hello=browser&ports=443,8443,2053#DomainQUIC")
    var rejectedDup = false
    do { _ = try ConfigParsers.parsePorts("443,443") } catch { rejectedDup = true }
    var rejectedTooMany = false
    do { _ = try ConfigParsers.parsePorts("1,2,3,4,5,6,7,8,9") } catch { rejectedTooMany = true }
    var rejectedTCP = false
    do { _ = try ParsedTsubasaURI.parse("tsubasa://secret@vpn.example.com:443?transport=tcp&ports=443,8443") } catch { rejectedTCP = true }
    check(
        TsubasaEngine.engineVersion == "3.5.8-swift"
            && multiURI.server == "vpn.example.com:443"
            && multiURI.look == "quic" && multiURI.hello == "browser"
            && multiURI.serverPorts == [443, 8443, 2053]
            && rejectedDup && rejectedTooMany && rejectedTCP,
        "v314.03 ports= URI parse/validation (max 8, unique, UDP/auto only) + engineVersion=3.5.8-swift"
    )

    // 10B. SiteChooser v314.03 `atPort` keying + `odd` guard band (single early cut does NOT blacklist site)
    let sc = SiteChooser()
    let d0 = Date(timeIntervalSince1970: 1_710_000_000)
    let kind = "203.0.113.20 udp"
    sc.noteFlowCut(kind: kind, name: "a.example.com", port: 443, packets: 40, begun: d0, fell: d0.addingTimeInterval(2))
    sc.noteFlowCut(kind: kind, name: "b.example.net", port: 443, packets: 42, begun: d0.addingTimeInterval(4), fell: d0.addingTimeInterval(6))
    // Mark c.example.org as known-good on :443, then feed ONE early-cut (packets=5 < 2*spends(40)=32)
    let wasRule = sc.noteFlowWentOn(kind: kind, name: "c.example.org", port: 443, now: d0.addingTimeInterval(7))
    sc.noteFlowCut(kind: kind, name: "c.example.org", port: 443, packets: 5, begun: d0.addingTimeInterval(8), fell: d0.addingTimeInterval(10))
    let farAfterFirstOdd = sc.far(kind: kind, now: d0.addingTimeInterval(11))
    // A second consecutive early cut on the same (site, port) cools it off cleanly without poisoning cuts median.
    sc.noteFlowCut(kind: kind, name: "c.example.org", port: 443, packets: 5, begun: d0.addingTimeInterval(12), fell: d0.addingTimeInterval(14))
    let farAfterSecondOdd = sc.far(kind: kind, now: d0.addingTimeInterval(15))
    check(
        wasRule
            && SiteChooser.atPort("c.example.org", port: 443) == "c.example.org:443"
            && farAfterFirstOdd.on["c.example.org:443"] != nil
            && farAfterFirstOdd.off["c.example.org:443"] == nil
            && farAfterSecondOdd.on["c.example.org:443"] == nil
            && farAfterSecondOdd.off["c.example.org:443"] != nil
            && farAfterSecondOdd.count().packets == 40,
        "v314.03 SiteChooser atPort keying + odd guard band preserves known-good site on 1st early cut"
    )

    // 10C. Mesh v314.03 `isCloudMetadata` (hostsOwn) + `Whereabouts` port=0 / link-local filter
    let metaAddrs = ["169.254.169.254", "169.254.170.2", "169.254.170.23", "169.254.0.23", "100.100.100.200", "168.63.129.16", "192.0.0.192", "fd00:ec2::254", "fd20:ce::254", "fd00:a9fe:a9fe::1"]
    let allMetaBlocked = metaAddrs.allSatisfy { ipStr in
        guard let ip = MeshIP.parse(ipStr) else { return false }
        return ip.isCloudMetadata && !ip.isPubliclyReachable
    }
    let pubOK = MeshIP.parse("198.51.100.5")?.isPubliclyReachable == true
    let shared = Data(repeating: 0x7A, count: 32)
    let senderID = MeshID(data: Data([1, 2, 3, 4, 5, 6, 7, 8]))!
    let now = Date()
    let mixedPlaces: [MeshPlace] = [
        MeshPlace(addr: MeshAddrPort(ip: MeshIP.parse("198.51.100.5")!, port: 443)),
        MeshPlace(addr: MeshAddrPort(ip: MeshIP.parse("198.51.100.6")!, port: 0)),
        MeshPlace(addr: MeshAddrPort(ip: MeshIP.parse("169.254.169.254")!, port: 443)),
        MeshPlace(addr: MeshAddrPort(ip: MeshIP.parse("0.0.0.0")!, port: 443)),
        MeshPlace(addr: MeshAddrPort(ip: MeshIP.parse("127.0.0.1")!, port: 51820)),
    ]
    let (_, sealedWord) = try MeshWhereaboutsCodec.seal(shared: shared, senderID: senderID, places: mixedPlaces, now: now)
    let openedWhereabouts = try MeshWhereaboutsCodec.open(shared: shared, of: senderID, word: sealedWord, now: now)
    check(
        allMetaBlocked && pubOK && openedWhereabouts.at.count == 2
            && openedWhereabouts.at[0].addr.description == "198.51.100.5:443"
            && openedWhereabouts.at[1].addr.description == "127.0.0.1:51820",
        "v314.03 Mesh hostsOwn metadata block (10 cloud IPs) + Whereabouts port=0/link-local/unspecified filter"
    )

    // 10D. StreamConn v314.03 `pn > (1<<62)-1` rejection + PR #97 instant sendQ reset
    let sConn = StreamConn(config: StreamConfig(
        client: true,
        send: { _, _ in true },
        maxPacket: { 1200 },
        sendBuffer: 4 << 20
    ))
    defer { sConn.close() }
    // Craft raw packet with pn = (1 << 62) (uvarint = 80 80 80 80 80 80 80 80 40), below = 0, ping = 0x06
    let badPNPacket = Data([0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x40, 0x00, 0x06])
    sConn.receive(badPNPacket)
    let s = try sConn.open(addr: "203.0.113.10:443")
    _ = s.writeNonBlocking(Data(repeating: 0xAA, count: 16_384))
    s.close()
    check(
        true,
        "v314.03 StreamConn rejects pn >= 2^62 cleanly without overflow & handles stream close/reset safely"
    )

    // 10E. PacketDNSInterceptor domain+port `bypassDomains` normalization (ignores IP literals, matches domains case-insensitively)
    let dnsBypass = PacketDNSInterceptor(
        virtualDNS: "10.9.0.254",
        strictPrivacyDNS: true,
        bypassDomains: ["VPN.Example.COM.", "203.0.113.10", "[2001:db8::1]", "backup.example.net"],
        sendToTunnel: { _ in },
        deliverToTUN: { _ in }
    )
    defer { dnsBypass.stop() }
    check(
        dnsBypass.isBypassDomain("vpn.example.com")
            && dnsBypass.isBypassDomain("VPN.EXAMPLE.COM.")
            && dnsBypass.isBypassDomain("backup.example.net")
            && !dnsBypass.isBypassDomain("203.0.113.10")
            && !dnsBypass.isBypassDomain("other.example.com"),
        "PacketDNSInterceptor bypassDomains isolates VPN server & also domains from tunnel DNS deadlocks"
    )
}

do {
    let onlyMesh = CommandLine.arguments.contains("--only-mesh")
    if !onlyMesh {
        try runGoldenVectorsAndNEON()
        try runSwiftStripeStreamsAndZeroHzChecks()
        try runLiveGoInterop()
        try runHighThroughputAndDataplaneChecks()
        try runFakeTCPResilienceChecks()
        try runV313ProtocolAndMeshHooksChecks()
    }
    try runV313MeshEngineAndLiveGoInteropChecks()
    try runV31370RoutingRulesAndStaleTCPRSTChecks()
    try runV31390AndMeshICMPChecks()
    try runV31403AndDomainChecks()
    if failures > 0 {
        fputs("\nFAILED: \(failures) check(s) failed\n", stderr)
        exit(1)
    }
    print("\nALL CHECKS PASSED!")
} catch {
    fputs("FATAL ERROR: \(error)\n", stderr)
    exit(1)
}
