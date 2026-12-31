import Darwin
import Foundation
import Network
import os
import Security
import TsubasaCore

struct DaemonConnectRequest: Codable {
    var tunnel: TunnelConfig
    var mode: String          // "proxy" | "tun"
    var socksPort: UInt16
    var httpPort: UInt16
}

struct DaemonModeRequest: Codable {
    var mode: String          // "proxy" | "tun"
}

struct DaemonPolicyRequest: Codable {
    var policy: String        // "rule" | "global"
}

struct DaemonRulesRequest: Codable {
    var version: String
    var packedBase64: String
}

struct DaemonCustomRulesRequest: Codable {
    var customRules: [String]
    var customDirectDomains: [String]
    var customProxyDomains: [String]
}

struct DaemonHTTP3Request: Codable {
    var allowHTTP3: Bool
}

struct DaemonNodesCheckRequest: Codable {
    var nodes: [NodeProbeTarget]
}

struct DaemonNodesCheckResponse: Codable {
    var ok: Bool
    var results: [NodeProbeResult]
}

struct DaemonMeshNewRequest: Codable {
    var name: String
}

struct DaemonMeshNewResponse: Codable {
    var ok: Bool
    var key: String
    var status: MeshStatusSnapshot
}

struct DaemonMeshJoinRequest: Codable {
    var line: String
    var name: String
}

struct DaemonMeshLeaveRequest: Codable {
    var sharedID: String?
}

struct DaemonMeshExitRequest: Codable {
    var exit: String
}

struct DaemonMeshFindRequest: Codable {
    var enabled: Bool
}

struct DaemonMeshAskResponse: Codable {
    var ok: Bool
    var answer: MeshAnswer
    var status: MeshStatusSnapshot
}

struct DaemonMeshRemoteRequest: Codable {
    var node: String
    var action: String
    var settings: [String: String?]?
}

struct DaemonMeshRemoteResponse: Codable {
    var ok: Bool
    var inspect: RemoteNodeInspectSnapshot?
    var trial: RemoteTrialResult?
    var error: String?
}

struct DaemonStatusResponse: Codable {
    var ok: Bool
    var running: Bool
    var mode: String
    var routingPolicy: String
    var utunName: String
    var socksPort: UInt16
    var httpPort: UInt16
    var version: String
    var telemetry: TelemetrySnapshot
}

/// Coordinates `TsubasaEngine` + `UTUNDevice` + `LocalProxyServer` inside `YamabikoDaemon`.
final class DaemonController: @unchecked Sendable {
    private let engine = TsubasaEngine(fakeTCPDialer: FakeTCPTransport.makeDialerIfRoot())
    private let proxy = LocalProxyServer()
    private let utunQueue = DispatchQueue(label: "com.yamabiko.daemon.utun", qos: .userInitiated)
    private let opQueue = DispatchQueue(label: "com.yamabiko.daemon.ops", qos: .userInitiated)
    private let pathQueue = DispatchQueue(label: "com.yamabiko.daemon.path", qos: .utility)
    private var mesh: MeshManager!

    private struct State {
        var running: Bool = false
        var meshOnlyUTUN: Bool = false
        var meshAttachedUTUNName: String = ""
        var mode: String = "proxy"
        var routingPolicy: String = "rule"
        var utun: UTUNDevice?
        var dnsInterceptor: PacketDNSInterceptor?
        var pathMonitor: NWPathMonitor?
        var lastPhysicalSignature: String = ""
        var activeServerHost: String = ""
        var activeServerPort: UInt16 = 0
        var activeAlsoHosts: [String] = []
        var activePreResolvedV4: [String] = []
        var activePreResolvedV6: [String] = []
        var activeDNS: [String] = ["1.1.1.1", "8.8.8.8"]
        var activeStrictPrivacyDNS: Bool = false
        var activeAllowHTTP3: Bool = false
        var socksPort: UInt16 = 1080
        var httpPort: UInt16 = 1081
    }
    private let stateLock = OSAllocatedUnfairLock(initialState: State())

    init() {
        UTUNDevice.cleanupStaleInternalResolver()
        let meshRoot: URL
        if geteuid() == 0 {
            meshRoot = URL(fileURLWithPath: "/Library/Application Support/Yamabiko", isDirectory: true)
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
            meshRoot = appSupport.appendingPathComponent("Yamabiko", isDirectory: true)
        }
        self.mesh = MeshManager(
            rootURL: meshRoot,
            runsName: "yamabiko 314.03",
            bindInterfaceIndex: { UTUNDevice.physicalInterfaceIndex() },
            onChanged: { [weak self] in
                self?.opQueue.async {
                    self?.syncMeshAdapterLocked()
                }
            }
        )
        self.mesh.loadAndStart()
        if self.mesh.isActive {
            self.opQueue.async { [weak self] in
                self?.syncMeshAdapterLocked()
            }
        }
    }

    func shutdown() {
        opQueue.sync {
            disconnectLocked(keepMeshUTUN: false)
            mesh.stop()
            UTUNDevice.cleanupStaleInternalResolver()
        }
    }

    func connect(_ req: DaemonConnectRequest) throws {
        try ControlInputValidator.validateConnectRequest(req)
        try opQueue.sync {
            disconnectLocked()

            guard let ep = ServerEndpoint.parse(req.tunnel.server) else {
                throw TsubasaEngineError.invalidConfig("服务器地址格式无效")
            }

            let ruleMode = req.tunnel.isRuleMode
            let strictPrivacyDNS = req.tunnel.strictPrivacyDNS
            let allowHTTP3 = req.tunnel.allowHTTP3
            let wantGlobal = req.mode.lowercased() == "tun"
            SplitRules.shared.setCustomRules(
                req.tunnel.customRules,
                legacyDirect: req.tunnel.customDirectDomains,
                legacyProxy: req.tunnel.customProxyDomains
            )

            stateLock.withLock { $0.activeAllowHTTP3 = allowHTTP3 }

            let utun = try UTUNDevice(
                tunAddrCIDR: req.tunnel.tunAddr,
                mtu: req.tunnel.tunMTU,
                queue: utunQueue,
                onIPv4Packet: { [weak self] pkts in
                    guard let self else { return }
                    let (interceptor, curAllowHTTP3, curUTUN) = self.stateLock.withLock {
                        ($0.dnsInterceptor, $0.activeAllowHTTP3, $0.utun)
                    }
                    var remaining = pkts
                    if !curAllowHTTP3 && self.engine.streamsAvailable {
                        var filtered: [Data] = []
                        var vnReplies: [Data] = []
                        filtered.reserveCapacity(pkts.count)
                        for pkt in pkts {
                            if let vn = HTTP3Refuser.refuse(pkt) {
                                vnReplies.append(vn)
                            } else {
                                filtered.append(pkt)
                            }
                        }
                        if !vnReplies.isEmpty {
                            curUTUN?.writeIPv4Packets(vnReplies)
                        }
                        remaining = filtered
                    }
                    guard !remaining.isEmpty else { return }
                    let afterMesh = self.mesh.interceptTUNOutbound(remaining, routeExit: self.mesh.hasActiveExit)
                    guard !afterMesh.isEmpty else { return }
                    let forward = interceptor?.interceptOutbound(afterMesh) ?? afterMesh
                    if !forward.isEmpty && !self.mesh.hasActiveExit {
                        self.engine.pushPackets(forward)
                    }
                }
            )

            do {
                // Single pre-resolution BEFORE engine.start() and utun.setGlobalTUN():
                // ensures engine and kernel host bypass routes pin the exact same IPv4/IPv6 set
                // (no GeoDNS/round-robin mismatch and no post-TUN DNS deadlock on domain+port nodes).
                func formatHostPort(_ host: String, port: UInt16) -> String {
                    host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
                }
                var preV4: [String] = []
                var seenV4 = Set<String>()
                var preV6: [String] = []
                var seenV6 = Set<String>()
                let (primV4, primV6) = UTUNDevice.resolveEndpointLiterals(ep.host)
                for ip4 in primV4 where seenV4.insert(ip4).inserted { preV4.append(ip4) }
                for ip6 in primV6 where seenV6.insert(ip6).inserted { preV6.append(ip6) }

                var engineTunnel = req.tunnel
                let isLiteralIP = ControlInputValidator.isValidIPv4(ep.host) || ep.host.contains(":")
                if !isLiteralIP {
                    guard let chosenPrimary = primV4.first ?? primV6.first else {
                        throw TsubasaEngineError.dnsFailed("无法解析服务器域名：\(ep.host)")
                    }
                    engineTunnel.server = formatHostPort(chosenPrimary, port: ep.port)
                }

                var alsoHosts: [String] = []
                var resolvedAlsoEndpoints: [String] = []
                for extra in req.tunnel.also {
                    guard let extraEP = ServerEndpoint.parseWithDefaultPort(extra, defaultPort: ep.port) else { continue }
                    alsoHosts.append(extraEP.host)
                    let (ev4, ev6) = UTUNDevice.resolveEndpointLiterals(extraEP.host)
                    for ip4 in ev4 where seenV4.insert(ip4).inserted { preV4.append(ip4) }
                    for ip6 in ev6 where seenV6.insert(ip6).inserted { preV6.append(ip6) }
                    let extraIsLiteral = ControlInputValidator.isValidIPv4(extraEP.host) || extraEP.host.contains(":")
                    if extraIsLiteral {
                        resolvedAlsoEndpoints.append(formatHostPort(extraEP.host, port: extraEP.port))
                    } else if let chosenExtra = ev4.first ?? ev6.first {
                        resolvedAlsoEndpoints.append(formatHostPort(chosenExtra, port: extraEP.port))
                    }
                }
                if !req.tunnel.also.isEmpty {
                    engineTunnel.also = resolvedAlsoEndpoints
                }

                let bypassDomains = [ep.host] + alsoHosts
                let needDNSInterceptor = (wantGlobal && ruleMode) || mesh.isActive
                let interceptor: PacketDNSInterceptor? = needDNSInterceptor
                    ? makeDNSInterceptor(
                        utun: utun,
                        dnsServers: req.tunnel.dns,
                        strictPrivacyDNS: strictPrivacyDNS,
                        allowHTTP3: allowHTTP3,
                        bypassDomains: bypassDomains
                    )
                    : nil
                stateLock.withLock { $0.dnsInterceptor = interceptor }

                try engine.start(config: engineTunnel) { [weak self] pkts in
                    let activeInterceptor = self?.stateLock.withLock { $0.dnsInterceptor }
                    let delivered = activeInterceptor?.interceptInbound(pkts) ?? pkts
                    if !delivered.isEmpty {
                        utun.writeIPv4Packets(delivered)
                    }
                }

                let socks = req.socksPort > 0 ? req.socksPort : 1080
                let http = req.httpPort > 0 ? req.httpPort : 1081
                try proxy.start(
                    ports: [socks, http],
                    binding: LocalProxyServer.TargetBinding(
                        ifIndex: utun.ifIndex,
                        bindIP: utun.tunIP,
                        dnsServers: req.tunnel.dns,
                        ruleMode: ruleMode,
                        strictPrivacyDNS: strictPrivacyDNS,
                        streamsAvailable: { [weak self] in
                            guard let self else { return false }
                            return self.engine.streamsAvailable || !self.mesh.statusSnapshot().activeExit.isEmpty
                        },
                        openStream: { [weak self] addr in
                            guard let self else { throw StreamError.closed }
                            if !self.mesh.statusSnapshot().activeExit.isEmpty {
                                return try self.mesh.openExitStream(addr: addr)
                            }
                            return try self.engine.openStream(addr: addr)
                        }
                    )
                )

                if wantGlobal {
                    try utun.setGlobalTUN(
                        enabled: true,
                        serverHost: ep.host,
                        alsoHosts: alsoHosts,
                        preResolvedV4: preV4,
                        preResolvedV6: preV6,
                        dnsServers: req.tunnel.dns,
                        ruleMode: ruleMode
                    )
                    FakeTCPTransport.schedulePostTUNPFRearmBurst()
                }

                let finalAlsoHosts = alsoHosts
                let finalPreV4 = preV4
                let finalPreV6 = preV6
                stateLock.withLock { st in
                    st.running = true
                    st.meshOnlyUTUN = false
                    st.mode = wantGlobal ? "tun" : "proxy"
                    st.routingPolicy = ruleMode ? "rule" : "global"
                    st.utun = utun
                    st.activeServerHost = ep.host
                    st.activeServerPort = ep.port
                    st.activeAlsoHosts = finalAlsoHosts
                    st.activePreResolvedV4 = finalPreV4
                    st.activePreResolvedV6 = finalPreV6
                    st.activeDNS = req.tunnel.dns
                    st.activeStrictPrivacyDNS = strictPrivacyDNS
                    st.socksPort = socks
                    st.httpPort = http
                }
                syncMeshAdapterLocked()
                startPathMonitorLocked()
            } catch {
                let oldInt = stateLock.withLock { st -> PacketDNSInterceptor? in
                    let i = st.dnsInterceptor
                    st.dnsInterceptor = nil
                    return i
                }
                oldInt?.stop()
                proxy.stop()
                engine.stop()
                utun.close()
                throw error
            }
        }
    }

    func disconnect() {
        opQueue.sync {
            disconnectLocked(keepMeshUTUN: true)
        }
    }

    private func disconnectLocked(keepMeshUTUN: Bool = false) {
        let (utun, oldInt, oldMon) = stateLock.withLock { st -> (UTUNDevice?, PacketDNSInterceptor?, NWPathMonitor?) in
            let u = st.utun
            let i = st.dnsInterceptor
            let m = st.pathMonitor
            st.running = false
            st.meshOnlyUTUN = false
            st.meshAttachedUTUNName = ""
            st.utun = nil
            st.dnsInterceptor = nil
            st.pathMonitor = nil
            st.lastPhysicalSignature = ""
            return (u, i, m)
        }
        oldMon?.cancel()
        oldInt?.stop()
        mesh.detachTUN()
        proxy.stop()
        engine.stop()
        FakeTCPTransport.cleanupAllActive()
        utun?.close()
        if keepMeshUTUN && mesh.isActive {
            syncMeshAdapterLocked()
        }
    }

    /// Synchronizes Mesh inside routes (`10.a.b.c/32` + `Behind`), `/etc/resolver/internal`,
    /// and a lightweight Mesh-only `utun` when Mesh is active with no single-node VPN running.
    private func syncMeshAdapterLocked() {
        let snap = mesh.statusSnapshot()
        let active = mesh.isActive
        let (running, existingUTUN, existingDNS) = stateLock.withLock { ($0.running, $0.utun, $0.dnsInterceptor) }

        guard active else {
            mesh.detachTUN()
            stateLock.withLock { $0.meshAttachedUTUNName = "" }
            if !running, let utun = existingUTUN {
                let (oldInt, oldMon) = stateLock.withLock { st -> (PacketDNSInterceptor?, NWPathMonitor?) in
                    let i = st.dnsInterceptor
                    let m = st.pathMonitor
                    st.utun = nil
                    st.meshOnlyUTUN = false
                    st.dnsInterceptor = nil
                    st.pathMonitor = nil
                    return (i, m)
                }
                oldMon?.cancel()
                oldInt?.stop()
                utun.close()
            } else {
                existingUTUN?.setMeshRoutes([])
                existingUTUN?.setInternalResolver(dnsIP: nil)
            }
            return
        }

        if let utun = existingUTUN {
            let vdns = SplitRules.virtualDNSIP(for: "\(utun.tunIP)/\(utun.prefixLen)")
            if existingDNS == nil {
                let interceptor = makeDNSInterceptor(utun: utun, dnsServers: ["1.1.1.1", "8.8.8.8"])
                stateLock.withLock { $0.dnsInterceptor = interceptor }
            }
            let needsAttach = stateLock.withLock { st -> Bool in
                if st.meshAttachedUTUNName == utun.name { return false }
                st.meshAttachedUTUNName = utun.name
                return true
            }
            if needsAttach {
                mesh.attachTUN(adapterIP: utun.tunIP, mtu: 1280, virtualDNSIP: vdns) { [weak self] pkts in
                    let activeInt = self?.stateLock.withLock { $0.dnsInterceptor }
                    let delivered = activeInt?.interceptInbound(pkts) ?? pkts
                    if !delivered.isEmpty {
                        utun.writeIPv4Packets(delivered)
                    }
                }
            }
            if !running {
                if mesh.hasActiveExit {
                    try? utun.setGlobalTUN(
                        enabled: true,
                        serverHost: "",
                        alsoHosts: mesh.peerEndpointIPs(),
                        dnsServers: ["1.1.1.1", "8.8.8.8"],
                        ruleMode: true
                    )
                    let (socks, http) = stateLock.withLock { ($0.socksPort, $0.httpPort) }
                    try? proxy.start(
                        ports: [socks > 0 ? socks : 1080, http > 0 ? http : 1081],
                        binding: LocalProxyServer.TargetBinding(
                            ifIndex: utun.ifIndex,
                            bindIP: utun.tunIP,
                            dnsServers: ["1.1.1.1", "8.8.8.8"],
                            ruleMode: true,
                            strictPrivacyDNS: false,
                            streamsAvailable: { [weak self] in
                                self?.mesh.hasActiveExit ?? false
                            },
                            openStream: { [weak self] addr in
                                guard let self else { throw StreamError.closed }
                                return try self.mesh.openExitStream(addr: addr)
                            }
                        )
                    )
                } else {
                    proxy.stop()
                    try? utun.setGlobalTUN(enabled: false, serverHost: "", alsoHosts: [], dnsServers: [], ruleMode: false)
                }
            }
            utun.setMeshRoutes(snap.insideCIDRs)
            utun.setInternalResolver(dnsIP: vdns)
            return
        }

        // Bring up a lightweight Mesh-only utun when running privileged (root LaunchDaemon).
        guard geteuid() == 0 else { return }
        let meshTunCIDR = "10.9.0.2/24"
        if let utun = try? UTUNDevice(
            tunAddrCIDR: meshTunCIDR,
            mtu: 1280,
            queue: utunQueue,
            onIPv4Packet: { [weak self] pkts in
                guard let self else { return }
                let afterMesh = self.mesh.interceptTUNOutbound(pkts, routeExit: self.mesh.hasActiveExit)
                if !afterMesh.isEmpty {
                    let interceptor = self.stateLock.withLock { $0.dnsInterceptor }
                    _ = interceptor?.interceptOutbound(afterMesh)
                }
            }
        ) {
            let vdns = SplitRules.virtualDNSIP(for: meshTunCIDR)
            let interceptor = makeDNSInterceptor(utun: utun, dnsServers: ["1.1.1.1", "8.8.8.8"])
            stateLock.withLock { st in
                st.utun = utun
                st.meshOnlyUTUN = true
                st.meshAttachedUTUNName = utun.name
                st.dnsInterceptor = interceptor
            }
            mesh.attachTUN(adapterIP: utun.tunIP, mtu: 1280, virtualDNSIP: vdns) { [weak self] pkts in
                let activeInt = self?.stateLock.withLock { $0.dnsInterceptor }
                let delivered = activeInt?.interceptInbound(pkts) ?? pkts
                if !delivered.isEmpty {
                    utun.writeIPv4Packets(delivered)
                }
            }
            if mesh.hasActiveExit {
                try? utun.setGlobalTUN(
                    enabled: true,
                    serverHost: "",
                    alsoHosts: mesh.peerEndpointIPs(),
                    dnsServers: ["1.1.1.1", "8.8.8.8"],
                    ruleMode: true
                )
            }
            utun.setMeshRoutes(snap.insideCIDRs)
            utun.setInternalResolver(dnsIP: vdns)
            startPathMonitorLocked()
        }
    }

    // MARK: - Mesh Control Endpoints

    func meshStatus() -> MeshStatusSnapshot {
        mesh.statusSnapshot()
    }

    func meshNew(name: String) throws -> DaemonMeshNewResponse {
        try opQueue.sync {
            let ownerKey = try mesh.createNetwork(name: name)
            syncMeshAdapterLocked()
            return DaemonMeshNewResponse(ok: true, key: ownerKey, status: mesh.statusSnapshot())
        }
    }

    func meshJoin(line: String, name: String) throws -> MeshStatusSnapshot {
        try opQueue.sync {
            try mesh.join(line: line, name: name)
            syncMeshAdapterLocked()
            return mesh.statusSnapshot()
        }
    }

    func meshLeave(sharedID: String?) throws -> MeshStatusSnapshot {
        try opQueue.sync {
            try mesh.leave(sharedID: sharedID)
            syncMeshAdapterLocked()
            return mesh.statusSnapshot()
        }
    }

    func meshAsk(_ ask: MeshAsk) throws -> DaemonMeshAskResponse {
        try opQueue.sync {
            let ans = try mesh.doAsk(ask)
            syncMeshAdapterLocked()
            return DaemonMeshAskResponse(ok: true, answer: ans, status: mesh.statusSnapshot())
        }
    }

    func meshSetExit(_ exitSpec: String) throws -> MeshStatusSnapshot {
        try opQueue.sync {
            try mesh.selectExit(exitSpec)
            syncMeshAdapterLocked()
            return mesh.statusSnapshot()
        }
    }

    func meshSetFind(_ enabled: Bool) -> MeshStatusSnapshot {
        opQueue.sync {
            mesh.setFindEnabled(enabled)
            return mesh.statusSnapshot()
        }
    }

    func meshRemote(_ req: DaemonMeshRemoteRequest) -> DaemonMeshRemoteResponse {
        switch req.action.lowercased() {
        case "inspect":
            let snap = mesh.inspectRemoteNode(nameOrID: req.node)
            return DaemonMeshRemoteResponse(ok: snap.error == nil, inspect: snap, error: snap.error)
        case "update":
            do {
                let res = try mesh.triggerRemoteUpdate(nameOrID: req.node)
                return DaemonMeshRemoteResponse(ok: true, trial: res)
            } catch {
                return DaemonMeshRemoteResponse(ok: false, error: error.localizedDescription)
            }
        case "set":
            do {
                let res = try mesh.applyRemoteSettings(nameOrID: req.node, changes: req.settings ?? [:])
                return DaemonMeshRemoteResponse(ok: true, trial: res)
            } catch {
                return DaemonMeshRemoteResponse(ok: false, error: error.localizedDescription)
            }
        case "restart":
            do {
                try mesh.triggerRemoteRestart(nameOrID: req.node)
                return DaemonMeshRemoteResponse(ok: true)
            } catch {
                return DaemonMeshRemoteResponse(ok: false, error: error.localizedDescription)
            }
        default:
            return DaemonMeshRemoteResponse(ok: false, error: "unsupported remote action: \(req.action)")
        }
    }

    private func startPathMonitorLocked() {
        let prev = stateLock.withLock { st -> NWPathMonitor? in
            let old = st.pathMonitor
            st.pathMonitor = nil
            st.lastPhysicalSignature = ""
            return old
        }
        prev?.cancel()

        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let physIfaces = path.availableInterfaces
                .filter { $0.type == .wifi || $0.type == .wiredEthernet || $0.type == .cellular }
                .map { "\($0.name):\($0.type)" }
                .joined(separator: ",")
            let sig = "\(path.status)|\(physIfaces)"
            let changed: (Bool, UTUNDevice?, String, UInt16, [String], [String], Bool) = self.stateLock.withLock { st in
                guard st.running || st.meshOnlyUTUN else { return (false, nil, "", 0, [], [], false) }
                let prevSig = st.lastPhysicalSignature
                st.lastPhysicalSignature = sig
                let didChange = !prevSig.isEmpty && prevSig != sig && path.status == .satisfied
                return (didChange, st.utun, st.activeServerHost, st.activeServerPort, st.activeAlsoHosts, st.activeDNS, st.running)
            }
            guard changed.0 else { return }
            // Refresh TUN physical gateway bypass routes if router changed (e.g. Wi-Fi <-> iPhone Hotspot)
            self.opQueue.async {
                if changed.6 {
                    if let refreshed = changed.1?.refreshPhysicalGatewayIfNeeded(serverHost: changed.2, alsoHosts: changed.4, dnsServers: changed.5),
                       changed.3 > 0,
                       let newIP = refreshed.v4.first ?? refreshed.v6.first {
                        let formatted = newIP.contains(":") ? "[\(newIP)]:\(changed.3)" : "\(newIP):\(changed.3)"
                        self.engine.updateResolvedEndpoints(server: formatted)
                    }
                    FakeTCPTransport.schedulePostTUNPFRearmBurst()
                    self.engine.handleNetworkPathChange()
                }
                self.mesh.handleNetworkPathChange()
            }
        }
        stateLock.withLock { $0.pathMonitor = monitor }
        monitor.start(queue: pathQueue)
    }

    func switchMode(_ modeRaw: String) throws {
        let lower = modeRaw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard lower == "proxy" || lower == "tun" else {
            throw TsubasaEngineError.invalidConfig("无效的运行模式")
        }
        try opQueue.sync {
            let wantGlobal = lower == "tun"
            let (utun, host, alsoHosts, preV4, preV6, dns, policy, strictPrivacyDNS, allowHTTP3) = stateLock.withLock {
                ($0.utun, $0.activeServerHost, $0.activeAlsoHosts, $0.activePreResolvedV4, $0.activePreResolvedV6, $0.activeDNS, $0.routingPolicy, $0.activeStrictPrivacyDNS, $0.activeAllowHTTP3)
            }
            let ruleMode = policy.lowercased() != "global"
            guard let utun else {
                stateLock.withLock { $0.mode = wantGlobal ? "tun" : "proxy" }
                return
            }
            let bypassDomains = (host.isEmpty ? [] : [host]) + alsoHosts
            let newInt: PacketDNSInterceptor? = (wantGlobal && ruleMode)
                ? makeDNSInterceptor(utun: utun, dnsServers: dns, strictPrivacyDNS: strictPrivacyDNS, allowHTTP3: allowHTTP3, bypassDomains: bypassDomains)
                : nil
            let prevInt = stateLock.withLock { st -> PacketDNSInterceptor? in
                let old = st.dnsInterceptor
                st.dnsInterceptor = newInt
                return old
            }
            prevInt?.stop()
            try utun.setGlobalTUN(enabled: wantGlobal, serverHost: host, alsoHosts: alsoHosts, preResolvedV4: preV4, preResolvedV6: preV6, dnsServers: dns, ruleMode: ruleMode)
            FakeTCPTransport.schedulePostTUNPFRearmBurst()
            stateLock.withLock { $0.mode = wantGlobal ? "tun" : "proxy" }
        }
    }

    func switchPolicy(_ policyRaw: String) throws {
        let lower = policyRaw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard lower == "rule" || lower == "global" else {
            throw TsubasaEngineError.invalidConfig("无效的分流策略")
        }
        try opQueue.sync {
            let ruleMode = lower != "global"
            let normalized = ruleMode ? "rule" : "global"
            proxy.setRuleMode(ruleMode)
            engine.setRoutingPolicy(normalized)

            let (utun, mode, host, alsoHosts, preV4, preV6, dns, strictPrivacyDNS, allowHTTP3) = stateLock.withLock {
                ($0.utun, $0.mode, $0.activeServerHost, $0.activeAlsoHosts, $0.activePreResolvedV4, $0.activePreResolvedV6, $0.activeDNS, $0.activeStrictPrivacyDNS, $0.activeAllowHTTP3)
            }
            guard let utun else {
                stateLock.withLock { $0.routingPolicy = normalized }
                return
            }
            if mode == "tun" {
                let bypassDomains = (host.isEmpty ? [] : [host]) + alsoHosts
                let newInt: PacketDNSInterceptor? = ruleMode
                    ? makeDNSInterceptor(utun: utun, dnsServers: dns, strictPrivacyDNS: strictPrivacyDNS, allowHTTP3: allowHTTP3, bypassDomains: bypassDomains)
                    : nil
                let prevInt = stateLock.withLock { st -> PacketDNSInterceptor? in
                    let old = st.dnsInterceptor
                    st.dnsInterceptor = newInt
                    return old
                }
                prevInt?.stop()
                try utun.setGlobalTUN(enabled: true, serverHost: host, alsoHosts: alsoHosts, preResolvedV4: preV4, preResolvedV6: preV6, dnsServers: dns, ruleMode: ruleMode)
                FakeTCPTransport.schedulePostTUNPFRearmBurst()
            }
            stateLock.withLock { $0.routingPolicy = normalized }
        }
    }

    func setAllowHTTP3(_ allow: Bool) {
        opQueue.sync {
            let (utun, mode, policy, host, alsoHosts, dns, strictPrivacyDNS) = stateLock.withLock { st -> (UTUNDevice?, String, String, String, [String], [String], Bool) in
                st.activeAllowHTTP3 = allow
                return (st.utun, st.mode, st.routingPolicy, st.activeServerHost, st.activeAlsoHosts, st.activeDNS, st.activeStrictPrivacyDNS)
            }
            if let utun, mode == "tun", policy.lowercased() != "global" {
                let bypassDomains = (host.isEmpty ? [] : [host]) + alsoHosts
                let newInt = makeDNSInterceptor(utun: utun, dnsServers: dns, strictPrivacyDNS: strictPrivacyDNS, allowHTTP3: allow, bypassDomains: bypassDomains)
                let prevInt = stateLock.withLock { st -> PacketDNSInterceptor? in
                    let old = st.dnsInterceptor
                    st.dnsInterceptor = newInt
                    return old
                }
                prevInt?.stop()
            }
        }
    }

    func setCustomRules(_ req: DaemonCustomRulesRequest) {
        opQueue.sync {
            SplitRules.shared.setCustomRules(
                req.customRules,
                legacyDirect: req.customDirectDomains,
                legacyProxy: req.customProxyDomains
            )
            proxy.clearDNSCache()
            let (utun, dnsInt) = stateLock.withLock { ($0.utun, $0.dnsInterceptor) }
            dnsInt?.clearCache()
            utun?.refreshRuleRoutes()
        }
    }

    func applyRulePack(_ req: DaemonRulesRequest) throws -> Int {
        try opQueue.sync {
            guard let applied = SplitRules.shared.applyPackedBase64(req.packedBase64, version: req.version) else {
                throw TsubasaEngineError.invalidConfig("规则数据校验失败")
            }
            proxy.clearDNSCache()
            let (utun, dnsInt) = stateLock.withLock { ($0.utun, $0.dnsInterceptor) }
            dnsInt?.clearCache()
            utun?.refreshRuleRoutes()
            return applied
        }
    }

    func checkNodes(_ targets: [NodeProbeTarget]) -> [NodeProbeResult] {
        let capped = Array(targets.prefix(64))
        return TsubasaNodeProbe.probeBatchSync(capped, timeoutSeconds: 3.0, maxConcurrency: 8)
    }

    private func makeDNSInterceptor(
        utun: UTUNDevice,
        dnsServers: [String],
        strictPrivacyDNS: Bool = false,
        allowHTTP3: Bool = false,
        bypassDomains: [String] = []
    ) -> PacketDNSInterceptor {
        let vdns = SplitRules.virtualDNSIP(for: "\(utun.tunIP)/\(utun.prefixLen)")
        let remoteDNS = dnsServers.first ?? "1.1.1.1"
        return PacketDNSInterceptor(
            virtualDNS: vdns,
            remoteDNS: remoteDNS,
            strictPrivacyDNS: strictPrivacyDNS,
            suppressHTTPSSVCB: !allowHTTP3,
            bypassDomains: bypassDomains,
            internalResolver: { [weak self] qname in
                self?.mesh.resolveInternalIPv4(qname)
            },
            sendToTunnel: { [weak self] pkt in
                guard let self else { return }
                if self.mesh.hasActiveExit || !self.stateLock.withLock({ $0.running }) {
                    _ = self.mesh.routeTunnelDNSQueryOverExit(pkt)
                } else {
                    self.engine.pushPackets([pkt])
                }
            },
            deliverToTUN: { pkts in
                utun.writeIPv4Packets(pkts)
            }
        )
    }

    func status() -> DaemonStatusResponse {
        let snap = stateLock.withLock { st -> (Bool, String, String, String, UInt16, UInt16) in
            (st.running, st.mode, st.routingPolicy, st.utun?.name ?? "", st.socksPort, st.httpPort)
        }
        return DaemonStatusResponse(
            ok: true,
            running: snap.0,
            mode: snap.1,
            routingPolicy: snap.2,
            utunName: snap.3,
            socksPort: snap.4,
            httpPort: snap.5,
            version: TsubasaEngine.engineVersion,
            telemetry: engine.telemetrySnapshot()
        )
    }

    func logs() -> LogsSnapshot {
        engine.logsSnapshot()
    }
}

/// Strict validators for control API inputs passed to privileged network commands (`ifconfig`/`route`/`networksetup`).
enum ControlInputValidator {
    static func isValidIPv4(_ raw: String) -> Bool {
        guard !raw.isEmpty, raw.count <= 15, !raw.hasPrefix("-") else { return false }
        for ch in raw.unicodeScalars {
            guard (ch.value >= 48 && ch.value <= 57) || ch.value == 46 else { return false }
        }
        var addr = in_addr()
        guard raw.withCString({ inet_pton(AF_INET, $0, &addr) == 1 }) else { return false }
        return addr.s_addr != 0
    }

    static func isValidTunCIDR(_ raw: String) -> Bool {
        guard !raw.isEmpty, raw.count <= 18, !raw.hasPrefix("-") else { return false }
        let parts = raw.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return false }
        let ipStr = String(parts[0])
        let prefStr = String(parts[1])
        guard isValidIPv4(ipStr), !prefStr.isEmpty else { return false }
        guard prefStr.unicodeScalars.allSatisfy({ $0.value >= 48 && $0.value <= 57 }),
              let pref = Int(prefStr), pref >= 8 && pref <= 30 else {
            return false
        }
        guard let ipHost = SplitRules.parseIPv4HostOrder(ipStr) else { return false }
        let firstOctet = (ipHost >> 24) & 0xFF
        guard firstOctet != 0 && firstOctet != 127 && firstOctet < 224 else { return false }
        return true
    }

    static func isValidMeshRouteCIDR(_ raw: String) -> Bool {
        guard !raw.isEmpty, raw.count <= 18, !raw.hasPrefix("-") else { return false }
        let parts = raw.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return false }
        let ipStr = String(parts[0])
        let prefStr = String(parts[1])
        guard isValidIPv4(ipStr), !prefStr.isEmpty,
              prefStr.unicodeScalars.allSatisfy({ $0.value >= 48 && $0.value <= 57 }),
              let pref = Int(prefStr), pref >= 8 && pref <= 32 else {
            return false
        }
        guard let ipHost = SplitRules.parseIPv4HostOrder(ipStr) else { return false }
        let firstOctet = (ipHost >> 24) & 0xFF
        return firstOctet != 0 && firstOctet != 127 && firstOctet < 224
    }

    static func isValidHost(_ raw: String) -> Bool {
        guard !raw.isEmpty, raw.count <= 253, !raw.hasPrefix("-") else { return false }
        for scalar in raw.unicodeScalars {
            if scalar.value <= 0x20 || scalar.value >= 0x7F { return false }
        }
        if isValidIPv4(raw) { return true }
        var addr6 = in6_addr()
        if raw.contains(":"),
           raw.unicodeScalars.allSatisfy({
               ($0.value >= 48 && $0.value <= 57) || ($0.value >= 65 && $0.value <= 70)
                   || ($0.value >= 97 && $0.value <= 102) || $0.value == 58 || $0.value == 46
           }),
           raw.withCString({ inet_pton(AF_INET6, $0, &addr6) == 1 }) {
            return true
        }
        let host = raw.hasSuffix(".") ? String(raw.dropLast()) : raw
        guard !host.isEmpty, !host.hasPrefix("."), !host.contains("..") else { return false }
        for label in host.split(separator: ".", omittingEmptySubsequences: false) {
            guard !label.isEmpty, label.count <= 63 else { return false }
            guard !label.hasPrefix("-"), !label.hasSuffix("-") else { return false }
            for scalar in label.unicodeScalars {
                let v = scalar.value
                let ok = (v >= 48 && v <= 57) || (v >= 65 && v <= 90) || (v >= 97 && v <= 122) || v == 45
                guard ok else { return false }
            }
        }
        return true
    }

    static func validateConnectRequest(_ req: DaemonConnectRequest) throws {
        let modeLower = req.mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard modeLower == "proxy" || modeLower == "tun" else {
            throw TsubasaEngineError.invalidConfig("无效的运行模式")
        }
        let policyLower = req.tunnel.routingPolicy.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard policyLower.isEmpty || policyLower == "rule" || policyLower == "global" else {
            throw TsubasaEngineError.invalidConfig("无效的分流策略")
        }
        guard !req.tunnel.server.unicodeScalars.contains(where: { $0.value <= 0x20 || $0.value >= 0x7F }),
              let ep = ServerEndpoint.parse(req.tunnel.server),
              isValidHost(ep.host), ep.port > 0 else {
            throw TsubasaEngineError.invalidConfig("服务器地址或端口格式无效")
        }
        guard isValidTunCIDR(req.tunnel.tunAddr) else {
            throw TsubasaEngineError.invalidConfig("TUN 网段地址格式无效（需为合法 IPv4/CIDR）")
        }
        guard req.tunnel.dns.count <= 8, req.tunnel.dns.allSatisfy({ isValidIPv4($0) }) else {
            throw TsubasaEngineError.invalidConfig("DNS 服务器地址格式无效（需为合法 IPv4）")
        }
        guard req.socksPort == 0 || req.socksPort >= 1024 else {
            throw TsubasaEngineError.invalidConfig("SOCKS 端口必须为 1024-65535")
        }
        guard req.httpPort == 0 || req.httpPort >= 1024 else {
            throw TsubasaEngineError.invalidConfig("HTTP 端口必须为 1024-65535")
        }
        guard req.tunnel.tunMTU >= 1200 && req.tunnel.tunMTU <= 1500 else {
            throw TsubasaEngineError.invalidConfig("TUN MTU 必须为 1200-1500")
        }
        if !req.tunnel.tcpSNI.isEmpty {
            guard isValidHost(req.tunnel.tcpSNI) else {
                throw TsubasaEngineError.invalidConfig("TLS SNI 主机名格式无效")
            }
        }
        let lookLower = req.tunnel.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard lookLower.isEmpty || lookLower == "quic" || lookLower == "tls" else {
            throw TsubasaEngineError.invalidConfig("不支持的拟态协议（仅支持 quic 或 tls）")
        }
        let lookName = req.tunnel.lookName.trimmingCharacters(in: .whitespacesAndNewlines)
        if !lookName.isEmpty {
            let names = SiteChooser.givenNames(lookName)
            guard !names.isEmpty, names.allSatisfy({ isValidHost($0) }) else {
                throw TsubasaEngineError.invalidConfig("浏览器拟态伪装域名格式无效")
            }
        }
        if !lookLower.isEmpty {
            let effectiveCover = lookName.isEmpty ? req.tunnel.tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines) : lookName
            if !effectiveCover.isEmpty {
                let names = SiteChooser.givenNames(effectiveCover)
                guard !names.isEmpty, names.allSatisfy({ isValidHost($0) }) else {
                    throw TsubasaEngineError.invalidConfig("浏览器拟态伪装域名格式无效")
                }
            }
        }
        guard req.tunnel.serverPorts.count <= ConfigParsers.portsMost,
              Set(req.tunnel.serverPorts).count == req.tunnel.serverPorts.count,
              req.tunnel.serverPorts.allSatisfy({ $0 > 0 }) else {
            throw TsubasaEngineError.invalidConfig("服务器多端口配置无效（最多 8 个不重复的 1-65535 端口）")
        }
        let trLower = req.tunnel.transport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let allowedTransports: Set<String> = ["", "auto", "udp", "tcp", "faketcp", "faketcp-auto"]
        guard allowedTransports.contains(trLower) else {
            throw TsubasaEngineError.invalidConfig("不支持的传输策略（\(req.tunnel.transport)）")
        }
        guard req.tunnel.fakeTCPPort >= 0 && req.tunnel.fakeTCPPort <= 65535 else {
            throw TsubasaEngineError.invalidConfig("Fake-TCP 端口必须为 0-65535")
        }
        guard req.tunnel.also.count <= 16 else {
            throw TsubasaEngineError.invalidConfig("备用地址数量过多（最多 16 个）")
        }
        for extra in req.tunnel.also {
            let trimmed = extra.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            if let extraEP = ServerEndpoint.parse(trimmed) {
                guard isValidHost(extraEP.host), extraEP.port > 0 else {
                    throw TsubasaEngineError.invalidConfig("备用地址格式无效：\(trimmed)")
                }
            } else {
                let bareHost = (trimmed.hasPrefix("[") && trimmed.hasSuffix("]"))
                    ? String(trimmed.dropFirst().dropLast())
                    : trimmed
                guard isValidHost(bareHost) else {
                    throw TsubasaEngineError.invalidConfig("备用地址格式无效：\(trimmed)")
                }
            }
        }
    }
}

/// Manages the per-boot 256-bit cryptographically random Bearer token stored in a restricted file.
final class ControlAuthStore: @unchecked Sendable {
    static let rootTokenPath = "/var/run/yamabiko-daemon.token"

    private let tokenBytes: [UInt8]
    let tokenPath: String
    private let isRoot: Bool
    private let ownerUIDLock: OSAllocatedUnfairLock<uid_t>

    init() throws {
        var raw = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, raw.count, &raw)
        if status != errSecSuccess {
            raw.withUnsafeMutableBytes { ptr in
                if let base = ptr.baseAddress {
                    arc4random_buf(base, ptr.count)
                }
            }
        }
        let hex = raw.map { String(format: "%02x", $0) }.joined()
        self.tokenBytes = Array(hex.utf8)
        let rootMode = (geteuid() == 0)
        self.isRoot = rootMode

        if rootMode {
            self.tokenPath = Self.rootTokenPath
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
            let dir = appSupport.appendingPathComponent("Yamabiko", isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            _ = Darwin.chmod(dir.path, 0o700)
            self.tokenPath = dir.appendingPathComponent("daemon-local.token").path
        }

        let initialOwner = Self.detectConsoleOwnerIfRoot(isRoot: rootMode)
        self.ownerUIDLock = OSAllocatedUnfairLock(initialState: initialOwner.uid)
        try Self.writeTokenFile(
            bytes: self.tokenBytes,
            to: self.tokenPath,
            isRoot: rootMode,
            ownerUID: initialOwner.uid,
            ownerGID: initialOwner.gid
        )
    }

    /// If booted as root at LoginWindow before a console user logged in, updates file ownership
    /// atomically once an active desktop console user (`st_uid > 0`) is present.
    func refreshConsoleOwnerIfNeeded() {
        guard isRoot else { return }
        let currentOwner = ownerUIDLock.withLock { $0 }
        guard currentOwner == 0 else { return }
        let console = Self.detectConsoleOwnerIfRoot(isRoot: true)
        guard console.uid > 0 else { return }
        if (try? Self.writeTokenFile(
            bytes: tokenBytes,
            to: tokenPath,
            isRoot: true,
            ownerUID: console.uid,
            ownerGID: console.gid
        )) != nil {
            ownerUIDLock.withLock { $0 = console.uid }
        }
    }

    func verifyBearerHeader(_ authHeader: String?) -> Bool {
        guard let authHeader, authHeader.count > 7 else { return false }
        guard authHeader.prefix(7).lowercased() == "bearer " else { return false }
        let provided = Array(authHeader.dropFirst(7).utf8)
        return Self.constantTimeEquals(provided, tokenBytes)
    }

    func cleanup() {
        _ = Darwin.unlink(tokenPath)
    }

    static func constantTimeEquals(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        let maxLen = max(a.count, b.count)
        guard maxLen > 0 else { return false }
        var diff: Int = a.count ^ b.count
        for i in 0..<maxLen {
            let x: UInt8 = i < a.count ? a[i] : 0
            let y: UInt8 = i < b.count ? b[i] : 0
            diff |= Int(x ^ y)
        }
        return diff == 0
    }

    private static func detectConsoleOwnerIfRoot(isRoot: Bool) -> (uid: uid_t, gid: gid_t) {
        guard isRoot else { return (geteuid(), getegid()) }
        var st = Darwin.stat()
        if stat("/dev/console", &st) == 0, st.st_uid > 0 {
            return (st.st_uid, st.st_gid)
        }
        return (0, 0)
    }

    private static func writeTokenFile(
        bytes: [UInt8],
        to path: String,
        isRoot: Bool,
        ownerUID: uid_t,
        ownerGID: gid_t
    ) throws {
        let tmpPath = "\(path).tmp.\(getpid()).\(UInt32.random(in: 1...UInt32.max))"
        let fd = Darwin.open(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else {
            throw NSError(domain: "ControlAuth", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "failed to create token file (errno=\(errno))"])
        }
        var succeeded = false
        defer {
            Darwin.close(fd)
            if !succeeded {
                _ = Darwin.unlink(tmpPath)
            }
        }
        guard Darwin.fchmod(fd, mode_t(0o600)) == 0 else {
            throw NSError(domain: "ControlAuth", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "fchmod token file failed"])
        }
        if isRoot && ownerUID > 0 {
            _ = Darwin.fchown(fd, ownerUID, ownerGID)
        }
        var payload = bytes
        payload.append(0x0A) // trailing newline
        var written = 0
        while written < payload.count {
            let n = payload.withUnsafeBytes { raw in
                Darwin.write(fd, raw.baseAddress!.advanced(by: written), payload.count - written)
            }
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                throw NSError(domain: "ControlAuth", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "write token file failed"])
            }
            written += n
        }
        guard Darwin.rename(tmpPath, path) == 0 else {
            throw NSError(domain: "ControlAuth", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "rename token file failed (errno=\(errno))"])
        }
        succeeded = true
    }
}

/// Authenticated localhost-only HTTP/JSON control server (127.0.0.1:19301) with zero external deps.
final class ControlHTTPServer: @unchecked Sendable {
    private static let maxHeaderBytes = 16 * 1024
    private static let maxBodyBytes = 1024 * 1024 // 1 MiB

    private struct ParsedHTTPRequest {
        let method: String
        let path: String
        let headers: [String: [String]]
        let body: Data
    }

    private enum HTTPReadResult {
        case ok(ParsedHTTPRequest)
        case error(status: Int, message: String)
        case eof
    }

    private let controller: DaemonController
    private let port: UInt16
    private let queue = DispatchQueue(label: "com.yamabiko.daemon.http", qos: .userInteractive)
    private var listenFD: Int32 = -1
    private var source: DispatchSourceRead?
    private var authStore: ControlAuthStore?

    init(controller: DaemonController, port: UInt16 = 19301) {
        self.controller = controller
        self.port = port
    }

    func start() throws {
        let store = try ControlAuthStore()
        self.authStore = store

        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else {
            store.cleanup()
            self.authStore = nil
            throw NSError(domain: "ControlHTTP", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "socket() failed"])
        }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        _ = "127.0.0.1".withCString { inet_pton(AF_INET, $0, &addr.sin_addr) }

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRC == 0, Darwin.listen(fd, 64) == 0 else {
            let e = errno
            Darwin.close(fd)
            store.cleanup()
            self.authStore = nil
            throw NSError(domain: "ControlHTTP", code: Int(e), userInfo: [NSLocalizedDescriptionKey: "bind 127.0.0.1:\(port) failed (errno=\(e))"])
        }
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }

        listenFD = fd
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        src.setEventHandler { [weak self] in
            while true {
                var cAddr = sockaddr_in()
                var cLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let cfd = withUnsafeMutablePointer(to: &cAddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.accept(fd, sa, &cLen)
                    }
                }
                if cfd < 0 { break }
                if !spawnDetachedThread(stackSize: 256 * 1024, body: { [weak self] in
                    self?.handleClient(cfd)
                }) {
                    Darwin.close(cfd)
                }
            }
        }
        src.setCancelHandler {
            Darwin.close(fd)
        }
        source = src
        src.resume()
    }

    func stop() {
        source?.cancel()
        source = nil
        authStore?.cleanup()
        authStore = nil
    }

    private func handleClient(_ fd: Int32) {
        defer { Darwin.close(fd) }
        // Clear O_NONBLOCK inherited from the listening socket so multi-segment HTTP POST bodies block cleanly until SO_RCVTIMEO.
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
        }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: 15, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        authStore?.refreshConsoleOwnerIfNeeded()

        let parsed: ParsedHTTPRequest
        switch readRequest(fd) {
        case .ok(let req):
            parsed = req
        case .error(let status, let message):
            sendError(fd, status: status, message: message)
            return
        case .eof:
            return
        }

        // 1. Strict Host header check (blocks DNS rebinding).
        let allowedHosts: Set<String> = ["127.0.0.1:\(port)", "localhost:\(port)"]
        guard let hostValues = parsed.headers["host"],
              hostValues.count == 1,
              allowedHosts.contains(hostValues[0].lowercased()) else {
            sendError(fd, status: 403, message: "forbidden host")
            return
        }

        // 2. Reject any browser-originated request carrying Origin or Sec-Fetch-Site (blocks CSRF).
        if parsed.headers["origin"] != nil || parsed.headers["sec-fetch-site"] != nil {
            sendError(fd, status: 403, message: "forbidden browser request")
            return
        }

        // 3. Require valid Authorization: Bearer <token> on ALL endpoints using constant-time comparison.
        let authHeader = (parsed.headers["authorization"]?.count == 1) ? parsed.headers["authorization"]?[0] : nil
        guard let authStore, authStore.verifyBearerHeader(authHeader) else {
            sendError(fd, status: 401, message: "unauthorized")
            return
        }

        let method = parsed.method
        let path = parsed.path
        let body = parsed.body

        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        switch (method, path) {
        case ("GET", "/healthz"):
            sendJSON(fd, status: 200, body: Data("{\"ok\":true,\"version\":\"\(TsubasaEngine.engineVersion)\"}".utf8))

        case ("GET", "/status"):
            if let data = try? encoder.encode(controller.status()) {
                sendJSON(fd, status: 200, body: data)
            }

        case ("GET", "/logs"):
            if let data = try? encoder.encode(controller.logs()) {
                sendJSON(fd, status: 200, body: data)
            }

        case ("POST", "/connect"):
            do {
                let req = try decoder.decode(DaemonConnectRequest.self, from: body)
                try controller.connect(req)
                if let data = try? encoder.encode(controller.status()) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/disconnect"):
            controller.disconnect()
            sendJSON(fd, status: 200, body: Data("{\"ok\":true}".utf8))

        case ("POST", "/mode"):
            do {
                let req = try decoder.decode(DaemonModeRequest.self, from: body)
                try controller.switchMode(req.mode)
                if let data = try? encoder.encode(controller.status()) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/policy"):
            do {
                let req = try decoder.decode(DaemonPolicyRequest.self, from: body)
                try controller.switchPolicy(req.policy)
                if let data = try? encoder.encode(controller.status()) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/rules"):
            do {
                let req = try decoder.decode(DaemonRulesRequest.self, from: body)
                let applied = try controller.applyRulePack(req)
                sendJSON(fd, status: 200, body: Data("{\"ok\":true,\"version\":\"\(SplitRules.shared.ruleVersion)\",\"count\":\(applied)}".utf8))
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/custom-rules"):
            do {
                let req = try decoder.decode(DaemonCustomRulesRequest.self, from: body)
                controller.setCustomRules(req)
                sendJSON(fd, status: 200, body: Data("{\"ok\":true,\"count\":\(SplitRules.shared.customRuleCount)}".utf8))
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/http3"):
            do {
                let req = try decoder.decode(DaemonHTTP3Request.self, from: body)
                controller.setAllowHTTP3(req.allowHTTP3)
                sendJSON(fd, status: 200, body: Data("{\"ok\":true,\"allow_http3\":\(req.allowHTTP3 ? "true" : "false")}".utf8))
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/nodes/check"):
            do {
                let req = try decoder.decode(DaemonNodesCheckRequest.self, from: body)
                let results = controller.checkNodes(req.nodes)
                let resp = DaemonNodesCheckResponse(ok: true, results: results)
                if let data = try? encoder.encode(resp) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("GET", "/mesh"):
            if let data = try? encoder.encode(controller.meshStatus()) {
                sendJSON(fd, status: 200, body: data)
            }

        case ("POST", "/mesh/new"):
            do {
                let req = try decoder.decode(DaemonMeshNewRequest.self, from: body)
                let resp = try controller.meshNew(name: req.name)
                if let data = try? encoder.encode(resp) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/mesh/join"):
            do {
                let req = try decoder.decode(DaemonMeshJoinRequest.self, from: body)
                let snap = try controller.meshJoin(line: req.line, name: req.name)
                if let data = try? encoder.encode(snap) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/mesh/leave"):
            do {
                let req = (try? decoder.decode(DaemonMeshLeaveRequest.self, from: body)) ?? DaemonMeshLeaveRequest(sharedID: nil)
                let snap = try controller.meshLeave(sharedID: req.sharedID)
                if let data = try? encoder.encode(snap) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/mesh/ask"):
            do {
                let ask = try decoder.decode(MeshAsk.self, from: body)
                let resp = try controller.meshAsk(ask)
                if let data = try? encoder.encode(resp) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/mesh/exit"):
            do {
                let req = try decoder.decode(DaemonMeshExitRequest.self, from: body)
                let snap = try controller.meshSetExit(req.exit)
                if let data = try? encoder.encode(snap) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/mesh/find"):
            do {
                let req = try decoder.decode(DaemonMeshFindRequest.self, from: body)
                let snap = controller.meshSetFind(req.enabled)
                if let data = try? encoder.encode(snap) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/mesh/remote"):
            do {
                let req = try decoder.decode(DaemonMeshRemoteRequest.self, from: body)
                let resp = controller.meshRemote(req)
                if let data = try? encoder.encode(resp) {
                    sendJSON(fd, status: resp.ok ? 200 : 400, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        default:
            sendError(fd, status: 404, message: "not found")
        }
    }

    private func readRequest(_ fd: Int32) -> HTTPReadResult {
        var raw = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        var headerEnd: Int?
        var method = ""
        var path = "/"
        var headers: [String: [String]] = [:]
        var contentLength = 0

        let maxTotal = Self.maxHeaderBytes + Self.maxBodyBytes + 4096
        while raw.count < maxTotal {
            let n = buf.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, $0.count, 0) }
            if n < 0 {
                if errno == EINTR { continue }
                break
            }
            if n == 0 { break }
            raw.append(contentsOf: buf[0..<n])

            if headerEnd == nil {
                if let range = raw.range(of: Data("\r\n\r\n".utf8)) {
                    if range.lowerBound > Self.maxHeaderBytes {
                        return .error(status: 413, message: "headers too large")
                    }
                    headerEnd = range.upperBound
                    guard let hdrStr = String(data: raw[..<range.lowerBound], encoding: .utf8) else {
                        return .error(status: 400, message: "invalid header encoding")
                    }
                    let lines = hdrStr.components(separatedBy: "\r\n")
                    guard let firstLine = lines.first else {
                        return .error(status: 400, message: "missing request line")
                    }
                    let parts = firstLine.split(separator: " ")
                    guard parts.count >= 2 else {
                        return .error(status: 400, message: "malformed request line")
                    }
                    method = String(parts[0]).uppercased()
                    path = String(parts[1]).split(separator: "?").first.map(String.init) ?? "/"

                    var parsedCL: Int? = nil
                    for line in lines.dropFirst() where !line.isEmpty {
                        guard let colon = line.firstIndex(of: ":") else {
                            return .error(status: 400, message: "malformed header")
                        }
                        let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                        let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        guard !name.isEmpty else {
                            return .error(status: 400, message: "empty header name")
                        }
                        headers[name, default: []].append(value)

                        if name == "transfer-encoding" {
                            return .error(status: 400, message: "transfer-encoding not supported")
                        }
                        if name == "content-length" {
                            guard !value.isEmpty, value.unicodeScalars.allSatisfy({ $0.value >= 48 && $0.value <= 57 }) else {
                                return .error(status: 400, message: "invalid content-length")
                            }
                            guard let cl = Int(value), cl >= 0 else {
                                return .error(status: 413, message: "payload too large")
                            }
                            if cl > Self.maxBodyBytes {
                                return .error(status: 413, message: "payload too large")
                            }
                            if let prev = parsedCL, prev != cl {
                                return .error(status: 400, message: "conflicting content-length")
                            }
                            parsedCL = cl
                        }
                    }
                    contentLength = parsedCL ?? 0
                } else if raw.count > Self.maxHeaderBytes {
                    return .error(status: 413, message: "headers too large")
                }
            }

            if let hEnd = headerEnd, raw.count >= hEnd + contentLength {
                break
            }
        }

        if raw.isEmpty {
            return .eof
        }
        guard let hEnd = headerEnd else {
            return .error(status: 400, message: "incomplete request headers")
        }
        guard contentLength >= 0 && contentLength <= Self.maxBodyBytes else {
            return .error(status: 413, message: "payload too large")
        }
        guard raw.count >= hEnd + contentLength else {
            return .error(status: 400, message: "incomplete request body")
        }
        let body = Data(raw[hEnd..<(hEnd + contentLength)])
        return .ok(ParsedHTTPRequest(method: method, path: path, headers: headers, body: body))
    }

    private struct ErrorResponse: Encodable {
        let ok: Bool = false
        let error: String
    }

    private func sendError(_ fd: Int32, status: Int, message: String) {
        let body = (try? JSONEncoder().encode(ErrorResponse(error: message)))
            ?? Data("{\"ok\":false,\"error\":\"internal error\"}".utf8)
        sendJSON(fd, status: status, body: body)
    }

    private func sendJSON(_ fd: Int32, status: Int, body: Data) {
        let reason: String
        switch status {
        case 200: reason = "OK"
        case 400: reason = "Bad Request"
        case 401: reason = "Unauthorized"
        case 403: reason = "Forbidden"
        case 404: reason = "Not Found"
        case 413: reason = "Payload Too Large"
        default: reason = "Error"
        }
        let header = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var payload = Data(header.utf8)
        payload.append(body)
        payload.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < payload.count {
                let n = Darwin.send(fd, base.advanced(by: sent), payload.count - sent, 0)
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    break
                }
                sent += n
            }
        }
    }
}
