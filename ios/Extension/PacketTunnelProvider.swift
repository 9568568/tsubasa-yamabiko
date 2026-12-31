import Darwin
import Foundation
import Network
import NetworkExtension
import os
import TsubasaCore

/// Pure Swift `NEPacketTunnelProvider` powered directly by `TsubasaCore`.
/// Zero Go runtime, zero CGO bridging overhead, ~6-10 MiB steady-state RSS
/// (leaving ~40+ MiB Jetsam headroom under iOS's 50 MiB extension ceiling).
public final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private static let maxWriteBatch = 32
    /// High-throughput iOS utun MTU (`4064 = 4096 - 32B` Darwin mbuf cluster sweet spot):
    /// `LocalTCPBridge` terminates TCP locally into `TsubasaStream` (which packs wire UDP within `maxWire`),
    /// giving 3.27x fewer `NEPacketTunnelFlow` XPC messages and TCP segments while `TsubasaEngine`
    /// guards non-bridged UDP/ICMP and TCP/TLS fallback at 1280B via RFC 1191 ICMP PTB & SYN MSS clamp.
    private static let iosHighSpeedUtunMTU = 4064

    private static func effectiveIOSUtunMTU(for configMTU: Int) -> Int {
        if configMTU == 1280 || configMTU <= 0 {
            return iosHighSpeedUtunMTU
        }
        return max(1200, min(4096, configMTU))
    }
    /// Pre-allocated protocol arrays for lengths `0...32` -> zero Swift Array allocations on hot packet I/O.
    private static let cachedIPv4ProtocolsByLen: [[NSNumber]] = (0...maxWriteBatch).map {
        Array(repeating: NSNumber(value: AF_INET), count: $0)
    }
    private static let cachedIPv6ProtocolsByLen: [[NSNumber]] = (0...maxWriteBatch).map {
        Array(repeating: NSNumber(value: AF_INET6), count: $0)
    }

    /// Derived dynamically from the extension's signed bundle ID (`<main>.tunnel`) so any
    /// re-signed IPA works across arbitrary Bundle IDs without hardcoded identifiers.
    private static let extensionBundleID = Bundle.main.bundleIdentifier ?? "com.theslugger.yamabiko.tunnel"
    private static let mainBundleID: String = {
        if extensionBundleID.hasSuffix(".tunnel") {
            return String(extensionBundleID.dropLast(".tunnel".count))
        }
        return extensionBundleID
    }()

    private let engine = TsubasaEngine()
    private let refuser6 = Refuser6()
    private let tunnelQueue = DispatchQueue(label: "\(mainBundleID).packet-tunnel", qos: .userInitiated, autoreleaseFrequency: .workItem)
    private let logger = Logger(subsystem: extensionBundleID, category: "PacketTunnel")
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    private let stoppingLock = OSAllocatedUnfairLock<Bool>(initialState: false)
    private let activePhysicalIfIndexLock = OSAllocatedUnfairLock<UInt32?>(initialState: nil)
    private let dnsInterceptorLock = OSAllocatedUnfairLock<PacketDNSInterceptor?>(initialState: nil)
    private let dataplaneFilterLock = OSAllocatedUnfairLock<(linkOnly: LinkOnlyFilter, allowHTTP3: Bool)>(
        initialState: (LinkOnlyFilter(tunAddrCIDR: "10.9.0.42/24"), false)
    )
    private struct ResolvedTunnelEndpoints {
        let remoteAddress: String
        let engineConfig: TunnelConfig
        let excludedV4: [String]
        let excludedV6: [String]
    }

    private var mesh: MeshManager?
    private var activeConfig: TunnelConfig?
    private var resolvedEndpoints: ResolvedTunnelEndpoints?
    private var isMeshOnlyMode: Bool = false
    private var settingsRefreshWorkItem: DispatchWorkItem?
    private var lastAppliedNetworkSettingsSig: String = ""
    private var pathObservation: NSKeyValueObservation?
    private var nwPathMonitor: NWPathMonitor?
    private var memoryPressureSource: DispatchSourceMemoryPressure?
    private var lastNWPathSig: String = ""
    private var lastNEPathSig: String = ""

    private struct ExtMeshIPCRequest: Decodable {
        let op: String
        let name: String?
        let line: String?
        let sharedID: String?
        let ask: MeshAsk?
        let exit: String?
        let findEnabled: Bool?
        let remote: ExtMeshRemoteReq?
    }

    private struct ExtMeshRemoteReq: Decodable {
        let node: String
        let action: String
        let settings: [String: String?]?
    }

    private struct ExtMeshNewReply: Encodable {
        let ok: Bool
        let key: String
        let status: MeshStatusSnapshot
    }

    private struct ExtMeshAskReply: Encodable {
        let ok: Bool
        let answer: MeshAnswer
        let status: MeshStatusSnapshot
    }

    private struct ExtMeshRemoteReply: Encodable {
        let ok: Bool
        let inspect: RemoteNodeInspectSnapshot?
        let trial: RemoteTrialResult?
        let error: String?
    }

    private struct ExtErrorReply: Encodable {
        let ok: Bool = false
        let error: String
    }

    private func updatePhysicalInterfaceIndex(from name: String?) {
        guard let name, !name.isEmpty else {
            activePhysicalIfIndexLock.withLock { $0 = nil }
            return
        }
        let idx = Darwin.if_nametoindex(name)
        activePhysicalIfIndexLock.withLock { $0 = idx > 0 ? idx : nil }
    }

    private func ensureMeshManager() -> MeshManager {
        if let existing = mesh { return existing }
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let root = appSupport.appendingPathComponent("YamabikoMesh", isDirectory: true)
        let mgr = MeshManager(
            rootURL: root,
            runsName: "yamabiko-ios 314.03",
            bindInterfaceIndex: { [weak self] in
                self?.activePhysicalIfIndexLock.withLock { $0 }
            },
            onChanged: { [weak self] in
                self?.tunnelQueue.async {
                    self?.scheduleNetworkSettingsRefresh()
                }
            }
        )
        mgr.loadAndStart()
        self.mesh = mgr
        return mgr
    }

    private func networkSettingsSignature(meshCIDRs: [String], hasActiveExit: Bool, peerEndpoints: [String]) -> String {
        let sortedCIDRs = meshCIDRs.sorted().joined(separator: ",")
        let sortedPeers = hasActiveExit ? peerEndpoints.sorted().joined(separator: ",") : ""
        let excl4 = resolvedEndpoints?.excludedV4.sorted().joined(separator: ",") ?? ""
        let excl6 = resolvedEndpoints?.excludedV6.sorted().joined(separator: ",") ?? ""
        return "\(isMeshOnlyMode)|\(hasActiveExit)|\(sortedCIDRs)|\(sortedPeers)|\(excl4)|\(excl6)"
    }

    private func scheduleNetworkSettingsRefresh() {
        settingsRefreshWorkItem?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self, !self.stoppingLock.withLock({ $0 }) else { return }
            let meshMgr = self.ensureMeshManager()
            let meshCIDRs = meshMgr.statusSnapshot().insideCIDRs
            let hasActiveExit = meshMgr.hasActiveExit
            let peerEndpoints = hasActiveExit ? meshMgr.peerEndpointIPs() : []
            let sig = self.networkSettingsSignature(
                meshCIDRs: meshCIDRs,
                hasActiveExit: hasActiveExit,
                peerEndpoints: peerEndpoints
            )
            // Avoid redundant `setTunnelNetworkSettings` calls on routine Mesh gossip ticks:
            // re-applying identical settings on iOS blinks utun & disturbs active peer sessions.
            if sig == self.lastAppliedNetworkSettingsSig {
                return
            }
            self.lastAppliedNetworkSettingsSig = sig
            if self.isMeshOnlyMode {
                let tunAddr = self.activeConfig?.tunAddr ?? "10.9.0.42/24"
                let mtu = self.activeConfig?.tunMTU ?? 1280
                let settings = self.buildMeshOnlyNetworkSettings(
                    tunAddr: tunAddr,
                    mtu: mtu,
                    meshCIDRs: meshCIDRs,
                    hasActiveExit: hasActiveExit,
                    peerEndpoints: peerEndpoints
                )
                self.setTunnelNetworkSettings(settings) { _ in }
            } else if let cfg = self.activeConfig, let resolved = self.resolvedEndpoints {
                let settings = self.buildNetworkSettings(config: cfg, resolved: resolved, meshCIDRs: meshCIDRs)
                self.setTunnelNetworkSettings(settings) { _ in }
            }
        }
        settingsRefreshWorkItem = item
        tunnelQueue.asyncAfter(deadline: .now() + .milliseconds(250), execute: item)
    }

    public override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol else {
            completionHandler(makeError(code: 1001, message: "缺少有效的隧道配置"))
            return
        }

        // Capture physical outbound interface BEFORE `ensureMeshManager()` opens the UDP MeshDoor
        // so `IP_BOUND_IF` pins Mesh/DHT traffic to en0/pdp_ip0 from the very first packet!
        let initialPhysIf = probeInitialPhysicalInterfaceName()
        updatePhysicalInterfaceIndex(from: initialPhysIf)
        self.lastAppliedNetworkSettingsSig = ""

        let meshOnly = (proto.providerConfiguration?["mesh_only"] as? Bool) ?? false
        let meshMgr = ensureMeshManager()
        let meshCIDRs = meshMgr.statusSnapshot().insideCIDRs

        if meshOnly {
            let tunAddr = (proto.providerConfiguration?["tun_addr"] as? String) ?? "10.9.0.42/24"
            let mtu = 1280
            let hasActiveExit = meshMgr.hasActiveExit
            let peerEndpoints = hasActiveExit ? meshMgr.peerEndpointIPs() : []
            let settings = buildMeshOnlyNetworkSettings(
                tunAddr: tunAddr,
                mtu: mtu,
                meshCIDRs: meshCIDRs,
                hasActiveExit: hasActiveExit,
                peerEndpoints: peerEndpoints
            )
            self.isMeshOnlyMode = true
            self.activeConfig = TunnelConfig(name: "Mesh", server: "", pskHex: "", tunAddr: tunAddr, tunMTU: mtu)
            self.lastAppliedNetworkSettingsSig = networkSettingsSignature(
                meshCIDRs: meshCIDRs,
                hasActiveExit: hasActiveExit,
                peerEndpoints: peerEndpoints
            )
            setTunnelNetworkSettings(settings) { [weak self] error in
                guard let self else { return }
                if let error {
                    completionHandler(error)
                    return
                }
                self.stoppingLock.withLock { $0 = false }
                self.tunnelQueue.async { [weak self] in
                    guard let self else {
                        completionHandler(NSError(domain: "YamabikoTunnel", code: 1004, userInfo: [NSLocalizedDescriptionKey: "隧道已停止"]))
                        return
                    }
                    self.dataplaneFilterLock.withLock {
                        $0 = (LinkOnlyFilter(tunAddrCIDR: tunAddr), false)
                    }
                    let tunIP = tunAddr.split(separator: "/").first.map(String.init) ?? "10.9.0.42"
                    let vdns = SplitRules.virtualDNSIP(for: tunAddr)
                    meshMgr.attachTUN(adapterIP: tunIP, mtu: mtu, virtualDNSIP: vdns) { [weak self] pkts in
                        guard let self else { return }
                        let interceptor = self.dnsInterceptorLock.withLock { $0 }
                        let delivered = interceptor?.interceptInbound(pkts) ?? pkts
                        self.writePacketsToFlow(delivered)
                    }
                    let interceptor = PacketDNSInterceptor(
                        virtualDNS: vdns,
                        remoteDNS: "1.1.1.1",
                        strictPrivacyDNS: false,
                        suppressHTTPSSVCB: true,
                        internalResolver: { qname in
                            meshMgr.resolveInternalIPv4(qname)
                        },
                        sendToTunnel: { pkt in
                            _ = meshMgr.routeTunnelDNSQueryOverExit(pkt)
                        },
                        deliverToTUN: { [weak self] pkts in
                            self?.writePacketsToFlow(pkts)
                        }
                    )
                    let prevInt = self.dnsInterceptorLock.withLock { cur -> PacketDNSInterceptor? in
                        let old = cur; cur = interceptor; return old
                    }
                    prevInt?.stop()
                    self.startObservingMemoryPressure()
                    self.startObservingDefaultPath()
                    self.startReadingPackets()
                    completionHandler(nil)
                }
            }
            return
        }

        guard let configJSON = proto.providerConfiguration?["config"] as? String,
              let configData = configJSON.data(using: .utf8),
              let config = try? decoder.decode(TunnelConfig.self, from: configData) else {
            completionHandler(makeError(code: 1001, message: "缺少有效的隧道配置"))
            return
        }

        guard let endpoint = ServerEndpoint.parse(config.server) else {
            completionHandler(makeError(code: 1003, message: "服务器地址格式无效"))
            return
        }

        // Apply any cached/updated rule pack and custom domain overrides passed from the Main App before building routes.
        if let rulesB64 = proto.providerConfiguration?["rules_b64"] as? String, !rulesB64.isEmpty {
            let rulesVer = (proto.providerConfiguration?["rules_ver"] as? String) ?? ""
            _ = SplitRules.shared.applyPackedBase64(rulesB64, version: rulesVer)
        }
        SplitRules.shared.setCustomRules(
            config.customRules,
            legacyDirect: config.customDirectDomains,
            legacyProxy: config.customProxyDomains
        )

        engine.setOutboundInterface(name: initialPhysIf)

        guard let resolved = resolveTunnelEndpoints(config: config, endpoint: endpoint) else {
            completionHandler(makeError(code: 1005, message: "无法解析服务器域名：\(endpoint.host)"))
            return
        }

        self.isMeshOnlyMode = false
        self.activeConfig = config
        self.resolvedEndpoints = resolved
        self.lastAppliedNetworkSettingsSig = networkSettingsSignature(
            meshCIDRs: meshCIDRs,
            hasActiveExit: meshMgr.hasActiveExit,
            peerEndpoints: meshMgr.hasActiveExit ? meshMgr.peerEndpointIPs() : []
        )
        let settings = buildNetworkSettings(config: config, resolved: resolved, meshCIDRs: meshCIDRs)
        logger.info("startTunnel server=\(config.server, privacy: .private) remote=\(resolved.remoteAddress, privacy: .private) physIf=\(initialPhysIf ?? "auto", privacy: .public) exclV4=\(resolved.excludedV4.count) exclV6=\(resolved.excludedV6.count) tun=\(config.tunAddr, privacy: .public) mtu=\(config.tunMTU) policy=\(config.routingPolicy, privacy: .public)")

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            if let error {
                self.logger.error("setTunnelNetworkSettings failed: \(error.localizedDescription, privacy: .public)")
                completionHandler(error)
                return
            }

            self.stoppingLock.withLock { $0 = false }

            self.tunnelQueue.async { [weak self] in
                guard let self else {
                    completionHandler(NSError(domain: "YamabikoTunnel", code: 1004, userInfo: [NSLocalizedDescriptionKey: "隧道已停止"]))
                    return
                }
                do {
                    let prevInt = self.dnsInterceptorLock.withLock { cur -> PacketDNSInterceptor? in
                        let old = cur
                        cur = nil
                        return old
                    }
                    prevInt?.stop()

                    self.dataplaneFilterLock.withLock {
                        $0 = (LinkOnlyFilter(tunAddrCIDR: config.tunAddr), config.allowHTTP3)
                    }

                    let tunIP = config.tunAddr.split(separator: "/").first.map(String.init) ?? "10.9.0.42"
                    let vdns = SplitRules.virtualDNSIP(for: config.tunAddr)
                    meshMgr.attachTUN(adapterIP: tunIP, mtu: resolved.engineConfig.tunMTU, virtualDNSIP: vdns) { [weak self] pkts in
                        guard let self else { return }
                        let interceptor = self.dnsInterceptorLock.withLock { $0 }
                        let delivered = interceptor?.interceptInbound(pkts) ?? pkts
                        self.writePacketsToFlow(delivered)
                    }

                    if config.isRuleMode || meshMgr.isActive {
                        let remoteDNS = config.dns.first ?? "1.1.1.1"
                        var bypassHosts: [String] = [endpoint.host]
                        for extra in config.also {
                            if let extraEP = ServerEndpoint.parseWithDefaultPort(extra, defaultPort: endpoint.port) {
                                bypassHosts.append(extraEP.host)
                            }
                        }
                        let interceptor = PacketDNSInterceptor(
                            virtualDNS: vdns,
                            remoteDNS: remoteDNS,
                            strictPrivacyDNS: config.strictPrivacyDNS,
                            suppressHTTPSSVCB: !config.allowHTTP3,
                            bypassDomains: bypassHosts,
                            internalResolver: { qname in
                                meshMgr.resolveInternalIPv4(qname)
                            },
                            sendToTunnel: { [weak self] pkt in
                                if meshMgr.hasActiveExit {
                                    _ = meshMgr.routeTunnelDNSQueryOverExit(pkt)
                                } else {
                                    self?.engine.pushPackets([pkt])
                                }
                            },
                            deliverToTUN: { [weak self] pkts in
                                self?.writePacketsToFlow(pkts)
                            }
                        )
                        self.dnsInterceptorLock.withLock { $0 = interceptor }
                    }

                    try self.engine.start(config: resolved.engineConfig) { [weak self] packets in
                        guard let self else { return }
                        let interceptor = self.dnsInterceptorLock.withLock { $0 }
                        let delivered = interceptor?.interceptInbound(packets) ?? packets
                        self.writePacketsToFlow(delivered)
                    }
                    self.startObservingMemoryPressure()
                    self.startObservingDefaultPath()
                    self.startReadingPackets()
                    completionHandler(nil)
                } catch {
                    self.logger.error("engine.start failed: \(error.localizedDescription, privacy: .public)")
                    completionHandler(self.makeError(code: 1002, message: error.localizedDescription))
                }
            }
        }
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("stopTunnel reason=\(reason.rawValue)")
        stoppingLock.withLock { $0 = true }
        let oldInt = dnsInterceptorLock.withLock { cur -> PacketDNSInterceptor? in
            let old = cur
            cur = nil
            return old
        }
        oldInt?.stop()
        pathObservation?.invalidate()
        pathObservation = nil
        nwPathMonitor?.cancel()
        nwPathMonitor = nil
        memoryPressureSource?.cancel()
        memoryPressureSource = nil
        lastNWPathSig = ""
        lastNEPathSig = ""

        tunnelQueue.async { [weak self] in
            self?.settingsRefreshWorkItem?.cancel()
            self?.settingsRefreshWorkItem = nil
            self?.lastAppliedNetworkSettingsSig = ""
            self?.mesh?.stop()
            self?.mesh = nil
            self?.resolvedEndpoints = nil
            self?.engine.setOutboundInterface(name: nil)
            self?.engine.stop()
            completionHandler()
        }
    }

    public override func sleep(completionHandler: @escaping () -> Void) {
        tunnelQueue.async { [weak self] in
            self?.engine.handleSleep()
            completionHandler()
        }
    }

    public override func wake() {
        tunnelQueue.async { [weak self] in
            self?.engine.handleWake()
        }
    }

    /// Split lightweight IPC:
    /// - `"status"` (or empty): compact `TelemetrySnapshot` JSON (~400 B, no log array)
    /// - `"logs"`: `LogsSnapshot` JSON (fetched on-demand when Diagnostics Logs is opened)
    public override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let completionHandler else { return }
        if let first = messageData.first, first == UInt8(ascii: "{") {
            if let req = try? decoder.decode(ExtMeshIPCRequest.self, from: messageData), req.op == "remote" {
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    guard let self else { completionHandler(nil); return }
                    let resp = self.handleMeshIPC(messageData)
                    completionHandler(resp)
                }
                return
            }
            tunnelQueue.async { [weak self] in
                guard let self else { completionHandler(nil); return }
                let resp = self.handleMeshIPC(messageData)
                completionHandler(resp)
            }
            return
        }
        let cmd = String(data: messageData, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased() ?? "status"

        tunnelQueue.async { [weak self] in
            guard let self else {
                completionHandler(nil)
                return
            }
            if cmd == "logs" {
                let data = try? self.encoder.encode(self.engine.logsSnapshot())
                completionHandler(data)
            } else {
                let data = try? self.encoder.encode(self.engine.telemetrySnapshot())
                completionHandler(data)
            }
        }
    }

    private func handleMeshIPC(_ payload: Data) -> Data? {
        guard let req = try? decoder.decode(ExtMeshIPCRequest.self, from: payload) else {
            return try? encoder.encode(ExtErrorReply(error: "invalid mesh IPC request"))
        }
        let mgr = ensureMeshManager()
        do {
            switch req.op {
            case "status":
                return try? encoder.encode(mgr.statusSnapshot())
            case "new":
                let key = try mgr.createNetwork(name: req.name ?? "")
                scheduleNetworkSettingsRefresh()
                return try? encoder.encode(ExtMeshNewReply(ok: true, key: key, status: mgr.statusSnapshot()))
            case "join":
                try mgr.join(line: req.line ?? "", name: req.name ?? "")
                scheduleNetworkSettingsRefresh()
                return try? encoder.encode(mgr.statusSnapshot())
            case "leave":
                try mgr.leave(sharedID: req.sharedID)
                scheduleNetworkSettingsRefresh()
                return try? encoder.encode(mgr.statusSnapshot())
            case "ask":
                guard let ask = req.ask else { throw MeshError.invalidAsk("missing ask payload") }
                let ans = try mgr.doAsk(ask)
                scheduleNetworkSettingsRefresh()
                return try? encoder.encode(ExtMeshAskReply(ok: true, answer: ans, status: mgr.statusSnapshot()))
            case "exit":
                try mgr.selectExit(req.exit ?? "")
                scheduleNetworkSettingsRefresh()
                return try? encoder.encode(mgr.statusSnapshot())
            case "find":
                mgr.setFindEnabled(req.findEnabled ?? true)
                return try? encoder.encode(mgr.statusSnapshot())
            case "remote":
                guard let r = req.remote else { throw MeshError.invalidAsk("missing remote payload") }
                switch r.action.lowercased() {
                case "inspect":
                    let snap = mgr.inspectRemoteNode(nameOrID: r.node)
                    return try? encoder.encode(ExtMeshRemoteReply(ok: snap.error == nil, inspect: snap, trial: nil, error: snap.error))
                case "update":
                    let trial = try mgr.triggerRemoteUpdate(nameOrID: r.node)
                    return try? encoder.encode(ExtMeshRemoteReply(ok: true, inspect: nil, trial: trial, error: nil))
                case "set":
                    let trial = try mgr.applyRemoteSettings(nameOrID: r.node, changes: r.settings ?? [:])
                    return try? encoder.encode(ExtMeshRemoteReply(ok: true, inspect: nil, trial: trial, error: nil))
                case "restart":
                    try mgr.triggerRemoteRestart(nameOrID: r.node)
                    return try? encoder.encode(ExtMeshRemoteReply(ok: true, inspect: nil, trial: nil, error: nil))
                default:
                    throw MeshError.invalidAsk("unsupported remote action")
                }
            default:
                return try? encoder.encode(ExtErrorReply(error: "unknown mesh op"))
            }
        } catch {
            return try? encoder.encode(ExtErrorReply(error: error.localizedDescription))
        }
    }

    // MARK: - Packet I/O (Direct Swift Array — Zero CGO Copy)

    private func startReadingPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            let stopping = self.stoppingLock.withLock { $0 }
            guard !stopping else { return }

            autoreleasepool {
                let (linkOnly, allowHTTP3) = self.dataplaneFilterLock.withLock { $0 }
                let refuseHTTP3 = !allowHTTP3 && self.engine.streamsAvailable
                var ipv4: [Data] = []
                var vnReplies4: [Data] = []
                var ipv6Rejects: [Data] = []
                ipv4.reserveCapacity(packets.count)
                for i in 0..<packets.count {
                    let pkt = packets[i]
                    guard linkOnly.shouldForwardOutbound(pkt) else { continue }
                    let proto = protocols[i].int32Value
                    if proto == AF_INET {
                        if refuseHTTP3, let vn = HTTP3Refuser.refuse(pkt) {
                            vnReplies4.append(vn)
                        } else {
                            ipv4.append(pkt)
                        }
                    } else if proto == AF_INET6 {
                        if let reply = self.refuser6.refuse(pkt) {
                            ipv6Rejects.append(reply)
                        }
                    }
                }
                if !vnReplies4.isEmpty {
                    self.writePacketsToFlow(vnReplies4)
                }
                if !ipv6Rejects.isEmpty {
                    let count6 = ipv6Rejects.count
                    let protos = count6 <= Self.maxWriteBatch
                        ? Self.cachedIPv6ProtocolsByLen[count6]
                        : Array(repeating: NSNumber(value: AF_INET6), count: count6)
                    self.packetFlow.writePackets(ipv6Rejects, withProtocols: protos)
                }
                if !ipv4.isEmpty {
                    let routeMeshExit = self.mesh?.hasActiveExit ?? false
                    let afterMesh = self.mesh?.interceptTUNOutbound(ipv4, routeExit: routeMeshExit) ?? ipv4
                    if !afterMesh.isEmpty {
                        let interceptor = self.dnsInterceptorLock.withLock { $0 }
                        let forward = interceptor?.interceptOutbound(afterMesh) ?? afterMesh
                        if !forward.isEmpty && !self.isMeshOnlyMode && !routeMeshExit {
                            self.engine.pushPackets(forward)
                        }
                    }
                }
            }
            self.startReadingPackets()
        }
    }

    private func writePacketsToFlow(_ packets: [Data]) {
        let count = packets.count
        guard count > 0 else { return }
        let stopping = stoppingLock.withLock { $0 }
        guard !stopping else { return }

        autoreleasepool {
            if count <= Self.maxWriteBatch {
                packetFlow.writePackets(packets, withProtocols: Self.cachedIPv4ProtocolsByLen[count])
            } else {
                var offset = 0
                while offset < count {
                    let end = min(offset + Self.maxWriteBatch, count)
                    let chunk = Array(packets[offset..<end])
                    let n = end - offset
                    packetFlow.writePackets(chunk, withProtocols: Self.cachedIPv4ProtocolsByLen[n])
                    offset = end
                }
            }
        }
    }

    /// Listens to iOS Jetsam memory pressure events (`.warning` / `.critical`) and proactively
    /// sheds idle stream/TCP buffers and DNS caches before the 50 MiB extension ceiling is reached.
    private func startObservingMemoryPressure() {
        memoryPressureSource?.cancel()
        let src = DispatchSource.makeMemoryPressureSource(eventMask: [.warning, .critical], queue: tunnelQueue)
        src.setEventHandler { [weak self] in
            guard let self else { return }
            let stopping = self.stoppingLock.withLock { $0 }
            guard !stopping else { return }
            let isCritical = src.data.contains(.critical)
            self.logger.warning("memory pressure (\(isCritical ? "critical" : "warning", privacy: .public)) -> trimming caches & idle buffers")
            self.dnsInterceptorLock.withLock { $0 }?.clearCache()
            self.engine.trimMemory(aggressive: isCritical)
        }
        src.resume()
        memoryPressureSource = src
    }

    /// Performs a fast (<150ms) synchronous NWPathMonitor probe to capture the active physical
    /// interface (`en0` / `pdp_ip0`) before `setTunnelNetworkSettings` installs `utun` routes.
    private func probeInitialPhysicalInterfaceName() -> String? {
        let sem = DispatchSemaphore(value: 0)
        let box = OSAllocatedUnfairLock<String?>(initialState: nil)
        let probeQueue = DispatchQueue(label: "\(Self.mainBundleID).path-probe")
        let mon = NWPathMonitor()
        mon.pathUpdateHandler = { path in
            let name = Self.primaryPhysicalInterfaceName(from: path)
            let signaled = box.withLock { cur -> Bool in
                if cur != nil { return false }
                cur = name ?? ""
                return true
            }
            if signaled {
                mon.cancel()
                sem.signal()
            }
        }
        mon.start(queue: probeQueue)
        _ = sem.wait(timeout: .now() + .milliseconds(150))
        mon.cancel()
        let picked = box.withLock { $0 }
        return (picked?.isEmpty == false) ? picked : nil
    }

    private static func primaryPhysicalInterfaceName(from path: Network.NWPath) -> String? {
        let candidates = path.availableInterfaces.filter { $0.type != .other && $0.type != .loopback }
        // Prefer wiredEthernet / wifi / cellular in NWPath's system-ranked order.
        if let first = candidates.first(where: { $0.type == .wifi || $0.type == .cellular || $0.type == .wiredEthernet }) {
            return first.name
        }
        return candidates.first?.name
    }

    // MARK: - Wi-Fi <-> 5G Network Path Transition Observer

    private func startObservingDefaultPath() {
        // 1. Primary: NWPathMonitor detects exact interface transitions (en0 <-> pdp_ip0, Wi-Fi <-> Wi-Fi, 5G IP handoff).
        nwPathMonitor?.cancel()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            self.tunnelQueue.async {
                let stopping = self.stoppingLock.withLock { $0 }
                guard !stopping else { return }
                let physIf = Self.primaryPhysicalInterfaceName(from: path)
                let ifaces = path.availableInterfaces
                    .filter { $0.type != .other && $0.type != .loopback }
                    .map { "\($0.name):\($0.type)" }
                    .joined(separator: ",")
                let sig = "\(path.status)|\(path.isExpensive)|\(ifaces)"
                let prev = self.lastNWPathSig
                self.lastNWPathSig = sig
                if path.status == .satisfied {
                    self.updatePhysicalInterfaceIndex(from: physIf)
                    self.engine.setOutboundInterface(name: physIf)
                }
                guard !prev.isEmpty, prev != sig, path.status == .satisfied else { return }
                self.logger.info("NWPath changed (\(prev, privacy: .public) -> \(sig, privacy: .public), physIf=\(physIf ?? "auto", privacy: .public)) -> make-before-break reconnect")
                if !self.isMeshOnlyMode {
                    // Refresh domain-name server IPs and NAT64-synthesized IPv6 exclusions when
                    // transitioning between Wi-Fi and cellular (updating engine & TUN exclusions together).
                    if let cfg = self.activeConfig,
                       let ep = ServerEndpoint.parse(cfg.server),
                       let prevResolved = self.resolvedEndpoints,
                       let refreshed = self.resolveTunnelEndpoints(config: cfg, endpoint: ep) {
                        let endpointsChanged = refreshed.remoteAddress != prevResolved.remoteAddress
                            || refreshed.engineConfig.server != prevResolved.engineConfig.server
                            || refreshed.engineConfig.also != prevResolved.engineConfig.also
                            || Set(refreshed.excludedV4) != Set(prevResolved.excludedV4)
                            || Set(refreshed.excludedV6) != Set(prevResolved.excludedV6)
                        if endpointsChanged {
                            self.resolvedEndpoints = refreshed
                            self.engine.updateResolvedEndpoints(
                                server: refreshed.engineConfig.server,
                                also: refreshed.engineConfig.also
                            )
                            self.scheduleNetworkSettingsRefresh()
                        }
                    }
                    self.engine.handleNetworkPathChange()
                }
                self.mesh?.handleNetworkPathChange()
            }
        }
        monitor.start(queue: tunnelQueue)
        nwPathMonitor = monitor

        // 2. Secondary: NEPacketTunnelProvider defaultPath KVO catches edge transitions missed by NWPathMonitor.
        pathObservation?.invalidate()
        if let cur = defaultPath {
            lastNEPathSig = "\(cur.status.rawValue)|\(cur.isExpensive)|\(cur.isConstrained)"
        }
        pathObservation = observe(\.defaultPath, options: [.new]) { [weak self] _, change in
            guard let self, let newPath = change.newValue ?? nil else { return }
            self.tunnelQueue.async {
                let stopping = self.stoppingLock.withLock { $0 }
                guard !stopping else { return }
                let sig = "\(newPath.status.rawValue)|\(newPath.isExpensive)|\(newPath.isConstrained)"
                let prev = self.lastNEPathSig
                self.lastNEPathSig = sig
                guard !prev.isEmpty, prev != sig, newPath.status == .satisfied else { return }
                if !self.isMeshOnlyMode {
                    self.engine.handleNetworkPathChange()
                }
                self.mesh?.handleNetworkPathChange()
            }
        }
    }

    // MARK: - Virtual Interface & Routing Settings

    private func buildMeshOnlyNetworkSettings(
        tunAddr: String,
        mtu: Int,
        meshCIDRs: [String],
        hasActiveExit: Bool = false,
        peerEndpoints: [String] = []
    ) -> NEPacketTunnelNetworkSettings {
        let parts = tunAddr.split(separator: "/")
        let tunIP = parts.first.map(String.init) ?? "10.9.0.42"
        let prefixLen = parts.count == 2 ? (Int(parts[1]) ?? 24) : 24
        let tunMask = prefixToSubnetMask(prefixLen)
        let tunNet = networkAddress(ip: tunIP, mask: tunMask)

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.9.0.1")
        settings.mtu = NSNumber(value: hasActiveExit ? Self.iosHighSpeedUtunMTU : max(1200, min(1500, mtu)))

        let ipv4 = NEIPv4Settings(addresses: [tunIP], subnetMasks: [tunMask])
        var included: [NEIPv4Route] = [
            NEIPv4Route(destinationAddress: tunNet, subnetMask: tunMask),
        ]
        if hasActiveExit {
            included.insert(NEIPv4Route.default(), at: 0)
        }
        for cidr in meshCIDRs {
            let cp = cidr.split(separator: "/")
            if cp.count == 2, let pref = Int(cp[1]) {
                included.append(NEIPv4Route(destinationAddress: String(cp[0]), subnetMask: prefixToSubnetMask(pref)))
            }
        }
        ipv4.includedRoutes = included

        if hasActiveExit {
            let tunNetU32 = ipv4HostOrder(tunNet) ?? 0x0A09_0000
            var carveOuts: [(UInt32, Int)] = [(tunNetU32, prefixLen)]
            for cidr in meshCIDRs {
                let cp = cidr.split(separator: "/")
                if cp.count == 2, let ipU32 = ipv4HostOrder(String(cp[0])), let pref = Int(cp[1]), pref >= 8, pref <= 32 {
                    carveOuts.append((ipU32, pref))
                }
            }
            let privateLANs: [(UInt32, Int)] = [
                (0x7F00_0000, 8),  // 127.0.0.0/8
                (0x0A00_0000, 8),  // 10.0.0.0/8
                (0x6440_0000, 10), // 100.64.0.0/10
                (0xA9FE_0000, 16), // 169.254.0.0/16
                (0xAC10_0000, 12), // 172.16.0.0/12
                (0xC0A8_0000, 16), // 192.168.0.0/16
                (0xE000_0000, 4),  // 224.0.0.0/4
            ]
            var excluded: [NEIPv4Route] = []
            for (lanNet, lanPrefix) in privateLANs {
                var pieces: [(UInt32, Int)] = [(lanNet, lanPrefix)]
                for (cNet, cPref) in carveOuts {
                    var nextPieces: [(UInt32, Int)] = []
                    for (pNet, pPref) in pieces {
                        nextPieces.append(contentsOf: subtractCIDR(baseNet: pNet, basePrefix: pPref, excludeNet: cNet, excludePrefix: cPref))
                    }
                    pieces = nextPieces
                }
                for (subNet, subPrefix) in pieces {
                    excluded.append(NEIPv4Route(destinationAddress: ipv4String(subNet), subnetMask: prefixToSubnetMask(subPrefix)))
                }
            }
            for peerIP in peerEndpoints where isIPv4Literal(peerIP) {
                excluded.append(NEIPv4Route(destinationAddress: peerIP, subnetMask: "255.255.255.255"))
            }
            let bypass = SplitRules.shared.bypassCIDRs(maxPrefixLen: 19, maxRoutes: 1400)
            excluded.reserveCapacity(excluded.count + bypass.count)
            for cidr in bypass {
                excluded.append(NEIPv4Route(destinationAddress: cidr.addressString, subnetMask: cidr.maskString))
            }
            ipv4.excludedRoutes = excluded
        }
        settings.ipv4Settings = ipv4

        let vdns = SplitRules.virtualDNSIP(for: tunAddr)
        let dns = NEDNSSettings(servers: [vdns])
        dns.matchDomains = hasActiveExit ? [""] : ["internal"]
        dns.searchDomains = ["internal"]
        settings.dnsSettings = dns
        return settings
    }

    private func formatHostPort(_ host: String, port: UInt16) -> String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    /// Pre-resolves domain-name server endpoints BEFORE `setTunnelNetworkSettings` installs TUN routes
    /// and hijacks DNS, ensuring:
    /// 1. `NEPacketTunnelNetworkSettings(tunnelRemoteAddress:)` ALWAYS receives a valid IP literal
    ///    (iOS rejects domain hostnames in `tunnelRemoteAddress`).
    /// 2. `engine.start()` dials the resolved IP directly without deadlocking `getaddrinfo` through
    ///    a half-open TUN in Global or Rule mode, while preserving `tcpSNI` / `lookName` intact.
    private func resolveTunnelEndpoints(config: TunnelConfig, endpoint: ServerEndpoint) -> ResolvedTunnelEndpoints? {
        var excludedV4: [String] = []
        var excludedV4Set = Set<String>()
        var excludedV6: [String] = []
        var excludedV6Set = Set<String>()

        func appendV4(_ ip: String) {
            if excludedV4Set.insert(ip).inserted { excludedV4.append(ip) }
        }
        func appendV6(_ ip: String) {
            if excludedV6Set.insert(ip).inserted { excludedV6.append(ip) }
        }

        var engineCfg = config
        engineCfg.tunMTU = Self.effectiveIOSUtunMTU(for: config.tunMTU)
        let primaryIP: String
        if isIPv4Literal(endpoint.host) {
            appendV4(endpoint.host)
            // On iOS IPv6-only cellular (NAT64), getaddrinfo(ipv4_literal, AF_UNSPEC) BEFORE utun
            // starts synthesizes a carrier-specific PREF64 IPv6 address (with v4s empty).
            // Exclude it from ipv6.includedRoutes (::/0) AND pass the synthesized IPv6 to engineCfg
            // so utun's 10.9.0.42 IPv4 address cannot later trick getaddrinfo back into AF_INET.
            let (v4s, nat64V6s) = resolveEndpointLiterals(endpoint.host)
            for ip6 in nat64V6s { appendV6(ip6) }
            if v4s.isEmpty, let nat64 = nat64V6s.first {
                primaryIP = nat64
                engineCfg.server = formatHostPort(nat64, port: endpoint.port)
            } else {
                primaryIP = endpoint.host
            }
        } else if isIPv6Literal(endpoint.host) {
            primaryIP = endpoint.host
            appendV6(primaryIP)
        } else {
            let (v4s, v6s) = resolveEndpointLiterals(endpoint.host)
            for ip4 in v4s { appendV4(ip4) }
            for ip6 in v6s { appendV6(ip6) }
            if let firstV4 = v4s.first {
                primaryIP = firstV4
            } else if let firstV6 = v6s.first {
                primaryIP = firstV6
            } else {
                return nil
            }
            engineCfg.server = formatHostPort(primaryIP, port: endpoint.port)
            // Keep `lookName` empty when not explicitly set so `SiteChooser` preserves
            // automatic 29-site Akamai HTTP/3 rotation even when connecting via a domain:port!
        }

        if !config.also.isEmpty {
            var resolvedAlso: [String] = []
            resolvedAlso.reserveCapacity(config.also.count)
            for extra in config.also {
                guard let ep = ServerEndpoint.parseWithDefaultPort(extra, defaultPort: endpoint.port) else {
                    continue
                }
                if isIPv4Literal(ep.host) {
                    appendV4(ep.host)
                    let (v4s, nat64V6s) = resolveEndpointLiterals(ep.host)
                    for ip6 in nat64V6s { appendV6(ip6) }
                    if v4s.isEmpty, let nat64 = nat64V6s.first {
                        resolvedAlso.append(formatHostPort(nat64, port: ep.port))
                    } else {
                        resolvedAlso.append(formatHostPort(ep.host, port: ep.port))
                    }
                } else if isIPv6Literal(ep.host) {
                    appendV6(ep.host)
                    resolvedAlso.append(formatHostPort(ep.host, port: ep.port))
                } else {
                    let (v4s, v6s) = resolveEndpointLiterals(ep.host)
                    for ip4 in v4s { appendV4(ip4) }
                    for ip6 in v6s { appendV6(ip6) }
                    if let firstV4 = v4s.first {
                        resolvedAlso.append(formatHostPort(firstV4, port: ep.port))
                    } else if let firstV6 = v6s.first {
                        resolvedAlso.append(formatHostPort(firstV6, port: ep.port))
                    }
                }
            }
            engineCfg.also = resolvedAlso
        }

        return ResolvedTunnelEndpoints(
            remoteAddress: primaryIP,
            engineConfig: engineCfg,
            excludedV4: excludedV4,
            excludedV6: excludedV6
        )
    }

    private func buildNetworkSettings(
        config: TunnelConfig,
        resolved: ResolvedTunnelEndpoints,
        meshCIDRs: [String] = []
    ) -> NEPacketTunnelNetworkSettings {
        let parts = config.tunAddr.split(separator: "/")
        let tunIP = parts.first.map(String.init) ?? "10.9.0.42"
        let prefixLen = parts.count == 2 ? (Int(parts[1]) ?? 24) : 24
        let tunMask = prefixToSubnetMask(prefixLen)
        let tunNet = networkAddress(ip: tunIP, mask: tunMask)
        let mtu = Self.effectiveIOSUtunMTU(for: config.tunMTU)
        let dnsServers = config.dns.isEmpty ? ["1.1.1.1", "8.8.8.8"] : config.dns

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: resolved.remoteAddress)
        settings.mtu = NSNumber(value: mtu)

        let ipv4 = NEIPv4Settings(addresses: [tunIP], subnetMasks: [tunMask])
        var included: [NEIPv4Route] = [
            NEIPv4Route.default(),
            NEIPv4Route(destinationAddress: tunNet, subnetMask: tunMask),
        ]
        for cidr in meshCIDRs {
            let cp = cidr.split(separator: "/")
            if cp.count == 2, let pref = Int(cp[1]) {
                included.append(NEIPv4Route(destinationAddress: String(cp[0]), subnetMask: prefixToSubnetMask(pref)))
            }
        }
        ipv4.includedRoutes = included

        // Keep loopback, LAN, link-local, and VPS endpoint outside the tunnel to prevent routing loops.
        // Subtract `tunNet/prefixLen` (and active Mesh `10.a.b.c/32` routes!) cleanly out of `10.0.0.0/8`.
        let tunNetU32 = ipv4HostOrder(tunNet) ?? 0x0A09_0000
        var carveOuts: [(UInt32, Int)] = [(tunNetU32, prefixLen)]
        for cidr in meshCIDRs {
            let cp = cidr.split(separator: "/")
            if cp.count == 2, let netU32 = ipv4HostOrder(String(cp[0])), let p = Int(cp[1]) {
                carveOuts.append((netU32, p))
            }
        }
        let privateLANs: [(UInt32, Int)] = [
            (0x7F00_0000, 8),  // 127.0.0.0/8
            (0x0A00_0000, 8),  // 10.0.0.0/8
            (0x6440_0000, 10), // 100.64.0.0/10 (RFC 6598 Cellular CGNAT, matching Android)
            (0xA9FE_0000, 16), // 169.254.0.0/16
            (0xAC10_0000, 12), // 172.16.0.0/12
            (0xC0A8_0000, 16), // 192.168.0.0/16
            (0xE000_0000, 4),  // 224.0.0.0/4 multicast (linkOnly)
        ]
        var excluded: [NEIPv4Route] = []
        for (lanNet, lanPrefix) in privateLANs {
            var pieces: [(UInt32, Int)] = [(lanNet, lanPrefix)]
            for (cNet, cPref) in carveOuts {
                var nextPieces: [(UInt32, Int)] = []
                for (pNet, pPref) in pieces {
                    nextPieces.append(contentsOf: subtractCIDR(baseNet: pNet, basePrefix: pPref, excludeNet: cNet, excludePrefix: cPref))
                }
                pieces = nextPieces
            }
            for (subNet, subPrefix) in pieces {
                excluded.append(NEIPv4Route(destinationAddress: ipv4String(subNet), subnetMask: prefixToSubnetMask(subPrefix)))
            }
        }
        for ip4 in resolved.excludedV4 {
            excluded.append(NEIPv4Route(destinationAddress: ip4, subnetMask: "255.255.255.255"))
        }
        let excludedV6Hosts = Set(resolved.excludedV6)
        if config.isRuleMode {
            // Zero-false-positive <= /19 prefix subset (~1,357 routes, 98.89% China IPv4 coverage,
            // auto-guarded <= 1,400 routes) halves transient NEIPv4Route ObjC heap & XPC refresh cost
            // vs <= /22 while keeping iOS NEPacketTunnelProvider well below the 50 MiB Jetsam ceiling.
            let bypass = SplitRules.shared.bypassCIDRs(maxPrefixLen: 19, maxRoutes: 1400)
            excluded.reserveCapacity(excluded.count + bypass.count)
            for cidr in bypass {
                excluded.append(NEIPv4Route(destinationAddress: cidr.addressString, subnetMask: cidr.maskString))
            }
        }
        ipv4.excludedRoutes = excluded
        settings.ipv4Settings = ipv4

        // Claim IPv6 default route into utun and answer with instant ICMPv6 Unreachable (<1 ms)
        // so dual-stack Wi-Fi networks with blackholed/filtered IPv6 (e.g. CERNET `2001:da8::`)
        // never leak or stall Happy Eyeballs — matching Shadowrocket/Surge IPv4-tunnel behavior.
        let ipv6 = NEIPv6Settings(addresses: ["fd00:10:9::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        var excludedV6: [NEIPv6Route] = [
            NEIPv6Route(destinationAddress: "::1", networkPrefixLength: 128),
            NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
            NEIPv6Route(destinationAddress: "fc00::", networkPrefixLength: 7),
            // RFC 6052 Well-Known NAT64 & RFC 8215 Local-Use NAT64 prefixes: keep cellular
            // IPv6-only NAT64 UDP traffic outside utun so Refuser6 never blackholes tunnel peers.
            NEIPv6Route(destinationAddress: "64:ff9b::", networkPrefixLength: 96),
            NEIPv6Route(destinationAddress: "64:ff9b:1::", networkPrefixLength: 48),
        ]
        for ip6 in excludedV6Hosts.sorted() {
            excludedV6.append(NEIPv6Route(destinationAddress: ip6, networkPrefixLength: 128))
        }
        ipv6.excludedRoutes = excludedV6
        settings.ipv6Settings = ipv6

        let activeDNS = (config.isRuleMode || !meshCIDRs.isEmpty)
            ? [SplitRules.virtualDNSIP(for: config.tunAddr)]
            : dnsServers
        let dns = NEDNSSettings(servers: activeDNS)
        dns.matchDomains = [""]
        dns.searchDomains = ["internal"]
        settings.dnsSettings = dns
        return settings
    }

    private func prefixToSubnetMask(_ prefix: Int) -> String {
        let p = max(0, min(32, prefix))
        let mask: UInt32 = p == 0 ? 0 : (~UInt32(0) << UInt32(32 - p))
        return "\((mask >> 24) & 0xFF).\((mask >> 16) & 0xFF).\((mask >> 8) & 0xFF).\(mask & 0xFF)"
    }

    private func networkAddress(ip: String, mask: String) -> String {
        var ipAddr = in_addr()
        var maskAddr = in_addr()
        guard ip.withCString({ inet_pton(AF_INET, $0, &ipAddr) == 1 }),
              mask.withCString({ inet_pton(AF_INET, $0, &maskAddr) == 1 }) else {
            return "10.9.0.0"
        }
        let net = UInt32(bigEndian: ipAddr.s_addr) & UInt32(bigEndian: maskAddr.s_addr)
        return "\((net >> 24) & 0xFF).\((net >> 16) & 0xFF).\((net >> 8) & 0xFF).\(net & 0xFF)"
    }

    private func isIPv4Literal(_ s: String) -> Bool {
        var addr = in_addr()
        return s.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    private func isIPv6Literal(_ s: String) -> Bool {
        var addr = in6_addr()
        return s.withCString { inet_pton(AF_INET6, $0, &addr) == 1 }
    }

    private func resolveEndpointLiterals(_ host: String) -> ([String], [String]) {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return ([], []) }
        defer { freeaddrinfo(res) }
        var v4s: [String] = []
        var v6s: [String] = []
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let node = cur {
            if node.pointee.ai_family == AF_INET, let sa = node.pointee.ai_addr {
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    var ip = sin.pointee.sin_addr
                    if inet_ntop(AF_INET, &ip, &buf, socklen_t(buf.count)) != nil {
                        v4s.append(String(cString: buf))
                    }
                }
            } else if node.pointee.ai_family == AF_INET6, let sa = node.pointee.ai_addr {
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                    var ip = sin6.pointee.sin6_addr
                    if inet_ntop(AF_INET6, &ip, &buf, socklen_t(buf.count)) != nil {
                        v6s.append(String(cString: buf))
                    }
                }
            }
            cur = node.pointee.ai_next
        }
        return (v4s, v6s)
    }

    private func ipv4HostOrder(_ s: String) -> UInt32? {
        var addr = in_addr()
        guard s.withCString({ inet_pton(AF_INET, $0, &addr) == 1 }) else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    private func ipv4String(_ v: UInt32) -> String {
        "\((v >> 24) & 0xFF).\((v >> 16) & 0xFF).\((v >> 8) & 0xFF).\(v & 0xFF)"
    }

    private func subtractCIDR(
        baseNet: UInt32,
        basePrefix: Int,
        excludeNet: UInt32,
        excludePrefix: Int
    ) -> [(net: UInt32, prefix: Int)] {
        let baseMask: UInt32 = basePrefix == 0 ? 0 : (~UInt32(0) << UInt32(32 - basePrefix))
        let normBase = baseNet & baseMask
        guard excludePrefix > basePrefix, excludePrefix <= 32,
              (excludeNet & baseMask) == normBase else {
            return [(normBase, basePrefix)]
        }
        var out: [(UInt32, Int)] = []
        var cur = normBase
        for p in basePrefix..<excludePrefix {
            let bit: UInt32 = 1 << UInt32(31 - p)
            let exclBit = excludeNet & bit
            let sibling = cur | (exclBit == 0 ? bit : 0)
            out.append((sibling, p + 1))
            cur |= exclBit
        }
        return out
    }

    private func makeError(code: Int, message: String) -> NSError {
        NSError(domain: Self.extensionBundleID, code: code, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
