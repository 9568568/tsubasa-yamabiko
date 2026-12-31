// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import AppKit
import SwiftUI
import TsubasaCore
import YamabikoShared

/// Native macOS SwiftUI `Machines` (`组网机器`) view implementing v313.05 Mesh management:
/// Create / Join (`tsubasa-join:` / `tsubasa-share:`), peer status & RTT, Exit picker (`Direct` / `NAME.internal` / `BY>NAME.internal`),
/// Invite / Guest Share sheet with native CoreImage QR code, and Remote Node Inspector (connections, logs, settings, 60s trial remote update, revoke/remove).
struct MacMachinesView: View {
    @Environment(MacAppState.self) private var state
    @Environment(\.colorScheme) private var colorScheme

    @State private var newNetworkName: String = MeshDir.defaultHostName()
    @State private var joinLineInput: String = ""
    @State private var joinMachineName: String = MeshDir.defaultHostName()
    @State private var showJoinSheet: Bool = false
    @State private var showInviteSheet: Bool = false
    @State private var showShareSheet: Bool = false
    @State private var inspectingPeer: MeshPeerSnapshot? = nil
    @State private var showLeaveConfirm: Bool = false
    @State private var ownerKeyAcknowledged: Bool = false

    private var accent: Color {
        state.currentLine.accentColor(for: colorScheme)
    }

    private var mesh: MeshStatusSnapshot { state.meshStatus }
    private var isInMesh: Bool { mesh.state != "off" }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider().opacity(0.6)

            if !isInMesh && mesh.shared.isEmpty {
                onboardingView
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        if isInMesh {
                            networkSummaryCard
                            exitSelectorCard
                            peersSection
                            if !mesh.invitations.isEmpty {
                                invitationsSection
                            }
                        }
                        if !mesh.shared.isEmpty {
                            sharedByOthersSection
                        }
                    }
                    .padding(20)
                }
            }
        }
        .task {
            while !Task.isCancelled {
                await state.refreshMeshStatus()
                try? await Task.sleep(for: .seconds(2))
            }
        }
        .onChange(of: state.pendingMeshJoinLine) { _, newVal in
            if let line = newVal, !line.isEmpty {
                joinLineInput = line
                showJoinSheet = true
            }
        }
        .onAppear {
            if let line = state.pendingMeshJoinLine, !line.isEmpty {
                joinLineInput = line
                showJoinSheet = true
            }
        }
        .sheet(isPresented: $showJoinSheet) {
            MacMeshJoinSheet(initialLine: joinLineInput)
        }
        .sheet(isPresented: $showInviteSheet) {
            MacMeshInviteSheet(isShareMode: false)
        }
        .sheet(isPresented: $showShareSheet) {
            MacMeshInviteSheet(isShareMode: true)
        }
        .sheet(item: $inspectingPeer) { peer in
            MacRemoteNodeInspectorSheet(peer: peer)
        }
        .sheet(isPresented: Binding(
            get: { state.pendingOwnerKey != nil },
            set: { if !$0 { state.pendingOwnerKey = nil; ownerKeyAcknowledged = false } }
        )) {
            if let ownerKey = state.pendingOwnerKey {
                ownerKeySheet(ownerKey)
            }
        }
        .confirmationDialog("退出当前组网？", isPresented: $showLeaveConfirm) {
            Button("退出组网", role: .destructive) {
                Task { await state.leaveMeshNetwork(sharedID: nil) }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将移除本机当前组网配置。")
        }
    }

    // MARK: - Header Bar

    private var headerBar: some View {
        HStack(spacing: 10) {
            if isInMesh {
                HStack(spacing: 6) {
                    Circle()
                        .fill(statusColor)
                        .frame(width: 8, height: 8)
                    Text(mesh.selfName.isEmpty ? "组网已开启" : "\(mesh.selfName).internal")
                        .font(.subheadline.weight(.semibold))
                    if !mesh.selfInside.isEmpty {
                        Text(mesh.selfInside)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
            } else {
                Text("组网")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Toggle(isOn: Binding(
                get: { mesh.findEnabled },
                set: { val in Task { await state.setMeshFindEnabled(val) } }
            )) {
                Text("DHT 发现")
                    .font(.caption.weight(.medium))
            }
            .toggleStyle(.switch)
            .controlSize(.small)

            Button {
                Task { await state.refreshMeshStatus() }
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .help("刷新组网状态")

            Button {
                joinLineInput = ""
                showJoinSheet = true
            } label: {
                Label("加入 / 接收共享", systemImage: "link.badge.plus")
            }
            .buttonStyle(.bordered)

            if isInMesh {
                Button {
                    showShareSheet = true
                } label: {
                    Label("共享服务", systemImage: "person.2.badge.key")
                }
                .buttonStyle(.bordered)

                Button {
                    showInviteSheet = true
                } label: {
                    Label("邀请机器", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .tint(accent)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
    }

    private var statusColor: Color {
        switch mesh.state {
        case "in": return .green
        case "coming": return .orange
        case "out", "late": return .red
        default: return .secondary
        }
    }

    // MARK: - Onboarding View

    private var onboardingView: some View {
        ScrollView {
            VStack(spacing: 18) {
                HStack(alignment: .top, spacing: 16) {
                    // Card 1: Create new network
                    VStack(alignment: .leading, spacing: 12) {
                        Label("创建新组网", systemImage: "plus.circle.fill")
                            .font(.headline)
                            .foregroundStyle(accent)
                        VStack(alignment: .leading, spacing: 4) {
                            Text("\(MeshCert.sanitizeName(newNetworkName)).internal")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            TextField("本机名称", text: $newNetworkName)
                                .textFieldStyle(.roundedBorder)
                        }
                        Spacer(minLength: 8)
                        Button {
                            Task { await state.createMeshNetwork(name: newNetworkName) }
                        } label: {
                            Text("创建")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(accent)
                        .disabled(state.isMeshBusy)
                    }
                    .padding(18)
                    .frame(maxWidth: .infinity, minHeight: 196, alignment: .topLeading)
                    .background(cardBackground)

                    // Card 2: Join or accept share
                    VStack(alignment: .leading, spacing: 12) {
                        Label("加入或接收共享", systemImage: "qrcode.viewfinder")
                            .font(.headline)
                        TextField("tsubasa-join:... 或 tsubasa-share:...", text: $joinLineInput, axis: .vertical)
                            .lineLimit(2...4)
                            .textFieldStyle(.roundedBorder)
                            .font(.caption.monospaced())
                        TextField("本机名称", text: $joinMachineName)
                            .textFieldStyle(.roundedBorder)
                        HStack(spacing: 8) {
                            Button("粘贴") {
                                if let p = MeshClipboard.paste() {
                                    joinLineInput = MeshText.extractJoinOrShare(p)
                                }
                            }
                            .buttonStyle(.bordered)
                            Button {
                                Task {
                                    let ok = await state.joinMeshNetwork(line: MeshText.extractJoinOrShare(joinLineInput), name: joinMachineName)
                                    if ok { joinLineInput = "" }
                                }
                            } label: {
                                Text(MeshText.isShare(joinLineInput) ? "接收共享" : "加入")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(accent)
                            .disabled(state.isMeshBusy || !MeshText.isJoinOrShare(joinLineInput))
                        }
                    }
                    .padding(18)
                    .frame(maxWidth: .infinity, minHeight: 196, alignment: .topLeading)
                    .background(cardBackground)
                }
                .frame(maxWidth: 760)
            }
            .padding(24)
            .frame(maxWidth: .infinity)
        }
    }

    // MARK: - Active Mesh Cards

    private var networkSummaryCard: some View {
        let activeNodes = mesh.nodes.filter { !$0.isRevoked }
        let onlinePeers = activeNodes.filter { !$0.isSelf && $0.online }.count
        let totalPeers = activeNodes.filter { !$0.isSelf }.count
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(mesh.selfName.isEmpty ? "本机" : "\(mesh.selfName).internal")
                            .font(.headline)
                        Text(stateBadgeText)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(statusColor.opacity(0.15), in: Capsule())
                            .foregroundStyle(statusColor)
                    }
                    HStack(spacing: 12) {
                        if !mesh.selfInside.isEmpty {
                            Label(mesh.selfInside, systemImage: "network")
                        }
                        Label("在线 \(onlinePeers) / \(totalPeers)", systemImage: "desktopcomputer")
                        if mesh.handedOnBytes > 0 {
                            Label("中继 \(Formatters.bytes(mesh.handedOnBytes))", systemImage: "arrow.triangle.branch")
                        }
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                Spacer()
                Button("退出组网", role: .destructive) {
                    showLeaveConfirm = true
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            if mesh.state == "coming", let reason = MeshDiagnosticText.lostReason(mesh.selfLost) {
                Label(reason, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        }
        .padding(14)
        .background(cardBackground)
    }

    private var stateBadgeText: String {
        switch mesh.state {
        case "in": return "已入网"
        case "coming": return "入网同步中"
        case "out": return "已被吊销"
        case "late": return "邀请已过期"
        default: return "未启用"
        }
    }

    private var exitSelectorCard: some View {
        let options = MeshExitOption.buildOptions(from: mesh)
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label("出站路由", systemImage: "arrow.up.right.circle")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text(mesh.activeExit.isEmpty ? "Direct" : mesh.activeExit)
                    .font(.caption.monospaced().weight(.semibold))
                    .foregroundStyle(accent)
            }
            Picker("选择出站机器", selection: Binding(
                get: { mesh.activeExit },
                set: { newSpec in Task { await state.selectMeshExit(newSpec) } }
            )) {
                ForEach(options) { opt in
                    HStack {
                        Text(opt.title)
                        if let rtt = opt.rttMs {
                            Text("(\(Int(rtt.rounded())) ms)")
                        }
                    }
                    .tag(opt.spec)
                }
            }
            .labelsHidden()
            .pickerStyle(.menu)
        }
        .padding(14)
        .background(cardBackground)
    }

    private var peersSection: some View {
        let ownPeers = mesh.nodes.filter { !$0.isRevoked && !$0.guest }
        let guests = mesh.nodes.filter { !$0.isRevoked && $0.guest }
        return VStack(alignment: .leading, spacing: 10) {
            Text("成员机器（\(ownPeers.count)）")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)

            ForEach(ownPeers) { peer in
                peerRow(peer)
            }

            if !guests.isEmpty {
                Text("本机共享给他人（\(guests.count)）")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.top, 6)
                ForEach(guests) { g in
                    peerRow(g)
                }
            }
        }
    }

    private func peerRow(_ peer: MeshPeerSnapshot) -> some View {
        HStack(spacing: 12) {
            Circle()
                .fill(peer.online ? (peer.direct ? Color.green : Color.orange) : Color.secondary.opacity(0.4))
                .frame(width: 9, height: 9)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(peer.dnsName)
                        .font(.body.weight(.semibold))
                    if peer.isSelf {
                        badge("本机", color: accent)
                    }
                    if peer.guest {
                        badge("访客", color: .purple)
                    }
                    if peer.canExit {
                        badge("Exit", color: .blue)
                    }
                    if peer.canRelay {
                        badge("Relay", color: .teal)
                    }
                }
                HStack(spacing: 10) {
                    if !peer.inside.isEmpty {
                        Text(peer.inside).font(.caption.monospaced())
                    }
                    Text(peerStatusSummary(peer)).font(.caption)
                    if !peer.runs.isEmpty {
                        Text(peer.runs).font(.caption)
                    }
                }
                .foregroundStyle(.secondary)

                if !peer.behind.isEmpty {
                    Text("内网网段：\(peer.behind.joined(separator: ", "))")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
                if !peer.only.isEmpty {
                    Text("授权范围：\(peer.only.map { "\($0.of) \($0.what)" }.joined(separator: " · "))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer()

            if peer.online && !peer.isSelf && peer.rttMs > 0 {
                Text("\(Int(peer.rttMs.rounded())) ms")
                    .font(.caption.monospacedDigit().weight(.semibold))
                    .foregroundStyle(peer.direct ? .green : .orange)
            }

            if !peer.inside.isEmpty {
                Button {
                    MeshClipboard.copy(peer.dnsName)
                    state.showToast("已复制 \(peer.dnsName)")
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .buttonStyle(.borderless)
                .help("复制 .internal 域名")
            }

            Button {
                inspectingPeer = peer
            } label: {
                Label("详情", systemImage: "slider.horizontal.3")
                    .font(.caption)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(12)
        .background(cardBackground)
    }

    private func peerStatusSummary(_ peer: MeshPeerSnapshot) -> String {
        if peer.isSelf { return "本机" }
        guard peer.online else {
            if let reason = MeshDiagnosticText.lostReason(peer.lost) {
                return "离线 · \(reason)"
            }
            return "离线"
        }
        if peer.direct { return "直连" }
        if let via = peer.viaRelay { return "经 \(via) 中继" }
        return "中继"
    }

    private var invitationsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("待使用邀请（\(mesh.invitations.count)）")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)
            ForEach(mesh.invitations) { inv in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(inv.guest ? "访客共享" : "机器邀请（\(inv.can)）")
                                .font(.subheadline.weight(.medium))
                            if let reason = MeshDiagnosticText.lostReason(inv.lost) {
                                Text(reason)
                                    .font(.caption2)
                                    .foregroundStyle(.orange)
                            }
                        }
                        Text("\(inv.id) · 有效期至 \(inv.until)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("撤回", role: .destructive) {
                        Task {
                            _ = try? await state.performMeshAsk(MeshAsk(do: "out", who: inv.id))
                            state.showToast("已撤回邀请")
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(10)
                .background(cardBackground)
            }
        }
    }

    private var sharedByOthersSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("他人共享给本机（\(mesh.shared.count)）")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)
            ForEach(mesh.shared) { group in
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("共享组 \(group.id) · 状态：\(group.state)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("移除此共享", role: .destructive) {
                            Task { await state.leaveMeshNetwork(sharedID: group.id) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    ForEach(group.peers) { peer in
                        peerRow(peer)
                    }
                }
            }
        }
    }

    private func ownerKeySheet(_ ownerKey: String) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("保存网络根密钥", systemImage: "key.fill")
                .font(.title3.weight(.bold))
                .foregroundStyle(.orange)
            Text("仅显示一次，不会写入磁盘。")
                .font(.subheadline)
                .foregroundStyle(.secondary)

            Text(ownerKey)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))

            HStack {
                Button {
                    MeshClipboard.copy(ownerKey)
                    state.showToast("已复制网络根密钥")
                } label: {
                    Label("复制根密钥", systemImage: "doc.on.doc")
                }
                .buttonStyle(.bordered)
                Spacer()
            }

            Toggle("我已将此根密钥离线保存在本机之外的安全位置", isOn: $ownerKeyAcknowledged)
                .font(.subheadline)

            HStack {
                Spacer()
                Button("完成") {
                    state.pendingOwnerKey = nil
                    ownerKeyAcknowledged = false
                }
                .buttonStyle(.borderedProminent)
                .tint(accent)
                .disabled(!ownerKeyAcknowledged)
            }
        }
        .padding(22)
        .frame(width: 520)
    }

    private func badge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.14), in: Capsule())
            .foregroundStyle(color)
    }

    private var cardBackground: some View {
        RoundedRectangle(cornerRadius: 12, style: .continuous)
            .fill(Color.primary.opacity(colorScheme == .dark ? 0.05 : 0.035))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.5)
            )
    }
}

// MARK: - Join Sheet (`tsubasa-join:` / `tsubasa-share:`)

private struct MacMeshJoinSheet: View {
    @Environment(MacAppState.self) private var state
    @Environment(\.dismiss) private var dismiss

    @State var line: String
    @State var machineName: String = MeshDir.defaultHostName()

    init(initialLine: String) {
        self._line = State(initialValue: initialLine)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(MeshText.isShare(line) ? "接收共享" : "加入组网")
                .font(.title3.weight(.bold))
            TextEditor(text: $line)
                .font(.caption.monospaced())
                .frame(height: 84)
                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Color.secondary.opacity(0.25)))
            HStack {
                Text("本机名称")
                    .font(.subheadline)
                TextField("例如 macbook", text: $machineName)
                    .textFieldStyle(.roundedBorder)
            }
            HStack {
                Button("粘贴") {
                    if let p = MeshClipboard.paste() { line = MeshText.extractJoinOrShare(p) }
                }
                .buttonStyle(.bordered)
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(.bordered)
                Button("加入") {
                    Task {
                        if await state.joinMeshNetwork(line: MeshText.extractJoinOrShare(line), name: machineName) {
                            dismiss()
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!MeshText.isJoinOrShare(line) || state.isMeshBusy)
            }
        }
        .padding(20)
        .frame(width: 480)
    }
}

// MARK: - Invite & Guest Share Sheet with CoreImage QR Code

private struct MacMeshInviteSheet: View {
    @Environment(MacAppState.self) private var state
    @Environment(\.dismiss) private var dismiss

    let isShareMode: Bool
    @State private var roleChoice: String = "own" // "own" | "server"
    @State private var reverseAddr: String = ""
    @State private var shareTargetNode: String = ""
    @State private var shareWhat: String = ":8080"
    @State private var generatedLine: String = ""
    @State private var errorMsg: String? = nil
    @State private var isGenerating: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(isShareMode ? "共享给访客（tsubasa-share:）" : "邀请新机器（tsubasa-join:）")
                .font(.title3.weight(.bold))

            if !isShareMode {
                Picker("类型", selection: $roleChoice) {
                    Text("个人设备 (own)").tag("own")
                    Text("服务器 (server)").tag("server")
                }
                .pickerStyle(.segmented)

                if roleChoice == "server" {
                    TextField("服务器公网地址（如 203.0.113.10:15300）", text: $reverseAddr)
                        .textFieldStyle(.roundedBorder)
                }
            } else {
                let candidates = state.meshStatus.nodes.filter { !$0.isRevoked && !$0.guest }
                Picker("目标机器", selection: $shareTargetNode) {
                    ForEach(candidates) { n in
                        Text("\(n.name).internal").tag(n.name)
                    }
                }
                .onAppear {
                    if shareTargetNode.isEmpty, let first = candidates.first {
                        shareTargetNode = first.name
                    }
                }
                TextField("目标（:8096 / udp::53 / 192.168.1.5:445 / *）", text: $shareWhat)
                    .textFieldStyle(.roundedBorder)
            }

            if let errorMsg {
                Text(errorMsg)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            if !generatedLine.isEmpty {
                Divider()
                HStack(alignment: .top, spacing: 16) {
                    MeshQRCodeRenderer.qrView(for: generatedLine, size: 168)
                    VStack(alignment: .leading, spacing: 8) {
                        Text("单机有效 · 24 小时后自动过期")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Text(generatedLine)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                            .lineLimit(5)
                            .padding(8)
                            .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))

                        HStack(spacing: 8) {
                            Button {
                                MeshClipboard.copy(generatedLine)
                                state.showToast("已复制邀请链接")
                            } label: {
                                Label("复制链接", systemImage: "doc.on.doc")
                            }
                            .buttonStyle(.borderedProminent)

                            if !isShareMode && roleChoice == "server" {
                                Button {
                                    MeshClipboard.copy(MeshDiagnosticText.serverJoinCommand(line: generatedLine))
                                    state.showToast("已复制服务端加入命令")
                                } label: {
                                    Label("复制服务端命令", systemImage: "terminal")
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                    }
                }
            }

            HStack {
                Spacer()
                Button("关闭") { dismiss() }
                    .buttonStyle(.bordered)
                Button(generatedLine.isEmpty ? "生成邀请" : "重新生成") {
                    Task { await generate() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(isGenerating)
            }
        }
        .padding(20)
        .frame(width: 540)
    }

    private func generate() async {
        isGenerating = true
        errorMsg = nil
        defer { isGenerating = false }
        do {
            let ask: MeshAsk
            if isShareMode {
                let what = shareWhat.trimmingCharacters(in: .whitespacesAndNewlines)
                ask = MeshAsk(do: "share", only: [MeshGiven(of: shareTargetNode, what: what)])
            } else {
                let atList = reverseAddr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : [reverseAddr.trimmingCharacters(in: .whitespacesAndNewlines)]
                ask = MeshAsk(do: "invite", can: roleChoice, at: atList)
            }
            let ans = try await state.performMeshAsk(ask)
            generatedLine = ans.line ?? ""
        } catch {
            errorMsg = error.localizedDescription
        }
    }
}

// MARK: - Remote Node Inspector Sheet (Status, Connections, Logs, Settings, Remote Update, Revoke/Remove)

private struct MacRemoteNodeInspectorSheet: View {
    @Environment(MacAppState.self) private var state
    @Environment(\.dismiss) private var dismiss

    let peer: MeshPeerSnapshot
    @State private var tab: Int = 0
    @State private var inspect: RemoteNodeInspectSnapshot? = nil
    @State private var isLoading: Bool = false
    @State private var actionNotice: String? = nil
    @State private var showRemoveConfirm: Bool = false
    @State private var downstreamNodes: [MeshMachineRef] = []
    @State private var ownerKeyInput: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(peer.dnsName)
                        .font(.title3.weight(.bold))
                    Text("\(peer.inside) · Rank \(peer.rank) · 权限：\(peer.can.isEmpty ? "访客" : peer.can)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    Task { await loadInspect() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .disabled(isLoading)
                Button("关闭") { dismiss() }
                    .buttonStyle(.bordered)
            }

            if let actionNotice {
                Text(actionNotice)
                    .font(.caption)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.accentColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            }

            Picker("", selection: $tab) {
                Text("概览与运维").tag(0)
                Text("连接 (\(inspect?.flows.count ?? 0))").tag(1)
                Text("设置").tag(2)
                Text("日志").tag(3)
            }
            .pickerStyle(.segmented)

            Group {
                if isLoading && inspect == nil {
                    ProgressView("正在通过 tsubasa: 控制流获取远端状态…")
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    switch tab {
                    case 0: overviewTab
                    case 1: connectionsTab
                    case 2: settingsTab
                    default: logsTab
                    }
                }
            }
            .frame(minHeight: 280, maxHeight: 360)

            Divider()

            HStack {
                if !peer.isSelf && peer.sharedID == nil {
                    Button("吊销并移除机器", role: .destructive) {
                        Task { await prepareRemove() }
                    }
                    .buttonStyle(.bordered)
                }
                Spacer()
                if !peer.isSelf && peer.online && !peer.guest {
                    Button("远端重启") {
                        Task { await performRestart() }
                    }
                    .buttonStyle(.bordered)

                    Button("触发远端更新 (60s 试运行)") {
                        Task { await performRemoteUpdate() }
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
        }
        .padding(20)
        .frame(width: 640, height: 540)
        .task {
            await loadInspect()
        }
        .sheet(isPresented: $showRemoveConfirm) {
            VStack(alignment: .leading, spacing: 12) {
                Text("确认移除 \(peer.dnsName)？")
                    .font(.headline)
                if !downstreamNodes.isEmpty {
                    Text("以下由其签发的机器将在移除时被重新签发以保留在组网内：\(downstreamNodes.map(\.name).joined(separator: ", "))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                TextField("可选：若目标 Rank 不高于本机，输入 tsubasa-owner: 根密钥", text: $ownerKeyInput)
                    .textFieldStyle(.roundedBorder)
                HStack {
                    Spacer()
                    Button("取消") { showRemoveConfirm = false }
                    Button("确认吊销", role: .destructive) {
                        Task { await confirmRemove() }
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding(20)
            .frame(width: 440)
        }
    }

    private var overviewTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                if let about = inspect?.about {
                    GroupBox("程序与版本") {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("程序：\(about.program) \(about.version) (\(about.system))")
                            Text("启动于：\(about.began)\(about.onTrial ? " · 试运行中" : "")")
                            if let upd = inspect?.update, !upd.release.isEmpty {
                                Text(upd.newer ? "发现新版本：v\(upd.release)" : "已是最新：v\(upd.release)")
                                    .foregroundStyle(upd.newer ? .orange : .secondary)
                            }
                        }
                        .font(.caption.monospaced())
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                } else if let err = inspect?.error {
                    Text("远端控制流不可用：\(err)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                if let things = inspect?.things, !things.isEmpty {
                    GroupBox("发现的服务（Things）") {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(things) { th in
                                HStack {
                                    Text(":\(th.port)")
                                        .font(.caption.monospaced().weight(.semibold))
                                    Text(th.speaks ?? th.program ?? "tcp")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    if let title = th.title, !title.isEmpty {
                                        Text(title).font(.caption).lineLimit(1)
                                    }
                                    Spacer()
                                    if th.speaks == "http" || th.speaks == "https" {
                                        Button("打开") {
                                            if let url = URL(string: "\(th.speaks ?? "http")://\(peer.dnsName):\(th.port)/") {
                                                NSWorkspace.shared.open(url)
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    }
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
        }
    }

    private var connectionsTab: some View {
        List {
            if let flows = inspect?.flows, !flows.isEmpty {
                ForEach(flows) { f in
                    HStack {
                        Text("\(f.kind.uppercased()) \(f.to)")
                            .font(.caption.monospaced())
                        Spacer()
                        Text("↑\(Formatters.bytes(f.bytesFromClient)) ↓\(Formatters.bytes(f.bytesToClient))")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
            } else {
                Text("暂无活跃远端连接")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var settingsTab: some View {
        List {
            if let items = inspect?.settings?.settings, !items.isEmpty {
                ForEach(items) { item in
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text(item.name).font(.caption.monospaced().weight(.semibold))
                            Spacer()
                            Text(item.value).font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                        if !item.usage.isEmpty {
                            Text(item.usage).font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                }
            } else {
                Text("未获取到远端设置项（需 Manage 权限）")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var logsTab: some View {
        ScrollView {
            let text = (inspect?.logs ?? []).joined(separator: "\n")
            Text(text.isEmpty ? "暂无远端日志" : text)
                .font(.caption2.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
        }
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
    }

    private func loadInspect() async {
        isLoading = true
        defer { isLoading = false }
        inspect = await state.inspectMeshNode(peer.name)
    }

    private func performRemoteUpdate() async {
        actionNotice = "正在触发远端更新并等待 60 秒试运行确认…"
        do {
            let res = try await state.triggerRemoteNodeUpdate(peer.name)
            actionNotice = "远端已更新至 \(res.release.isEmpty ? "最新版" : "v\(res.release)") 并确认保留（直连：\(res.straight ? "是" : "中继")）"
            await loadInspect()
        } catch {
            actionNotice = "远端更新失败（若已重启将在 60 秒后自动回滚）：\(error.localizedDescription)"
        }
    }

    private func performRestart() async {
        do {
            try await state.restartRemoteNode(peer.name)
            actionNotice = "已发送重启指令"
        } catch {
            actionNotice = "重启失败：\(error.localizedDescription)"
        }
    }

    private func prepareRemove() async {
        if let ans = try? await state.performMeshAsk(MeshAsk(do: "with", who: peer.id)) {
            downstreamNodes = ans.with ?? []
        } else {
            downstreamNodes = []
        }
        showRemoveConfirm = true
    }

    private func confirmRemove() async {
        do {
            let stayIDs = downstreamNodes.map(\.id)
            _ = try await state.performMeshAsk(MeshAsk(do: "out", who: peer.id, stay: stayIDs, key: ownerKeyInput))
            state.showToast("已移除 \(peer.dnsName)")
            showRemoveConfirm = false
            dismiss()
        } catch {
            actionNotice = "移除失败：\(error.localizedDescription)"
            showRemoveConfirm = false
        }
    }
}
