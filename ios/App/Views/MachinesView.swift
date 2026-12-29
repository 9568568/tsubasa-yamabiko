// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import SwiftUI
import TsubasaCore
import UIKit
import YamabikoShared

/// Native iOS SwiftUI `Machines` (`机器`) view implementing v313.05 Mesh management:
/// Create / Join (`tsubasa-join:` / `tsubasa-share:` paste or URL deep-link), Peer list (`NAME.internal`, `10.x.y.z`,
/// direct/relayed status & RTT), Exit picker (`Direct` / `NAME.internal` / `BY>NAME.internal`), Invite/Share sheet
/// with CoreImage QR code, and Remote Node Inspector (connections, logs, settings, trigger remote Linux VPS update with 60s trial, revoke/remove).
struct MachinesView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme

    @State private var newNetworkName: String = MeshDir.defaultHostName()
    @State private var joinLine: String = ""
    @State private var showJoinSheet: Bool = false
    @State private var showInviteSheet: Bool = false
    @State private var showShareSheet: Bool = false
    @State private var inspectingPeer: MeshPeerSnapshot? = nil
    @State private var showLeaveConfirm: Bool = false
    @State private var ownerKeyAck: Bool = false

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    private var mesh: MeshStatusSnapshot { vpn.meshStatus }
    private var isInMesh: Bool { mesh.state != "off" }

    var body: some View {
        NavigationStack {
            Group {
                if !isInMesh && mesh.shared.isEmpty {
                    onboardingList
                } else {
                    activeMeshList
                }
            }
            .navigationTitle("机器")
            .navigationBarTitleDisplayMode(.large)
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        Task { await vpn.refreshMeshStatus() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }

                    Menu {
                        Button {
                            joinLine = ""
                            showJoinSheet = true
                        } label: {
                            Label("加入组网 / 接收共享", systemImage: "link.badge.plus")
                        }
                        if isInMesh {
                            Button {
                                showInviteSheet = true
                            } label: {
                                Label("邀请新机器", systemImage: "qrcode")
                            }
                            Button {
                                showShareSheet = true
                            } label: {
                                Label("共享给访客", systemImage: "person.2.badge.key")
                            }
                        }
                    } label: {
                        Image(systemName: "plus")
                            .font(.body.weight(.semibold))
                    }
                }
            }
            .task {
                while !Task.isCancelled {
                    await vpn.refreshMeshStatus()
                    try? await Task.sleep(for: .seconds(2))
                }
            }
            .onChange(of: vpn.pendingMeshJoinLine) { _, newLine in
                if let l = newLine, !l.isEmpty {
                    joinLine = l
                    showJoinSheet = true
                }
            }
            .onAppear {
                if newNetworkName == "iphone" || newNetworkName == "machine" {
                    newNetworkName = MeshCert.sanitizeName(UIDevice.current.name)
                }
                if let l = vpn.pendingMeshJoinLine, !l.isEmpty {
                    joinLine = l
                    showJoinSheet = true
                }
            }
            .sheet(isPresented: $showJoinSheet) {
                IOSMeshJoinSheet(initialLine: joinLine)
            }
            .sheet(isPresented: $showInviteSheet) {
                IOSMeshInviteSheet(isShareMode: false)
            }
            .sheet(isPresented: $showShareSheet) {
                IOSMeshInviteSheet(isShareMode: true)
            }
            .sheet(item: $inspectingPeer) { peer in
                IOSRemoteNodeInspectorSheet(peer: peer)
            }
            .sheet(isPresented: Binding(
                get: { vpn.pendingOwnerKey != nil },
                set: { if !$0 { vpn.pendingOwnerKey = nil; ownerKeyAck = false } }
            )) {
                if let key = vpn.pendingOwnerKey {
                    ownerKeySheet(key)
                }
            }
            .confirmationDialog("退出当前组网？", isPresented: $showLeaveConfirm) {
                Button("退出组网", role: .destructive) {
                    Task { await vpn.leaveMeshNetwork(sharedID: nil) }
                }
                Button("取消", role: .cancel) {}
            }
        }
    }

    // MARK: - Onboarding

    private var onboardingList: some View {
        List {
            Section("创建新组网") {
                TextField("\(MeshCert.sanitizeName(newNetworkName)).internal", text: $newNetworkName)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button {
                    Task { await vpn.createMeshNetwork(name: newNetworkName) }
                } label: {
                    HStack {
                        Spacer()
                        Label("创建新组网", systemImage: "plus.circle.fill")
                            .font(.body.weight(.semibold))
                        Spacer()
                    }
                }
                .foregroundStyle(accent)
                .disabled(vpn.isMeshBusy)
            }

            Section("加入或接收共享") {
                Button {
                    joinLine = ""
                    showJoinSheet = true
                } label: {
                    Label("粘贴邀请或共享链接", systemImage: "link.badge.plus")
                }
            }
        }
        .listStyle(.insetGrouped)
    }

    // MARK: - Active Mesh

    private var activeMeshList: some View {
        let options = MeshExitOption.buildOptions(from: mesh)
        let ownPeers = mesh.nodes.filter { !$0.isRevoked && !$0.guest }
        let guests = mesh.nodes.filter { !$0.isRevoked && $0.guest }

        return List {
            if isInMesh {
                Section("本机与组网") {
                    HStack {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(mesh.selfName.isEmpty ? "本机" : "\(mesh.selfName).internal")
                                .font(.headline)
                            Text(mesh.selfInside.isEmpty ? "同步中…" : mesh.selfInside)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(meshStateLabel)
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background((mesh.state == "in" ? Color.green : Color.orange).opacity(0.15), in: Capsule())
                            .foregroundStyle(mesh.state == "in" ? .green : .orange)
                    }

                    if mesh.state == "coming", let reason = MeshDiagnosticText.lostReason(mesh.selfLost) {
                        Label(reason, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }

                    Picker("出站路由", selection: Binding(
                        get: { mesh.activeExit },
                        set: { spec in Task { await vpn.selectMeshExit(spec) } }
                    )) {
                        ForEach(options) { opt in
                            Text(opt.title).tag(opt.spec)
                        }
                    }

                    Toggle("DHT 发现", isOn: Binding(
                        get: { mesh.findEnabled },
                        set: { val in Task { await vpn.setMeshFindEnabled(val) } }
                    ))
                }

                Section("成员机器（\(ownPeers.count)）") {
                    ForEach(ownPeers) { peer in
                        peerRow(peer)
                    }
                }

                if !guests.isEmpty {
                    Section("本机共享给他人（\(guests.count)）") {
                        ForEach(guests) { g in
                            peerRow(g)
                        }
                    }
                }

                if !mesh.invitations.isEmpty {
                    Section("待使用邀请（\(mesh.invitations.count)）") {
                        ForEach(mesh.invitations) { inv in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(inv.guest ? "访客共享" : "机器邀请（\(inv.can)）")
                                        .font(.subheadline.weight(.medium))
                                    if let reason = MeshDiagnosticText.lostReason(inv.lost) {
                                        Text(reason)
                                            .font(.caption2)
                                            .foregroundStyle(.orange)
                                    }
                                    Text("至 \(inv.until)")
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button("撤回", role: .destructive) {
                                    Task {
                                        _ = try? await vpn.performMeshAsk(MeshAsk(do: "out", who: inv.id))
                                        vpn.showToast("已撤回邀请")
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                    }
                }
            }

            if !mesh.shared.isEmpty {
                ForEach(mesh.shared) { group in
                    Section {
                        ForEach(group.peers) { peer in
                            peerRow(peer)
                        }
                        Button("移除此共享", role: .destructive) {
                            Task { await vpn.leaveMeshNetwork(sharedID: group.id) }
                        }
                    } header: {
                        Text("他人共享（\(group.id)）")
                    }
                }
            }

            if isInMesh {
                Section {
                    Button("退出当前组网", role: .destructive) {
                        showLeaveConfirm = true
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable {
            await vpn.refreshMeshStatus()
        }
    }

    private func peerRow(_ peer: MeshPeerSnapshot) -> some View {
        Button {
            inspectingPeer = peer
        } label: {
            HStack(spacing: 12) {
                Circle()
                    .fill(peer.online ? (peer.direct ? Color.green : Color.orange) : Color.secondary.opacity(0.4))
                    .frame(width: 9, height: 9)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(peer.dnsName)
                            .font(.body.weight(.semibold))
                            .foregroundStyle(.primary)
                        if peer.isSelf {
                            tag("本机", color: accent)
                        }
                        if peer.canExit {
                            tag("Exit", color: .blue)
                        }
                        if peer.canRelay {
                            tag("Relay", color: .teal)
                        }
                    }
                    HStack(spacing: 8) {
                        if !peer.inside.isEmpty {
                            Text(peer.inside).font(.caption.monospaced())
                        }
                        Text(peerStatusLabel(peer))
                            .font(.caption)
                    }
                    .foregroundStyle(.secondary)
                }

                Spacer()

                if peer.online && !peer.isSelf && peer.rttMs > 0 {
                    Text("\(Int(peer.rttMs.rounded())) ms")
                        .font(.caption.monospacedDigit().weight(.semibold))
                        .foregroundStyle(peer.direct ? .green : .orange)
                }
                Image(systemName: "chevron.right")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.tertiary)
            }
        }
    }

    private func tag(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.15), in: Capsule())
            .foregroundStyle(color)
    }

    private var meshStateLabel: String {
        switch mesh.state {
        case "in": return "已入网"
        case "coming": return "入网中"
        case "out": return "已吊销"
        case "late": return "已过期"
        default: return "未启用"
        }
    }

    private func peerStatusLabel(_ peer: MeshPeerSnapshot) -> String {
        if peer.isSelf { return "本机" }
        if !peer.online {
            if let reason = MeshDiagnosticText.lostReason(peer.lost) {
                return "离线 · \(reason)"
            }
            return "离线"
        }
        if peer.direct { return "直连" }
        return "中继\(peer.viaRelay.map { " · \($0)" } ?? "")"
    }

    private func ownerKeySheet(_ ownerKey: String) -> some View {
        NavigationStack {
            Form {
                Section {
                    Text("仅显示一次，不会写入磁盘。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Text(ownerKey)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                    Button {
                        MeshClipboard.copy(ownerKey)
                        vpn.showToast("已复制网络根密钥")
                    } label: {
                        Label("复制根密钥", systemImage: "doc.on.doc")
                    }
                } header: {
                    Text("网络根密钥（tsubasa-owner:）")
                }

                Section {
                    Toggle("我已安全备份该根密钥", isOn: $ownerKeyAck)
                }
            }
            .navigationTitle("保存根密钥")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") {
                        vpn.pendingOwnerKey = nil
                        ownerKeyAck = false
                    }
                    .disabled(!ownerKeyAck)
                }
            }
        }
    }
}

// MARK: - iOS Join Sheet

private struct IOSMeshJoinSheet: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.dismiss) private var dismiss

    @State var line: String
    @State var machineName: String = MeshDir.defaultHostName()

    init(initialLine: String) {
        self._line = State(initialValue: initialLine)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("邀请或共享链接") {
                    TextEditor(text: $line)
                        .font(.caption.monospaced())
                        .frame(minHeight: 88)
                    Button {
                        if let p = MeshClipboard.paste() {
                            line = MeshText.extractJoinOrShare(p)
                        }
                    } label: {
                        Label("从剪贴板粘贴", systemImage: "doc.on.clipboard")
                    }
                }
                Section("本机名称") {
                    TextField("例如 iphone", text: $machineName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
            }
            .onAppear {
                if machineName == "iphone" || machineName == "machine" {
                    machineName = MeshCert.sanitizeName(UIDevice.current.name)
                }
            }
            .navigationTitle(MeshText.isShare(line) ? "接收共享" : "加入组网")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("加入") {
                        Task {
                            if await vpn.joinMeshNetwork(line: MeshText.extractJoinOrShare(line), name: machineName) {
                                dismiss()
                            }
                        }
                    }
                    .disabled(!MeshText.isJoinOrShare(line) || vpn.isMeshBusy)
                }
            }
        }
    }
}

// MARK: - iOS Invite & Share Sheet with Native CoreImage QR Code

private struct IOSMeshInviteSheet: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.dismiss) private var dismiss

    let isShareMode: Bool
    @State private var roleChoice: String = "own"
    @State private var reverseAddr: String = ""
    @State private var shareTargetNode: String = ""
    @State private var shareWhat: String = ":8080"
    @State private var generatedLine: String = ""
    @State private var errorMsg: String? = nil
    @State private var isGenerating: Bool = false

    var body: some View {
        NavigationStack {
            Form {
                if !isShareMode {
                    Section("机器权限预设") {
                        Picker("类型", selection: $roleChoice) {
                            Text("个人设备 (own)").tag("own")
                            Text("服务器 (server)").tag("server")
                        }
                        .pickerStyle(.segmented)
                        if roleChoice == "server" {
                            TextField("公网地址（如 203.0.113.10:15300）", text: $reverseAddr)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }
                    }
                } else {
                    let candidates = vpn.meshStatus.nodes.filter { !$0.isRevoked && !$0.guest }
                    Section("访客共享范围") {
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
                        TextField("授权目标（:8096 / udp::53 / *）", text: $shareWhat)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                }

                Section {
                    Button {
                        Task { await generate() }
                    } label: {
                        HStack {
                            Spacer()
                            Text(generatedLine.isEmpty ? "生成一次性邀请（24h 有效）" : "重新生成")
                                .font(.body.weight(.semibold))
                            Spacer()
                        }
                    }
                    .disabled(isGenerating)
                }

                if let errorMsg {
                    Section {
                        Text(errorMsg).font(.footnote).foregroundStyle(.red)
                    }
                }

                if !generatedLine.isEmpty {
                    Section("扫码或复制邀请码") {
                        HStack {
                            Spacer()
                            MeshQRCodeRenderer.qrView(for: generatedLine, size: 190)
                            Spacer()
                        }
                        .padding(.vertical, 6)

                        Text(generatedLine)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)

                        Button {
                            MeshClipboard.copy(generatedLine)
                            vpn.showToast("已复制邀请链接")
                        } label: {
                            Label("复制链接", systemImage: "doc.on.doc")
                        }

                        if !isShareMode && roleChoice == "server" {
                            Button {
                                MeshClipboard.copy(MeshDiagnosticText.serverJoinCommand(line: generatedLine))
                                vpn.showToast("已复制服务端加入命令")
                            } label: {
                                Label("复制服务端命令", systemImage: "terminal")
                            }
                        }
                    }
                }
            }
            .navigationTitle(isShareMode ? "共享给访客" : "邀请新机器")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
            }
        }
    }

    private func generate() async {
        isGenerating = true
        errorMsg = nil
        defer { isGenerating = false }
        do {
            let ask: MeshAsk
            if isShareMode {
                ask = MeshAsk(do: "share", only: [MeshGiven(of: shareTargetNode, what: shareWhat.trimmingCharacters(in: .whitespacesAndNewlines))])
            } else {
                let atList = reverseAddr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : [reverseAddr.trimmingCharacters(in: .whitespacesAndNewlines)]
                ask = MeshAsk(do: "invite", can: roleChoice, at: atList)
            }
            let ans = try await vpn.performMeshAsk(ask)
            generatedLine = ans.line ?? ""
        } catch {
            errorMsg = error.localizedDescription
        }
    }
}

// MARK: - iOS Remote Node Inspector Sheet

private struct IOSRemoteNodeInspectorSheet: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.dismiss) private var dismiss

    let peer: MeshPeerSnapshot
    @State private var inspect: RemoteNodeInspectSnapshot? = nil
    @State private var isLoading: Bool = false
    @State private var notice: String? = nil
    @State private var showRemoveConfirm: Bool = false

    var body: some View {
        NavigationStack {
            List {
                if let notice {
                    Section {
                        Text(notice).font(.footnote)
                    }
                }

                Section("基本信息") {
                    LabeledContent("域名", value: peer.dnsName)
                    if !peer.inside.isEmpty {
                        LabeledContent("内网地址", value: peer.inside)
                    }
                    LabeledContent("权限", value: peer.can.isEmpty ? "访客" : peer.can)
                    LabeledContent("Rank", value: "\(peer.rank)")
                    if let about = inspect?.about {
                        LabeledContent("程序", value: "\(about.program) \(about.version)")
                        LabeledContent("系统", value: about.system)
                    }
                    Button {
                        MeshClipboard.copy(peer.dnsName)
                        vpn.showToast("已复制 \(peer.dnsName)")
                    } label: {
                        Label("复制 .internal 域名", systemImage: "doc.on.doc")
                    }
                }

                if let things = inspect?.things, !things.isEmpty {
                    Section("发现的服务（Things）") {
                        ForEach(things) { th in
                            HStack {
                                Text(":\(th.port)").font(.caption.monospaced().weight(.semibold))
                                Text(th.speaks ?? th.program ?? "tcp").font(.caption).foregroundStyle(.secondary)
                                Spacer()
                                if let title = th.title, !title.isEmpty {
                                    Text(title).font(.caption).lineLimit(1)
                                }
                            }
                        }
                    }
                }

                if let flows = inspect?.flows, !flows.isEmpty {
                    Section("活跃连接（\(flows.count)）") {
                        ForEach(flows.prefix(30)) { f in
                            HStack {
                                Text("\(f.kind.uppercased()) \(f.to)").font(.caption.monospaced())
                                Spacer()
                                Text("↑\(Formatters.bytes(f.bytesFromClient)) ↓\(Formatters.bytes(f.bytesToClient))")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                if let settings = inspect?.settings?.settings, !settings.isEmpty {
                    Section("远端设置（\(settings.count)）") {
                        ForEach(settings.prefix(30)) { item in
                            LabeledContent(item.name, value: item.value)
                                .font(.caption.monospaced())
                        }
                    }
                }

                if let logs = inspect?.logs, !logs.isEmpty {
                    Section("近期日志") {
                        Text(logs.suffix(25).joined(separator: "\n"))
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                    }
                }

                if !peer.isSelf && peer.online && !peer.guest {
                    Section("远端运维") {
                        Button("触发远端更新（60s 试运行确认）") {
                            Task { await performRemoteUpdate() }
                        }
                        Button("远端重启") {
                            Task { await performRestart() }
                        }
                    }
                }

                if !peer.isSelf && peer.sharedID == nil {
                    Section {
                        Button("吊销并移除该机器", role: .destructive) {
                            showRemoveConfirm = true
                        }
                    }
                }
            }
            .navigationTitle(peer.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        Task { await loadInspect() }
                    } label: {
                        if isLoading { ProgressView() } else { Image(systemName: "arrow.clockwise") }
                    }
                }
            }
            .task {
                await loadInspect()
            }
            .confirmationDialog("确认移除 \(peer.dnsName)？", isPresented: $showRemoveConfirm) {
                Button("吊销并移除", role: .destructive) {
                    Task {
                        do {
                            let withAns = try? await vpn.performMeshAsk(MeshAsk(do: "with", who: peer.id))
                            let stay = (withAns?.with ?? []).map(\.id)
                            _ = try await vpn.performMeshAsk(MeshAsk(do: "out", who: peer.id, stay: stay))
                            vpn.showToast("已移除 \(peer.dnsName)")
                            dismiss()
                        } catch {
                            notice = "移除失败：\(error.localizedDescription)"
                        }
                    }
                }
                Button("取消", role: .cancel) {}
            }
        }
    }

    private func loadInspect() async {
        isLoading = true
        defer { isLoading = false }
        inspect = await vpn.inspectMeshNode(peer.name)
    }

    private func performRemoteUpdate() async {
        notice = "正在通过 tsubasa: 触发远端更新并等待 60 秒试运行确认…"
        do {
            let res = try await vpn.triggerRemoteNodeUpdate(peer.name)
            notice = "远端已更新至 \(res.release.isEmpty ? "最新版" : "v\(res.release)") 并确认保留"
            await loadInspect()
        } catch {
            notice = "远端更新失败：\(error.localizedDescription)"
        }
    }

    private func performRestart() async {
        do {
            try await vpn.restartRemoteNode(peer.name)
            notice = "已发送重启指令"
        } catch {
            notice = "重启失败：\(error.localizedDescription)"
        }
    }
}
