import SwiftUI
import TsubasaCore
import UIKit
import YamabikoShared

struct SettingsView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme
    @State private var themeHaptic = 0

    private var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "3.5.7"
    }

    private var totalCustomRuleCount: Int {
        vpn.config.customRules.count + vpn.config.customDirectDomains.count + vpn.config.customProxyDomains.count
    }

    var body: some View {
        NavigationStack {
            List {
                // Routing Policy
                Section {
                    Picker("分流策略", selection: Binding(
                        get: { vpn.config.routingPolicy },
                        set: { policy in
                            themeHaptic += 1
                            Task { await vpn.setRoutingPolicy(policy) }
                        }
                    )) {
                        ForEach(RoutingPolicy.allCases, id: \.self) { policy in
                            Text(policy.title).tag(policy)
                        }
                    }
                    .pickerStyle(.segmented)
                    .disabled(vpn.isBusy)

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("规则库版本")
                                .font(.subheadline)
                            Text("\(vpn.ruleVersion) · \(vpn.ruleCount) 网段 · \(SplitRules.shared.directDomainCount) 直连 / \(SplitRules.shared.proxyDomainCount) 代理域名")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            Task { await vpn.refreshRules(silent: false) }
                        } label: {
                            if vpn.isUpdatingRules {
                                ProgressView()
                            } else {
                                Text("立即更新")
                            }
                        }
                        .disabled(vpn.isUpdatingRules)
                    }

                    if vpn.config.routingPolicy == .rule {
                        NavigationLink {
                            CustomDomainRulesView()
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("自定义规则与试测")
                                        .font(.subheadline)
                                    Text(totalCustomRuleCount > 0 ? "已启用 \(totalCustomRuleCount) 条自定义规则" : "支持直连、代理、拦截与试测")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                            }
                        }

                        Toggle("严格隐私 DNS", isOn: Binding(
                            get: { vpn.config.strictPrivacyDNS },
                            set: { enabled in Task { await vpn.setStrictPrivacyDNS(enabled) } }
                        ))
                        .font(.subheadline)
                        .disabled(vpn.isBusy)
                    }

                    Toggle("允许 HTTP/3 (QUIC)", isOn: Binding(
                        get: { vpn.config.allowHTTP3 },
                        set: { allow in Task { await vpn.setAllowHTTP3(allow) } }
                    ))
                    .font(.subheadline)
                    .disabled(vpn.isBusy)
                } header: {
                    Text("分流策略")
                }

                // Appearance & Shinkansen Theme
                Section("外观与主题") {
                    Picker("显示模式", selection: Binding(
                        get: { vpn.config.look.appearance },
                        set: { vpn.setAppearance($0) }
                    )) {
                        ForEach(AppearancePreference.allCases, id: \.self) { mode in
                            Text(mode.title).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)

                    LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                        ForEach(ShinkansenLine.all) { line in
                            let selected = vpn.config.look.line == line.id
                            let lineColor = line.accentColor(for: colorScheme)
                            Button {
                                themeHaptic += 1
                                vpn.setShinkansenLine(line.id)
                            } label: {
                                HStack(spacing: 8) {
                                    Circle()
                                        .fill(lineColor)
                                        .frame(width: 10, height: 10)
                                        .overlay(Circle().stroke(lineColor.opacity(0.28), lineWidth: 4))
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(line.name)
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundStyle(.primary)
                                        Text(line.kana)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer(minLength: 0)
                                    if selected {
                                        Image(systemName: "checkmark")
                                            .font(.caption.weight(.bold))
                                            .foregroundStyle(lineColor)
                                    }
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 10)
                                .background(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .fill(selected ? lineColor.opacity(0.14) : Color(uiColor: .tertiarySystemGroupedBackground))
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .strokeBorder(selected ? lineColor : Color.clear, lineWidth: 1.2)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.vertical, 4)
                }

                // Diagnostics Section (Logs fetched strictly on-demand!)
                Section("运行诊断") {
                    NavigationLink {
                        DiagnosticsLogsView()
                    } label: {
                        HStack {
                            Label("诊断日志", systemImage: "doc.text.magnifyingglass")
                            Spacer()
                            if let count = vpn.telemetry?.logCount, count > 0 {
                                Text("\(count) / \(vpn.logCap)")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                // Legal Notice
                Section("许可") {
                    Link(
                        "PolyForm Noncommercial 1.0.0",
                        destination: URL(string: "https://polyformproject.org/licenses/noncommercial/1.0.0")!
                    )
                    .font(.subheadline)

                    Text("Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }

                Section {
                    EmptyView()
                } footer: {
                    Text("Yamabiko v\(appVersion)")
                        .frame(maxWidth: .infinity, alignment: .center)
                        .font(.footnote)
                        .foregroundStyle(.tertiary)
                        .padding(.top, 8)
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("设置")
            .navigationBarTitleDisplayMode(.large)
            .sensoryFeedback(.selection, trigger: themeHaptic)
        }
    }
}

// MARK: - On-Demand Diagnostics Log Viewer

private struct DiagnosticsLogsView: View {
    @Environment(VPNManager.self) private var vpn

    var body: some View {
        Group {
            if vpn.logs.isEmpty {
                ContentUnavailableView(
                    "暂无诊断日志",
                    systemImage: "doc.text",
                    description: Text(vpn.isConnectedOrConnecting ? "点击右上角刷新获取最新运行记录。" : "连接隧道后将在此记录运行状态。")
                )
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 4) {
                            ForEach(Array(vpn.logs.enumerated()), id: \.offset) { idx, line in
                                Text(line)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.primary)
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .id(idx)
                            }
                        }
                        .padding(14)
                    }
                    .onAppear {
                        if !vpn.logs.isEmpty {
                            proxy.scrollTo(vpn.logs.count - 1, anchor: .bottom)
                        }
                    }
                }
            }
        }
        .background(Color(uiColor: .systemGroupedBackground))
        .navigationTitle("诊断日志")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    if !vpn.logs.isEmpty {
                        UIPasteboard.general.string = vpn.logs.joined(separator: "\n")
                        vpn.showToast("已复制 \(vpn.logs.count) 条日志")
                    }
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .disabled(vpn.logs.isEmpty)

                Button {
                    Task { await vpn.refreshLogs() }
                } label: {
                    if vpn.isLoadingLogs {
                        ProgressView()
                    } else {
                        Image(systemName: "arrow.clockwise")
                    }
                }
                .disabled(!vpn.isConnectedOrConnecting || vpn.isLoadingLogs)
            }
        }
        .task {
            await vpn.refreshLogs()
        }
    }
}

// MARK: - Unified Custom Routing Rules & Live Tester

private struct CustomDomainRulesView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.dismiss) private var dismiss
    @State private var rulesText: String = ""
    @State private var testInput: String = ""

    private var parsedPreview: (rules: [String], invalidLines: [String]) {
        SplitRules.parseRulesText(rulesText)
    }

    var body: some View {
        Form {
            Section("规则试测") {
                TextField("输入域名、URL 或 IP:端口", text: $testInput)
                    .font(.footnote.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                if !testInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    let res = SplitRules.shared.testTarget(testInput, draftRules: parsedPreview.rules)
                    let badge = res.action?.displayTitle ?? "智能"
                    let color: Color = {
                        switch res.action {
                        case .direct: return .green
                        case .proxy: return .blue
                        case .block: return .red
                        case nil: return .orange
                        }
                    }()
                    HStack(spacing: 8) {
                        Text(badge)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(color)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(color.opacity(0.14)))
                        Text(res.matchedRule)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Section {
                TextEditor(text: $rulesText)
                    .font(.footnote.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .frame(minHeight: 190)
                if !parsedPreview.invalidLines.isEmpty {
                    Text("将忽略 \(parsedPreview.invalidLines.count) 行无效格式：\(parsedPreview.invalidLines[0])")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            } header: {
                HStack {
                    Text("自定义规则（\(parsedPreview.rules.count) 条有效）")
                    Spacer()
                }
            } footer: {
                Text("每行一条：类型,目标,动作\n类型: domain / suffix / keyword / cidr / port\n动作: direct / proxy / block")
            }
        }
        .navigationTitle("分流规则与试测")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("保存") {
                    let valid = parsedPreview.rules
                    Task {
                        await vpn.setCustomRules(valid, direct: [], proxy: [])
                        dismiss()
                    }
                }
                .fontWeight(.semibold)
            }
        }
        .onAppear {
            var lines = vpn.config.customRules
            for d in vpn.config.customProxyDomains {
                let line = "suffix,\(d),proxy"
                if !lines.contains(line) { lines.append(line) }
            }
            for d in vpn.config.customDirectDomains {
                let line = "suffix,\(d),direct"
                if !lines.contains(line) { lines.append(line) }
            }
            rulesText = lines.joined(separator: "\n")
        }
    }
}
