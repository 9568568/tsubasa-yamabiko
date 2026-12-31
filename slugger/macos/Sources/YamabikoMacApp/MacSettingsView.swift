import SwiftUI
import TsubasaCore
import YamabikoShared

struct MacSettingsView: View {
    @Environment(MacAppState.self) private var state
    @Environment(\.colorScheme) private var colorScheme
    @State private var showCustomRulesSheet = false

    private var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "3.5.8"
    }

    private var customRuleCount: Int {
        state.config.customRules.count + state.config.customDirectDomains.count + state.config.customProxyDomains.count
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                appearanceCard
                proxyAndServiceCard
                diagnosticsLogsCard
                legalAttributionCard

                Text("Yamabiko v\(appVersion)")
                    .font(.footnote)
                    .foregroundStyle(.tertiary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.top, 4)
            }
            .padding(.horizontal, 20)
            .padding(.top, 14)
            .padding(.bottom, 22)
        }
        .task {
            await state.refreshLogs()
        }
        .sheet(isPresented: $showCustomRulesSheet) {
            MacCustomRulesSheet()
        }
    }

    private var appearanceCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("外观与新干线配色").font(.subheadline.weight(.semibold))
                Spacer()
                Picker("", selection: Binding(
                    get: { state.config.look.appearance },
                    set: { state.setAppearance($0) }
                )) {
                    ForEach(AppearancePreference.allCases, id: \.self) { m in
                        Text(m.title).tag(m)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 180)
            }

            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 3), spacing: 10) {
                ForEach(ShinkansenLine.all) { line in
                    let selected = state.config.look.line == line.id
                    let c = line.accentColor(for: colorScheme)
                    Button {
                        state.setShinkansenLine(line.id)
                    } label: {
                        HStack(spacing: 8) {
                            Circle()
                                .fill(c)
                                .frame(width: 10, height: 10)
                                .overlay(Circle().stroke(c.opacity(0.28), lineWidth: 4))
                            VStack(alignment: .leading, spacing: 1) {
                                Text(line.name).font(.subheadline.weight(.semibold)).foregroundStyle(.primary)
                                Text(line.kana).font(.caption2).foregroundStyle(.secondary)
                            }
                            Spacer(minLength: 0)
                            if selected {
                                Image(systemName: "checkmark").font(.caption.weight(.bold)).foregroundStyle(c)
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 9)
                        .background(RoundedRectangle(cornerRadius: 10).fill(selected ? c.opacity(0.14) : Color.primary.opacity(colorScheme == .dark ? 0.06 : 0.04)))
                        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(selected ? c : Color.clear, lineWidth: 1.2))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .macCard()
    }

    private var proxyAndServiceCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("分流规则与后台服务").font(.subheadline.weight(.semibold))

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("分流规则库").font(.caption.weight(.semibold))
                    Text("\(state.ruleVersion) · \(state.ruleCount) 条网段（每 7 天自动更新）")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    Task { await state.refreshRules(silent: false) }
                } label: {
                    if state.isUpdatingRules {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("立即更新")
                    }
                }
                .buttonStyle(.bordered)
                .tint(.primary)
                .controlSize(.small)
                .disabled(state.isUpdatingRules)
            }

            Divider()

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("自定义规则与试测").font(.caption.weight(.semibold))
                    Text(customRuleCount > 0 ? "已启用 \(customRuleCount) 条规则（domain / suffix / keyword / cidr / port）" : "支持直连、代理、拦截与即时试测")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("编辑与试测") {
                    showCustomRulesSheet = true
                }
                .buttonStyle(.bordered)
                .tint(.primary)
                .controlSize(.small)
            }

            Divider()

            Toggle("允许 HTTP/3 (QUIC)", isOn: Binding(
                get: { state.config.allowHTTP3 },
                set: { allow in Task { await state.setAllowHTTP3(allow) } }
            ))
            .font(.caption.weight(.semibold))

            Divider()

            HStack {
                HStack(spacing: 6) {
                    let needsUpdate = state.daemonOnline && state.isHelperOutdated
                    Circle()
                        .fill(needsUpdate ? Color.orange : (state.daemonOnline ? Color.green : Color.orange))
                        .frame(width: 8, height: 8)
                    Text(needsUpdate ? "后台服务待更新" : (state.daemonOnline ? "后台服务运行中" : "后台服务未安装"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button(state.isHelperOutdated ? "更新服务" : (state.daemonOnline ? "重装服务" : "安装服务")) {
                    Task { _ = await state.installHelperService() }
                }
                .buttonStyle(.bordered)
                .tint(.primary)
                .controlSize(.small)
            }
        }
        .macCard()
    }

    private var diagnosticsLogsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("诊断日志").font(.subheadline.weight(.semibold))
                    Text("最近 \(state.logs.count) / \(state.logCap) 条")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("复制") {
                    state.copyToClipboard(state.logs.joined(separator: "\n"), toast: "已复制 \(state.logs.count) 条日志")
                }
                .buttonStyle(.bordered)
                .tint(.primary)
                .controlSize(.small)
                .disabled(state.logs.isEmpty)

                Button("刷新") {
                    Task { await state.refreshLogs() }
                }
                .buttonStyle(.bordered)
                .tint(.primary)
                .controlSize(.small)
                .disabled(!state.daemonOnline || state.isLoadingLogs)
            }

            ScrollView {
                Text(state.logs.isEmpty ? "暂无诊断日志" : state.logs.joined(separator: "\n"))
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
            }
            .frame(height: 180)
            .background(RoundedRectangle(cornerRadius: 10).fill(Color(nsColor: .textBackgroundColor)))
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(.separator.opacity(0.5)))
        }
        .macCard()
    }

    private var legalAttributionCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("许可").font(.subheadline.weight(.semibold))
                Spacer()
                Link(
                    "PolyForm Noncommercial 1.0.0",
                    destination: URL(string: "https://polyformproject.org/licenses/noncommercial/1.0.0")!
                )
                .font(.caption)
            }
            Text("Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)")
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        }
        .macCard()
    }
}

private struct MacCustomRulesSheet: View {
    @Environment(MacAppState.self) private var state
    @Environment(\.dismiss) private var dismiss
    @State private var rulesText: String = ""
    @State private var testInput: String = ""

    private var parsedPreview: (rules: [String], invalidLines: [String]) {
        SplitRules.parseRulesText(rulesText)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("分流规则与试测").font(.headline)
                Spacer()
                Button("关闭") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }

            // Live Rule Tester
            VStack(alignment: .leading, spacing: 8) {
                Text("规则试测").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                HStack(spacing: 8) {
                    TextField("输入域名、URL 或 IP:端口（如 x.com / 114.114.114.114）", text: $testInput)
                        .textFieldStyle(.roundedBorder)
                        .font(.footnote.monospaced())
                }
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
                            .lineLimit(1)
                    }
                }
            }

            Divider()

            // Unified Rules Editor
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("自定义规则（每行一条：类型,目标,动作）").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    Spacer()
                    Text("\(parsedPreview.rules.count) 条有效")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Text("类型: domain / suffix / keyword / cidr / port · 动作: direct / proxy / block")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                TextEditor(text: $rulesText)
                    .font(.footnote.monospaced())
                    .frame(minHeight: 190)
                    .padding(6)
                    .background(RoundedRectangle(cornerRadius: 8).fill(Color(nsColor: .textBackgroundColor)))
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator))
                if !parsedPreview.invalidLines.isEmpty {
                    Text("忽略 \(parsedPreview.invalidLines.count) 行无效格式（例：\(parsedPreview.invalidLines[0])）")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                        .lineLimit(1)
                }
            }

            HStack {
                Button("清空") { rulesText = "" }
                    .buttonStyle(.bordered)
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(.bordered)
                Button("保存生效") {
                    let valid = parsedPreview.rules
                    Task {
                        await state.setCustomRules(valid, direct: [], proxy: [])
                        dismiss()
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(18)
        .frame(width: 520)
        .onAppear {
            var lines = state.config.customRules
            for d in state.config.customProxyDomains {
                let line = "suffix,\(d),proxy"
                if !lines.contains(line) { lines.append(line) }
            }
            for d in state.config.customDirectDomains {
                let line = "suffix,\(d),direct"
                if !lines.contains(line) { lines.append(line) }
            }
            rulesText = lines.joined(separator: "\n")
        }
    }
}
