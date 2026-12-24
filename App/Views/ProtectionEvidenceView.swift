import SwiftUI

enum SecuritySection: String, CaseIterable {
    case policy = "规则与目录"
    case clients = "客户端连接"
    case components = "组件版本"
    case probes = "负向探测"
    case checks = "七项核验"
}

struct ProtectionEvidenceView: View {
    @ObservedObject var store: ChannelStore
    let section: SecuritySection
    @State private var report: EvidenceReport?
    @State private var request = UUID()
    @State private var loading = true
    @State private var errorMessage: String?
    @State private var useLaunchTier = false

    private var profile: String { useLaunchTier ? store.sandbox : "paranoid" }

    private var tierName: String {
        switch store.sandbox {
        case "paranoid": return "全量隔离"
        case "strict": return "通道锁定"
        case "daily": return "零打扰"
        case "off": return "关闭"
        default: return "未知"
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    if loading {
                        ProgressView().controlSize(.small)
                        Text("正在读取诊断…")
                    } else if let report {
                        let date = Date(timeIntervalSince1970: TimeInterval(report.ts))
                        Text("采样于 \(date.formatted(date: .abbreviated, time: .standard))")
                    }
                    Spacer()
                    Button {
                        request = UUID()
                    } label: {
                        Label("刷新诊断", systemImage: "arrow.clockwise")
                    }
                    .controlSize(.small)
                    .disabled(loading)
                }
                .font(.caption)
                .foregroundStyle(.secondary)

                if section == .policy {
                    if store.sandbox == "paranoid" {
                        Text("守护 CLI / IDE 与启动中心当前均选用全量隔离规则。")
                            .font(.callout)
                    } else {
                        Picker("检查入口", selection: $useLaunchTier) {
                            Text("守护 CLI / IDE（全量隔离）").tag(false)
                            Text("启动中心（\(tierName)）").tag(true)
                        }
                        .fixedSize().controlSize(.small)
                    }
                }
                if let errorMessage {
                    Label(errorMessage, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(Brand.orange)
                        .textSelection(.enabled)
                }
                if let report {
                    switch section {
                    case .policy:
                        if let path = report.project {
                            Text("检查项目 · \(path)")
                                .font(.callout).textSelection(.enabled)
                            if report.profile != "off" {
                                Text("使用所选入口的规则启动新探针。已运行的会话可能仍沿用旧规则。")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Button("检查其他项目…") { store.selectedTab = .projectPermissions }
                            .buttonStyle(.link)
                        PolicyComparisonView(rows: report.policy)
                    case .clients:
                        Text("记录已识别客户端经专属通道访问服务时的代理链。每条记录仅对应观测到的连接。")
                            .font(.callout).foregroundStyle(.secondary)
                        EvidenceSection(title: "最近一次连接核验", rows: report.clients)
                    case .components:
                        EvidenceSection(title: "随包、已安装与运行中的组件", rows: report.components)
                    case .probes, .checks:
                        EmptyView()
                    }
                }
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 18)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .task(id: "\(profile)-\(request)") { await refresh(profile: profile) }
    }

    @MainActor
    private func refresh(profile: String) async {
        loading = true
        errorMessage = nil
        if report?.profile != profile { report = nil }
        let result = await Task.detached(priority: .utility) {
            ChannelStore.callSync(["evidence", "--json", "--profile", profile])
        }.value
        guard !Task.isCancelled else { return }
        loading = false
        if result.code == 0, let snapshot = ChannelStore.decodeJSON(result.text, EvidenceReport.self, label: "evidence") {
            report = snapshot
        } else {
            report = nil
            let detail = result.text.trimmingCharacters(in: .whitespacesAndNewlines)
            errorMessage = detail.isEmpty ? "读取诊断失败（退出码 \(result.code)）。" : String(detail.prefix(240))
        }
    }
}

struct PolicyComparisonView: View {
    let rows: [CheckItem]

    var body: some View {
        let decisions = rows.filter { $0.current != nil }
        if !decisions.isEmpty {
            VStack(alignment: .leading, spacing: 10) {
                Text("路径访问权限").font(.headline).accessibilityAddTraits(.isHeader)
                Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 8) {
                    GridRow {
                        Text("位置").frame(maxWidth: .infinity, alignment: .leading)
                        Text("当前规则")
                        Text("随包基线")
                    }
                    .font(.caption).foregroundStyle(.secondary)
                    ForEach(decisions) { item in
                        GridRow {
                            Text(item.title).accessibilityLabel("\(item.title)，\(item.detail)")
                            Text(item.current?.display ?? "未确认").foregroundStyle(checkStateColor(item.state))
                                .accessibilityHidden(true)
                            Text(item.baseline?.display ?? "未确认").accessibilityHidden(true)
                        }
                        .font(.callout)
                        .help(item.detail)
                    }
                }
                Text("查询路径本身的数据读写策略。子文件还可能有更具体的规则。")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(12)
            .background(RoundedRectangle(cornerRadius: 10).fill(Brand.cardBg))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Brand.cardBorder))
        }
        EvidenceSection(title: "规则来源与差异", rows: rows.filter { $0.current == nil })
    }
}

struct EvidenceSection: View {
    let title: String
    let rows: [CheckItem]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(.headline).accessibilityAddTraits(.isHeader)
            ForEach(rows) { row in
                Divider()
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text(row.title).font(.callout.weight(.medium))
                    Spacer(minLength: 6)
                    Text(row.label ?? statusText(row.state))
                        .font(.caption.weight(.medium))
                        .foregroundStyle(checkStateColor(row.state))
                }
                if !row.detail.isEmpty {
                    Text(row.detail)
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10).fill(Brand.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Brand.cardBorder))
    }

    private func statusText(_ state: String) -> String {
        switch state {
        case "ok": return "已核对"
        case "warn": return "需关注"
        case "fail": return "未通过"
        default: return "未确认"
        }
    }
}
