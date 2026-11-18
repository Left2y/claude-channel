import SwiftUI

struct UsageLogsView: View {
    @ObservedObject var store: ChannelStore

    enum LogSource: String, CaseIterable, Identifiable {
        case bridge = "通道日志 (bridge.log)"
        case guardLog = "守护日志 (guard.log)"
        var id: String { rawValue }
    }

    @State private var logSource: LogSource = .bridge

    private var activeLines: [String] {
        logSource == .bridge ? store.bridgeLogs : store.guardLogs
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                PaneCard(
                    icon: "book.closed.fill",
                    iconTint: Brand.accent,
                    title: "换节点与防漏要点",
                    badge: appVersionLabel.map { ($0, Brand.accent) },
                    desc: """
                    · 绑定的住宅节点是唯一放行出口；切至非绑定节点时，守护在 1.5 秒内写入 lock.flag 并掐断 10808 通道。
                    · 出口 IP 随动态住宅轮换，判定以「节点名身份 + claude.ai/cdn-cgi/trace 的 loc=US」为准。
                    · 网页端建议固定使用「网页安全版」（独立 Chrome Profile + 10808 代理 + 禁用 WebRTC）。
                    · 日常编码点击「打开 Claude Code」，自动核验住宅出口并套用选定 XNU 沙盒档位。
                    """
                ) {
                    Text("误打开原版 app 导致 claude 命令失效时，点右侧一键恢复。")
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                } action: {
                    ActionButton(
                        store: store,
                        actionId: "repair_claude",
                        title: "修复 claude 命令",
                        runningTitle: "修复中…",
                        doneTitle: "已修复",
                        icon: "wrench.and.screwdriver",
                        prominent: true,
                        controlSize: .small
                    ) {
                        store.runAction(
                            id: "repair_claude",
                            args: ["repair"],
                            okText: "已修复 claude 命令与环境注入",
                            refreshChecksAfter: true
                        )
                    }
                }

                // 双源实时日志控制台
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 10) {
                        Text("运行日志")
                            .font(.system(size: 12.5, weight: .semibold))
                        Picker("", selection: $logSource) {
                            ForEach(LogSource.allCases) { s in
                                Text(s.rawValue).tag(s)
                            }
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                        .frame(width: 280)
                        .controlSize(.small)

                        Spacer()

                        Button {
                            let joined = activeLines.joined(separator: "\n")
                            store.copyToPasteboard(joined.isEmpty ? "暂无日志" : joined,
                                                   toastTitle: "已复制最近 \(activeLines.count) 行日志")
                        } label: {
                            Label("复制", systemImage: "doc.on.doc")
                        }
                        .controlSize(.small)
                        .disabled(activeLines.isEmpty)

                        Button {
                            store.openLogsFolder()
                        } label: {
                            Label("打开目录", systemImage: "folder")
                        }
                        .controlSize(.small)
                    }

                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 3) {
                            if activeLines.isEmpty {
                                Text("暂无日志记录")
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundColor(.secondary)
                            }
                            ForEach(Array(activeLines.enumerated()), id: \.offset) { _, line in
                                Text(line)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundColor(lineColor(line))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .textSelection(.enabled)
                            }
                        }
                        .padding(10)
                    }
                    .frame(height: 220)
                    .background(RoundedRectangle(cornerRadius: 9).fill(Color(nsColor: .textBackgroundColor).opacity(0.65)))
                    .overlay(RoundedRectangle(cornerRadius: 9).stroke(Brand.cardBorder))
                }
                .padding(14)
                .background(RoundedRectangle(cornerRadius: 12).fill(Brand.cardBg))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(Brand.cardBorder))
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 18)
        }
        .onAppear {
            store.loadLogs()
        }
    }

    private func lineColor(_ line: String) -> Color {
        if line.contains("锁死") || line.contains("ERROR") || line.contains("failed") || line.contains("拒绝") || line.contains("LOCKED") || line.contains("终止") {
            return Brand.red
        }
        if line.contains("WARN") || line.contains("⚠️") {
            return Brand.orange
        }
        if line.contains("解锁") || line.contains("已启动") || line.contains("RESIDENTIAL") || line.contains("ORIGINAL") {
            return Brand.green
        }
        return .secondary
    }
}
