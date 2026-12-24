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
                    · 通道只放行通过核验的绑定节点。切换后可在「节点换绑」中重新绑定。
                    · 核验会检查策略组、实际分流链路和出口地区。
                    · 网页版使用独立 Chrome 配置目录、本机通道代理和非代理 WebRTC 流量限制。
                    · 日常编码点击「打开 Claude Code」，自动核验住宅出口并套用选定 XNU 沙盒档位。
                    """
                ) {
                    Text("当 claude 包装命令或环境配置异常时，点右侧一键修复恢复。")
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

                updateCard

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
            if store.updateInfo == nil {
                store.checkUpdate(force: false)
            }
        }
    }

    private var updateCard: some View {
        let info = store.updateInfo
        let hasUpdate = info?.updateAvailable == true
        let badge: (String, Color) = {
            if hasUpdate, let latest = info?.latestVersion { return ("新版本 \(latest)", Brand.blue) }
            if info?.ok == true { return ("已是最新", Brand.green) }
            return (appVersionLabel ?? "v3.40", .secondary)
        }()
        let releaseURL: URL? = {
            guard let raw = info?.releaseUrl,
                  raw.hasPrefix("https://github.com/Left2y/claude-channel/"),
                  let url = URL(string: raw) else {
                return URL(string: "https://github.com/Left2y/claude-channel/releases/latest")
            }
            return url
        }()
        let checkedDesc: String = {
            if let info {
                if !info.ok {
                    return "最近检查失败：\(info.error ?? "网络不可达")（只读检查，6 小时本地节流）"
                }
                let latest = info.latestVersion ?? "—"
                let cacheTag = info.cached == true ? " · 6h 缓存" : ""
                let note = (info.releaseNotes ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let summary = note.isEmpty ? "" : "\n更新摘要：\(String(note.prefix(240)))"
                return "当前 \(appVersionLabel ?? "v3.40") · GitHub 最新 \(latest)\(cacheTag)。仅展示发布说明与链接，不自动静默安装。\(summary)"
            }
            return "只读请求 GitHub Releases API（本地缓存 6 小时），仅展示最新版本说明与下载页面，不自动安装。"
        }()

        return PaneCard(
            icon: "arrow.down.circle.fill",
            iconTint: hasUpdate ? Brand.blue : Brand.green,
            title: "GitHub Release 更新检查",
            badge: badge,
            desc: checkedDesc
        ) {
            if let url = releaseURL {
                Link(destination: url) {
                    HStack(spacing: 4) {
                        Image(systemName: "arrow.up.right.square").font(.system(size: 11))
                        Text("打开 GitHub Release 页面").font(.system(size: 11.5, weight: .medium))
                    }
                }
            }
        } action: {
            ActionButton(
                store: store,
                actionId: "check_update",
                title: "检查更新",
                runningTitle: "检查中…",
                doneTitle: "已检查",
                icon: "arrow.clockwise",
                prominent: hasUpdate,
                tint: Brand.blue,
                controlSize: .small
            ) {
                store.checkUpdate(force: true)
            }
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
