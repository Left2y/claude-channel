import SwiftUI

/// 顶部全局碰撞告警条：只要当前出口命中清理前快照 IP，即在任意分栏顶部显著提醒。
struct PostResetCollisionTopBanner: View {
    @ObservedObject var store: ChannelStore
    @State private var confirmClearWhileColliding = false

    private var snapshot: ExitSnapshotStatus? {
        store.status?.resetSnapshot ?? store.status?.exitHistory?.snapshot
    }

    private var colliding: Bool {
        store.status?.hasResetCollision == true
    }

    var body: some View {
        if colliding {
            let ip = snapshot?.matchedIpMasked?.isEmpty == false
                ? snapshot!.matchedIpMasked!
                : (store.status?.egressIp ?? "当前出口")
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "exclamationmark.octagon.fill")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(Brand.red)

                VStack(alignment: .leading, spacing: 2) {
                    Text("清理后撞旧 IP 告警（post_reset_ip_collision）")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(Brand.red)
                    Text("当前出口 \(ip) 与数据清理前快照 IP 相同，请先更换住宅节点后再继续使用 Claude，避免账号关联风控。")
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: 8)

                if store.selectedTab != .nodes {
                    Button("去换节点") {
                        store.selectedTab = .nodes
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Brand.red)
                    .controlSize(.small)
                }

                ActionButton(
                    store: store,
                    actionId: "clear_reset_snapshot",
                    title: "清除快照",
                    runningTitle: "清除中…",
                    doneTitle: "已清除",
                    controlSize: .small
                ) {
                    confirmClearWhileColliding = true
                }
            }
            .padding(11)
            .background(RoundedRectangle(cornerRadius: 10).fill(Brand.red.opacity(0.09)))
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Brand.red.opacity(0.36)))
            .confirmationDialog("当前出口仍与清理前 IP 相同，确认清除快照？", isPresented: $confirmClearWhileColliding, titleVisibility: .visible) {
                Button("仍要清除清理前快照", role: .destructive) {
                    store.clearResetSnapshot()
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("建议先在「节点换绑」切换到新的美国住宅节点并确认出口 IP 已变化，再清除清理前 IP 快照。")
            }
        }
    }
}

/// 48 小时出口稳定性摘要与清理前快照卡片（用于启动中心、节点换绑、数据清理页）。
struct ExitStabilityCard: View {
    @ObservedObject var store: ChannelStore
    var showSwitchButton: Bool = true
    @State private var confirmClearWhileColliding = false

    private var history: ExitHistorySummary? { store.status?.exitHistory }
    private var snapshot: ExitSnapshotStatus? { store.status?.resetSnapshot ?? history?.snapshot }
    private var colliding: Bool { store.status?.hasResetCollision == true }
    private var activeSnapshot: Bool { snapshot?.activeSnapshot == true }

    private var uniqueIps: Int { history?.uniqueIps ?? 0 }
    private var driftCount: Int { history?.driftCount ?? 0 }
    private var locsText: String {
        let locs = history?.locs ?? []
        return locs.isEmpty ? "—" : locs.joined(separator: ", ")
    }

    private var badge: (String, Color) {
        if colliding { return ("撞旧 IP 告警", Brand.red) }
        if activeSnapshot { return ("清理快照保护中", Brand.blue) }
        if driftCount >= 3 { return ("48h 漂移较频繁", Brand.orange) }
        if uniqueIps > 0 { return ("48h 出口稳定", Brand.green) }
        return ("等待采样", .secondary)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 8) {
                Image(systemName: colliding ? "exclamationmark.shield.fill" : "clock.arrow.2.circlepath")
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundColor(badge.1)
                Text("出口 48 小时稳定性与清理前 IP 防护")
                    .font(.system(size: 12.5, weight: .semibold))
                StatusPill(text: badge.0, color: badge.1)
                Spacer()
                if activeSnapshot {
                    ActionButton(
                        store: store,
                        actionId: "clear_reset_snapshot",
                        title: colliding ? "清除告警快照" : "已换节点，清除快照",
                        runningTitle: "清除中…",
                        doneTitle: "已清除",
                        icon: "checkmark.circle",
                        prominent: !colliding,
                        tint: colliding ? Brand.red : Brand.green,
                        controlSize: .small
                    ) {
                        if colliding {
                            confirmClearWhileColliding = true
                        } else {
                            store.clearResetSnapshot()
                        }
                    }
                }
            }

            HStack(spacing: 14) {
                metric("48h 唯一 IP", "\(uniqueIps) 个", color: uniqueIps > 2 ? Brand.orange : .primary)
                metric("48h 漂移次数", "\(driftCount) 次", color: driftCount >= 3 ? Brand.orange : Brand.green)
                metric("观察地区", locsText, color: .primary)
                metric(
                    "清理前快照",
                    activeSnapshot ? "已记录 \(snapshot?.snapshotIpCount ?? 0) 个 IP" : "未记录",
                    color: colliding ? Brand.red : (activeSnapshot ? Brand.blue : .secondary)
                )
            }

            if colliding {
                HStack(spacing: 8) {
                    Text(snapshot?.message?.isEmpty == false
                         ? snapshot!.message!
                         : "当前出口 IP 与数据清理前快照重合，请尽快切换到新住宅节点。")
                        .font(.system(size: 11))
                        .foregroundColor(Brand.red)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 6)
                    if showSwitchButton && store.selectedTab != .nodes {
                        Button("前往节点换绑") {
                            store.selectedTab = .nodes
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Brand.red)
                        .controlSize(.small)
                    }
                }
            } else if activeSnapshot {
                Text("已记录数据清理前的历史出口 IP，当前出口未撞旧 IP；确认新节点稳定后可点击右侧清除快照。")
                    .font(.system(size: 10.5))
                    .foregroundColor(.secondary)
            }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 11).fill(colliding ? Brand.red.opacity(0.06) : Brand.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 11).stroke(colliding ? Brand.red.opacity(0.32) : Brand.cardBorder))
        .confirmationDialog("当前出口仍与清理前快照重合，确认清除？", isPresented: $confirmClearWhileColliding, titleVisibility: .visible) {
            Button("确认清除快照", role: .destructive) {
                store.clearResetSnapshot()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("当前检测到的出口 IP 仍在清理前快照列表中。建议先切换新的住宅节点再清除快照。")
        }
    }

    private func metric(_ title: String, _ value: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.system(size: 10)).foregroundColor(.secondary)
            Text(value).font(.system(size: 11.5, weight: .semibold, design: .monospaced)).foregroundColor(color)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
