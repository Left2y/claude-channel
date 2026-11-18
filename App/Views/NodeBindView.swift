import SwiftUI

struct NodeBindView: View {
    @ObservedObject var store: ChannelStore
    let openSetup: () -> Void
    @State private var confirmSysTz = false

    private let tzOptions: [(label: String, tz: String)] = [
        ("美东时间", "America/New_York"),
        ("美中时间", "America/Chicago"),
        ("美山时间", "America/Denver"),
        ("美西时间", "America/Los_Angeles"),
    ]

    private var currentTZ: String {
        store.status?.tz ?? "America/New_York"
    }

    private var currentTZLabel: String {
        tzOptions.first(where: { $0.tz == currentTZ })?.label ?? "美东时间"
    }

    private var nodeItems: [NodeItem] {
        if let items = store.nodes?.items, !items.isEmpty {
            return items
        }
        let now = store.nodes?.now ?? ""
        let bound = store.nodes?.bound ?? ""
        return (store.nodes?.all ?? []).map { n in
            NodeItem(name: n, isResidential: false, isNow: n == now, isBound: n == bound, alive: true, delay: 0)
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                // 绑定总览卡
                let hasBound = store.nodes?.bound?.isEmpty == false
                PaneCard(
                    icon: "link.badge.plus",
                    iconTint: hasBound ? Brand.green : Brand.red,
                    title: "更换唯一放行住宅节点",
                    badge: (hasBound ? "已绑定" : "未绑定", hasBound ? Brand.green : Brand.red),
                    desc: "改绑后只有绑定节点的出口会放行；切到非绑定节点时，守护会在 1.5 秒内写入锁死标记并终止 Claude 会话。"
                ) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("策略组当前：\(store.nodes?.now ?? "未读取")")
                            .font(.system(size: 11)).foregroundColor(.secondary).lineLimit(1)
                        Text("唯一放行绑定：\(store.nodes?.bound?.isEmpty == false ? store.nodes!.bound! : "未绑定")")
                            .font(.system(size: 11, weight: .medium)).foregroundColor(.primary).lineLimit(1)
                        Button("配置通道…", action: openSetup)
                            .buttonStyle(.link)
                            .padding(.top, 3)
                    }
                } action: {
                    ActionButton(
                        store: store,
                        actionId: "bind_current",
                        title: "绑定当前节点",
                        runningTitle: "绑定中…",
                        doneTitle: "已绑定",
                        icon: "checkmark.seal",
                        prominent: true,
                        disabled: (store.nodes?.now ?? "").isEmpty
                    ) {
                        if let n = store.nodes?.now, !n.isEmpty {
                            store.bindNode(n, switchFirst: false)
                        }
                    }
                }

                // 节点列表卡
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("策略组「\(store.nodes?.group ?? "Claude")」可选节点")
                            .font(.system(size: 12.5, weight: .semibold))
                        Spacer()
                        if let err = store.nodes?.error, !err.isEmpty {
                            Text(err).font(.system(size: 10.5)).foregroundColor(Brand.red).lineLimit(1)
                        }
                        ActionButton(
                            store: store,
                            actionId: "refresh_nodes",
                            title: "刷新列表",
                            runningTitle: "刷新中…",
                            icon: "arrow.clockwise",
                            controlSize: .small
                        ) {
                            store.runAction(id: "refresh_nodes", args: ["nodes", "--json"],
                                            okText: "节点列表已刷新", refreshNodesAfter: true)
                        }
                    }

                    if nodeItems.isEmpty {
                        Text("暂未读取到 Mihomo 策略组节点，请确认代理客户端正在运行，或打开配置向导检查连接。")
                            .font(.system(size: 11.5)).foregroundColor(.secondary)
                            .padding(.vertical, 12)
                    } else {
                        VStack(spacing: 0) {
                            ForEach(Array(nodeItems.enumerated()), id: \.element.id) { idx, item in
                                nodeRow(item)
                                if idx < nodeItems.count - 1 {
                                    Divider().opacity(0.6)
                                }
                            }
                        }
                    }
                }
                .padding(14)
                .background(RoundedRectangle(cornerRadius: 12).fill(Brand.cardBg))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(Brand.cardBorder))

                // 时区对齐卡
                PaneCard(
                    icon: "clock.badge.checkmark",
                    iconTint: Brand.blue,
                    title: "通道出口时区对齐",
                    badge: (currentTZLabel, Brand.blue),
                    desc: "点击下方时区立即生效并高亮，仅通过 TZ 环境变量作用于通道内启动的 Claude 进程；如需连系统时钟一并对齐可点右侧按钮。"
                ) {
                    HStack(spacing: 6) {
                        ForEach(tzOptions, id: \.tz) { opt in
                            let selected = (currentTZ == opt.tz)
                            Button {
                                store.setTimezone(opt.tz, label: opt.label)
                            } label: {
                                HStack(spacing: 4) {
                                    if selected {
                                        Image(systemName: "checkmark").font(.system(size: 9.5, weight: .bold))
                                    }
                                    Text(opt.label).font(.system(size: 11, weight: selected ? .semibold : .regular))
                                }
                                .padding(.horizontal, 9)
                                .padding(.vertical, 5)
                                .background(
                                    RoundedRectangle(cornerRadius: 7)
                                        .fill(selected ? Brand.accent : Color(nsColor: .windowBackgroundColor))
                                )
                                .foregroundColor(selected ? .white : .primary)
                                .overlay(
                                    RoundedRectangle(cornerRadius: 7)
                                        .stroke(selected ? Brand.accent : Brand.cardBorder)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                } action: {
                    ActionButton(
                        store: store,
                        actionId: "sync_sys_tz",
                        title: "同步到系统",
                        runningTitle: "授权中…",
                        icon: "lock.rotation",
                        controlSize: .small
                    ) {
                        confirmSysTz = true
                    }
                }
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 18)
        }
        .confirmationDialog("正在同步通道与 macOS 系统时区", isPresented: $confirmSysTz, titleVisibility: .visible) {
            Button("同步为 \(currentTZLabel)（需管理员密码）") {
                store.syncSystemTimezone(currentTZ, label: currentTZLabel)
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将修改 /etc/localtime 为 \(currentTZ)，会影响整个 macOS 系统。如果只想影响通道内 Claude 进程，直接点左侧时区按钮即可。")
        }
    }

    private func nodeRow(_ item: NodeItem) -> some View {
        HStack(spacing: 10) {
            Circle()
                .fill(item.isResidential ? Brand.green : Color.secondary.opacity(0.4))
                .frame(width: 7, height: 7)

            Text(item.name)
                .font(.system(size: 12, weight: item.isNow || item.isBound ? .semibold : .regular, design: .monospaced))
                .lineLimit(1)

            StatusPill(
                text: item.isResidential ? "住宅合规" : "非住宅",
                color: item.isResidential ? Brand.green : .secondary
            )

            if item.isNow {
                StatusPill(text: "当前", color: Brand.blue)
            }
            if item.isBound {
                StatusPill(text: "唯一绑定", color: Brand.accent)
            }

            Spacer(minLength: 8)

            if let delay = item.delay, delay > 0 {
                Text("\(delay) ms")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundColor(.secondary)
            }

            if item.isNow && item.isBound {
                Text("已使用")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(Brand.green)
                    .padding(.horizontal, 8)
            } else {
                ActionButton(
                    store: store,
                    actionId: "bind_\(item.name)",
                    title: item.isNow ? "设为绑定" : "切换并绑定",
                    runningTitle: "切换中…",
                    doneTitle: "已切换",
                    prominent: item.isResidential && !item.isBound,
                    controlSize: .small
                ) {
                    store.bindNode(item.name, switchFirst: !item.isNow)
                }
            }
        }
        .padding(.vertical, 8)
    }
}
