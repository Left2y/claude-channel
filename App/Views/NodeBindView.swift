import SwiftUI

struct NodeBindView: View {
    @ObservedObject var store: ChannelStore
    let openSetup: () -> Void
    @State private var confirmSysTz = false

    private var bindingBusy: Bool { store.isBindingNode || store.isRunning("refresh_bind_bridge") }

    private let tzOptions: [(label: String, tz: String)] = [
        ("美东时间", "America/New_York"),
        ("美中时间", "America/Chicago"),
        ("美山时间", "America/Denver"),
        ("美西时间", "America/Los_Angeles"),
    ]

    private var currentTZ: String {
        store.status?.validatedTimezone ?? ""
    }

    private var isCurrentTZValid: Bool {
        ChannelStore.isValidTimezone(currentTZ)
    }

    private var isAutoTZ: Bool {
        store.status?.isAutoTimezone ?? true
    }

    private var currentPort: Int {
        store.status?.effectiveListenPort ?? 10808
    }

    private var currentTZLabel: String {
        guard isCurrentTZValid else { return "无效时区" }
        return tzOptions.first(where: { $0.tz == currentTZ })?.label ?? currentTZ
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
                    desc: "选择节点后核对实际代理链。若换绑失败，会尝试还原切换前的节点。"
                ) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("策略组当前：\(store.nodes?.now ?? "未读取")")
                            .font(.system(size: 11)).foregroundColor(.secondary).lineLimit(1)
                        Text("唯一放行绑定：\(store.nodes?.bound?.isEmpty == false ? store.nodes!.bound! : "未绑定")")
                            .font(.system(size: 11, weight: .medium)).foregroundColor(.primary).lineLimit(1)
                        Toggle("自动跟随策略组内的合规美国家宽切换（非美/机房仍严格锁死）", isOn: $store.followGroupSwitch)
                            .toggleStyle(.checkbox)
                            .font(.system(size: 11))
                            .disabled(store.isRunning("follow_switch"))
                            .padding(.top, 2)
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
                        disabled: bindingBusy || !nodeItems.contains { $0.isNow && $0.isResidential && !$0.isBound }
                    ) {
                        if let n = store.nodes?.now, !n.isEmpty {
                            store.bindNode(n, switchFirst: false)
                        }
                    }
                }

                if let binding = store.bindingResult, !binding.ok || binding.stripeWarning != nil {
                    bindingFeedback(binding)
                } else if let list = store.nodes, list.error?.isEmpty != false,
                          let bound = list.bound, !bound.isEmpty, !list.all.contains(bound) {
                    Label("原绑定已不在策略组内，请从下方重新选择节点。", systemImage: "exclamationmark.triangle")
                        .font(.callout).foregroundStyle(Brand.orange)
                }

                if store.status?.exitHistory != nil || store.status?.resetSnapshot?.activeSnapshot == true {
                    ExitStabilityCard(store: store, showSwitchButton: false)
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
                            store.refreshNodes(userInitiated: true)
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
                let tzBadgeText = isCurrentTZValid
                    ? "\(isAutoTZ ? "自动" : "手动") · \(currentTZLabel)"
                    : "无效时区"
                let tzBadgeColor = !isCurrentTZValid ? Brand.red : (store.status?.tzMismatch == true ? Brand.orange : Brand.blue)
                PaneCard(
                    icon: "clock.badge.checkmark",
                    iconTint: tzBadgeColor,
                    title: "通道出口时区对齐",
                    badge: (tzBadgeText, tzBadgeColor),
                    desc: "默认根据出口地区（colo）自动对齐时区，也可手动指定。右侧按钮可在管理员授权后修改 macOS 系统时区。"
                ) {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 6) {
                            Button {
                                store.setTimezoneModeAuto()
                            } label: {
                                HStack(spacing: 4) {
                                    if isAutoTZ {
                                        Image(systemName: "checkmark").font(.system(size: 9.5, weight: .bold))
                                    }
                                    Text("自动跟随出口").font(.system(size: 11, weight: isAutoTZ ? .semibold : .regular))
                                }
                                .padding(.horizontal, 9)
                                .padding(.vertical, 5)
                                .background(
                                    RoundedRectangle(cornerRadius: 7)
                                        .fill(isAutoTZ ? Brand.accent : Color(nsColor: .windowBackgroundColor))
                                )
                                .foregroundColor(isAutoTZ ? .white : .primary)
                                .overlay(
                                    RoundedRectangle(cornerRadius: 7)
                                        .stroke(isAutoTZ ? Brand.accent : Brand.cardBorder)
                                )
                            }
                            .buttonStyle(.plain)
                            .disabled(store.isRunning("set_tz"))

                            ForEach(tzOptions, id: \.tz) { opt in
                                let selected = !isAutoTZ && (currentTZ == opt.tz)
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
                                .disabled(store.isRunning("set_tz"))
                            }
                        }

                        if store.status?.tzMismatch == true {
                            let colo = store.status?.colo ?? ""
                            let inferred = store.status?.inferredTimezone ?? ""
                            if !inferred.isEmpty {
                                Label(
                                    "当前手动时区（\(currentTZ)）与出口 \(colo.isEmpty ? "IP" : colo) 推断时区（\(inferred)）不一致。",
                                    systemImage: "exclamationmark.triangle.fill"
                                )
                                .font(.system(size: 11))
                                .foregroundColor(Brand.orange)
                            }
                        } else if isAutoTZ, isCurrentTZValid {
                            let colo = store.status?.colo ?? ""
                            let source = store.status?.tzSource ?? ""
                            let sourceHint: String = {
                                if source == "ip" { return "已按出口 IP GeoIP 自动解析" }
                                if !colo.isEmpty { return "已按出口 \(colo) 自动解析" }
                                return "暂未获取出口地区，当前回退默认时区"
                            }()
                            Text("当前生效时区：\(currentTZ)（\(sourceHint)）")
                                .font(.system(size: 11))
                                .foregroundColor(.secondary)
                        }
                    }
                } action: {
                    ActionButton(
                        store: store,
                        actionId: "sync_sys_tz",
                        title: "同步到系统",
                        runningTitle: "授权中…",
                        icon: "lock.rotation",
                        disabled: !isCurrentTZValid,
                        controlSize: .small
                    ) {
                        guard isCurrentTZValid else { return }
                        confirmSysTz = true
                    }
                }

                // 本机回环监听端口卡
                let isLegacyPort = currentPort == 10808
                PaneCard(
                    icon: "network",
                    iconTint: isLegacyPort ? Brand.orange : Brand.green,
                    title: "本机通道监听端口",
                    badge: (isLegacyPort ? "旧版默认 10808" : "高位端口 \(currentPort)", isLegacyPort ? Brand.orange : Brand.green),
                    desc: "全新初始化默认在 30000–59999 挑选空闲高位回环端口，避免与其他本地软件冲突。更换后自动平滑重启通道并同步守护配置。"
                ) {
                    Text("当前监听：\(store.status?.listen ?? "127.0.0.1:\(currentPort)")")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.secondary)
                } action: {
                    ActionButton(
                        store: store,
                        actionId: "randomize_port",
                        title: "随机更换高位端口",
                        runningTitle: "更换中…",
                        doneTitle: "已更换",
                        icon: "shuffle",
                        prominent: isLegacyPort,
                        controlSize: .small
                    ) {
                        store.randomizePort()
                    }
                }
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 18)
        }
        .confirmationDialog("正在同步通道与 macOS 系统时区", isPresented: $confirmSysTz, titleVisibility: .visible) {
            Button("同步为 \(currentTZLabel)（需管理员密码）") {
                guard isCurrentTZValid else { return }
                store.syncSystemTimezone(currentTZ, label: currentTZLabel)
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将修改 /etc/localtime 为 \(currentTZ)，会影响整个 macOS 系统。如果只想影响通道内 Claude 进程，直接点左侧时区按钮即可。")
        }
    }

    private func bindingFeedback(_ outcome: NodeBindResult) -> some View {
        let title = outcome.ok ? "已绑定 Claude，付款链路待修正"
            : (outcome.stripeWarning != nil ? "Claude 网页和 API 已通过，付款链路未通过" : "未保存绑定")
        let color = outcome.stripeWarning != nil ? Brand.orange : Brand.red
        return VStack(alignment: .leading, spacing: 7) {
            Label(title, systemImage: "exclamationmark.triangle.fill")
                .font(.callout.weight(.semibold)).foregroundStyle(color)
            if let target = store.bindingTarget {
                Text("所选节点：\(target)").font(.caption.weight(.medium))
            }
            if let stripe = outcome.stripeWarning {
                Text("js.stripe.com：\(stripe)").font(.caption).textSelection(.enabled)
                Text("付款连接必须通过同一绑定链路才会被转发。完成订阅或付款前，请在 Mihomo 修正该域名的分流。")
                    .font(.caption).foregroundStyle(.secondary)
            } else if let reason = outcome.error {
                Text(reason).font(.caption).textSelection(.enabled)
            }
            if let rollback = outcome.rollback {
                Text(rollback == "restored" ? "已恢复切换前的节点。" : (rollback == "changed_elsewhere"
                     ? "策略组选择已在外部变更，请刷新节点列表。" : "未确认节点已恢复，请检查 Mihomo 策略组。"))
                    .font(.caption).foregroundStyle(.secondary)
            }
            if outcome.stripeWarning != nil || !outcome.ok {
                HStack(spacing: 8) {
                    ActionButton(
                        store: store,
                        actionId: "copy_override_yaml",
                        title: "复制 Mihomo YAML 覆写",
                        runningTitle: "生成中…",
                        doneTitle: "已复制 YAML",
                        icon: "doc.on.doc",
                        controlSize: .small
                    ) {
                        store.copyMihomoOverride(format: "yaml", group: store.nodes?.group ?? store.status?.group)
                    }
                    ActionButton(
                        store: store,
                        actionId: "copy_override_js",
                        title: "复制 Mihomo JS 覆写",
                        runningTitle: "生成中…",
                        doneTitle: "已复制 JS",
                        icon: "chevron.left.forwardslash.chevron.right",
                        controlSize: .small
                    ) {
                        store.copyMihomoOverride(format: "js", group: store.nodes?.group ?? store.status?.group)
                    }
                }
                .padding(.top, 2)
            }
            if !outcome.ok, let target = store.bindingTarget {
                if outcome.bridgeUpdateRequired == true {
                    ActionButton(store: store, actionId: "refresh_bind_bridge", title: "更新并重启通道",
                                 runningTitle: "正在重启…", icon: "arrow.clockwise", prominent: true,
                                 disabled: store.isBindingNode, controlSize: .small) {
                        store.refreshBridgeForBinding()
                    }
                } else if outcome.canBindClaudeOnly == true {
                    Button("仅换绑 Claude（付款暂不可用）") {
                        store.bindNode(target, switchFirst: store.bindingSwitchFirst, claudeOnly: true)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Brand.accent)
                    .controlSize(.small)
                    .disabled(bindingBusy)
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10).fill(color.opacity(0.08)))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(color.opacity(0.22)))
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
                text: item.isResidential ? "代理节点" : "其他策略",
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
                    actionId: item.isNow ? "bind_current" : "bind_\(item.name)",
                    title: item.isNow ? "设为绑定" : "切换并绑定",
                    runningTitle: "切换中…",
                    doneTitle: "已切换",
                    prominent: item.isResidential && !item.isBound,
                    disabled: bindingBusy || !item.isResidential,
                    controlSize: .small
                ) {
                    store.bindNode(item.name, switchFirst: !item.isNow)
                }
            }
        }
        .padding(.vertical, 8)
    }
}
