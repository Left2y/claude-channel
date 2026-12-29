import SwiftUI

struct LaunchCenterView: View {
    @ObservedObject var store: ChannelStore
    let openSetup: () -> Void

    private var isUnlocked: Bool { store.status?.canLaunch == true }
    private var desktopInstalled: Bool { store.status?.desktopInstalled == true }
    private var channelUp: Bool { store.status?.channelRunning == true }
    private var guardUp: Bool { store.status?.guardRunning == true }
    private var needsSetup: Bool { store.setupCurrent?.configured == false }

    private var tzShort: String {
        guard let tz = store.status?.validatedTimezone else { return "无效时区" }
        let mode = store.status?.isAutoTimezone == true ? "自动" : "手动"
        return "\(mode) · \(tz.replacingOccurrences(of: "America/", with: "US / "))"
    }

    private var currentPort: Int {
        store.status?.effectiveListenPort ?? 10808
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if needsSetup {
                    setupEntry
                } else if !isUnlocked {
                    lockBanner
                }

                if store.status?.clientRestartRequired == true {
                    browserRestartBanner
                }

                if store.status?.tzMismatch == true {
                    tzMismatchBanner
                }

                if store.status?.exitHistory != nil || store.status?.resetSnapshot?.activeSnapshot == true {
                    ExitStabilityCard(store: store)
                }

                // 卡片 1：网页安全版
                PaneCard(
                    icon: "safari",
                    iconTint: Brand.orange,
                    title: "Claude 网页安全版",
                    desc: "使用独立 Chrome 配置、专属 SOCKS 代理和通道时区（\(tzShort)）。"
                ) {
                    Button {
                        store.openWebProfileFolder()
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "folder").font(.system(size: 11))
                            Text("查看隔离目录 (~/.local/share/claude-channel/claude-web-profile)")
                                .font(.system(size: 11))
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }
                    .buttonStyle(.link)
                } action: {
                    Button {
                        store.openWebSafe()
                    } label: {
                        Label(
                            isUnlocked ? "启动网页安全版" : "已防漏锁定",
                            systemImage: isUnlocked ? "safari" : "lock.fill"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(isUnlocked ? Brand.accent : .gray)
                    .disabled(!isUnlocked || store.isRunning("open_web"))
                }

                // 卡片 2：桌面安全版
                PaneCard(
                    icon: "terminal.fill",
                    iconTint: Brand.green,
                    title: "Claude 桌面安全版",
                    badge: desktopInstalled
                        ? ("Desktop 已安装", Brand.green)
                        : ("Desktop 未安装", .secondary),
                    desc: "启动前核验绑定出口，使用桌面端 Seatbelt 规则与本机通道代理打开 Claude。"
                ) {
                    Button {
                        store.openWorkspaceFolder()
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "folder.fill").font(.system(size: 11))
                            Text("打开代码区 (~/ClaudeWorkspace)")
                                .font(.system(size: 11.5, weight: .medium))
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                } action: {
                    let launchingDesktop = store.isRunning("open_desktop")
                    Button {
                        store.openDesktop()
                    } label: {
                        Label(
                            !desktopInstalled ? "需先安装桌面版"
                                : (launchingDesktop ? "正在沙盒启动…"
                                : (isUnlocked ? "沙盒启动桌面版" : "已防漏锁定")),
                            systemImage: desktopInstalled && isUnlocked ? "display" : "lock.fill"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(desktopInstalled && isUnlocked ? Brand.green : .gray)
                    .disabled(!desktopInstalled || !isUnlocked || launchingDesktop)
                }

                // 卡片 3：Claude Code 终端 & 通道总控
                VStack(alignment: .leading, spacing: 12) {
                    HStack(alignment: .top, spacing: 12) {
                        RoundedRectangle(cornerRadius: 10)
                            .fill(Brand.accent.opacity(0.12))
                            .frame(width: 38, height: 38)
                            .overlay(
                                Image(systemName: "apple.terminal.fill")
                                    .font(.system(size: 16, weight: .medium))
                                    .foregroundColor(Brand.accent)
                            )
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text("Claude Code 终端 & 通道守护总控")
                                    .font(.system(size: 14.5, weight: .semibold))
                                StatusPill(
                                    text: channelUp ? "通道在线" : "通道未启",
                                    color: channelUp ? Brand.green : .secondary
                                )
                            }
                            Text("管理本机通道、IP 防漏守护与 Claude Code 沙盒档位")
                                .font(.system(size: 11.5))
                                .foregroundColor(.secondary)
                        }
                        if !needsSetup {
                            Button("配置通道…", action: openSetup)
                                .buttonStyle(.link)
                        }
                        Spacer()
                    }

                    // 通道 & 守护 开关控制条
                    HStack(spacing: 10) {
                        serviceSwitchTile(
                            title: "本机专属通道",
                            subtitle: channelUp ? (store.status?.loopbackEndpoint ?? "本机监听中") : "未启动（需开启以供浏览器/CLI）",
                            active: channelUp,
                            actionId: "toggle_channel",
                            buttonTitle: channelUp ? "停止通道" : "启动通道",
                            runningTitle: channelUp ? "停止中…" : "启动中…"
                        ) {
                            store.toggleChannel()
                        }

                        serviceSwitchTile(
                            title: "IP 防漏守护 & CLI 接管",
                            subtitle: guardUp ? "后台守护已启动" : "未开启（手动 run/sandbox 仍核验）",
                            active: guardUp,
                            actionId: "toggle_guard",
                            buttonTitle: guardUp ? "停止守护" : "启动守护",
                            runningTitle: guardUp ? "还原中…" : "接管中…"
                        ) {
                            store.toggleGuard()
                        }
                    }

                    HStack(spacing: 10) {
                        serviceSwitchTile(
                            title: "允许第三方 MCP 访问公网",
                            subtitle: store.bridgeAllowThirdParty
                                ? "允许访问未列入保护范围的域名"
                                : "仅允许受保护域名",
                            active: store.bridgeAllowThirdParty,
                            actionId: "bridge_policy",
                            buttonTitle: store.bridgeAllowThirdParty ? "关闭访问" : "允许访问",
                            runningTitle: "更新中…"
                        ) {
                            store.bridgeAllowThirdParty.toggle()
                        }

                        serviceSwitchTile(
                            title: "本机通道监听端口",
                            subtitle: currentPort == 10808
                                ? "10808（旧版默认，建议随机高位）"
                                : "高位回环端口 \(currentPort)",
                            active: currentPort != 10808,
                            actionId: "randomize_port",
                            buttonTitle: "随机换端口",
                            runningTitle: "更换中…"
                        ) {
                            store.randomizePort()
                        }
                    }

                    serviceSwitchTile(
                        title: "自动跟随美国家宽切换",
                        subtitle: store.followGroupSwitch
                            ? "切至其他合规美国家宽时自动复验并同步出口时区（非美/机房仍锁死）"
                            : "严格固定单一绑定节点，任何切换均锁死",
                        active: store.followGroupSwitch,
                        actionId: "follow_switch",
                        buttonTitle: store.followGroupSwitch ? "改为固定" : "开启跟随",
                        runningTitle: "更新中…"
                    ) {
                        store.followGroupSwitch.toggle()
                    }

                    Divider()

                    HStack(spacing: 10) {
                        Text("沙盒档位")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundColor(.secondary)
                        Picker("", selection: $store.sandbox) {
                            Text("关闭（手动）").tag("off")
                            Text("零打扰").tag("daily")
                            Text("通道锁定").tag("strict")
                            Text("全量隔离").tag("paranoid")
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                        .frame(maxWidth: 280)
                        .disabled(store.isRunning("set_profile"))

                        Spacer()

                        Button {
                            store.openClaudeCode()
                        } label: {
                            Label("打开 Claude Code", systemImage: "terminal")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Brand.accent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!isUnlocked || store.isRunning("open_code"))
                    }
                    if store.sandbox == "off" {
                        Text("守护档位：\(sandboxTitle(store.daemonSandboxProfile))")
                            .font(.system(size: 12))
                            .foregroundColor(.secondary)
                    }
                }
                .padding(14)
                .background(RoundedRectangle(cornerRadius: 12).fill(Brand.cardBg))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(Brand.cardBorder))
                .shadow(color: Color.black.opacity(0.03), radius: 3, x: 0, y: 1)

                Button {
                    store.selectedTab = .security
                } label: {
                    Label("查看客户端连接与实际保护范围", systemImage: "checkmark.shield")
                }
                .buttonStyle(.link)
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 18)
        }
    }

    private var setupEntry: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: "link.badge.plus")
                .font(.system(size: 18))
                .foregroundStyle(Brand.accent)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text("先配置专属通道")
                    .font(.system(size: 12.5, weight: .semibold))
                Text("连接代理客户端，核验策略组和节点后，即可启动专属通道。")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            Button("配置通道…", action: openSetup)
                .buttonStyle(.borderedProminent)
                .tint(Brand.accent)
        }
        .padding(13)
        .background(RoundedRectangle(cornerRadius: 12).fill(Brand.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Brand.cardBorder))
    }

    private var tzMismatchBanner: some View {
        let current = store.status?.validatedTimezone ?? ""
        let colo = store.status?.colo ?? ""
        let inferred = store.status?.inferredTimezone ?? ""
        return HStack(alignment: .center, spacing: 12) {
            Image(systemName: "clock.badge.exclamationmark.fill")
                .foregroundColor(Brand.orange)
                .font(.system(size: 18))
            VStack(alignment: .leading, spacing: 3) {
                Text("手动时区与出口地区不一致")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(Brand.orange)
                Text("当前手动时区 \(current) 与出口 \(colo.isEmpty ? "IP" : colo) 推断时区 \(inferred) 不一致，可切换为自动跟随出口地区。")
                    .font(.system(size: 12))
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            ActionButton(
                store: store,
                actionId: "set_tz",
                title: "切为自动对齐",
                runningTitle: "切换中…",
                prominent: false,
                controlSize: .small
            ) {
                store.setTimezoneModeAuto()
            }
        }
        .padding(13)
        .background(RoundedRectangle(cornerRadius: 12).fill(Brand.orange.opacity(0.06)))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Brand.orange.opacity(0.25), lineWidth: 0.5))
    }

    private var browserRestartBanner: some View {
        let both = store.status?.browserRestartRequired == true && store.status?.desktopRestartRequired == true
        let targetName = both ? "专用浏览器与 Claude 桌面版"
            : (store.status?.desktopRestartRequired == true ? "Claude 桌面版" : "专用浏览器")
        return HStack(alignment: .center, spacing: 12) {
            Image(systemName: "arrow.clockwise.circle.fill")
                .foregroundColor(Brand.orange)
                .font(.system(size: 18))
            VStack(alignment: .leading, spacing: 3) {
                Text("\(targetName)需要重启")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(Brand.orange)
                Text("通道端口或出口时区已变更，请退出\(targetName)后重新启动以同步新配置。")
                    .font(.system(size: 12))
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
        }
        .padding(13)
        .background(RoundedRectangle(cornerRadius: 12).fill(Brand.orange.opacity(0.06)))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Brand.orange.opacity(0.25), lineWidth: 0.5))
    }

    private var lockBanner: some View {
        let bound = store.status?.boundNode
        let title = !channelUp
            ? "专属通道未启动，启动入口已锁定"
            : "通道未通过核验，启动入口已锁定"
        let hint: String = {
            if !channelUp {
                return "请先在下方启动本机专属通道，再打开 Claude。"
            }
            if store.status?.validatedTimezone == nil { return "请在「节点换绑」中选择有效的通道时区。" }
            return bound.flatMap { $0.isEmpty ? nil : "请在代理客户端中将策略组切回「\($0)」，然后等待通道重新核验。" }
                ?? store.status?.reasons?.first ?? "请使用配置向导连接代理客户端并核验节点。"
        }()
        return HStack(alignment: .center, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundColor(Brand.red)
                .font(.system(size: 18))
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(Brand.red)
                Text(hint)
                    .font(.system(size: 11.5))
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            if !channelUp {
                ActionButton(
                    store: store,
                    actionId: "toggle_channel",
                    title: "启动通道",
                    runningTitle: "启动中…",
                    prominent: true,
                    controlSize: .small
                ) {
                    store.toggleChannel()
                }
            } else {
                Button("去切节点") {
                    store.selectedTab = .nodes
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
        .padding(13)
        .background(RoundedRectangle(cornerRadius: 12).fill(Brand.red.opacity(0.06)))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Brand.red.opacity(0.25)))
    }

    private func serviceSwitchTile(
        title: String,
        subtitle: String,
        active: Bool,
        actionId: String,
        buttonTitle: String,
        runningTitle: String,
        perform: @escaping () -> Void
    ) -> some View {
        HStack(spacing: 10) {
            PulseDot(color: active ? Brand.green : .gray.opacity(0.55), active: active)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 12, weight: .semibold))
                Text(subtitle).font(.system(size: 12)).foregroundColor(.secondary).lineLimit(1)
            }
            Spacer(minLength: 6)
            ActionButton(
                store: store,
                actionId: actionId,
                title: buttonTitle,
                runningTitle: runningTitle,
                prominent: !active,
                tint: active ? nil : Brand.accent,
                controlSize: .small,
                perform: perform
            )
        }
        .padding(10)
        .frame(maxWidth: .infinity)
        .background(RoundedRectangle(cornerRadius: 9).fill(Color(nsColor: .windowBackgroundColor).opacity(0.55)))
        .overlay(RoundedRectangle(cornerRadius: 9).stroke(active ? Brand.green.opacity(0.25) : Brand.cardBorder))
    }

    private func sandboxTitle(_ profile: String) -> String {
        switch profile {
        case "paranoid": return "全量隔离"
        case "strict": return "通道锁定"
        case "daily": return "零打扰"
        case "off": return "关闭（手动）"
        default: return "未知"
        }
    }
}
