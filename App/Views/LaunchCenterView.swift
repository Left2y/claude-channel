import SwiftUI

struct LaunchCenterView: View {
    @ObservedObject var store: ChannelStore
    let openSetup: () -> Void

    private var isUnlocked: Bool { store.status?.ok == true }
    private var desktopInstalled: Bool { store.status?.desktopInstalled == true }
    private var channelUp: Bool { store.status?.channelRunning == true }
    private var guardUp: Bool { store.status?.guardRunning == true }
    private var needsSetup: Bool { store.setupCurrent?.configured == false }

    private var tzShort: String {
        (store.status?.tz ?? "America/New_York").replacingOccurrences(of: "America/", with: "US / ")
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if needsSetup {
                    setupEntry
                } else if !isUnlocked {
                    lockBanner
                }

                // 卡片 1：网页安全版
                PaneCard(
                    icon: "safari",
                    iconTint: Brand.orange,
                    title: "Claude 网页安全版",
                    badge: ("养号／订阅推荐", Brand.orange),
                    desc: "独立纯净 Chrome 环境 · 自动对齐出口时区（\(tzShort)）· 原生封死本地 DNS 预解析与 WebRTC"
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
                    .disabled(!isUnlocked)
                }

                // 卡片 2：桌面安全版
                PaneCard(
                    icon: "terminal.fill",
                    iconTint: Brand.green,
                    title: "Claude 桌面安全版",
                    badge: desktopInstalled
                        ? ("XNU 内核沙盒 · 已就绪", Brand.green)
                        : ("XNU 内核沙盒 · 未安装", .secondary),
                    desc: "内核级封死桌面/文稿/.ssh/日常浏览器/微信与 Wi-Fi 定位，仅开放专属代码区，自动离线验签静默更新"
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
                    Button {
                        store.openDesktop()
                    } label: {
                        Label(
                            !desktopInstalled ? "需先安装桌面版" : (isUnlocked ? "沙盒启动桌面版" : "已防漏锁定"),
                            systemImage: desktopInstalled && isUnlocked ? "display" : "lock.fill"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(desktopInstalled && isUnlocked ? Brand.green : .gray)
                    .disabled(!desktopInstalled || !isUnlocked)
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
                                    text: channelUp ? "10808 在线" : "通道未启",
                                    color: channelUp ? Brand.green : .secondary
                                )
                            }
                            Text("管理 127.0.0.1:10808 住宅隧道常驻、IP 防漏守护（自动接管 claude 软链）与 XNU 沙盒档位")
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
                            title: "10808 专属通道",
                            subtitle: channelUp ? "LaunchAgent 常驻监听中" : "未启动（需开启以供浏览器/CLI）",
                            active: channelUp,
                            actionId: "toggle_channel",
                            buttonTitle: channelUp ? "停止通道" : "启动通道",
                            runningTitle: channelUp ? "停止中…" : "启动中…"
                        ) {
                            store.toggleChannel()
                        }

                        serviceSwitchTile(
                            title: "IP 防漏守护 & CLI 接管",
                            subtitle: guardUp ? "1.5s 实时巡检 · 已接管 claude" : "未开启（手动 run/sandbox 仍核验）",
                            active: guardUp,
                            actionId: "toggle_guard",
                            buttonTitle: guardUp ? "停止守护" : "启动守护",
                            runningTitle: guardUp ? "还原中…" : "接管中…"
                        ) {
                            store.toggleGuard()
                        }
                    }

                    Divider()

                    HStack(spacing: 10) {
                        Text("沙盒档位")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundColor(.secondary)
                        Picker("", selection: $store.sandbox) {
                            Text("关闭").tag("off")
                            Text("零打扰").tag("daily")
                            Text("通道锁定").tag("strict")
                            Text("原版全量").tag("paranoid")
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                        .frame(maxWidth: 280)

                        Spacer()

                        Button {
                            store.openClaudeCode()
                        } label: {
                            Label("打开 Claude Code", systemImage: "terminal")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Brand.accent)
                        .keyboardShortcut(.defaultAction)
                    }
                }
                .padding(14)
                .background(RoundedRectangle(cornerRadius: 12).fill(Brand.cardBg))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(Brand.cardBorder))
                .shadow(color: Color.black.opacity(0.03), radius: 3, x: 0, y: 1)

                // 底部四枚安全特性胶囊
                HStack(spacing: 8) {
                    Chip(icon: "lock.shield", text: "私人目录零读取")
                    Chip(icon: "wifi.slash", text: "Wi-Fi 定位已屏蔽")
                    Chip(icon: "arrow.down.circle", text: "更新器离线包裹")
                    Chip(icon: "network", text: "HTTP/SOCKS5 自动适配")
                    Spacer()
                }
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

    private var lockBanner: some View {
        let bound = store.status?.boundNode
        let hint = bound.flatMap { $0.isEmpty ? nil : "请在代理客户端中将策略组切回「\($0)」，然后等待通道重新核验。" }
            ?? store.status?.reasons?.first ?? "请使用配置向导连接代理客户端并核验节点。"
        return HStack(alignment: .center, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundColor(Brand.red)
                .font(.system(size: 18))
            VStack(alignment: .leading, spacing: 3) {
                Text("当前未连接专属住宅节点，启动入口已自动防漏锁定")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(Brand.red)
                Text(hint)
                    .font(.system(size: 11.5))
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Button("去切节点") {
                store.selectedTab = .nodes
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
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
                Text(subtitle).font(.system(size: 10.5)).foregroundColor(.secondary).lineLimit(1)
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
}
