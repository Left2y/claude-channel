import SwiftUI
import AppKit

struct ContentView: View {
    @StateObject private var store = ChannelStore()

    private var securityIssuesCount: Int {
        store.checks.filter { $0.state == "warn" || $0.state == "fail" }.count
    }

    private var badRoutesCount: Int {
        store.routeReport?.bad ?? 0
    }

    private var tzShort: String {
        let tz = store.status?.tz ?? "America/New_York"
        return tz.replacingOccurrences(of: "America/", with: "")
    }

    var body: some View {
        ZStack(alignment: .top) {
            NavigationSplitView {
                sidebar
                    .navigationSplitViewColumnWidth(min: 205, ideal: 218, max: 235)
            } detail: {
                VStack(alignment: .leading, spacing: 0) {
                    pageHeader
                    Divider().opacity(0.4).padding(.horizontal, 22).padding(.vertical, 10)
                    detailContent
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }

            ToastOverlay(store: store)
        }
        .frame(minWidth: 840, minHeight: 580)
    }

    // MARK: - 侧栏

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                RoundedRectangle(cornerRadius: 8)
                    .fill(Brand.accent)
                    .frame(width: 31, height: 31)
                    .overlay(
                        Image(systemName: "shield.lefthalf.filled")
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundColor(.white)
                    )
                VStack(alignment: .leading, spacing: 1) {
                    Text("Claude 专属通道")
                        .font(.system(size: 13, weight: .semibold))
                    Text(store.status?.desktopInstalled == true ? "Desktop 已安装 · v3.0" : "Desktop 未安装 · v3.0")
                        .font(.system(size: 10.5))
                        .foregroundColor(.secondary)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 12)

            VStack(spacing: 3) {
                ForEach(AppTab.allCases) { tab in
                    sideRow(tab)
                }
            }
            .padding(.horizontal, 8)

            Spacer(minLength: 10)
            lockCard.padding(10)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private func sideRow(_ tab: AppTab) -> some View {
        let selected = store.selectedTab == tab
        return Button {
            store.selectedTab = tab
        } label: {
            HStack(spacing: 9) {
                RoundedRectangle(cornerRadius: 1.5)
                    .fill(selected ? Brand.accent : Color.clear)
                    .frame(width: 3, height: 15)

                Image(systemName: tab.icon)
                    .font(.system(size: 12.5))
                    .frame(width: 17)
                Text(tab.title)
                    .font(.system(size: 12.5, weight: selected ? .semibold : .regular))
                Spacer(minLength: 0)

                if tab == .security && securityIssuesCount > 0 {
                    Text("\(securityIssuesCount)")
                        .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Capsule().fill(Brand.orange))
                        .foregroundColor(.white)
                } else if tab == .routes {
                    if badRoutesCount > 0 {
                        Text("\(badRoutesCount)")
                            .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Capsule().fill(Brand.red))
                            .foregroundColor(.white)
                    } else if store.routeReport?.watching == true {
                        PulseDot(color: Brand.green, active: true, size: 5.5)
                    }
                }
            }
            .padding(.horizontal, 7)
            .padding(.vertical, 7)
            .background(RoundedRectangle(cornerRadius: 8).fill(selected ? Brand.accent.opacity(0.13) : Color.clear))
            .foregroundColor(selected ? Brand.accent : .primary)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var lockCard: some View {
        let ok = store.status?.ok == true
        let chUp = store.status?.channelRunning == true
        let guardUp = store.status?.guardRunning == true

        return VStack(alignment: .leading, spacing: 6.5) {
            HStack(spacing: 6) {
                PulseDot(color: ok ? Brand.green : Brand.red, active: ok, size: 6.5)
                Text(ok ? "住宅出口正常" : "防漏锁死保护中")
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundColor(ok ? Brand.green : Brand.red)
            }

            Button {
                let ip = store.status?.egressIp ?? ""
                if !ip.isEmpty {
                    store.copyToPasteboard(ip, toastTitle: "已复制脱敏出口 IP：\(ip)")
                }
            } label: {
                infoRow("出口", store.status?.egressIp?.isEmpty == false ? store.status!.egressIp! : "探测中…")
            }
            .buttonStyle(.plain)
            .help("点击复制当前出口 IP")

            Button {
                let cmd = "export HTTP_PROXY=http://127.0.0.1:10808 HTTPS_PROXY=http://127.0.0.1:10808 ALL_PROXY=socks5h://127.0.0.1:10808"
                store.copyToPasteboard(cmd, toastTitle: "已复制终端代理环境变量")
            } label: {
                infoRow("监听", chUp ? "10808 在线" : "10808 未启",
                        valueColor: chUp ? Brand.green : .secondary)
            }
            .buttonStyle(.plain)
            .help("点击复制 10808 环境变量命令")

            infoRow("时区", (store.status?.loc.flatMap { $0.isEmpty ? nil : $0 + " / " } ?? "") + tzShort)
            infoRow("守护", guardUp ? "常驻接管中" : "未开启",
                    valueColor: guardUp ? Brand.green : .secondary)

            Button {
                let appURL = URL(fileURLWithPath: "/Applications/Clash Party.app")
                if FileManager.default.fileExists(atPath: appURL.path) {
                    NSWorkspace.shared.open(appURL)
                    store.showToast(.info, "已唤起 Clash Party")
                } else {
                    store.showToast(.warning, "未找到 /Applications/Clash Party.app")
                }
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "globe").font(.system(size: 10))
                    Text("打开 Clash Party").font(.system(size: 11))
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 4)
            }
            .buttonStyle(.bordered)
            .padding(.top, 2)
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 10).fill(Brand.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(
            ok ? Brand.cardBorder : Brand.red.opacity(0.24)
        ))
    }

    private func infoRow(_ k: String, _ v: String, valueColor: Color = .primary) -> some View {
        HStack(spacing: 6) {
            Text(k).font(.system(size: 10.5)).foregroundColor(.secondary)
            Spacer(minLength: 4)
            Text(v)
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundColor(valueColor)
                .lineLimit(1)
        }
        .contentShape(Rectangle())
    }

    // MARK: - 统一顶栏与详情切换

    private var pageHeader: some View {
        let ok = store.status?.ok == true
        return HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 2) {
                Text(store.selectedTab.title)
                    .font(.system(size: 20, weight: .semibold))
                Text(store.selectedTab.subtitle)
                    .font(.system(size: 12))
                    .foregroundColor(.secondary)
            }
            Spacer()
            Button {
                store.selectedTab = .nodes
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: ok ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                        .font(.system(size: 11))
                    Text(ok ? "住宅节点 · 已解锁" : "非住宅节点 · 已阻断")
                        .font(.system(size: 11.5, weight: .medium))
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(Capsule().fill((ok ? Brand.green : Brand.red).opacity(0.13)))
                .foregroundColor(ok ? Brand.green : Brand.red)
            }
            .buttonStyle(.plain)
            .help("点击前往节点换绑")
        }
        .padding(.top, 16)
        .padding(.horizontal, 22)
    }

    @ViewBuilder
    private var detailContent: some View {
        switch store.selectedTab {
        case .launch: LaunchCenterView(store: store)
        case .nodes: NodeBindView(store: store)
        case .wipe: DataWipeView(store: store)
        case .rocket: ShadowrocketView(store: store)
        case .security: SecurityCheckView(store: store)
        case .routes: RoutesDashboardView(store: store)
        case .usage: UsageLogsView(store: store)
        }
    }
}
