import SwiftUI
import AppKit

struct ContentView: View {
    @StateObject private var store = ChannelStore()
    @State private var showingSetup = false

    private var securityIssuesCount: Int {
        store.checks.filter { $0.state == "warn" || $0.state == "fail" }.count
    }

    private var badRoutesCount: Int {
        store.routeReport?.bad ?? 0
    }

    private var tzShort: String {
        guard let tz = store.status?.validatedTimezone else { return "无效时区" }
        return tz.replacingOccurrences(of: "America/", with: "")
    }

    private var channelStateText: String {
        guard let status = store.status else { return "通道状态未知" }
        if status.locked == true { return "通道已锁定" }
        if status.channel == "port-open" { return "端口归属未确认" }
        if status.channelRunning != true { return "通道未启动" }
        return status.ok == true ? "绑定出口已核验" : "出口核验未通过"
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
                    if store.pythonMissing {
                        pythonMissingBanner
                            .padding(.horizontal, 22)
                            .padding(.bottom, 10)
                    }
                    if store.status?.hasResetCollision == true {
                        PostResetCollisionTopBanner(store: store)
                            .padding(.horizontal, 22)
                            .padding(.bottom, 10)
                    }
                    detailContent
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }

            ToastOverlay(store: store)
        }
        .frame(minWidth: 840, minHeight: 580)
        .sheet(isPresented: $showingSetup) {
            SetupWizardView(store: store)
        }
    }

    private var pythonMissingBanner: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: "exclamationmark.octagon.fill")
                .foregroundColor(Brand.red)
                .font(.system(size: 18))
            VStack(alignment: .leading, spacing: 3) {
                Text("未检测到可用的 Python 3 运行时")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(Brand.red)
                Text(ChannelStore.pythonMissingMessage)
                    .font(.system(size: 11.5))
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            Link("下载 Python", destination: URL(string: "https://www.python.org/downloads/macos/")!)
            Button("重新检测") {
                store.recheckPython()
            }
            .buttonStyle(.borderedProminent)
            .tint(Brand.accent)
            .controlSize(.small)
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 11).fill(Brand.red.opacity(0.08)))
        .overlay(RoundedRectangle(cornerRadius: 11).stroke(Brand.red.opacity(0.3)))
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
                    let desktop = store.status?.desktopInstalled == true ? "Desktop 已安装" : "Desktop 未安装"
                    Text(appVersionLabel.map { "\(desktop) · \($0)" } ?? desktop)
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
        let chUp = store.status?.channelRunning == true
        let ok = store.status?.ok == true && chUp
        let guardUp = store.status?.guardRunning == true

        return VStack(alignment: .leading, spacing: 6.5) {
            HStack(spacing: 6) {
                PulseDot(color: ok ? Brand.green : Brand.red, active: ok, size: 6.5)
                Text(channelStateText)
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
                store.copyTerminalProxy()
            } label: {
                infoRow("监听", chUp ? (store.status?.loopbackEndpoint ?? "未知") : "通道未启",
                        valueColor: chUp ? Brand.green : .secondary)
            }
            .buttonStyle(.plain)
            .disabled(store.status?.canLaunch != true || store.isRunning("copy_proxy"))
            .help("点击复制本机通道代理环境变量")

            infoRow("时区", (store.status?.loc.flatMap { $0.isEmpty ? nil : $0 + " / " } ?? "") + tzShort)
            if let eh = store.status?.exitHistory {
                let colliding = store.status?.hasResetCollision == true
                let text = colliding
                    ? "撞旧 IP 告警"
                    : "\(eh.uniqueIps) IP · \(eh.driftCount) 漂移"
                infoRow("48h 出口", text,
                        valueColor: colliding ? Brand.red : (eh.driftCount >= 3 ? Brand.orange : .secondary))
            }
            infoRow("守护", guardUp ? "常驻接管中" : "未开启",
                    valueColor: guardUp ? Brand.green : .secondary)

            if let upd = store.updateInfo, upd.updateAvailable, let latest = upd.latestVersion {
                Button {
                    store.selectedTab = .usage
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "arrow.down.circle.fill").font(.system(size: 10))
                        Text("新版本 \(latest) 可用").font(.system(size: 10.5, weight: .semibold))
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 3.5)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Brand.blue.opacity(0.14)))
                    .foregroundColor(Brand.blue)
                }
                .buttonStyle(.plain)
                .help("前往使用指南查看 Release 说明与下载链接")
            }

            Button {
                showingSetup = true
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "globe").font(.system(size: 10))
                    Text("接入本机 Mihomo").font(.system(size: 11))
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
        let ok = store.status?.ok == true && store.status?.channelRunning == true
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
                    Text(channelStateText)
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
        case .launch: LaunchCenterView(store: store) { showingSetup = true }
        case .nodes: NodeBindView(store: store) { showingSetup = true }
        case .wipe: DataWipeView(store: store)
        case .rocket: ShadowrocketView(store: store)
        case .security: SecurityCheckView(store: store)
        case .projectPermissions: ProjectPermissionsView(store: store)
        case .routes: RoutesDashboardView(store: store)
        case .usage: UsageLogsView(store: store)
        }
    }
}
