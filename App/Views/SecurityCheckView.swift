import SwiftUI

struct SecurityCheckView: View {
    @ObservedObject var store: ChannelStore
    @State private var section: SecuritySection = .policy

    private var reportProfile: String {
        store.sandbox == "off" ? store.daemonSandboxProfile : store.sandbox
    }

    private var okCount: Int {
        store.checks.filter { $0.state == "ok" }.count
    }

    private var warnOrFailCount: Int {
        store.checks.filter { $0.state == "warn" || $0.state == "fail" }.count
    }

    private var tsText: String {
        guard let ts = store.checksTs, ts > 0 else { return "尚未核验" }
        let d = Date(timeIntervalSince1970: TimeInterval(ts))
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return "上次核验 \(f.string(from: d))"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Picker("自检视图", selection: $section) {
                    ForEach(SecuritySection.allCases, id: \.self) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 500)

                Spacer(minLength: 8)

                ActionButton(
                    store: store,
                    actionId: "copy_diag_report",
                    title: "复制脱敏诊断报告",
                    runningTitle: "生成报告中…",
                    doneTitle: "已复制报告",
                    icon: "doc.on.clipboard",
                    controlSize: .small
                ) {
                    store.copyDiagnosticReport(profile: reportProfile)
                }
            }
            .padding(.horizontal, 22)

            if section == .checks {
                checksList
            } else if section == .probes {
                probesView
            } else {
                ProtectionEvidenceView(store: store, section: section)
            }
        }
    }

    private var probesView: some View {
        let items = store.probeReport?.items ?? []
        let exposedCount = items.filter { $0.exposure == "exposed" }.count
        let blockedCount = items.filter { $0.exposure == "blocked" }.count
        let probeTsText: String = {
            guard let ts = store.probeReport?.ts, ts > 0 else { return "尚未探测" }
            let d = Date(timeIntervalSince1970: TimeInterval(ts))
            let f = DateFormatter()
            f.dateFormat = "HH:mm:ss"
            return "上次探测 \(f.string(from: d))"
        }()

        return ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    StatusPill(
                        text: items.isEmpty
                            ? "等待探测"
                            : (exposedCount > 0 ? "\(exposedCount) 项存在暴露" : "\(blockedCount)/\(items.count) 项已阻断"),
                        color: exposedCount > 0 ? Brand.orange : Brand.green,
                        icon: exposedCount > 0 ? "exclamationmark.triangle.fill" : "checkmark.shield.fill"
                    )
                    Text(probeTsText)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.secondary)
                    Spacer()
                    ActionButton(
                        store: store,
                        actionId: "probes_refresh",
                        title: "重新探测",
                        runningTitle: "主动探测中…",
                        doneTitle: "探测完成",
                        icon: "antenna.radiowaves.left.and.right",
                        prominent: true,
                        controlSize: .small
                    ) {
                        store.refreshNegativeProbes(userInitiated: true)
                    }
                }

                Text("主动绕过代理发起轻量直连探测（单探针超时 ≤1.8s）：检测裸 UDP/53 DNS、RFC 5389 STUN 非代理公网反射与公网 IPv6 直连可达性，区分「已阻断 / 存在暴露 / 未检测」。")
                    .font(.system(size: 11))
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                if store.isRunning("probes_refresh") {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("正在并发执行 UDP/53 DNS、STUN 与公网 IPv6 主动负向探测…")
                            .font(.system(size: 11))
                            .foregroundColor(.secondary)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 9).fill(Brand.accent.opacity(0.07)))
                }

                if let err = store.probeError, items.isEmpty && !store.isRunning("probes_refresh") {
                    Label(err, systemImage: "exclamationmark.triangle")
                        .font(.system(size: 11.5))
                        .foregroundColor(Brand.orange)
                        .padding(.vertical, 8)
                }

                ForEach(items) { item in
                    let color: Color = item.exposure == "blocked"
                        ? Brand.green
                        : (item.exposure == "exposed" ? Brand.orange : .secondary)
                    let symbol: String = item.exposure == "blocked"
                        ? "checkmark.shield.fill"
                        : (item.exposure == "exposed" ? "exclamationmark.triangle.fill" : "questionmark.circle")

                    HStack(alignment: .center, spacing: 12) {
                        RoundedRectangle(cornerRadius: 8)
                            .fill(color.opacity(0.12))
                            .frame(width: 32, height: 32)
                            .overlay(
                                Image(systemName: symbol)
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundColor(color)
                            )

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(item.title)
                                    .font(.system(size: 12.5, weight: .semibold))
                                Text("\(item.elapsedMs) ms")
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundColor(.secondary)
                            }
                            Text(item.detail)
                                .font(.system(size: 11))
                                .foregroundColor(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }

                        Spacer(minLength: 8)

                        StatusPill(text: item.label, color: color)
                    }
                    .padding(11)
                    .background(RoundedRectangle(cornerRadius: 10).fill(Brand.cardBg))
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(
                        item.exposure == "exposed" ? Brand.orange.opacity(0.32) : Brand.cardBorder
                    ))
                }
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 18)
        }
        .onAppear {
            if store.probeReport == nil && !store.isRunning("probes_refresh") {
                store.refreshNegativeProbes(userInitiated: false)
            }
        }
    }

    private var checksList: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                // 顶部核验汇总与重新核验条
                HStack(spacing: 10) {
                    StatusPill(
                        text: store.checks.isEmpty
                            ? "等待核验"
                            : (warnOrFailCount == 0 ? "\(okCount)/\(store.checks.count) 项就绪" : "\(warnOrFailCount) 项需关注"),
                        color: warnOrFailCount > 0 ? Brand.orange : Brand.green,
                        icon: warnOrFailCount > 0 ? "exclamationmark.triangle.fill" : "checkmark.shield.fill"
                    )
                    Text(tsText)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.secondary)
                    Spacer()
                    ActionButton(
                        store: store,
                        actionId: "checks_refresh",
                        title: "重新核验",
                        runningTitle: "穿透实测中…",
                        doneTitle: "核验完成",
                        icon: "arrow.clockwise",
                        prominent: true,
                        controlSize: .small
                    ) {
                        store.refreshChecks(cached: false, userInitiated: true)
                    }
                }

                if store.isRunning("checks_refresh") {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("正在依次执行 XNU 沙盒自检（IDE / 桌面）、住宅 Trace 与 Stripe 收银台实测…")
                            .font(.system(size: 11))
                            .foregroundColor(.secondary)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 9).fill(Brand.accent.opacity(0.07)))
                }

                if store.checks.isEmpty && !store.isRunning("checks_refresh") {
                    HStack(spacing: 8) {
                        if store.checksError == nil { ProgressView().controlSize(.small) }
                        Text(store.checksError ?? "正在加载核验记录…")
                            .font(.system(size: 11.5))
                            .foregroundColor(.secondary)
                    }
                    .padding(.vertical, 20)
                }

                ForEach(store.checks) { c in
                    let color = checkStateColor(c.state)
                    HStack(alignment: .center, spacing: 12) {
                        RoundedRectangle(cornerRadius: 8)
                            .fill(color.opacity(0.12))
                            .frame(width: 32, height: 32)
                            .overlay(
                                Image(systemName: checkStateSymbol(c.state))
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundColor(color)
                            )

                        VStack(alignment: .leading, spacing: 3) {
                            Text(securityCheckTitles[c.key] ?? c.title)
                                .font(.system(size: 12.5, weight: .semibold))
                            Text(c.detail.isEmpty ? (securityCheckSubtitles[c.key] ?? "") : c.detail)
                                .font(.system(size: 11))
                                .foregroundColor(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }

                        Spacer(minLength: 8)

                        StatusPill(text: checkStateLabel(c.state), color: color)
                    }
                    .padding(11)
                    .background(RoundedRectangle(cornerRadius: 10).fill(Brand.cardBg))
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(
                        (c.state == "warn" || c.state == "fail") ? color.opacity(0.28) : Brand.cardBorder
                    ))
                }
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 18)
        }
    }
}
