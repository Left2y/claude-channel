import SwiftUI

struct SecurityCheckView: View {
    @ObservedObject var store: ChannelStore
    @State private var section: SecuritySection = .policy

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
            Picker("自检视图", selection: $section) {
                ForEach(SecuritySection.allCases, id: \.self) { item in
                    Text(item.rawValue).tag(item)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(maxWidth: 450)
            .padding(.horizontal, 22)

            if section == .checks {
                checksList
            } else {
                ProtectionEvidenceView(store: store, section: section)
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
