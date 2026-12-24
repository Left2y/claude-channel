import SwiftUI

struct DataWipeView: View {
    @ObservedObject var store: ChannelStore
    @State private var confirmWipe: String?
    @State private var confirmPermanentWipe: String?

    private struct WipeSpec: Identifiable {
        let id: String
        let icon: String
        let tint: Color
        let title: String
        let desc: String
        let pathsSummary: String
    }

    private let specs: [WipeSpec] = [
        WipeSpec(
            id: "web",
            icon: "safari.fill",
            tint: Brand.orange,
            title: "网页安全版数据",
            desc: "将隔离 Chrome Profile 内的 Cookie、本地存储与登录态移至系统废纸篓（清空废纸篓前可反悔）。",
            pathsSummary: "~/.local/share/claude-channel/claude-web-profile"
        ),
        WipeSpec(
            id: "desktop",
            icon: "macwindow.badge.plus",
            tint: Brand.red,
            title: "桌面端数据与设备指纹",
            desc: "将桌面端登录态、WebKit 缓存、偏好设置、日志与 Statsig 指纹残留移至系统废纸篓。",
            pathsSummary: "Application Support/Claude · Caches · WebKit · Preferences · ~/.claude/statsig"
        ),
        WipeSpec(
            id: "cache",
            icon: "sparkles.rectangle.stack",
            tint: Brand.blue,
            title: "运行缓存与遥测残留",
            desc: "将 ShipIt 更新缓存与 Claude 临时下载目录移至系统废纸篓，释放磁盘空间。",
            pathsSummary: "Caches/ShipIt · ~/.claude/downloads"
        ),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                ExitStabilityCard(store: store)

                HStack {
                    Text("默认移至 macOS 废纸篓（清空前可恢复）；每次清理前自动快照当前/48h 出口 IP，防止换号后撞旧 IP。")
                        .font(.system(size: 11.5))
                        .foregroundColor(.secondary)
                    Spacer()
                    Button {
                        store.refreshWipeSizes()
                        store.showToast(.info, "已重新扫描目录占用")
                    } label: {
                        Label("重新扫描", systemImage: "arrow.clockwise")
                    }
                    .controlSize(.small)
                    .buttonStyle(.bordered)
                }

                ForEach(specs) { spec in
                    let bytes = store.wipeSizes[spec.id] ?? 0
                    let cnt = store.wipeCounts[spec.id] ?? 0
                    let clean = (bytes == 0 && cnt == 0)
                    let badgeText = clean
                        ? "已干净 · 0 B"
                        : "\(ChannelStore.formatBytes(bytes)) · \(cnt) 个路径"

                    PaneCard(
                        icon: spec.icon,
                        iconTint: spec.tint,
                        title: spec.title,
                        badge: (badgeText, clean ? Brand.green : Brand.orange),
                        desc: spec.desc,
                        footerText: spec.pathsSummary
                    ) {
                        ActionButton(
                            store: store,
                            actionId: "wipe_\(spec.id)",
                            title: clean ? "无需清理" : "移至废纸篓",
                            runningTitle: "清理中…",
                            doneTitle: "已清理",
                            icon: clean ? "checkmark" : "trash",
                            prominent: !clean,
                            tint: spec.tint,
                            disabled: clean
                        ) {
                            confirmWipe = spec.id
                        }
                    }
                }
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 18)
        }
        .onAppear {
            store.refreshWipeSizes()
        }
        .confirmationDialog("选择清理方式（清理前将自动保存出口 IP 快照）", isPresented: Binding(
            get: { confirmWipe != nil },
            set: { if !$0 { confirmWipe = nil } }
        ), titleVisibility: .visible) {
            Button("移至系统废纸篓（推荐，清空前可恢复）") {
                if let k = confirmWipe {
                    store.wipe(k, permanently: false)
                }
                confirmWipe = nil
            }
            Button("彻底删除（需再次确认，无法恢复）", role: .destructive) {
                let k = confirmWipe
                confirmWipe = nil
                confirmPermanentWipe = k
            }
            Button("取消", role: .cancel) { confirmWipe = nil }
        } message: {
            Text(confirmWipe == "web"
                 ? "将清理网页隔离 Profile 内的全部会话数据与 Cookie。推荐移至废纸篓以便反悔。"
                 : confirmWipe == "desktop"
                 ? "将清理 Claude 桌面端登录态、密钥、缓存与设备指纹。推荐移至废纸篓以便反悔。"
                 : "将清理 ShipIt 更新缓存与临时下载残留。推荐移至废纸篓以便反悔。")
        }
        .confirmationDialog("二次确认：永久彻底删除？", isPresented: Binding(
            get: { confirmPermanentWipe != nil },
            set: { if !$0 { confirmPermanentWipe = nil } }
        ), titleVisibility: .visible) {
            Button("确认永久删除，不经过废纸篓", role: .destructive) {
                if let k = confirmPermanentWipe {
                    store.wipe(k, permanently: true)
                }
                confirmPermanentWipe = nil
            }
            Button("取消", role: .cancel) { confirmPermanentWipe = nil }
        } message: {
            Text("该操作将直接从磁盘抹除所选目录，无法从废纸篓恢复；清理前仍会自动写入出口 IP 快照。")
        }
    }
}
