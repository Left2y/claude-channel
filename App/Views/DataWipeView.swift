import SwiftUI

struct DataWipeView: View {
    @ObservedObject var store: ChannelStore
    @State private var confirmWipe: String?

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
            desc: "直接清空隔离 Chrome Profile 内的全部 Cookie、本地存储与登录态，不留任何备份文件。",
            pathsSummary: "~/.local/share/claude-channel/claude-web-profile"
        ),
        WipeSpec(
            id: "desktop",
            icon: "macwindow.badge.plus",
            tint: Brand.red,
            title: "桌面端数据与设备指纹",
            desc: "彻底抹除桌面端登录态、WebKit 缓存、偏好设置、日志与 Statsig 指纹残留。",
            pathsSummary: "Application Support/Claude · Caches · WebKit · Preferences · ~/.claude/statsig"
        ),
        WipeSpec(
            id: "cache",
            icon: "sparkles.rectangle.stack",
            tint: Brand.blue,
            title: "运行缓存与遥测残留",
            desc: "清理 ShipIt 更新缓存与 Claude 临时下载目录，释放磁盘空间。",
            pathsSummary: "Caches/ShipIt · ~/.claude/downloads"
        ),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("清理前会先扫描真实磁盘占用；删除不生成备份，请谨慎操作。")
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
                            title: clean ? "无需清理" : "彻底重置",
                            runningTitle: "清空中…",
                            doneTitle: "已清空",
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
        .confirmationDialog("确认彻底重置？（不会生成任何备份）", isPresented: Binding(
            get: { confirmWipe != nil },
            set: { if !$0 { confirmWipe = nil } }
        ), titleVisibility: .visible) {
            Button("直接删除，不留任何备份", role: .destructive) {
                if let k = confirmWipe {
                    store.wipe(k)
                }
                confirmWipe = nil
            }
            Button("取消", role: .cancel) { confirmWipe = nil }
        } message: {
            Text(confirmWipe == "web"
                 ? "将直接清空网页隔离 Profile 内的全部会话数据与 Cookie。"
                 : confirmWipe == "desktop"
                 ? "将直接抹除 Claude 桌面端登录态、密钥、缓存与设备指纹。"
                 : "将直接删除 ShipIt 更新缓存与临时下载残留。")
        }
    }
}
