import SwiftUI

struct ShadowrocketView: View {
    @ObservedObject var store: ChannelStore

    private var lineCount: Int {
        store.confText.split(separator: "\n", omittingEmptySubsequences: false).count
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                // 扫码导入与操作主卡
                HStack(alignment: .top, spacing: 16) {
                    // 左侧原生二维码
                    VStack(spacing: 8) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 12)
                                .fill(Color.white)
                                .frame(width: 148, height: 148)
                                .shadow(color: Color.black.opacity(0.08), radius: 4, x: 0, y: 2)
                            if !store.rocketServerRunning && !store.rocketStarting {
                                VStack(spacing: 6) {
                                    Image(systemName: "wifi.slash")
                                        .font(.system(size: 24))
                                        .foregroundColor(.secondary)
                                    Text("局域网分享已关闭")
                                        .font(.system(size: 10.5, weight: .medium))
                                        .foregroundColor(.secondary)
                                    Text("点击右侧按钮临时开启")
                                        .font(.system(size: 9.5))
                                        .foregroundColor(.secondary.opacity(0.8))
                                }
                                .padding(8)
                            } else if store.rocketServerRunning, let img = QRCodeGenerator.image(from: store.rocketURL, size: 132) {
                                Image(nsImage: img)
                                    .interpolation(.none)
                                    .resizable()
                                    .scaledToFit()
                                    .frame(width: 132, height: 132)
                            } else {
                                VStack(spacing: 6) {
                                    ProgressView().controlSize(.small)
                                    Text("启动局域网分发…")
                                        .font(.system(size: 10))
                                        .foregroundColor(.secondary)
                                }
                            }
                        }
                        Text(store.rocketServerRunning ? "iPhone 小火箭扫码导入" : (store.rocketStarting ? "正在开启分享" : "扫码分享（默认关闭）"))
                            .font(.system(size: 10.5, weight: .medium))
                            .foregroundColor(.secondary)
                    }

                    // 右侧说明与操作
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 8) {
                            Text("Shadowrocket 住宅防漏分流")
                                .font(.system(size: 15, weight: .semibold))
                            StatusPill(text: "住宅专线", color: Brand.orange)
                            if store.rocketServerRunning {
                                StatusPill(text: "局域网分享中", color: Brand.green)
                            }
                        }

                        Text("配置包含住宅节点筛选、遥测阻断和 Claude、Anthropic、Stripe 分流规则。开启局域网分享后，可在同一网络的手机上扫码导入。离开本页后链接失效。")
                            .font(.system(size: 11.5))
                            .foregroundColor(.secondary)
                            .fixedSize(horizontal: false, vertical: true)

                        if store.rocketServerRunning && !store.rocketHTTPURL.isEmpty {
                            Button {
                                store.copyToPasteboard(store.rocketHTTPURL, toastTitle: "已复制局域网配置链接")
                            } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: "wifi").font(.system(size: 10))
                                    Text(store.rocketHTTPURL)
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(RoundedRectangle(cornerRadius: 6).fill(Color(nsColor: .textBackgroundColor)))
                            }
                            .buttonStyle(.plain)
                            .help("点击复制本次会话的局域网直链")
                        }

                        Spacer(minLength: 4)

                        HStack(spacing: 8) {
                            Button {
                                store.toggleRocketServer()
                            } label: {
                                Label(
                                    store.rocketStarting ? "取消开启" : (store.rocketServerRunning ? "停止局域网分享" : "开启局域网分享"),
                                    systemImage: store.rocketServerRunning || store.rocketStarting ? "stop.circle" : "wifi"
                                )
                            }
                            .buttonStyle(.bordered)
                            .tint(store.rocketServerRunning ? Brand.red : Brand.accent)
                            .disabled(store.confText.isEmpty)

                            ActionButton(
                                store: store,
                                actionId: "copy_conf",
                                title: "复制完整配置",
                                runningTitle: "读取中…",
                                doneTitle: "已复制",
                                icon: "doc.on.doc", disabled: store.confText.isEmpty
                            ) {
                                store.copyConf()
                            }

                            ActionButton(
                                store: store,
                                actionId: "export_conf",
                                title: "导出到下载目录",
                                runningTitle: "导出中…",
                                doneTitle: "已导出",
                                icon: "square.and.arrow.down",
                                prominent: true, disabled: store.confText.isEmpty
                            ) {
                                store.exportConf()
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(14)
                .background(RoundedRectangle(cornerRadius: 12).fill(Brand.cardBg))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(Brand.cardBorder))

                // 下方完整真实配置预览
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("实时生成配置内容（Claude住宅专线-iPhone小火箭.conf）")
                            .font(.system(size: 12, weight: .semibold))
                        Spacer()
                        if store.confError != nil {
                            Button("重新读取配置") { store.refreshConf() }
                        }
                        Text("\(lineCount) 行")
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(.secondary)
                    }

                    ScrollView {
                        Text(store.confText.isEmpty ? (store.confError ?? "正在生成配置…") : store.confText)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(.primary.opacity(0.88))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.enabled)
                            .padding(10)
                    }
                    .frame(height: 235)
                    .background(RoundedRectangle(cornerRadius: 9).fill(Color(nsColor: .textBackgroundColor).opacity(0.65)))
                    .overlay(RoundedRectangle(cornerRadius: 9).stroke(Brand.cardBorder))
                }
                .padding(14)
                .background(RoundedRectangle(cornerRadius: 12).fill(Brand.cardBg))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(Brand.cardBorder))
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 18)
        }
        .onDisappear {
            store.stopRocketServer()
        }
    }
}
