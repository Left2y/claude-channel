import SwiftUI
import AppKit
import CoreImage

// MARK: - 品牌色彩与通用视觉规范

enum Brand {
    /// Claude 暖陶橙 (#D97757)
    static let accent = Color(red: 0.851, green: 0.467, blue: 0.341)
    static let green = Color(red: 0.145, green: 0.655, blue: 0.388)
    static let orange = Color(red: 0.902, green: 0.525, blue: 0.157)
    static let red = Color(red: 0.859, green: 0.267, blue: 0.255)
    static let blue = Color(red: 0.231, green: 0.510, blue: 0.965)
    static let cardBg = Color(nsColor: .controlBackgroundColor)
    static let cardBorder = Color.primary.opacity(0.07)
}

// MARK: - 状态辅助函数

func checkStateSymbol(_ s: String) -> String {
    switch s {
    case "ok": return "checkmark.circle.fill"
    case "warn": return "exclamationmark.triangle.fill"
    case "fail": return "xmark.octagon.fill"
    case "na": return "minus.circle"
    case "off": return "circle.dashed"
    default: return "circle.fill"
    }
}

func checkStateColor(_ s: String) -> Color {
    switch s {
    case "ok": return Brand.green
    case "warn": return Brand.orange
    case "fail": return Brand.red
    default: return .secondary
    }
}

func checkStateLabel(_ s: String) -> String {
    switch s {
    case "ok": return "精确匹配"
    case "warn": return "异常告警"
    case "fail": return "未通过 / 已阻断"
    case "na": return "未安装"
    default: return "待开启"
    }
}

// MARK: - 呼吸状态灯

struct PulseDot: View {
    let color: Color
    let active: Bool
    var size: CGFloat = 7
    @State private var pulse = false

    var body: some View {
        ZStack {
            if active {
                Circle()
                    .fill(color.opacity(0.35))
                    .frame(width: size * 2.1, height: size * 2.1)
                    .scaleEffect(pulse ? 1.2 : 0.75)
                    .opacity(pulse ? 0.15 : 0.75)
            }
            Circle()
                .fill(color)
                .frame(width: size, height: size)
        }
        .frame(width: size * 2.1, height: size * 2.1)
        .onAppear {
            if active { startPulse() }
        }
        .onChange(of: active) { newVal in
            if newVal { startPulse() } else { pulse = false }
        }
    }

    private func startPulse() {
        withAnimation(.easeInOut(duration: 1.05).repeatForever(autoreverses: true)) {
            pulse = true
        }
    }
}

// MARK: - 状态胶囊

struct StatusPill: View {
    let text: String
    let color: Color
    var icon: String? = nil

    var body: some View {
        HStack(spacing: 4) {
            if let icon = icon {
                Image(systemName: icon).font(.system(size: 10, weight: .semibold))
            }
            Text(text).font(.system(size: 10.5, weight: .medium))
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(Capsule().fill(color.opacity(0.13)))
        .foregroundColor(color)
    }
}

// MARK: - 统一卡片容器

struct PaneCard<Footer: View, Action: View>: View {
    var icon: String = "shield.lefthalf.filled"
    var iconTint: Color = Brand.accent
    var title: String
    var badge: (String, Color)? = nil
    var desc: String? = nil
    @ViewBuilder var footer: Footer
    @ViewBuilder var action: Action

    init(
        icon: String = "shield.lefthalf.filled",
        iconTint: Color = Brand.accent,
        title: String,
        badge: (String, Color)? = nil,
        desc: String? = nil,
        @ViewBuilder footer: () -> Footer,
        @ViewBuilder action: () -> Action
    ) {
        self.icon = icon
        self.iconTint = iconTint
        self.title = title
        self.badge = badge
        self.desc = desc
        self.footer = footer()
        self.action = action()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: 12) {
                RoundedRectangle(cornerRadius: 10)
                    .fill(iconTint.opacity(0.12))
                    .frame(width: 38, height: 38)
                    .overlay(
                        Image(systemName: icon)
                            .font(.system(size: 16, weight: .medium))
                            .foregroundColor(iconTint)
                    )
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(title).font(.system(size: 14.5, weight: .semibold))
                        if let b = badge {
                            StatusPill(text: b.0, color: b.1)
                        }
                    }
                    if let d = desc {
                        Text(d)
                            .font(.system(size: 11.5))
                            .foregroundColor(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 8)
            }
            Divider().padding(.vertical, 10)
            HStack(spacing: 10) {
                footer
                Spacer(minLength: 8)
                action
            }
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 12).fill(Brand.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Brand.cardBorder))
        .shadow(color: Color.black.opacity(0.03), radius: 3, x: 0, y: 1)
    }
}

extension PaneCard where Footer == AnyView {
    init(
        icon: String = "shield.lefthalf.filled",
        iconTint: Color = Brand.accent,
        title: String,
        badge: (String, Color)? = nil,
        desc: String? = nil,
        footerText: String? = nil,
        @ViewBuilder action: () -> Action
    ) {
        self.icon = icon
        self.iconTint = iconTint
        self.title = title
        self.badge = badge
        self.desc = desc
        if let f = footerText {
            self.footer = AnyView(
                Text(f).font(.system(size: 11)).foregroundColor(.secondary)
                    .lineLimit(1).truncationMode(.middle)
            )
        } else {
            self.footer = AnyView(EmptyView())
        }
        self.action = action()
    }
}

// MARK: - 细粒度异步反馈按钮

struct ActionButton: View {
    @ObservedObject var store: ChannelStore
    let actionId: String
    let title: String
    var runningTitle: String? = nil
    var doneTitle: String? = nil
    var icon: String? = nil
    var prominent: Bool = false
    var tint: Color? = nil
    var disabled: Bool = false
    var controlSize: ControlSize = .regular
    let perform: () -> Void

    private var running: Bool { store.isRunning(actionId) }
    private var done: Bool { store.isJustDone(actionId) }

    var body: some View {
        let label = HStack(spacing: 5) {
            if running {
                ProgressView()
                    .controlSize(.small)
                    .scaleEffect(0.75)
                    .frame(width: 12, height: 12)
                Text(runningTitle ?? "处理中…")
            } else if done {
                Image(systemName: "checkmark")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundColor(prominent ? .white : Brand.green)
                Text(doneTitle ?? title)
            } else {
                if let icon = icon {
                    Image(systemName: icon).font(.system(size: 11.5))
                }
                Text(title)
            }
        }

        Group {
            if prominent {
                Button(action: perform) { label }
                    .buttonStyle(.borderedProminent)
                    .tint(tint ?? Brand.accent)
            } else {
                Button(action: perform) { label }
                    .buttonStyle(.bordered)
                    .tint(tint)
            }
        }
        .controlSize(controlSize)
        .disabled(disabled || running)
    }
}

// MARK: - 底部特性胶囊

struct Chip: View {
    let icon: String
    let text: String
    var tint: Color = Brand.accent

    var body: some View {
        HStack(spacing: 5) {
            Image(systemName: icon)
                .font(.system(size: 10.5))
                .foregroundColor(tint)
            Text(text).font(.system(size: 11))
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(Capsule().fill(Brand.cardBg))
        .overlay(Capsule().stroke(Brand.cardBorder))
    }
}

// MARK: - 全局悬浮 Toast 通知条

struct ToastOverlay: View {
    @ObservedObject var store: ChannelStore

    var body: some View {
        VStack {
            if let t = store.toast {
                HStack(alignment: .center, spacing: 10) {
                    Image(systemName: iconName(t.kind))
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(accentColor(t.kind))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(t.text)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(.primary)
                        if let d = t.detail, !d.isEmpty {
                            Text(d)
                                .font(.system(size: 11))
                                .foregroundColor(.secondary)
                                .lineLimit(2)
                        }
                    }
                    if t.kind == .error, let d = t.detail, !d.isEmpty {
                        Button("复制") {
                            store.copyToPasteboard("\(t.text): \(d)", toastTitle: "已复制错误详情")
                        }
                        .controlSize(.small)
                    }
                    Button {
                        withAnimation(.easeOut(duration: 0.18)) {
                            store.dismissToast()
                        }
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundColor(.secondary)
                            .padding(4)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(
                    RoundedRectangle(cornerRadius: 12)
                        .fill(Color(nsColor: .windowBackgroundColor).opacity(0.96))
                        .shadow(color: Color.black.opacity(0.16), radius: 14, x: 0, y: 6)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 12)
                        .stroke(accentColor(t.kind).opacity(0.35), lineWidth: 1)
                )
                .transition(.move(edge: .top).combined(with: .opacity))
            }
            Spacer()
        }
        .padding(.top, 12)
        .padding(.horizontal, 20)
        .animation(.spring(response: 0.32, dampingFraction: 0.82), value: store.toast)
        .allowsHitTesting(store.toast != nil)
    }

    private func iconName(_ kind: ToastKind) -> String {
        switch kind {
        case .success: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        case .info: return "info.circle.fill"
        }
    }

    private func accentColor(_ kind: ToastKind) -> Color {
        switch kind {
        case .success: return Brand.green
        case .warning: return Brand.orange
        case .error: return Brand.red
        case .info: return Brand.blue
        }
    }
}

// MARK: - 原生二维码生成（CoreImage）

enum QRCodeGenerator {
    static func image(from string: String, size: CGFloat = 180) -> NSImage? {
        guard !string.isEmpty,
              let data = string.data(using: .utf8),
              let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }

        let extent = output.extent
        let scale = max(1, floor(size / max(extent.width, 1)))
        let scaled = output.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let rep = NSCIImageRep(ciImage: scaled)
        let img = NSImage(size: rep.size)
        img.addRepresentation(rep)
        return img
    }
}
