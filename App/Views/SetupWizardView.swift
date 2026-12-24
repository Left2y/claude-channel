import SwiftUI

struct SetupWizardView: View {
    @ObservedObject var store: ChannelStore
    @Environment(\.dismiss) private var dismiss

    private enum Step: Int {
        case connect = 1, select, verify

        var title: String {
            switch self {
            case .connect: return "连接代理客户端"
            case .select: return "选择策略组和节点"
            case .verify: return "核验并启动通道"
            }
        }
    }

    @State private var step: Step = .connect
    @State private var request = SetupRequest()
    @State private var discovery: SetupResponse?
    @State private var verification: SetupResponse?
    @State private var canSave = false
    @State private var error: String?
    @State private var prefilled = false
    @FocusState private var endpointFocused: Bool
    @AccessibilityFocusState private var headingFocused: Bool
    @AccessibilityFocusState private var errorFocused: Bool

    private var groups: [SetupResponse.Group] { discovery?.groups ?? [] }
    private var group: SetupResponse.Group? { groups.first { $0.name == request.group } }
    private var saving: Bool { store.isRunning(SetupAction.save.id) }
    private var busy: Bool {
        saving || store.isRunning(SetupAction.discover.id) || store.isRunning(SetupAction.verify.id)
    }
    private var loadingCurrent: Bool { store.setupCurrent == nil && store.isRunning(SetupAction.current.id) }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                Text(step.title)
                    .font(.title2.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                    .accessibilityFocused($headingFocused)
                Spacer()
                Text("第 \(step.rawValue) 步，共 3 步")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            .padding(22)

            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if let error {
                        Label(error, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(Brand.red)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityFocused($errorFocused)
                    }
                    switch step {
                    case .connect: connectionFields
                    case .select: selectionFields
                    case .verify: verificationResults
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(22)
            }
            .id(step)
            Divider()
            footer
                .padding(16)
        }
        .frame(width: 540, height: 456)
        .interactiveDismissDisabled(saving)
        .onAppear {
            prefill(store.setupCurrent)
            headingFocused = true
        }
        .onDisappear {
            request.secret = ""
        }
        .onChange(of: store.setupCurrent) { prefill($0) }
        .onChange(of: step) { _ in headingFocused = true }
        .onChange(of: error) { errorFocused = $0 != nil }
    }

    private var connectionFields: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("先打开代理客户端并启动 Mihomo。向导会读取现有策略，不会替你切换节点或修改客户端配置。")
                .foregroundStyle(.secondary)
            if loadingCurrent {
                ProgressView("正在读取现有配置…")
                    .controlSize(.small)
            } else {
                Picker("代理客户端", selection: Binding(get: { request.transport }, set: changeTransport)) {
                    ForEach(SetupTransport.allCases) { Text($0.title).tag($0) }
                }

                switch request.transport {
                case .party:
                    Text("Clash Party 运行时，应用会自动查找它的控制器。")
                        .foregroundStyle(.secondary)
                case .http:
                    Text("在 Clash Verge Rev 中启用外部控制器，填入本机地址与设置中的密钥。")
                        .foregroundStyle(.secondary)
                    connectionField("外部控制器地址", prompt: "http://127.0.0.1:9097")
                    VStack(alignment: .leading, spacing: 5) {
                        Text("控制器密钥").font(.headline).accessibilityHidden(true)
                        SecureField("控制器密钥", text: connectionInput(\.secret), prompt: Text("可留空"))
                            .labelsHidden()
                            .accessibilityLabel("控制器密钥")
                            .disabled(request.clearSavedSecret)
                        Toggle("使用无密钥连接，并在保存时清除此地址的旧密钥", isOn: Binding(
                            get: { request.clearSavedSecret },
                            set: { value in
                                request.clearSavedSecret = value
                                request.secret = ""
                                discovery = nil
                                error = nil
                            }
                        ))
                        Text("密钥留空会沿用此地址保存的密钥。新密钥通过核验后写入本机专用凭据文件，仅当前用户可读写。")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                case .unix:
                    connectionField("Unix 套接字路径", prompt: "/tmp/mihomo.sock")
                    Text("填入 Mihomo 配置中 external-controller-unix 对应的绝对路径。")
                        .foregroundStyle(.secondary)
                }
                if discovery != nil {
                    connectionSummary
                }
            }
        }
        .disabled(busy)
    }

    private func connectionField(_ label: String, prompt: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label).font(.headline).accessibilityHidden(true)
            TextField(label, text: connectionInput(\.endpoint), prompt: Text(prompt))
                .labelsHidden()
                .accessibilityLabel(label)
                .focused($endpointFocused)
        }
    }

    private var connectionSummary: some View {
        HStack(spacing: 8) {
            StatusPill(text: "已连接", color: Brand.green, icon: "checkmark.circle.fill")
            if let port = discovery?.port {
                Text("代理端口 \(port)").monospacedDigit()
            }
            if let version = discovery?.version, !version.isEmpty {
                Text("Mihomo \(version)")
            }
        }
        .accessibilityElement(children: .combine)
    }

    private var selectionFields: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("先在代理客户端中切到要使用的节点，再在这里选中同一个节点。推荐标记仅供参考，能否使用以核验结果为准。")
                .foregroundStyle(.secondary)
            Picker("策略组", selection: Binding(get: { request.group }, set: selectGroup)) {
                Text("请选择策略组").tag("")
                ForEach(groups) { Text($0.name).tag($0.name) }
            }
            if let group {
                if !group.now.isEmpty {
                    Text("读取时选中的节点：\(group.now)")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Picker("节点", selection: $request.node) {
                    Text("请选择节点").tag("")
                    ForEach(group.nodes) { node in
                        Text(node.recommended ? "\(node.name)（推荐）" : node.name).tag(node.name)
                    }
                }
            }
        }
    }

    private var verificationResults: some View {
        VStack(alignment: .leading, spacing: 12) {
            LabeledContent("策略组", value: request.group)
            LabeledContent("节点", value: request.node)
            if store.isRunning(SetupAction.verify.id) {
                ProgressView("正在核验当前节点、分流和出口…")
                    .controlSize(.small)
            }
            if let result = verification {
                if result.ok {
                    StatusPill(text: "分流与出口核验通过", color: Brand.green, icon: "checkmark.circle.fill")
                    if let ip = result.egressIp, !ip.isEmpty {
                        LabeledContent("出口 IP", value: ip)
                    }
                }
                if let checks = result.checks, !checks.isEmpty {
                    Divider()
                    ForEach(checks) { check in
                        HStack(alignment: .top, spacing: 12) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(check.host).font(.body.weight(.medium))
                                if !check.detail.isEmpty {
                                    Text(check.detail)
                                        .font(.callout)
                                        .foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                            Spacer(minLength: 8)
                            StatusPill(
                                text: check.ok ? "通过" : "未通过",
                                color: check.ok ? Brand.green : Brand.red,
                                icon: check.ok ? "checkmark.circle" : "xmark.circle"
                            )
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
            if let result = verification, !result.ok {
                VStack(alignment: .leading, spacing: 8) {
                    Label("分流走错组？一键复制 Mihomo 防分裂覆写", systemImage: "wand.and.stars")
                        .font(.callout.weight(.semibold))
                        .foregroundStyle(Brand.accent)
                    Text("已按策略组「\(request.group)」生成 2026.12 核实版规则（遥测 REJECT + QUIC 阻断 + Claude/Stripe/KYC 锁组 + 官方 IP 段）。粘贴到客户端覆写后重测，绝不自动改你的订阅。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 8) {
                        ActionButton(
                            store: store,
                            actionId: "copy_override_yaml",
                            title: "复制 YAML 覆写",
                            runningTitle: "生成中…",
                            doneTitle: "已复制 YAML",
                            icon: "doc.on.doc",
                            prominent: true,
                            controlSize: .small
                        ) {
                            store.copyMihomoOverride(format: "yaml", group: request.group)
                        }
                        ActionButton(
                            store: store,
                            actionId: "copy_override_js",
                            title: "复制 JS 覆写",
                            runningTitle: "生成中…",
                            doneTitle: "已复制 JS",
                            icon: "chevron.left.forwardslash.chevron.right",
                            controlSize: .small
                        ) {
                            store.copyMihomoOverride(format: "js", group: request.group)
                        }
                    }
                }
                .padding(11)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 9).fill(Brand.accent.opacity(0.08)))
                .overlay(RoundedRectangle(cornerRadius: 9).stroke(Brand.accent.opacity(0.25)))
            }
            if canSave {
                Text("保存会启动或重启专属通道。IP 防漏守护可在启动中心单独开启。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var footer: some View {
        HStack(spacing: 10) {
            Button("关闭") {
                request.secret = ""
                dismiss()
            }
                .keyboardShortcut(.cancelAction)
                .disabled(saving)
            if step != .connect {
                Button("上一步") { goBack() }
                    .disabled(busy)
            }
            Spacer()
            switch step {
            case .connect:
                if discovery != nil {
                    Button("选择策略组和节点") { step = .select }
                        .buttonStyle(.borderedProminent)
                        .tint(Brand.accent)
                        .keyboardShortcut(.defaultAction)
                } else {
                    ActionButton(
                        store: store, actionId: SetupAction.discover.id,
                        title: error == nil ? "连接并读取策略组" : "重试连接", runningTitle: "正在连接…",
                        prominent: true, disabled: busy || loadingCurrent, perform: discover
                    )
                    .keyboardShortcut(.defaultAction)
                }
            case .select:
                Button("核验节点和分流", action: verify)
                    .buttonStyle(.borderedProminent)
                    .tint(Brand.accent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(request.group.isEmpty || request.node.isEmpty || busy)
            case .verify:
                if canSave {
                    ActionButton(
                        store: store, actionId: SetupAction.save.id,
                        title: "保存并启动通道", runningTitle: "正在保存并启动…", prominent: true,
                        disabled: store.isRunning("toggle_channel"), perform: save
                    )
                    .keyboardShortcut(.defaultAction)
                } else {
                    ActionButton(
                        store: store, actionId: SetupAction.verify.id,
                        title: "重新核验", runningTitle: "正在核验…", prominent: true,
                        disabled: saving, perform: verify
                    )
                    .keyboardShortcut(.defaultAction)
                }
            }
        }
    }

    private func prefill(_ response: SetupResponse?) {
        guard !prefilled, let response else { return }
        prefilled = true
        guard response.ok, let transport = response.transport.flatMap(SetupTransport.init(rawValue:)) else { return }
        request = SetupRequest(transport: transport, endpoint: response.endpoint ?? "",
                               group: response.group ?? "", node: response.node ?? "")
    }

    private func changeTransport(_ transport: SetupTransport) {
        guard transport != request.transport else { return }
        request = SetupRequest(transport: transport)
        discovery = nil
        error = nil
    }

    private func connectionInput(_ field: WritableKeyPath<SetupRequest, String>) -> Binding<String> {
        Binding(get: { request[keyPath: field] }, set: { value in
            request[keyPath: field] = value
            discovery = nil
            error = nil
        })
    }

    private func discover() {
        if request.transport != .party {
            request.endpoint = request.endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !request.endpoint.isEmpty else {
                error = request.transport == .http ? "请填写外部控制器地址。" : "请填写 Unix 套接字路径。"
                endpointFocused = true
                return
            }
        }
        error = nil
        store.runSetup(.discover, request: request) { result in
            guard result.ok else {
                error = result.error ?? "无法连接。请确认代理客户端已启动，并检查控制器设置。"
                return
            }
            guard let available = result.groups?.filter({ !$0.nodes.isEmpty }), !available.isEmpty else {
                error = "连接成功，但没有可用策略组。请在客户端载入包含节点的配置后重试。"
                return
            }
            var connected = result
            connected.groups = available
            discovery = connected
            let existing = available.first { $0.name == request.group }
            let preferred = existing ?? available.first { $0.name == "Claude" }
            let chosen = preferred ?? (available.count == 1 ? available.first : nil)
            request.group = chosen?.name ?? ""
            request.node = preferredNode(in: chosen, retaining: existing == nil ? "" : request.node)
        }
    }

    private func preferredNode(in group: SetupResponse.Group?, retaining node: String = "") -> String {
        guard let group else { return "" }
        if group.nodes.contains(where: { $0.name == node }) { return node }
        return group.nodes.contains(where: { $0.name == group.now }) ? group.now : ""
    }

    private func selectGroup(_ name: String) {
        request.group = name
        request.node = preferredNode(in: group)
    }

    private func verify() {
        guard !busy, !request.group.isEmpty, !request.node.isEmpty else { return }
        error = nil
        verification = nil
        canSave = false
        step = .verify
        store.runSetup(.verify, request: request) { result in
            verification = result
            canSave = result.ok
            if !result.ok {
                error = result.error ?? "核验未通过。请检查分流规则，并确认客户端选中了这个节点。"
            }
        }
    }

    private func save() {
        guard canSave else { return }
        error = nil
        store.runSetup(.save, request: request) { result in
            if result.ok {
                request.secret = ""
                store.selectedTab = .launch
                store.showToast(.success, "配置已保存，专属通道已启动")
                dismiss()
            } else {
                if result.checks != nil || result.egressIp != nil {
                    verification = result
                }
                canSave = false
                error = result.error ?? "保存或启动失败。请按提示检查后重新核验。"
            }
        }
    }

    private func goBack() {
        error = nil
        step = step == .verify ? .select : .connect
    }
}
