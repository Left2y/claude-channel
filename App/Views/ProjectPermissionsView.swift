import SwiftUI
import UniformTypeIdentifiers

struct ProjectPermissionsView: View {
    @ObservedObject var store: ChannelStore

    private struct Feedback {
        let text: String
        let isError: Bool
    }

    // Keep permission reads behind any write still finishing after the tab was closed.
    private static let permissionQueue = DispatchQueue(label: "ClaudeChannel.projectPermissions", qos: .userInitiated)

    @State private var projects: [ProjectPermission] = []
    @State private var activePolicy: Bool?
    @State private var selectedPath: String?
    @State private var selectionID = UUID()
    @State private var savedProject: ProjectPermission?
    @State private var choosingFolder = false
    @State private var loadingList = true
    @State private var loadingProject = false
    @State private var saving = false
    @State private var diagnosing = false
    @State private var gitRead = false
    @State private var ego = false
    @State private var keychainWrite = false
    @State private var portsText = ""
    @State private var listError: String?
    @State private var folderError: String?
    @State private var permissionFeedback: Feedback?
    @State private var diagnosticFeedback: Feedback?
    @State private var report: ProjectDoctorResponse?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                projectPicker
                if let selectedPath {
                    permissions
                    diagnostics(for: selectedPath)
                }
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 18)
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .onAppear(perform: loadProjects)
        .fileImporter(isPresented: $choosingFolder, allowedContentTypes: [.folder]) { result in
            switch result {
            case .success(let directory):
                selectProject(directory.path)
            case .failure(let error):
                folderError = "无法选择项目目录。\(error.localizedDescription)"
            }
        }
    }

    private var projectPicker: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                if let activePolicy {
                    StatusPill(
                        text: activePolicy ? "已安装沙盒已接入权限规则" : "已安装沙盒未接入权限规则",
                        color: activePolicy ? Brand.green : Brand.orange,
                        icon: activePolicy ? "checkmark.shield" : "exclamationmark.triangle"
                    )
                }
                Spacer(minLength: 8)
                if loadingList {
                    ProgressView().controlSize(.small).accessibilityLabel("正在加载已保存项目")
                }
                Menu("已保存项目") {
                    ForEach(projects) { project in
                        Button(project.path) { selectProject(project.path) }
                    }
                }
                .fixedSize()
                .disabled(projects.isEmpty || loadingList || saving)
                Button {
                    folderError = nil
                    choosingFolder = true
                } label: {
                    Label("选择文件夹…", systemImage: "folder")
                }
                .disabled(saving)
            }
            if let selectedPath {
                Text(selectedPath)
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
                    .accessibilityLabel("当前项目目录 \(selectedPath)")
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text(projects.isEmpty ? "选择要管理权限的项目文件夹。" : "选择文件夹，或打开一个已保存的项目。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            if let listError {
                HStack(alignment: .top) {
                    feedbackLabel(Feedback(text: listError, isError: true))
                    Button("重新加载项目", action: loadProjects)
                        .disabled(loadingList || saving)
                }
            }
            if let folderError {
                feedbackLabel(Feedback(text: folderError, isError: true))
            }
        }
        .controlSize(.small)
    }

    private var permissions: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("项目授权").font(.headline)
            Text("保存或撤销后，只有新启动的受沙盒保护的 Claude 进程会使用更新后的权限。旧版或手动配置的基础权限仍可能单独生效。")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if loadingProject {
                busyLabel("正在读取项目权限…")
            } else if let savedProject {
                permissionForm(savedProject)
            } else if let selectedPath {
                Button("重新读取项目权限") { selectProject(selectedPath) }
            }
            if let permissionFeedback {
                feedbackLabel(permissionFeedback)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10).fill(Brand.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Brand.cardBorder).allowsHitTesting(false))
    }

    private func permissionForm(_ project: ProjectPermission) -> some View {
        let ports = parsedPorts
        let changed = gitRead != project.gitRead || ego != project.ego || keychainWrite != project.keychainWrite
            || ports != project.ports.sorted()
        return VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 8) {
                capability("Git 共享元数据绑定", detail: "守护默认已自动放行有效 linked worktree 的共享 .git 读写；此处可显式固定元数据路径。", enabled: $gitRead)
                capability(
                    "Ego 浏览器访问（高风险）",
                    detail: "安全警告：开启后 Ego Lite 会在宿主系统直接运行浏览器与 Node.js 进程，完全绕过 Seatbelt 沙盒隔离和 10808 专属通道代理，可访问宿主文件系统、本机网络与外部进程。仅在明确信任当前项目时启用。",
                    enabled: $ego
                )
                capability("登录钥匙串兼容授权", detail: "守护默认已开放 macOS 登录钥匙串（login.keychain-db）读写以支持 OAuth 登录；旧版规则可在此显式开启。", enabled: $keychainWrite)
                VStack(alignment: .leading, spacing: 4) {
                    Text("固定 TCP 回环端口").font(.callout.weight(.medium))
                    TextField("端口号，以英文逗号分隔", text: $portsText)
                        .textFieldStyle(.roundedBorder)
                        .accessibilityLabel("固定 TCP 回环端口")
                    Text("允许出站连接到指定的本机 TCP 回环端口。请输入 1024–65535 之间的端口号，避开代理和专属通道端口。留空表示不添加端口。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if ports == nil {
                        Text("请输入以英文逗号分隔的有效端口号。")
                            .font(.caption)
                            .foregroundStyle(Brand.red)
                    }
                }
            }
            .disabled(saving)

            Divider()

            HStack(spacing: 8) {
                if saving {
                    busyLabel("正在更新权限…")
                } else {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(project.hasGrants ? "此目录已有保存的授权" : "此目录未保存项目授权")
                        if changed {
                            Text("有未保存的更改").foregroundStyle(Brand.orange)
                        }
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                Button("撤销项目授权") { updateProject(project, grants: []) }
                    .disabled(!project.hasGrants || saving || diagnosing)
                Button("保存权限") {
                    guard let ports else { return }
                    var grants: [String] = []
                    if gitRead { grants.append("--git-read") }
                    if ego { grants.append("--ego") }
                    if keychainWrite { grants.append("--keychain-write") }
                    if !ports.isEmpty { grants += ["--ports", ports.map(String.init).joined(separator: ",")] }
                    updateProject(project, grants: grants)
                }
                .buttonStyle(.borderedProminent)
                .tint(Brand.accent)
                .disabled(!changed || ports == nil || saving || diagnosing)
            }
            .controlSize(.small)
        }
    }

    private func capability(_ title: String, detail: String, enabled: Binding<Bool>) -> some View {
        Toggle(isOn: enabled) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.callout.weight(.medium))
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .accessibilityLabel(title)
        .accessibilityHint(detail)
    }

    private func diagnostics(for path: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Text("沙盒诊断").font(.headline)
                Spacer()
                if diagnosing {
                    busyLabel("正在诊断…")
                }
                Button {
                    runDiagnostics(for: path)
                } label: {
                    Label("运行诊断", systemImage: "stethoscope")
                }
                .controlSize(.small)
                .disabled(diagnosing || saving || loadingProject)
            }
            Text("按守护 CLI / IDE \(sandboxTitle(store.daemonSandboxProfile)) 规则探测此目录，结果适用于新启动的沙盒进程。")
                .font(.callout)
                .foregroundStyle(.secondary)
            if let diagnosticFeedback {
                feedbackLabel(diagnosticFeedback)
            }
            if let report, let profile = report.profile, let items = report.items {
                Text("诊断完成，使用规则 \(profile)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                if let policy = report.policy {
                    PolicyComparisonView(rows: policy)
                }
                ForEach(items) { item in
                    Divider()
                    HStack(alignment: .top, spacing: 8) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(item.title).font(.callout.weight(.medium))
                            if !item.detail.isEmpty {
                                Text(item.detail)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                                    .textSelection(.enabled)
                            }
                        }
                        Spacer(minLength: 8)
                        StatusPill(text: diagnosticStatus(item.state), color: checkStateColor(item.state), icon: checkStateSymbol(item.state))
                    }
                }
            }
        }
        .padding(.horizontal, 12)
    }

    private func diagnosticStatus(_ state: String) -> String {
        switch state {
        case "ok": return "通过"
        case "warn": return "需关注"
        case "fail": return "未通过"
        case "na": return "不适用"
        default: return state
        }
    }

    private func sandboxTitle(_ profile: String) -> String {
        switch profile {
        case "paranoid": return "全量隔离"
        case "strict": return "通道锁定"
        case "daily": return "零打扰"
        default: return "当前"
        }
    }

    private func feedbackLabel(_ feedback: Feedback) -> some View {
        Label(feedback.text, systemImage: feedback.isError ? "exclamationmark.circle" : "checkmark.circle")
            .font(.callout)
            .foregroundStyle(feedback.isError ? Brand.red : Brand.green)
            .fixedSize(horizontal: false, vertical: true)
            .textSelection(.enabled)
    }

    private func busyLabel(_ title: String) -> some View {
        HStack(spacing: 6) {
            ProgressView().controlSize(.small).accessibilityHidden(true)
            Text(title).font(.caption).foregroundStyle(.secondary)
        }
    }

    private var parsedPorts: [Int]? {
        let text = portsText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return [] }
        var ports: Set<Int> = []
        for field in text.split(separator: ",", omittingEmptySubsequences: false) {
            let digits = field.trimmingCharacters(in: .whitespacesAndNewlines)
            guard digits.utf8.allSatisfy({ (48...57).contains($0) }),
                  let port = Int(digits), (1024...65535).contains(port) else { return nil }
            ports.insert(port)
        }
        return ports.sorted()
    }

    private func loadProjects() {
        loadingList = true
        listError = nil
        runPermissions(["permissions", "list"]) { response, error in
            loadingList = false
            if let response {
                projects = response.projects ?? []
                activePolicy = response.activePolicy
            } else {
                listError = "无法加载已保存项目。\(error)"
            }
        }
    }

    private func selectProject(_ path: String) {
        guard !saving else { return }
        folderError = nil
        if selectedPath == path, savedProject != nil { return }
        let requestID = UUID()
        selectionID = requestID
        selectedPath = path
        savedProject = nil
        permissionFeedback = nil
        diagnosticFeedback = nil
        report = nil
        diagnosing = false
        loadingProject = true
        runPermissions(["permissions", "get", "--project", path]) { response, error in
            guard selectionID == requestID else { return }
            loadingProject = false
            if let response, let project = response.project {
                applyProject(project, response: response)
            } else {
                permissionFeedback = Feedback(text: "无法读取项目权限。\(error)", isError: true)
            }
        }
    }

    private func updateProject(_ project: ProjectPermission, grants: [String]) {
        guard !saving, !diagnosing, selectedPath == project.path else { return }
        saving = true
        permissionFeedback = nil
        runPermissions(["permissions", "set", "--project", project.path] + grants) { response, error in
            saving = false
            if let response, let updated = response.project {
                applyProject(updated, response: response)
                report = nil
                diagnosticFeedback = nil
                let action = updated.hasGrants ? "已保存项目权限。" : "已撤销项目授权。"
                let next = response.activePolicy == true ? "请重新启动受沙盒保护的 Claude 进程。" : "当前沙盒尚未加载项目权限规则。"
                permissionFeedback = Feedback(text: action + next, isError: false)
            } else {
                permissionFeedback = Feedback(text: "无法更新项目权限。\(error)", isError: true)
            }
        }
    }

    private func applyProject(_ project: ProjectPermission, response: ProjectPermissionsResponse) {
        listError = nil
        projects = response.projects ?? []
        activePolicy = response.activePolicy
        selectedPath = project.path
        savedProject = project
        gitRead = project.gitRead
        ego = project.ego
        keychainWrite = project.keychainWrite
        portsText = project.ports.map(String.init).joined(separator: ", ")
    }

    private func runPermissions(
        _ args: [String],
        completion: @escaping @MainActor (ProjectPermissionsResponse?, String) -> Void
    ) {
        Self.permissionQueue.async {
            let result = ChannelStore.callSync(args)
            let response = ChannelStore.decodeJSON(result.text, ProjectPermissionsResponse.self, label: "permissions")
            let success = result.code == 0 && response?.ok == true && response?.projects != nil && response?.activePolicy != nil
            let error = Self.commandError(response?.error, fallback: result.errorText, code: result.code)
            DispatchQueue.main.async { completion(success ? response : nil, error) }
        }
    }

    private func runDiagnostics(for path: String) {
        guard selectedPath == path, !diagnosing, !saving, !loadingProject else { return }
        let requestID = selectionID
        diagnosing = true
        report = nil
        diagnosticFeedback = nil
        DispatchQueue.global(qos: .userInitiated).async {
            let result = ChannelStore.callSync(["doctor", "--json", "--project", path])
            let response = ChannelStore.decodeJSON(result.text, ProjectDoctorResponse.self, label: "doctor")
            DispatchQueue.main.async {
                guard selectionID == requestID else { return }
                diagnosing = false
                if result.code == 0, let response, response.ok,
                   response.project != nil, response.profile != nil, response.items != nil {
                    report = response
                } else {
                    let error = Self.commandError(response?.error, fallback: result.errorText, code: result.code)
                    diagnosticFeedback = Feedback(text: "无法完成沙盒诊断。\(error)", isError: true)
                }
            }
        }
    }

    nonisolated private static func commandError(_ message: String?, fallback: String = "", code: Int32) -> String {
        if let message, !message.isEmpty { return message }
        let trimmed = fallback.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return String(trimmed.prefix(180)) }
        return code == 0 ? "无法读取命令结果。" : "命令退出码为 \(code)。"
    }
}
