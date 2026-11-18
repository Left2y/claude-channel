import Foundation
import AppKit
import Network
import Darwin

// MARK: - 局域网小火箭配置 HTTP 分发微服务端

final class RocketShareServer {
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "app.alma.claude-channel.rocket-http")
    private var confProvider: () -> String
    private(set) var port: UInt16 = 0

    init(confProvider: @escaping () -> String) {
        self.confProvider = confProvider
    }

    var shareURL: String {
        guard port > 0, let ip = Self.localIPv4() else { return "" }
        return "http://\(ip):\(port)/claude-residential.conf"
    }

    var shadowrocketSchemeURL: String {
        let raw = shareURL
        guard !raw.isEmpty else { return "" }
        return "shadowrocket://config/add/\(raw)"
    }

    func startIfNeeded(onReady: @escaping () -> Void) {
        if listener != nil && port > 0 {
            onReady()
            return
        }
        stop()
        do {
            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            let l = try NWListener(using: params)
            l.stateUpdateHandler = { [weak self] state in
                guard let self = self else { return }
                if case .ready = state {
                    self.port = l.port?.rawValue ?? 0
                    DispatchQueue.main.async { onReady() }
                }
            }
            l.newConnectionHandler = { [weak self] conn in
                self?.handle(conn)
            }
            l.start(queue: queue)
            self.listener = l
        } catch {
            NSLog("RocketShareServer start failed: %@", error.localizedDescription)
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
        port = 0
    }

    private func handle(_ conn: NWConnection) {
        conn.start(queue: queue)
        conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] _, _, _, _ in
            guard let self = self else {
                conn.cancel()
                return
            }
            let bodyText = self.confProvider()
            let bodyData = bodyText.data(using: .utf8) ?? Data()
            let headers = [
                "HTTP/1.1 200 OK",
                "Content-Type: text/plain; charset=utf-8",
                "Content-Disposition: attachment; filename=\"claude-residential.conf\"",
                "Content-Length: \(bodyData.count)",
                "Cache-Control: no-store",
                "Connection: close",
                "",
                ""
            ].joined(separator: "\r\n")
            var packet = headers.data(using: .utf8) ?? Data()
            packet.append(bodyData)
            conn.send(content: packet, completion: .contentProcessed { _ in
                conn.cancel()
            })
        }
    }

    static func localIPv4() -> String? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }

        var preferred: String?
        var fallback: String?
        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let cur = ptr {
            let addr = cur.pointee
            let flags = Int32(addr.ifa_flags)
            let isUp = (flags & IFF_UP) != 0 && (flags & IFF_LOOPBACK) == 0
            if isUp, let sa = addr.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) {
                let name = String(cString: addr.ifa_name)
                var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, socklen_t(sa.pointee.sa_len),
                               &hostname, socklen_t(hostname.count),
                               nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: hostname)
                    if !ip.hasPrefix("169.254.") && !ip.hasPrefix("127.") {
                        if name == "en0" || name == "en1" {
                            preferred = ip
                            break
                        } else if !name.hasPrefix("utun") && !name.hasPrefix("awdl") && fallback == nil {
                            fallback = ip
                        }
                    }
                }
            }
            ptr = addr.ifa_next
        }
        return preferred ?? fallback
    }
}

// MARK: - 全局状态与指令中心

final class ChannelStore: ObservableObject {
    @Published var selectedTab: AppTab = .launch {
        didSet { onTabChanged(selectedTab) }
    }
    @Published var status: ChannelStatus?
    @Published private(set) var setupCurrent: SetupResponse?
    @Published var checks: [CheckItem] = []
    @Published var checksTs: Int?
    @Published var nodes: NodeList?
    @Published var routeReport: RouteReport?
    @Published var lastHitDelta: Int = 0
    @Published var lastRoutesRefresh: Date?
    @Published var bridgeLogs: [String] = []
    @Published var guardLogs: [String] = []
    @Published var wipeSizes: [String: Int64] = [:]
    @Published var wipeCounts: [String: Int] = [:]
    @Published var confText: String = ""
    @Published var rocketURL: String = ""
    @Published var rocketHTTPURL: String = ""

    @Published var activeActions: Set<String> = []
    @Published var doneActions: Set<String> = []
    @Published var toast: ToastMessage?

    @Published var sandbox: String = UserDefaults.standard.string(forKey: "sandboxProfile") ?? "strict" {
        didSet { UserDefaults.standard.set(sandbox, forKey: "sandboxProfile") }
    }

    static let guardDir = NSString(string: "~/.local/share/claude-channel").expandingTildeInPath
    static let configPath = NSString(string: "~/.config/alma/claude-channel/config.json").expandingTildeInPath
    static let python = "/usr/bin/python3"

    static var scriptPath: String {
        if let res = Bundle.main.resourceURL?.appendingPathComponent("channel.py").path,
           FileManager.default.fileExists(atPath: res) {
            return res
        }
        let skill = NSString(string: "~/.config/alma/skills/claude-channel/channel.py").expandingTildeInPath
        if FileManager.default.fileExists(atPath: skill) { return skill }
        return skill
    }

    var daemonDir: String? { Bundle.main.resourceURL?.appendingPathComponent("daemon").path }

    private var timer: Timer?
    private var toastTimer: Timer?
    private var prevTotalHits: Int?
    private var rocketServer: RocketShareServer?

    struct CmdResult {
        let code: Int32
        let text: String
    }

    init() {
        rocketServer = RocketShareServer { [weak self] in
            self?.confText ?? ""
        }
        bootstrap()
        let t = Timer.scheduledTimer(withTimeInterval: 5.0, repeats: true) { [weak self] _ in
            self?.tick5s()
        }
        RunLoop.main.add(t, forMode: .common)
        self.timer = t
    }

    deinit {
        timer?.invalidate()
        toastTimer?.invalidate()
        rocketServer?.stop()
    }

    // MARK: - 动作状态与 Toast

    func isRunning(_ id: String) -> Bool { activeActions.contains(id) }
    func isJustDone(_ id: String) -> Bool { doneActions.contains(id) }

    func showToast(_ kind: ToastKind, _ text: String, detail: String? = nil) {
        DispatchQueue.main.async {
            self.toastTimer?.invalidate()
            let msg = ToastMessage(kind, text, detail: detail)
            self.toast = msg
            if kind != .error {
                let targetId = msg.id
                self.toastTimer = Timer.scheduledTimer(withTimeInterval: 3.6, repeats: false) { [weak self] _ in
                    guard let self = self else { return }
                    if self.toast?.id == targetId {
                        self.toast = nil
                    }
                }
            }
        }
    }

    func dismissToast() {
        toastTimer?.invalidate()
        toast = nil
    }

    private func markDone(_ id: String) {
        doneActions.insert(id)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.6) { [weak self] in
            self?.doneActions.remove(id)
        }
    }

    // MARK: - 底层脚本调用

    func call(_ args: [String]) -> CmdResult {
        Self.callSync(args)
    }

    private static func makeProcess(_ args: [String]) -> Process {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: Self.python)
        p.arguments = [Self.scriptPath] + args
        var env = ProcessInfo.processInfo.environment
        env["LANG"] = "en_US.UTF-8"
        p.environment = env
        p.currentDirectoryURL = URL(fileURLWithPath: NSHomeDirectory())
        return p
    }

    static func callSync(_ args: [String]) -> CmdResult {
        let p = makeProcess(args)
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do { try p.run() } catch { return CmdResult(code: -1, text: error.localizedDescription) }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return CmdResult(code: p.terminationStatus, text: String(data: data, encoding: .utf8) ?? "")
    }

    private static func callSetup(_ action: SetupAction, request: SetupRequest?) -> SetupResponse {
        let fallback = SetupResponse(ok: false, error: "无法读取配置向导的结果。请重试；如果仍然失败，请确认应用资源完整。")
        let process = makeProcess(["setup", action.rawValue])
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        let input = request.map { _ in Pipe() }
        if let input {
            process.standardInput = input
        } else {
            process.standardInput = FileHandle.nullDevice
        }

        do {
            let payload = try request.map { try JSONEncoder().encode($0) }
            if let input {
                // 进程提前退出时，写入应报告错误而不是向应用发送 SIGPIPE。
                guard fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else {
                    return fallback
                }
            }
            try process.run()
            if let input, let payload {
                // setup 先读取 JSON 到 EOF，随后才输出结果。凭据只通过这个匿名管道传递。
                try? input.fileHandleForWriting.write(contentsOf: payload)
                try? input.fileHandleForWriting.close()
            }
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            let decoder = JSONDecoder()
            decoder.keyDecodingStrategy = .convertFromSnakeCase
            let response = try decoder.decode(SetupResponse.self, from: data)
            return process.terminationStatus == 0 || !response.ok ? response : fallback
        } catch {
            return fallback
        }
    }

    func refreshSetupCurrent() {
        runSetup(.current) { self.setupCurrent = $0 }
    }

    func runSetup(_ action: SetupAction, request: SetupRequest? = nil, completion: @escaping (SetupResponse) -> Void) {
        guard !isRunning(action.id) else { return }
        activeActions.insert(action.id)
        DispatchQueue.global(qos: .userInitiated).async {
            let response = Self.callSetup(action, request: request)
            DispatchQueue.main.async {
                self.activeActions.remove(action.id)
                if action == .save {
                    self.refreshStatus()
                    self.loadLogs()
                    self.refreshNodes()
                    self.refreshSetupCurrent()
                }
                completion(response)
            }
        }
    }

    func decode<T: Decodable>(_ text: String, _ type: T.Type, label: String) -> T? {
        Self.decodeJSON(text, type, label: label)
    }

    static func decodeJSON<T: Decodable>(_ text: String, _ type: T.Type, label: String) -> T? {
        guard let d = text.data(using: .utf8), !d.isEmpty else { return nil }
        let dec = JSONDecoder()
        dec.keyDecodingStrategy = .convertFromSnakeCase
        do {
            return try dec.decode(type, from: d)
        } catch {
            NSLog("[ClaudeChannel] decode %@ failed: %@", label, String(describing: error))
            return nil
        }
    }

    func runAction(
        id: String,
        args: [String],
        okText: String,
        refreshNodesAfter: Bool = false,
        refreshRoutesAfter: Bool = false,
        refreshChecksAfter: Bool = false,
        completion: ((CmdResult) -> Void)? = nil
    ) {
        guard !activeActions.contains(id) else { return }
        activeActions.insert(id)
        DispatchQueue.global(qos: .userInitiated).async {
            let r = self.call(args)
            DispatchQueue.main.async {
                self.activeActions.remove(id)
                if r.code == 0 {
                    self.markDone(id)
                    self.showToast(.success, okText)
                } else {
                    let trimmed = r.text.trimmingCharacters(in: .whitespacesAndNewlines)
                    let summary = trimmed.isEmpty ? "命令返回退出码 \(r.code)" : String(trimmed.prefix(180))
                    self.showToast(.error, "操作失败", detail: summary)
                }
                self.refreshStatus()
                self.loadLogs()
                if refreshNodesAfter { self.refreshNodes() }
                if refreshRoutesAfter { self.refreshRoutes(trackDelta: false) }
                if refreshChecksAfter { self.refreshChecks(cached: false) }
                completion?(r)
            }
        }
    }

    // MARK: - 定时与分栏刷新

    private func bootstrap() {
        refreshSetupCurrent()
        refreshStatus()
        loadLogs()
        refreshChecks(cached: true)
        refreshNodes()
        refreshRoutes(trackDelta: false)
        refreshConf()
        refreshWipeSizes()
    }

    private func tick5s() {
        refreshStatus()
        loadLogs()
        if selectedTab == .routes || routeReport?.watching == true {
            refreshRoutes(trackDelta: selectedTab == .routes)
        }
    }

    private func onTabChanged(_ tab: AppTab) {
        switch tab {
        case .nodes:
            refreshNodes()
        case .wipe:
            refreshWipeSizes()
        case .rocket:
            refreshConf()
            startRocketServer()
        case .security:
            if checks.isEmpty { refreshChecks(cached: true) }
        case .routes:
            refreshRoutes(trackDelta: false)
        case .usage:
            loadLogs()
        case .launch:
            refreshStatus()
        }
    }

    func refreshStatus() {
        DispatchQueue.global(qos: .utility).async {
            let r = self.call(["status", "--json"])
            let parsed = self.decode(r.text, ChannelStatus.self, label: "ChannelStatus")
            DispatchQueue.main.async {
                if let p = parsed { self.status = p }
            }
        }
    }

    func refreshNodes() {
        DispatchQueue.global(qos: .userInitiated).async {
            let r = self.call(["nodes", "--json"])
            let nl = self.decode(r.text, NodeList.self, label: "NodeList")
            DispatchQueue.main.async {
                if let nl = nl { self.nodes = nl }
            }
        }
    }

    func refreshChecks(cached: Bool, userInitiated: Bool = false) {
        let actionId = "checks_refresh"
        if userInitiated {
            guard !activeActions.contains(actionId) else { return }
            activeActions.insert(actionId)
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let args = cached ? ["checks", "--cached", "--json"] : ["checks", "--json"]
            let r = self.call(args)
            let cr = self.decode(r.text, CheckReport.self, label: "CheckReport")
            DispatchQueue.main.async {
                if userInitiated {
                    self.activeActions.remove(actionId)
                    if cr != nil {
                        self.markDone(actionId)
                        self.showToast(.success, "七项安全穿透核验已更新")
                    } else {
                        self.showToast(.error, "核验失败", detail: String(r.text.prefix(160)))
                    }
                }
                if let cr = cr {
                    self.checks = cr.items
                    self.checksTs = cr.ts
                }
            }
        }
    }

    func refreshRoutes(trackDelta: Bool, userInitiated: Bool = false) {
        let actionId = "routes_refresh"
        if userInitiated {
            guard !activeActions.contains(actionId) else { return }
            activeActions.insert(actionId)
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let r = self.call(["routes", "--json"])
            let rr = self.decode(r.text, RouteReport.self, label: "RouteReport")
            DispatchQueue.main.async {
                if userInitiated {
                    self.activeActions.remove(actionId)
                    if rr != nil {
                        self.markDone(actionId)
                        self.showToast(.success, "规则监控数据已刷新")
                    } else {
                        self.showToast(.error, "刷新路由失败")
                    }
                }
                if let rr = rr {
                    let curTotal = rr.totalHits ?? rr.items.reduce(0) { $0 + $1.hits }
                    if trackDelta, let prev = self.prevTotalHits {
                        self.lastHitDelta = curTotal > prev ? (curTotal - prev) : 0
                    } else if curTotal < (self.prevTotalHits ?? 0) {
                        self.lastHitDelta = 0
                    }
                    self.prevTotalHits = curTotal
                    self.routeReport = rr
                    self.lastRoutesRefresh = Date()
                }
            }
        }
    }

    func refreshConf() {
        DispatchQueue.global(qos: .utility).async {
            let r = self.call(["conf"])
            if r.code == 0, !r.text.isEmpty {
                DispatchQueue.main.async {
                    self.confText = r.text
                    self.rocketHTTPURL = self.rocketServer?.shareURL ?? ""
                    self.rocketURL = self.rocketServer?.shadowrocketSchemeURL ?? ""
                }
            }
        }
    }

    func startRocketServer() {
        rocketServer?.startIfNeeded { [weak self] in
            guard let self = self else { return }
            self.rocketHTTPURL = self.rocketServer?.shareURL ?? ""
            self.rocketURL = self.rocketServer?.shadowrocketSchemeURL ?? ""
        }
    }

    func loadLogs() {
        DispatchQueue.global(qos: .utility).async {
            let bPath = (Self.guardDir as NSString).appendingPathComponent("bridge.log")
            let gPath = (Self.guardDir as NSString).appendingPathComponent("guard.log")
            let bLines = ((try? String(contentsOfFile: bPath, encoding: .utf8)) ?? "")
                .split(separator: "\n", omittingEmptySubsequences: true).suffix(60).map(String.init)
            let gLines = ((try? String(contentsOfFile: gPath, encoding: .utf8)) ?? "")
                .split(separator: "\n", omittingEmptySubsequences: true).suffix(60).map(String.init)
            DispatchQueue.main.async {
                self.bridgeLogs = bLines
                self.guardLogs = gLines
            }
        }
    }

    // MARK: - 业务操作

    func toggleChannel() {
        let running = status?.channelRunning == true
        let args = running ? ["autostart", "off"] : ["autostart", "on"]
        let msg = running ? "已停止 10808 专属通道" : "10808 专属通道已常驻启动"
        runAction(id: "toggle_channel", args: args, okText: msg)
    }

    func toggleGuard() {
        let running = status?.guardRunning == true
        if running {
            runAction(id: "toggle_guard", args: ["guard", "off"],
                      okText: "IP 守护已关闭，claude 命令已还原",
                      refreshChecksAfter: true)
        } else {
            var args = ["guard", "on"]
            if let d = daemonDir { args += ["--daemon", d] }
            runAction(id: "toggle_guard", args: args,
                      okText: "IP 守护已常驻启动，claude 命令已接管",
                      refreshChecksAfter: true)
        }
    }

    func toggleRouteWatch() {
        let watching = routeReport?.watching == true
        if watching {
            runAction(id: "toggle_watch", args: ["routes", "--stop"],
                      okText: "已暂停后台规则流量计数",
                      refreshRoutesAfter: true)
        } else {
            runAction(id: "toggle_watch", args: ["routes", "--start"],
                      okText: "已启动规则流量采集（每 5s 自动刷新）",
                      refreshRoutesAfter: true)
        }
    }

    func resetRouteHits() {
        prevTotalHits = 0
        lastHitDelta = 0
        runAction(id: "reset_routes", args: ["routes", "--reset"],
                  okText: "规则命中统计已清零",
                  refreshRoutesAfter: true)
    }

    func bindNode(_ node: String, switchFirst: Bool) {
        var args = ["bind", node]
        if switchFirst { args.append("--switch") }
        let msg = switchFirst ? "已切至并绑定「\(node)」" : "已改绑唯一放行节点为「\(node)」"
        runAction(id: switchFirst ? "bind_\(node)" : "bind_current",
                  args: args, okText: msg,
                  refreshNodesAfter: true, refreshChecksAfter: false)
    }

    func setTimezone(_ tz: String, label: String) {
        let dir = (Self.configPath as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        var cfg: [String: Any] = [:]
        if let d = try? Data(contentsOf: URL(fileURLWithPath: Self.configPath)),
           let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
            cfg = obj
        }
        cfg["tz"] = tz
        if let d = try? JSONSerialization.data(withJSONObject: cfg, options: [.prettyPrinted, .withoutEscapingSlashes]) {
            try? d.write(to: URL(fileURLWithPath: Self.configPath))
        }
        // 同步到 channel_config.json
        let ccPath = (Self.guardDir as NSString).appendingPathComponent("channel_config.json")
        var cc: [String: Any] = [:]
        if let d = try? Data(contentsOf: URL(fileURLWithPath: ccPath)),
           let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
            cc = obj
        }
        cc["target_timezone"] = tz
        if let d = try? JSONSerialization.data(withJSONObject: cc) {
            try? d.write(to: URL(fileURLWithPath: ccPath))
        }
        refreshStatus()
        showToast(.success, "已切换通道注入时区：\(label)", detail: "仅作用于通道内 Claude 进程，macOS 系统时区保持不变")
    }

    func syncSystemTimezone(_ tz: String, label: String) {
        let actionId = "sync_sys_tz"
        guard !activeActions.contains(actionId) else { return }
        activeActions.insert(actionId)
        DispatchQueue.global(qos: .userInitiated).async {
            let script = "do shell script \"/bin/ln -sf '/var/db/timezone/zoneinfo/\(tz)' /etc/localtime && (/usr/bin/killall -HUP timed 2>/dev/null || true)\" with administrator privileges"
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", script]
            var errMsg = ""
            do {
                try p.run(); p.waitUntilExit()
            } catch {
                errMsg = error.localizedDescription
            }
            DispatchQueue.main.async {
                self.activeActions.remove(actionId)
                if p.terminationStatus == 0 && errMsg.isEmpty {
                    self.markDone(actionId)
                    self.showToast(.success, "系统时区已同步为 \(label)")
                } else {
                    self.showToast(.warning, "未同步系统时区", detail: errMsg.isEmpty ? "管理员授权已取消" : errMsg)
                }
            }
        }
    }

    func openClaudeCode() {
        var args = ["run", "--", "claude"]
        if ["daily", "strict", "paranoid"].contains(sandbox) {
            args = ["sandbox", "--profile", sandbox, "--", "claude"]
        }
        let dir = NSString(string: "~/Library/Application Support/ClaudeChannel").expandingTildeInPath
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let file = (dir as NSString).appendingPathComponent("启动 Claude Code.command")
        let body = """
        #!/bin/zsh
        export PATH=/opt/homebrew/bin:/usr/local/bin:$PATH
        cd ~
        clear
        echo "Claude 专属通道 —— 正在实时核验专属住宅出口…"
        echo
        exec \(Self.python) "\(Self.scriptPath)" \(args.map { "'\($0)'" }.joined(separator: " "))
        """
        do {
            try body.write(toFile: file, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: file)
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/open")
            p.arguments = ["-a", "Terminal", file]
            try p.run()
            showToast(.success, "已在终端拉起 Claude Code", detail: "沙盒档位：\(sandbox) · 核验未通过将自动拦截")
        } catch {
            showToast(.error, "拉起终端失败", detail: error.localizedDescription)
        }
    }

    func openWebSafe() {
        guard status?.ok == true else {
            showToast(.warning, "已防漏拦截：当前非住宅出口", detail: "请先在「节点换绑」切回绑定住宅节点再启动网页版")
            return
        }
        let chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        guard FileManager.default.fileExists(atPath: chrome) else {
            showToast(.error, "未检测到 Google Chrome", detail: "请先安装 Chrome 浏览器")
            return
        }
        let profile = (Self.guardDir as NSString).appendingPathComponent("claude-web-profile")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: chrome)
        p.arguments = [
            "--user-data-dir=\(profile)",
            "--proxy-server=socks5://127.0.0.1:\(cfgPort())",
            "--proxy-bypass-list=<-loopback>",
            "--lang=en-US", "--accept-lang=en-US,en",
            "--disable-features=Translate,TranslateUI",
            "--disable-webrtc",
            "--enforce-webrtc-ip-permission-check",
            "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--no-first-run", "--no-default-browser-check",
            "https://claude.ai"
        ]
        do {
            try p.run()
            showToast(.success, "已启动 Claude 网页安全版", detail: "独立隔离 Profile · 10808 住宅隧道 · WebRTC 已禁用")
        } catch {
            showToast(.error, "启动 Chrome 失败", detail: error.localizedDescription)
        }
    }

    func openDesktop() {
        guard status?.ok == true else {
            showToast(.warning, "已防漏拦截：当前非住宅出口", detail: "请先切回绑定住宅节点")
            return
        }
        guard FileManager.default.fileExists(atPath: "/Applications/Claude.app") else {
            showToast(.warning, "未检测到 Claude 桌面端", detail: "请先将 Claude.app 安装到 /Applications")
            return
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        p.arguments = ["-b", "com.anthropic.claudefordesktop"]
        do {
            try p.run()
            showToast(.success, "已沙盒启动 Claude 桌面版")
        } catch {
            showToast(.error, "启动桌面端失败", detail: error.localizedDescription)
        }
    }

    func openWorkspaceFolder() {
        let ws = NSString(string: "~/ClaudeWorkspace").expandingTildeInPath
        try? FileManager.default.createDirectory(atPath: ws, withIntermediateDirectories: true)
        NSWorkspace.shared.open(URL(fileURLWithPath: ws))
        showToast(.info, "已打开专属代码区", detail: "~/ClaudeWorkspace")
    }

    func openWebProfileFolder() {
        let prof = (Self.guardDir as NSString).appendingPathComponent("claude-web-profile")
        let target = FileManager.default.fileExists(atPath: prof) ? prof : Self.guardDir
        try? FileManager.default.createDirectory(atPath: target, withIntermediateDirectories: true)
        NSWorkspace.shared.open(URL(fileURLWithPath: target))
        showToast(.info, "已在 Finder 中打开隔离目录")
    }

    func openLogsFolder() {
        try? FileManager.default.createDirectory(atPath: Self.guardDir, withIntermediateDirectories: true)
        NSWorkspace.shared.open(URL(fileURLWithPath: Self.guardDir))
        showToast(.info, "已打开日志数据目录", detail: "~/.local/share/claude-channel")
    }

    private func cfgPort() -> Int {
        if let d = try? Data(contentsOf: URL(fileURLWithPath: Self.configPath)),
           let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
           let p = obj["listen_port"] as? Int { return p }
        return 10808
    }

    // MARK: - 数据清理与体积计算

    static func wipeTargets(for kind: String) -> [String] {
        switch kind {
        case "web":
            return [(guardDir as NSString).appendingPathComponent("claude-web-profile")]
        case "desktop":
            return [
                "~/Library/Application Support/Claude",
                "~/Library/Caches/com.anthropic.claudefordesktop",
                "~/Library/WebKit/com.anthropic.claudefordesktop",
                "~/Library/Preferences/com.anthropic.claudefordesktop.plist",
                "~/Library/Logs/Claude",
                "~/.claude/statsig"
            ]
        default:
            return [
                "~/Library/Caches/com.anthropic.claudefordesktop.ShipIt",
                "~/.claude/downloads"
            ]
        }
    }

    func refreshWipeSizes() {
        DispatchQueue.global(qos: .utility).async {
            var sizes: [String: Int64] = [:]
            var counts: [String: Int] = [:]
            let fm = FileManager.default
            for kind in ["web", "desktop", "cache"] {
                var total: Int64 = 0
                var existCount = 0
                for raw in Self.wipeTargets(for: kind) {
                    let path = NSString(string: raw).expandingTildeInPath
                    if fm.fileExists(atPath: path) {
                        existCount += 1
                        total += Self.pathSize(path)
                    }
                }
                sizes[kind] = total
                counts[kind] = existCount
            }
            DispatchQueue.main.async {
                self.wipeSizes = sizes
                self.wipeCounts = counts
            }
        }
    }

    private static func pathSize(_ path: String) -> Int64 {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: path, isDirectory: &isDir) else { return 0 }
        if !isDir.boolValue {
            let attr = try? fm.attributesOfItem(atPath: path)
            return (attr?[.size] as? NSNumber)?.int64Value ?? 0
        }
        guard let enumerator = fm.enumerator(
            at: URL(fileURLWithPath: path),
            includingPropertiesForKeys: [.fileSizeKey, .isRegularFileKey],
            options: [.skipsHiddenFiles]
        ) else { return 0 }
        var sum: Int64 = 0
        for case let url as URL in enumerator {
            if let vals = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
               vals.isRegularFile == true {
                sum += Int64(vals.fileSize ?? 0)
            }
        }
        return sum
    }

    func wipe(_ kind: String) {
        let actionId = "wipe_\(kind)"
        guard !activeActions.contains(actionId) else { return }
        activeActions.insert(actionId)
        DispatchQueue.global(qos: .userInitiated).async {
            let fm = FileManager.default
            var removed = 0
            for raw in Self.wipeTargets(for: kind) {
                let path = NSString(string: raw).expandingTildeInPath
                if fm.fileExists(atPath: path) {
                    try? fm.removeItem(atPath: path)
                    removed += 1
                }
            }
            DispatchQueue.main.async {
                self.activeActions.remove(actionId)
                self.markDone(actionId)
                self.refreshWipeSizes()
                let title = kind == "web" ? "网页安全版数据"
                    : kind == "desktop" ? "桌面端数据与指纹" : "缓存与遥测残留"
                self.showToast(.success, "已彻底清空\(title)",
                               detail: "共清除 \(removed) 个路径，未保留备份")
            }
        }
    }

    // MARK: - 小火箭导出与复制

    func copyConf() {
        let actionId = "copy_conf"
        if !confText.isEmpty {
            copyToPasteboard(confText, toastTitle: "已复制小火箭完整配置到剪贴板")
            markDone(actionId)
            return
        }
        runAction(id: actionId, args: ["conf"], okText: "已复制小火箭完整配置到剪贴板") { r in
            if r.code == 0 {
                self.confText = r.text
                let pb = NSPasteboard.general
                pb.clearContents()
                pb.setString(r.text, forType: .string)
            }
        }
    }

    func exportConf() {
        let actionId = "export_conf"
        let out = NSString(string: "~/Downloads/Claude住宅专线-iPhone小火箭.conf").expandingTildeInPath
        if !confText.isEmpty {
            do {
                try confText.write(toFile: out, atomically: true, encoding: .utf8)
                markDone(actionId)
                showToast(.success, "已导出至 Downloads", detail: "Claude住宅专线-iPhone小火箭.conf")
                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: out)])
            } catch {
                showToast(.error, "导出失败", detail: error.localizedDescription)
            }
            return
        }
        runAction(id: actionId, args: ["conf"], okText: "已导出至 Downloads") { r in
            if r.code == 0 {
                self.confText = r.text
                try? r.text.write(toFile: out, atomically: true, encoding: .utf8)
                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: out)])
            }
        }
    }

    func copyToPasteboard(_ text: String, toastTitle: String, detail: String? = nil) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
        showToast(.success, toastTitle, detail: detail)
    }

    static func formatBytes(_ bytes: Int64) -> String {
        if bytes <= 0 { return "0 B" }
        let fmt = ByteCountFormatter()
        fmt.allowedUnits = [.useBytes, .useKB, .useMB, .useGB]
        fmt.countStyle = .file
        return fmt.string(fromByteCount: bytes)
    }
}
