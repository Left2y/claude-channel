import Foundation
import AppKit
import Network
import Darwin

// MARK: - 局域网小火箭配置 HTTP 分发微服务端

final class RocketShareServer {
    private var listener: NWListener?
    private var connections: [ObjectIdentifier: NWConnection] = [:]

    // All listener and connection callbacks use the main queue, including revocation on tab exit.
    func start(configuration: String, onReady: @escaping (String) -> Void, onFailure: @escaping (String) -> Void) {
        stop()
        guard let host = Self.localIPv4(), !configuration.isEmpty else {
            onFailure("请连接局域网并读取配置后重试。")
            return
        }
        let path = "/s/\(UUID().uuidString)/config.conf"
        let body = Data(configuration.utf8)
        do {
            let params = NWParameters.tcp
            params.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(host), port: .any)
            let current = try NWListener(using: params)
            listener = current
            current.stateUpdateHandler = { [weak self, weak current] state in
                guard let self, let current, self.listener === current else { return }
                switch state {
                case .ready:
                    guard let port = current.port else {
                        self.stop()
                        onFailure("未能获取局域网监听端口。")
                        return
                    }
                    onReady("http://\(host):\(port.rawValue)\(path)")
                case .waiting(let error), .failed(let error):
                    self.stop()
                    onFailure(error.localizedDescription)
                case .cancelled:
                    self.stop()
                    onFailure("局域网监听已关闭。")
                default:
                    break
                }
            }
            current.newConnectionHandler = { [weak self, weak current] connection in
                guard let self, let current, self.listener === current, self.connections.count < 16 else {
                    connection.cancel()
                    return
                }
                let id = ObjectIdentifier(connection)
                self.connections[id] = connection
                connection.stateUpdateHandler = { [weak self] state in
                    switch state {
                    case .failed, .cancelled: self?.connections.removeValue(forKey: id)?.cancel()
                    default: break
                    }
                }
                connection.start(queue: .main)
                self.handle(connection, expectedPath: path, body: body, received: Data())
                DispatchQueue.main.asyncAfter(deadline: .now() + 10) { [weak connection] in connection?.cancel() }
            }
            current.start(queue: .main)
        } catch {
            stop()
            onFailure(error.localizedDescription)
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
        for connection in connections.values { connection.cancel() }
        connections.removeAll()
    }

    private func sendStatus(_ conn: NWConnection, status: String, extraHeaders: [String] = []) {
        let headers = (["HTTP/1.1 \(status)"] + extraHeaders + [
            "Content-Length: 0",
            "Cache-Control: no-store",
            "Connection: close",
            "",
            ""
        ]).joined(separator: "\r\n")
        let packet = headers.data(using: .utf8) ?? Data()
        conn.send(content: packet, completion: .contentProcessed { _ in
            conn.cancel()
        })
    }

    private func handle(_ conn: NWConnection, expectedPath: String, body: Data, received: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 8192 - received.count) { [weak self] data, _, complete, error in
            guard let self, self.connections[ObjectIdentifier(conn)] === conn,
                  error == nil, let data, !data.isEmpty else {
                conn.cancel()
                return
            }
            let request = received + data
            guard let end = request.range(of: Data([13, 10])) else {
                if request.count < 8192 && !complete {
                    self.handle(conn, expectedPath: expectedPath, body: body, received: request)
                } else {
                    self.sendStatus(conn, status: "400 Bad Request")
                }
                return
            }
            let parts = String(decoding: request[..<end.lowerBound], as: UTF8.self).split(separator: " ")
            guard parts.count == 3, parts[2] == "HTTP/1.1" || parts[2] == "HTTP/1.0" else {
                self.sendStatus(conn, status: "400 Bad Request")
                return
            }
            let method = String(parts[0])
            let target = String(parts[1])
            guard method == "GET" || method == "HEAD" else {
                self.sendStatus(conn, status: "405 Method Not Allowed", extraHeaders: ["Allow: GET, HEAD"])
                return
            }
            guard !expectedPath.isEmpty, target == expectedPath else {
                self.sendStatus(conn, status: "404 Not Found")
                return
            }
            let headers = [
                "HTTP/1.1 200 OK",
                "Content-Type: text/plain; charset=utf-8",
                "Content-Disposition: attachment; filename=\"claude-residential.conf\"",
                "Content-Length: \(body.count)",
                "Cache-Control: no-store",
                "Connection: close",
                "",
                ""
            ].joined(separator: "\r\n")
            var packet = headers.data(using: .utf8) ?? Data()
            if method == "GET" {
                packet.append(body)
            }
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
        didSet { if selectedTab != oldValue { onTabChanged(selectedTab) } }
    }
    @Published var status: ChannelStatus?
    @Published private(set) var setupCurrent: SetupResponse?
    @Published var checks: [CheckItem] = []
    @Published var checksTs: Int?
    @Published private(set) var checksError: String?
    @Published var probeReport: NegativeProbeReport?
    @Published private(set) var probeError: String?
    @Published var updateInfo: UpdateCheckResult?
    @Published var nodes: NodeList?
    @Published private(set) var bindingResult: NodeBindResult?
    @Published private(set) var bindingTarget: String?
    private(set) var bindingSwitchFirst = false
    var isBindingNode: Bool { activeActions.contains { $0.hasPrefix("bind_") } }
    @Published var routeReport: RouteReport?
    @Published var lastHitDelta: Int = 0
    @Published var lastRoutesRefresh: Date?
    @Published var bridgeLogs: [String] = []
    @Published var guardLogs: [String] = []
    @Published var wipeSizes: [String: Int64] = [:]
    @Published var wipeCounts: [String: Int] = [:]
    @Published var confText: String = ""
    @Published private(set) var confError: String?
    @Published private(set) var rocketHTTPURL = ""
    @Published private(set) var rocketStarting = false
    var rocketServerRunning: Bool { !rocketHTTPURL.isEmpty }
    var rocketURL: String { "shadowrocket://config/add/\(rocketHTTPURL)" }
    @Published private(set) var pythonPath: String?
    @Published private var checkingPython = true
    var pythonMissing: Bool { !checkingPython && pythonPath == nil }

    @Published var activeActions: Set<String> = []
    @Published var doneActions: Set<String> = []
    @Published var toast: ToastMessage?

    @Published private(set) var daemonSandboxProfile: String = "strict"
    @Published var sandbox: String = {
        let value = UserDefaults.standard.string(forKey: "sandboxProfile") ?? "strict"
        return ["off", "daily", "strict", "paranoid"].contains(value) ? value : "strict"
    }() {
        didSet {
            UserDefaults.standard.set(sandbox, forKey: "sandboxProfile")
            guard !syncingSandboxSelection, sandbox != "off",
                  Self.sandboxProfiles.contains(sandbox) else { return }
            setSandboxProfile(sandbox, previous: oldValue)
        }
    }
    @Published var bridgeAllowThirdParty: Bool = true {
        didSet {
            guard !syncingBridgePolicy else { return }
            setBridgePolicy(bridgeAllowThirdParty, previous: oldValue)
        }
    }
    @Published var followGroupSwitch: Bool = true {
        didSet {
            guard !syncingFollowSwitch else { return }
            setFollowGroupSwitch(followGroupSwitch, previous: oldValue)
        }
    }

    static let guardDir = NSString(string: "~/.local/share/claude-channel").expandingTildeInPath
    static let pythonMissingMessage = "请通过 Homebrew（brew install python）、python.org 或 Xcode Command Line Tools 安装 Python 3.9 或更新版本，然后点击「重新检测」。"
    static let sandboxProfiles: Set<String> = ["strict", "daily", "paranoid"]

    private static let pythonLock = NSLock()
    private static var cachedPython: String?
    private static var searchedPython = false
    private var syncingSandboxSelection = false
    private var syncingBridgePolicy = false
    private var syncingFollowSwitch = false

    static func resolvePython3(recheck: Bool = false) -> String? {
        pythonLock.lock()
        defer { pythonLock.unlock() }
        if !searchedPython || recheck {
            cachedPython = discoverPython3()
            searchedPython = true
        }
        return cachedPython
    }

    private static func discoverPython3() -> String? {
        let fm = FileManager.default
        let directCandidates = [
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/Library/Frameworks/Python.framework/Versions/Current/bin/python3"
        ]
        func usable(_ path: String) -> Bool {
            guard fm.isExecutableFile(atPath: path),
                  URL(fileURLWithPath: path).resolvingSymlinksInPath().path != "/usr/bin/python3" else { return false }
            let probe = Process()
            probe.executableURL = URL(fileURLWithPath: path)
            probe.arguments = ["-I", "-B", "-S", "-c", "import sys; sys.exit(not ((3,9) <= sys.version_info[:2] < (4,0)))"]
            probe.standardOutput = FileHandle.nullDevice
            probe.standardError = FileHandle.nullDevice
            do { try probe.run() } catch { return false }
            probe.waitUntilExit()
            return probe.terminationStatus == 0
        }
        if let path = directCandidates.first(where: usable) { return path }
        // Use the selected real interpreter, avoiding the /usr/bin/python3 installer stub.
        var developerPaths = ["/Library/Developer/CommandLineTools/usr/bin/python3"]
        if let dir = activeDeveloperDir(), dir.hasPrefix("/") {
            developerPaths.insert(contentsOf: ["\(dir)/usr/bin/python3",
                "\(dir)/Library/Frameworks/Python3.framework/Versions/Current/bin/python3"], at: 0)
        }
        return developerPaths.first(where: usable)
    }

    private static func activeDeveloperDir() -> String? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcode-select")
        p.arguments = ["-p"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        do {
            try p.run()
        } catch {
            return nil
        }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { return nil }
        return String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func isValidTimezone(_ tz: String) -> Bool {
        guard !tz.isEmpty, !tz.contains("..") else { return false }
        let pattern = #"^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$"#
        guard tz.range(of: pattern, options: .regularExpression) == (tz.startIndex..<tz.endIndex) else { return false }
        let path = "/usr/share/zoneinfo/\(tz)"
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir), !isDir.boolValue else {
            return false
        }
        return true
    }

    static func shellSingleQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static var scriptPath: String {
        Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/channel.py").path
    }

    var daemonDir: String? { Bundle.main.resourceURL?.appendingPathComponent("daemon").path }

    private var timer: Timer?
    private var toastTimer: Timer?
    private var prevTotalHits: Int?
    private let rocketServer = RocketShareServer()
    private var confRequest = UUID()
    private var readingStatus = false
    private var needsStatusRefresh = false
    private var mutationSeq: UInt64 = 0
    private static let settingMutationIds: Set<String> = [
        "setup_save", "toggle_channel", "toggle_guard", "toggle_watch",
        "refresh_bind_bridge", "clear_reset_snapshot",
        "set_profile", "bridge_policy", "follow_switch", "set_tz", "randomize_port"
    ]

    private final class LockedBuffer: @unchecked Sendable {
        private let lock = NSLock()
        private var data = Data()
        private var abandoned = false

        func append(_ chunk: Data) {
            lock.lock()
            defer { lock.unlock() }
            guard !abandoned else { return }
            data.append(chunk)
        }

        func finishAndTake() -> Data {
            lock.lock()
            defer { lock.unlock() }
            abandoned = true
            return data
        }
    }

    private static func startPipeReader(
        _ pipe: Pipe,
        into buffer: LockedBuffer,
        group: DispatchGroup,
        queue: DispatchQueue
    ) -> DispatchSourceRead? {
        let fd = dup(pipe.fileHandleForReading.fileDescriptor)
        try? pipe.fileHandleForReading.close()
        guard fd >= 0 else { return nil }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        group.enter()
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler {
            var tmp = [UInt8](repeating: 0, count: 65536)
            while true {
                let n = Darwin.read(fd, &tmp, tmp.count)
                if n > 0 {
                    buffer.append(Data(bytes: tmp, count: n))
                } else if n == 0 {
                    source.cancel()
                    return
                } else {
                    if errno == EAGAIN || errno == EWOULDBLOCK { return }
                    if errno == EINTR { continue }
                    source.cancel()
                    return
                }
            }
        }
        source.setCancelHandler {
            Darwin.close(fd)
            group.leave()
        }
        source.resume()
        return source
    }

    struct CmdResult {
        let code: Int32
        let text: String
        let stderr: String

        init(code: Int32, text: String, stderr: String = "") {
            self.code = code
            self.text = text
            self.stderr = stderr
        }

        var errorText: String {
            let err = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            if !err.isEmpty { return err }
            return text.trimmingCharacters(in: .whitespacesAndNewlines)
        }
    }

    init() {
        detectPython(userInitiated: false)
        let t = Timer.scheduledTimer(withTimeInterval: 5.0, repeats: true) { [weak self] _ in
            self?.tick5s()
        }
        RunLoop.main.add(t, forMode: .common)
        self.timer = t
    }

    func recheckPython() {
        guard !checkingPython else { return }
        checkingPython = true
        detectPython(userInitiated: true)
    }

    private func detectPython(userInitiated: Bool) {
        DispatchQueue.global(qos: .userInitiated).async {
            let path = Self.resolvePython3(recheck: userInitiated)
            DispatchQueue.main.async {
                self.pythonPath = path
                self.checkingPython = false
                if let path {
                    self.bootstrap()
                    if userInitiated { self.showToast(.success, "已检测到 Python 3", detail: path) }
                } else if userInitiated {
                    self.showToast(.error, "仍未检测到可用 Python 3", detail: Self.pythonMissingMessage)
                }
            }
        }
    }

    deinit {
        timer?.invalidate()
        toastTimer?.invalidate()
        rocketServer.stop()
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

    private static func makeProcess(_ args: [String]) -> Process? {
        guard let py = Self.resolvePython3() else { return nil }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: py)
        p.arguments = ["-I", "-B", "-S", Self.scriptPath] + args
        var env = ProcessInfo.processInfo.environment
        env["LANG"] = "en_US.UTF-8"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        p.environment = env
        p.currentDirectoryURL = URL(fileURLWithPath: NSHomeDirectory())
        return p
    }

    static func callSync(_ args: [String], timeout: TimeInterval = 25) -> CmdResult {
        guard let p = makeProcess(args) else {
            return CmdResult(code: 127, text: "", stderr: Self.pythonMissingMessage)
        }
        return execute(p, timeout: timeout)
    }

    private static func execute(_ p: Process, timeout: TimeInterval = 25) -> CmdResult {
        let outPipe = Pipe()
        let errPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe
        let done = DispatchSemaphore(value: 0)
        p.terminationHandler = { _ in done.signal() }
        do { try p.run() } catch {
            p.terminationHandler = nil
            try? outPipe.fileHandleForReading.close()
            try? errPipe.fileHandleForReading.close()
            return CmdResult(code: -1, text: "", stderr: error.localizedDescription)
        }
        try? outPipe.fileHandleForWriting.close()
        try? errPipe.fileHandleForWriting.close()

        let outBuf = LockedBuffer()
        let errBuf = LockedBuffer()
        let ioGroup = DispatchGroup()
        let ioQueue = DispatchQueue(label: "ClaudeChannel.pipeIO", qos: .utility)
        let outSource = startPipeReader(outPipe, into: outBuf, group: ioGroup, queue: ioQueue)
        let errSource = startPipeReader(errPipe, into: errBuf, group: ioGroup, queue: ioQueue)

        var timedOut = false
        if done.wait(timeout: .now() + timeout) == .timedOut {
            timedOut = true
            if p.isRunning { p.terminate() }
            if done.wait(timeout: .now() + 1.0) == .timedOut, p.isRunning {
                kill(p.processIdentifier, SIGKILL)
                _ = done.wait(timeout: .now() + 1.0)
            }
            p.terminationHandler = nil
            outSource?.cancel()
            errSource?.cancel()
        }
        if ioGroup.wait(timeout: .now() + (timedOut ? 0.5 : 2.0)) == .timedOut {
            outSource?.cancel()
            errSource?.cancel()
            _ = ioGroup.wait(timeout: .now() + 0.5)
        }
        let outData = outBuf.finishAndTake()
        let errData = errBuf.finishAndTake()
        let outStr = String(data: outData, encoding: .utf8) ?? ""
        let errStr = String(data: errData, encoding: .utf8) ?? ""
        if timedOut {
            let msg = errStr.isEmpty ? "命令执行超时（>\(Int(timeout))s）" : errStr
            return CmdResult(code: 124, text: outStr, stderr: msg)
        }
        return CmdResult(code: p.terminationStatus, text: outStr, stderr: errStr)
    }

    private static func callSetup(_ action: SetupAction, request: SetupRequest?, timeout: TimeInterval = 25) -> SetupResponse {
        let fallback = SetupResponse(ok: false, error: "无法读取配置向导的结果。请重试；如果仍然失败，请确认应用资源完整。")
        guard let process = makeProcess(["setup", action.rawValue]) else {
            return SetupResponse(ok: false, error: Self.pythonMissingMessage)
        }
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
            let done = DispatchSemaphore(value: 0)
            process.terminationHandler = { _ in done.signal() }
            try process.run()
            try? output.fileHandleForWriting.close()
            if let input {
                try? input.fileHandleForReading.close()
            }

            let outBuf = LockedBuffer()
            let ioGroup = DispatchGroup()
            let ioQueue = DispatchQueue(label: "ClaudeChannel.setupIO", qos: .utility)
            let outSource = startPipeReader(output, into: outBuf, group: ioGroup, queue: ioQueue)

            if let input, let payload {
                // setup 先读取 JSON 到 EOF，随后才输出结果。异步写入避免大载荷阻塞。
                DispatchQueue.global(qos: .utility).async {
                    try? input.fileHandleForWriting.write(contentsOf: payload)
                    try? input.fileHandleForWriting.close()
                }
            }
            if done.wait(timeout: .now() + timeout) == .timedOut {
                if process.isRunning { process.terminate() }
                if done.wait(timeout: .now() + 1.0) == .timedOut, process.isRunning {
                    kill(process.processIdentifier, SIGKILL)
                    _ = done.wait(timeout: .now() + 1.0)
                }
                process.terminationHandler = nil
                outSource?.cancel()
                _ = outBuf.finishAndTake()
                _ = ioGroup.wait(timeout: .now() + 0.5)
                return SetupResponse(ok: false, error: "配置向导响应超时（>\(Int(timeout))s），请检查代理内核状态后重试。")
            }
            if ioGroup.wait(timeout: .now() + 2.0) == .timedOut {
                outSource?.cancel()
                _ = ioGroup.wait(timeout: .now() + 0.5)
            }
            let data = outBuf.finishAndTake()
            let decoder = JSONDecoder()
            decoder.keyDecodingStrategy = .convertFromSnakeCase
            let response = try decoder.decode(SetupResponse.self, from: data)
            return process.terminationStatus == 0 || !response.ok ? response : fallback
        } catch {
            process.terminationHandler = nil
            return fallback
        }
    }

    func refreshSetupCurrent() {
        runSetup(.current) { self.setupCurrent = $0 }
    }

    func runSetup(_ action: SetupAction, request: SetupRequest? = nil, completion: @escaping (SetupResponse) -> Void) {
        guard !isRunning(action.id) else { return }
        if action == .save { mutationSeq &+= 1 }
        activeActions.insert(action.id)
        DispatchQueue.global(qos: .userInitiated).async {
            let response = Self.callSetup(action, request: request)
            DispatchQueue.main.async {
                self.activeActions.remove(action.id)
                if action == .save {
                    self.mutationSeq &+= 1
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
        if Self.settingMutationIds.contains(id) { mutationSeq &+= 1 }
        activeActions.insert(id)
        DispatchQueue.global(qos: .userInitiated).async {
            let r = self.call(args)
            DispatchQueue.main.async {
                self.activeActions.remove(id)
                if Self.settingMutationIds.contains(id) { self.mutationSeq &+= 1 }
                if r.code == 0 {
                    self.markDone(id)
                    self.showToast(.success, okText)
                } else {
                    let trimmed = r.errorText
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
        if selectedTab == .rocket { refreshConf() }
        refreshWipeSizes()
        checkUpdate(force: false)
    }

    private func tick5s() {
        guard pythonPath != nil else { return }
        refreshStatus()
        loadLogs()
        if selectedTab == .routes || routeReport?.watching == true {
            refreshRoutes(trackDelta: selectedTab == .routes)
        }
    }

    private func onTabChanged(_ tab: AppTab) {
        if tab != .rocket && (rocketServerRunning || rocketStarting) {
            stopRocketServer()
        }
        guard pythonPath != nil else { return }
        switch tab {
        case .nodes:
            refreshNodes()
        case .wipe:
            refreshWipeSizes()
        case .rocket:
            refreshConf()
        case .security:
            if checks.isEmpty { refreshChecks(cached: true) }
        case .projectPermissions:
            break
        case .routes:
            refreshRoutes(trackDelta: false)
        case .usage:
            loadLogs()
        case .launch:
            refreshStatus()
        }
    }

    private var hasActiveSettingMutation: Bool {
        !Self.settingMutationIds.isDisjoint(with: activeActions)
            || isBindingNode
            || activeActions.contains { $0.hasPrefix("wipe_") }
    }

    func refreshStatus() {
        if readingStatus {
            needsStatusRefresh = true
            return
        }
        readingStatus = true
        let seq = mutationSeq
        DispatchQueue.global(qos: .utility).async {
            let r = self.call(["status", "--json"])
            let parsed = self.decode(r.text, ChannelStatus.self, label: "ChannelStatus")
            let runtime = Self.resolvePython3(recheck: r.code == -1 || r.code == 127)
            DispatchQueue.main.async {
                if self.pythonPath != runtime { self.pythonPath = runtime }
                let stale = (seq != self.mutationSeq) || self.hasActiveSettingMutation
                if !stale {
                    self.status = parsed
                    if let parsed {
                        self.applyStatusSettings(parsed)
                    }
                } else if !self.hasActiveSettingMutation {
                    self.needsStatusRefresh = true
                }
                self.readingStatus = false
                if self.needsStatusRefresh {
                    self.needsStatusRefresh = false
                    self.refreshStatus()
                }
            }
        }
    }

    private func applyStatusSettings(_ status: ChannelStatus) {
        let profile = status.effectiveSandboxProfile
        if !isRunning("set_profile") {
            daemonSandboxProfile = profile
            if sandbox != "off", sandbox != profile {
                syncingSandboxSelection = true
                sandbox = profile
                syncingSandboxSelection = false
            }
        }

        let allowThirdParty = status.bridgeAllowThirdParty ?? true
        if !isRunning("bridge_policy") {
            if bridgeAllowThirdParty != allowThirdParty {
                syncingBridgePolicy = true
                bridgeAllowThirdParty = allowThirdParty
                syncingBridgePolicy = false
            }
        }

        let followSwitch = status.followGroupSwitch ?? true
        if !isRunning("follow_switch") {
            if followGroupSwitch != followSwitch {
                syncingFollowSwitch = true
                followGroupSwitch = followSwitch
                syncingFollowSwitch = false
            }
        }
    }

    func refreshNodes(userInitiated: Bool = false) {
        let id = "refresh_nodes"
        if userInitiated {
            guard !isRunning(id) else { return }
            activeActions.insert(id)
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let r = self.call(["nodes", "--json"])
            let nl = self.decode(r.text, NodeList.self, label: "NodeList")
            DispatchQueue.main.async {
                self.nodes = nl
                if userInitiated {
                    self.activeActions.remove(id)
                    if let nl, r.code == 0, nl.error?.isEmpty != false {
                        self.markDone(id)
                        self.showToast(.success, "节点列表已刷新")
                    } else {
                        self.showToast(.error, "无法刷新节点", detail: nl?.error ?? String(r.errorText.prefix(160)))
                    }
                }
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
                    if let cr, cr.error == nil, !cr.items.isEmpty {
                        self.markDone(actionId)
                        self.showToast(cr.passed && r.code == 0 ? .success : .warning,
                                       cr.passed && r.code == 0 ? "安全核验已通过" : "安全核验已完成，有项目需关注")
                    } else {
                        self.showToast(.error, "核验失败", detail: cr?.error ?? String(r.errorText.prefix(160)))
                    }
                }
                self.checks = cr?.items ?? []
                self.checksTs = cr?.ts
                self.checksError = cr?.error ?? (self.checks.isEmpty ? "未能读取核验结果，请重新核验。" : nil)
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
        let id = UUID()
        confRequest = id
        confText = ""
        confError = nil
        DispatchQueue.global(qos: .utility).async {
            let result = self.call(["conf"])
            DispatchQueue.main.async {
                guard self.confRequest == id else { return }
                if result.code == 0 && !result.text.isEmpty {
                    self.confText = result.text
                } else {
                    let msg = result.errorText
                    self.confError = msg.isEmpty ? "无法生成配置。" : String(msg.prefix(180))
                }
            }
        }
    }

    func toggleRocketServer() {
        if rocketStarting || rocketServerRunning {
            stopRocketServer()
            return
        }
        guard selectedTab == .rocket, !confText.isEmpty else { return }
        rocketStarting = true
        rocketServer.start(configuration: confText) { [weak self] url in
            self?.rocketStarting = false
            self?.rocketHTTPURL = url
            self?.showToast(.success, "已开启局域网临时分享")
        } onFailure: { [weak self] reason in
            self?.stopRocketServer()
            self?.showToast(.error, "局域网分享失败", detail: reason)
        }
    }

    func stopRocketServer() {
        rocketServer.stop()
        rocketStarting = false
        rocketHTTPURL = ""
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
        let msg = running ? "已停止专属通道" : "专属通道已启动"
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
                      okText: "IP 守护已启动",
                      refreshChecksAfter: true)
        }
    }

    private func setSandboxProfile(_ profile: String, previous: String) {
        let actionId = "set_profile"
        guard Self.sandboxProfiles.contains(profile) else { return }
        guard !activeActions.contains(actionId) else {
            syncingSandboxSelection = true
            sandbox = previous
            syncingSandboxSelection = false
            return
        }
        mutationSeq &+= 1
        activeActions.insert(actionId)
        DispatchQueue.global(qos: .userInitiated).async {
            let result = self.call(["profile", profile])
            DispatchQueue.main.async {
                self.activeActions.remove(actionId)
                self.mutationSeq &+= 1
                if result.code == 0 {
                    self.daemonSandboxProfile = profile
                    self.markDone(actionId)
                    self.showToast(.success, "守护沙盒档位已更新")
                    self.refreshStatus()
                    return
                }

                self.syncingSandboxSelection = true
                self.sandbox = previous
                self.syncingSandboxSelection = false
                let detail = result.errorText
                self.showToast(
                    .error,
                    "守护沙盒档位未更新",
                    detail: detail.isEmpty ? "命令返回退出码 \(result.code)" : String(detail.prefix(180))
                )
                self.refreshStatus()
            }
        }
    }

    private func setBridgePolicy(_ allowThirdParty: Bool, previous: Bool) {
        let actionId = "bridge_policy"
        guard !activeActions.contains(actionId) else {
            syncingBridgePolicy = true
            bridgeAllowThirdParty = previous
            syncingBridgePolicy = false
            return
        }
        mutationSeq &+= 1
        activeActions.insert(actionId)
        let policy = allowThirdParty ? "allow" : "restricted"
        DispatchQueue.global(qos: .userInitiated).async {
            let result = self.call(["bridge-policy", policy])
            DispatchQueue.main.async {
                self.activeActions.remove(actionId)
                self.mutationSeq &+= 1
                if result.code == 0 {
                    self.markDone(actionId)
                    self.showToast(.success, allowThirdParty
                        ? "已允许第三方 MCP 访问公网"
                        : "已限制第三方 MCP 仅访问受保护域名")
                    self.refreshStatus()
                    return
                }

                self.syncingBridgePolicy = true
                self.bridgeAllowThirdParty = previous
                self.syncingBridgePolicy = false
                let detail = result.errorText
                self.showToast(
                    .error,
                    "MCP 公网访问策略未更新",
                    detail: detail.isEmpty ? "命令返回退出码 \(result.code)" : String(detail.prefix(180))
                )
                self.refreshStatus()
            }
        }
    }

    private func setFollowGroupSwitch(_ enabled: Bool, previous: Bool) {
        let actionId = "follow_switch"
        guard !activeActions.contains(actionId) else {
            syncingFollowSwitch = true
            followGroupSwitch = previous
            syncingFollowSwitch = false
            return
        }
        mutationSeq &+= 1
        activeActions.insert(actionId)
        DispatchQueue.global(qos: .userInitiated).async {
            let result = self.call(["follow-switch", enabled ? "on" : "off"])
            DispatchQueue.main.async {
                self.activeActions.remove(actionId)
                self.mutationSeq &+= 1
                if result.code == 0 {
                    self.markDone(actionId)
                    self.showToast(.success, enabled
                        ? "已开启美国家宽切换自动跟随"
                        : "已切换为严格固定单一绑定节点")
                    self.refreshStatus()
                    return
                }
                self.syncingFollowSwitch = true
                self.followGroupSwitch = previous
                self.syncingFollowSwitch = false
                let detail = result.errorText
                self.showToast(
                    .error,
                    "节点跟随策略未更新",
                    detail: detail.isEmpty ? "命令返回退出码 \(result.code)" : String(detail.prefix(180))
                )
                self.refreshStatus()
            }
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

    func bindNode(_ node: String, switchFirst: Bool, claudeOnly: Bool = false) {
        guard !isBindingNode, !isRunning("refresh_bind_bridge") else { return }
        let id = switchFirst ? "bind_\(node)" : "bind_current"
        var args = ["bind", "--json"]
        if switchFirst { args.append("--switch") }
        if claudeOnly { args.append("--claude-only") }
        args += ["--", node]
        bindingTarget = node
        bindingSwitchFirst = switchFirst
        bindingResult = nil
        mutationSeq &+= 1
        activeActions.insert(id)
        DispatchQueue.global(qos: .userInitiated).async {
            let result = self.call(args)
            let outcome = self.decode(result.text, NodeBindResult.self, label: "NodeBindResult")
            DispatchQueue.main.async {
                self.activeActions.remove(id)
                self.mutationSeq &+= 1
                self.bindingResult = outcome
                if result.code == 0, let outcome, outcome.ok {
                    self.markDone(id)
                    self.showToast(.success, "已绑定「\(node)」")
                } else if outcome == nil {
                    self.showToast(.error, "换绑未完成", detail: String(result.errorText.prefix(240)))
                }
                self.refreshStatus()
                self.refreshNodes()
                self.loadLogs()
            }
        }
    }

    func refreshBridgeForBinding() {
        guard !isBindingNode else { return }
        runAction(id: "refresh_bind_bridge", args: ["autostart", "on"], okText: "已更新并重启专属通道") { result in
            guard result.code == 0, let target = self.bindingTarget else { return }
            self.bindNode(target, switchFirst: self.bindingSwitchFirst)
        }
    }

    func setTimezoneModeAuto() {
        runAction(id: "set_tz", args: ["timezone", "auto"], okText: "已开启时区自动跟随出口地区")
    }

    func setTimezone(_ tz: String, label: String) {
        guard Self.isValidTimezone(tz) else {
            showToast(.error, "无效时区", detail: "时区标识不合法，已拒绝写入配置")
            return
        }
        runAction(id: "set_tz", args: ["timezone", tz], okText: "已切换手动通道时区：\(label)")
    }

    func randomizePort() {
        let actionId = "randomize_port"
        guard !activeActions.contains(actionId) else { return }
        mutationSeq &+= 1
        activeActions.insert(actionId)
        DispatchQueue.global(qos: .userInitiated).async {
            let result = self.call(["port", "--randomize", "--json"])
            let parsed = self.decode(result.text, PortChangeResult.self, label: "PortChangeResult")
            DispatchQueue.main.async {
                self.activeActions.remove(actionId)
                self.mutationSeq &+= 1
                if result.code == 0, let parsed, parsed.ok, let listen = parsed.listen {
                    self.markDone(actionId)
                    let detail = parsed.browserRestartRequired == true
                        ? "请重启专用浏览器以应用新端口。"
                        : (parsed.restarted == true ? "已平滑重启后台通道并同步守护配置。" : "已保存新的监听端口。")
                    self.showToast(.success, "通道端口已更换为 \(listen)", detail: detail)
                } else {
                    let detail = parsed?.error ?? result.errorText
                    self.showToast(
                        .error,
                        "更换通道端口失败",
                        detail: detail.isEmpty ? "命令返回退出码 \(result.code)" : String(detail.prefix(180))
                    )
                }
                self.refreshStatus()
                self.loadLogs()
            }
        }
    }

    func syncSystemTimezone(_ tz: String, label: String) {
        guard status?.validatedTimezone == tz, Self.isValidTimezone(tz) else {
            showToast(.error, "无效时区", detail: "时区标识不合法，已拒绝同步系统时区")
            return
        }
        let actionId = "sync_sys_tz"
        guard !activeActions.contains(actionId) else { return }
        activeActions.insert(actionId)
        let script = """
        on run argv
            do shell script ("/usr/sbin/systemsetup -settimezone " & quoted form of (item 1 of argv)) with administrator privileges
        end run
        """
        DispatchQueue.global(qos: .userInitiated).async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", script, tz]
            let result = Self.execute(p, timeout: 120)
            DispatchQueue.main.async {
                self.activeActions.remove(actionId)
                if result.code == 0 {
                    self.markDone(actionId)
                    self.showToast(.success, "系统时区已同步为 \(label)")
                } else {
                    self.showToast(.warning, "未同步系统时区", detail: result.errorText)
                }
            }
        }
    }

    func openClaudeCode() {
        guard status?.canLaunch == true, !isRunning("open_code") else { return }
        guard let py = pythonPath else {
            showToast(.error, "未检测到可用的 Python 3", detail: Self.pythonMissingMessage)
            return
        }
        let args: [String]
        switch sandbox {
        case "off": args = ["run", "--", "claude"]
        case "daily", "strict", "paranoid": args = ["sandbox", "--profile", sandbox, "--", "claude"]
        default:
            showToast(.error, "请选择有效的沙盒档位")
            return
        }
        let argv = [py, "-I", "-B", "-S", Self.scriptPath] + args
        guard argv.allSatisfy({ $0.rangeOfCharacter(from: .controlCharacters) == nil }) else {
            showToast(.error, "启动路径含有无效字符")
            return
        }
        let invocation = argv.map(Self.shellSingleQuote).joined(separator: " ")
        let body = "cd ~ && export PATH=\"$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH\" && exec \(invocation)"
        let command = "/bin/zsh -f -c " + Self.shellSingleQuote(body)
        let script = """
        on run argv
            set launchCommand to item 1 of argv
            tell application id "com.apple.Terminal"
                do script launchCommand
                activate
            end tell
        end run
        """
        activeActions.insert("open_code")
        DispatchQueue.global(qos: .userInitiated).async {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            process.arguments = ["-e", script, command]
            let result = Self.execute(process)
            DispatchQueue.main.async {
                self.activeActions.remove("open_code")
                if result.code == 0 {
                    self.showToast(.success, "启动命令已发送到终端", detail: "核验结果将显示在终端窗口中。")
                } else {
                    self.showToast(.error, "无法打开终端", detail: "请检查系统设置中的自动化权限。\(result.errorText)")
                }
            }
        }
    }

    func copyTerminalProxy() {
        withVerifiedChannel(action: "copy_proxy") { endpoint, tz in
            let command = "export HTTP_PROXY=http://\(endpoint) HTTPS_PROXY=http://\(endpoint) ALL_PROXY=socks5h://\(endpoint) TZ=\(tz) LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"
            self.copyToPasteboard(command, toastTitle: "已复制终端代理与时区环境变量")
        }
    }

    func openWebSafe() {
        withVerifiedChannel(action: "open_web", perform: launchChrome)
    }

    private func withVerifiedChannel(action: String, perform: @escaping (String, String) -> Void) {
        guard status?.canLaunch == true, !isRunning(action) else { return }
        activeActions.insert(action)
        DispatchQueue.global(qos: .userInitiated).async {
            let result = self.call(["status", "--json"])
            let current = self.decode(result.text, ChannelStatus.self, label: "ChannelStatus")
            DispatchQueue.main.async {
                self.activeActions.remove(action)
                guard result.code == 0, let current, current.canLaunch,
                      let endpoint = current.loopbackEndpoint, let tz = current.validatedTimezone else {
                    self.showToast(.warning, "通道核验未通过", detail: current?.reasons?.first ?? "请检查通道状态与时区设置。")
                    self.refreshStatus()
                    return
                }
                perform(endpoint, tz)
            }
        }
    }

    private static func isChromeProcess(pid: Int32, chromePath: String) -> Bool {
        guard pid > 1, (kill(pid, 0) == 0 || errno == EPERM) else { return false }
        var buf = [CChar](repeating: 0, count: 4096)
        let length = proc_pidpath(pid, &buf, UInt32(buf.count))
        if length > 0 {
            let live = URL(fileURLWithPath: String(cString: buf)).resolvingSymlinksInPath().path
            let expected = URL(fileURLWithPath: chromePath).resolvingSymlinksInPath().path
            return live == expected
        }
        if let app = NSRunningApplication(processIdentifier: pid),
           let exe = app.executableURL?.resolvingSymlinksInPath().path {
            let expected = URL(fileURLWithPath: chromePath).resolvingSymlinksInPath().path
            return exe == expected
        }
        return false
    }

    private func launchChrome(endpoint: String, timezone: String) {
        let chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        guard FileManager.default.fileExists(atPath: chrome) else {
            showToast(.error, "未检测到 Google Chrome", detail: "请先安装 Chrome 浏览器")
            return
        }
        let profile = (Self.guardDir as NSString).appendingPathComponent("claude-web-profile")
        // Chrome forwards a second launch to the profile owner, including across app restarts.
        // That process retains the proxy and timezone it received at its first launch.
        let lock = (profile as NSString).appendingPathComponent("SingletonLock")
        if let owner = try? FileManager.default.destinationOfSymbolicLink(atPath: lock),
           let suffix = owner.split(separator: "-").last, let pid = Int32(suffix),
           Self.isChromeProcess(pid: pid, chromePath: chrome) {
            showToast(.info, "专属浏览器已在运行", detail: "请先退出专属浏览器，再重新打开以应用当前代理和时区。")
            return
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: chrome)
        var env = ProcessInfo.processInfo.environment
        env["TZ"] = timezone
        env["LANG"] = "en_US.UTF-8"
        env["LC_ALL"] = "en_US.UTF-8"
        p.environment = env
        p.arguments = [
            "--user-data-dir=\(profile)",
            "--proxy-server=socks5://\(endpoint)",
            "--proxy-bypass-list=<-loopback>",
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
            "--lang=en-US", "--accept-lang=en-US,en",
            "--disable-features=Translate,TranslateUI",
            "--enforce-webrtc-ip-permission-check",
            "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--no-first-run", "--no-default-browser-check",
            "https://claude.ai"
        ]
        do {
            try FileManager.default.createDirectory(atPath: profile, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            try p.run()
            showToast(.success, "已启动 Claude 网页安全版", detail: "本机代理 \(endpoint) · 时区 \(timezone)")
            if let portText = endpoint.split(separator: ":").last, let port = Int(portText) {
                let pid = p.processIdentifier
                DispatchQueue.global(qos: .utility).async {
                    let result = Self.callSync(["browser-record", String(pid), timezone, String(port)])
                    guard result.code != 0 else { return }
                    let detail = result.errorText
                    DispatchQueue.main.async {
                        self.showToast(
                            .warning,
                            "专用浏览器归属核验未完成",
                            detail: detail.isEmpty ? "引擎无法确认专属 Chrome 进程" : String(detail.prefix(180))
                        )
                    }
                }
            }
        } catch {
            showToast(.error, "启动 Chrome 失败", detail: error.localizedDescription)
        }
    }

    func openDesktop() {
        guard status?.canLaunch == true else {
            showToast(.warning, "通道核验未通过", detail: "请检查绑定节点、时区与通道状态。")
            return
        }
        guard FileManager.default.fileExists(atPath: "/Applications/Claude.app") else {
            showToast(.warning, "未检测到 Claude 桌面端", detail: "请先将 Claude.app 安装到 /Applications")
            return
        }
        runAction(id: "open_desktop", args: ["open-desktop"], okText: "已沙盒启动 Claude 桌面版")
    }

    func openWorkspaceFolder() {
        let ws = NSString(string: "~/ClaudeWorkspace").expandingTildeInPath
        openFolder(ws)
    }

    func openWebProfileFolder() {
        let prof = (Self.guardDir as NSString).appendingPathComponent("claude-web-profile")
        openFolder(prof)
    }

    func openLogsFolder() {
        openFolder(Self.guardDir)
    }

    private func openFolder(_ path: String) {
        let url = URL(fileURLWithPath: path, isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            if !NSWorkspace.shared.open(url) { showToast(.error, "无法在 Finder 中打开目录", detail: path) }
        } catch {
            showToast(.error, "无法打开目录", detail: error.localizedDescription)
        }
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

    func wipe(_ kind: String, permanently: Bool = false) {
        let actionId = "wipe_\(kind)"
        guard !activeActions.contains(actionId) else { return }
        mutationSeq &+= 1
        activeActions.insert(actionId)
        DispatchQueue.global(qos: .userInitiated).async {
            // 清理前自动记录 48h 出口与当前出口 IP 快照，用于清理后撞旧 IP 防护；快照失败则中止清理
            let snapRes = self.call(["reset-snapshot", "create", "--reason", "wipe_\(kind)", "--json"])
            guard snapRes.code == 0 else {
                let detail = snapRes.errorText
                DispatchQueue.main.async {
                    self.activeActions.remove(actionId)
                    self.mutationSeq &+= 1
                    self.showToast(
                        .error,
                        "清理前保存出口 IP 快照失败，已中止清理",
                        detail: detail.isEmpty ? "命令返回退出码 \(snapRes.code)" : String(detail.prefix(180))
                    )
                }
                return
            }

            let fm = FileManager.default
            var removed = 0
            var failures: [String] = []
            for raw in Self.wipeTargets(for: kind) {
                let path = NSString(string: raw).expandingTildeInPath
                if fm.fileExists(atPath: path) {
                    do {
                        if permanently {
                            try fm.removeItem(atPath: path)
                        } else {
                            try fm.trashItem(at: URL(fileURLWithPath: path), resultingItemURL: nil)
                        }
                        removed += 1
                    } catch {
                        failures.append("\(raw) · \(error.localizedDescription)")
                    }
                }
            }
            DispatchQueue.main.async {
                self.activeActions.remove(actionId)
                self.mutationSeq &+= 1
                self.refreshWipeSizes()
                self.refreshStatus()
                let title = kind == "web" ? "网页安全版数据"
                    : kind == "desktop" ? "桌面端数据与指纹" : "缓存与遥测残留"
                let snapNote = "；已自动保存清理前出口 IP 快照"
                guard failures.isEmpty else {
                    self.showToast(.error, "已处理 \(removed) 个路径，部分项目未能清理", detail: failures.joined(separator: "\n"))
                    return
                }
                self.markDone(actionId)
                if permanently {
                    self.showToast(.success, "已彻底删除\(title)",
                                   detail: "共永久删除 \(removed) 个路径\(snapNote)")
                } else {
                    self.showToast(.success, "已移至系统废纸篓：\(title)",
                                   detail: "共移入 \(removed) 个路径（清空废纸篓前可恢复）\(snapNote)")
                }
            }
        }
    }

    // MARK: - v3.4 覆写规则、出口快照、负向探测、脱敏报告与更新检查

    func copyMihomoOverride(format: String, group: String? = nil) {
        let targetGroup = (group?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 }
            ?? status?.group ?? nodes?.group ?? "Claude"
        let actionId = "copy_override_\(format)"
        guard !isRunning(actionId) else { return }
        activeActions.insert(actionId)
        DispatchQueue.global(qos: .userInitiated).async {
            let r = self.call(["override", "--format", "json", "--group", targetGroup])
            let resp = self.decode(r.text, OverrideResponse.self, label: "OverrideResponse")
            DispatchQueue.main.async {
                self.activeActions.remove(actionId)
                if r.code == 0, let resp, resp.ok {
                    let payload = (format == "js" ? resp.js : resp.yaml) ?? resp.content ?? ""
                    if !payload.isEmpty && self.copyToPasteboard(
                        payload,
                        toastTitle: "已复制 Mihomo \(format.uppercased()) 防分裂覆写",
                        detail: "策略组「\(resp.group ?? targetGroup)」· 共 \(resp.ruleCount ?? 0) 条规则"
                    ) {
                        self.markDone(actionId)
                    }
                } else {
                    let msg = resp?.error ?? String(r.errorText.prefix(180))
                    self.showToast(.error, "生成覆写规则失败", detail: msg)
                }
            }
        }
    }

    func clearResetSnapshot() {
        runAction(
            id: "clear_reset_snapshot",
            args: ["reset-snapshot", "clear", "--json"],
            okText: "已清除清理前出口 IP 快照",
            refreshChecksAfter: true
        )
    }

    func refreshNegativeProbes(userInitiated: Bool = false) {
        let actionId = "probes_refresh"
        guard !isRunning(actionId) else { return }
        activeActions.insert(actionId)
        probeError = nil
        DispatchQueue.global(qos: .userInitiated).async {
            let r = self.call(["probe", "--json"])
            let rep = self.decode(r.text, NegativeProbeReport.self, label: "NegativeProbeReport")
            DispatchQueue.main.async {
                self.activeActions.remove(actionId)
                if let rep, rep.ok {
                    self.probeReport = rep
                    self.probeError = nil
                    if userInitiated {
                        self.markDone(actionId)
                        let exposed = rep.summary?["exposed"] ?? rep.items.filter { $0.exposure == "exposed" }.count
                        let blocked = rep.summary?["blocked"] ?? rep.items.filter { $0.exposure == "blocked" }.count
                        self.showToast(
                            exposed > 0 ? .warning : .success,
                            exposed > 0 ? "主动负向探测完成：发现 \(exposed) 项暴露" : "主动负向探测完成：\(blocked) 项已阻断"
                        )
                    }
                } else {
                    let detail = String(r.errorText.prefix(180))
                    self.probeError = detail.isEmpty ? "主动负向探测失败（退出码 \(r.code)）" : detail
                    if userInitiated {
                        self.showToast(.error, "主动负向探测失败", detail: self.probeError)
                    }
                }
            }
        }
    }

    func copyDiagnosticReport(profile: String? = nil) {
        let actionId = "copy_diag_report"
        guard !isRunning(actionId) else { return }
        activeActions.insert(actionId)
        let selectedProfile = profile ?? daemonSandboxProfile
        DispatchQueue.global(qos: .userInitiated).async {
            let r = self.call(["report", "--markdown", "--profile", selectedProfile])
            DispatchQueue.main.async {
                self.activeActions.remove(actionId)
                let md = r.text.trimmingCharacters(in: .whitespacesAndNewlines)
                if r.code == 0, !md.isEmpty {
                    if self.copyToPasteboard(r.text, toastTitle: "已复制脱敏 Markdown 诊断报告",
                                             detail: "已自动遮盖 IP 中段、路径用户名与密钥，可直接粘贴复盘或提交 Issue") {
                        self.markDone(actionId)
                    }
                } else {
                    let err = r.errorText
                    self.showToast(.error, "导出诊断报告失败", detail: err.isEmpty ? "退出码 \(r.code)" : String(err.prefix(180)))
                }
            }
        }
    }

    func checkUpdate(force: Bool = false) {
        let actionId = "check_update"
        if force {
            guard !isRunning(actionId) else { return }
            activeActions.insert(actionId)
        }
        let current = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "3.54"
        var args = ["check-update", "--json", "--current", current]
        if force { args.append("--force") }
        DispatchQueue.global(qos: .utility).async {
            let r = self.call(args)
            let info = self.decode(r.text, UpdateCheckResult.self, label: "UpdateCheckResult")
            DispatchQueue.main.async {
                if force { self.activeActions.remove(actionId) }
                if let info {
                    self.updateInfo = info
                }
                if force {
                    if let info, info.ok {
                        self.markDone(actionId)
                        if info.updateAvailable, let latest = info.latestVersion {
                            self.showToast(.info, "发现新版本 \(latest)", detail: "点击查看更新说明与 Release 页面")
                        } else {
                            self.showToast(.success, "当前已是最新版本（v\(current)）")
                        }
                    } else {
                        let detail = info?.error ?? String(r.errorText.prefix(160))
                        self.showToast(.warning, "检查更新失败", detail: detail.isEmpty ? "请检查网络连接" : detail)
                    }
                }
            }
        }
    }

    // MARK: - 小火箭导出与复制

    func copyConf() {
        guard !confText.isEmpty else { return }
        if copyToPasteboard(confText, toastTitle: "已复制小火箭完整配置到剪贴板") { markDone("copy_conf") }
    }

    func exportConf() {
        guard !confText.isEmpty else { return }
        let out = NSString(string: "~/Downloads/Claude住宅专线-iPhone小火箭.conf").expandingTildeInPath
        do {
            try confText.write(toFile: out, atomically: true, encoding: .utf8)
            markDone("export_conf")
            showToast(.success, "已导出至 Downloads", detail: "Claude住宅专线-iPhone小火箭.conf")
            NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: out)])
        } catch {
            showToast(.error, "导出失败", detail: error.localizedDescription)
        }
    }

    @discardableResult
    func copyToPasteboard(_ text: String, toastTitle: String, detail: String? = nil) -> Bool {
        let pb = NSPasteboard.general
        pb.clearContents()
        guard pb.setString(text, forType: .string) else {
            showToast(.error, "无法写入剪贴板")
            return false
        }
        showToast(.success, toastTitle, detail: detail)
        return true
    }

    static func formatBytes(_ bytes: Int64) -> String {
        if bytes <= 0 { return "0 B" }
        let fmt = ByteCountFormatter()
        fmt.allowedUnits = [.useBytes, .useKB, .useMB, .useGB]
        fmt.countStyle = .file
        return fmt.string(fromByteCount: bytes)
    }
}
