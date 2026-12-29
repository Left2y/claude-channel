import Foundation

let appVersionLabel = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String)
    .map { "v\($0)" }

enum SetupTransport: String, CaseIterable, Identifiable, Encodable {
    case party, http, unix

    var id: String { rawValue }

    var title: String {
        switch self {
        case .party: return "Clash Party（自动连接）"
        case .http: return "Clash Verge Rev（本机 HTTP）"
        case .unix: return "手动连接（Unix 套接字）"
        }
    }
}

enum SetupAction: String {
    case current, discover, verify, save

    var id: String { "setup_\(rawValue)" }
}

struct SetupRequest: Encodable {
    var transport: SetupTransport = .party
    var endpoint = ""
    var secret = ""
    var clearSavedSecret = false
    var group = ""
    var node = ""

    private enum CodingKeys: String, CodingKey { case transport, endpoint, secret, group, node }

    func encode(to encoder: Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(transport, forKey: .transport)
        try fields.encode(endpoint, forKey: .endpoint)
        if transport == .http && (clearSavedSecret || !secret.isEmpty) {
            try fields.encode(clearSavedSecret ? "" : secret, forKey: .secret)
        }
        try fields.encode(group, forKey: .group)
        try fields.encode(node, forKey: .node)
    }
}

struct SetupResponse: Decodable, Equatable {
    struct Group: Decodable, Equatable, Identifiable {
        struct Node: Decodable, Equatable, Identifiable {
            let name: String
            let recommended: Bool
            var id: String { name }
        }

        let name: String
        let now: String
        let nodes: [Node]
        var id: String { name }
    }

    struct Check: Decodable, Equatable, Identifiable {
        let host: String
        let ok: Bool
        let detail: String
        var id: String { host }
    }

    let ok: Bool
    var error: String?
    var version: String?
    var port: Int?
    var endpoint: String?
    var groups: [Group]?
    var checks: [Check]?
    var egressIp: String?
    var configured: Bool?
    var transport: String?
    var group: String?
    var node: String?
}

// MARK: - 导航分栏

enum AppTab: Int, CaseIterable, Identifiable {
    case launch = 0
    case nodes = 1
    case wipe = 2
    case rocket = 3
    case security = 4
    case projectPermissions = 7
    case routes = 5
    case usage = 6

    var id: Int { rawValue }

    var title: String {
        switch self {
        case .launch: return "启动中心"
        case .nodes: return "节点换绑"
        case .wipe: return "数据清理"
        case .rocket: return "手机小火箭"
        case .security: return "安全自检"
        case .projectPermissions: return "项目权限"
        case .routes: return "规则监控"
        case .usage: return "使用指南"
        }
    }

    var icon: String {
        switch self {
        case .launch: return "bolt.fill"
        case .nodes: return "arrow.triangle.2.circlepath"
        case .wipe: return "trash"
        case .rocket: return "qrcode"
        case .security: return "waveform.path.ecg"
        case .projectPermissions: return "folder.badge.gearshape"
        case .routes: return "point.3.connected.trianglepath.dotted"
        case .usage: return "doc.text"
        }
    }

    var subtitle: String {
        switch self {
        case .launch: return "住宅出口实时核验与沙盒双端安全启动"
        case .nodes: return "更换住宅节点后自动改绑唯一放行出口"
        case .wipe: return "移至废纸篓清理会话与指纹，自动快照清理前出口"
        case .rocket: return "局域网扫码一键导入与住宅防漏分流"
        case .security: return "通道核验、客户端连接与沙盒权限"
        case .projectPermissions: return "按目录配置 Claude 沙盒权限并运行诊断"
        case .routes: return "Claude 域名分流校验与每 5 秒实时流量监测"
        case .usage: return "换节点养号要点与双源实时日志控制台"
        }
    }
}

// MARK: - 全局 Toast 模型

enum ToastKind {
    case success
    case warning
    case error
    case info
}

struct ToastMessage: Identifiable, Equatable {
    let id = UUID()
    let kind: ToastKind
    let text: String
    let detail: String?

    init(_ kind: ToastKind, _ text: String, detail: String? = nil) {
        self.kind = kind
        self.text = text
        self.detail = detail
    }
}

// MARK: - 数据模型（匹配 channel.py --json 输出，convertFromSnakeCase 自动转驼峰）

struct ChannelStatus: Decodable {
    var channel: String?
    var via: String?
    var listen: String?
    var listenPort: Int?
    var pid: Int?
    var group: String?
    var node: String?
    var egressIp: String?
    var family: String?
    var loc: String?
    var colo: String?
    var ok: Bool?
    var reasons: [String]?
    var ageSec: Int?
    var channelRunning: Bool?
    var boundNode: String?
    var tz: String?
    var tzMode: String?
    var tzSource: String?
    var savedTz: String?
    var coloTz: String?
    var ipTz: String?
    var ipOrg: String?
    var tzMismatch: Bool?
    var tzValid: Bool?
    var locked: Bool?
    var lockReason: String?
    var guardRunning: Bool?
    var watchRunning: Bool?
    var watchPid: Int?
    var desktopInstalled: Bool?
    var sandboxProfile: String?
    var bridgeAllowThirdParty: Bool?
    var followGroupSwitch: Bool?
    var browserRestartRequired: Bool?
    var desktopRestartRequired: Bool?
    var exitHistory: ExitHistorySummary?
    var resetSnapshot: ExitSnapshotStatus?
    var postResetIpCollision: Bool?

    var effectiveSandboxProfile: String {
        guard let sandboxProfile, ["daily", "strict", "paranoid"].contains(sandboxProfile) else {
            return "strict"
        }
        return sandboxProfile
    }

    var hasResetCollision: Bool {
        postResetIpCollision == true
            || resetSnapshot?.postResetIpCollision == true
            || exitHistory?.postResetIpCollision == true
    }

    var validatedTimezone: String? {
        guard tzValid == true, let tz, ChannelStore.isValidTimezone(tz) else { return nil }
        return tz
    }

    var isAutoTimezone: Bool {
        (tzMode ?? "auto") == "auto"
    }

    var clientRestartRequired: Bool {
        browserRestartRequired == true || desktopRestartRequired == true
    }

    var inferredTimezone: String {
        if let ipTz, !ipTz.isEmpty { return ipTz }
        return coloTz ?? ""
    }

    var effectiveListenPort: Int? {
        if let listenPort, (1...65535).contains(listenPort) { return listenPort }
        guard let listen, let colon = listen.lastIndex(of: ":"),
              let port = Int(listen[listen.index(after: colon)...]), (1...65535).contains(port) else { return nil }
        return port
    }

    var loopbackEndpoint: String? {
        guard let listen, let colon = listen.lastIndex(of: ":"),
              let port = UInt16(listen[listen.index(after: colon)...]), port > 0 else { return nil }
        switch listen[..<colon] {
        case "127.0.0.1": return "127.0.0.1:\(port)"
        case "::1", "[::1]": return "[::1]:\(port)"
        default: return nil
        }
    }

    var canLaunch: Bool {
        ok == true && channelRunning == true && locked != true && boundNode?.isEmpty == false && node == boundNode
            && validatedTimezone != nil && loopbackEndpoint != nil
    }
}

struct DirectoryAccess: Decodable {
    let read: Bool?
    let write: Bool?

    var display: String {
        switch (read, write) {
        case (true, true): return "可读写"
        case (true, false): return "只读"
        case (false, true): return "只写"
        case (false, false): return "均受限"
        default: return "未确认"
        }
    }
}

struct CheckItem: Decodable, Identifiable {
    var key: String
    var title: String
    var state: String
    var detail: String
    var label: String?
    var current: DirectoryAccess?
    var baseline: DirectoryAccess?
    var id: String { key }
}

struct ProjectPermission: Decodable, Identifiable {
    let path: String
    let gitRead: Bool
    let ego: Bool
    let keychainWrite: Bool
    let ports: [Int]

    var id: String { path }

    var hasGrants: Bool {
        gitRead || ego || keychainWrite || !ports.isEmpty
    }
}

struct ProjectPermissionsResponse: Decodable {
    let ok: Bool
    let error: String?
    let projects: [ProjectPermission]?
    let activePolicy: Bool?
    let project: ProjectPermission?
}

struct ProjectDoctorResponse: Decodable {
    let ok: Bool
    let error: String?
    let project: String?
    let profile: String?
    let items: [CheckItem]?
    let policy: [CheckItem]?
}

struct EvidenceReport: Decodable {
    let ts: Int
    let profile: String
    let project: String?
    let clients: [CheckItem]
    let components: [CheckItem]
    let policy: [CheckItem]
}

struct CheckReport: Decodable {
    var ts: Int?
    var items: [CheckItem]
    var error: String?

    var passed: Bool {
        error == nil && Set(items.map(\.key)) == Set(securityCheckTitles.keys)
            && items.allSatisfy { ["ok", "na", "off"].contains($0.state) }
    }
}

struct NodeItem: Decodable, Identifiable {
    var name: String
    var isResidential: Bool
    var isNow: Bool
    var isBound: Bool
    var alive: Bool?
    var delay: Int?
    var id: String { name }
}

struct NodeList: Decodable {
    var group: String?
    var now: String?
    var bound: String?
    var all: [String]
    var items: [NodeItem]?
    var error: String?
}

struct NodeBindResult: Decodable {
    let ok: Bool
    let error: String?
    let rollback: String?
    let stripeWarning: String?
    let canBindClaudeOnly: Bool?
    let bridgeUpdateRequired: Bool?
}

enum RouteAuditStatus: String, Decodable {
    case pass, fail, pending, info

    var sortOrder: Int {
        switch self {
        case .fail: return 0
        case .pending: return 1
        case .pass: return 2
        case .info: return 3
        }
    }
}

struct RouteItem: Decodable, Identifiable {
    var domain: String
    var kind: String
    var expect: String
    var rule: String
    var target: String?
    var status: RouteAuditStatus
    var hits: Int
    var id: String { domain }

    enum CodingKeys: String, CodingKey {
        case domain, expect, rule, target, status, hits
        case kind = "class"
    }
}

struct RuleHitItem: Decodable, Identifiable {
    var name: String
    var hits: Int
    var isReject: Bool
    var id: String { name }
}

struct CategoryHitItem: Decodable, Identifiable {
    var key: String
    var label: String
    var hits: Int
    var domains: Int
    var id: String { key }
}

struct HistoryBucket: Decodable, Identifiable {
    var ts: Int
    var passHits: Int
    var rejectHits: Int
    var id: Int { ts }
}

struct RouteReport: Decodable {
    var watching: Bool?
    var watchPid: Int?
    var updatedAt: Int?
    var total: Int
    var bad: Int
    var totalHits: Int?
    var passHits: Int?
    var rejectHits: Int?
    var items: [RouteItem]
    var rules: [RuleHitItem]?
    var categories: [CategoryHitItem]?
    var history: [HistoryBucket]?
}

// MARK: - v3.4 出口历史、负向探测、覆写规则与更新检查模型

struct ExitSnapshotStatus: Decodable {
    let activeSnapshot: Bool
    let snapshotCreatedAt: Int?
    let snapshotReason: String?
    let snapshotIpCount: Int?
    let snapshotIpsMasked: [String]?
    let postResetIpCollision: Bool
    let matchedIpMasked: String?
    let message: String?
}

struct ExitHistoryRecord: Decodable, Identifiable {
    let ipMasked: String
    let ts: Int
    let loc: String
    var id: String { "\(ts)-\(ipMasked)-\(loc)" }
}

struct ExitHistorySummary: Decodable {
    let windowHours: Int
    let uniqueIps: Int
    let driftCount: Int
    let locs: [String]
    let lastTs: Int?
    let currentIpMasked: String?
    let recent: [ExitHistoryRecord]?
    let snapshot: ExitSnapshotStatus?
    let postResetIpCollision: Bool?
}

struct NegativeProbeItem: Decodable, Identifiable {
    let key: String
    let title: String
    let exposure: String
    let state: String
    let label: String
    let detail: String
    let elapsedMs: Int
    let target: String?
    var id: String { key }
}

struct NegativeProbeReport: Decodable {
    let ok: Bool
    let ts: Int
    let timeoutSec: Double?
    let summary: [String: Int]?
    let items: [NegativeProbeItem]
}

struct UpdateCheckResult: Decodable {
    let ok: Bool
    let cached: Bool?
    let checkedAt: Int?
    let currentVersion: String?
    let latestVersion: String?
    let releaseName: String?
    let releaseNotes: String?
    let releaseUrl: String?
    let publishedAt: String?
    let updateAvailable: Bool
    let error: String?
}

struct OverrideResponse: Decodable {
    let ok: Bool
    let group: String?
    let format: String?
    let ruleCount: Int?
    let content: String?
    let yaml: String?
    let js: String?
    let error: String?
}

struct PortChangeResult: Decodable {
    let ok: Bool
    let previousPort: Int?
    let listenPort: Int?
    let listen: String?
    let restarted: Bool?
    let browserRestartRequired: Bool?
    let error: String?
}

// MARK: - 安全核验项默认文案

let securityCheckTitles: [String: String] = [
    "local_access": "本地访问与通道策略",
    "desktop_client": "Claude 桌面端组件巡检",
    "desktop_sandbox": "桌面端 Seatbelt 沙盒配置核验",
    "ide_sandbox": "Claude Code / IDE 沙盒规则核验",
    "updater_sandbox": "更新器沙盒配置核验",
    "egress": "绑定出口实时核验",
    "stripe": "Stripe 支付域名通道核验",
    "telemetry": "遥测域名阻断规则检查",
    "cli_takeover": "CLI 与 IDE 沙盒包装接管状态",
]

let securityCheckSubtitles: [String: String] = [
    "local_access": "核对守护档位、第三方策略、端口、时区对齐与客户端重启提示",
    "desktop_client": "只读检查 Claude.app 版本与 app.asar 头部是否含 umber-finch.bin 载荷",
    "desktop_sandbox": "检查本机能否加载用于桌面端的 Seatbelt 规则",
    "ide_sandbox": "检查终端与 IDE 的隔离规则是否生效",
    "updater_sandbox": "检查本机能否加载更新器的 Seatbelt 规则",
    "egress": "经专属通道实测 claude.ai/cdn-cgi/trace 并核对绑定的策略组与节点",
    "stripe": "核验 js.stripe.com/v3/ 经绑定节点链路的可达性与路由一致性",
    "telemetry": "检查 Mihomo 分流配置是否对常见遥测与崩溃上报域名设置 REJECT",
    "cli_takeover": "核验终端 claude 包装脚本与 IDE 沙盒配置是否均已指向本地专属通道",
]
