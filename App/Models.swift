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
    var group = ""
    var node = ""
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
        case .routes: return "point.3.connected.trianglepath.dotted"
        case .usage: return "doc.text"
        }
    }

    var subtitle: String {
        switch self {
        case .launch: return "住宅出口实时核验与沙盒双端安全启动"
        case .nodes: return "更换住宅节点后自动改绑唯一放行出口"
        case .wipe: return "会话数据与设备指纹的直接抹除"
        case .rocket: return "局域网扫码一键导入与住宅防漏分流"
        case .security: return "全链路七项安全穿透实时逐项核验"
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
    var locked: Bool?
    var lockReason: String?
    var guardRunning: Bool?
    var watchRunning: Bool?
    var watchPid: Int?
    var desktopInstalled: Bool?
}

struct CheckItem: Decodable, Identifiable {
    var key: String
    var title: String
    var state: String
    var detail: String
    var id: String { key }
}

struct CheckReport: Decodable {
    var ts: Int?
    var items: [CheckItem]
    var error: String?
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

// MARK: - 原版七项文案（逐字取自二进制字符串表）

let originalCheckTitles: [String: String] = [
    "desktop_sandbox": "桌面端 XNU 零信任白名单沙盒（六维穿透核验）",
    "ide_sandbox": "Claude Code / IDE 编程内核沙盒护盾",
    "updater_sandbox": "离线自动更新沙盒（ShipIt 无特权接管）",
    "egress": "Claude 专属住宅出口实时核验",
    "stripe": "Stripe 订阅收银台住宅链路",
    "telemetry": "遥测与指纹上报阻断（Sentry / Statsig / Segment）",
    "cli_takeover": "CLI + IDE 沙盒已接管",
]

let originalCheckSubtitles: [String: String] = [
    "desktop_sandbox": "已隐身微信/QQ/v2rayN 应用与进程、封死 zh-Hans-CN 全局语言、主目录与 7890 端口",
    "ide_sandbox": "已封死 IOKit 主板序列号/UUID/MAC、ioreg 探针、微信/代理目录与非住宅启动",
    "updater_sandbox": "核验 Anthropic 官方签名后断网静默更新，免输管理员密码",
    "egress": "实测请求 claude.ai/cdn-cgi/trace 比对绑定节点",
    "stripe": "核验 js.stripe.com/v3/ 支付风控出口与住宅链一致性",
    "telemetry": "mihomo / 路由第 0 层永久拦截设备崩溃与遥测上报",
    "cli_takeover": "终端 claude 与外部 IDE 插件均已强制锁定 127.0.0.1:10808",
]
