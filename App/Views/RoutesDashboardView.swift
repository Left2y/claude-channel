import SwiftUI
import Charts

struct RoutesDashboardView: View {
    @ObservedObject var store: ChannelStore

    enum RouteFilter: String, CaseIterable, Identifiable {
        case all = "全部"
        case hit = "已命中"
        case bad = "异常"
        case pending = "待核验"
        case core = "核心"
        case telemetry = "遥测"
        var id: String { rawValue }
    }

    enum ChartDistMode: String, CaseIterable, Identifiable {
        case rules = "规则"
        case categories = "分类"
        var id: String { rawValue }
    }

    @State private var filter: RouteFilter = .all
    @State private var distMode: ChartDistMode = .rules
    @State private var searchText: String = ""
    @State private var sortByHits: Bool = true
    @State private var confirmReset: Bool = false

    private var report: RouteReport? { store.routeReport }
    private var watching: Bool { report?.watching == true }
    private var items: [RouteItem] { report?.items ?? [] }
    private var checkedDomains: Int { items.lazy.filter { $0.status != .info }.count }
    private var confirmedDomains: Int { items.lazy.filter { $0.status == .pass }.count }
    private var pendingDomains: Int { items.lazy.filter { $0.status == .pending }.count }
    private var badDomains: Int { report?.bad ?? 0 }
    private var totalHits: Int { report?.totalHits ?? items.reduce(0) { $0 + $1.hits } }
    private var passHits: Int { report?.passHits ?? 0 }
    private var rejectHits: Int { report?.rejectHits ?? 0 }
    private var history: [HistoryBucket] { report?.history ?? [] }
    private var rules: [RuleHitItem] { report?.rules ?? [] }
    private var categories: [CategoryHitItem] { report?.categories ?? [] }

    private var maxRouteHits: Int {
        max(1, items.map(\.hits).max() ?? 1)
    }

    private var maxBucketY: Int {
        max(2, history.reduce(0) { max($0, max($1.passHits, $1.rejectHits)) })
    }

    private static let axisTime: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .autoupdatingCurrent
        formatter.dateFormat = "HH:mm"
        return formatter
    }()

    private var lastRefreshText: String {
        guard let d = store.lastRoutesRefresh else { return "等待首次采集" }
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return "上次 \(f.string(from: d))"
    }

    private var filteredItems: [RouteItem] {
        var res = items
        switch filter {
        case .all: break
        case .hit: res = res.filter { $0.hits > 0 }
        case .bad: res = res.filter { $0.status == .fail }
        case .pending: res = res.filter { $0.status == .pending }
        case .core: res = res.filter { $0.kind == "Core" }
        case .telemetry: res = res.filter { $0.kind == "Telemetry" }
        }
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            res = res.filter { $0.domain.lowercased().contains(q) || $0.rule.lowercased().contains(q) }
        }
        if sortByHits {
            res.sort {
                if $0.status != $1.status { return $0.status.sortOrder < $1.status.sortOrder }
                if $0.hits != $1.hits { return $0.hits > $1.hits }
                return $0.domain < $1.domain
            }
        }
        return res
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                controlBar
                overrideBar
                kpiRow
                chartsRow
                domainTableCard
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 18)
        }
        .confirmationDialog("确认清零规则命中统计？", isPresented: $confirmReset, titleVisibility: .visible) {
            Button("清零统计与趋势图", role: .destructive) {
                store.resetRouteHits()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将清空当前累计命中次数、规则分布及 5 分钟趋势历史，并同步通知后台采集进程重新计数。")
        }
    }

    // MARK: 1. 实时状态控制条

    private var controlBar: some View {
        HStack(spacing: 10) {
            PulseDot(color: watching ? Brand.green : .gray.opacity(0.6), active: watching)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text(watching ? "采集中 · 每 5s 自动刷新" : "实时采集已暂停")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(watching ? Brand.green : .secondary)
                    if store.lastHitDelta > 0 {
                        Text("+\(store.lastHitDelta) 新命中")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(Brand.green.opacity(0.16)))
                            .foregroundColor(Brand.green)
                            .transition(.scale.combined(with: .opacity))
                    }
                }
                Text("mihomo /connections 去重采集 · \(lastRefreshText)")
                    .font(.system(size: 10.5))
                    .foregroundColor(.secondary)
            }
            .animation(.easeOut(duration: 0.22), value: store.lastHitDelta)

            Spacer()

            ActionButton(
                store: store,
                actionId: "toggle_watch",
                title: watching ? "暂停采集" : "开始采集",
                runningTitle: watching ? "停止中…" : "启动中…",
                icon: watching ? "pause.fill" : "play.fill",
                prominent: !watching,
                controlSize: .small
            ) {
                store.toggleRouteWatch()
            }

            ActionButton(
                store: store,
                actionId: "reset_routes",
                title: "清零",
                runningTitle: "清零中…",
                doneTitle: "已清零",
                icon: "arrow.counterclockwise",
                disabled: totalHits == 0,
                controlSize: .small
            ) {
                confirmReset = true
            }

            ActionButton(
                store: store,
                actionId: "routes_refresh",
                title: "刷新",
                runningTitle: "刷新中…",
                icon: "arrow.clockwise",
                controlSize: .small
            ) {
                store.refreshRoutes(trackDelta: true, userInitiated: true)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(RoundedRectangle(cornerRadius: 10).fill(Brand.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(watching ? Brand.green.opacity(0.24) : Brand.cardBorder))
    }

    // MARK: 1.5 一键复制 Mihomo 防分裂覆写

    private var overrideBar: some View {
        let groupName = store.status?.group ?? store.nodes?.group ?? "Claude"
        return HStack(spacing: 10) {
            Image(systemName: "shield.checkered")
                .font(.system(size: 13))
                .foregroundColor(Brand.accent)
            VStack(alignment: .leading, spacing: 1) {
                Text("Mihomo / Clash 防分裂覆写（目标组：\(groupName)）")
                    .font(.system(size: 11.5, weight: .semibold))
                Text("含 2026.12 核实版遥测 REJECT、QUIC 阻断、官方/Stripe/KYC 锁组与 Anthropic 官方 IP 段（只读生成，不改订阅）")
                    .font(.system(size: 10))
                    .foregroundColor(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 8)
            ActionButton(
                store: store,
                actionId: "copy_override_yaml",
                title: "复制 YAML 覆写",
                runningTitle: "生成中…",
                doneTitle: "已复制 YAML",
                icon: "doc.on.doc",
                prominent: badDomains > 0,
                controlSize: .small
            ) {
                store.copyMihomoOverride(format: "yaml", group: groupName)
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
                store.copyMihomoOverride(format: "js", group: groupName)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: 10).fill(Brand.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(badDomains > 0 ? Brand.orange.opacity(0.32) : Brand.cardBorder))
    }

    // MARK: 2. 四张 KPI 指标卡

    private var kpiRow: some View {
        let passPct = totalHits > 0 ? Int(round(Double(passHits) / Double(totalHits) * 100)) : 0
        let rejPct = totalHits > 0 ? max(0, 100 - passPct) : 0
        let okRatio = checkedDomains > 0 ? Double(confirmedDomains) / Double(checkedDomains) : 0
        let review = [badDomains > 0 ? "\(badDomains) 异常" : nil,
                      pendingDomains > 0 ? "\(pendingDomains) 待核验" : nil].compactMap { $0 }

        return HStack(spacing: 10) {
            kpiCard(
                title: "HTTPS 路由合规度",
                value: checkedDomains > 0 ? "\(confirmedDomains)/\(checkedDomains)" : "—",
                sub: checkedDomains == 0 ? "等待规则数据" : (review.isEmpty ? "已检查项符合预期" : review.joined(separator: " · ")),
                color: badDomains > 0 ? Brand.red : (pendingDomains > 0 ? Brand.orange : Brand.green),
                ratio: okRatio
            )
            kpiCard(
                title: "累计命中总数",
                value: "\(totalHits)",
                sub: store.lastHitDelta > 0 ? "近 5s 新增 +\(store.lastHitDelta)" : "已捕获连接数",
                color: Brand.accent,
                ratio: totalHits > 0 ? 1.0 : 0.0
            )
            kpiCard(
                title: "住宅专线放行",
                value: "\(passHits)",
                sub: totalHits > 0 ? "占比 \(passPct)% · 走住宅" : "暂无放行流量",
                color: Brand.green,
                ratio: totalHits > 0 ? Double(passHits) / Double(totalHits) : 0
            )
            kpiCard(
                title: "遥测阻断拦截",
                value: "\(rejectHits)",
                sub: totalHits > 0 ? "占比 \(rejPct)% · REJECT" : "暂无拦截命中",
                color: Brand.orange,
                ratio: totalHits > 0 ? Double(rejectHits) / Double(totalHits) : 0
            )
        }
    }

    private func kpiCard(title: String, value: String, sub: String, color: Color, ratio: Double) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundColor(.secondary)
            Text(value)
                .font(.system(size: 20, weight: .bold, design: .monospaced))
                .foregroundColor(color)
                .lineLimit(1)
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.primary.opacity(0.07))
                    Capsule().fill(color.opacity(0.85))
                        .frame(width: max(0, geo.size.width * min(1.0, max(0.0, ratio))))
                }
            }
            .frame(height: 4)
            Text(sub)
                .font(.system(size: 10))
                .foregroundColor(.secondary)
                .lineLimit(1)
        }
        .padding(11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10).fill(Brand.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Brand.cardBorder))
    }

    // MARK: 3. Swift Charts 双图表区

    private var chartsRow: some View {
        HStack(alignment: .top, spacing: 10) {
            pulseChartCard
            distributionChartCard
        }
    }

    private var pulseChartCard: some View {
        let recentSum = history.reduce(0) { $0 + $1.passHits + $1.rejectHits }
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("近 5 分钟连接趋势（每 5 秒）")
                    .font(.system(size: 11.5, weight: .semibold))
                Spacer()
                HStack(spacing: 8) {
                    trendLegend("放行", Brand.green)
                    trendLegend("拦截", Brand.orange, dash: [4, 3])
                }
            }

            ZStack {
                Chart {
                    ForEach(history) { b in
                        let dt = Date(timeIntervalSince1970: TimeInterval(b.ts))
                        LineMark(
                            x: .value("时间", dt),
                            y: .value("命中", b.passHits),
                            series: .value("类型", "住宅放行")
                        )
                        .interpolationMethod(.monotone)
                        .lineStyle(StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                        .foregroundStyle(by: .value("类型", "住宅放行"))

                        LineMark(
                            x: .value("时间", dt),
                            y: .value("命中", b.rejectHits),
                            series: .value("类型", "遥测拦截")
                        )
                        .interpolationMethod(.monotone)
                        .lineStyle(StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round, dash: [4, 3]))
                        .foregroundStyle(by: .value("类型", "遥测拦截"))
                    }
                }
                .chartForegroundStyleScale([
                    "住宅放行": Brand.green,
                    "遥测拦截": Brand.orange,
                ])
                .chartLegend(.hidden)
                .chartYScale(domain: 0...maxBucketY)
                .chartXScale(range: .plotDimension(startPadding: 16, endPadding: 16))
                .chartXAxis {
                    AxisMarks(values: .stride(by: .minute, count: 1)) { value in
                        AxisGridLine().foregroundStyle(Color.primary.opacity(0.06))
                        if let time = value.as(Date.self) {
                            AxisValueLabel {
                                Text(Self.axisTime.string(from: time))
                                    .font(.system(size: 9).monospacedDigit())
                                    .fixedSize()
                            }
                        }
                    }
                }
                .chartYAxis {
                    AxisMarks(position: .leading, values: .automatic(desiredCount: 3)) { _ in
                        AxisGridLine().foregroundStyle(Color.primary.opacity(0.06))
                        AxisValueLabel().font(.system(size: 9))
                    }
                }
                .frame(height: 132)

                if recentSum == 0 {
                    Text(watching ? "近 5 分钟暂无新连接" : "开启采集后显示连接趋势")
                        .font(.system(size: 10.5))
                        .foregroundColor(.secondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(Capsule().fill(Color(nsColor: .windowBackgroundColor).opacity(0.85)))
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity)
        .background(RoundedRectangle(cornerRadius: 11).fill(Brand.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 11).stroke(Brand.cardBorder))
    }

    private var distributionChartCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("命中结构分布")
                    .font(.system(size: 11.5, weight: .semibold))
                Spacer()
                Picker("", selection: $distMode) {
                    ForEach(ChartDistMode.allCases) { m in
                        Text(m.rawValue).tag(m)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 96)
                .controlSize(.mini)
            }

            Group {
                if distMode == .rules {
                    let topRules = Array(rules.prefix(6))
                    if topRules.isEmpty {
                        emptyChartPlaceholder("暂无规则命中数据")
                    } else {
                        Chart(topRules) { r in
                            BarMark(
                                x: .value("命中", r.hits),
                                y: .value("规则", shortRuleName(r.name))
                            )
                            .cornerRadius(3)
                            .foregroundStyle(r.isReject ? Brand.orange : Brand.green)
                            .annotation(position: .trailing) {
                                Text("\(r.hits)")
                                    .font(.system(size: 9.5, design: .monospaced))
                                    .foregroundColor(.secondary)
                            }
                        }
                        .chartXAxis(.hidden)
                        .chartYAxis {
                            AxisMarks { _ in
                                AxisValueLabel().font(.system(size: 9.5, design: .monospaced))
                            }
                        }
                        .frame(height: 132)
                    }
                } else {
                    if categories.isEmpty || categories.allSatisfy({ $0.hits == 0 }) {
                        emptyChartPlaceholder("暂无分类流量统计")
                    } else {
                        Chart(categories) { c in
                            BarMark(
                                x: .value("命中", c.hits),
                                y: .value("分类", c.label)
                            )
                            .cornerRadius(3)
                            .foregroundStyle(c.key == "Telemetry" ? Brand.orange : Brand.accent)
                            .annotation(position: .trailing) {
                                Text("\(c.hits)")
                                    .font(.system(size: 9.5, design: .monospaced))
                                    .foregroundColor(.secondary)
                            }
                        }
                        .chartXAxis(.hidden)
                        .chartYAxis {
                            AxisMarks { _ in
                                AxisValueLabel().font(.system(size: 10))
                            }
                        }
                        .frame(height: 132)
                    }
                }
            }
        }
        .padding(12)
        .frame(width: 268)
        .background(RoundedRectangle(cornerRadius: 11).fill(Brand.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 11).stroke(Brand.cardBorder))
    }

    private func emptyChartPlaceholder(_ msg: String) -> some View {
        VStack {
            Spacer()
            Text(msg).font(.system(size: 10.5)).foregroundColor(.secondary)
            Spacer()
        }
        .frame(maxWidth: .infinity)
        .frame(height: 132)
    }

    private func trendLegend(_ title: String, _ color: Color, dash: [CGFloat] = []) -> some View {
        HStack(spacing: 4) {
            Path { path in
                path.move(to: CGPoint(x: 1, y: 2))
                path.addLine(to: CGPoint(x: 16, y: 2))
            }
            .stroke(color, style: StrokeStyle(lineWidth: 2, lineCap: .round, dash: dash))
            .frame(width: 17, height: 4)
            Text(title).font(.system(size: 10)).foregroundColor(.secondary)
        }
    }

    private func shortRuleName(_ raw: String) -> String {
        raw.replacingOccurrences(of: " → ", with: ":")
    }

    // MARK: 4. 带内联热度条的域名明细表

    private var domainTableCard: some View {
        VStack(alignment: .leading, spacing: 9) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    filterPicker
                    Spacer(minLength: 8)
                    searchAndSort
                }
                VStack(alignment: .leading, spacing: 8) {
                    filterPicker
                    searchAndSort
                }
            }

            if filteredItems.isEmpty {
                Text("当前筛选条件下无匹配域名")
                    .font(.system(size: 11.5))
                    .foregroundColor(.secondary)
                    .padding(.vertical, 16)
                    .frame(maxWidth: .infinity)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(filteredItems.enumerated()), id: \.element.id) { idx, r in
                        domainRow(r)
                        if idx < filteredItems.count - 1 {
                            Divider().opacity(0.45)
                        }
                    }
                }
            }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 11).fill(Brand.cardBg))
        .overlay(RoundedRectangle(cornerRadius: 11).stroke(Brand.cardBorder))
    }

    private var filterPicker: some View {
        Picker("域名筛选", selection: $filter) {
            ForEach(RouteFilter.allCases) { item in Text(item.rawValue).tag(item) }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .controlSize(.small)
        .fixedSize(horizontal: true, vertical: false)
    }

    private var searchAndSort: some View {
        HStack(spacing: 8) {
            HStack(spacing: 4) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 10.5))
                    .foregroundColor(.secondary)
                TextField("过滤域名或规则…", text: $searchText)
                    .textFieldStyle(.plain)
                    .font(.system(size: 11))
                    .frame(width: 120)
                if !searchText.isEmpty {
                    Button { searchText = "" } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 10))
                            .foregroundColor(.secondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("清除搜索")
                }
            }
            .padding(.horizontal, 7)
            .padding(.vertical, 4)
            .background(RoundedRectangle(cornerRadius: 7).fill(Color(nsColor: .textBackgroundColor).opacity(0.6)))

            Toggle("按热度", isOn: $sortByHits)
                .toggleStyle(.checkbox)
                .font(.system(size: 11))
        }
        .fixedSize(horizontal: true, vertical: false)
    }

    private func domainRow(_ r: RouteItem) -> some View {
        let barColor: Color = r.kind == "Telemetry" ? Brand.orange : Brand.green
        let ratio = r.hits > 0 ? max(0.06, Double(r.hits) / Double(maxRouteHits)) : 0
        let statusStyle: (icon: String, color: Color, label: String)
        switch r.status {
        case .pass: statusStyle = ("checkmark.circle.fill", Brand.green, "符合预期")
        case .fail: statusStyle = ("xmark.circle.fill", Brand.red, "目标与预期不同")
        case .pending: statusStyle = ("questionmark.circle.fill", Brand.orange, "待核验")
        case .info: statusStyle = ("info.circle.fill", Brand.blue, "仅观察")
        }
        let targetColor = r.status == .pass && r.target?.uppercased().hasPrefix("REJECT") == true
            ? Brand.orange : statusStyle.color

        return HStack(spacing: 8) {
            Image(systemName: statusStyle.icon)
                .font(.system(size: 11.5))
                .foregroundColor(statusStyle.color)
                .accessibilityLabel(statusStyle.label)
                .frame(width: 14)

            Text(r.domain)
                .font(.system(size: 11.5, design: .monospaced))
                .lineLimit(1)
                .frame(width: 218, alignment: .leading)

            Text(kindTag(r.kind))
                .font(.system(size: 9.5, weight: .medium))
                .padding(.horizontal, 5)
                .padding(.vertical, 1.5)
                .background(RoundedRectangle(cornerRadius: 4).fill(Color.primary.opacity(0.06)))
                .foregroundColor(.secondary)
                .frame(width: 42)

            Text(r.target ?? statusStyle.label)
                .font(.system(size: 10.5, weight: .medium))
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Capsule().fill(targetColor.opacity(0.13)))
                .foregroundColor(targetColor)
                .frame(width: 72, alignment: .leading)

            // 内联热度条 (Sparkbar) + 命中次数
            HStack(spacing: 6) {
                GeometryReader { geo in
                    ZStack(alignment: .leading) {
                        Capsule().fill(Color.primary.opacity(0.06))
                        if ratio > 0 {
                            Capsule().fill(barColor.opacity(0.85))
                                .frame(width: geo.size.width * ratio)
                        }
                    }
                }
                .frame(width: 56, height: 5)

                Text(r.hits > 0 ? "\(r.hits)" : "—")
                    .font(.system(size: 11, weight: r.hits > 0 ? .semibold : .regular, design: .monospaced))
                    .foregroundColor(r.hits > 0 ? .primary : .secondary)
                    .frame(width: 42, alignment: .trailing)
            }

            Text(r.rule)
                .font(.system(size: 10, design: .monospaced))
                .foregroundColor(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
                .help(r.status == .fail ? "\(r.rule) · 预期 \(r.expect)" : r.rule)
        }
        .padding(.vertical, 5)
    }

    private func kindTag(_ k: String) -> String {
        switch k {
        case "Core": return "核心"
        case "CDN": return "CDN"
        case "Verify": return "验证"
        default: return "遥测"
        }
    }
}
