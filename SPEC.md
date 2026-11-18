# Claude 专属通道 · mihomo 1:1 复刻 —— 实现规格

原版：`/Applications/Claude 专属通道.app` v3.4（`app.claudechannel.suite`，ad-hoc 签名，无公证）
原版源码参照：`upstream-ref/`（bundle 内 `Resources/Payload/` 原样拷贝，可直接 diff）

本文件的每一条都对应原版的具体文件/函数，**实现时以 `upstream-ref/` 为准**，不要按想象改写。

---

## 1. 原版构成（实测）

| 文件 | 作用 | 移植策略 |
|---|---|---|
| `claude_ip_guard.py`（1421 行 / 34 个函数） | 守护进程：状态机 + 处置 | **保留骨架，替换 6 个数据源函数** |
| `claude_cli_sandbox.sh`（267 行） | `claude` CLI 包装器，fail-closed + sandbox-exec | 保留逻辑，修二进制发现路径 |
| `claude_code_ide.sb.tmpl` / `claude_desktop.sb.tmpl` / `claude_updater.sb.tmpl` | 三个 XNU 沙盒 | 直接移植（`__USER_HOME__` → `(param "HOME_DIR")`） |
| `locked_rules.json` | Xray 路由规则（遥测阻断 + claude 锁组 + UDP443 阻断） | 转成 mihomo 等价规则（静态检查，不自动改用户配置） |
| Swift 二进制 | SwiftUI 控制面板 | 重写（无源码），功能对齐 §4 |

### 原版状态机（`enforce_policy`，已逐行读过）

```
allowed_ip   = v2rayN sqlite ProfileItem.Address（绑定的唯一放行住宅 IP）
api_up       = 10899 可连
proxy_up     = api_up or 10808 可连
proxy_host   = xray config.json 中 outbound tag=proxy 的 address（当前节点 IP）
is_residential = bool(allowed_ip and proxy_up and proxy_host == allowed_ip)

if is_residential:
    解锁：xray api rmrules claude-lockout
    进入态时：log + write_status(True, proxy_host)
    auto_heal_protocol(); apply_shipit_update(); enforce_desktop(); enforce_ide_guard(naked=True)
    return (True, proxy_host)
else:
    锁死：terminate_claude_sessions(reason)
    enforce_ide_guard(naked=False)
    xray api addrules claude-lockout
    状态变化时：log + write_status(False, proxy_host)
    return (False, proxy_host)
```

主循环：`kqueue` 监听 v2rayN DB / config.json / kill_as_sudo.sh，`control(timeout=1.5)`，
每轮调用 `enforce_policy`；文件被 rename/delete/write 时重开 fd。

---

## 2. mihomo 数据源映射（替换点）

| 原版函数 | mihomo 版实现 |
|---|---|
| `get_allowed_residential_ip()`（读 v2rayN sqlite） | 读 `~/.config/alma/claude-channel/config.json` 的 `bound_node`（策略组节点名）/ `bound_ip`（期望出口 IP，可空） |
| `get_active_proxy_outbound_host()`（读 xray config.json） | mihomo `GET /proxies/<group>` 的 `now`，且经该组实测 `claude.ai/cdn-cgi/trace` |
| `xray_has_lockout_rule()` / `xray_unlock_claude()` / `xray_lock_claude()`（10899 API） | 写/删 `~/.local/share/claude-channel/lock.flag`；10808 桥对新连接直接拒绝（403 / SOCKS5 0xff） |
| `bootstrap_xray_if_needed()` / `boot_xray.pid` / `check_boot_xray_handoff()` | **删除**（进程归 Clash Party 管） |
| `ensure_v2rayn_routing_template()` / `locked_rules.json` | 只读检查 mihomo 现行配置是否覆盖 claude / anthropic / stripe 域名 + 遥测阻断；缺失只在 UI 报警，不自动改 |
| `auto_heal_residential_protocol()` | **删除**（协议由 mihomo 决定） |
| `terminate_claude_sessions()` | **保留原样**（同样 pgrep pattern：`Claude.app` / `claude-web-profile` / `@anthropic-ai/claude-code` / `anthropic\.claude-code.*/claude`） |
| `enforce_sandboxed_claude_desktop()` | **保留**（`/Applications/Claude.app` 不存在时 no-op） |
| `apply_sandboxed_shipit_update()` | **保留** |
| `enforce_claude_code_ide_guard()` | **保留**，但 `claude` 软链指向 `originals/claude` 记录的**真实 npm 原生二进制**，不是 `~/.local/share/claude/versions` |
| `write_status()` | **保留同格式** `{"unlocked":bool,"masked_outbound":str,"updated_at":int}` |
| `mask_ip()` / `log()` / `port_open()` / `notify_user()` | 保留 |

**唯一做不到 1:1 的地方**：原版由 Xray 规则在**系统全局**阻断 claude 域名（其它站点仍走新节点）。
mihomo 不支持运行时增删规则。等效替代 = 10808 桥 fail-closed（覆盖所有经通道的进程）
+ 静态规则检查（保证 claude 域名本来就锁在 Claude 组）。这一点必须在 UI 和文档里写明。

---

## 3. 目录与契约

```
~/.config/alma/claude-channel/
  config.json          # group / bound_node / bound_ip / listen_port / upstream / tz / lang / sandbox_profile
  channel_config.json  # 原版同名文件的等价物（residential_index_id → bound_node）
~/.local/share/claude-channel/
  status.json          # 原版契约：{unlocked, masked_outbound, updated_at}
  state.json           # 富状态（现有 channel.py 已在写）
  lock.flag            # 存在 = 锁死
  guard.log            # 守护日志（1MB 轮转，同原版）
  originals/claude     # 记录被接管前的 claude 真实路径，用于还原
```

守护进程启动方式：LaunchAgent `app.alma.claude-channel-guard`，参数 `<python> claude_ip_guard.py`。

---

## 4. UI 功能清单（from 二进制字符串，逐条对齐）

### 顶部
- 状态灯 + 标题「Claude 专属通道」
- 通道状态：`住宅专线 · 通道可用` / `通道未启动` / `已拦截 · 非住宅出口`

### 七项核验（原版 `全链路七项安全穿透实时逐项核验`）
1. **桌面端 XNU 零信任沙盒** — 跑 `claude_desktop` 自检（`SB_ZERO_TRUST_OK`），Claude.app 未装则显示「未安装」
2. **IDE 沙盒** — 跑 `claude_code_ide` 自检（`IDE_SB_OK`）
3. **更新沙盒（ShipIt）** — `claude_updater.sb` 存在且签名核验函数就绪
4. **住宅出口实时核验** — `claude.ai/cdn-cgi/trace` 比对绑定节点
5. **Stripe 收银台链路** — `js.stripe.com/v3/` 经通道可达
6. **遥测阻断（Sentry / Statsig / Segment）** — 检查 mihomo 规则是否含 6 个遥测域名的 REJECT
7. **CLI + IDE 已接管** — `claude` 软链指向我们的包装器 + `settings.json` 已注入

每项：`✓ 正常` / `⚠ 部分` / `✗ 异常` + 一行说明，可点「重新核验」。

### 节点与通道
- 绑定住宅节点下拉（来自 mihomo `GET /proxies/<group>` 的 `all`，过滤「美国家宽」类）
- 当前出口：`IP（v4/v6）  US / COLO`，显示是否等于绑定
- 通道监听状态 + 「启动 / 停止」

### 时区
- 美东/美中/美山/美西 → 写 `config.json.target_timezone`（只影响通道内进程）
- 「同步到 macOS 系统时区」按钮（原版行为：`osascript ... with administrator privileges` 改 `/etc/localtime`），必须二次确认

### 清理（原版三档，全部二次确认）
- 网页安全版数据（Chrome profile 目录）
- 桌面端数据与设备指纹（`~/Library/Application Support/Claude`、Caches、WebKit、Preferences、Logs）
- 运行缓存与遥测残留

### 启动
- **打开 Claude Code** → 终端里 `claude_ip_guard` 包装器（先核验再 sandbox-exec）
- **网页安全版** → Chrome 独立 profile + `--proxy-server=socks5h://127.0.0.1:10808` +
  `--accept-lang=en-US,en --disable-webrtc --webrtc-ip-handling-policy=disable_non_proxied_udp --proxy-bypass-list=<-loopback>`（原版 flags 原样）
- **桌面版** → Claude.app 不存在时提示「请先安装」

### 小火箭
- 生成 `.conf` + 展示节点正则（按当前订阅的真实节点名）+ 导出到 `~/Downloads`

### 日志
- 尾部 9 行 `guard.log`

---

## 5. 验收（必须能跑通）

1. `python3 -c "import ast;ast.parse(open('daemon/claude_ip_guard.py').read())"` 通过
2. 守护进程能在通道正常时写 `status.json.unlocked=true`，拔掉住宅节点（改 group 到非住宅）后 3 秒内
   写 `false` + 生成 `lock.flag` + kill 匹配进程
3. `claude_cli_sandbox.sh`：`lock.flag` 存在时拒绝启动并打印原版风格中文提示；不存在时能 exec 真实 claude
4. `swiftc -parse-as-library -O -target arm64-apple-macos13.0` 编译通过
5. `--selftest` 参数能无界面打印七项核验结果

---

## 6. v3.0 工程收拢与交互升级说明

- **自包含工程布局**：核心引擎 `engine/channel.py`、`engine/profiles/`、守护进程 `daemon/`、图标生成 `tools/makeicon.swift` 与模块化桌面端源码 `App/` 统一收拢在本仓库内，不再硬依赖外部散落路径。
- **全局交互反馈闭环**：7 个分栏统一接入 `PageHeader` 与全局悬浮 `ToastOverlay`；所有异步按钮采用 `ActionButton`（按 `actionId` 独立显示加载转圈与完成确认态，不再互相吞点击）。
- **规则监控 2.0（5s 实时刷新 + Swift Charts）**：
  - `engine/channel.py` 按域名长度降序精确匹配（修复父域名吞噬子域名），持久化累加 `route_hits.json`，维护最近 60 桶 × 5s 滑动时间序列，支持 `routes --start` / `routes --reset`（`SIGUSR1` 同步清零）。
  - 桌面端切入「规则监控」页时每 5 秒自动轮询 `routes --json`，提供 4 张 KPI 指标卡、`Swift Charts` 5 分钟脉冲柱状图 & 规则/分类分布条形图，以及带内联 Sparkbar 的域名明细表。
- **全分栏体验补完**：启动中心防呆锁死态与可点击代码区入口、节点换绑一键 `bind --switch` 与时区高亮、数据清理实时磁盘体积统计、小火箭局域网 HTTP 端点 + 原生扫码二维码、安全自检秒读缓存 + 重新核验、双源实时日志控制台。

## 7. v3.1 接入本机 Mihomo

- 「接入本机 Mihomo」读取运行中核心的版本、混合代理端口和策略组。Clash Party 使用自动发现的 Unix socket。Clash Verge Rev 使用设置里的「外部控制」。其他客户端可填本机 HTTP 地址或 Unix socket 路径。
- 需要规则模式、本机混合代理端口和一个可以手动选择实际节点的策略组。用户在自己的客户端选好节点。应用只读客户端配置，保存的是本应用的控制端点、端口及绑定。HTTP 控制密钥按端点保存在当前用户的 macOS 钥匙串。
- 保存前，向导核验 `claude.ai`、`api.anthropic.com`、`js.stripe.com` 三条实际连接的策略组和最终节点，并检查 `claude.ai` 的美国出口。节点名称只用于推荐。控制器断开或节点变化时，桥关闭已有隧道并拒绝新连接，恢复后重新核验。
- 请求经 `10808` 进入桥后，桥等待 Mihomo 报告上游连接的代理链。代理链缺失或不经过绑定策略组与节点时，桥拒绝转发上层数据。保护范围是经本桥的流量。
- 保存设置会启动专属通道。CLI / IDE 接管仍由用户开启「IP 防漏守护」。v3.0 已开启守护的用户升级时，通过界面重新启用一次以更新守护资源。

## 8. v3.1.1 规则监控修正

- 路由合规度按 HTTPS 目标端口 `443` 审计。前置规则需要运行时条件且可能改变目标时显示「待核验」；候选规则和确定匹配指向同一目标时，显示可确认的目标。
- 「异常」只显示已确定的目标偏差。「仅观察」的共享域名不计入合规度。向导与桥接仍依据实际连接的代理链核验。
- 回归测试：`PYTHONPATH=engine /usr/bin/python3 -B -m unittest discover -s tests`。
