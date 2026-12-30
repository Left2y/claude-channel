# Claude 专属通道 · Mihomo 实现规格

本项目使用 SwiftUI、本机 Mihomo 控制器和 macOS Seatbelt 实现专属通道。`upstream-ref/` 保存了原版应用 v3.4 的历史对照材料，授权状态见 `HANDOFF.md`。构建使用 `App/`、`engine/`、`daemon/` 及本项目的图标生成器。

---

## 1. 原版行为对照（历史记录）

| 原版文件 | 作用 | 最初移植方案（现行实现见下节） |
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

## 2. Mihomo 守护实现

| 原版函数 | mihomo 版实现 |
|---|---|
| `get_allowed_residential_ip()`（读 v2rayN sqlite） | 读 `~/.config/alma/claude-channel/config.json` 的 `bound_node`（策略组节点名）/ `bound_ip`（期望出口 IP，可空） |
| `get_active_proxy_outbound_host()`（读 xray config.json） | mihomo `GET /proxies/<group>` 的 `now`，且经该组实测 `claude.ai/cdn-cgi/trace` |
| `xray_has_lockout_rule()` / `xray_unlock_claude()` / `xray_lock_claude()`（10899 API） | 写/删 `~/.local/share/claude-channel/lock.flag`；10808 桥对新连接直接拒绝（403 / SOCKS5 0xff） |
| `bootstrap_xray_if_needed()` / `boot_xray.pid` / `check_boot_xray_handoff()` | **删除**（进程归 Clash Party 管） |
| `ensure_v2rayn_routing_template()` / `locked_rules.json` | 只读检查 mihomo 现行配置是否覆盖 claude / anthropic / stripe 域名 + 遥测阻断；缺失只在 UI 报警，不自动改 |
| `auto_heal_residential_protocol()` | **删除**（协议由 mihomo 决定） |
| `terminate_claude_sessions()` | 守护在锁定时检查当前用户的 Claude 进程，演练模式跳过终止操作。 |
| `enforce_sandboxed_claude_desktop()` | 使用本项目的 Desktop profile、回环代理和用户目录参数启动已安装的桌面应用。 |
| `apply_sandboxed_shipit_update()` | 更新规则独立编译检查。用户通过 Claude 官方安装流程更新桌面应用。 |
| `enforce_claude_code_ide_guard()` | 记录并接管当前用户的 CLI / IDE 启动入口，关闭守护时恢复。 |
| `write_status()` | **保留同格式** `{"unlocked":bool,"masked_outbound":str,"updated_at":int}` |
| `mask_ip()` / `log()` / `port_open()` / `notify_user()` | 保留 |

保护范围是经本机桥接端口的连接。桥检查实际代理链，并在核验失败时拒绝新连接、关闭现有隧道。规则监控另外报告用户当前 Mihomo 配置中的已知偏差与待核验项。

---

## 3. 目录与契约

```
~/.config/alma/claude-channel/
  config.json          # group / bound_node / bound_ip / listen_port / upstream / tz / tz_mode / lang / sandbox_profile / bridge_allow_third_party / follow_group_switch
  .controller_secret   # 按 HTTP 控制端点保存密钥，文件 0600、目录 0700
~/.local/share/claude-channel/
  status.json          # 原版契约：{unlocked, masked_outbound, updated_at}
  channel_config.json  # 启动包装器所需的参数快照
  state.json           # 富状态（现有 channel.py 已在写）
  lock.flag            # 存在 = 锁死
  guard.log            # 守护日志（1MB 轮转，同原版）
  originals/claude     # 记录被接管前的 claude 真实路径，用于还原
```

LaunchAgent `app.alma.claude-channel-guard` 使用已探测的 Python 运行守护脚本，脚本和运行数据位于当前用户的私有目录。

---

## 4. UI 功能清单（from 二进制字符串，逐条对齐）

### 顶部
- 状态灯 + 标题「Claude 专属通道」
- 通道状态：`住宅专线 · 通道可用` / `通道未启动` / `已拦截 · 非住宅出口`

### 九项核验
1. **桌面端沙盒** — 指定用户目录并编译桌面规则 `claude_desktop.sb`，另行报告桌面应用安装状态。
2. **IDE 沙盒** — 在规则内启动短生命周期探针检查硬件标识、`net.inet.tcp.pcblist*`、`/private/etc/localtime` 与代理端口隔离效果。
3. **更新沙盒** — 实际编译 `claude_updater.sb`。
4. **住宅出口实时核验** — `claude.ai/cdn-cgi/trace` 比对绑定节点，并按 IP 本地缓存经代理链核验的 GeoIP 时区。
5. **Stripe 收银台链路** — `js.stripe.com/v3/` 经通道可达
6. **遥测阻断（Sentry / Statsig / Segment）** — 检查 mihomo 规则是否含 6 个遥测域名的 REJECT
7. **CLI + IDE 已接管** — `claude` 软链指向我们的包装器 + `settings.json` 已注入
8. **本地访问与通道策略** — 显示档位、第三方访问范围、家宽跟随模式、监听端口与时区模式，报告守护规则不一致、手动时区跨区错位、专属浏览器/桌面端需重启等状态。
9. **Claude 桌面端组件巡检** — 只读检查 `/Applications/Claude.app` 版本及 `app.asar` 头部索引是否含 `umber-finch.bin`。

每项：`✓ 正常` / `⚠ 部分` / `✗ 异常` + 一行说明，可点「重新核验」。

### 节点与通道
- 绑定住宅节点下拉（来自 mihomo `GET /proxies/<group>` 的 `all`，过滤「美国家宽」类）
- 当前出口：`IP（v4/v6）  US / COLO`，显示是否等于绑定
- 通道监听状态 + 「启动 / 停止」

### 时区与监听端口
- `tz_mode` 支持 `auto`（默认，优先级为出口 IP GeoIP 缓存时区 > 出口 `colo` 映射时区 > 保存的 `tz`）与 `manual`（手动指定美东/美中/美山/美西等有效 IANA 时区，与出口推断时区跨区不一致时在状态、核验与面板提示）。
- 五套 Seatbelt 规则均拒绝直接读取 `/private/etc/localtime`、`/etc/localtime` 以及 `net.inet.tcp.pcblist*` / `net.inet.udp.pcblist*` 端口表，并保留 `/usr/share/zoneinfo` 与 `/private/var/db/timezone` 只读访问；守护向 `~/.claude/settings.json` 与终端导出命令同步注入 `TZ`、`LANG`、`LC_ALL`（及 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`），桌面端同步通过进程级 `-AppleLocale` / `-AppleLanguages` 对齐 `CFLocale`，停用守护及 `repair` 时完整还原。
- 新增 `follow_group_switch`（默认开启）：当 Clash 策略组切至其他合规美国家宽节点且全量核验通过无撞旧 IP 时自动跟随绑定并秒级同步 `channel_config.json` 与 `settings.json` 的 `TZ`；切换至机房/非美/直连节点仍严格 Fail-Closed 锁死。
- 「同步到 macOS 系统时区」会验证所选标识，经系统管理员授权后调用 `systemsetup -settimezone`。
- 全新初始化在 `30000–59999` 随机分配空闲且不在保留列表中的回环端口（已有 `config.json` 升级保持原端口）；支持 `port [--randomize | --set <1024-65535>]` 与面板一键随机更换高位端口，自动平滑重启运行中通道桥并同步守护配置与 `settings.json`。

### 清理（原版三档，全部二次确认）
- 网页安全版数据（Chrome profile 目录）
- 桌面端数据与设备指纹（`~/Library/Application Support/Claude`、Caches、WebKit、Preferences、Logs）
- 运行缓存与遥测残留

### 启动
- **Claude Code** 经引擎核验后在终端启动，首次使用可能需要授权应用控制终端。
- **网页安全版** 使用 Chrome 独立配置、专属 SOCKS 监听地址、主机解析限制与 WebRTC 代理设置。
- **桌面版** 调用 `open-desktop`，要求绑定有效、通道在运行，并通过 Desktop profile 启动 Claude。

### 小火箭
- 生成 `.conf` + 展示节点正则（按当前订阅的真实节点名）+ 导出到 `~/Downloads`
- 用户开启局域网分享后生成临时会话地址，离开页面时停止监听。分享使用 HTTP，适用于可信局域网。

### 日志
- 尾部 9 行 `guard.log`

---

## 5. 验收（必须能跑通）

1. `python3 -c "import ast;ast.parse(open('daemon/claude_ip_guard.py').read())"` 通过
2. 守护进程能在通道正常时写 `status.json.unlocked=true`，拔掉住宅节点（改 group 到非住宅）后 3 秒内
   写 `false` + 生成 `lock.flag` + kill 匹配进程
3. `claude_cli_sandbox.sh`：`lock.flag` 存在时拒绝启动并打印原版风格中文提示；不存在时能 exec 真实 claude
4. `swiftc -parse-as-library -O -target arm64-apple-macos13.0` 编译通过
5. `--selftest` 参数能无界面打印八项核验结果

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
- Clash Party 特权服务模式会以 root 身份运行 Mihomo。连接此类 Unix 控制器时，应用匹配当前用户专属的套接字名，并在发送请求前核对内核报告的对端 UID、PID 以及同一 Clash Party 安装包内的核心路径。
- 需要规则模式、回环混合代理端口和一个可以手动选择实际节点的策略组。应用保存控制端点、端口与绑定，在受项目沙盒保护的 `.controller_secret` 中按端点保存 HTTP 控制密钥。升级时支持读取旧版钥匙串凭据。
- 保存前，向导核验 `claude.ai`、`api.anthropic.com`、`js.stripe.com` 三条实际连接的策略组和最终节点，并检查 `claude.ai` 的美国出口。节点名称只用于推荐。控制器断开或节点变化时，桥关闭已有隧道并拒绝新连接，恢复后重新核验。
- 受保护目标的请求经 `10808` 进入桥后，桥等待 Mihomo 报告上游连接的代理链。代理链缺失或不经过绑定策略组与节点时，桥拒绝转发上层数据。保护范围是经本桥的流量。
- 保存设置会启动专属通道。CLI / IDE 接管仍由用户开启「IP 防漏守护」。v3.0 已开启守护的用户升级时，通过界面重新启用一次以更新守护资源。

## 8. v3.1.1 规则监控修正

- 路由合规度按 HTTPS 目标端口 `443` 审计。前置规则需要运行时条件且可能改变目标时显示「待核验」；候选规则和确定匹配指向同一目标时，显示可确认的目标。
- 「异常」只显示已确定的目标偏差。「仅观察」的共享域名不计入合规度。向导与桥接仍依据实际连接的代理链核验。
- 「规则监控 → 遥测」单独列出 `http-intake.logs.us5.datadoghq.com`，可核对当前 Mihomo 对该主机的 HTTPS 路由目标。
- 回归测试：`PYTHONPATH=engine /usr/bin/python3 -B -m unittest discover -s tests`。

## 9. 开发机专用工作台配置记录

以下为开发机曾按项目配置的工具与服务。公共安装包只包含应用运行所需的资源。Ego Lite 授权允许宿主进程操作浏览器和运行 Node.js，使用该宿主进程的文件、网络和进程权限。

- 本机给工作台项目授权了 TCP 回环端口 `8139`–`8148`。`8140` 是共享工作台，离线测试可使用 `8141`–`8148`。已运行的 Claude Code 进程需要退出后重新打开会话，才能加载新增端口。
- `tools/claude-workbench-browser` 使用临时 Chrome 配置渲染固定的工作台地址。默认输出 DOM，`--screenshot` 在当前目录生成 `workbench-8140.png`。安装到 PATH 后即可从沙盒会话运行。
- `claude-workbench-ego` 通过本机用户的 `app.alma.claude-workbench-ego` LaunchAgent 操作 Ego Lite 的工作台标签页，限定地址 `http://127.0.0.1:8140/`。支持 `open`、`snapshot`、`click @编号`、`fill @编号 "内容"`、`enter @编号`、`screenshot` 和 `close`。截图输出 PNG，例如 `claude-workbench-ego screenshot > workbench-8140.png`。
- `tools/claude-workbench-ego` 同时提供用户命令和 `--serve` 模式。LaunchAgent 以当前登录用户运行服务，沙盒仅连接 `~/.local/share/claude-channel/workbench-ego.sock`。仅允许预设的页面操作。需要从 Orca 重新打开 Claude Code 进程以加载新增的沙盒规则。
- 本机「工作台更新」工作区已在项目权限里开放 Ego Lite。脚本由 Ego Lite 进程执行，使用该浏览器进程的权限。
- `tools/workbench-live-proxy.py` 是本机工作台真实上游测试代理。以当前用户从沙盒外运行脚本，沙盒内的 Node 可通过 `https_proxy=http://127.0.0.1:8443` 和 `--use-env-proxy` 使用它。当前本机通过 `app.alma.workbench-live-proxy` LaunchAgent 常驻。代理只监听回环地址，并仅接受 Crossref 和阿里云百炼的 HTTPS 连接。
- 本机的 `mahimahi` 是 Orca linked worktree。它的 `.git` 指向工作目录之外的 Git 元数据。项目权限可为该工作区提供外置元数据读取权限，支持 `git status`、`git diff`、`git log` 和 `git show`。
- 本机工作台已授予 macOS `login.keychain-db` 和钥匙串保存时生成的同目录临时文件的写权限。macOS 钥匙串权限作用于整个登录数据库，登录授权仍由用户完成。

## 10. v3.2.0 项目权限与诊断

- 「项目权限」按启动目录管理 CLI / IDE 守护沙盒的授权。保存与撤销影响下一次启动的 Claude。全新安装需先启用「IP 防漏守护」加载规则。
- 支持外置 Git 元数据只读访问、Ego Lite 原生命令、登录钥匙串写入与额外 TCP 回环端口。Git 支持 `linked worktree` 根目录。不同项目的授权按解析后的路径区分。额外端口只能用于本机回环连接，已知上游代理、控制器和专属通道端口不可添加。
- `python3 engine/channel.py doctor --json --project /path/to/project` 检查 Mihomo 控制器、桥状态和 Claude、Anthropic、Stripe 的实际路由，并在临时子进程验证项目沙盒。可区分端口被拦和服务未监听。钥匙串探测不写入或读取用户凭据。Ego 检查报告 CLI 和安装包的访问，浏览器操作需要单独验证。
- `permissions list` 列出保存的项目。`permissions get --project /path/to/project` 查看已保存授权。`permissions set` 替换所选项目的全部托管授权，支持 `--git-read`、`--ego`、`--keychain-write` 和 `--ports 8140,8148`。省略全部授权选项可撤销该项目。

## 11. 构建与分发

- 目标为 Apple Silicon、macOS 13 及以上。应用探测 Homebrew、python.org 和已安装的 Apple 开发工具提供的 Python 3。无可用解释器时在界面显示安装提示。
- `build.sh` 按文件清单打包，使用临时目录生成图标和磁盘映像。运行时只携带本项目引擎、守护、检查程序和五个 Seatbelt 配置。
- 默认本机构建使用 Hardened Runtime 和 ad-hoc 签名。`SIGN_IDENTITY` 指定 Developer ID Application 身份，`NOTARIZE_PROFILE` 指定 `notarytool` 钥匙串配置。两者齐备时构建流程签名应用与 DMG，提交 Apple 公证并装订、验证 DMG 票据。
- 对外发布前将审核过的源码与测试提交到 Git，再从该提交构建、挂载并复验最终 DMG，将标签和 SHA-256 对应到该提交与产物。

## 12. v3.3.0 保护范围与运行证据

- 「安全自检」提供规则与目录、客户端连接、组件版本和八项核验。`python3 -B engine/channel.py evidence --json` 读取当前快照。指定 `--project <目录>` 可核对另一个项目；没有默认工作区时仍可读取组件与连接记录。
- CLI / IDE 目录权限针对新启动的规则探针。「规则与目录」默认使用守护 CLI / IDE 所选档位，也可选择启动中心当前档位。CLI 支持 `--profile paranoid|strict|daily|off`。项目诊断查看守护档位，已有会话保留启动时的规则。
- 客户端记录按 Claude Code / IDE、专用 Chrome 和 Claude Desktop 分开显示。桥在核对绑定策略组、节点并收到上游连接成功响应后，通过连接归属和客户端签名识别访问 `claude.ai` 或 `api.anthropic.com` 的 HTTPS 隧道。读取报告时，同一桥进程和配置下最近 5 分钟的有效样本显示为近期观测，其余已保存样本显示为历史。短连接可能在归属核验前结束，没有证据时保留未观测状态。每种客户端只保存一个采样时间及匹配所需字段，不记录目的 URL、请求正文或出口 IP。
- 组件页核对应用包、已安装副本和活动服务。旧服务没有可核对的运行标识时显示未知；更新 App 后仍需关注当前用户守护与后台桥实际使用的版本。

## 13. v3.3.1 规则监控

近五分钟趋势用绿色实线表示放行、橙色虚线表示拦截，按每五秒的计数独立绘制平滑曲线。横轴显示 24 小时时分。域名表按控件所需宽度将筛选、搜索与排序放在一行或两行。

## 14. v3.3.2 节点换绑

- 「切换并绑定」核验失败时尝试恢复 Mihomo 策略组切换前的选择，保留原绑定。检测到策略组已在外部变更时保留其当前选择。
- 当 `claude.ai` 和 `api.anthropic.com` 均通过、只有 `js.stripe.com` 未通过时，可在已确认运行同版本桥的情况下显式选择「仅换绑 Claude」。该操作保留原付款分流规则与逐连接核验策略。走错组的请求仍会被拒绝。首次接入向导继续要求三个域名全部通过。

## 15. v3.40 分流补全、覆写生成、出口记忆与主动探测

- **2026.12 核实版分流、KYC 与遥测对齐**：
  - `CLAUDE_DOMAINS` 由 27 项扩展至 **35 项**：补入 `clau.de`、`claude.app`、`claude.dev`、`claude.site`（Core）及 `yoti.com`、`siftscience.com`、`intercomassets.com`、`intercom-messenger.com`（Verify）。
  - 小火箭模板（`cmd_conf`）与 Mihomo 覆写共享单一事实源（`engine/clash_override.py`）：遥测 `REJECT` 补齐 `datadoghq.com` / `usefathom.com`，住宅专线锁组补全官方生态、Stripe 全量域与 KYC/反欺诈/客服域，并在内网/CN 规则前追加 3 条 Anthropic 官方 `IP-CIDR`（`160.79.104.0/21`、`153.61.208.0/20`、`153.61.224.0/22`，带 `no-resolve`）。严格排除 `34.8.0.0/16` 与 `fcmtoken.googleapis.com`。
- **Mihomo / Clash 防分裂覆写生成器（`engine/clash_override.py`）**：
  - 提供 CLI `override [--format yaml|js|json] [--group <组名>]`，严格校验组名（拒绝控制字符、逗号、引号、YAML/JS 注入字符及 `DIRECT`/`REJECT` 等保留名），包含遥测 `REJECT`、核心/支付/验证域名 `UDP/443 (QUIC) REJECT`、全量核实版锁组规则与 3 条官方 IP 段。
  - 在「接入向导」「节点换绑」和「规则监控」页提供一键复制 YAML / JS 覆写入口，保持只读生成、绝不修改用户订阅文件。
- **出口 48h 历史与清理后撞旧 IP 告警（`engine/exit_history.py`）**：
  - 以 `0600` 权限持久化 `~/.local/share/claude-channel/exit_history.json`（48 小时滑动窗口，仅记录出口 IP、时间戳、地区 `loc`，不存账号凭据），计算 48h 唯一 IP 数与漂移次数。
  - 数据清理前（及 CLI `reset-snapshot create`）自动将历史与当前出口 IP 快照至 `pre_reset_exits.json`（`0600`）；`status`、`verify`、`checks` 均检测 `post_reset_ip_collision`，命中后在顶部/启动中心/节点换绑/数据清理醒目告警，支持更换节点后确认清除快照（`reset-snapshot clear`）。
- **主动负向探测与脱敏 Markdown 诊断报告（`engine/negative_probe.py`、`engine/diag_report.py`）**：
  - 纯标准库 `socket` 并发执行直连 UDP/53 RFC 1035 DNS 查询（`1.1.1.1:53`）、20 字节 RFC 5389 STUN Binding Request 与公网 IPv6 可达性探测（单探针超时 ≤ 1.8s），准确区分「已阻断 / 存在暴露 / 未检测」（CLI：`probe --json`）。
  - CLI `report [--markdown|--json]` 聚合七项核验、主动负向探测、出口 48h 历史与碰撞状态、规则基线对比、客户端连接归属、35 域名路由审计、组件指纹与脱敏日志摘要（自动遮盖公网 IP 中段、路径用户名与密钥），并在「安全自检」页支持一键复制。
- **废纸篓清理与轻量 Release 检查（`DataWipeView.swift`、`engine/update_check.py`）**：
  - 数据清理默认使用 `FileManager.default.trashItem` 移至 macOS 系统废纸篓（清空前可恢复），同时保留明确二次确认的永久删除选项；清理前自动写入 `pre_reset_exits.json`。
  - CLI `check-update [--force] [--json]` 与「使用指南」更新卡只读查询 `https://api.github.com/repos/Left2y/claude-channel/releases/latest`（本地 `0600` 缓存 6 小时），仅展示最新版本说明与 Release 链接，绝不自动静默安装。

## 16. v3.50 候选版的本地访问和路由

- `profile daily|strict|paranoid` 保存 `sandbox_profile`，缺省为 `strict`。守护刷新 `claude_code_ide.sb`，在项目授权后导入 `guard-network.sb`。系统启动代理使用固定服务名，独立测试目录的状态查询不报告正式实例。
- 从 Mihomo 的 `/configs` 读取 HTTP、SOCKS、混合、重定向和透明代理监听端口，合并已知代理端口及控制器端口。仅在取得监听信息后，日常两档才放开其余本地 TCP。专属桥端口继续可用。既有进程需要重启才会采用新的 Seatbelt 规则。
- `bridge-policy allow|restricted` 写入布尔值 `bridge_allow_third_party`，缺省为真。HTTP、CONNECT 和 SOCKS5 共用 `bridge_policy.py`。域名先转为小写 ASCII，IPv4 映射地址还原成 IPv4。拒绝本地名称、私网地址、异常数字表示和遥测表中的域名。受保护目标沿用规则预检与真实连接核验。其他公网目标仅在允许第三方且通道健康时交给 Mihomo。上游 DNS 的最终解析地址不在拨号前可见。
- `browser-launch.json` 保存经进程路径和专属配置目录核对的 Chrome 启动记录，以 PID 和进程启动时间识别同一实例。`status --json` 返回 `browser_restart_required`、`sandbox_profile` 和 `bridge_allow_third_party`。未运行的浏览器或被复用的 PID 不触发提示。
- `paranoid` 和桌面规则允许截图目录读取及 npx、uv、Bun、pnpm 的指定缓存读写。自定义截图路径先解析符号链接，再检查目录归属。原生 `claude-pasteboard` 读取 PNG 或转换 TIFF（限制最大 32 MiB、单边 ≤ 16384 且总像素 ≤ 32M，并预分配 hex 缓冲）。写入只允许在临时目录独占创建 PNG 文件，拒绝覆盖文件或通过符号链接写入。未匹配的脚本沿用系统 AppleScript 权限。

## 17. v3.51–v3.54 安全审计收口与 XNU 内核加固

- **XNU 内核沙盒扩展**：全部 5 套 Seatbelt 规则统一阻断 `sysctl` 读取 `net.inet.tcp.pcblist*` / `net.inet.udp.pcblist*`、`SYS_gethostuuid (142)` 及 `IOHIDSystem` 的 `HIDIdleTime` 属性（并纳入 `selftest.py` 与 `_CLEAN_IDE_SB_PROBE` 自检断言）；`claude_paranoid.sb` 与 `claude_desktop.sb` 将 `.claude.json` 临时文件正则严格锚定至 `$HOME` 根目录（`^(regex-quote HOME_DIR)/[.]claude[.]json([-.~][-A-Za-z0-9_.~]*)$`），严禁子目录与 `~/Library/LaunchAgents` 越权写入。
- **动态时区与合规节点自动跟随**：`verify()` 通过代理链校验的 `ipinfo.io/json`（严格核对返回 IP 一致性，dry-run / `persist=False` 零落盘）解析 `ip_tz`，优先级 `ip_tz > colo_tz > saved_tz`；桥与守护解耦静态配置快照（排除 `tz_valid` 与旧非固定 `bound_ip`）与动态 `effective_tz`，节点漂移时守护与桥均在候选探测前提前锁流并关闭既有隧道再执行 `try_follow_group_switch`（避让 `transition.json` 并在 `.settings.lock` 内复核全量路由配置与实时节点，用最新 `saved` 重算 `effective_tz`）；`verify_loop` 发布 `ok=True` 前复核 `load_cfg()` 与 `group_now()`；`cmd_switch` 要求节点一致且失败保留同节点时区线索。
- **过渡窗口、协议反走私与跨进程同步**：`cmd_port`（失败在过渡窗口内完整回滚配置、恢复旧端口桥监听并同步守护）与 `cmd_bind --switch` 写入 `transition.json`（`op in ("port", "bind")`、25s 默认 TTL、唯一 `seq`、macOS 进程启动时间校验），守护 `enforce_policy` 在入口与异常处双采样窗口防 TOCTOU 误杀会话；`handle_http` 严格校验 RFC 9110 请求行与头部（拒绝孤立 CR/LF/NUL/CTL、`obs-fold`、`Connection` 夹带 `content-length`/`transfer-encoding`/`host`、重复或超 64 MiB `Content-Length`），客户端提前 EOF 即中止转发并设 60s 上游读超时；`handle_conn` 全周期持有 `writer` 于 `STATE["tunnels"]` 并用单一 15s `deadline` 约束完整握手与 `1 <= port <= 65535`；`_sync_guard_after_config_change` 通过跨进程 `.guard-sync.lock` 合并最新磁盘配置，桥异步同步采用单消费者 `latest-wins` 模式。
- **客户端巡检、配置恢复、签名密封与面板并发安全**：`engine/channel.py` 与 `daemon/claude_ip_guard.py` 入口顶部即设 `sys.dont_write_bytecode = True` 保护 `.app` 严格代码签名；`policy_evidence` 只读浅拷贝注入实时 `active_listeners`（离线回退 `channel_config.json` `reserved_ports`），`doctor` / `diag_report` / `mihomo._load_secret` 只读零落盘；`desktop_client` 校验 16 字节 Electron ASAR `h_str_pickle_sz` 对齐并捕获 `RecursionError`，`_scan_probe_symbols` 改为 1 MiB + 64B 重叠滑窗流式扫描；JSONC 支持 UTF-8 BOM、纯注释文件与重复顶层键清理，`originals/settings.json` 键规范化为 `realpath` 且先写 `journal` 后写目标，`_restore_ide_wrappers` / `cmd_repair` / `guard off` / `guard on` 全面隔离异常与回滚清理；SwiftUI `ChannelStore` 使用 `NSLock` 保护的 `LockedBuffer` + `DispatchSourceRead` 消除 TSan Data Race，`callSetup` 异步写 `stdin`，扩展 `settingMutationIds`/`mutationSeq` 并统一 `result.errorText`。
