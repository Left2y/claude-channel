<p align="center">
  <img src="./docs/app-icon.png" width="108" height="108" alt="Claude 专属通道 App Icon" />
</p>

<h1 align="center">Claude 专属通道（Mihomo 版）</h1>

<p align="center">
  <strong>基于本机 Mihomo 控制器与 macOS XNU Seatbelt 的单节点绑定、逐连接代理链核验与防漏沙盒面板</strong>
</p>

<p align="center">
  <a href="https://github.com/Left2y/claude-channel/releases/latest">
    <img src="https://img.shields.io/badge/Release-v3.33%20(Build%20335)-059669?style=flat-square" alt="Latest Release v3.33" />
  </a>
  <img src="https://img.shields.io/badge/macOS-13.0%2B%20(Ventura%2B)-111827?style=flat-square&logo=apple" alt="macOS 13.0+" />
  <img src="https://img.shields.io/badge/Arch-Apple%20Silicon%20(arm64)-0F766E?style=flat-square" alt="Apple Silicon arm64" />
  <img src="https://img.shields.io/badge/Core-Clash%20Party%20%7C%20Verge%20Rev%20%7C%20Mihomo-2563EB?style=flat-square" alt="Mihomo Core" />
  <img src="https://img.shields.io/badge/Sandbox-macOS%20XNU%20Seatbelt-7C3AED?style=flat-square" alt="XNU Seatbelt" />
  <img src="https://img.shields.io/badge/Tests-92%20Passed-16A34A?style=flat-square" alt="92 Unit Tests" />
</p>

**Claude 专属通道**是一款面向 macOS（Apple Silicon）的原生 SwiftUI + Python 守护工具。它直接对接你本机正在运行的 **Clash Party、Clash Verge Rev 或独立 Mihomo 核心**，在本机建立专属回环代理桥（默认 `127.0.0.1:10808`），把 Claude Code、IDE 插件、Claude Desktop 与独立 Chrome 网页会话严格锁定到你指定的**唯一住宅节点**上——一旦代理客户端切错节点、分流规则串组、核心掉线或出口地区异常，通道立即关闭现有隧道并拒绝新连接（**Fail-Closed**），绝不带着机房或跨国 IP 裸奔出境。

---

## 为什么需要专属通道：与常规代理分流的区别

| 防护维度 | 常规 Clash / TUN 规则分流 | Claude 专属通道（Mihomo 桥 + XNU 沙盒） |
| :--- | :--- | :--- |
| **节点误切防漏** | 在客户端切了策略组或测速回退后，请求直接从新 IP 出境 | **强绑定单一节点**：策略组 `now` 与绑定节点不符时，桥立即掐断在跑隧道并拒连（403 / SOCKS5 `0x05`） |
| **逐连接代理链核验** | 依赖静态规则顺序，遇到前置 `IP-CIDR` 或 `stripe.com → ChatGPT` 易静默串组 | 转发上层 TLS 数据前，通过 Mihomo `/connections` **逐连接核对真实代理链**（`策略组 → 绑定节点`），走错组当场拦截并断开上游连接 |
| **真实出口复验** | 不感知落地节点是否套了 Cloudflare WARP 或飘到非目标国 | 周期性及启动前实测 `claude.ai/cdn-cgi/trace`，校验 `loc=US`、非 `warp=on` 及出口 IP 一致性 |
| **绕过代理与硬件指纹** | 进程可直连公网、直连 `7890` 混合端口，或读取硬件 UUID / 主目录敏感文件 | **XNU Seatbelt 内核级沙盒**：封禁公网直连与上游代理端口直连，仅放行 `10808` 专属通道，阻断 `kern.uuid` / `ioreg` 与敏感凭据目录 |
| **按项目细粒度授权** | 全局一刀切，要么无沙盒裸跑，要么连 Git Worktree 和本地调试端口都无法访问 | 支持**按项目目录**单独管理 Linked Worktree 元数据、本地 TCP 回环调试端口、登录钥匙串与 `doctor` 沙盒穿透诊断 |
| **环境与时区对齐** | 系统切到非美区时区或浏览器暴露 WebRTC 本地候选地址 | 通道内自动注入校核过的美区 IANA 时区与 `en_US.UTF-8`；网页安全版独立 Chrome Profile 默认禁用非代理 WebRTC UDP 与 DNS 抢跑 |

---

## 工作原理与全链路架构

```mermaid
flowchart LR
    subgraph Clients["受保护客户端"]
        CLI["Claude Code / IDE 扩展"]
        Desk["Claude Desktop.app"]
        Web["独立 Chrome 网页安全版"]
    end

    subgraph Sandbox["macOS XNU Seatbelt 内核隔离"]
        SB["claude_paranoid / strict / daily / desktop.sb<br/>禁公网直连 · 禁 7890 上游直连 · 禁硬件 UUID"]
    end

    subgraph Bridge["本机专属通道 (127.0.0.1:10808)"]
        Proxy["Fail-Closed 代理桥<br/>HTTP CONNECT + SOCKS5"]
        Guard["IP 防漏守护 (LaunchAgent)<br/>状态巡检 · CLI/IDE 包装接管 · 异常断流"]
    end

    subgraph Mihomo["本机 Mihomo 核心 (Clash Party / Verge Rev)"]
        Ctrl["控制器 API (Unix Socket / HTTP)<br/>/configs · /proxies · /rules · /connections"]
        Mixed["Mixed Port (如 127.0.0.1:7890)"]
        Node["唯一绑定住宅节点 (US Residential)"]
    end

    CLI --> SB
    Desk --> SB
    SB -->|"仅放行回环 10808"| Proxy
    Web -->|"SOCKS5 + 禁非代理 WebRTC"| Proxy
    Guard -.->|"lock.flag / 实时状态同步"| Proxy
    Proxy -->|"1. 预检模式、当前节点与静态规则"| Ctrl
    Proxy -->|"2. 建立上游连接"| Mixed
    Proxy -->|"3. 转发前逐连接核对 chains"| Ctrl
    Mixed --> Node
```

1. **接入与绑定核验**：首次通过向导连接本机 Mihomo 控制器后，通道同时对 `claude.ai`、`api.anthropic.com`、`js.stripe.com` 发起真实 TLS 路由核验，确认三者全部经由「绑定策略组 → 绑定节点」出境且 `claude.ai/cdn-cgi/trace` 为美国住宅出口后才允许保存。
2. **逐连接前置与事中双重拦截**：请求进入 `127.0.0.1:10808` 后，桥先校验 Mihomo 处于 `rule` 模式、绑定节点未被切换且静态规则未偏离；向 Mihomo 混合端口发起拨号后，在转发任何应用层字节前轮询 `/connections`（最长等待 8 秒兼容慢拨号住宅节点），确认该源端口对应的连接实际命中绑定链路；若不匹配，立即调用 `DELETE /connections/<id>` 掐断并返回失败。
3. **内核沙盒防旁路**：开启守护或沙盒档位后，受控进程由 `/usr/bin/sandbox-exec` 约束，内核直接拒绝连接 `7890` 等上游代理端口及外部网卡，同时保护 `~/.config/alma/claude-channel/.controller_secret`（`0600`）不被沙盒内进程读取或篡改。

---

## 八大功能分栏一览

| 分栏 | 核心能力说明 |
| :--- | :--- |
| **启动中心** | 一键启停本机专属通道与 IP 防漏守护；提供 **Claude 网页安全版**（独立 Chrome 配置）、**Claude 桌面安全版**（`claude_desktop.sb` 沙盒启动）与 **Claude Code 终端**（支持 `关闭 / 零打扰 / 通道锁定 / 全量隔离` 四档沙盒） |
| **节点换绑** | 读取策略组节点延迟与存活状态，支持**一键切换并改绑**；换绑核验失败自动回滚至原节点；若仅 `js.stripe.com` 分流未修正，支持在新版运行桥下显式「仅换绑 Claude」（付款链路仍由逐连接核验严格拦截）并支持一键对齐美东/美中/美山/美西时区 |
| **规则监控** | 基于 Mihomo `/connections` 每 5 秒去重采集，审计 27 个 Claude / CDN / 人机验证 / 遥测域名的 HTTPS 路由合规度；内置 `Swift Charts` 近 5 分钟放行/拦截双曲线图、规则与分类命中分布及域名热度表 |
| **安全自检** | 提供**目录读写权限基线对比**、**客户端连接归属证据**（通过代码签名与进程套接字核验 Claude Code / 专属 Chrome / Desktop 近期真实经桥连接）、**运行组件指纹核对**及传统 **七项全链路穿透核验** |
| **项目权限** | 按项目目录精细配置沙盒白名单：Linked Worktree 外置 `.git` 元数据绑定、固定本机 TCP 回环开发端口（自动拦截保留代理端口）、登录钥匙串兼容授权、Ego 浏览器高风险授权提示，并内置一键 `doctor` 沙盒实时诊断 |
| **数据清理** | 实时统计磁盘占用，支持二次确认后彻底抹除网页安全版隔离目录、Claude Desktop 应用数据与设备指纹缓存、ShipIt 更新与遥测残留 |
| **手机小火箭** | 按本机真实策略组习惯生成防漏 Shadowrocket `.conf`（含遥测 `REJECT`、阻断 `UDP 443` QUIC 与住宅节点正则过滤）；支持开启局域网临时随机路径 HTTP 服务，iPhone 扫码即导，离开分栏立即销毁监听 |
| **使用指南** | 汇总换节点与防风控操作规范，并提供 `bridge.log` 与 `guard.log` 双源实时日志控制台 |

---

## 环境要求与安装上手

### 1. 系统与运行环境
- **硬件与系统**：Apple Silicon Mac（`arm64`），**macOS 13.0 Ventura** 或更新版本。
- **Python 运行时**：**Python 3.9+**（应用自动探测 Homebrew `/opt/homebrew/bin/python3`、python.org 官方安装包或已安装的 Xcode Command Line Tools，不会触发 `xcrun` 弹窗）。
- **本机代理客户端**：正在运行 Mihomo 内核并处于**规则模式（Rule）**、开启了本机**混合代理端口（Mixed Port）**的客户端：
  - **Clash Party**（推荐，支持普通模式与 root 特权服务模式的 Unix Socket 自动发现与对端进程签名/UID 核验）
  - **Clash Verge Rev**（在设置中开启「外部控制」HTTP 端口与密钥）
  - **独立 Mihomo**（支持回环 HTTP 控制器或 `external-controller-unix` 套接字）

### 2. 下载安装
前往 [GitHub Releases](https://github.com/Left2y/claude-channel/releases/latest) 下载最新的 `ClaudeChannel-v3.33-build335-mihomo.dmg`（或 `.app.zip`），打开后将 **Claude 专属通道.app** 拖入 `/Applications`。

> [!NOTE]
> Release 安装包默认采用本机 Hardened Runtime + Ad-hoc 签名构建（未使用 Apple Developer ID 公证）。首次打开若遇到 macOS Gatekeeper 提示「无法打开 / 已损坏」，请在终端执行一次隔离属性清理后再打开：
> ```bash
> xattr -cr "/Applications/Claude 专属通道.app"
> ```

### 3. Mihomo / Clash 分流规则前置建议
首次接入向导会实测核验 **`claude.ai`**、**`api.anthropic.com`** 与 **`js.stripe.com`** 三个域名是否全部命中你选定的同一策略组（例如 `Claude`），而安全自检会检查常见遥测域名是否已被 `REJECT`。若你的订阅规则把 `stripe.com` 分到了 `ChatGPT` 或其他组，建议在客户端订阅覆写的 `prepend`（前置规则）中加入：

```yaml
prepend-rules:
  # 1. 阻断遥测与指纹上报
  - DOMAIN-SUFFIX,sentry.io,REJECT
  - DOMAIN-SUFFIX,ingest.sentry.io,REJECT
  - DOMAIN-SUFFIX,statsig.com,REJECT
  - DOMAIN-SUFFIX,statsigapi.net,REJECT
  - DOMAIN-SUFFIX,segment.io,REJECT
  - DOMAIN-SUFFIX,segment.com,REJECT
  - DOMAIN-SUFFIX,datadoghq.com,REJECT
  - DOMAIN,browser-intake-us5-datadoghq.com,REJECT

  # 2. Claude 核心与 Stripe 收银台统一锁定到同一策略组（将 Claude 替换为你的策略组名）
  - DOMAIN,js.stripe.com,Claude
  - DOMAIN-SUFFIX,claude.ai,Claude
  - DOMAIN-SUFFIX,claude.com,Claude
  - DOMAIN-SUFFIX,anthropic.com,Claude
  - DOMAIN-SUFFIX,claudeusercontent.com,Claude
  - DOMAIN-SUFFIX,claudemcpclient.com,Claude
  - DOMAIN-SUFFIX,claudemcpcontent.com,Claude
```

### 4. 三步完成通道接入
1. 打开代理客户端，在你的住宅策略组（如 `Claude`）中手动选中要绑定的美国住宅节点。
2. 打开 **Claude 专属通道** → 点击左下角或启动中心的 **「接入本机 Mihomo」**。
3. 选择连接方式（Clash Party 自动连接 / HTTP 控制器 / Unix Socket）→ 选中同一个策略组与节点 → 点击 **「核验节点和分流」** → 三域名全部绿灯通过后点击 **「保存并启动通道」**。

---

## 命令行引擎参考（`engine/channel.py`）

除桌面 GUI 外，核心引擎支持完整的无界面 CLI 与 JSON 输出，便于脚本诊断与自动化联调：

```bash
# 查看当前通道监听、绑定节点、脱敏出口 IP 与守护状态
python3 -B engine/channel.py status
python3 -B engine/channel.py status --json

# 实测核验绑定节点与三域名（claude.ai / api.anthropic.com / js.stripe.com）真实代理链
python3 -B engine/channel.py verify --json

# 查看当前策略组节点列表 / 切换并原子改绑唯一放行节点（失败自动回退）
python3 -B engine/channel.py nodes --json
python3 -B engine/channel.py bind --switch "🇺🇸 美国家宽节点名"

# 审计 27 个域名的 HTTPS 路由合规度，或启停后台 /connections 流量计数
python3 -B engine/channel.py routes
python3 -B engine/channel.py routes --start
python3 -B engine/channel.py routes --stop

# 运行七项全链路安全穿透核验 / 查看客户端连接证据与目录沙盒策略对比
python3 -B engine/channel.py checks
python3 -B engine/channel.py evidence --profile paranoid --project /path/to/repo

# 按项目目录管理沙盒额外授权（Git Worktree / 本机端口 / 钥匙串）并执行项目沙盒诊断
python3 -B engine/channel.py permissions list
python3 -B engine/channel.py permissions set --project /path/to/repo --git-read --ports 8140,8148
python3 -B engine/channel.py doctor --project /path/to/repo

# 在核验通过的专属通道 + XNU 沙盒中直接运行命令
python3 -B engine/channel.py run -- claude
python3 -B engine/channel.py sandbox --profile paranoid -- claude

# 启停 LaunchAgent 开机常驻通道 / IP 防漏守护 / 应急还原被接管的 claude 软链与配置
python3 -B engine/channel.py autostart on
python3 -B engine/channel.py guard on
python3 -B engine/channel.py guard off
python3 -B engine/channel.py repair
```

---

## 工程目录结构

```text
.
├── App/                        # 原生 SwiftUI 桌面端源码（macOS 13+ / Swift Charts）
│   ├── ClaudeChannelApp.swift  # 应用入口与窗口生命周期
│   ├── ChannelStore.swift      # 全局状态存储、Python 探测、异步动作调度与小火箭局域网分享服务
│   ├── ContentView.swift       # 侧栏导航、通道锁定概览卡与全局 Toast
│   ├── Models.swift            # 前后端 JSON 契约模型
│   ├── Theme.swift             # 视觉语义色板与通用卡片/按钮组件
│   └── Views/                  # 八大分栏视图与三步接入向导
├── engine/                     # Python 3 核心代理桥、Mihomo 控制器与沙盒诊断引擎（零第三方 pip 依赖）
│   ├── channel.py              # HTTP/SOCKS5 Fail-Closed 代理桥、出口核验、路由审计与 CLI 入口
│   ├── mihomo.py               # Unix/HTTP 控制器通信、特权对端身份校验与 0600 密钥存储
│   ├── project_permissions.py  # 按项目生成与原子校验 Seatbelt 附加授权规则
│   ├── doctor.py               # 项目级沙盒与三域名代理链综合诊断
│   ├── policy_evidence.py      # 生效沙盒规则与随包基线的目录读写探测对比
│   ├── client_evidence.py      # 基于 codesign 与进程套接字的经桥客户端连接归属识别
│   ├── runtime_evidence.py     # 运行中桥接器与守护进程的代码指纹核对
│   └── profiles/               # CLI / IDE 三档 Seatbelt 沙盒规则（daily / strict / paranoid）与自检探针
├── daemon/                     # 常驻守护进程与包装脚本
│   ├── claude_ip_guard.py      # LaunchAgent 状态巡检、CLI/IDE 接管与异常断流守护
│   ├── claude_cli_sandbox.sh   # Fail-Closed CLI/IDE 启动包装器（含内核 sandbox_check 校验）
│   └── profiles/               # Claude Desktop 与 ShipIt Updater 专用 Seatbelt 规则
├── tools/                      # 应用图标 CoreGraphics 生成器（makeicon.swift）及本地工作台辅助脚本
├── tests/                      # 92 项边界、路由审计、权限隔离与守护回归测试（unittest）
├── build.sh                    # 一键编译、图标打包、签名（支持公证）与 DMG 镜像构建脚本
├── SPEC.md                     # 架构演进与技术实现规格说明
└── HANDOFF.md                  # 历次版本验收记录与发布校核清单
```

---

## 本地构建、签名与回归测试

本项目**零第三方 Swift Package 与零第三方 Python 包依赖**，仅使用 macOS 原生 SDK 与 Python 3 标准库即可完成全量测试与打包：

```bash
# 1. 运行全部 92 项回归测试
PYTHONPATH=engine /usr/bin/python3 -B -m unittest discover -s tests

# 2. 本机 Ad-hoc 构建 .app 与 .dmg（产物输出至 build/ 与 outputs/）
bash build.sh

# 3. 校验应用签名与 DMG 磁盘映像完整性
codesign --verify --deep --strict "build/Claude 专属通道.app"
hdiutil verify "outputs/Claude专属通道-v3.33-mihomo.dmg"
shasum -a 256 "outputs/Claude专属通道-v3.33-mihomo.dmg"
```

如需使用 Apple Developer ID 正式签名并提交 Apple 公证装订票据，可在执行 `build.sh` 时传入环境变量：

```bash
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
NOTARIZE_PROFILE="your-notarytool-keychain-profile" \
bash build.sh
```

---

## 保护范围与安全边界说明

- **流量保护边界**：Fail-Closed 代理链核验作用于**经过本机专属通道端口（如 `127.0.0.1:10808`）**的连接。未开启「IP 防漏守护」且未通过启动中心 / `channel.py run` / `channel.py sandbox` 启动的外部普通进程不会自动走此端口。
- **配置只读不篡改**：本工具对 Clash Party / Clash Verge Rev / Mihomo 配置文件保持**纯只读审计**（仅在用户主动点击「切换并绑定」时调用控制器 API 切换所选策略组节点），绝不偷偷改写你的订阅 YAML。
- **Ego 浏览器授权风险提示**：在「项目权限」中为特定目录开启 Ego 浏览器访问属于高风险显式豁免——宿主浏览器与外部 Node.js 进程运行在 Seatbelt 沙盒之外，不受 `10808` 强制约束，请仅在受信任的工作区按需开启。
- **凭据与运行目录权限**：HTTP 控制器密钥按端点独立保存在 `~/.config/alma/claude-channel/.controller_secret`（目录 `0700`、文件 `0600`，拒绝符号链接重定向），且在所有随包 Seatbelt 沙盒规则中均由末位 `deny` 规则强制隔离。
