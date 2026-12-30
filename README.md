<div align="center">

<img src="./docs/app-icon.png" width="108" height="108" alt="Claude 专属通道" />

<h1>Claude 专属通道</h1>

**把 Claude Code、Claude Desktop 与网页会话锁定在唯一住宅节点上的 macOS 原生安全网关**

出口实测 · 逐连接代理链核验 · 异常秒级断流（Fail-Closed） · XNU Seatbelt 内核沙盒 · SwiftUI 原生面板

[![Latest Release](https://img.shields.io/badge/Release-v3.54%20(Build%20354)-059669?style=flat-square)](https://github.com/Left2y/claude-channel/releases/latest)
![macOS](https://img.shields.io/badge/macOS-13.0%2B%20Apple%20Silicon-111827?style=flat-square&logo=apple)
![Python](https://img.shields.io/badge/Python-3.9%2B%20零第三方依赖-3776AB?style=flat-square&logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-181%20Passed-16A34A?style=flat-square)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](./LICENSE)

**[下载安装包](#下载与安装) · [核心功能](#你可以用它做什么) · [三步开始](#三步开始) · [架构与沙盒](#工作原理与沙盒档位) · [终端与自动化](#在终端与脚本中使用) · [使用边界](#使用前了解这些边界) · [常见问题](#常见问题) · [English](#english)**

</div>

---

## 设计理念：为什么普通分流规则不够用

只靠代理客户端里的分流规则跑 Claude，日常使用中很容易踩进几个看不见的盲区：

- **节点漂移静默出境**：手动切了一次节点，或者测速自动回退把策略组切到了别的线路，Claude 请求直接从新 IP 出境，客户端不会发出任何阻拦。
- **前置规则抢路由**：订阅自带的通用 `DOMAIN` 或 `IP-CIDR` 规则把 `stripe.com`、OAuth 授权或 KYC 验证分到了其他策略组，导致同一会话出口分裂。
- **落地出口失真无感知**：节点套了 Cloudflare WARP、实际落到机房 ASN 或飘到了非目标地区，代理面板依然只显示延迟正常。
- **宿主机环境信号与敏感目录裸奔**：宿主机真实时区、系统语言、WebRTC 非代理 UDP、`SYS_gethostuuid` 硬件 UUID、`HIDIdleTime` 输入空闲探针、`pcblist` 本机监听端口表直接暴露；终端里的 CLI 进程也能直接读取 `~/.ssh`、云凭据与浏览器目录。

**Claude 专属通道**走的是**轻量化 macOS 原生路线**：不装虚拟机、不跑 Docker 或 Linux 客机，直接对接本机已有的 **Clash Party / Clash Verge Rev / Mihomo** 核心与 **macOS XNU 内核级 Seatbelt（`sandbox-exec`）**。零虚拟化开销，本地文件与原生开发工具链没有跨系统隔阂，把出口约束从「尽量遵守的分流规则」变成「逐连接验链 + 异常秒级断流（Fail-Closed）」的硬隔离：

- **随机高位回环网关**：默认在 `127.0.0.1` 的 `30000–59999` 区间分配空闲高位端口，只放行核验通过的流量；节点失配、规则跑偏或核心掉线时立即关闭在跑隧道并拒绝新连接。
- **转发前核对真实代理链**：受保护连接建立后、应用层 TLS 数据发出前，向 Mihomo `/connections` 核对实际命中的 `chains`，走错策略组或节点直接调 `DELETE` 掐断。
- **XNU 内核层封死绕路与探针**：五套 Seatbelt 规则阻断公网直连、上游混合端口（默认 `7890`）直连、硬件 UUID、输入空闲时间、内核端口表枚举和宿主机 `/etc/localtime` 读取。
- **进程级时区与语言自动对齐**：按出口 GeoIP 与 Cloudflare `colo` 自动解析并注入进程级 `TZ`、`LANG` 与 `CFLocale (en_US)`，不改动 macOS 全局系统设置。
- **零第三方依赖，订阅只读**：纯原生 SwiftUI 与 Python 3 标准库实现，不修改你的 Mihomo 订阅文件；关闭守护即可按备份无损还原 CLI 与 IDE 配置。

**运行主界面（v3.54 启动中心）：**

<p align="center">
  <img src="./docs/launch-center.png" width="840" alt="Claude 专属通道 v3.54 启动中心实机界面" />
</p>

---

## 你可以用它做什么

- **单一住宅出口强绑定，异常秒级熔断（Fail-Closed）。** 启动前与运行期间每 30 秒实测 `claude.ai/cdn-cgi/trace`，校验目标国家（默认 `US`）与非 Cloudflare WARP 出口。受保护目标在转发 TLS 握手前逐连接核对 Mihomo `/connections` 的真实 `chains`，走错策略组或节点直接 `DELETE` 掐断。开启「合规家宽自动跟随」（默认开启）后，同策略组切至其他通过全量核验且未撞旧 IP 的美国家宽节点时可自动平滑换绑并同步时区；误切机房、非美或 `DIRECT` / `REJECT` 节点仍立即锁死。
- **一个面板接管四大入口：终端 Claude Code、IDE 扩展、Claude Desktop 与网页版。** 启动中心一键拉起终端、套用专属规则的 `Claude.app` 桌面安全版，以及独立配置目录的 Chrome 网页安全版（禁用非代理 WebRTC UDP）。开启「IP 防漏守护」后，日常终端与 VS Code、Cursor 等 IDE 扩展里的 `claude` 自动纳入通道与沙盒保护；关闭守护或运行 `repair` 可无损还原含注释与尾逗号的 JSONC `settings.json`。
- **macOS XNU 内核级 Seatbelt 沙盒，挡住指纹探针与敏感目录越权。** 提供 `零打扰（daily）`、`通道锁定（strict，默认）`、`全量隔离（paranoid）` 三档 CLI/IDE 沙盒，以及 Desktop 与更新器专用规则。内核层封堵绕过通道直连公网与直连上游 `7890` 端口；拦截 `SYS_gethostuuid` 硬件 UUID、`IOHIDSystem` 的 `HIDIdleTime` 与 `sysctl` 的 `pcblist` 端口表枚举；保护 `~/.ssh`、云凭据、浏览器目录与非登录钥匙串。内置原生 `claude-pasteboard` 剪贴板工具，保留截图直接粘贴给 Claude Code 的工作流，并支持按项目目录细粒度放行本地调试端口与 Git linked worktree。
- **时区、区域语言、随机高位端口与非必要遥测全自动对齐。** 按出口 GeoIP 缓存与 Cloudflare `colo` 自动解析并注入进程级 `TZ`，沙盒内同步隔离宿主机 `/etc/localtime`；为 `Claude.app` 注入进程级 `CFLocale (en_US)` 而不改动 Mac 全局语言。新配置默认在 `30000–59999` 分配随机空闲高位回环端口（旧配置升级保留 `10808` 兼容），支持面板或命令行一键换端口平滑迁移。全入口自动注入 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`。
- **35 个关键域名实时路由审计，一键导出 Mihomo 防分裂覆写与手机小火箭配置。** 规则监控每 5 秒采样连接并绘制近 5 分钟放行/拦截双曲线流量图，覆盖 Claude 核心生态、OAuth、Stripe 支付、KYC/反欺诈（Yoti、Sift、Intercom）与遥测（Sentry、Statsig、Segment、Datadog、Fathom）共 35 个域名的 HTTPS 路由。支持一键复制 YAML / JS 防分裂前置覆写；也可生成同源防漏 Shadowrocket `.conf`（含遥测 `REJECT`、QUIC `UDP/443 REJECT` 与 3 条 Anthropic 官方 IP 段），并提供局域网临时 HTTP 二维码供 iPhone 扫码导入，离开页面即销毁监听。
- **9 项安全核验、主动负向探测与可溯源客户端连接证据。** 内置 9 项实时核验（桌面端/IDE/更新器三套 Seatbelt 编译与探针穿透、住宅出口、Stripe 链路、遥测阻断、CLI/IDE 接管、本地访问策略，以及 `Claude.app` 版本与 ASAR 内 `umber-finch.bin` / 原生探针符号只读巡检）；并发实测直连 `UDP/53` DNS、RFC 5389 STUN 与公网 IPv6 是否已阻断（单探针超时 ≤ 1.8 秒）；对比当前生效规则与目录读写基线；按 `codesign` 签名与本地套接字列出近期经桥客户端证据，支持一键复制脱敏 Markdown 诊断报告。
- **48 小时出口追踪与防撞旧 IP 的可恢复数据清理。** 本地以 `0600` 权限记录近 48 小时唯一出口 IP 数与漂移次数。清理网页隔离目录、Desktop 缓存与 ShipIt 更新残留时默认移入系统废纸篓，清空前可随时恢复；每次清理前自动快照出口 IP，清理后若仍撞回旧出口 IP 立即置顶告警。
- **第三方 MCP 与开发依赖按需分流。** 受保护服务始终强制逐连接验链；GitHub、npm、PyPI 与远程 MCP 等第三方公网请求默认按现有 Mihomo 规则分流，也可在启动中心一键收窄为仅允许访问受保护服务。两种模式均要求通道健康，并拦截所有回环与私网地址字面量。

---

## 下载与安装

### 环境要求

- **硬件与系统**：Apple Silicon Mac（`arm64`），**macOS 13.0 Ventura** 或更新版本。
- **Python 运行时**：**Python 3.9+**（仅使用标准库；应用会自动探测 Homebrew、python.org 或已安装 Command Line Tools 中的 `python3`，不会触发系统安装弹窗）。
- **代理核心**：本机正在运行的 **Mihomo 内核**，处于 **Rule（规则）模式**，并开启回环混合端口（Mixed Port，默认 `7890`）：
  - **Clash Party**（推荐）：通过 Unix Socket 自动发现，支持特权服务模式并对端身份核验；
  - **Clash Verge Rev**：在设置中开启「外部控制」本机 HTTP 端口与密钥；
  - **独立 Mihomo**：回环 HTTP 控制器或 `external-controller-unix` 均可。

### 下载安装包

前往 [GitHub Releases](https://github.com/Left2y/claude-channel/releases/latest) 下载最新 `v3.54 (Build 354)` 发行附件：

- **磁盘映像（推荐）**：`ClaudeChannel-v3.54-build354-mihomo.dmg`，双击挂载后将 **Claude 专属通道.app** 拖入 `/Applications`；
- **应用压缩包**：`ClaudeChannel-v3.54-build354-app.zip`；
- **完整性校验**：`SHA256SUMS.txt`（可在下载目录运行 `shasum -a 256 -c SHA256SUMS.txt` 核对）。

若从源码运行 `bash build.sh` 本地打包，生成的镜像位于 `outputs/Claude专属通道-v3.54-mihomo.dmg`。

> [!NOTE]
> 发行包采用 Hardened Runtime 与 Ad-hoc 签名（未提交 Apple 公证）。首次打开若 macOS 提示「无法验证开发者」或「已损坏」，在终端清除一次隔离属性即可启动：
> ```bash
> xattr -cr "/Applications/Claude 专属通道.app"
> ```

---

## 三步开始

### 1. 添加 Mihomo 防分裂前置覆写（推荐）

把 Claude 核心生态、Stripe 支付与 KYC 域名锁定到同一个住宅策略组，并将常见遥测与 QUIC `UDP/443` 设为 `REJECT`。你可以在应用的「接入向导」「节点换绑」或「规则监控」页点击 **「复制 YAML 覆写」** / **「复制 JS 覆写」** 粘贴到客户端覆写规则中，也可以通过命令行生成（将 `Claude` 替换为你的策略组名）：

```bash
python3 -B engine/channel.py override --format yaml --group Claude
python3 -B engine/channel.py override --format js --group Claude
```

### 2. 接入本机 Mihomo 并绑定住宅节点

先在 Clash Party / Verge Rev 的住宅策略组中选中要使用的目标节点。打开 **Claude 专属通道**，点击 **「接入本机 Mihomo」**，选择控制器连接方式及同一策略组与节点，点击 **「核验节点和分流」**。向导会对 `claude.ai`、`api.anthropic.com`、`js.stripe.com` 发起真实 TLS 探测并核对出口地区，三项全部通过后点击 **「保存并启动通道」**。

### 3. 开启守护，启动 Claude

回到「启动中心」选择沙盒档位（默认 `通道锁定`），即可一键启动 **Claude Code**、**Claude 桌面安全版** 或 **Claude 网页安全版**。打开 **「IP 防漏守护 & CLI 接管」** 后，在任意终端或 VS Code / Cursor 中直接执行 `claude` 也会自动走专属通道与内核沙盒。需要开机自动拉起通道桥时，可在终端开启 `autostart on`。

---

## 工作原理与沙盒档位

### 请求核验链路

```mermaid
flowchart LR
    subgraph Clients["受保护客户端"]
        CLI["Claude Code / IDE 扩展"]
        Desk["Claude Desktop.app"]
        Web["独立 Chrome 网页安全版"]
    end

    subgraph Sandbox["macOS XNU Seatbelt"]
        SB["daily / strict / paranoid / desktop.sb<br/>禁公网与 7890 直连 · 禁 UUID / HIDIdle / pcblist"]
    end

    subgraph Bridge["本机专属通道 127.0.0.1:随机高位端口"]
        Proxy["Fail-Closed 代理桥<br/>HTTP CONNECT + SOCKS5"]
        Guard["IP 防漏守护 LaunchAgent<br/>出口巡检 · CLI/IDE 接管 · 异常断流"]
    end

    subgraph Mihomo["本机 Mihomo 核心"]
        Ctrl["控制器 API（Unix Socket / HTTP）<br/>/configs · /proxies · /rules · /connections"]
        Mixed["Mixed Port（默认 7890）"]
        Node["绑定的唯一住宅节点"]
    end

    CLI --> SB
    Desk --> SB
    SB -->|"仅放行本机通道回环端口"| Proxy
    Web -->|"SOCKS5 + 禁非代理 WebRTC"| Proxy
    Guard -.->|"lock.flag / 实时状态同步"| Proxy
    Proxy -->|"1. 预检 rule 模式与策略组节点"| Ctrl
    Proxy -->|"2. 建立上游连接"| Mixed
    Proxy -->|"3. 转发 TLS 前核对真实 chains"| Ctrl
    Mixed --> Node
```

1. **首次接入核验**：向导对 `claude.ai`、`api.anthropic.com`、`js.stripe.com` 发起真实 TLS 连接，核实三条连接均命中「绑定策略组 → 绑定节点」，且 `claude.ai/cdn-cgi/trace` 返回目标地区（默认 `US`）的非 WARP 出口后才允许保存。
2. **逐连接转发前验链**：请求进入本机回环通道端口（新配置默认为 `30000–59999` 随机高位端口，旧配置兼容 `10808`）后，代理桥先确认 Mihomo 处于 `rule` 模式且节点未漂移。对受保护目标，上游拨号完成后、转发应用层字节前，代理桥轮询 `/connections`（最长等待 8 秒以兼容较慢的住宅链路），核对 `chains` 是否等于绑定策略组与节点；不匹配即调用 `DELETE /connections/<id>` 掐断并返回失败。
3. **持续巡检与平滑跟随**：运行期间每 30 秒复验一次真实出口。一旦检测到节点变化，通道桥与守护先立即置为锁定并关闭既有隧道；若开启了「合规家宽自动跟随」且新节点通过全量家宽核验、未命中清理前旧 IP，则自动完成改绑与时区同步，否则保持 Fail-Closed 锁死。

### 三档 CLI / IDE Seatbelt 沙盒对比

除 `claude_desktop.sb`（桌面端专用）与 `claude_updater.sb`（ShipIt 更新器专用）外，CLI 与 IDE 共有三档 XNU Seatbelt 规则：

| 沙盒档位 | 面板名称 | 文件与工具访问范围 | 网络与系统隔离策略 |
| :--- | :--- | :--- | :--- |
| `daily` | **零打扰** | 保留日常工作目录、跨仓库与外置卷读写；支持桌面/自定义截图目录读取与原生 `claude-pasteboard` 贴图 | 公网出站仅放行本机通道端口，放行非代理端口的本地回环开发服务；拦截硬件 UUID、`HIDIdleTime`、`pcblist`、`/etc/localtime`、`~/.ssh`、云凭据、浏览器数据与非登录钥匙串 |
| `strict` | **通道锁定**（默认） | 在 `daily` 基础上收紧系统网络枚举工具（`ifconfig`、`scutil`、`ioreg` 等）执行权限 | 同上，额外阻断 AppleEvents 发送、跨进程信息窥探与 LaunchServices 越权拉起 |
| `paranoid` | **全量隔离** | 仅白名单开放当前项目目录、包管理器缓存（npx/uv/Bun/pnpm）、登录钥匙串事务文件与验证过的 Git linked worktree | 本地回环 TCP 仅放行本机通道端口及「项目权限」显式授权或已验证的 IDE 端口 |

> [!IMPORTANT]
> 三档规则均保护通道自身配置（`~/.config/alma/claude-channel`、`.controller_secret`）以及守护管理的 `~/.claude/settings.json`，请从沙盒外修改该文件。Seatbelt 规则在进程启动时加载，切换沙盒档位、更换通道端口或增减项目权限后，需重启已打开的 Claude 会话生效。

### 8 大面板分栏速查

| 分栏 | 核心能力 |
| :--- | :--- |
| **启动中心** | 启停本机通道与 IP 防漏守护；切换第三方 MCP 分流、随机高位端口、合规家宽自动跟随与四档沙盒开关；一键启动 Claude Code、桌面安全版与网页安全版 |
| **节点换绑** | 查看策略组候选节点与延迟，一键切换并绑定（核验失败自动回滚原节点）；切换出口时区自动对齐或手动指定美区时区；查看 48h 出口稳定性 |
| **数据清理** | 扫描网页隔离目录、Claude Desktop 应用数据/指纹缓存与 ShipIt 残留体积，默认移至 macOS 废纸篓可恢复，清理前自动保存出口 IP 快照 |
| **手机小火箭** | 生成同源防漏 Shadowrocket `.conf` 与节点筛选正则，支持导出到下载目录或开启局域网临时 HTTP 二维码扫码导入（离开页面即关闭监听） |
| **安全自检** | 提供规则与目录读写基线对比、客户端连接签名证据、组件运行指纹、主动负向探测（UDP/53、STUN、IPv6）、9 项安全核验（面板标签「八项核验」），以及一键复制脱敏 Markdown 诊断报告 |
| **项目权限** | 按项目目录细粒度授予外置 Git linked worktree 只读元数据、本机回环调试端口、登录钥匙串写入与 Ego Lite 豁免，内置单项目 `doctor` 实时诊断 |
| **规则监控** | 每 5 秒采集 Mihomo 连接，审计 35 个核心/支付/KYC/遥测域名的 HTTPS 路由，展示 Swift Charts 近 5 分钟放行与拦截双曲线图，支持一键复制 YAML / JS 防分裂覆写 |
| **使用指南** | 换节点与防风控操作清单、只读 GitHub Release 更新检查（6 小时本地缓存，不自动静默安装），以及 `bridge.log` / `guard.log` 双源实时日志控制台 |

---

## 在终端与脚本中使用

不打开图形界面也可直接调用核心引擎 `engine/channel.py`。查询、核验、诊断与端口管理命令支持 `--json`（`permissions` 默认输出 JSON，`override` 支持 `--format json`），方便接入自动化脚本：

```bash
# 1. 状态查询与三域名真实出口核验
python3 -B engine/channel.py status --json
python3 -B engine/channel.py verify --json

# 2. 节点列表、切换绑定与合规家宽自动跟随
python3 -B engine/channel.py nodes --json
python3 -B engine/channel.py bind "🇺🇸 美国家宽节点名" --switch --json
python3 -B engine/channel.py follow-switch on                 # on（默认自动跟随合规家宽）| off（严格固定单节点）

# 3. 监听端口、时区对齐、沙盒档位与第三方 MCP 分流策略
python3 -B engine/channel.py port --randomize --json          # 在 30000-59999 随机换空闲高位端口（或 --set 45120）
python3 -B engine/channel.py timezone auto                    # auto（默认跟随出口）或 America/Los_Angeles 等
python3 -B engine/channel.py timezone --json                  # 查看当前生效时区与 GeoIP / colo 推断来源
python3 -B engine/channel.py profile strict                   # daily | strict | paranoid
python3 -B engine/channel.py bridge-policy allow              # allow（第三方按 Mihomo 分流）| restricted（仅受保护域名）

# 4. 35 域名路由审计、防分裂覆写与小火箭配置导出
python3 -B engine/channel.py routes --json
python3 -B engine/channel.py override --format yaml --group Claude   # 支持 yaml | js | json
python3 -B engine/channel.py conf > ~/Downloads/claude-shadowrocket.conf

# 5. 9 项安全核验、主动负向探测、运行证据与脱敏诊断报告
python3 -B engine/channel.py checks --json                    # 加 --cached 可秒读最近缓存
python3 -B engine/channel.py probe --json                     # 并发实测直连 UDP/53 DNS、STUN、公网 IPv6
python3 -B engine/channel.py evidence --profile strict --json
python3 -B engine/channel.py report --markdown                # 或 --json，自动脱敏 IP 中段、用户名与密钥

# 6. 按项目目录配置沙盒附加权限与单项目诊断（permissions 默认输出 JSON）
python3 -B engine/channel.py permissions list
python3 -B engine/channel.py permissions set --project /path/to/repo --git-read --ports 8140,8148
python3 -B engine/channel.py doctor --project /path/to/repo --json

# 7. 数据清理前出口快照、版本检查与会话拉起
python3 -B engine/channel.py reset-snapshot status --json     # create | status | clear
python3 -B engine/channel.py check-update --json
python3 -B engine/channel.py run -- claude                    # 核验通过后注入通道代理、TZ 与语言环境执行
python3 -B engine/channel.py sandbox --profile paranoid -- claude

# 8. 后台常驻、IP 防漏守护与入口修复
python3 -B engine/channel.py up                               # down 停止通道桥
python3 -B engine/channel.py autostart on                     # on | off
python3 -B engine/channel.py guard status                     # on | off | status
python3 -B engine/channel.py repair                           # 无损还原被异常中断或第三方工具改坏的 claude 入口
```

---

## 使用前了解这些边界

- **不提供代理节点、订阅或账号**：你需要自备可用的住宅代理节点，并在 Clash Party / Verge Rev / Mihomo 中配置好策略组。
- **仅保护经通道或受守护接管的流量**：Fail-Closed 代理链核验只作用于经过本机通道回环端口的连接。未通过面板启动、未用 `run` / `sandbox` 包装，且未开启「IP 防漏守护」的独立进程不受通道约束。
- **上游分流仍由 Mihomo 规则决定**：通道桥把流量送入 Mihomo 混合端口后，最终命中哪个策略组取决于你的 Mihomo 规则。逐连接验链会掐断走错组的受保护请求，建议先导入工具生成的防分裂前置覆写以避免频繁触发阻断。
- **切换瞬间在途连接边界**：检测到节点漂移或核心切出 `rule` 模式时，通道桥会立即关闭所有活跃隧道并拒绝新请求；但状态变化前已建立的长连接在被掐断前可能已发出少量数据。
- **显式项目豁免边界**：在「项目权限」中为某个目录开启 Ego Lite 属于宿主进程级豁免，外部浏览器与 Node 进程运行在沙盒之外且不强制经过本机通道端口，请仅在受信任的本地开发工作区启用。
- **不要与原版或旧版同名守护混跑**：同时运行多个接管 `~/.claude/settings.json` 与 `claude` 软链的守护工具会造成配置冲突。若入口已被其他脚本改坏，先退出冲突工具再执行 `python3 -B engine/channel.py repair`。
- **合规与风控声明**：安全自检、负向探测与路由审计展示的是本机当前配置与采样证据，不能保证账号不受平台策略限制，也不用于绕过任何服务条款。请仅在本人合法持有的订阅与账号上使用。

---

## 常见问题

**Q：首次打开应用提示「无法验证开发者」或「已损坏」？**  
A：公开构建使用 Ad-hoc 签名且未做 Apple 公证。在终端运行 `xattr -cr "/Applications/Claude 专属通道.app"` 后重新打开即可。

**Q：接入向导或换绑时提示 `js.stripe.com` 命中了别的策略组？**  
A：说明订阅里的通用规则把 Stripe 分到了其他组。在「接入向导 / 规则监控」点「复制 YAML 覆写」（或运行 `channel.py override --format yaml`）加到客户端前置规则最上方即可。若暂时不想改订阅，节点换绑页也支持显式选择「仅换绑 Claude」（或 CLI `--claude-only`）：Claude 网页与 API 核验通过即放行，走错组的 Stripe 请求仍会被逐连接核验安全拦截。

**Q：在代理客户端里切了节点，为什么通道有时自动跟过去、有时直接锁死？**  
A：默认开启了「自动跟随美国家宽切换」。当你在同一策略组内切到另一个通过三域名核验、确认为目标地区非 WARP 家宽且未撞清理前旧 IP 的节点时，通道会自动换绑并同步出口时区；如果切到了机房节点、非目标地区节点、`DIRECT` / `REJECT`，或者你关闭了自动跟随，通道会立即进入 Fail-Closed 锁死状态。

**Q：怎么确认终端里的 Claude Code 确实走了专属通道？**  
A：打开面板「安全自检 → 客户端连接」，工具会按 `codesign` 签名与本地套接字列出近期经通道建立 HTTPS 隧道的客户端记录；也可以在终端运行 `python3 -B engine/channel.py status --json` 查看实时监听端口、绑定节点与脱敏出口。

**Q：更换端口或切换节点后，面板提示「专用浏览器 / Claude 桌面版需要重启」？**  
A：Chrome 网页安全版的代理端口与时区参数，以及 `Claude.app` 的沙盒端口参数均在进程启动时注入。退出已打开的专用 Chrome 或 `Claude.app` 后从启动中心重新拉起，即可加载新端口与新时区。

**Q：在 Claude Code 里执行 `/model` 或修改设置时提示无法写入 `~/.claude/settings.json`？**  
A：为防止沙盒内进程篡改代理环境变量，三档沙盒均禁止写入 `~/.claude/settings.json`。请在未进入沙盒的普通宿主终端修改该配置，再重新打开 Claude Code 会话。

**Q：配置、状态文件与日志保存在哪里？如何彻底卸载？**  
A：配置文件与 `0600` 控制器密钥位于 `~/.config/alma/claude-channel/`；运行状态、48h 出口记录、网页安全版隔离目录及 `bridge.log` / `guard.log` 位于 `~/.local/share/claude-channel/`。卸载时先在面板关闭「守护」与「开机自启」（或依次执行 `channel.py guard off`、`channel.py autostart off`、`channel.py down`），再将 `/Applications/Claude 专属通道.app` 移至废纸篓；如需清空本地配置与状态，删除上述两个目录即可。

---

## 从源码构建与测试

全仓库零第三方 Swift Package、零第三方 Python 依赖，仅需 macOS 13+ 原生 Command Line Tools / Xcode SDK 与系统或 Homebrew `python3`（3.9+）：

```bash
# 1. 在完全隔离的临时目录运行全部 181 项回归测试（不触碰本机真实配置与后台服务）
(
  set -e
  box=$(mktemp -d)
  trap 'rm -rf "$box"' EXIT
  export HOME="$box/home"
  export CLAUDE_CHANNEL_CONFIG="$HOME/.config/alma/claude-channel/config.json"
  export CLAUDE_CHANNEL_STATE="$HOME/.local/share/claude-channel"
  mkdir -p "$CLAUDE_CHANNEL_STATE" "${CLAUDE_CHANNEL_CONFIG%/*}"
  PYTHONPATH=engine:daemon /usr/bin/python3 -B -m unittest discover -s tests
)

# 2. 本机 Ad-hoc 编译 .app 与 DMG 安装包
bash build.sh

# 3. 严格校验代码签名、磁盘映像与 SHA-256
codesign --verify --deep --strict "build/Claude 专属通道.app"
hdiutil verify "outputs/Claude专属通道-v3.54-mihomo.dmg"
shasum -a 256 "outputs/Claude专属通道-v3.54-mihomo.dmg"
```

如需使用 Developer ID 证书签名并自动提交 Apple 公证与票据装订：

```bash
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
NOTARIZE_PROFILE="your-notarytool-keychain-profile" \
bash build.sh
```

### 仓库目录结构

```text
.
├── App/                        # 原生 SwiftUI 桌面面板（macOS 13+ / Swift Charts）
│   ├── ClaudeChannelApp.swift / ContentView.swift / ChannelStore.swift
│   ├── Models.swift / Theme.swift
│   └── Views/                  # 8 大分栏视图与接入向导、出口稳定性横幅
├── engine/                     # Python 3 核心引擎（纯标准库）
│   ├── channel.py              # Fail-Closed 代理桥、出口核验、动态时区、CLI 入口
│   ├── mihomo.py               # Unix Socket / HTTP 控制器通信与对端身份校验
│   ├── bridge_policy.py        # 受保护目标分类、第三方 MCP 策略与私网拦截
│   ├── clash_override.py       # 35 域名规则集、Mihomo YAML/JS 覆写与小火箭配置同源生成
│   ├── exit_history.py         # 48h 出口滑动窗口与清理前 IP 快照碰撞检测
│   ├── negative_probe.py       # 直连 UDP/53 DNS、RFC 5389 STUN、公网 IPv6 主动负向探测
│   ├── diag_report.py          # 脱敏 Markdown / JSON 综合诊断报告导出
│   ├── project_permissions.py  # 按项目目录生成 Seatbelt 附加授权规则
│   ├── doctor.py / *_evidence.py / update_check.py
│   └── profiles/               # daily / strict / paranoid Seatbelt 规则与真核自检
├── daemon/                     # LaunchAgent IP 防漏守护、CLI 包装器及 Desktop/Updater 规则
├── tools/                      # 原生 claude-pasteboard 剪贴板工具与矢量图标生成器
├── tests/                      # 181 项单元测试与 XNU Seatbelt 穿透回归套件
└── build.sh                    # 编译、图标生成、签名/公证与 DMG 打包脚本
```

---

## 版本、文档与许可

- **发行下载与更新日志**：[GitHub Releases（最新 v3.54 Build 354）](https://github.com/Left2y/claude-channel/releases)
- **架构规格与状态契约**：[SPEC.md](./SPEC.md)
- **逐版本审计与实机验收记录**：[HANDOFF.md](./HANDOFF.md)
- **开源许可**：[MIT License](./LICENSE) © 2026 Left2y

本项目为独立开源工具，与 Anthropic PBC 无隶属或官方合作关系。

---

## English

**Claude Channel** is a native macOS security gateway on Apple Silicon for Claude Code, IDE extensions, Claude Desktop, and isolated Chrome web sessions. It runs without a virtual machine or container by connecting directly to your local Clash Party, Clash Verge Rev, or standalone Mihomo core and enforcing egress isolation through macOS XNU Seatbelt `sandbox-exec`.

Key capabilities in `v3.54`, build `354`:

- **Single residential node lock and fail-closed bridge.** New setups allocate a random loopback port from `30000` to `59999` with one-click rotation, while existing configs keep `10808` compatibility. Before forwarding TLS bytes to protected hosts, the bridge checks the active proxy chain in Mihomo `/connections` and cuts mismatched connections with `DELETE`. It re-verifies `claude.ai/cdn-cgi/trace` every 30 seconds and automatically follows verified US residential switches within the bound group when enabled.
- **XNU Seatbelt kernel sandboxing.** Five profiles, `daily`, `strict`, `paranoid`, `desktop`, and `updater`, block direct public egress, direct connections to upstream mixed port `7890`, `SYS_gethostuuid`, `IOHIDSystem` `HIDIdleTime`, `sysctl` `pcblist` port enumeration, `/etc/localtime` reads, SSH keys, cloud credentials, and non-login keychains. A native `claude-pasteboard` helper preserves clipboard screenshot pasting in Claude Code.
- **Process-level environment alignment.** The engine resolves IANA timezones from egress GeoIP and Cloudflare `colo`, then injects `TZ`, `LANG`, `CFLocale` `en_US`, and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` per process without changing macOS global settings. Stopping the guard restores JSONC `settings.json` files cleanly.
- **Route auditing, active probes, and recoverable cleanup.** The dashboard audits HTTPS routing across 35 Claude, OAuth, Stripe, KYC, and telemetry domains every 5 seconds. It exports read-only Mihomo YAML and JS anti-split overrides and Shadowrocket configs with temporary LAN QR sharing. Security checks run 9 verifications alongside active negative probes for direct UDP/53 DNS, RFC 5389 STUN, and public IPv6. Session cleanup moves data to macOS Trash by default after snapshotting 48-hour exit IPs to alert on post-reset IP collisions. The codebase passes 181 isolated unit tests using only the macOS SDK and the Python 3.9+ standard library.
