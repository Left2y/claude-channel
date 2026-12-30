<p align="center">
  <img src="./docs/app-icon.png" width="108" height="108" alt="Claude 专属通道 App Icon" />
</p>

<h1 align="center">Claude 专属通道</h1>

<p align="center">
  <strong>把 Claude Code、Claude Desktop 与 Claude 网页会话，锁定在唯一一个住宅节点上。</strong><br/>
  出口核验 · 逐连接代理链校验 · Fail-Closed 代理桥 · macOS XNU Seatbelt 沙盒 · 原生 SwiftUI 面板
</p>

<p align="center">
  <a href="https://github.com/Left2y/claude-channel/releases/latest">
    <img src="https://img.shields.io/badge/Release-v3.54%20(Build%20354)-059669?style=flat-square" alt="Latest Release v3.54" />
  </a>
  <img src="https://img.shields.io/badge/macOS-13.0%2B%20(Ventura%2B)-111827?style=flat-square&logo=apple" alt="macOS 13.0+" />
  <img src="https://img.shields.io/badge/Arch-Apple%20Silicon%20(arm64)-0F766E?style=flat-square" alt="Apple Silicon arm64" />
  <img src="https://img.shields.io/badge/Python-3.9%2B%20(仅标准库)-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.9+, standard library only" />
  <img src="https://img.shields.io/badge/Core-Clash%20Party%20%7C%20Verge%20Rev%20%7C%20Mihomo-2563EB?style=flat-square" alt="Mihomo Core" />
  <img src="https://img.shields.io/badge/Tests-181%20Passed-16A34A?style=flat-square" alt="181 Unit Tests" />
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=flat-square" alt="MIT License" />
</p>

Claude 专属通道（Mihomo 版）是一个面向 macOS 的本地代理网关与安全面板。它对接**你本机正在运行的 Clash Party、Clash Verge Rev 或独立 Mihomo 核心**，在 `127.0.0.1:10808` 开一条专属通道，只在确认「当前策略组绑定的是你选定的那个住宅节点，并且真实出口确实落在目标地区」时放行流量；一旦节点被切换、规则走错组、核心掉线或出口异常，通道会**立刻关闭已有隧道并拒绝新连接（fail-closed）**。

---

## v3.54（构建号 354 · 交叉审计全量收口热修）

- **Critical & 签名密封（C-1 / Low-6 / H-4）**：
  - 将 `claude_paranoid.sb` 与 `claude_desktop.sb` 中 `.claude.json` 临时文件正则严格锚定至 `$HOME` 根目录（`^(regex-quote HOME_DIR)/[.]claude[.]json([-.~][-A-Za-z0-9_.~]*)$`），仅放行根目录原子临时文件（`.claude.json.tmp.1` / `.lock` / `~`），严格拒绝 `~/Library/LaunchAgents/.claude.json.plist` 与子目录越权写入（`EPERM`）；
  - `engine/channel.py` 与 `daemon/claude_ip_guard.py` 顶部导入前即设 `sys.dont_write_bytecode = True`，防止不带 `-B` 外部调用在 `.app` 包内落盘 `__pycache__` 破坏严格代码签名；
  - `policy_evidence` 只读浅拷贝注入实时 `active_listeners`（控制器离线时回退 `channel_config.json` 的 `reserved_ports`），且 `guard on` 同步注入 `_service_ports`，彻底消除 `guard-network.sb` 35 行误报 `warn`。
- **代理桥反走私与全周期连接管控（H-1 / M-4 / M-5 / Low-2）**：
  - `handle_http` 严格校验 RFC 9110 请求行与头部（拒绝孤立 `\r`/`\n`/`\x00`/控制字符、`obs-fold` 与非法头名），拦截 `Connection: content-length / transfer-encoding / host` 封死 `CL.0` 走私，单条纯 ASCII 十进制 `Content-Length <= 64 MiB` 规范重写，客户端请求体提前 EOF 立即关闭上游不再读响应，上游读响应增加 60s 空闲超时；
  - `handle_conn` 全周期将 `writer` 纳入 `STATE["tunnels"]`（含 `lsof` 与 `_pre_dial_check`），以单一 15s `deadline` 约束首字节 + `lsof` + 完整协议握手，并校验 `1 <= port <= 65535`。
- **守护切换防竞态、完整回滚与恢复隔离（H-2 / H-3 / H-5 / H-6 / M-2 / M-3 / M-8 / Medium-1..3 / Low-1..3）**：
  - 守护自动跟随探测前提前写锁，静态配置快照排除 `tz_valid` 并清理旧非固定 `bound_ip`，杜绝跟随成功后 1.5s 二次误锁；
  - `transition.json` 放宽至 25s 默认 TTL 并带唯一 `seq`、`op in ("port", "bind")` 与 macOS 进程启动时间强校验；守护 `enforce_policy` 在入口与异常处双采样过渡窗口，横跨窗口只锁流绝不误杀会话；`try_follow_group_switch` 避让手动换绑窗口并复核全量路由配置；`cmd_switch` 校验目标节点一致并在失败时保留同节点时区线索；`verify_loop` 发布 `ok=True` 前复核实时配置与节点；`cmd_port` 失败完整回滚并重启旧端口桥与守护同步；
  - JSONC 支持 `utf-8-sig` BOM、纯注释文件与重复顶层键清理，`_json_object` 兼容空白文件，`originals/settings.json` 键规范化为 `realpath` 且先写 `journal` 后写目标，空记录支持 legacy 兜底；`_restore_ide_wrappers`、`cmd_repair` 与守护 `enforce_wrappers` 均逐项隔离异常；`guard off` 先清 `lock.flag`/`status.json`/`checks_cache.json` 再报警告，`guard on` 引导失败回滚 `_guard_active=False` 并清残留；
  - `_sync_guard_after_config_change` 加跨进程 `.guard-sync.lock` 并合并磁盘最新配置；桥异步同步升级为按当前事件循环的单消费者 `latest-wins` 模式（`sync_key` 覆盖 `(node, eff_tz, listen_port, sandbox_profile)`）；`profile` 子命令同步触发守护刷新。
- **SwiftUI TSan 零竞态、只读零落盘与流式巡检（H-7 / M-1 / M-6 / M-7 / M-9 / M-10 / Low-5 / L-1）**：
  - `ChannelStore` 采用 `NSLock` 保护的 `LockedBuffer` + `DispatchSourceRead` 封装子进程管道读写与超时清理（通过 `swiftc -sanitize=thread` 零 Data Race 实测），`callSetup` 异步写 `stdin`，扩展 `settingMutationIds`/`mutationSeq` 覆盖全部写操作，补齐 4 处 `result.errorText`；`claude-pasteboard` 增加 TIFF 解码单边 `<= 16384` 与总像素 `<= 32M` 上限；
  - `doctor` / `diag_report` 默认传 `persist=False`，`mihomo._load_secret` 只读且文件缺失不建目录/锁；`_scan_probe_symbols` 改为 1 MiB + 64B 重叠滑窗流式扫描，`_read_asar_tree` 校验 `h_str_pickle_sz` 对齐并捕获 `RecursionError`；`selftest.py` 与 `_CLEAN_IDE_SB_PROBE` 补齐 `HIDIdleTime` 自检断言。

## v3.53（构建号 353 · 全仓深度安全审计收口 & XNU 内核加固）

- **全仓 High 级漏洞收口（H1–H5）**：
  - 修复 `group_now(cfg, secret=None)` 参数签名与 `.settings.lock` 锁内原子提交，使合规美区节点自动跟随真正闭环，`save_cfg()` 返回与 `load_cfg()` 一致的规范化快照，`switch` 切至未核验节点返回非零退出码 `1`；
  - 节点漂移即时锁流与断隧道：`verify_loop` 一旦发现 `now_node != bound_node`，在进入耗时候选核验前**立即**置 `ok=False`、关闭既有隧道并作废客户端证据；
  - 端口更换与手动换绑平滑过渡窗口（`transition.json`，同 UID 活跃进程 + ≤12s 过期校验）：守护在切换窗口期内保持 Fail-Closed 锁流但暂缓 `stop_sessions()`，避免误杀正常会话；新端口重启失败自动回滚 `config.json`；
  - 收紧普通 HTTP 代理（`handle_http`）与 SOCKS5 握手协议校验：拒绝非 `http://` 绝对 URI、`Transfer-Encoding` 与 HTTP 流水线复用，重建干净 `Host` + `Connection: close`，单次请求转发后即发送 `write_eof()`；SOCKS5 严格校验 `0x00` 方法与 `RSV == 0x00` 并限制握手总超时 15s；
  - 开发者 IDE `settings.json` JSONC 注释与尾逗号无损更新，且单个损坏 IDE 配置在守护中隔离跳过，不再触发全局锁死或误杀 CLI 会话。
- **XNU 内核沙盒 3 项加固**：
  - 全部 5 套 Seatbelt 规则阻断 `SYS_gethostuuid (142)` 与 `IOHIDSystem` 的 `HIDIdleTime` 属性探针；
  - `paranoid` 与 `desktop` 档补齐 `~/.claude.json.tmp.*` 同目录原子写临时文件放行，防止 OAuth 凭证更新报 `EPERM` 掉登录。
- **客户端巡检、状态一致性与 SwiftUI 稳定性（M1–M15 / L2–L5）**：
  - `desktop_client` 升级为严格 Electron ASAR 16 字节 Pickle 树解析（截断/损坏报 `warn`），同时只读巡检 `umber-finch.bin` 及 `claude-native-binding.node` / `ion-dist.asar` 探针导出符号（`readMacPlatformUuid`、`listTcpListeners`、`currentInputAgeMs`、`hardwareKeyGetOrCreate`）；
  - `cmd_status` 纯只读、`lookup_ip_geo` 严格校验返回 IP 与 `persist=False` 零落盘、`guard off` 原子停用世代防止迟到同步写回 `settings.json`、`policy_evidence` 纳入 `guard-network.sb` 内容校验、`DEFAULTS["node_allow"]` 纳入 `US-PC-Elite|PC-Elite`；
  - SwiftUI 子进程分流 `stdout`/`stderr` 并加 25s 超时保护、`mutationSeq` 屏蔽过期状态回写、清理前快照失败中止删除、终端代理复制补齐 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`、`SingletonLock` 校验 Chrome 进程路径，以及 `claude-pasteboard` 32 MiB 内存上限。

## v3.52（构建号 352 · 稳定性热修）

- **彻底修复跨时区动态跟随导致的守护周期性自锁振荡**：将守护 `PolicyState` 中的静态配置快照与运行时动态 `effective_tz` 完全解耦（不再因出口自动时区与 `config.json` 旧 `tz` 跨区不同而触发 `lock('正在应用通道配置')`），守护核验通过后同步更新 `state.json` 并平滑刷新 `channel_config.json` / `settings.json`。
- **短暂重核验期间保留同节点已核验时区线索**：桥写入短暂 `ok=False` 状态时，对同一 `(group, bound_node)` 保留最近一次有效 `last_colo` / `last_ip_tz`，消除重核验瞬间时区在东西海岸间回跳；放宽守护 `ps` 进程扫描超时至 8 秒，提升睡眠唤醒稳定性。

## v3.51（构建号 351）

- **Seatbelt 阻断内核 TCP/UDP 端口表枚举**：全部 5 套沙盒规则阻断 `sysctl` 读取 `net.inet.tcp.pcblist*` 与 `net.inet.udp.pcblist*`，防止沙盒进程内通过内核连接表直接枚举本机监听端口（常规代理套接字不受影响）。
- **macOS 原生 `CFLocale` 进程级区域对齐**：`cmd_open_desktop` 与守护拉起 `Claude.app` 时通过进程级 `NSArgumentDomain` 参数（`-AppleLocale en_US`、`-AppleLanguages (en-US)`、`--lang=en-US`、`--webrtc-ip-handling-policy=disable_non_proxied_udp`）使进程内 `CFLocaleCopyCurrent()` 与 `TZ` 保持一致，不改动宿主机全局语言配置。
- **动态跟随 Clash 出口真实地区时区与美国家宽切换**：`verify()` 新增按出口 IP 本地缓存的代理链校验 GeoIP 时区查询（超时/失败静默回退 `colo_to_tz(colo)`，绝不误锁通道），`resolve_tz` 优先级为 `ip_tz > colo_tz > saved_tz`；新增 `follow_group_switch`（默认开启，可经 `follow-switch on|off` 或面板开关），在策略组切至其他合规美国家宽节点并通过全量核验且无撞旧 IP 时自动跟随绑定并秒级同步 `channel_config.json` 与 `settings.json` 中的 `TZ`（误切机房、非美或 `DIRECT`/`REJECT` 仍严格 Fail-Closed 锁死）。
- **Claude Code 非必要流量开关补齐**：全部 CLI / 沙盒 / 守护入口显式注入 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`，停用守护及 `repair` 可完整还原。
- **`Claude.app` 版本与 `umber-finch.bin` 只读巡检**：在「安全自检」与 `doctor` 新增 `desktop_client` 巡检项，只读检查 `/Applications/Claude.app` 的版本号与 `app.asar` 头部索引（不修改桌面应用本身）。

## v3.50（构建号 350）

- **守护沙盒档位同步与零打扰工作流**：启动中心的沙盒档位同步到 CLI 和 IDE 守护，默认采用 `strict`（保留桌面子目录与日常项目读写、支持自定义截图目录及原生剪贴板 PNG 读图工具）；选择「关闭（手动）」仅影响手动启动。
- **Seatbelt 最小权限时区隔离**：五套沙盒规则统一阻断直接读取宿主机 `/private/etc/localtime` 与 `/etc/localtime`，同时保持 `/usr/share/zoneinfo` 与 `/private/var/db/timezone` 可读，使显式配置的 `TZ` 正常解析。
- **出口 `colo` ↔ 时区自动对齐与全入口同步**：新增 `tz_mode: "auto" | "manual"`（默认 `auto`，根据 `claude.ai/cdn-cgi/trace` 返回的 `colo` 自动匹配北美及常见地区 IANA 时区；手动模式跨区不一致时在状态、核验和面板告警）。守护写入 `~/.claude/settings.json` 与终端代理复制均同步 `TZ`、`LANG`、`LC_ALL`，并在停用守护或 `repair` 时干净还原。
- **随机空闲高位端口与一键换端口**：全新配置初始化在 `30000–59999` 随机分配空闲且不在保留列表中的回环端口（已有 `config.json` 升级保持原端口兼容）；新增 `port [--randomize | --set <端口>]` 命令与面板一键换端口，自动平滑重启运行中的通道桥、同步守护配置与 `settings.json`，并在专用 Chrome 仍使用旧端口/旧时区时提示重启。
- **MCP 分流与本地地址拦截**：默认允许第三方公网请求按现有 Mihomo 规则分流，适用于 GitHub、npm、PyPI 和远程 MCP；受保护服务仍强制逐连接核验绑定代理链。**这项设置影响所有经桥转发的第三方流量**，关闭「允许第三方 MCP 访问公网」可将范围收窄到受保护服务。两种模式均要求通道健康，并拒绝所有回环与私网地址字面量。

```bash
python3 -B engine/channel.py profile strict
python3 -B engine/channel.py bridge-policy allow      # 或 restricted
python3 -B engine/channel.py timezone auto            # 或 America/Los_Angeles
python3 -B engine/channel.py port --randomize --json  # 或 --set <1024-65535>
python3 -B engine/channel.py follow-switch on         # 或 off（严格固定单一节点）
```

**目录**

- [这个工具解决什么问题](#这个工具解决什么问题)
- [工作原理](#工作原理)
- [功能一览](#功能一览)
- [安装](#安装)
- [首次接入](#首次接入)
- [命令行](#命令行)
- [沙盒档位](#沙盒档位)
- [配置与状态文件](#配置与状态文件)
- [安全边界](#安全边界)
- [常见问题](#常见问题)
- [开发、测试与构建](#开发测试与构建)
- [项目结构](#项目结构)
- [版本与文档](#版本与文档)
- [License](#license)
- [English](#english)

---

## 这个工具解决什么问题

普通的分流规则在某些场景下并不够：

- 你切了一次节点、或者测速回退把策略组切到了别的节点，Claude 的请求**静默地从另一个 IP 出境**；
- 前置 `DOMAIN`/`IP-CIDR` 规则吵了架，`stripe.com` 或是某些 Anthropic 域名走了别的组；
- 落地节点套了 Cloudflare WARP 或实际飘到了别的国家，你从客户端界面完全看不出来；
- 某条链路绕开了代理直连公网，或者进程读到了硬件 UUID / 主目录里的敏感凭据。

这个工具把「出口是哪个节点」变成一个**可验证、会失败兜底**的约束，而不是一条「尽量遵守」的规则。它主要做四件事：

1. **单一节点绑定**：策略组 `now` 必须等于你绑定的节点，否则拒连并关掉在跑的隧道。
2. **受保护目标的逐连接代理链核验**：转发 TLS 数据前，通过 Mihomo `/connections` 核对这条连接实际走了哪个策略组、哪个节点；走错组就直接 `DELETE /connections/<id>` 掐断。
3. **真实出口复验**：周期性（以及启动前）实测 `claude.ai/cdn-cgi/trace`，检查 `loc=US`、不是 WARP 出口，并核对出口 IP。
4. **macOS 内核沙盒**：用 XNU Seatbelt 关掉绕路（直连公网、直连 7890、读硬件指纹、读私钥），公网请求须经通道。

### 它不做什么

- **不提供节点或订阅**。你需要自己有一个可用的住宅节点，并在 Clash/Mihomo 里建好策略组。
- **不改你的订阅或规则文件**。对 Clash 配置只做只读审计；只有你主动点「切换并绑定」时才会调控制器 API 切节点。
- **只管走 `10808` 的流量**。没经通道启动、也没开守护的普通进程不会自动被保护。
- 不是匿名工具，也不用于绕过任何服务条款；请只在自己的订阅与账号上使用。

---

## 工作原理

```mermaid
flowchart LR
    subgraph Clients["受保护客户端"]
        CLI["Claude Code / IDE 扩展"]
        Desk["Claude Desktop.app"]
        Web["独立 Chrome 网页安全版"]
    end

    subgraph Sandbox["macOS XNU Seatbelt"]
        SB["claude_paranoid / strict / daily / desktop.sb<br/>禁公网直连 · 禁 7890 直连 · 禁硬件 UUID"]
    end

    subgraph Bridge["本机专属通道 127.0.0.1:10808"]
        Proxy["Fail-Closed 代理桥<br/>HTTP CONNECT + SOCKS5"]
        Guard["IP 防漏守护 LaunchAgent<br/>状态巡检 · CLI/IDE 接管 · 异常断流"]
    end

    subgraph Mihomo["本机 Mihomo 核心"]
        Ctrl["控制器 API（Unix Socket / HTTP）<br/>/configs · /proxies · /rules · /connections"]
        Mixed["Mixed Port（默认 7890）"]
        Node["绑定的住宅节点"]
    end

    CLI --> SB
    Desk --> SB
    SB -->|"公网经回环 10808"| Proxy
    Web -->|"SOCKS5 + 禁非代理 WebRTC"| Proxy
    Guard -.->|"lock.flag / 实时状态"| Proxy
    Proxy -->|"1. 预检模式、节点与规则"| Ctrl
    Proxy -->|"2. 建立上游连接"| Mixed
    Proxy -->|"3. 受保护目标转发前核对 chains"| Ctrl
    Mixed --> Node
```

一次请求的检查顺序：

1. **接入时**：向导对 `claude.ai`、`api.anthropic.com`、`js.stripe.com` 三个域名发起真实 TLS 探测，确认三条路由全部经过「绑定策略组 → 绑定节点」，且 `claude.ai/cdn-cgi/trace` 是目标地区（默认 `US`）的非 WARP 住宅出口，才允许保存。
2. **每个新连接**：请求进入 `127.0.0.1:10808` 后，桥先确认 Mihomo 处于 `rule` 模式、绑定节点没被切换。对受保护目标，拨号之后、转发任何应用层字节之前，桥轮询 `/connections`（最多等 8 秒，兼容较慢的住宅拨号），核对这条连接对应的 `chains` 是否真的是「策略组 → 绑定节点」。不匹配就立刻 `DELETE /connections/<id>` 并返回失败。
3. **持续监控**：运行期间每 30 秒复核一次策略组出口；守护（LaunchAgent）在锁死状态下关闭现有隧道，并把 CLI/IDE 启动入口接回包装器。

---

## 功能一览

面板分为 8 个分栏：

| 分栏 | 能做什么 |
| :--- | :--- |
| **启动中心** | 启停专属通道与 IP 防漏守护；展示 48h 出口稳定性与清理后撞旧 IP 告警；一键打开 **Claude Code 终端**、**Claude 桌面安全版**（`claude_desktop.sb`）与 **Claude 网页安全版**（独立 Chrome 配置）；选择 Claude Code 的四档沙盒（关闭 / 零打扰 / 通道锁定 / 全量隔离） |
| **节点换绑** | 读取策略组内节点与延迟，一键切换并改绑；换绑核验失败自动回滚到原节点并可一键复制 Mihomo 防分裂覆写；展示 48h 出口漂移与清理前快照状态 |
| **数据清理** | 统计并将网页安全版隔离目录、Claude Desktop 应用数据与指纹缓存、ShipIt 更新残留**默认移至系统废纸篓**（清空前可反悔，保留二次确认彻底删除）；清理前自动快照出口 IP，防范清理后撞旧 IP |
| **手机小火箭** | 按 2026.12 核实版规则生成防漏用 Shadowrocket `.conf`（含遥测 `REJECT`、QUIC 阻断、官方生态/Stripe/KYC 锁组与 Anthropic 官方 IP 段）；支持局域网临时 HTTP 扫码导入，离开页面即销毁监听 |
| **安全自检** | 八项核验、目录读写基线对比、客户端连接归属证据、运行组件指纹、**主动负向探测**（直连 UDP/53 DNS、RFC 5389 STUN、公网 IPv6），支持**一键复制脱敏 Markdown 诊断报告** |
| **项目权限** | 按项目目录细粒度放行：Git linked worktree 元数据、本机回环调试端口、登录钥匙串写入、Ego Lite；内置 `doctor` 实时诊断 |
| **规则监控** | 每 5 秒采样 Mihomo 连接，审计 **35 个** Claude / 生态 / KYC / 反欺诈 / 遥测域名的 HTTPS 路由；带近 5 分钟双曲线流量图、域名热度表，以及**一键复制 Mihomo 防分裂覆写（YAML / JS）** |
| **使用指南** | 换节点与防风控操作要点、**GitHub Release 轻量更新检查**（6h 缓存，只读展示不自动安装），以及 `bridge.log` / `guard.log` 双源实时日志控制台 |

---

## 安装

### 环境要求

- Apple Silicon Mac（`arm64`），**macOS 13.0 Ventura** 或更新；
- **Python 3.9+**（应用会自动寻找 Homebrew、python.org 或 Command Line Tools 的 `python3`，不会触发安装弹窗）；
- 本机正在运行的 **Mihomo 内核**，处于 **Rule 模式**，并开启了本机混合端口（Mixed Port，默认 `7890`）：
  - **Clash Party**：通过 Unix Socket 自动发现（含特权服务模式），推荐；
  - **Clash Verge Rev**：开启「外部控制」HTTP 端口与密钥；
  - 独立 Mihomo：回环 HTTP 控制器或 `external-controller-unix` 均可。

### 下载

从 [Releases](https://github.com/Left2y/claude-channel/releases/latest) 下载最新的 `Claude专属通道-v3.40-mihomo.dmg`（或对应 Release 附件），打开后把 **Claude 专属通道.app** 拖入 `/Applications`。

> [!NOTE]
> Release 使用本机 Hardened Runtime + Ad-hoc 签名（未做 Apple 公证）。首次打开若提示「无法验证开发者」或「已损坏」，清一次隔离属性即可：
> ```bash
> xattr -cr "/Applications/Claude 专属通道.app"
> ```

### 给 Mihomo 加一套防分裂前置覆写规则（推荐）

首次接入向导核验 `claude.ai`、`api.anthropic.com`、`js.stripe.com` 三个域名是否命中同一个策略组；安全自检会检查常见遥测域名是否已被 `REJECT`。你可以直接在 App 的「接入向导 / 规则监控」点**「复制 YAML 覆写」**或**「复制 JS 覆写」**，或通过 CLI 生成 2026.12 核实版规则（已内置遥测 `REJECT`、QUIC `UDP/443 REJECT`、官方生态 + Stripe + KYC/反欺诈锁组与 3 条 Anthropic 官方 IP 段，已排除 `34.8.0.0/16` 与 `fcmtoken.googleapis.com`）：

```bash
python3 -B engine/channel.py override --format yaml --group Claude
python3 -B engine/channel.py override --format js --group Claude
```

---

## 首次接入

1. 打开代理客户端，在你的住宅策略组（如 `Claude`）里手动选中要绑定的美国住宅节点。
2. 打开 **Claude 专属通道** → 点 **「接入本机 Mihomo」**。
3. 选择连接方式（Clash Party 自动连接 / HTTP 控制器 / Unix Socket）→ 选同一个策略组与节点 → 点 **「核验节点和分流」** → 三域名全部绿灯后 **「保存并启动通道」**。

保存后，在「启动中心」选择沙盒档位并用面板上的入口启动 Claude Code / Desktop / 网页安全版即可。要开机自启通道，用 `autostart on`（或面板开关）。

---

## 命令行

不打开 GUI 也可以直接使用引擎（`engine/channel.py`），所有命令都支持 `--json`：

```bash
# 状态与出口
python3 -B engine/channel.py status [--json]
python3 -B engine/channel.py verify [--json]        # 实测三域名代理链与出口

# 节点与绑定
python3 -B engine/channel.py nodes [--json]
python3 -B engine/channel.py bind --switch "🇺🇸 美国家宽节点名" [--claude-only]
python3 -B engine/channel.py switch "🇺🇸 美国家宽节点名"

# 路由审计与流量监控
python3 -B engine/channel.py routes [--json]        # 审计 35 个域名的 HTTPS 路由
python3 -B engine/channel.py routes --start | --stop
python3 -B engine/channel.py override --format yaml|js|json [--group Claude]

# 核验、负向探测、出口快照与脱敏报告
python3 -B engine/channel.py checks [--json] [--cached]
python3 -B engine/channel.py probe [--json]         # 主动负向探测（UDP/53 DNS、STUN、IPv6）
python3 -B engine/channel.py report --markdown      # 导出脱敏 Markdown 诊断报告
python3 -B engine/channel.py reset-snapshot [create|status|clear] [--json]
python3 -B engine/channel.py evidence --profile paranoid --project /path/to/repo
python3 -B engine/channel.py doctor --project /path/to/repo
python3 -B engine/channel.py check-update [--force] [--json]

# 项目权限
python3 -B engine/channel.py permissions list
python3 -B engine/channel.py permissions set --project /path/to/repo --git-read --ports 8140,8148

# 通过通道 / 沙盒跑命令
python3 -B engine/channel.py run -- claude
python3 -B engine/channel.py sandbox --profile paranoid -- claude

# 常驻与恢复
python3 -B engine/channel.py autostart on|off
python3 -B engine/channel.py guard on|off|status
python3 -B engine/channel.py repair                 # 修复被别的工具改坏的 claude 入口
python3 -B engine/channel.py conf                   # 输出 Shadowrocket 分流配置
```

`run` 会先核验再 `exec`，并注入代理、`TZ`（默认 `America/New_York`）和 `en_US.UTF-8`，只影响该进程，不动系统设置。

---

## 沙盒档位

CLI / IDE 沙盒由 `engine/profiles/` 下的 XNU Seatbelt 规则生成，共有三档（另外还有 Claude Desktop 与更新器专用的独立规则）：

| 档位 | 面板名称 | 大致范围 |
| :--- | :--- | :--- |
| `daily` | 零打扰 | 日常目录、跨仓库和外置卷可用，保护私钥、云凭据、常用浏览器数据、消息与非登录钥匙串 |
| `strict` | 通道锁定（默认） | 在日常档基础上限制 LaunchServices 与部分系统工具 |
| `paranoid` | 全量隔离 | 仅开放项目和指定目录，本地 TCP 需要显式授权或经过验证的 IDE 端口 |

`strict` 和 `daily` 取得 Mihomo 监听端口后，允许本地 TCP 开发服务，排除代理与控制器端口。静态规则单独运行时只开放通道。沙盒权限在进程启动时确定，更改档位或监听端口后需重新启动相关客户端。

CLI 和桌面端可读取桌面、图片目录、用户目录内合规的自定义截图位置和系统临时目录。macOS 的文件访问授权仍然适用。原生工具支持常见的 PNG 剪贴板读取和新建临时文件，其他 AppleScript 仍由系统处理。

```bash
python3 -B engine/channel.py sandbox --profile strict -- claude
python3 -B engine/channel.py sandbox-test strict      # 逐条验证规则
```

> 三档都保护守护管理的 `~/.claude/settings.json`，请从沙盒外修改该文件。

---

## 配置与状态文件

```
~/.config/alma/claude-channel/
  config.json           # 策略组、绑定节点/IP、端口、时区、语言等
  .controller_secret    # HTTP 控制器密钥，按端点保存（0600，目录 0700）

~/.local/share/claude-channel/
  state.json            # 最近一次核验结果
  browser-launch.json   # 专属 Chrome 的 PID、启动时间、时区和端口
  guard-network.sb      # 守护生成的本地 TCP 规则
  engine/tools/         # 原生剪贴板工具和 osascript 入口
  status.json           # 原版契约：{unlocked, masked_outbound, updated_at}
  exit_history.json     # 48h 出口 IP/地区历史（0600，不含账号凭据）
  pre_reset_exits.json  # 数据清理前出口 IP 快照（0600，用于撞旧 IP 告警）
  update_check.json     # GitHub Release 更新检查缓存（0600，6h TTL）
  channel_config.json   # 启动包装器用的参数快照
  lock.flag             # 存在 = 锁死状态
  bridge.log / guard.log
  originals/claude      # 被接管前的 claude 路径（用于还原）
  claude-web-profile/   # 网页安全版独立 Chrome 配置目录
```

LaunchAgent：`app.alma.claude-channel`（通道常驻）与 `app.alma.claude-channel-guard`（IP 防漏守护）。

---

## 安全边界

- **保护范围**：fail-closed 核验只作用于**经过 `127.0.0.1:10808`** 的连接。没经过通道、也没开守护的进程（例如手动打开的终端）不受约束。
- **落地路由仍由 Mihomo 决定**：`10808` 转发到混合端口，最终走哪个组取决于 Mihomo 的规则。逐连接核验会拦截走错组的受保护连接，但**最好还是把 Claude 相关域名在前面锁进一个固定策略组**（见上面的 `prepend` 规则）。
- **只拦新连接**：模式切换或节点变化时，桥会关闭正在跑的隧道；但正在传输中的长连接在被关闭前可能已经发出少量数据。
- **只读配置**：不修改你的订阅 YAML；只有你点「切换并绑定」时才会切换所选策略组节点。
- **Ego Lite 与钥匙串授权**：在「项目权限」里为某个目录开 Ego Lite 属于显式豁免——浏览器和外部 Node 进程在沙盒之外，不走 `10808`，请只在信任的工作区开启。
- **凭据权限**：控制器密钥按端点存在 `~/.config/alma/claude-channel/.controller_secret`（`0600`），在所有随包 Seatbelt 规则里都被末位 `deny` 隔离。
- **不要同时运行原版「Claude 专属通道.app」**：它会劫持 `claude` 命令、往 `~/.claude/settings.json` 注入代理，并在锁死状态杀掉 Claude 进程。如果命令已经被改坏，`channel.py repair` 可以还原。

---

## 常见问题

**Q：打开 App 提示「无法验证开发者」或「已损坏」？**
A：ad-hoc 签名未公证。执行 `xattr -cr "/Applications/Claude 专属通道.app"` 后重开。

**Q：接入向导里三个域名有一个不过，提示 `js.stripe.com` 命中了别的组？**
A：在订阅的前置规则里加 `DOMAIN,js.stripe.com,Claude`（放进 `prepend-rules` 最前面），然后在「节点换绑」里重新核验。也可以选「仅换绑 Claude」：Claude 域名通过就放行，Stripe 依然会被逐连接核验拦住，不会泄露。

**Q：换了节点之后面板显示锁定？**
A：绑定的是节点名。换节点后到「节点换绑」重新绑定（或 `channel.py bind --switch "新节点名"`），核验通过后通道自动恢复。

**Q：怎么看 Claude Code 是不是真的走了通道？**
A：「安全自检 → 客户端连接证据」会按代码签名和进程套接字列出近期经桥连接的 Claude 进程；也可以运行 `channel.py status --json` 看当前出口和核验结果。

**Q：日志在哪里？**
A：`~/.local/share/claude-channel/bridge.log`（桥）和 `guard.log`（守护）；面板「使用指南」里也能看。

**Q：怎么彻底卸载？**
A：先在面板关掉「守护」和「开机自启」（或 `channel.py guard off`、`channel.py autostart off`、`channel.py down`），然后把 `/Applications/Claude 专属通道.app` 拖到废纸篓。如需清掉配置与状态，再删 `~/.config/alma/claude-channel` 和 `~/.local/share/claude-channel`。

**Q：`run -- claude` 或 `/model` 保存设置失败？**
A：三个档位都限制写入 `~/.claude/settings.json`。请从宿主终端修改设置并重新打开会话。

---

## 开发、测试与构建

零第三方 Swift Package、零第三方 Python 包，只需要 macOS 原生 SDK 和 Python 3.9+：

```bash
# 1. 用临时用户目录运行 172 项回归测试
(
  set -e
  box=$(mktemp -d)
  trap 'rm -rf "$box"' EXIT
  export HOME="$box/home"
  export CLAUDE_CHANNEL_CONFIG="$HOME/.config/alma/claude-channel/config.json"
  export CLAUDE_CHANNEL_STATE="$HOME/.local/share/claude-channel"
  mkdir -p "$CLAUDE_CHANNEL_STATE" "${CLAUDE_CHANNEL_CONFIG%/*}"
  PYTHONPATH=engine /usr/bin/python3 -B -m unittest discover -s tests
)

# 2. 本机 ad-hoc 构建 .app 与 DMG（输出到 build/ 和 outputs/）
bash build.sh

# 3. 校验签名与镜像
codesign --verify --deep --strict "build/Claude 专属通道.app"
hdiutil verify "outputs/Claude专属通道-v3.54-mihomo.dmg"
shasum -a 256 "outputs/Claude专属通道-v3.54-mihomo.dmg"
```

如需 Developer ID 签名并提交 Apple 公证：

```bash
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
NOTARIZE_PROFILE="your-notarytool-keychain-profile" \
bash build.sh
```

> 开发时请优先看 `SPEC.md`（设计规格与契约）和 `HANDOFF.md`（逐版本验收记录）。

---

## 项目结构

```text
.
├── App/                        # 原生 SwiftUI 桌面端（macOS 13+ / Swift Charts）
│   ├── ClaudeChannelApp.swift
│   ├── ChannelStore.swift      # 全局状态、Python 探测、异步调度、小火箭局域网分享
│   ├── ContentView.swift / Models.swift / Theme.swift
│   └── Views/                  # 8 个分栏：启动中心 / 节点换绑 / 数据清理 / 手机小火箭 /
│                               #   安全自检 / 项目权限 / 规则监控 / 使用指南
├── engine/                     # Python 3 核心（仅标准库）
│   ├── channel.py              # 代理桥、出口核验、路由审计、CLI
│   ├── mihomo.py               # 控制器通信、对端身份校验、0600 密钥存储
│   ├── project_permissions.py  # 按项目生成 Seatbelt 附加授权
│   ├── doctor.py               # 项目沙盒与三域名代理链诊断
│   ├── policy_evidence.py      # 生效规则 vs 基线的目录读写探测
│   ├── client_evidence.py      # 客户端连接归属（codesign + 套接字）
│   ├── runtime_evidence.py     # 运行组件指纹
│   ├── clash_override.py       # 2026.12 核实版分流与 Mihomo YAML/JS 覆写生成
│   ├── exit_history.py         # 48h 出口历史与清理前 IP 快照碰撞检测
│   ├── negative_probe.py       # 主动负向探测（直连 UDP/53 DNS、STUN、IPv6）
│   ├── diag_report.py          # 脱敏 Markdown 综合诊断报告聚合与导出
│   ├── update_check.py         # GitHub Release 轻量只读更新检查（6h 缓存）
│   ├── bridge_policy.py        # 代理目标分类与本地地址拦截
│   └── profiles/               # daily / strict / paranoid Seatbelt 规则 + selftest
├── daemon/                     # LaunchAgent 守护与 CLI 包装器、Desktop/Updater 规则
├── tests/                      # 181 项回归测试（unittest）
├── tools/                      # 图标生成器（makeicon.swift）与本地辅助脚本
├── upstream-ref/               # 原版应用参考材料（仅历史对照，不参与构建）
├── build.sh                    # 编译、图标、签名/公证、DMG 打包
├── SPEC.md / HANDOFF.md        # 技术规格 / 版本验收记录
└── README.md
```

---

## 版本与文档

- 最新发布：[v3.54 (Build 354)](https://github.com/Left2y/claude-channel/releases/latest) — DMG、`.app.zip` 和 `SHA256SUMS.txt`
- 技术规格：[SPEC.md](./SPEC.md)
- 逐版本验收记录：[HANDOFF.md](./HANDOFF.md)

---

## License

[MIT](./LICENSE) © 2026 Left2y

---

## English

**Claude Channel** is a macOS (Apple Silicon) proxy gateway for Claude Code, Claude Desktop and web sessions. It sits on `127.0.0.1:10808`, binds to a single residential node in Clash Party / Clash Verge Rev / Mihomo, verifies the proxy chain for protected destinations before forwarding, routes other public traffic according to the configured Mihomo rules by default, re-checks `claude.ai/cdn-cgi/trace`, and fails closed when the node, mode or egress doesn't match. It ships with a SwiftUI control panel, per-project XNU Seatbelt sandbox profiles (daily / strict / paranoid), route auditing for 35 Claude/KYC/telemetry domains, one-click Mihomo YAML/JS anti-split override generation, 48-hour exit history with post-reset IP collision alerts, active negative probing (direct UDP/53 DNS, STUN, IPv6), redacted Markdown diagnostic reports, trash-based data cleanup, a Shadowrocket config generator, and a read-only GitHub Release update checker. No third-party dependencies; requires macOS 13+, Python 3.9+, and a running Mihomo core. README and UI are in Chinese.
