# Claude 专属通道 v3.54 交接与验收记录

本机安装包路径为 `outputs/Claude专属通道-v3.54-mihomo.dmg`。Git 忽略 DMG 文件。对外分发的签名、公证和源码条件见下文。

## v3.54 交叉审计全量收口验收（Build 354）

- **交付内容**：
  - **`[C-1]` `.claude.json` 锚定 `$HOME` 根目录**：`claude_paranoid.sb` 与 `claude_desktop.sb` 改用 `^(regex-quote (param "HOME_DIR"))/[.]claude[.]json([-.~][-A-Za-z0-9_.~]*)$`，真实 `sandbox-exec` 断言根目录 `.claude.json.tmp.1`/`.lock`/`~` 可写、`~/Library/LaunchAgents/.claude.json.plist` 与 `~/SubDir/.claude.json.tmp` 严格 `EPERM`。
  - **`[Low-6]` 字节码零写入密封**：`engine/channel.py` 与 `daemon/claude_ip_guard.py` 顶部导入前设置 `sys.dont_write_bytecode = True`，不带 `-B` 调用后 `.app` 内无 `__pycache__`，`codesign --verify --deep --strict` 持续通过。
  - **`[H-4]` `policy_evidence` 动态端口注入**：只读浅拷贝注入实时 `active_listeners`（离线回退 `channel_config.json` 的 `reserved_ports`），`guard on` 同步注入 `_service_ports`，消除 `guard-network.sb` 35 行误报 `warn`。
  - **`[H-1 / M-4 / M-5 / Low-2]` HTTP 反走私与全周期连接管控**：`handle_http` 严格 RFC 9110 请求行/头名/CTL/`obs-fold` 校验、封死 `Connection: content-length/transfer-encoding/host` `CL.0` 走私、单条 ASCII 十进制 `Content-Length <= 64 MiB` 规范重写、提前 EOF 中止与 60s 读响应超时；`handle_conn` 全周期持 `writer` 于 `STATE["tunnels"]`、单一 15s `deadline` 覆盖首字节 + `lsof` + 协议握手、严格 `1 <= port <= 65535`。
  - **`[H-2 / H-3 / H-5 / H-6 / M-2 / M-3 / M-8 / Medium-1..3 / Low-1..3]` 守护与同步强健性**：守护自动跟随提前写锁、静态快照排除 `tz_valid` 并清理残留 `bound_ip`；`transition.json` 25s TTL + `seq` + `op` 枚举 + macOS 启动时间强校验、守护双采样防 TOCTOU 误杀、`try_follow` 避让切换窗口与全量路由校验、`cmd_switch` 校验节点并保留同节点时区线索、`verify_loop` 发布前复核、`cmd_port` 失败完整回滚重启旧端口桥与守护同步；JSONC 支持 BOM / 纯注释 / 重复键清理、`originals/settings.json` `realpath` 键与先写 journal、各恢复流程逐项隔离与回滚；跨进程 `.guard-sync.lock` + 桥单消费者 `latest-wins` 同步 + `profile` 触发同步。
  - **`[H-7 / M-1 / M-6 / M-7 / M-9 / M-10 / Low-5 / L-1]` SwiftUI TSan 零竞态、只读零落盘与流式巡检**：`ChannelStore` 以 `NSLock` 保护的 `LockedBuffer` + `DispatchSourceRead` 消除 TSan Data Race（`swiftc -sanitize=thread` 实测零告警），`callSetup` 异步写 `stdin`，补全 `settingMutationIds`/`mutationSeq` 与 4 处 `result.errorText`；`claude-pasteboard` 限制 TIFF 解码像素上限（单边 `<= 16384`，总像素 `<= 32M`）；`doctor`/`diag_report` 传 `persist=False`，`mihomo._load_secret` 只读零落盘；`_scan_probe_symbols` 1 MiB + 64B 流式滑窗、`_read_asar_tree` 对齐校验与 `RecursionError` 捕获；`selftest.py` 与 `_CLEAN_IDE_SB_PROBE` 补齐 `HIDIdleTime` 断言。
- **构建、单测与只读挂载校验**：
  - 普通模式与 `CLAUDE_GUARD_DRYRUN=1` 两种模式下 **181 项单元测试全部通过**（含 `tests/test_v354.py` 全量回归与真核 Seatbelt 实测）；
  - 本机 ad-hoc 签名 + Hardened Runtime，DMG SHA-256 为 `beca46592b82222e3da3515783b8b62651adaa6f4d25f7b7889890ec4c7922be`，已通过 `codesign --verify --deep --strict`、不带 `-B` 字节码零写入验签、`claude-pasteboard` 签名与 `PNG OK`、`hdiutil verify` 及只读挂载验证（v3.54 / Build 354、隔离原生 `--selftest` 3 项沙盒全 `ok`）。

## v3.53 全仓审计收口与 XNU 内核加固验收（Build 353）

- **交付内容**：
  - **High 级收口（H1–H5）**：修复 `group_now(cfg, secret=None)` 参数签名与 `.settings.lock` 锁内原子提交，`save_cfg()` 返回与 `load_cfg()` 一致的规范化快照，`cmd_switch` 切至未核验节点返回非零退出码 `1`；`verify_loop` 发现节点漂移后在候选探测前立即置 `ok=False`、关闭全部既有隧道并作废客户端证据；引入带同 UID 活进程校验与 `<=12s` TTL 的 `transition.json` 过渡窗口，端口更换（失败自动回滚）与手动换绑期间守护保持 Fail-Closed 但暂缓 `stop_sessions()`；收紧 `handle_http`（拒非 `http://`、`Transfer-Encoding` 与 HTTP 流水线，重建 `Host` + `Connection: close`，单次请求 `write_eof()`）与 SOCKS5（校验 `0x00` 方法、`RSV == 0x00`、15s 握手总超时）；实现 IDE `settings.json` JSONC 注释/尾逗号无损更新，且单个损坏 IDE 配置在守护中隔离跳过。
  - **XNU 内核沙盒 3 项加固**：全部 5 套 `.sb` 阻断 `SYS_gethostuuid (142)` 与 `IOHIDSystem` `HIDIdleTime`；`claude_paranoid.sb` 与 `claude_desktop.sb` 补齐 `~/.claude.json.tmp.*` 原子写临时文件放行。
  - **Medium / Low 收口（M1–M15 / L2–L5）**：`cmd_status` 纯只读、`lookup_ip_geo` 严格校验返回 IP 与 `persist=False` 零落盘、`guard off` 原子停用标记防迟到同步写回、`desktop_client` 严格解析 16 字节 Electron ASAR 树并扫描 `umber-finch.bin` 及原生探针符号、`policy_evidence` 核验 `guard-network.sb` 正文、`DEFAULTS["node_allow"]` 纳入 `US-PC-Elite|PC-Elite`、`claude-pasteboard` 限制 32 MiB 并预分配缓冲；SwiftUI `ChannelStore` 分流 `stdout`/`stderr` + 25s 超时、`mutationSeq` 屏蔽过期状态回写、清理前快照失败中止删除、终端代理复制补齐 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`、`SingletonLock` 校验 Chrome 进程路径。
- **构建、单测与只读挂载校验**：
  - 隔离环境下 **172 项单元测试全部通过**（含 `tests/test_v353.py` 全部 H1–H5 / M2–M14 / 3 项 XNU 真核测试）；
  - 本机 ad-hoc 签名 + Hardened Runtime，DMG SHA-256 为 `518ff99ca9dd6de535d12693e86d36b7e8be0cf5ed8c429745c35932846f094e`，已通过 `codesign --verify --deep --strict`、`claude-pasteboard` 签名校验、`hdiutil verify` 及只读挂载验证（v3.53 / Build 353、`PNG OK`、5 套随包 `.sb` 阻断 `gethostuuid`/`pcblist_n`/`HIDIdleTime`/`localtime`、原生 9 项 `--selftest`）。

## v3.52 热修验收（Build 352）

- **热修内容**：
  - 解耦 `daemon/claude_ip_guard.py` 中 `PolicyState` 的静态配置快照与运行时动态 `effective_tz`（使用独立浅拷贝排除派生 `tz` 比较），`check_route()` 核验通过后同步写入 `state.json` 并仅平滑更新 `channel_config.json` / `settings.json`，彻底消除跨时区自动跟随时触发 `lock('正在应用通道配置')` 循环振荡；放宽 `user_sessions()` 中 `/bin/ps` 超时至 8 秒。
  - `engine/channel.py` 的 `apply_bridge_verification()` 在写入短暂 `ok=False` 状态时，对同一 `(group, bound_node)` 保留最近已核验的 `last_colo` / `last_ip_tz` / `last_ip_org`，`resolve_tz()` 在 `auto` 模式下沿用同节点线索避免重核验瞬间时区回跳。
- **构建、单测与挂载校验**：
  - 隔离环境下 **165 项单元测试全部通过**（新增 `tests/test_v352.py` 2 项回归测试，完整复现 `tz=America/New_York` + `colo=LAX` 多轮守护与桥交互不重锁场景）；
  - 本机 ad-hoc 签名 + Hardened Runtime，DMG SHA-256 为 `5079b779d60db8ce0441c445b8fa35b66cd5a185f3106b26066e6321888252eb`，已通过 `codesign --verify --deep --strict`、`hdiutil verify` 及只读挂载验证（v3.52 / Build 352、`PNG OK`、9 项原生 `--selftest`）。

## v3.51 正式版验收（Build 351）

- **交付内容**：
  - 全部 5 套 Seatbelt 沙盒规则新增 `(sysctl-name-prefix "net.inet.tcp.pcblist")` 与 `(sysctl-name-prefix "net.inet.udp.pcblist")`，阻断沙盒进程直接枚举内核 TCP/UDP 监听端口表；
  - `cmd_open_desktop` 与守护拉起 `Claude.app` 时通过进程级 `NSArgumentDomain` 参数（`-AppleLocale en_US`、`-AppleLanguages (en-US)`、`--lang=en-US`、`--webrtc-ip-handling-policy=disable_non_proxied_udp`）使 `CFLocaleCopyCurrent()` 与 `TZ` 保持一致；
  - `verify()` 新增按出口 IP 本地缓存的代理链校验 `ipinfo.io/json` GeoIP 时区查询（失败静默回退 `colo_to_tz(colo)`，绝不误锁通道），`resolve_tz` 按 `ip_tz > colo_tz > saved_tz` 解析；新增 `follow_group_switch`（默认开启，可经 `follow-switch on|off` 或面板开关），在 Clash 策略组切至合规美国家宽节点并通过全量核验无撞旧 IP 时自动跟随绑定并秒级同步 `channel_config.json` 与 `settings.json` 中的 `TZ`（机房、非美或直连节点严格 Fail-Closed 锁死）；
  - 全部 CLI / 沙盒 / 守护入口显式注入 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`，停用守护及 `repair` 可完整还原；
  - 在「安全自检」与 `doctor` 新增 `desktop_client` 只读巡检项，检查 `/Applications/Claude.app` 版本及 `app.asar` 头部索引是否含 `umber-finch.bin`。
- **构建与签名**：本机 ad-hoc 签名 + Hardened Runtime，DMG SHA-256 为 `f01e394b6c1bfc025fd1ef7879b5072b818c433ecfd1c7986fba5825c6b1afcc`。已通过 `codesign --verify --deep --strict`、`claude-pasteboard` 签名校验、`hdiutil verify` 与只读挂载版本号核对（v3.51 / Build 351）。
- **全量单测与挂载隔离实测**：
  - 隔离临时目录下 `/usr/bin/python3` 运行 163 项单元测试全部通过（在 v3.50 157 项基础上新增 `tests/test_v351.py` 6 项测试，实测 5 套沙盒 `pcblist*` `EPERM`、CoreFoundation `CFLocaleCopyCurrent()` 对齐、GeoIP 缓存与降级、家宽自动跟随与即时同步、非必要流量开关还原及 `umber-finch.bin` 只读巡检）；
  - 只读挂载 DMG 隔离实测全部 5 套规则阻断 `pcblist*` 与 `/private/etc/localtime`，空配置原生 `ClaudeChannel --selftest` 返回 1，本地回环模拟控制器下原生 `ClaudeChannel --selftest` 返回 0（全部 9 项：7 `ok` + 1 `off` + 1 `na`）。

## v3.50 正式版验收（Build 350）

- **交付内容**：
  - 代理目标分类、第三方公网 MCP 分流策略（受保护服务强制逐连接代理链核验，拒绝所有本地与私网地址字面量）；
  - 守护沙盒档位同步（默认 `strict`，保留桌面子目录与日常项目读写、支持自定义截图目录、MCP 包缓存及原生 `claude-pasteboard` PNG 读图工具）；
  - 五套 Seatbelt 规则统一阻断直接读取 `/private/etc/localtime` 与 `/etc/localtime`，同时保持 `/usr/share/zoneinfo` 与 `/private/var/db/timezone` 可读；
  - 出口 `colo` ↔ IANA 时区自动对齐模式（`tz_mode: "auto" | "manual"`，手动跨区不一致在状态、自检与面板告警），守护写入 `~/.claude/settings.json` 与终端导出命令同步包含 `TZ`、`LANG`、`LC_ALL` 并在停用守护 / `repair` 时干净还原；
  - 全新配置初始化在 `30000–59999` 随机分配空闲高位回环端口（已有 `config.json` 升级保持原端口兼容），新增 `port [--randomize | --set <1024-65535>]` 命令与面板一键换端口，自动平滑重启运行中通道桥、同步守护配置与 `settings.json`，并在专用 Chrome 仍停留在旧端口/旧时区时触发重启提示。
- **构建与签名**：本机 ad-hoc 签名 + Hardened Runtime，DMG SHA-256 为 `06a89958f41b6b989b04428186983b113d76df5450ffb42cc141c0469c79c9d0`。已通过 `codesign --verify --deep --strict`、原生剪贴板工具签名校验、`hdiutil verify` 与只读挂载包版本号校验（v3.50 / Build 350）。
- **全量单测与挂载隔离实测**：
  - 隔离临时目录下 `/usr/bin/python3` 运行 157 项单元测试全部通过（含原有 142 项及 v3.50 新增 15 项）；
  - 只读挂载 DMG 后实测：原生 `claude-pasteboard --selftest` 输出 `PNG OK`；全部 5 套随包 `.sb` 规则均拦截 `/etc/localtime`、`/private/etc/localtime` 及 `readlink` 且 `TZ=America/Los_Angeles` 正常解析为 `PST/PDT`；
  - 空配置运行挂载包 `ClaudeChannel --selftest` 返回 1（3 项沙盒均 `ok`，未绑定时正确 fail-closed）；
  - 在本地回环模拟 Mihomo 控制器、SOCKS5、本地自签 TLS 服务与真实挂载桥下运行 `ClaudeChannel --selftest` 返回 0（7 项 `ok` + CLI 接管 `off`，`colo=LAX` 自动对齐 `America/Los_Angeles`，监听高位端口 `44844`）；实测手动时区跨区告警、切回自动模式及运行中通道桥 `port --randomize` 平滑迁移（`44844 → 34573`），测试完成后完整卸载并清理临时目录，未触碰本机真实 Mihomo、绑定与后台服务。
- **剩余注意**：本机安装包为 ad-hoc 签名；真实住宅节点出口、实际 Claude Code 的 `Ctrl+V` 贴图交互与 Chrome 重启提示体验待用户在真实会话中复验。

## 历史发布内容

- v3.40（构建号 340）：
  - **2026.12 核实版分流、KYC 与遥测对齐**：`CLAUDE_DOMAINS` 由 27 项扩充至 35 项（新增 `yoti.com`、`siftscience.com`、`intercomassets.com`、`intercom-messenger.com` 与 `clau.de`、`claude.app`、`claude.dev`、`claude.site`）；小火箭模板（`cmd_conf`）补齐 `datadoghq.com`/`usefathom.com` 遥测 `REJECT`、官方生态域、KYC/反欺诈/客服域与 3 条 Anthropic 官方 IP 段（`no-resolve`，置于内网/CN 规则前）。严守红线，排除 `34.8.0.0/16` 与 `fcmtoken.googleapis.com`。
  - **Mihomo / Clash 防分裂覆写生成器（`engine/clash_override.py`）**：新增 CLI `override [--format yaml|js|json] [--group <组名>]`，严格校验组名防 YAML/JS 注入与保留策略名，包含遥测 `REJECT`、QUIC `UDP/443 REJECT`、全量核实版锁组与 3 条官方 IP 段；在「接入向导」「节点换绑」和「规则监控」页提供一键复制入口。
  - **出口 48h 历史与清理前 IP 快照碰撞告警（`engine/exit_history.py`）**：以 `0600` 持久化 48 小时出口 IP/地区滑窗，数据清理前（及 CLI `reset-snapshot`）自动写入 `pre_reset_exits.json`；`status` / `verify` / `checks` 检测 `post_reset_ip_collision`，界面顶部与各相关分栏展示 48h 稳定性与撞旧 IP 强告警，支持换节点后确认清除快照。
  - **主动负向探测与脱敏 Markdown 诊断报告（`engine/negative_probe.py`、`engine/diag_report.py`）**：纯标准库 `socket` 并发探测直连 UDP/53 DNS（`1.1.1.1:53`）、20B RFC 5389 STUN 与公网 IPv6 可达性（超时 ≤1.8s，区分已阻断/存在暴露/未检测）；CLI `report [--markdown|--json]` 汇总 8 大维度并自动遮盖 IP 中段、路径用户名与密钥，在「安全自检」页一键复制。
  - **废纸篓清理与轻量 GitHub Release 检查（`DataWipeView.swift`、`engine/update_check.py`）**：数据清理默认移至 macOS 系统废纸篓（清空前可反悔，保留二次确认彻底删除）；新增只读 GitHub Release 检查（6h 本地缓存，不自动静默安装）。
- 对外版本以用户的 v3.30 为基线，小改动按 0.01 递增。
- v3.32 最多等 8 秒让 Mihomo 完成拨号并登记连接。全量核验对关闭或到期仍无代理链的探测重试一次。连接仍须实际命中绑定策略组和节点后才能通过。
- v3.3.2 在换绑失败后尝试恢复切换前的选择，并直列阻塞的域名。若仅 Stripe 未通过，需新版运行桥才能显式仅换绑 Claude；付款仍由逐连接核验约束。
- v3.3.1 将规则监控的五分钟流量图改为两条曲线，并按可用宽度排列筛选、搜索和排序控件。首次探测 Python 改在后台执行，避免窗口初始化过程中同步等待子进程。
- v3.3.0 在「安全自检」加入规则与目录、客户端连接和组件版本。选择具体项目后，「项目权限 → 运行诊断」也会比较生效规则与随包基线。旧版「七项核验」保留独立入口。
- v3.2.0 新增「项目权限」，可按项目启用外置 Git 元数据只读访问、Ego Lite、登录钥匙串写入和固定 TCP 回环端口。保存或撤销后，重新启动受守护沙盒保护的 Claude Code / IDE 进程以应用权限。
- `doctor --json --project <目录>` 与权限页「运行诊断」共用诊断逻辑，检查控制器、桥、三域名实际代理链、Git 索引与历史、钥匙串、Ego Lite 和本机端口。
- 「接入本机 Mihomo」向导支持 Clash Party 自动发现、Clash Verge Rev 的本机 HTTP 外部控制器，以及手动连接 Unix socket。
- 用户在自己的 Mihomo 客户端选定节点。向导验证 `claude.ai`、`api.anthropic.com` 和 `js.stripe.com` 的实际代理链后保存设置。HTTP 控制密钥按端点存入 `~/.config/alma/claude-channel/.controller_secret`，文件权限为 `0600`，目录为 `0700`。CLI / IDE 接管由用户在启动中心开启。
- 修正规则监控把其他代理组判为合规的问题。桥在转发请求前核对连接的策略组和节点。核心断开时关闭已有隧道并拒绝新连接，通过重新核验后恢复。保护适用于经过专属通道的流量。
- v3.1.1 修正 HTTPS 路由审计。前置规则和后续确定匹配指向同一组时，面板显示可确认的目标。前置规则可能改变目标时，面板标为「待核验」。本机规则实测 24 条符合预期、2 条仅观察。

## 产物与复验

- 适用于 Apple Silicon Mac、macOS 13 及以上。需要 Python 3.9 或更新版本，应用支持 Homebrew、python.org 和已安装的 Apple 开发工具提供的解释器。
- 构建清单安装本项目的引擎、独立 Mihomo 守护、包装器、自检、原生剪贴板工具和五份沙盒规则。旧版 `_upstream_guard.py`、`original_ide.sb.tmpl`、参考探针和开发机工作台工具均不在清单内。

### v3.40 本机验收

- 构建号 340，DMG 文件为 `outputs/Claude专属通道-v3.40-mihomo.dmg`（SHA-256：`47be89160f5213063d76e75c9fe901965b3acc21da274ee2049227322f352dc2`）。142 项回归测试全部通过，DMG 完整性与只读挂载后应用严格签名校验（`codesign --verify --deep --strict`）均通过。
- 在完全隔离的临时配置与状态目录中，从只读挂载包实测：
  - `override --format yaml|js|json`（54 条规则，非法组名与保留名 `DIRECT` 拒绝）；
  - `conf` 输出 2026.12 核实版小火箭模板（不含 `34.8.0.0/16` 与 `fcmtoken.googleapis.com`）；
  - `probe --json` 并发实测耗时约 `0.57s`，准确区分 UDP/53、STUN、IPv6 的暴露与阻断态；
  - `exit_history` + `reset-snapshot create/status/clear` 完整触发并解除 `post_reset_ip_collision`；
  - `report --markdown` 输出全部 8 个章节并验证 IP 中段、路径用户名与令牌脱敏；
  - `check-update --json` 只读拉取 GitHub Release 并验证二次请求命中 6 小时本地缓存；
  - 原生二进制 `--selftest` 正常解码输出 7 项核验。

### v3.32 本机验收

- 构建号 334，DMG SHA-256 为 `9b96e47a8188e2f12b57e246ea37ff9bdc25f74b7f5c7c49e9e6666158114abc`。89 项回归测试、DMG 完整性、只读挂载和应用严格签名校验通过。
- 在隔离的 Mihomo v1.19.34 上，从挂载包执行真实换绑。3 秒多才登记的 Claude 连接通过，API 首次拨号超时后重试通过，错组 Stripe 未发送 HTTPS 请求且换绑回退。在隔离配置中前置 `DOMAIN,js.stripe.com,Claude` 后，三域通过并保存新绑定。
- 本机 Clash Party 的 `stripe.com → ChatGPT` 来自订阅「守候双源完整配置」。本机可在该订阅现有的规则覆写 `prepend` 中加入 `DOMAIN,js.stripe.com,Claude`，并放在订阅通用规则之前。需要多台设备一起使用时，可在 Sub-Store 生成的完整配置里调整优先级。

### v3.31 本机验收

- 构建号 333，DMG SHA-256 为 `2d86b7b45941fc1cdff9a2ba348968127f50834f8eb46ffc676147bca3f10d7f`。88 项回归测试通过。DMG 校验、只读挂载、应用严格签名校验及包内版本诊断通过。
- 本机当前选择的节点通过 `claude.ai` 和 `api.anthropic.com` 的实际代理链核验。`js.stripe.com` 的代理链与绑定目标不符。运行中的桥与新版代码指纹不一致，显式仅换绑 Claude 前需先在换绑页更新并重启通道。

### v3.3.2 本机验收

- 构建号 332，DMG SHA-256 为 `145fc9a8779b3f61564bcac67e63b25828b8ae50210c9531e3f780e8435974d0`。88 项回归测试通过。DMG 校验、只读挂载、应用严格签名校验与构建包对照通过。
- 使用隔离控制器、TLS 探测服务和挂载包的真实桥，验证了全量换绑遇 Stripe 走错组时回退，显式仅换绑后 Anthropic API 获准建连而 Stripe 仍被拒绝，以及三域名均通过时正常保存。前两项从 SwiftUI 节点换绑页实际操作验证。
- 本机真实 Clash Party 的当前候选已通过 `claude.ai` 和 `api.anthropic.com`，`js.stripe.com` 仍走 `ChatGPT`。当前已运行的背景桥来自旧版持久化路径，需要在新版中更新并重启，才能仅换绑。此次验收使用隔离配置，未改动真人使用的绑定和分流。

### v3.3.1 本机验收

- 本机 ad-hoc 构建 331，DMG 的 SHA-256 为 `d24185ce3867872bf37f2c343cd312feac4295cb3b76635a9e92b3c79d7cc622`。只读挂载校验和应用严格签名校验通过。挂载包连续三次正常启动，85 项已有回归测试通过。
- 使用隔离的五秒采样数据，在实际窗口核对两条曲线、分钟刻度、切换「已命中」、输入搜索以及清除搜索。以同一规则监控视图分别验证 590 和 910 点宽度，控件在较窄区域自动换到两行，在较宽区域保持单行。

### v3.3.0 本机验收

- 安装包 SHA-256 为 `c50891fb4dca41a22f5aa5746fe012fc7f566c5787298612cbc47a4981de423c`，构建号 330。85 项回归测试通过。挂载包内应用通过严格签名校验，运行资源逐字节对应本工作树。本包为启用 Hardened Runtime 的本机 ad-hoc 构建。
- 使用挂载包的引擎与本地 HTTPS 测试服务，分别让真实签名的 Claude Code 与专用 Chrome 建立连接。两次均只出现对应客户端的近期观测；本机缺少 Claude Desktop，桌面端归属由回归用例覆盖。过短且来不及确认进程归属的连接可能没有记录。
- 用实际安装的旧规则测量，`Documents` 和 `Downloads` 均显示当前可读写、随包全量隔离规则均受限。配置文件在两者下均受限。探测限于路径本身的 Seatbelt 数据访问决定。
- 独立临时运行时中更换磁盘代码后，组件页保留运行中进程的启动指纹，单独报告磁盘副本的差异。本机原有桥和守护未上报新版指纹，诊断将运行身份列为未知。已从挂载后的 SwiftUI 窗口验证目录对照、三项未观测状态、组件版本、刷新、旧七项核验及进入项目权限页。

### v3.2.0 本机记录

- v3.2.0 修复包 SHA-256 为 `736bec5db854824ffac8f9585df3e61d9c7e9d72124cfe3a848b1f0ef278d9b8`。应用为 arm64，采用 ad-hoc 签名并启用 Hardened Runtime。
- 51 项回归测试通过。DMG 校验通过，只读挂载后的应用通过 `codesign --verify --deep --strict`，与构建目录逐字节一致。
- 使用独立 Mihomo、测试节点和仅在临时测试进程中信任的本地 TLS 证书，验证了 SOCKS5 成功传输、切换模式后关闭已有 HTTP 隧道、恢复规则模式后重新核验。挂载后的 CLI 验证了控制器认证、失效上游下的 HTTP 与 SOCKS5 拒绝、项目端口授予和撤销、诊断及守护演练。在无可用出口的测试配置中，原生 `--selftest` 输出七项结果并返回失败。
- 挂载后的 SwiftUI 窗口显示通道停用并禁用三个启动入口和复制代理按钮。小火箭分享默认关闭；开启后，会话地址的 GET 和 HEAD 返回 200，错误路径返回 404，POST 返回 405。离开页面后，同一端口拒绝连接。
- 在本机真实 Clash Party 特权服务模式下，挂载包的接入向导已找到 Mihomo `v1.19.34`、混合端口 `7890` 和 30 个可选策略组。`claude.ai` 和 `api.anthropic.com` 通过实际代理链核验。`js.stripe.com` 命中 `ChatGPT` 组，与绑定的 `Claude` 组不符，三域名整体验证被拦截。本机未安装 Claude Desktop，实际桌面启动待验证。
- 用只读挂载包刷新本机 `checks --json`，`ide_sandbox` 和 `telemetry` 均为 `ok`。自检使用已安装的旧版 IDE 规则，未指定 IDE 时复用专属通道端口。六个域名由本机 Clash Party 当前配置的前置 `REJECT` 执行，原有 49,580 条运行规则的相对顺序经核对保持一致。其他机器需核对各自的 Mihomo 规则。

### v3.32 构建与复验命令

```bash
bash build.sh
hdiutil verify 'outputs/Claude专属通道-v3.32-mihomo.dmg'
codesign --verify --deep --strict 'build/Claude 专属通道.app'
shasum -a 256 'outputs/Claude专属通道-v3.32-mihomo.dmg'
```

### 修复前安装包的历史记录

旧 v3.2.0 安装包的 SHA-256 为 `8a3788bae9da4f1be760ca8f27117e18150e9b942e7a6a9ed4ce536a68d31336`。下列记录来自该包和更早版本。旧 v3.2.0 通过了 DMG 校验和挂载后签名检查，实时诊断确认工作台的 Git、Ego Lite 和登录钥匙串访问可用。`claude.ai` 和 `api.anthropic.com` 命中绑定代理链，`js.stripe.com` 实测与绑定不符。XNU 验证了项目隔离与撤销对新进程生效。

在挂载后的 SwiftUI 应用中，用临时项目验证了选择目录、拒绝保留代理端口、保存 TCP 回环授权、显示实时诊断和撤销授权。保存后只有该项目的新沙盒进程可连接测试端口，撤销后该项目的新进程也被拦截。应用自检通过 5 项，另 2 项因未安装 Claude 桌面版而不适用。旧 Stripe 自检收到 HTTP 200，表示目标可达。`doctor` 会进一步检查该连接的策略组和节点是否符合绑定。

v3.1.1 已验证 Clash Party 自动发现，独立 Mihomo 的 HTTP 和 Unix 控制器、错误密钥、钥匙串凭据在 LaunchAgent 中解锁、核心停机与恢复，以及同一节点挂在错误策略组时的拒绝。通过打包后的 SwiftUI 向导验证了三域名通过时可保存，以及 Stripe 走错组时显示实际组并隐藏保存。保存与启动由隔离的真实 LaunchAgent 验证。

Clash Verge Rev 上的接入入口按其文档设计。本机验证使用独立 Mihomo，发布说明可标注 Verge Rev 客户端实机待验。可在 Verge Rev 开启「外部控制」后用回环地址、控制密钥，以及指向同一策略组的三域名规则复验。

## 对外发布条件

1. 先审阅并提交本次源码、测试及运行所需的新增文件。从该提交重新构建，记录提交哈希、DMG 的 SHA-256，再给同一提交打标签。
2. 本机构建使用 ad-hoc 签名与 Hardened Runtime。设置 `SIGN_IDENTITY` 为有效的 Developer ID Application 身份可签名应用及磁盘映像。再设置 `NOTARIZE_PROFILE` 为 `notarytool` 已配置的凭据名称，可提交公证并装订、验证 DMG 票据。对外发布应核验最终签名与票据。
3. `upstream-ref/` 和 `engine/profiles/reference/` 保留了第三方来源材料，仓库未提供再分发许可。构建按清单排除这些目录，Desktop 和 Updater 使用本项目的资源访问规则。公开源码及其历史前，应核对其中参考资料和衍生代码的权利。
4. 使用自带订阅在目标机器上重新验证实际代理链。Ego Lite 在宿主浏览器进程中运行，项目授权应与使用需求一致。
