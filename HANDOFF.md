# 给 Alma 的发布交接 · Claude 专属通道 v3.1.1

请将当前工作区里的 v3.1.1 源码和 DMG 发布到用户指定的 GitHub 仓库。这份工作区暂未配置 Git remote。发布资产在 `outputs/Claude专属通道-v3.1.1-mihomo.dmg`，Git 会忽略该文件。把它作为 GitHub Release 附件上传。

## 发布内容

- 「接入本机 Mihomo」向导支持 Clash Party 自动发现、Clash Verge Rev 的本机 HTTP 外部控制器，以及手动连接 Unix socket。
- 用户在原客户端使用自己的订阅并选定节点。应用读取实际的混合端口和策略组。验证 `claude.ai`、`api.anthropic.com` 和 `js.stripe.com` 的实际代理链后，保存设置并启动专属通道。HTTP 控制密钥存在 macOS 钥匙串，可选的 IP 防漏守护仍通过启动中心开启。
- 修正规则监控把其他代理组判为合规的问题。桥在转发请求前核对连接的策略组和节点。核心断开时关闭已有隧道并拒绝新连接，通过重新核验后恢复。保护适用于经过专属通道的流量。
- v3.1.1 修正 HTTPS 路由审计。前置规则和后续确定匹配指向同一组时，面板显示可确认的目标。前置规则可能改变目标时，面板标为「待核验」。本机规则实测 24 条符合预期、2 条仅观察。

## 产物与复验

- 推荐 Release 标签 `v3.1.1`。适用于 Apple Silicon Mac、macOS 13 及以上，并需要可用的 `/usr/bin/python3`。包使用 ad-hoc 签名。
- 当前 DMG 的 SHA-256 为 `50d621170d329ff13071cd9ef605c99e13731c78260292f7d7ebdf77f803675e`。如重新构建，在 Release 描述里使用新产物的校验值。

```bash
bash build.sh
hdiutil verify 'outputs/Claude专属通道-v3.1.1-mihomo.dmg'
codesign --verify --deep --strict 'build/Claude 专属通道.app'
shasum -a 256 'outputs/Claude专属通道-v3.1.1-mihomo.dmg'
```

已验证 Clash Party 自动发现，独立 Mihomo 的 HTTP 和 Unix 控制器、错误密钥、钥匙串凭据在 LaunchAgent 中解锁、核心停机与恢复，以及同一节点挂在错误策略组时的拒绝。运行了打包后的 SwiftUI 向导，核验三域名通过时可保存，Stripe 走错组时会显示实际组并隐藏保存。保存与启动由隔离的真实 LaunchAgent 验证。挂载后的 DMG 通过签名校验，资源里只有应用资源和程序，没有本机配置、订阅或运行数据。

Clash Verge Rev 上的接入入口按其文档设计。本机验证使用独立 Mihomo，发布说明可标注 Verge Rev 客户端实机待验。可在 Verge Rev 开启「外部控制」后用回环地址、控制密钥，以及指向同一策略组的三域名规则复验。

## 公开发布前核对来源

`SPEC.md` 记载 `upstream-ref/` 来自已安装原版应用的资源，`daemon/_upstream_guard.py` 是其中的脚本副本，构建会将守护脚本和沙盒资源带进 DMG。当前仓库未记录这些原版资源的再分发许可。发布源代码或附件前，请核对这些文件的授权是否覆盖计划中的发布范围，并在仓库里保留相应许可和署名。
