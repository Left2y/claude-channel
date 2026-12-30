#!/bin/bash
# 构建「Claude 专属通道」（mihomo 版）的 .app 和 DMG
set -euo pipefail
cd "$(dirname "$0")"

APP_NAME="Claude 专属通道"
BUNDLE_ID="app.alma.claude-channel-1to1"
VERSION="3.54"
umask 022
BUILD="build"
DMG_NAME="Claude专属通道-v${VERSION}-mihomo.dmg"
DMG="outputs/$DMG_NAME"
if [[ -n ${NOTARIZE_PROFILE:-} && -z ${SIGN_IDENTITY:-} ]]; then
  echo "公证构建需要同时设置 SIGN_IDENTITY" >&2
  exit 2
fi

echo "==> 1/6 准备构建目录"
mkdir -p "$BUILD" outputs
exec 9>>"$BUILD/.package.lock"
/usr/bin/lockf -s 9
WORK=$(mktemp -d "$BUILD/.package.XXXXXXXX")
trap 'rm -rf "$WORK"' EXIT
APP="$WORK/$APP_NAME.app"
RES="$APP/Contents/Resources"
mkdir -p "$RES/tools" "$APP/Contents/MacOS" "$RES/profiles" "$RES/daemon/profiles"

echo "==> 2/6 编译界面"
swiftc -parse-as-library -O -target arm64-apple-macos13.0 \
    -o "$APP/Contents/MacOS/ClaudeChannel" \
    App/*.swift App/Views/*.swift

swiftc -O -target arm64-apple-macos13.0 tools/claude_pasteboard.swift -o "$RES/tools/claude-pasteboard"
install -m 755 tools/osascript "$RES/tools/"

echo "==> 3/6 图标"
swiftc -O -o "$WORK/makeicon" tools/makeicon.swift
ICON="$WORK/icon-1024.png"
"$WORK/makeicon" "$ICON" >/dev/null
ICONSET="$WORK/AppIcon.iconset"
mkdir -p "$ICONSET"
for s in 16 32 128 256 512; do
  sips -z $s $s "$ICON" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  d=$((s*2))
  sips -z $d $d "$ICON" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
cp "$ICON" "$ICONSET/icon_512x512@2x.png"
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"

echo "==> 4/6 资源（引擎 + 沙盒 + 守护）"
install -m 755 engine/channel.py "$RES/"
install -m 644 engine/{bridge_policy,mihomo,project_permissions,doctor,client_evidence,policy_evidence,runtime_evidence,clash_override,exit_history,negative_probe,diag_report,update_check}.py "$RES/"
install -m 644 engine/profiles/claude_{daily,strict,paranoid}.sb "$RES/profiles/"
install -m 755 engine/profiles/selftest.py "$RES/profiles/"
install -m 755 daemon/{claude_cli_sandbox.sh,claude_ip_guard.py} "$RES/daemon/"
install -m 644 daemon/profiles/claude_{desktop,updater}.sb "$RES/daemon/profiles/"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleDevelopmentRegion</key><string>zh_CN</string>
  <key>CFBundleName</key><string>$APP_NAME</string>
  <key>CFBundleDisplayName</key><string>$APP_NAME</string>
  <key>CFBundleExecutable</key><string>ClaudeChannel</string>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>354</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSAppleEventsUsageDescription</key><string>用于在终端打开 Claude Code 和按需同步系统时区</string>
  <key>NSLocalNetworkUsageDescription</key><string>用于在局域网内向手机 Shadowrocket 提供分流配置扫码导入</string>
</dict></plist>
PLIST

echo "==> 5/6 签名"
ENTITLEMENTS="$WORK/entitlements.plist"
plutil -create xml1 "$ENTITLEMENTS"
plutil -insert 'com\.apple\.security\.automation\.apple-events' -bool YES "$ENTITLEMENTS"
SIGN_ARGS=(--force --options runtime --entitlements "$ENTITLEMENTS")
if [[ -n ${SIGN_IDENTITY:-} ]]; then
  codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$RES/tools/claude-pasteboard"
  codesign "${SIGN_ARGS[@]}" --timestamp --sign "$SIGN_IDENTITY" "$APP"
else
  codesign --force --options runtime --timestamp=none --sign - "$RES/tools/claude-pasteboard"
  codesign "${SIGN_ARGS[@]}" --timestamp=none --sign - "$APP"
  echo "本机构建使用 ad-hoc 签名。对外分发需要 Developer ID 签名与 Apple 公证。"
fi
codesign --verify --strict "$RES/tools/claude-pasteboard"
codesign --verify --deep --strict "$APP"

echo "==> 6/6 DMG"
STAGE="$WORK/dmg"
mkdir "$STAGE"
ditto "$APP" "$STAGE/$APP_NAME.app"
ln -s /Applications "$STAGE/Applications"
cat > "$STAGE/使用说明.txt" <<TXT
Claude 专属通道 v${VERSION}（mihomo 版）
=================================

适用 Apple Silicon Mac，macOS 13 或更新版本。请安装 Python 3.9 或更新版本（Homebrew、python.org 或 Xcode 命令行工具）。
先在 Clash Party、Clash Verge Rev 或其他 Mihomo 客户端导入自己的节点并运行核心。
在「启动中心」打开「接入本机 Mihomo」，连接控制器，选定策略组和节点，再验证并保存。
Clash Verge Rev 用户可在设置中启用「外部控制」，填入本机回环地址和控制密钥。
需要接管 Claude Code / IDE 时，在启动中心单独开启「IP 防漏守护」。
在「项目权限」选择项目，可授予外置 Git 元数据只读访问、Ego Lite、登录钥匙串写入和固定 TCP 回环端口。
保存或撤销后，重新启动受守护沙盒保护的 Claude Code / IDE 进程以应用权限。
「运行诊断」可核对项目权限和 Claude、Anthropic、Stripe 的实际代理链。
「安全自检」可查看客户端连接记录、组件版本、工作区沙盒权限、主动负向探测（UDP/53 DNS、STUN、IPv6），并一键复制脱敏 Markdown 诊断报告。
「接入向导 / 规则监控」支持一键复制 Mihomo 防分裂覆写（YAML / JS），审计 35 个 Claude / KYC / 遥测域名。
「数据清理」默认移至系统废纸篓，并在清理前自动记录出口 IP 快照，防范清理后撞旧 IP。
TXT
CANDIDATE="$WORK/$DMG_NAME"
hdiutil create -volname "$APP_NAME" -srcfolder "$STAGE" -format UDZO -quiet "$CANDIDATE"
if [[ -n ${SIGN_IDENTITY:-} ]]; then
  codesign --force --timestamp --sign "$SIGN_IDENTITY" "$CANDIDATE"
  codesign --verify --strict "$CANDIDATE"
fi
if [[ -n ${NOTARIZE_PROFILE:-} ]]; then
  xcrun notarytool submit "$CANDIDATE" --keychain-profile "$NOTARIZE_PROFILE" --wait
  xcrun stapler staple "$CANDIDATE"
  xcrun stapler validate "$CANDIDATE"
fi
hdiutil verify "$CANDIDATE" >/dev/null
echo "DMG 校验通过"

# Keep the previous app and stage until the verified image is published.
DEST_APP="$BUILD/$APP_NAME.app"
DEST_STAGE="$BUILD/dmg"
rollback() {
  local rc=$?
  if [[ ! -e "$APP" && -d "$DEST_APP" ]]; then mv "$DEST_APP" "$APP"; fi
  if [[ ! -e "$STAGE" && -d "$DEST_STAGE" ]]; then mv "$DEST_STAGE" "$STAGE"; fi
  if [[ -d "$WORK/previous.app" ]]; then mv "$WORK/previous.app" "$DEST_APP"; fi
  if [[ -d "$WORK/previous-stage" ]]; then mv "$WORK/previous-stage" "$DEST_STAGE"; fi
  rm -rf "$WORK"
  exit "$rc"
}
trap rollback EXIT
if [[ -d "$DEST_APP" ]]; then mv "$DEST_APP" "$WORK/previous.app"; fi
if [[ -d "$DEST_STAGE" ]]; then mv "$DEST_STAGE" "$WORK/previous-stage"; fi
mv "$APP" "$DEST_APP"
mv "$STAGE" "$DEST_STAGE"
mv -f "$CANDIDATE" "$DMG"
trap 'rm -rf "$WORK"' EXIT
APP="$DEST_APP"

echo
echo "APP: $(du -sh "$APP" | cut -f1)  $APP"
echo "DMG: $(du -sh "$DMG" | cut -f1)  $DMG"
