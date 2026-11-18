#!/bin/bash
# 构建「Claude 专属通道 v3.0（mihomo 版）」.app + DMG（自包含工程）
set -euo pipefail
cd "$(dirname "$0")"

APP_NAME="Claude 专属通道"
BUNDLE_ID="app.alma.claude-channel-1to1"
VERSION="3.0"
BUILD="build"
APP="$BUILD/$APP_NAME.app"
DMG_NAME="Claude专属通道-v3.0-mihomo.dmg"
DMG="outputs/$DMG_NAME"

echo "==> 1/6 清理"
rm -rf "$BUILD"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" outputs

echo "==> 2/6 编译界面"
swiftc -parse-as-library -O -target arm64-apple-macos13.0 \
    -o "$APP/Contents/MacOS/ClaudeChannel" \
    App/*.swift App/Views/*.swift

echo "==> 3/6 图标"
swiftc -O -o /tmp/cc3_icon tools/makeicon.swift
mkdir -p icon && /tmp/cc3_icon icon/icon-1024.png >/dev/null
ICONSET="$BUILD/AppIcon.iconset"; mkdir -p "$ICONSET"
for s in 16 32 128 256 512; do
  sips -z $s $s icon/icon-1024.png --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  d=$((s*2)); sips -z $d $d icon/icon-1024.png --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
cp icon/icon-1024.png "$ICONSET/icon_512x512@2x.png"
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"

echo "==> 4/6 资源（引擎 + 沙盒 + 守护）"
cp engine/channel.py "$APP/Contents/Resources/channel.py"
chmod 755 "$APP/Contents/Resources/channel.py"
cp -R engine/profiles "$APP/Contents/Resources/profiles"
cp -R daemon "$APP/Contents/Resources/daemon"
chmod 700 "$APP/Contents/Resources/daemon/claude_cli_sandbox.sh"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>$APP_NAME</string>
  <key>CFBundleDisplayName</key><string>$APP_NAME</string>
  <key>CFBundleExecutable</key><string>ClaudeChannel</string>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>300</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSAppleEventsUsageDescription</key><string>修改系统时区需要</string>
  <key>NSLocalNetworkUsageDescription</key><string>用于在局域网内向手机 Shadowrocket 提供分流配置扫码导入</string>
</dict></plist>
PLIST

echo "==> 5/6 签名"
xattr -cr "$APP" 2>/dev/null || true
codesign --force --sign - --timestamp=none "$APP"
codesign --verify --verbose=1 "$APP" 2>&1 | tail -1

echo "==> 6/6 DMG"
STAGE="$BUILD/dmg"; mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
cat > "$STAGE/使用说明.txt" <<'TXT'
Claude 专属通道 v3.0（mihomo 版）
=================================

基于 Clash Party (mihomo) 构建的美国住宅 IP 专属隧道控制面板：
- 全局动作异步状态机与 Toast 提示反馈
- 规则监控 2.0：5 秒自动刷新 + Swift Charts 实时流量脉冲与分布图
- 节点换绑：一键切换 mihomo 策略组节点并绑定唯一放行出口
- 手机小火箭：内置局域网 HTTP 端点，支持 Shadowrocket 扫码即装
- 数据清理：实时扫描磁盘占用并一键彻底重置

装好后在「启动中心」开启「10808 专属通道」与「IP 防漏守护」，
或直接在此窗口完成节点绑定、七项核验与启动 Claude Code。
TXT
hdiutil create -volname "$APP_NAME" -srcfolder "$STAGE" -ov -format UDZO -quiet "$DMG"
hdiutil verify "$DMG" >/dev/null && echo "DMG 校验通过"

echo
echo "APP: $(du -sh "$APP" | cut -f1)  $APP"
echo "DMG: $(du -sh "$DMG" | cut -f1)  $DMG"
