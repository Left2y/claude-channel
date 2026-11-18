#!/bin/bash
# 构建「Claude 专属通道」（mihomo 版）的 .app 和 DMG
set -euo pipefail
cd "$(dirname "$0")"

APP_NAME="Claude 专属通道"
BUNDLE_ID="app.alma.claude-channel-1to1"
VERSION="3.1.1"
BUILD="build"
APP="$BUILD/$APP_NAME.app"
DMG_NAME="Claude专属通道-v${VERSION}-mihomo.dmg"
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
cp engine/channel.py engine/mihomo.py "$APP/Contents/Resources/"
chmod 755 "$APP/Contents/Resources/channel.py"
rsync -a --exclude=__pycache__ --exclude='*.pyc' engine/profiles/ "$APP/Contents/Resources/profiles/"
rsync -a --exclude=__pycache__ --exclude='*.pyc' daemon/ "$APP/Contents/Resources/daemon/"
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
  <key>CFBundleVersion</key><string>311</string>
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
Claude 专属通道 v3.1.1（mihomo 版）
=================================

适用 Apple Silicon Mac，macOS 13 或更新版本。需要可用的 /usr/bin/python3。
先在 Clash Party、Clash Verge Rev 或其他 Mihomo 客户端导入自己的节点并运行核心。
在「启动中心」打开「接入本机 Mihomo」，连接控制器，选定策略组和节点，再验证并保存。
Clash Verge Rev 用户可在设置中启用「外部控制」，填入本机回环地址和控制密钥。
需要接管 Claude Code / IDE 时，在启动中心单独开启「IP 防漏守护」。
TXT
hdiutil create -volname "$APP_NAME" -srcfolder "$STAGE" -ov -format UDZO -quiet "$DMG"
hdiutil verify "$DMG" >/dev/null && echo "DMG 校验通过"

echo
echo "APP: $(du -sh "$APP" | cut -f1)  $APP"
echo "DMG: $(du -sh "$DMG" | cut -f1)  $DMG"
