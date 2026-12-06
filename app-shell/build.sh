#!/bin/bash
# 重新编译「清理助手.app」
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="$HOME/Applications/清理助手.app"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
swiftc -O -swift-version 5 "$HERE/CleanerApp.swift" \
  -o "$APP_DIR/Contents/MacOS/Cleaner" \
  -framework AppKit -framework WebKit
cp "$HERE/Info.plist" "$APP_DIR/Contents/Info.plist"
# 后端脚本放进 bundle（签名保护内，防止被本机进程篡改）
[ -f "$HERE/../cleaner.py" ] && cp "$HERE/../cleaner.py" "$APP_DIR/Contents/Resources/cleaner.py"
[ -f "$HERE/../icon.png" ] && cp "$HERE/../icon.png" "$APP_DIR/Contents/Resources/icon.png"
[ -f "$HERE/AppIcon.icns" ] && cp "$HERE/AppIcon.icns" "$APP_DIR/Contents/Resources/AppIcon.icns"
# 默认临时签名（ad-hoc）：每次重新编译后 macOS 隐私权限需要重新授权。
# 想跨更新保留权限：设置环境变量 CLEANER_SIGN_ID 为稳定的证书名，例如：
#   CLEANER_SIGN_ID="Apple Development: your name (TEAMID)" bash build.sh
SIGN_ID="${CLEANER_SIGN_ID:--}"
codesign --force --deep --sign "$SIGN_ID" "$APP_DIR"
if [ "$SIGN_ID" = "-" ]; then
  echo "⚠️  当前是临时签名：重新编译后「完全磁盘访问」需要重新授权一次"
fi
touch "$APP_DIR"
echo "✓ 已重新编译：$APP_DIR"
