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
[ -f "$HERE/AppIcon.icns" ] && cp "$HERE/AppIcon.icns" "$APP_DIR/Contents/Resources/AppIcon.icns"
codesign --force --deep --sign - "$APP_DIR"
touch "$APP_DIR"
echo "✓ 已重新编译：$APP_DIR"
