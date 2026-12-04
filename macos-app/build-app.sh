#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$ROOT_DIR/dist/Parole.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
RES_DIR="$APP_DIR/Contents/Resources"

echo "==> [1/4] Building Rust release binaries (parole + paroled) with CNSA 2.0 Post-Quantum suite..."
(cd "$ROOT_DIR" && cargo build --release)

echo "==> [2/4] Compiling native SwiftUI macOS Menu Bar app (ParoleApp)..."
mkdir -p "$MACOS_DIR" "$RES_DIR"
swiftc \
    -O \
    -parse-as-library \
    -target arm64-apple-macosx13.0 \
    -framework SwiftUI \
    -framework AppKit \
    "$ROOT_DIR/macos-app/Sources/ParoleMenuApp.swift" \
    -o "$MACOS_DIR/ParoleApp"

echo "==> [3/4] Assembling Parole.app bundle..."
cp "$ROOT_DIR/target/release/parole" "$MACOS_DIR/parole"
cp "$ROOT_DIR/target/release/paroled" "$MACOS_DIR/paroled"
cp "$ROOT_DIR/macos-app/Info.plist" "$APP_DIR/Contents/Info.plist"
cp "$ROOT_DIR/macos-app/AppIcon.icns" "$RES_DIR/AppIcon.icns"
cp "$ROOT_DIR/macos-app/MenuBarIcon.png" "$ROOT_DIR/macos-app/MenuBarIcon@2x.png" "$RES_DIR/"
chmod +x "$MACOS_DIR/ParoleApp" "$MACOS_DIR/parole" "$MACOS_DIR/paroled"

# Ad-hoc sign locally (or sign with Developer ID if APPLE_DEVELOPER_ID is set)
SIGN_IDENTITY="${APPLE_DEVELOPER_ID:--}"
echo "==> [4/4] Codesigning Parole.app (identity: $SIGN_IDENTITY)..."
codesign --force --deep --options runtime --sign "$SIGN_IDENTITY" "$APP_DIR"

if [[ "${CREATE_DMG:-0}" == "1" ]]; then
    DMG_PATH="$ROOT_DIR/dist/Parole-macOS-arm64.dmg"
    rm -f "$DMG_PATH"
    # Drag-to-install layout: the app next to a link to /Applications.
    STAGE="$(mktemp -d)"
    cp -R "$APP_DIR" "$STAGE/"
    ln -s /Applications "$STAGE/Applications"
    hdiutil create -volname "Parole" -srcfolder "$STAGE" -ov -format UDZO "$DMG_PATH"
    rm -rf "$STAGE"
    echo "==> Created DMG installer at: $DMG_PATH"
fi

echo "✓ Built native macOS Menu Bar app at: $APP_DIR"
