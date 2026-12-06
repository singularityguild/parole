#!/usr/bin/env bash
set -euo pipefail

# Production Apple Developer ID Signing + Notarization + Stapling Script
# Required env vars:
#   export APPLE_DEVELOPER_ID="Developer ID Application: Your Name (TEAMID)"
#   export APPLE_ID="you@domain.com"
#   export APPLE_TEAM_ID="TEAMID"
#   export APPLE_APP_PASSWORD="xxxx-xxxx-xxxx-xxxx"  # app-specific password from appleid.apple.com

# APPLE_APP_PASSWORD may instead live in the login keychain (service parole-notarize,
# account = APPLE_ID):  security add-generic-password -U -a "$APPLE_ID" -s parole-notarize -w
if [ -z "${APPLE_APP_PASSWORD:-}" ] && [ -n "${APPLE_ID:-}" ]; then
    APPLE_APP_PASSWORD="$(security find-generic-password -a "$APPLE_ID" -s parole-notarize -w 2>/dev/null || true)"
fi

: "${APPLE_DEVELOPER_ID:?Set APPLE_DEVELOPER_ID}"
: "${APPLE_ID:?Set APPLE_ID}"
: "${APPLE_TEAM_ID:?Set APPLE_TEAM_ID}"
: "${APPLE_APP_PASSWORD:?Set APPLE_APP_PASSWORD}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$ROOT_DIR/dist/Parole.app"
DMG_PATH="$ROOT_DIR/dist/Parole-macOS-arm64.dmg"

CREATE_DMG=0 APPLE_DEVELOPER_ID="$APPLE_DEVELOPER_ID" "$ROOT_DIR/macos-app/build-app.sh"

# Sign inner binaries explicitly with Hardened Runtime before signing outer .app bundle
codesign --force --options runtime --timestamp --sign "$APPLE_DEVELOPER_ID" "$APP_DIR/Contents/MacOS/parole"
codesign --force --options runtime --timestamp --sign "$APPLE_DEVELOPER_ID" "$APP_DIR/Contents/MacOS/paroled"
codesign --force --options runtime --timestamp --sign "$APPLE_DEVELOPER_ID" "$APP_DIR/Contents/MacOS/ParoleApp"
codesign --force --options runtime --timestamp --sign "$APPLE_DEVELOPER_ID" "$APP_DIR"

rm -f "$DMG_PATH"
hdiutil create -volname "Parole" -srcfolder "$APP_DIR" -ov -format UDZO "$DMG_PATH"
codesign --force --timestamp --sign "$APPLE_DEVELOPER_ID" "$DMG_PATH"

echo "==> Submitting $DMG_PATH to Apple Notary Service..."
xcrun notarytool submit "$DMG_PATH" \
    --apple-id "$APPLE_ID" \
    --team-id "$APPLE_TEAM_ID" \
    --password "$APPLE_APP_PASSWORD" \
    --wait

echo "==> Stapling notarization ticket to DMG..."
xcrun stapler staple "$DMG_PATH"
spctl -a -t open --context context:primary-signature -v "$DMG_PATH"

echo "✓ Signed, notarized, and stapled: $DMG_PATH"
