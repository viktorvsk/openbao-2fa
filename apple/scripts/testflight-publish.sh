#!/usr/bin/env bash
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APPLE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUNDLE_ID="${SCRT_BUNDLE_ID:-gg.fibe.scrt}"
TESTER_EMAIL="${SCRT_TESTFLIGHT_TESTER:-me@viktorvsk.com}"
GROUP_NAME="${SCRT_TESTFLIGHT_GROUP:-Friends}"
BAO_ADDR="${BAO_ADDR:-https://openbao-2fa.fibe.live}"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

# Load App Store Connect credentials from env, or pull from hardened OpenBao (fibe/apple/app-store-connect).
if [[ -z "${ASC_KEY_ID:-}" || -z "${ASC_ISSUER_ID:-}" || -z "${ASC_KEY_PATH:-}" ]]; then
  TOKEN="${BAO_TOKEN:-}"
  if [[ -z "$TOKEN" && -f "$HOME/.scrt-backups/openbao-init-keys.json" ]]; then
    TOKEN="$(jq -r '.root_token' "$HOME/.scrt-backups/openbao-init-keys.json")"
  fi
  if [[ -z "$TOKEN" ]]; then
    echo "error: set ASC_KEY_ID/ASC_ISSUER_ID/ASC_KEY_PATH or BAO_TOKEN to load fibe/apple/app-store-connect" >&2
    exit 2
  fi
  curl -fsS -H "X-Bao-Token: $TOKEN" "$BAO_ADDR/v1/secret/data/fibe/apple/app-store-connect" > "$TMPDIR/asc.json"
  export ASC_KEY_ID="$(jq -r '.data.data.ASC_KEY_ID' "$TMPDIR/asc.json")"
  export ASC_ISSUER_ID="$(jq -r '.data.data.ASC_ISSUER_ID' "$TMPDIR/asc.json")"
  mkdir -p "$TMPDIR/private_keys"
  jq -r '.data.data.ASC_PRIVATE_KEY_P8' "$TMPDIR/asc.json" > "$TMPDIR/private_keys/AuthKey_${ASC_KEY_ID}.p8"
  chmod 600 "$TMPDIR/private_keys/AuthKey_${ASC_KEY_ID}.p8"
  export ASC_KEY_PATH="$TMPDIR/private_keys/AuthKey_${ASC_KEY_ID}.p8"
  export API_PRIVATE_KEYS_DIR="$TMPDIR/private_keys"
else
  mkdir -p "$TMPDIR/private_keys"
  cp "$ASC_KEY_PATH" "$TMPDIR/private_keys/AuthKey_${ASC_KEY_ID}.p8"
  chmod 600 "$TMPDIR/private_keys/AuthKey_${ASC_KEY_ID}.p8"
  export API_PRIVATE_KEYS_DIR="$TMPDIR/private_keys"
fi

BUILD_NUMBER="$(awk -F' = ' '/CURRENT_PROJECT_VERSION/ { gsub(/;/, "", $2); print $2; exit }' "$APPLE_DIR/Scrt.xcodeproj/project.pbxproj")"
echo "==> Preflight: checking App Store Connect app record for $BUNDLE_ID (build $BUILD_NUMBER)..."
swift "$SCRIPT_DIR/asc-friends.swift" status --bundle-id "$BUNDLE_ID" --build "$BUILD_NUMBER" --group "$GROUP_NAME" --tester "$TESTER_EMAIL"

ARCHIVE_PATH="$TMPDIR/Scrt.xcarchive"
EXPORT_DIR="$TMPDIR/export"

echo "==> Archiving Release build ($BUNDLE_ID build $BUILD_NUMBER)..."
xcodebuild \
  -project "$APPLE_DIR/Scrt.xcodeproj" \
  -scheme Scrt \
  -configuration Release \
  -destination "generic/platform=iOS" \
  -archivePath "$ARCHIVE_PATH" \
  -allowProvisioningUpdates \
  archive

echo "==> Exporting signed IPA for App Store Connect..."
xcodebuild \
  -exportArchive \
  -archivePath "$ARCHIVE_PATH" \
  -exportOptionsPlist "$APPLE_DIR/Support/ExportOptions.plist" \
  -exportPath "$EXPORT_DIR" \
  -allowProvisioningUpdates

IPA_PATH="$EXPORT_DIR/Scrt.ipa"
test -f "$IPA_PATH"

echo "==> Uploading $IPA_PATH to App Store Connect..."
xcrun altool --upload-app \
  --type ios \
  --file "$IPA_PATH" \
  --apiKey "$ASC_KEY_ID" \
  --apiIssuer "$ASC_ISSUER_ID"

echo "==> Waiting for Apple processing and assigning build $BUILD_NUMBER to internal '$GROUP_NAME' group..."
swift "$SCRIPT_DIR/asc-friends.swift" publish \
  --bundle-id "$BUNDLE_ID" \
  --build "$BUILD_NUMBER" \
  --group "$GROUP_NAME" \
  --tester "$TESTER_EMAIL"
