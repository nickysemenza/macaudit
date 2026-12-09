#!/usr/bin/env bash
# Build the GPUI MacAudit.app bundle from the current tree and launch it.
#
#   scripts/run-app.sh [--release] [--fake] [--no-open]
#
#   --release   optimized release build
#   --fake      launch on synthetic --fake findings (MACAUDIT_FAKE=1)
#   --no-open   build and assemble the bundle only
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)

if ! command -v cargo >/dev/null 2>&1; then
  for dir in "$HOME/.cargo/bin" /opt/homebrew/opt/rustup/bin /usr/local/opt/rustup/bin; do
    if [ -x "$dir/cargo" ]; then
      export PATH="$dir:$PATH"
      break
    fi
  done
fi

PROFILE=debug
CARGO_FLAGS=()
FAKE=0
OPEN=1
for arg in "$@"; do
  case "$arg" in
    --release) PROFILE=release; CARGO_FLAGS+=(--release) ;;
    --fake) FAKE=1 ;;
    --no-open) OPEN=0 ;;
    *) echo "unknown flag: $arg" >&2; exit 2 ;;
  esac
done

echo "== cargo build -p macaudit-app ($PROFILE)"
cargo build -p macaudit-app ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"}

TARGET_DIR=$(cargo devtools target-directory)
BIN="$TARGET_DIR/$PROFILE/macaudit-app"
APP="$ROOT/build/MacAudit.app"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/MacAudit"
chmod +x "$APP/Contents/MacOS/MacAudit"

sed \
  -e "s/@APP_VERSION@/0.0.0/g" \
  -e "s/@BUILD_NUMBER@/1/g" \
  "$ROOT/crates/macaudit-app/resources/Info.plist.in" \
  > "$APP/Contents/Info.plist"
printf 'APPL????' > "$APP/Contents/PkgInfo"

if xcrun --find actool >/dev/null 2>&1; then
  ICON_TMP=$(mktemp -d)
  trap 'rm -rf "$ICON_TMP"' EXIT
  xcrun actool "$ROOT/crates/macaudit-app/resources/AppIcon.icon" \
    --compile "$APP/Contents/Resources" \
    --output-format human-readable-text \
    --app-icon AppIcon \
    --include-all-app-icons \
    --enable-on-demand-resources NO \
    --development-region en \
    --target-device mac \
    --minimum-deployment-target 14.0 \
    --platform macosx \
    --output-partial-info-plist "$ICON_TMP/assetcatalog_generated_info.plist" >/dev/null || true
fi

SIGN_IDENTITY=${SIGN_IDENTITY:--}
codesign --force --sign "$SIGN_IDENTITY" \
  --entitlements "$ROOT/crates/macaudit-app/resources/MacAudit.entitlements" \
  "$APP" >/dev/null

echo "== $APP"
if [[ $OPEN -eq 1 ]]; then
  if [[ $FAKE -eq 1 ]]; then
    open --env MACAUDIT_FAKE=1 "$APP"
  else
    open "$APP"
  fi
fi
