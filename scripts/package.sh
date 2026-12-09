#!/usr/bin/env bash
# Build and sign everything a release ships, into one staging directory:
#
#   <staging-dir>/MacAudit.app   Release GPUI app, Developer ID signed
#   <staging-dir>/macaudit       CLI, Developer ID signed, hardened runtime
#
# The Homebrew cask (nickysemenza/homebrew-tap, Casks/macaudit.rb) installs
# both from the zip that scripts/notarize.sh makes of this directory, so
# their names and the flat layout are part of the release contract.
#
#   scripts/package.sh <version> <staging-dir>
#
# Env:
#   SIGN_IDENTITY   codesign identity (default "Developer ID Application";
#                   "-" ad-hoc signs, for a build on a machine without the
#                   certificate — such a build cannot be notarized)
#   BUILD_NUMBER    CFBundleVersion (default 1; release.yml passes the run number)
set -euo pipefail

VERSION=${1:?usage: scripts/package.sh <version> <staging-dir>}
STAGE=${2:?usage: scripts/package.sh <version> <staging-dir>}
SIGN_IDENTITY=${SIGN_IDENTITY:-Developer ID Application}
BUILD_NUMBER=${BUILD_NUMBER:-1}
TARGET=aarch64-apple-darwin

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
TARGET_DIR=$(cargo devtools target-directory)
case "$STAGE" in /*) ;; *) STAGE="$ROOT/$STAGE" ;; esac

# The tag is the only version source: build.rs bakes MACAUDIT_VERSION into
# `macaudit --version`, `MacAudit --version`, and the User-Agent; Info.plist
# receives the release core in front of the first "-".
export MACAUDIT_VERSION="$VERSION"
APP_VERSION=${VERSION%%-*}
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"

echo "== cargo build (release, $TARGET)"
cargo build --release --locked -p macaudit -p macaudit-app --target "$TARGET"
CLI="$TARGET_DIR/$TARGET/release/macaudit"
APP_BIN="$TARGET_DIR/$TARGET/release/macaudit-app"

echo "== assemble MacAudit.app"
rm -rf "$STAGE"
mkdir -p "$STAGE"
APP="$STAGE/MacAudit.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$APP_BIN" "$APP/Contents/MacOS/MacAudit"
chmod +x "$APP/Contents/MacOS/MacAudit"

sed \
  -e "s/@APP_VERSION@/$APP_VERSION/g" \
  -e "s/@BUILD_NUMBER@/$BUILD_NUMBER/g" \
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
    --minimum-deployment-target "$MACOSX_DEPLOYMENT_TARGET" \
    --platform macosx \
    --output-partial-info-plist "$ICON_TMP/assetcatalog_generated_info.plist" >/dev/null
fi

cp "$CLI" "$STAGE/macaudit"
cargo devtools third-party-notices "$STAGE/THIRD-PARTY-NOTICES.txt"

echo "== codesign ($SIGN_IDENTITY)"
CODESIGN_ARGS=(--force --options runtime --sign "$SIGN_IDENTITY")
[ "$SIGN_IDENTITY" != "-" ] && CODESIGN_ARGS+=(--timestamp)

codesign "${CODESIGN_ARGS[@]}" \
  --entitlements "$ROOT/crates/macaudit-app/resources/MacAudit.entitlements" \
  "$APP"
codesign "${CODESIGN_ARGS[@]}" "$STAGE/macaudit"

echo "== verify"
codesign --verify --deep --strict "$APP"
codesign --verify --strict "$STAGE/macaudit"

GOT=$("$STAGE/macaudit" --version)
if [ "$GOT" != "macaudit $VERSION" ]; then
  echo "error: built CLI reports '$GOT', expected 'macaudit $VERSION'" >&2
  exit 1
fi
APP_GOT=$("$APP/Contents/MacOS/MacAudit" --version)
if [ "$APP_GOT" != "MacAudit $VERSION" ]; then
  echo "error: built app reports '$APP_GOT', expected 'MacAudit $VERSION'" >&2
  exit 1
fi
PLIST_VERSION=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist")
if [ "$PLIST_VERSION" != "$APP_VERSION" ]; then
  echo "error: app bundle reports version '$PLIST_VERSION', expected '$APP_VERSION'" >&2
  exit 1
fi
echo "done: $APP ($PLIST_VERSION, build $BUILD_NUMBER)"
echo "      $STAGE/macaudit ($GOT)"
