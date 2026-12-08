#!/usr/bin/env bash
# Stage everything `tauri build` needs:
# - the UI pages, from frontend/dist-tray and desktop/ui, into desktop/dist;
# - the sidecars under src-tauri/binaries, named for the target triple: the
#   CLI, the tray and the popover (Slint), which ships beside the tray in
#   every package.
#
#   desktop/scripts/stage.sh TUNLION_BIN [TRIPLE]
#
# TUNLION_BIN is the `tunlion` built from the SAME commit with the release
# profile (desktop-release.yml builds it). The tray and the popover are built
# here, --locked: every crate, Slint included, is pinned by desktop/Cargo.lock
# (CARGO_NET_OFFLINE=true builds it with no network once `cargo fetch` ran).
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:?usage: stage.sh TUNLION_BIN [TRIPLE]}
triple=${2:-$(rustc -vV | sed -n 's/^host: //p')}
ext=""
case "$triple" in *windows*) ext=".exe" ;; esac

# The pages: the tray body (built by frontend/vite.tray.config.js) and the
# app's own small windows.
dist="$here/dist"
rm -rf "$dist"
mkdir -p "$dist"
if [ -d "$here/../frontend/dist-tray" ]; then
  cp -R "$here/../frontend/dist-tray/." "$dist/"
else
  echo "stage.sh: frontend/dist-tray is missing; build it with: (cd frontend && npx vite build -c vite.tray.config.js)" >&2
  exit 1
fi
cp "$here"/ui/* "$dist/"

# The tray and the popover, then the sidecars.
locked=""; [ -f "$here/Cargo.lock" ] && locked=--locked
(cd "$here" && cargo build --release $locked -p tunlion-tray -p tunlion-popover --target "$triple")
bins="$here/src-tauri/binaries"
mkdir -p "$bins"
tray_bin="${CARGO_TARGET_DIR:-$here/target}/$triple/release/tunlion-tray$ext"
popover_bin="${CARGO_TARGET_DIR:-$here/target}/$triple/release/tunlion-popover$ext"
cp "$tray_bin" "$bins/tunlion-tray-$triple$ext"
cp "$popover_bin" "$bins/tunlion-popover-$triple$ext"
cp "$cli" "$bins/tunlion-$triple$ext"
chmod +x "$bins"/* 2>/dev/null || true

# macOS: the tray is the main executable of its own helper app,
# tunlion.app/Contents/Helpers/tunlion-tray.app (tauri.macos.conf.json puts
# it there and leaves the tray out of Contents/MacOS). macOS 26 gives no
# menu-bar item to a second binary in the main app's Contents/MacOS. The
# popover lives beside the tray in the helper, so it runs under the helper's
# LSUIElement identity. The helper is signed here, inside out (the popover,
# then the helper), before the bundler signs the app.
case "$triple" in
  *apple-darwin)
    helper="$bins/tunlion-tray.app"
    rm -rf "$helper"
    mkdir -p "$helper/Contents/MacOS" "$helper/Contents/Resources"
    version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$here/Cargo.toml" | head -1)
    sed "s/@VERSION@/$version/g" "$here/packaging/macos/tray-Info.plist" > "$helper/Contents/Info.plist"
    plutil -lint "$helper/Contents/Info.plist"
    cp "$tray_bin" "$helper/Contents/MacOS/tunlion-tray"
    cp "$popover_bin" "$helper/Contents/MacOS/tunlion-popover"
    cp "$here/src-tauri/icons/icon.icns" "$helper/Contents/Resources/icon.icns"
    # The Touch ID owner key's helper rides beside the CLI sidecar. The CLI runs
    # it from its own directory only; Homebrew installs the same file there.
    # The release builds it before the CLI so the CLI pins the same bytes; a
    # local stage.sh with no pinned helper builds it here (an unpinned CLI then
    # has no Touch ID).
    if [ -n "${TUNLION_TOUCHID_HELPER:-}" ]; then
      cp "$TUNLION_TOUCHID_HELPER" "$bins/tunlion-touchid-$triple"
    else
      bash "$here/../cli/macos/touchid/build.sh" helper "$triple" "$bins/tunlion-touchid-$triple"
    fi
    chmod +x "$bins/tunlion-touchid-$triple"
    chmod +x "$helper/Contents/MacOS/tunlion-tray" "$helper/Contents/MacOS/tunlion-popover"
    codesign --force --sign - --options runtime --identifier com.autumated.tunlion.popover "$helper/Contents/MacOS/tunlion-popover"
    codesign --force --sign - --options runtime --identifier com.autumated.tunlion.tray "$helper"
    codesign --verify --strict --verbose=2 "$helper"
    codesign -dv "$helper" 2>&1 | grep -E '^(Identifier|Format|CodeDirectory|Info.plist)'
    ;;
esac
ls -la "$dist" "$bins"
