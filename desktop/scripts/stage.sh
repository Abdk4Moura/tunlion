#!/usr/bin/env bash
# Stage everything `tauri build` needs:
# - the UI pages, from frontend/dist-tray and desktop/ui, into desktop/dist;
# - the two sidecars under src-tauri/binaries, named for the target triple.
#
#   desktop/scripts/stage.sh TUNLION_BIN [TRIPLE]
#
# TUNLION_BIN is the `tunlion` built from the SAME commit with the release
# profile (desktop-release.yml builds it). The tray is built here.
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

# The tray process, then both sidecars.
locked=""; [ -f "$here/Cargo.lock" ] && locked=--locked
(cd "$here" && cargo build --release $locked -p tunlion-tray --target "$triple")
bins="$here/src-tauri/binaries"
mkdir -p "$bins"
tray_bin="${CARGO_TARGET_DIR:-$here/target}/$triple/release/tunlion-tray$ext"
cp "$tray_bin" "$bins/tunlion-tray-$triple$ext"
cp "$cli" "$bins/tunlion-$triple$ext"
chmod +x "$bins"/* 2>/dev/null || true

# macOS: the tray is the main executable of its own helper app,
# tunlion.app/Contents/Helpers/tunlion-tray.app (tauri.macos.conf.json puts
# it there and leaves the tray out of Contents/MacOS). macOS 26 gives no
# menu-bar item to a second binary in the main app's Contents/MacOS. The
# helper is signed here, inside out, before the bundler signs the app.
case "$triple" in
  *apple-darwin)
    helper="$bins/tunlion-tray.app"
    rm -rf "$helper"
    mkdir -p "$helper/Contents/MacOS" "$helper/Contents/Resources"
    version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$here/Cargo.toml" | head -1)
    sed "s/@VERSION@/$version/g" "$here/packaging/macos/tray-Info.plist" > "$helper/Contents/Info.plist"
    plutil -lint "$helper/Contents/Info.plist"
    cp "$tray_bin" "$helper/Contents/MacOS/tunlion-tray"
    cp "$here/src-tauri/icons/icon.icns" "$helper/Contents/Resources/icon.icns"
    chmod +x "$helper/Contents/MacOS/tunlion-tray"
    codesign --force --sign - --options runtime --identifier com.autumated.tunlion.tray "$helper"
    codesign --verify --strict --verbose=2 "$helper"
    codesign -dv "$helper" 2>&1 | grep -E '^(Identifier|Format|CodeDirectory|Info.plist)'
    ;;
esac
ls -la "$dist" "$bins"
