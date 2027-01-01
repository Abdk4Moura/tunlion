#!/usr/bin/env bash
# Every desktop package carries the tunlion CLI built from this commit.
#
#   check-sidecar.sh TRIPLE BUNDLE_DIR CLI_BIN
#
# BUNDLE_DIR is the Tauri bundle output for one target and CLI_BIN is the
# release CLI built from the checkout. Each package must contain a tunlion
# sidecar stamped with the checkout commit (cli/build.rs TUNLION_BUILD_INFO),
# and on Windows wintun.dll beside it (check-wintun.sh).
set -euo pipefail

triple=${1:?usage: check-sidecar.sh TRIPLE BUNDLE_DIR CLI_BIN}
bundle=$(cd "${2:?}" && pwd)
desktop=$(cd "$(dirname "$0")/.." && pwd)
cli="$(cd "$(dirname "${3:?}")" && pwd)/$(basename "$3")"
sha=$(git -C "$desktop/.." rev-parse --short HEAD)
tmp=$(mktemp -d)
cleanup() {
  if [ -n "${mnt:-}" ] && [ -d "$mnt" ]; then hdiutil detach "$mnt" >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT

fail() { echo "check-sidecar: FAIL: $*" >&2; exit 1; }

stamp="($sha "
grep -aqF "$stamp" "$cli" || fail "built CLI $cli is not stamped with commit $sha"

check() { # label file
  local label=$1 file=$2
  [ -f "$file" ] || fail "$label: missing bundled tunlion at $file"
  grep -aqF "$stamp" "$file" || fail "$label: bundled tunlion is not commit $sha"
  echo "sidecar ok: $label ($sha)"
}

single() { # dir glob kind
  local kind=${3:-f} hits=() line
  while IFS= read -r line; do hits+=("$line"); done < <(find "$1" -maxdepth 1 -type "$kind" -name "$2" | sort)
  [ "${#hits[@]}" = 1 ] || fail "expected one $kind $2 in $1, found ${#hits[@]}"
  printf '%s\n' "${hits[0]}"
}

case "$triple" in
  *linux*)
    deb=$(single "$bundle/deb" '*.deb')
    mkdir -p "$tmp/deb"
    dpkg-deb -x "$deb" "$tmp/deb"
    check deb "$tmp/deb/usr/bin/tunlion"

    rpmf=$(single "$bundle/rpm" '*.rpm')
    mkdir -p "$tmp/rpm"
    # rpm2cpio can write the whole payload and still exit non-zero when the
    # rpm config is absent; the cpio archive and the sidecar check decide.
    rpm2cpio "$rpmf" > "$tmp/rpm.cpio" || true
    [ -s "$tmp/rpm.cpio" ] || fail "rpm: no cpio payload from $rpmf"
    (cd "$tmp/rpm" && cpio -idm --quiet < "$tmp/rpm.cpio") || fail "rpm: cannot unpack $rpmf"
    check rpm "$tmp/rpm/usr/bin/tunlion"

    ai=$(single "$bundle/appimage" '*.AppImage')
    mkdir -p "$tmp/appimage"
    (cd "$tmp/appimage" && APPIMAGE_EXTRACT_AND_RUN=1 "$ai" --appimage-extract >/dev/null)
    check appimage "$tmp/appimage/squashfs-root/usr/bin/tunlion"
    ;;
  *apple-darwin)
    dmg=$(single "$bundle/dmg" '*.dmg')
    mnt=$(mktemp -d "$tmp/dmg-mnt.XXXXXX")
    hdiutil attach -nobrowse -readonly -mountpoint "$mnt" "$dmg" >/dev/null
    app=$(single "$mnt" '*.app' d)
    check dmg "$app/Contents/MacOS/tunlion"
    hdiutil detach "$mnt" >/dev/null
    mnt=""

    tarf=$(single "$bundle/macos" '*.app.tar.gz')
    mkdir -p "$tmp/updater"
    tar -xzf "$tarf" -C "$tmp/updater"
    app=$(single "$tmp/updater" '*.app' d)
    check "updater app.tar.gz" "$app/Contents/MacOS/tunlion"
    ;;
  *windows*)
    setup=$(single "$bundle/nsis" '*-setup.exe')
    inst="$tmp/installed"
    mkdir -p "$inst"
    "$setup" //S //D="$(cygpath -w "$inst")" || true
    [ -f "$inst/tunlion-desktop.exe" ] || inst="$LOCALAPPDATA/tunlion"
    check nsis "$inst/tunlion.exe"
    bash "$desktop/scripts/check-wintun.sh" "$inst"
    ;;
  *) fail "unknown target triple $triple" ;;
esac
