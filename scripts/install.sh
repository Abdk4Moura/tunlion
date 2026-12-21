#!/bin/sh
# tunlion installer: https://tunlion.autumated.com/install
#
#   curl -fsSL https://tunlion.autumated.com/install | sh
#
# Detects your platform, downloads the latest release binary from GitHub,
# verifies its SHA-256 against the release's SHA256SUMS, and installs to
# ~/.local/bin (override with TUNLION_INSTALL_DIR). No sudo, no telemetry,
# fully static binary on Linux. Source: scripts/install.sh in
# https://github.com/Abdk4Moura/tunlion
set -eu

REPO="Abdk4Moura/tunlion"
INSTALL_DIR="${TUNLION_INSTALL_DIR:-$HOME/.local/bin}"

say() { printf '\033[1mtunlion:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31mtunlion:\033[0m %s\n' "$*" >&2; exit 1; }

# Install one executable atomically: stage it beside the destination, then
# rename over it. A running copy keeps its old inode and the path never names
# a file that is still open for writing.
install_file() {
  if install -m 755 "$1" "$2.new.$$" && mv -f "$2.new.$$" "$2"; then
    return 0
  fi
  rm -f "$2.new.$$"
  die "could not install $2"
}

# `tl` is a convenience alias, not a globally reserved command. Preserve any
# existing command found on PATH and only replace our own symlink on upgrades.
install_tl_alias() {
  alias_path="$INSTALL_DIR/tl"
  existing_tl=$(command -v tl 2>/dev/null || true)
  if [ -n "$existing_tl" ]; then
    if [ "$existing_tl" = "$alias_path" ] && [ -L "$alias_path" ] && [ "$(readlink "$alias_path")" = "tunlion" ]; then
      say "the 'tl' shortcut is already installed"
    else
      say "not installing 'tl': another command already uses that name ($existing_tl); use 'tunlion' or rename the existing command"
    fi
    return
  fi
  if [ -e "$alias_path" ] || [ -L "$alias_path" ]; then
    say "not installing 'tl': leaving existing $alias_path untouched"
    return
  fi
  ln -s tunlion "$alias_path"
  say "installed the 'tl' shortcut beside tunlion"
}

# ----------------------------------------------------------- platform detect
OS=$(uname -s)
ARCH=$(uname -m)
case "$OS" in
  Linux)  case "$ARCH" in
            x86_64|amd64) TARGET="x86_64-unknown-linux-musl" ;;
            *) die "no prebuilt binary for Linux/$ARCH yet; see https://github.com/Abdk4Moura/tunlion/releases" ;;
          esac ;;
  Darwin) case "$ARCH" in
            arm64)  TARGET="aarch64-apple-darwin" ;;
            x86_64) TARGET="x86_64-apple-darwin" ;;
            *) die "no prebuilt binary for macOS/$ARCH" ;;
          esac ;;
  MINGW*|MSYS*|CYGWIN*) die "on Windows use:  winget install Abdk4Moura.Tunlion" ;;
  *) die "unsupported OS: $OS" ;;
esac
ASSET="tunlion-$TARGET.tar.gz"

# ------------------------------------------------------------------ download
command -v curl >/dev/null || die "curl is required"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# /releases/latest redirects to the newest release; CLI releases are tagged
# cli-vX.Y.Z, so resolve the newest cli-v* tag via the API (no auth needed).
# Stable tags are digits-and-dots only; prereleases (cli-v0.2.1-beta.1) are
# skipped unless the caller opts in with TUNLION_CHANNEL=beta. Fetch once.
RELEASES=$(curl -fsSL "https://api.github.com/repos/$REPO/releases?per_page=20") \
  || die "could not reach the GitHub releases API"
# Highest version, NOT first listed: the API's order is not newest-tag-first
# (observed live). sort -V orders 0.2.0 < 0.2.1-beta.1 < 0.2.1 correctly.
pick_tag() { printf '%s\n' "$RELEASES" | grep -o "$1" | cut -d'"' -f4 | sort -V | tail -n 1; }

if [ "${TUNLION_CHANNEL:-stable}" = "beta" ]; then
  TAG=$(pick_tag '"tag_name": *"cli-v[^"]*"')
else
  TAG=$(pick_tag '"tag_name": *"cli-v[0-9.]*"')
  # No stable release yet (beta period): fall back to the newest prerelease so
  # the default installer still works, with a clear notice. Once a stable exists
  # it is preferred automatically.
  if [ -z "$TAG" ]; then
    TAG=$(pick_tag '"tag_name": *"cli-v[^"]*"')
    [ -n "$TAG" ] && say "no stable release yet; installing prerelease $TAG (TUNLION_CHANNEL=beta to silence)"
  fi
fi
[ -n "$TAG" ] || die "could not find a CLI release"
BASE="https://github.com/$REPO/releases/download/$TAG"

say "downloading tunlion $TAG for $TARGET ..."
curl -fsSL "$BASE/$ASSET" -o "$TMP/$ASSET" 2>/dev/null || die "no asset $ASSET in $TAG"
curl -fsSL "$BASE/SHA256SUMS" -o "$TMP/SHA256SUMS"

# -------------------------------------------------------------------- verify
if command -v sha256sum >/dev/null; then
  GOT=$(sha256sum "$TMP/$ASSET" | cut -d' ' -f1)
elif command -v shasum >/dev/null; then
  GOT=$(shasum -a 256 "$TMP/$ASSET" | cut -d' ' -f1)
else
  die "need sha256sum or shasum to verify the download"
fi
WANT=$(grep "$ASSET" "$TMP/SHA256SUMS" | cut -d' ' -f1)
[ "$GOT" = "$WANT" ] || die "checksum mismatch (got $GOT, want $WANT), aborting"
say "checksum verified"

# ------------------------------------------------------------------- install
mkdir -p "$INSTALL_DIR"
tar -xzf "$TMP/$ASSET" -C "$TMP"
[ -f "$TMP/tunlion" ] || die "archive $ASSET did not contain tunlion"
install_file "$TMP/tunlion" "$INSTALL_DIR/tunlion"
say "installed $INSTALL_DIR/tunlion ($("$INSTALL_DIR/tunlion" --version 2>/dev/null || echo "$TAG"))"
# The macOS Touch ID owner key's helper runs from beside the CLI. Absent on
# other platforms, so nothing is installed there.
if [ -f "$TMP/tunlion-touchid" ]; then
  install_file "$TMP/tunlion-touchid" "$INSTALL_DIR/tunlion-touchid"
  say "installed $INSTALL_DIR/tunlion-touchid (Touch ID owner key)"
fi
if [ -f "$TMP/tunlion-fido" ]; then
  install_file "$TMP/tunlion-fido" "$INSTALL_DIR/tunlion-fido"
  say "installed $INSTALL_DIR/tunlion-fido (security key owner keys)"
fi
install_tl_alias

# Install receipt: tells `tunlion update` that this copy came from this script
# and may replace itself (a .deb/.rpm copy defers to its package manager
# instead). Format and lookup order: cli/src/platform/install_source.rs.
# Best effort, never fatal.
BIN_ABS="$(cd "$INSTALL_DIR" && pwd -P)/tunlion"
RECEIPT_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/tunlion"
BIN_JSON=$(printf '%s' "$BIN_ABS" | sed 's/\\/\\\\/g; s/"/\\"/g')
if mkdir -p "$RECEIPT_DIR" 2>/dev/null; then
  printf '{"source":"install-sh","channel":"stable","pkg":"tunlion","bin":"%s"}\n' "$BIN_JSON" \
    > "$RECEIPT_DIR/install.json" 2>/dev/null || true
fi

# man page (best effort, never fatal)
if command -v man >/dev/null 2>&1; then
  MANDIR="${XDG_DATA_HOME:-$HOME/.local/share}/man/man1"
  mkdir -p "$MANDIR" 2>/dev/null && \
    "$INSTALL_DIR/tunlion" man > "$MANDIR/tunlion.1" 2>/dev/null && \
    say "installed man page to $MANDIR/tunlion.1 (try \`man tunlion\`)" || true
  # Refresh man index (best effort)
  mandb -q 2>/dev/null || makewhatis 2>/dev/null || true
fi

# shell completions (best effort, never fatal)
if [ -n "${BASH_VERSION:-}" ] || [ -f "$HOME/.bashrc" ]; then
  mkdir -p "$HOME/.local/share/bash-completion/completions" 2>/dev/null && \
    "$INSTALL_DIR/tunlion" completions bash > "$HOME/.local/share/bash-completion/completions/tunlion" 2>/dev/null || true
fi
if command -v zsh >/dev/null; then
  mkdir -p "$HOME/.zfunc" 2>/dev/null && \
    "$INSTALL_DIR/tunlion" completions zsh > "$HOME/.zfunc/_tunlion" 2>/dev/null || true
fi
if [ -d "$HOME/.config/fish" ]; then
  mkdir -p "$HOME/.config/fish/completions" 2>/dev/null && \
    "$INSTALL_DIR/tunlion" completions fish > "$HOME/.config/fish/completions/tunlion.fish" 2>/dev/null || true
fi

# PATH hint
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) say "note: $INSTALL_DIR is not on your PATH; add:  export PATH=\"$INSTALL_DIR:\$PATH\"" ;;
esac

say ""
say "try it:   tunlion send <file> --code"
say "          (the other end can be a terminal, or any browser at https://tunlion.autumated.com)"
