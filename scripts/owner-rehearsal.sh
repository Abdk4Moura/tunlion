#!/usr/bin/env bash
# The owner's rehearsal: his real flows (the desktop app as the owner, an
# Android emulator and a second Linux device) run end to end by a machine,
# on build-1, before he is ever asked to test. A release gate: see
# docs/owner-rehearsal.md.
#
#   scripts/owner-rehearsal.sh <commit> [--out DIR] [--cli P] [--appimage P] [--apk P] [-v]
#
# Exit 0: every step passed. 1: a step failed (its FAIL line names it).
# 3: refused, a precondition is unmet (nothing was measured).
#
# Isolation: own config dirs and HOME per device under the run folder, a
# local signaling backend on a free port, a private X display and session
# bus, its own emulator AVD and port. Never the box's tunlion service, the
# operator's HOME or a live mesh.
#
# Paths default to build-1's layout; each can be set in the environment:
#   REHEARSAL_WORK      the rehearsal's own folder (clone, cache, runs)
#   ANDROID_HOME        the Android SDK (emulator, platform-tools, build-tools)
#   XROOT               X tools unpacked without root (Xvfb, xdotool, AT-SPI)
#   TUNLION_TEST_VENV   a python with backend/requirements.txt installed
set -euo pipefail

SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ $# -ge 1 ] && [ "${1#-}" = "$1" ] || { sed -n '2,23p' "$0"; exit 2; }
COMMIT=$1; shift

refuse() { echo "REFUSED: $*"; exit 3; }

: "${REHEARSAL_WORK:=/work/builder/agents/owner-rehearsal}"
: "${ANDROID_HOME:=/work/builder/agents/android/tools/sdk}"
: "${XROOT:=/work/builder/agents/flowcheck/xroot}"
: "${TUNLION_TEST_VENV:=/work/builder/agents/b1-worker/venv/bin/python}"
: "${REHEARSAL_EMU_LIBS:=/work/builder/agents/android/tools/xlibs/root/usr/lib/x86_64-linux-gnu:/work/builder/agents/android/tools/xlibs/root/lib/x86_64-linux-gnu}"
export REHEARSAL_WORK ANDROID_HOME XROOT TUNLION_TEST_VENV REHEARSAL_EMU_LIBS

[ -x "$ANDROID_HOME/emulator/emulator" ] || refuse "no Android emulator at ANDROID_HOME=$ANDROID_HOME"
[ -x "$ANDROID_HOME/platform-tools/adb" ] || refuse "no adb under ANDROID_HOME=$ANDROID_HOME"
[ -d "$XROOT/wrap" ] || refuse "no X tools at XROOT=$XROOT (unpack them as the flow check's setup-xroot.sh does)"
[ -x "$TUNLION_TEST_VENV" ] || refuse "no backend python at TUNLION_TEST_VENV=$TUNLION_TEST_VENV"
[ -r /dev/kvm ] && [ -w /dev/kvm ] || refuse "no access to /dev/kvm (the emulator needs it)"
command -v gh >/dev/null || refuse "gh is not on PATH (the CI artifacts come from it)"
command -v cargo >/dev/null || { [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"; }
command -v cargo >/dev/null || refuse "cargo is not on PATH"
avail=$(df -Pk "$REHEARSAL_WORK" 2>/dev/null | awk 'NR==2 {print $4}')
[ "${avail:-0}" -gt $((20 * 1024 * 1024)) ] || refuse "less than 20 GB free under $REHEARSAL_WORK"

mkdir -p "$REHEARSAL_WORK"
SHA=$(git -C "$SELF/.." rev-parse --verify --quiet "$COMMIT^{commit}" 2>/dev/null || true)
if [ -z "$SHA" ]; then
  SHA=$(gh api "repos/Abdk4Moura/tunlion/commits/$COMMIT" -q .sha 2>/dev/null) || refuse "unknown commit $COMMIT"
fi

OUT="$REHEARSAL_WORK/runs/$(date -u +%Y%m%dT%H%M%SZ)-${SHA:0:9}"
ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2;;
    *) ARGS+=("$1"); shift;;
  esac
done

# The X tools (xdotool, import, Xvfb, openbox, the AT-SPI python) come first.
export PATH="$XROOT/wrap:$PATH"
ln -sfn "$XROOT/usr/bin" /tmp/fcx   # Xvfb-fc runs xkbcomp from /tmp/fcx (setup-xroot.sh)
# The app's libraries and fonts on a box with no desktop installed.
: "${REHEARSAL_APP_ENV:=LD_LIBRARY_PATH=$XROOT/usr/lib/x86_64-linux-gnu FONTCONFIG_FILE=$XROOT/fc/fonts.conf XKB_CONFIG_ROOT=$XROOT/usr/share/X11/xkb}"
export REHEARSAL_APP_ENV

exec python3 -u "$SELF/owner-rehearsal/rehearsal.py" "$SHA" --work "$REHEARSAL_WORK" --out "$OUT" "${ARGS[@]}"
