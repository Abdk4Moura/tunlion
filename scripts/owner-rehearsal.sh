#!/usr/bin/env bash
# The owner's rehearsal: his real flows (the desktop app as the owner, an
# Android emulator and a second Linux device) run end to end by a machine,
# on build-1, before he is ever asked to test. A release gate: see
# docs/owner-rehearsal.md.
#
#   scripts/owner-rehearsal.sh <commit> [--out DIR] [--cli P] [--appimage P] [--apk P] [-v]
#   scripts/owner-rehearsal.sh <commit> --lanes [...]   the same steps in three
#       lanes at once (A: pair-phone rename group remove; B: pair-cli send exec
#       ssh grant; C: exit-node), each its own backend, X display, emulator
#       (AVD clone owner-rehearsal-a/-c, made here) and namespace; the
#       artifacts are fetched once first. One lane alone: --lane A|B|C.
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
LANES=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2;;
    --lanes) LANES=1; shift;;
    *) ARGS+=("$1"); shift;;
  esac
done

# The X tools (xdotool, import, Xvfb, openbox, the AT-SPI python) come first.
export PATH="$XROOT/wrap:$PATH"
ln -sfn "$XROOT/usr/bin" /tmp/fcx   # Xvfb-fc runs xkbcomp from /tmp/fcx (setup-xroot.sh)
# The app's libraries and fonts on a box with no desktop installed.
: "${REHEARSAL_APP_ENV:=LD_LIBRARY_PATH=$XROOT/usr/lib/x86_64-linux-gnu FONTCONFIG_FILE=$XROOT/fc/fonts.conf XKB_CONFIG_ROOT=$XROOT/usr/share/X11/xkb}"
export REHEARSAL_APP_ENV

PY="$SELF/owner-rehearsal/rehearsal.py"
[ -n "$LANES" ] || exec python3 -u "$PY" "$SHA" --work "$REHEARSAL_WORK" --out "$OUT" "${ARGS[@]}"

# --lanes: the lanes' AVDs are clones of owner-rehearsal (config only: every
# boot wipes the data), so no lane shares an AVD with another run.
avd_home=${ANDROID_AVD_HOME:-$HOME/.android/avd}
for l in a b c; do
  n=owner-rehearsal-$l
  [ -f "$avd_home/$n.ini" ] && continue
  [ -f "$avd_home/owner-rehearsal.avd/config.ini" ] || refuse "no AVD owner-rehearsal under $avd_home to clone"
  mkdir -p "$avd_home/$n.avd"
  sed "s/^AvdId=.*/AvdId=$n/; s/^avd.ini.displayname=.*/avd.ini.displayname=$n/" \
    "$avd_home/owner-rehearsal.avd/config.ini" > "$avd_home/$n.avd/config.ini"
  sed "s#owner-rehearsal.avd#$n.avd#g" "$avd_home/owner-rehearsal.ini" > "$avd_home/$n.ini"
done
t0=$(date +%s)
mkdir -p "$OUT"
rc=0
python3 -u "$PY" "$SHA" --work "$REHEARSAL_WORK" --out "$OUT/prep" --lane prep "${ARGS[@]}" > "$OUT/prep.txt" 2>&1 || rc=$?
sed 's/^/[prep] /' "$OUT/prep.txt"
[ "$rc" = 0 ] || { echo "REFUSED: the artifacts step did not pass (rc $rc); evidence in $OUT/prep"; exit 3; }
for l in A B C; do
  python3 -u "$PY" "$SHA" --work "$REHEARSAL_WORK" --out "$OUT/lane-$l" --lane "$l" "${ARGS[@]}" \
    > "$OUT/lane-$l.txt" 2>&1 &
  eval "pid_$l=$!"
done
worst=0
for l in A B C; do
  r=0; eval "wait \$pid_$l" || r=$?
  sed "s/^/[$l] /" "$OUT/lane-$l.txt"
  if [ "$r" = 1 ] || [ "$worst" = 1 ]; then worst=1; elif [ "$r" != 0 ]; then worst=$r; fi
done
word=PASS; [ "$worst" = 1 ] && word=FAIL; [ "$worst" = 3 ] && word=INCOMPLETE
echo "$word: owner rehearsal of ${SHA:0:9} in three lanes, $(( $(date +%s) - t0 )) s; evidence in $OUT"
exit "$worst"
