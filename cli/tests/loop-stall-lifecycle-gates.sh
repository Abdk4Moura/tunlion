#!/usr/bin/env bash
# `devices vouch` between two of the owner's enrolled devices, with real
# stores. A vouch travels over the introducer's pairing with each side, and
# whether it has one is the one reach decision (device_names::reach_of). An
# owner reaches its enrolled devices over the fleet mesh, not by a pairing, so
# the vouch is refused, before anything is said about introducing them.
# It once printed "bravo and charlie are both your devices ... This adds a
# direct pairing" and then failed "'bravo' is not a known device": the
# decision read the certificate store and the delivery read the pairings.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/measure/tunlion}"
PORT=${PORT:-8144}
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-vouch.XXXXXX")"
DA="$WORK/alpha"
source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
KNOWN_RED_ALLOW=()

for n in alpha bravo charlie; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop"; done
export HOME="$WORK/home-alpha"

start_backend
init_owner "$DA"
start_acceptor "$DA"
enroll_delegate bravo
enroll_delegate charlie

out=$(fs_bounded 30 env HOME="$WORK/home-alpha" TUNLION_CONFIG_DIR="$DA" \
  "$BIN" --server "$SERVER" devices vouch bravo charlie -y --no-interactive 2>&1)
state=$(fs_state)
echo "$out" | tail -4
rc=$(fs_rc)
[ "$state" = err ] && [ "$rc" = 4 ] && ok "the vouch ended with a refusal (exit 4, denied), not a hang" \
  || bad "the vouch did not end with a refusal (state=$state exit=$rc)"
case "$out" in
  *"both your devices"*) bad "the vouch announced an introduction it cannot deliver" ;;
  *"holds no pairing"*) ok "the vouch is refused before it introduces anything: no pairing to deliver over" ;;
  *) bad "the vouch gave another answer" ;;
esac
case "$out" in
  *"not a known device"*) bad "a device the owner enrolled was called unknown" ;;
  *) ok "both enrolled devices were known" ;;
esac

declare_known_red_summary
[ "$FAIL" -eq 0 ]
