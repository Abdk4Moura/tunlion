#!/usr/bin/env bash
# K12: a join key with "one of my devices", approved on the owner's laptop
# with `tunlion requests approve`, asks the owner's phone first.
#
# Two owner devices, the laptop and a stand-in for the phone, are proven
# same-owner siblings with both daemons running. The phone's person is played
# by tunlion-core's test-only harness (join_mine::tests::join_key_phone_harness,
# an ignored test with a software chip key). A third device joins with a join
# key choosing mine (the Core joiner). On the laptop, at a real terminal (a
# pty), the owner types the number the joiner shows; the owner proof then asks
# the phone first, over the link, and the phone accepts the Enrol. Everything
# between the sides is the product. Standalone and hermetic, fixture port 8298.
# Not part of a release.
#
#   TUNLION_BIN=... TUNLION_CORE_KEY_BIN=.../join-key \
#   TL_CORE_TEST_BIN=.../tunlion_core-<hash> TUNLION_TEST_VENV=... \
#     bash cli/tests/join-key-phone-gates.sh
set -uo pipefail
if [ -n "${TUNLION_REMOTE_SESSION:-}" ]; then exec env -u TUNLION_REMOTE_SESSION bash "$0" "$@"; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
CORE_BIN="${TUNLION_CORE_KEY_BIN:-$(dirname "$BIN")/join-key}"
CORE="${TL_CORE_TEST_BIN:?set TL_CORE_TEST_BIN to the tunlion-core test binary}"
PORT="${TUNLION_JK_PHONE_PORT:-8298}"
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-jkphone.XXXXXX")"
DA="$WORK/owner"
DJ="$WORK/joiner"

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
for n in laptop phone; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop" "$WORK/$n"; done
as_node() {
  local n="$1"; shift
  env HOME="$WORK/home-$n" TUNLION_CONFIG_DIR="$WORK/$n" TUNLION_NONINTERACTIVE=1 "$BIN" --server "$SERVER" "$@"
}
up_node() {
  env HOME="$WORK/home-$1" TUNLION_CONFIG_DIR="$WORK/$1" \
    "$BIN" --server "$SERVER" up --dir "$WORK/$1-drop" >>"$WORK/up-$1.log" 2>&1 &
  FIX_PIDS+=($!)
}
wait_log() { local i; for i in $(seq 1 $(( $3 * 2 ))); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.5; done; return 1; }
harness() { # harness ACTION [ENV...]
  local a="$1"; shift
  env TL_JK_HARNESS="$a" "$@" "$CORE" --ignored --exact join_mine::tests::join_key_phone_harness --nocapture 2>&1
}

[ -x "$BIN" ] || { echo "no tunlion binary at $BIN"; exit 2; }
[ -x "$CORE_BIN" ] || { echo "no Core key-join helper at $CORE_BIN"; exit 2; }
start_backend
export TUNLION_NONINTERACTIVE=1
init_owner "$DA"
start_acceptor "$DA"
for n in laptop phone; do
  out=$(fs_bounded 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for "$n" --out "$WORK/$n-inv.txt" --yes)
  [ "$(fs_state)" = ok ] || fixture_die "setup: add --for $n: $out"
  out=$(fs_bounded 45 as_node "$n" join --invite-file "$WORK/$n-inv.txt" --name "$n" --no-interactive)
  [ "$(fs_state)" = ok ] || fixture_die "setup: $n join: $out"
done
harness seed TL_ASKER_DIR="$WORK/laptop" TL_PHONE_DIR="$WORK/phone" TL_KEY_OUT="$WORK/key" >"$WORK/seed.log" \
  || fixture_die "setup: seeding the owner store failed: $(tail -5 "$WORK/seed.log" | tr '\n' ' ')"
up_node laptop; up_node phone
wait_log "$WORK/up-laptop.log" "fleet device 'phone' joined the mesh" 60 || fixture_die "setup: laptop and phone never met"

# The joiner: a key join choosing mine, then it serves so its ask travels.
mkdir -p "$DJ"; printf 'server %s\n' "$SERVER" >"$DJ/config"
JOINED=$(timeout 90 "$CORE_BIN" --config-dir "$DJ" --key-file "$WORK/key" --name lab --timeout 60 --mine 2>"$WORK/join.err")
read -r ASK NUM PUB <<<"$(JOINED="$JOINED" "$PYV" -c '
import json, os
d = json.loads(os.environ["JOINED"]); a = d["approval"]
print(a["ask_id"][:12], a["number"], d["device_pub"])' 2>/dev/null)"
[ -n "${ASK:-}" ] || fixture_die "setup: the mine join reported no ask: $JOINED $(tail -3 "$WORK/join.err" | tr '\n' ' ')"
env TUNLION_CONFIG_DIR="$DJ" "$BIN" --server "$SERVER" up --dir "$WORK/Jdrop" >"$WORK/up-joiner.log" 2>&1 &
FIX_PIDS+=($!)
for _ in $(seq 1 60); do as_node laptop requests 2>&1 | grep -qF -- "$ASK" && break; sleep 1; done

say "K12 requests approve asks the phone first"
# The phone's person accepts the first card that opens on it.
harness answer TL_PHONE_DIR="$WORK/phone" TL_WAIT=90 >"$WORK/answer.log" 2>&1 &
HPID=$!
cmd=$(printf '%q ' env -u TUNLION_NONINTERACTIVE HOME="$WORK/home-laptop" TUNLION_CONFIG_DIR="$WORK/laptop" NO_COLOR=1 \
  "$BIN" --server "$SERVER" requests approve "$ASK")
OUT=$({ sleep 4; printf '%s\r' "$NUM"; sleep 100; } | timeout 100 script -qec "$cmd; echo EXIT=\$?" /dev/null 2>&1)
wait "$HPID"; rch=$?
echo "## approve on the laptop: $(printf '%s' "$OUT" | tr '\r' '\n' | grep -E 'Asking|Accepted|one of your devices|EXIT=|refused|Error' | sort -u | tr '\n' '|')"
echo "## phone: $(grep -E '^answered' "$WORK/answer.log")"
DEVS=""
for _ in $(seq 1 30); do
  DEVS=$(as_node laptop devices --json 2>/dev/null)
  DEVS="$DEVS" PUB="$PUB" "$PYV" -c '
import json, os, sys
rows = json.loads(os.environ["DEVS"])["data"]["devices"]
sys.exit(0 if any(r.get("tier") == "FLEET" and r.get("key") == os.environ["PUB"] for r in rows) else 1)' && break
  sleep 1
done
if [ "$rch" = 0 ] && grep -qE '^answered .* Accepted: .*' "$WORK/answer.log" && grep -qF "Add " "$WORK/answer.log" \
   && grep -qF "Asking" <<<"$OUT" && grep -qF "is one of your devices now" <<<"$OUT" && grep -qF "EXIT=0" <<<"$OUT" \
   && DEVS="$DEVS" PUB="$PUB" "$PYV" -c '
import json, os, sys
rows = json.loads(os.environ["DEVS"])["data"]["devices"]
sys.exit(0 if any(r.get("tier") == "FLEET" and r.get("key") == os.environ["PUB"] for r in rows) else 1)'; then
  ok "K12: requests approve asked the phone first; the phone accepted the device's Enrol and the laptop lists it as one of its devices"
else
  tail -5 "$WORK/answer.log"; tail -5 "$WORK/up-laptop.log"
  bad "K12: the approval did not go through the phone first"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "FAILED:${FAILED}"
  exit 1
fi
exit 0
