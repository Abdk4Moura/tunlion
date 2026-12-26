#!/usr/bin/env bash
# "Ask my phone" over a real link: two daemons, the asker (laptop) and a
# stand-in for the owner's phone (phone), proven same-owner siblings. The
# phone's person is played by tunlion-core's test-only harness
# (owner_ask::tests::two_daemon_harness, an ignored test with a software chip
# key); everything between them is the product: the asker's CLI, both
# daemons, the link frames and each side's book. Standalone, hermetic,
# fixture port 8297 ONLY. Never part of a release.
#
#   TUNLION_BIN=/path/to/tunlion TL_CORE_TEST_BIN=/path/to/tunlion_core-<hash> ./ask-phone-daemons.sh
#
# Gates:
#   P0 the asker's `join-key create --json` announces its ask first (owner_ask
#      event), and `requests --json` shows the same ask's row
#   P1 accepted on the phone: the run makes the key (exit 0, one result)
#   P2 declined on the phone: exit 4, "Declined on", nothing made
#   P3 the wrong number picked: exit 4, "didn't match"
#   P4 `requests deny <ask_id>` withdraws it: the run stops (no other proof
#      here), and the phone's card closes as withdrawn over the link
#   P5 the run's stdin closes (the desktop's Cancel): exit 130, and the
#      phone's card closes as withdrawn over the link
set -uo pipefail
if [ -n "${TUNLION_REMOTE_SESSION:-}" ]; then exec env -u TUNLION_REMOTE_SESSION bash "$0" "$@"; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
CORE="${TL_CORE_TEST_BIN:?set TL_CORE_TEST_BIN to the tunlion-core test binary}"
PORT=8297
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-askphone.XXXXXX")"
DA="$WORK/owner"

source "$HERE/lib/fixture.sh"
trap 'exec 7>&- 2>/dev/null; fixture_cleanup' EXIT
for n in laptop phone; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop" "$WORK/$n"; done
as_node() {
  local n="$1"; shift
  env HOME="$WORK/home-$n" TUNLION_CONFIG_DIR="$WORK/$n" "$BIN" --server "$SERVER" "$@"
}
up_node() {
  env HOME="$WORK/home-$1" TUNLION_CONFIG_DIR="$WORK/$1" \
    "$BIN" --server "$SERVER" up --dir "$WORK/$1-drop" >>"$WORK/up-$1.log" 2>&1 &
  FIX_PIDS+=($!)
}
wait_log() { local i; for i in $(seq 1 $(( $3 * 2 ))); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.5; done; return 1; }
harness() { # harness ACTION [ENV...]
  local a="$1"; shift
  env TL_ASK_HARNESS="$a" "$@" "$CORE" --ignored --exact owner_ask::tests::two_daemon_harness --nocapture 2>&1
}
# Start `join-key create --json` on the laptop with stdin a pipe this script
# holds open (fd 7); its stdout goes to $WORK/$1.out, rc to $WORK/$1.rc.
start_ask() { # start_ask TAG
  rm -f "$WORK/$1.fifo"; mkfifo "$WORK/$1.fifo"
  ( as_node laptop join-key create --group ci --json <"$WORK/$1.fifo" >"$WORK/$1.out" 2>"$WORK/$1.err"; echo $? >"$WORK/$1.rc" ) &
  exec 7<>"$WORK/$1.fifo"
}
event_field() { # event_field TAG FIELD: from the run's first stdout line
  "$PYV" -c 'import json,sys
for l in open(sys.argv[1]):
    l=l.strip()
    if not l: continue
    d=json.loads(l)
    if d.get("event")=="owner_ask": print(d[sys.argv[2]]); break' "$WORK/$1.out" "$2" 2>/dev/null
}
wait_event() { # up to 120 s: the run first opens the store, the daemon holds its lock at times
  local i t0=$SECONDS
  for i in $(seq 1 240); do
    if [ -n "$(event_field "$1" ask_id)" ]; then echo "## $1: the ask was announced after $((SECONDS - t0)) s"; return 0; fi
    sleep 0.5
  done
  return 1
}
wait_rc() { local i; for i in $(seq 1 $(( $2 * 2 ))); do [ -s "$WORK/$1.rc" ] && return 0; sleep 0.5; done; return 1; }
result() { tail -1 "$WORK/$1.out"; }
phone_card_state() { # phone_card_state ASK_ID: Open, Withdrawn, ...
  harness cards TL_PHONE_DIR="$WORK/phone" | awk -v id="$1" '$1=="card" && $2==id {print $3}'
}
wait_card() { local i; for i in $(seq 1 60); do [ "$(phone_card_state "$1")" = "$2" ] && return 0; sleep 1; done; return 1; }

start_backend
init_owner "$DA"
start_acceptor "$DA"
for n in laptop phone; do
  out=$(fs_bounded 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for "$n" --out "$WORK/$n-inv.txt" --yes)
  [ "$(fs_state)" = ok ] || fixture_die "setup: add --for $n: $out"
  out=$(fs_bounded 45 as_node "$n" join --invite-file "$WORK/$n-inv.txt" --name "$n" --no-interactive)
  [ "$(fs_state)" = ok ] || fixture_die "setup: $n join: $out"
done
harness seed TL_ASKER_DIR="$WORK/laptop" TL_PHONE_DIR="$WORK/phone" >"$WORK/seed.log" \
  || fixture_die "setup: seeding the owner store failed: $(tail -5 "$WORK/seed.log" | tr '\n' ' ')"
up_node laptop; up_node phone
wait_log "$WORK/up-laptop.log" "fleet device 'phone' joined the mesh" 60 || fixture_die "setup: laptop and phone never met"
sleep 2

say "P0 + P1 accept"
start_ask P1
if wait_event P1; then
  id=$(event_field P1 ask_id); nn=$(event_field P1 number)
  row=$(as_node laptop requests --json </dev/null 2>/dev/null | "$PYV" -c 'import json,sys
d=json.load(sys.stdin); r=[x for x in d.get("owner_asks",[]) if x["ask_id"]==sys.argv[1]]
print(r[0]["number"] if r else "none")' "$id")
  if [ "$row" = "$nn" ]; then ok "gateP0: the run announced its ask ($nn) and requests --json shows its row"
  else bad "gateP0: the report row says $row for the announced $nn"; fi
  harness answer TL_PHONE_DIR="$WORK/phone" TL_ACTION=accept TL_WAIT=60 >"$WORK/P1.harness"
  # stdin stays open until the run ends: closing it is a Cancel (P5).
  wait_rc P1 90
  exec 7>&-
  if [ "$(cat "$WORK/P1.rc")" = 0 ] && grep -q '"ok":true' <<<"$(result P1)" && grep -q '"token":"tlk_' <<<"$(result P1)"; then
    ok "gateP1: accepted on the phone over the link, the key is made"
  else bad "gateP1: rc=$(cat "$WORK/P1.rc" 2>/dev/null) $(result P1 | cut -c1-160) $(tail -2 "$WORK/P1.harness" | tr '\n' ' ')"; fi
else bad "gateP0: no owner_ask event: $(head -c 300 "$WORK/P1.out") $(tail -3 "$WORK/P1.err" | tr '\n' ' ')"; exec 7>&-; fi

say "P2 decline"
start_ask P2
wait_event P2 && harness answer TL_PHONE_DIR="$WORK/phone" TL_ACTION=decline TL_WAIT=60 >"$WORK/P2.harness"
wait_rc P2 90; exec 7>&-
if [ "$(cat "$WORK/P2.rc" 2>/dev/null)" = 4 ] && grep -q "Declined on" <<<"$(result P2)"; then
  ok "gateP2: declined on the phone: exit 4, nothing made"
else bad "gateP2: rc=$(cat "$WORK/P2.rc" 2>/dev/null) $(result P2 | cut -c1-160)"; fi

say "P3 wrong number"
start_ask P3
wait_event P3 && harness answer TL_PHONE_DIR="$WORK/phone" TL_ACTION=wrong TL_WAIT=60 >"$WORK/P3.harness"
wait_rc P3 90; exec 7>&-
if [ "$(cat "$WORK/P3.rc" 2>/dev/null)" = 4 ] && grep -q "didn't match" <<<"$(result P3)"; then
  ok "gateP3: the wrong number: exit 4, nothing made"
else bad "gateP3: rc=$(cat "$WORK/P3.rc" 2>/dev/null) $(result P3 | cut -c1-160)"; fi

say "P4 requests deny"
start_ask P4
if wait_event P4; then
  id=$(event_field P4 ask_id)
  wait_card "$id" Open
  as_node laptop requests deny "$id" </dev/null >"$WORK/P4.deny" 2>&1; rcd=$?
  wait_rc P4 60
  if [ "$rcd" = 0 ] && [ "$(cat "$WORK/P4.rc" 2>/dev/null)" != 0 ] && wait_card "$id" Withdrawn; then
    ok "gateP4: requests deny withdrew the ask; the phone's card closed over the link"
  else bad "gateP4: deny rc=$rcd run rc=$(cat "$WORK/P4.rc" 2>/dev/null) card=$(phone_card_state "$id")"; fi
else bad "gateP4: no owner_ask event"; fi
exec 7>&-

say "P5 stdin closes"
start_ask P5
if wait_event P5; then
  id=$(event_field P5 ask_id)
  wait_card "$id" Open
  exec 7>&-
  wait_rc P5 30
  if [ "$(cat "$WORK/P5.rc" 2>/dev/null)" = 130 ] && wait_card "$id" Withdrawn; then
    ok "gateP5: stdin closed: exit 130, and the phone's card closed over the link"
  else bad "gateP5: rc=$(cat "$WORK/P5.rc" 2>/dev/null) card=$(phone_card_state "$id")"; fi
else bad "gateP5: no owner_ask event"; exec 7>&-; fi

echo
echo "ask-phone daemons: $PASS passed, $FAIL failed${FAILED:+ ($FAILED )}"
echo "work: $WORK"
[ "$FAIL" = 0 ]
