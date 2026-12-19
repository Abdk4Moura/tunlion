#!/usr/bin/env bash
# Owner changes that wait for owner proof, routed to the owner's phone where a
# person reads the number: two daemons, the owner's server (owner, which holds
# the fleet key but no owner key) and a stand-in for the owner's phone
# (phone), proven same-owner siblings. The phone's person is played by
# tunlion-core's test-only harness (owner_ask::tests::two_daemon_harness, as
# in ask-phone-daemons.sh); everything else is the product, driven in a real
# pseudo-terminal (lib/pty_steps.py). Standalone, hermetic, fixture port 8298
# ONLY. Never part of a release.
#
#   TUNLION_BIN=/path/to/tunlion TL_CORE_TEST_BIN=/path/to/tunlion_core-<hash> ./queue-asks-phone.sh
#
# Gates:
#   Q1 `pending confirm` with a queued enrolment and no owner key here asks
#      the phone (the number line); accepted, the change applies and the
#      queue is empty
#   Q2 an enrolment queued, then signed another way (`enrol` at the prompt,
#      the phone accepts): the next `pending` says it is done and drops it
#   Q3 `add --for device` with no owner key here: when the device joins, the
#      add screen asks the phone with the number line, as `join-key create` does;
#      accepted, the device is enrolled and nothing is queued
#   Q4 the same add, declined on the phone: final, nothing is queued
#   Q5 the same add, Esc and Esc at the other ways: cancelled, it is queued
set -uo pipefail
if [ -n "${TUNLION_REMOTE_SESSION:-}" ]; then exec env -u TUNLION_REMOTE_SESSION bash "$0" "$@"; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
CORE="${TL_CORE_TEST_BIN:?set TL_CORE_TEST_BIN to the tunlion-core test binary}"
PORT=8298
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-queueasks.XXXXXX")"
DA="$WORK/owner"
PTY="$HERE/lib/pty_steps.py"

source "$HERE/lib/fixture.sh"
trap 'fixture_cleanup' EXIT
for n in owner phone dev1 dev2 dev3 dev4 dev5; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop" "$WORK/$n"; done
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
# The phone's person, in the background: answers the next open card.
answer_cmd() { # answer_cmd ACTION LOG
  printf 'env TL_ASK_HARNESS=answer TL_PHONE_DIR=%q TL_ACTION=%s TL_WAIT=90 %q --ignored --exact owner_ask::tests::two_daemon_harness --nocapture >%q 2>&1 &' \
    "$WORK/phone" "$1" "$CORE" "$2"
}
# Run a command on the owner's server in a pty with the steps in $1.
on_owner_pty() { # on_owner_pty TAG STEPS_JSON CMD...
  local tag="$1" steps="$2"; shift 2
  printf '%s' "$steps" >"$WORK/$tag.steps"
  env HOME="$WORK/home-owner" TUNLION_CONFIG_DIR="$DA" TERM=xterm PTY_STEPS_DRAIN=90 \
    python3 "$PTY" "$WORK/$tag.log" "$WORK/$tag.steps" -- "$BIN" --server "$SERVER" "$@"
}
pending_count() { as_node owner pending --json </dev/null 2>/dev/null | "$PYV" -c 'import json,sys; print(json.load(sys.stdin)["count"])'; }
key_of() { python3 -c "import sys;print(open(sys.argv[1],'rb').read()[-32:].hex())" "$WORK/$1/overlay.ed25519"; }
nn_line='Choose [0-9]{2} on your phone'

start_backend
init_owner "$DA"
start_acceptor "$DA"
ACC_PID="${FIX_PIDS[-1]}"
out=$(fs_bounded 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for phone --out "$WORK/phone-inv.txt" --yes)
[ "$(fs_state)" = ok ] || fixture_die "setup: add --for phone: $out"
out=$(fs_bounded 45 as_node phone join --invite-file "$WORK/phone-inv.txt" --name phone --no-interactive)
[ "$(fs_state)" = ok ] || fixture_die "setup: phone join: $out"
for n in dev1 dev2; do
  as_node "$n" setup --posture files --primary-device --name "$n" --phrase-out "$WORK/$n.rec.txt" --yes >/dev/null 2>&1 || fixture_die "setup: init $n"
done
harness seed TL_ASKER_DIR="$DA" TL_PHONE_DIR="$WORK/phone" >"$WORK/seed.log" \
  || fixture_die "setup: seeding the owner store failed: $(tail -5 "$WORK/seed.log" | tr '\n' ' ')"
# The owner's daemon reopens the seeded store.
kill "$ACC_PID" 2>/dev/null; sleep 1
start_acceptor "$DA"
up_node phone
wait_log "$WORK/up-phone.log" "joined the mesh|fleet device" 60 || fixture_die "setup: owner and phone never met"
sleep 3

say "Q1 pending confirm asks the phone"
as_node owner enrol "$(key_of dev1)" --yes </dev/null >"$WORK/Q1.queue" 2>&1
q=$(pending_count)
on_owner_pty Q1 "[
  {\"expect\": \"Confirm and apply these changes\", \"send\": \"y\\r\"},
  {\"expect\": \"$nn_line\", \"sh\": \"$(answer_cmd accept "$WORK/Q1.harness")\"},
  {\"expect\": \"Applied batch\", \"timeout\": 120}
]" pending confirm; rc=$?
if [ "$q" = 1 ] && [ "$rc" = 0 ] && [ "$(pending_count)" = 0 ] && grep -q "Accepted on" "$WORK/Q1.log"; then
  ok "gateQ1: pending confirm asked the phone with the number line; accepted, applied, queue empty"
else bad "gateQ1: queued=$q rc=$rc left=$(pending_count) $(tail -c 400 "$WORK/Q1.log" | tr '\n\r' '  ')"; fi

say "Q2 a queued enrolment signed another way leaves the queue"
k2=$(key_of dev2)
as_node owner enrol "$k2" --yes </dev/null >"$WORK/Q2.queue" 2>&1
q=$(pending_count)
on_owner_pty Q2 "[
  {\"expect\": \"Enrol it\\\\? \\\\[y/N\\\\]\", \"send\": \"y\\r\"},
  {\"expect\": \"$nn_line\", \"sh\": \"$(answer_cmd accept "$WORK/Q2.harness")\"},
  {\"expect\": \"is enrolled\", \"timeout\": 120}
]" enrol "$k2"; rc=$?
said=$(as_node owner pending </dev/null 2>&1)
if [ "$q" = 1 ] && [ "$rc" = 0 ] && echo "$said" | grep -q "is enrolled in your mesh already" && [ "$(pending_count)" = 0 ]; then
  ok "gateQ2: enrolled at the prompt by the phone; pending said so and dropped the queued entry"
else bad "gateQ2: queued=$q rc=$rc left=$(pending_count) pending said: $(echo "$said" | tr '\n' ' ' | cut -c1-300) $(tail -c 300 "$WORK/Q2.log" | tr '\n\r' '  ')"; fi

add_steps() { # add_steps NODE ACTION FINAL: NODE joins with the code the add shows
  local join="env HOME=$WORK/home-$1 TUNLION_CONFIG_DIR=$WORK/$1 $BIN --server $SERVER join \$(cat $WORK/$1-code.txt) --name $1 </dev/null >$WORK/$1-join.log 2>&1 &"
  python3 -c 'import json,sys
code, join, nn, ans, final = sys.argv[1:]
print(json.dumps([
  {"expect": code, "save": join.split("cat ")[1].split(")")[0], "sh": join},
  {"expect": nn, "timeout": 120, "sh": ans},
  {"expect": final, "timeout": 120},
]))' '\b[A-Za-z]+-[A-Za-z]+-[0-9]{4}\b' "$join" "$nn_line" "$(answer_cmd "$2" "$WORK/$1.harness")" "$3"
}

say "Q3 add --for device asks the phone when the device joins"
on_owner_pty Q3 "$(add_steps dev3 accept "dev3 is enrolled")" add --for device --name dev3 --allow transfer; rc=$?
if [ "$rc" = 0 ] && grep -qE "$nn_line" "$WORK/Q3.log" && grep -q "Accepted on" "$WORK/Q3.log" && [ "$(pending_count)" = 0 ]; then
  ok "gateQ3: the add screen asked the phone with the number line; accepted, dev3 enrolled, nothing queued"
else bad "gateQ3: rc=$rc left=$(pending_count) join=$(tail -2 "$WORK/dev3-join.log" | tr '\n' ' ') $(tail -c 500 "$WORK/Q3.log" | tr '\n\r' '  ')"; fi

say "Q4 declined on the phone: final, nothing queued"
on_owner_pty Q4 "$(add_steps dev4 decline "nothing was queued")" add --for device --name dev4 --allow transfer; rc=$?
if grep -q "Declined on" "$WORK/Q4.log" && grep -q "nothing was queued" "$WORK/Q4.log" && [ "$(pending_count)" = 0 ]; then
  ok "gateQ4: declined on the phone; the add said so and queued nothing"
else bad "gateQ4: rc=$rc left=$(pending_count) $(tail -c 500 "$WORK/Q4.log" | tr '\n\r' '  ')"; fi

say "Q5 Esc, then Esc at the other ways: cancelled, so it waits in the queue"
on_owner_pty Q5 "$("$PYV" -c 'import json,sys
code, join, nn = sys.argv[1:]
print(json.dumps([
  {"expect": code, "save": join.split("cat ")[1].split(")")[0], "sh": join},
  {"expect": nn, "timeout": 120, "wait": 2, "send": "\x1b"},
  {"expect": "Recovery phrase", "wait": 2, "send": "\x1b"},
  {"expect": "not enrolled in your mesh yet", "timeout": 60},
]))' '\b[A-Za-z]+-[A-Za-z]+-[0-9]{4}\b' "env HOME=$WORK/home-dev5 TUNLION_CONFIG_DIR=$WORK/dev5 $BIN --server $SERVER join \$(cat $WORK/dev5-code.txt) --name dev5 </dev/null >$WORK/dev5-join.log 2>&1 &" "$nn_line")" add --for device --name dev5 --allow transfer; rc=$?
if grep -q "Cancelled. Nothing was signed." "$WORK/Q5.log" && [ "$(pending_count)" = 1 ]; then
  ok "gateQ5: Esc twice cancelled the ask; the enrolment waits in the queue"
else bad "gateQ5: rc=$rc left=$(pending_count) $(tail -c 500 "$WORK/Q5.log" | tr '\n\r' '  ')"; fi

echo
echo "queue asks phone: $PASS passed, $FAIL failed${FAILED:+ ($FAILED )}"
echo "work: $WORK"
[ "$FAIL" = 0 ]
