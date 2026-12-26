#!/usr/bin/env bash
# A fleet sibling asking for a shell it was never granted is REFUSED, fast and
# by name, instead of timing out as "can't reach". Standalone, hermetic,
# fixture port 8127.
#
#   TUNLION_BIN=/path/to/tunlion ./sibling-shell-refusal-gates.sh
#
# Owner report: a fleet sibling (Windows, then with no daemon control socket)
# ran `tunlion shell ci-worker-N` against a CI worker
# serving shell to its owner, saw "waiting for known
# device..." and then "can't reach ... couldn't establish a link in 45s",
# although the worker was online.
#
# Topology, every node with its own HOME and config dir:
#
#   alpha    owner (`tunlion setup`), its own acceptor
#   bravo    alpha's device (the code ceremony), the dialing sibling
#   charlie  alpha's device, `up --userspace`; its engine decides on the
#            mesh store it holds
#
# One mesh per owner: bravo and charlie are members by the store's signed
# Enrol, so bravo is known to charlie with no step of its own, and a grant on
# charlie is the owner's, signed at alpha with owner proof.
#
# Gates:
#   B   brokered: bravo's daemon is reachable, so the dial meets charlie on a
#       private brokered rendezvous; shell is refused within the bound, names
#       the missing grant, and prints the command that asks for it
#   W   repeated: the same refusal on every attempt, each one carried by the
#       link bravo's daemon holds to charlie (a member is reached over that
#       link, never by a cold dial: there is no fleet-secret fallback to a
#       member any more), so no attempt can pass by reaching another device
#   G   no authorization was weakened: no attempt produced a shell, and after
#       the owner grants bravo shell on charlie (owner proof, lib/access.sh)
#       bravo's shell runs, on every repeat, over the daemon's link
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=${PORT:-8127}
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-sibshell.XXXXXX")"
DA="$WORK/alpha"
# A refusal arrives in milliseconds once the link is up; the link itself takes
# a few seconds. Well under the 45 s connect timeout the bug produced.
REFUSE_SECS=${REFUSE_SECS:-20}

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
KNOWN_RED_ALLOW=()

for n in alpha bravo charlie; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop"; done
export HOME="$WORK/home-alpha"

as_node() {
  local n="$1"; shift
  env HOME="$WORK/home-$n" TUNLION_CONFIG_DIR="$WORK/$n" "$BIN" --server "$SERVER" "$@"
}
wait_log() {
  local i
  for i in $(seq 1 $(( $3 * 2 ))); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.5; done
  return 1
}

start_backend
init_owner "$DA"
start_acceptor "$DA"
enroll_delegate bravo
enroll_delegate charlie --allow transfer,shell

say "setup: bravo plain up, charlie up --userspace"
env HOME="$WORK/home-bravo" TUNLION_CONFIG_DIR="$WORK/bravo" TUNLION_LOG=debug \
  "$BIN" --server "$SERVER" up --dir "$WORK/bravo-drop" >"$WORK/up-bravo.log" 2>&1 &
FIX_PIDS+=($!)
env HOME="$WORK/home-charlie" TUNLION_CONFIG_DIR="$WORK/charlie" TUNLION_LOG=debug \
  "$BIN" --server "$SERVER" up --userspace --dir "$WORK/charlie-drop" \
  --no-interactive >"$WORK/up-charlie.log" 2>&1 &
FIX_PIDS+=($!)
# bravo is a member with no grant on charlie: its shell is then refused for
# the missing grant, not as an unknown device.
wait_log "$WORK/up-bravo.log" "fleet device 'charlie' joined the mesh" 60 \
  || fixture_die "setup: bravo never admitted charlie: $(grep -iE 'fleet|roster' "$WORK/up-bravo.log" | tail -5)"
wait_log "$WORK/up-charlie.log" "fleet device 'bravo' joined the mesh" 30 \
  || fixture_die "setup: charlie never admitted bravo"

# Shell, non-interactive (stdin not a tty): `-- echo` runs one command.
try_shell() { # try_shell TAG MARK
  local t0 t1
  t0=$(date +%s)
  fs_cli 60 env TUNLION_CONNECT_SECS=45 ${SHELL_LOG:+TUNLION_LOG="$SHELL_LOG"} HOME="$WORK/home-bravo" TUNLION_CONFIG_DIR="$WORK/bravo" \
    "$BIN" --server "$SERVER" shell charlie -- echo "$2" </dev/null
  t1=$(date +%s)
  echo $(( t1 - t0 )) > "$WORK/$1.secs"
  fs_out > "$WORK/$1.out"
}
assert_refused() { # assert_refused TAG MARK
  local secs out
  secs=$(cat "$WORK/$1.secs"); out="$WORK/$1.out"
  if grep -q "$2" "$out"; then bad "gate$1-1: an ungranted sibling got a shell"; return; fi
  if [ "$(fs_rc)" != 0 ] && [ "$secs" -le "$REFUSE_SECS" ] && ! grep -q "can't reach" "$out"; then
    ok "gate$1-1: refused in ${secs}s, not reported as unreachable"
  else bad "gate$1-1: rc=$(fs_rc) after ${secs}s: $(tail -4 "$out" | tr '\n' ' ')"; fi
  if grep -q "shell refused: no grant allows it" "$out" && grep -q -- "--request" "$out"; then
    ok "gate$1-2: names the missing grant and the command that asks for it"
  else bad "gate$1-2: no missing-grant reason or '--request' hint: $(tail -4 "$out" | tr '\n' ' ')"; fi
}

say "B: brokered dial (bravo's daemon answers its control socket)"
try_shell B SHELL-MARK-B
assert_refused B SHELL-MARK-B

# Several attempts, each asserted: each must be refused by name, and each must
# have arrived at charlie on the link the fleet admitted bravo on (the link the
# two daemons hold): charlie logs every pty-open with the link it came on.
W_REPS=${W_REPS:-4}
bravo_link() {
  grep -E 'fhello-verdict pid=[^ ]+ .*outcome=admitted .*name="bravo"' "$WORK/up-charlie.log" | tail -1 | sed -E 's/.*fhello-verdict pid=([^ ]+).*/\1/'
}
on_daemon_link() { # $1 = charlie log line count before the attempt
  local pid; pid=$(bravo_link)
  [ -n "$pid" ] && grep -qF "ctl rx pty-open <- $pid" <<<"$(tail -n +"$(( $1 + 1 ))" "$WORK/up-charlie.log")"
}

say "W: repeated through bravo's daemon link, x$W_REPS"
# W_REPS attempts, each asserted: the repetition is the test, not a retry.
for ((i = 1; i <= W_REPS; i++)); do
  mark=$(wc -l <"$WORK/up-charlie.log")
  try_shell "W$i" SHELL-MARK-W
  if on_daemon_link "$mark"; then assert_refused "W$i" SHELL-MARK-W
  else bad "gateW$i-1: the attempt did not reach charlie on the daemons' link"; bad "gateW$i-2: not asserted, the attempt did not reach charlie on the daemons' link"; fi
done

say "G: the refusal is the grant decision, not a broken link"
{ access_grant "$DA" "$WORK/bravo" "$WORK/charlie" shell && access_store_reached "$DA" "$WORK/charlie" 60 "$WORK/up-charlie.log"; } >"$WORK/grant-G.log" 2>&1 \
  || bad "gateG-setup: the owner's grant of shell to bravo on charlie did not reach charlie: $(tail -3 "$WORK/grant-G.log" | tr '\n' ' ')"
try_shell G SHELL-MARK-G
if [ "$(fs_rc)" = 0 ] && grep -q SHELL-MARK-G "$WORK/G.out"; then ok "gateG1: shell runs once charlie granted it"
else bad "gateG1: granted shell rc=$(fs_rc): $(tail -4 "$WORK/G.out" | tr '\n' ' ')"; fi
# W_REPS attempts, each asserted: the repetition is the test, not a retry.
for ((i = 1; i <= W_REPS; i++)); do
  mark=$(wc -l <"$WORK/up-charlie.log")
  try_shell "GW$i" SHELL-MARK-GW
  if [ "$(fs_rc)" = 0 ] && grep -q SHELL-MARK-GW "$WORK/GW$i.out" && on_daemon_link "$mark"; then ok "gateGW$i: granted shell over bravo's daemon link"
  else bad "gateGW$i: granted shell rc=$(fs_rc) on the daemon link: $(tail -4 "$WORK/GW$i.out" | tr '\n' ' ')"; fi
done

declare_known_red_summary
echo
echo "sibling-shell-refusal: $PASS passed, $FAIL failed${FAILED:+ ($FAILED )}"
echo "work dir: $WORK"
[ "$FAIL" = 0 ]
