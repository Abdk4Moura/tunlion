#!/usr/bin/env bash
# #238: a write to devices.json that reports success must persist. `demote --to
# cut`, `promote` and the daemon's periodic liveness sweep all read-modify-write
# devices.json; before the sidecar lock the sweep could clobber the
# freshly-written `certRevoked`, so a revoke intermittently reported success and
# did not stick. Standalone, hermetic, fixture port 8117 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./devices-write-race-gates.sh
#
# What makes this gate able to see the race (#893). The sweep
# (`upkeep::liveness`, every 8 s) rewrites the WHOLE file once per present link,
# each a few milliseconds of read, backup, fsync and rename. A lost update needs
# a demote or promote to land inside one of those windows. The gate as first
# written made one demote every two seconds with one link stamping, and with
# the lock REMOVED it lost nothing in 12 of 12 CI runs: it could not fail. This
# version failed 12 of 12 runs with the lock removed. The same race is also
# pinned at the store layer, deterministically, by the cross-process unit test
# liveness_stamps_and_verb_writes_lose_no_update (recv/store/tests.rs). So:
#   * three BYSTANDER devices hold live shells, so every sweep tick is three
#     concurrent rewrites; the loop never cuts them (a cut ends the cut device's
#     own session, which stopped the sweep's writes for it mid-loop);
#   * demote and promote alternate back to back for HAMMER_S seconds (several
#     sweep periods), and EVERY write is checked, both directions: a revoke
#     that did not stick, and a restore that did not stick;
#   * before hammering, the gate waits until it has SEEN a sweep stamp, not a
#     fixed sleep (a 5 s sleep raced the 8 s stamp and could read nothing), and
#     it requires the sweep to keep stamping during the hammer. Any of these
#     unobserved is a failure, never a vacuous pass.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8117
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-devices-race.XXXXXX")"
DA="$WORK/A"
HAMMER_S=34                  # > 4 sweep periods
BYSTANDERS="charlie delta echo"

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

start_backend
init_owner "$DA"
start_acceptor "$DA"
enroll_delegate bravo --allow shell
for b in $BYSTANDERS; do enroll_delegate "$b" --allow shell; done

json_get() { python3 -c "import json,sys; d=json.load(open('$1')); r=[x for x in d if x['name']=='$2']; print(r[0].get('$3')) if r else print('')"; }
# A device's lastSeen as an integer, or empty when absent or unreadable. Read by
# integer only, so "None" can never compare as an advance.
seen() { local v; v=$(json_get "$DA/devices.json" "$1" lastSeen 2>/dev/null); case "$v" in ''|*[!0-9]*) echo "" ;; *) echo "$v" ;; esac; }
revoked() { json_get "$DA/devices.json" bravo certRevoked; }

WAIT_S=45   # link up, then a sweep stamp after the connect stamp (a same-second stamp is invisible), on a slow runner

# Live shells from the bystanders keep the daemon's liveness sweep rewriting
# devices.json for the whole hammer, the exact condition under which #238 bites.
SHELL_T0=$(date +%s)
for b in $BYSTANDERS; do
  env TUNLION_CONFIG_DIR="$WORK/$b" "$BIN" --server "$SERVER" shell alpha -- \
    'for i in $(seq 1 300); do echo TICK-$i; sleep 1; done' >"$WORK/pty-$b.out" 2>"$WORK/pty-$b.err" &
  FIX_PIDS+=($!)
done

# Wait for the real condition: every bystander's connect stamp (lastSeen at or
# after the shells started), then a LATER stamp on one of them, which only the
# periodic sweep writes.
declare -A CONNECT=()
SWEEP_SEEN=""
deadline=$(( $(date +%s) + WAIT_S ))
while [ "$(date +%s)" -lt "$deadline" ] && [ -z "$SWEEP_SEEN" ]; do
  for b in $BYSTANDERS; do
    v=$(seen "$b")
    [ -n "$v" ] && [ "$v" -ge "$SHELL_T0" ] || continue
    if [ -z "${CONNECT[$b]:-}" ]; then CONNECT[$b]=$v
    elif [ "$v" -gt "${CONNECT[$b]}" ] && [ "${#CONNECT[@]}" -eq 3 ]; then SWEEP_SEEN=$v; fi
  done
  sleep 0.2
done
echo "## shells started=$SHELL_T0 connect stamps: $(for b in $BYSTANDERS; do printf '%s=%s ' "$b" "${CONNECT[$b]:-none}"; done)sweep stamp=${SWEEP_SEEN:-none}"
if [ -z "$SWEEP_SEEN" ]; then
  for b in $BYSTANDERS; do
    echo "## $b pty.out: $(tail -c 200 "$WORK/pty-$b.out" | tr '\n' ' ')"
    echo "## $b pty.err: $(tail -c 400 "$WORK/pty-$b.err" | tr '\n' ' ')"
  done
  fixture_die "precondition: no liveness-sweep stamp with all bystander links up within ${WAIT_S}s; the hammer would race nothing"
fi

# The hammer. Each command's exit status is kept: a write that REPORTED
# success and then is not on disk is lost. A refusal is the same defect seen by
# the product itself: demote and promote alternate strictly, so "already cut
# off" means the promote before it reported success and was clobbered back
# (after our check read it), and "already your device" the same for a demote.
# The fixed build refused nothing in 36 CI runs; the build without the lock
# refused 4 times in every one of 12.
stamps() { local t=0 b v; for b in $BYSTANDERS; do v=$(seen "$b"); t=$((t + ${v:-0})); done; echo "$t"; }
STAMP_START=$(stamps); PREV_STAMP=$STAMP_START; ADVANCES=0
DEMOTES=0; PROMOTES=0; REFUSED=0; LOST_REVOKE=0; LOST_RESTORE=0
end=$(( $(date +%s) + HAMMER_S ))
while [ "$(date +%s)" -lt "$end" ]; do
  if env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" demote bravo --to cut --yes >/dev/null 2>"$WORK/cmd.err"; then
    DEMOTES=$((DEMOTES+1))
    [ "$(revoked)" = "True" ] || LOST_REVOKE=$((LOST_REVOKE+1))
  else
    REFUSED=$((REFUSED+1)); { echo "demote:"; tail -3 "$WORK/cmd.err"; } >>"$WORK/refused.log"
  fi
  if env TUNLION_CONFIG_DIR="$DA" "$BIN" promote bravo >/dev/null 2>"$WORK/cmd.err"; then
    PROMOTES=$((PROMOTES+1))
    [ "$(revoked)" != "True" ] || LOST_RESTORE=$((LOST_RESTORE+1))
  else
    REFUSED=$((REFUSED+1)); { echo "promote:"; tail -3 "$WORK/cmd.err"; } >>"$WORK/refused.log"
  fi
  v=$(stamps)
  if [ "$v" -gt "$PREV_STAMP" ]; then ADVANCES=$((ADVANCES+1)); PREV_STAMP=$v; fi
done
# A clobber can land after the check that followed its write; the last write
# must still be on disk once every in-flight sweep write has finished.
if env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" demote bravo --to cut --yes >/dev/null 2>"$WORK/cmd.err"; then
  DEMOTES=$((DEMOTES+1))
else
  REFUSED=$((REFUSED+1)); { echo "demote:"; tail -3 "$WORK/cmd.err"; } >>"$WORK/refused.log"
fi
sleep 2
[ "$(revoked)" = "True" ] || LOST_REVOKE=$((LOST_REVOKE+1))

echo "## hammer ${HAMMER_S}s: $DEMOTES demotes, $PROMOTES promotes, $REFUSED refused; sweep stamp rounds seen: $ADVANCES"
echo "## lost: $LOST_REVOKE revokes, $LOST_RESTORE restores"
[ -s "$WORK/refused.log" ] && echo "## refusals (first 12 lines):" && head -12 "$WORK/refused.log" | sed 's/^/##   /'

# HAMMER_S spans more than four sweep periods, so a sweep that kept running
# stamps several times; fewer than two rounds means the writes raced nothing
# for most of the hammer. Too few writes is the same: nothing was exercised.
if [ "$ADVANCES" -ge 2 ] && [ "$DEMOTES" -ge 20 ]; then
  ok "vacuity: $DEMOTES revokes and $PROMOTES restores ran while the liveness sweep stamped $ADVANCES rounds over 3 live links"
else
  bad "vacuity: sweep rounds=$ADVANCES (need >= 2), revokes=$DEMOTES (need >= 20); this gate proved nothing"
fi

if [ "$LOST_REVOKE" -gt 0 ] || [ "$LOST_RESTORE" -gt 0 ] || [ "$REFUSED" -gt 0 ]; then
  bad "a devices.json write reported success but did not persist ($LOST_REVOKE revokes and $LOST_RESTORE restores read back lost, $REFUSED commands found their predecessor's write gone)"
else
  ok "every revoke and restore persisted under a concurrent liveness sweep"
fi

echo
echo "==========================================="
echo "devices-write-race gates: $PASS passed, $FAIL failed${FAILED:+ -- failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
