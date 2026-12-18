#!/usr/bin/env bash
# Access that ends on schedule (#881): an approved ask ends when it was given
# to, says so when it ends, and warns before. Standalone, hermetic, fixture
# port 8273 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./access-length-gates.sh
#
# The owner (alpha) enrols two of its devices: charlie, the device being
# reached (the owner's Mac on 2026-12-01), and bravo, the one asking (dvps).
# A device of the owner's own fleet holds no shell on another until it is
# granted, so bravo's shell on charlie comes only from an ask charlie's owner
# approves, filed by bravo's real `exec --request`. charlie holds an access
# store, so an approval is a grant charlie signs on itself.
#
#   N0  never granted: bravo's exec is refused (exit 4) as not granted, never
#       as ended and never as a revoked certificate
#   A0  approving that ask for 2m logs "approved bravo shell for 2m, ends
#       ..." in charlie's daemon log, by device name
#   A1  `devices --json` names that end in capEnds.shell, and `requests
#       --json` lists it under ending_soon with cap "shell"
#   W0  within 10 minutes of the end bravo's exec runs and prints one line on
#       stderr: "note: your shell access on 'charlie' ends in N min"
#   E0  an exec bravo holds open across the end is closed (exit 4), saying
#       its shell access ENDED, not that a certificate was revoked
#   E1  every new exec after the end, for 30 s, is refused (exit 4) saying
#       it ended and how to ask again; none says "revoked this device's
#       certificate" or "promote"
#   E2  charlie's daemon log says "bravo shell ended at ..."
#   R0  a real revoke of the grant reads as a revoke, not as an end, and not
#       as a revoked certificate. PENDING: revoking a grant by its item name
#       lands from the commands lane.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8273
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-access-length.XXXXXX")"
DA="$WORK/owner"
# The approved window, and the live re-check bound (5 s cadence, with room
# for a loaded runner).
WIN=120
BOUND=15

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
KNOWN_RED_ALLOW=()
O_ENV=(env TUNLION_CONFIG_DIR="$DA")
now() { date +%s; }
for n in bravo charlie; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop" "$WORK/$n"; done
as_node() {
  local n="$1"; shift
  env HOME="$WORK/home-$n" TUNLION_CONFIG_DIR="$WORK/$n" "$BIN" --server "$SERVER" "$@"
}
up_node() {
  env HOME="$WORK/home-$1" TUNLION_CONFIG_DIR="$WORK/$1" TUNLION_L2=1 \
    "$BIN" --server "$SERVER" up --dir "$WORK/$1-drop" >>"$WORK/up-$1.log" 2>&1 &
  FIX_PIDS+=($!)
}
wait_log() { local i; for i in $(seq 1 $(( $3 * 2 ))); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.5; done; return 1; }
bexec() { # bexec TAG [cmd...]: one exec from bravo on charlie; $WORK/TAG.{out,err}, rc in $rc
  local tag=$1; shift
  timeout 60 env HOME="$WORK/home-bravo" TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" --no-interactive \
    exec charlie -- "${@:-true}" >"$WORK/$tag.out" 2>"$WORK/$tag.err" </dev/null
  rc=$?
}
ask_id() { # file bravo's ask on charlie (its real --request), print its id
  timeout 30 env HOME="$WORK/home-bravo" TUNLION_CONFIG_DIR="$WORK/bravo" TUNLION_ASK_WAIT_SECS=2 "$BIN" --server "$SERVER" \
    --no-interactive exec charlie --request -- true >"$WORK/ask-$1.out" 2>&1 </dev/null
  as_node charlie requests --json 2>/dev/null </dev/null | python3 -c "
import json,sys
a=[x for x in json.load(sys.stdin)['asks'] if x['peer']=='bravo' and x['capability']=='shell']
print(a[-1]['id'] if a else '')"
}
no_cert_text() { ! grep -qE "revoked this device's certificate|tunlion promote" "$@"; }

start_backend
init_owner "$DA"
start_acceptor "$DA"
T_START=$(now)
# bravo and charlie become the owner's devices the way a person makes one:
# `add --for device` on the owner, `join <code>` on the device (lib/ceremony.sh
# through access_make_device). One mesh per owner: an invitation-file join
# leaves a paired device outside the owner's mesh (the owner's `pending` says
# so and names this ceremony), and the owner's store is the one both hold.
for n in bravo charlie; do
  as_node "$n" set name "$n" >/dev/null 2>&1 || fixture_die "setup: naming $n failed"
  access_make_device "$DA" "$WORK/$n" >"$WORK/$n-member.log" 2>&1 \
    || fixture_die "setup: $n did not become the owner's device: $(tail -3 "$WORK/$n-member.log" | tr '\n' ' ')"
done
up_node bravo; up_node charlie
CHARLIE_PID="${FIX_PIDS[-1]}"
wait_log "$WORK/up-bravo.log" "fleet device 'charlie' joined the mesh" 60 || fixture_die "setup: bravo and charlie never met"
CLOG="$WORK/up-charlie.log"

say "N0: never granted"
bexec n0
cat "$WORK/n0.err"
if [ "$rc" = 4 ] && no_cert_text "$WORK/n0.err" && ! grep -q "ended at" "$WORK/n0.err"; then
  ok "gateN0: an exec with no grant is refused (exit 4) as not granted"
else
  bad "gateN0: a never-granted exec was misreported (rc=$rc)"
fi

say "A0: an approval is logged by device name"
ID1=$(ask_id 1)
cat "$WORK/ask-1.out"
[ -n "$ID1" ] || fixture_die "setup: bravo's --request filed no ask on charlie"
T_APPROVE=$(now)
as_node charlie requests approve "$ID1" --allow shell --for "${WIN}s" >"$WORK/a0.out" 2>&1 </dev/null
rcA=$?
END=$((T_APPROVE + WIN))
cat "$WORK/a0.out"
sleep 1
if [ "$rcA" = 0 ] && grep -q "approved bravo shell for 2m, ends " "$CLOG"; then
  ok "gateA0: charlie's daemon log says: $(grep -o 'approved bravo shell for 2m, ends [0-9:]* UTC' "$CLOG" | head -1)"
else
  grep -i approv "$CLOG" | tail -3
  bad "gateA0: the approval is not in the daemon log by device name (rc=$rcA)"
fi

say "A1: devices --json and requests --json name the same end"
as_node charlie devices --json >"$WORK/a1-dev.json" 2>/dev/null </dev/null
as_node charlie requests --json >"$WORK/a1-req.json" 2>/dev/null </dev/null
A1=$(python3 - "$WORK/a1-dev.json" "$WORK/a1-req.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); r=json.load(open(sys.argv[2]))
row=([x for x in d['data']['devices'] if x['name']=='bravo'] or [{}])[0]
soon=[e for e in r['ending_soon'] if e['name']=='bravo']
print(row.get('capEnds',{}).get('shell'), soon[0].get('cap') if soon else None, soon[0]['ends'] if soon else None)
PY
)
read -r DEV_END SOON_CAP SOON_END <<<"$A1"
echo "## devices capEnds.shell=$DEV_END requests ending_soon cap=$SOON_CAP ends=$SOON_END (approved end ~$END)"
if [ "$DEV_END" = "$SOON_END" ] && [ "$SOON_CAP" = shell ] && [ "$DEV_END" -ge $((END - 3)) ] 2>/dev/null && [ "$DEV_END" -le $((END + 3)) ]; then
  ok "gateA1: both read the grant's own end ($DEV_END), named as shell"
else
  bad "gateA1: devices --json and requests --json disagree on the end"
fi

say "W0: a heads-up before the end"
bexec w0 /bin/echo W0-MARK
cat "$WORK/w0.err"
if [ "$rc" = 0 ] && grep -q W0-MARK "$WORK/w0.out" && grep -q "note: your shell access on 'charlie' ends in [0-9]* min" "$WORK/w0.err" \
   && ! grep -q "note:" "$WORK/w0.out"; then
  ok "gateW0: the exec ran, and stderr warned that the access ends soon"
else
  bad "gateW0: no heads-up before the end (rc=$rc)"
fi

say "E0: an exec held across the end is closed as ended"
( timeout $((WIN + 60)) env HOME="$WORK/home-bravo" TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" --no-interactive \
    exec charlie -- /bin/sleep 600 >"$WORK/e0.out" 2>"$WORK/e0.err" </dev/null; echo $? >"$WORK/e0.rc" ) &
FIX_PIDS+=($!)
while [ "$(now)" -lt "$END" ]; do sleep 1; done
for _ in $(seq 1 $BOUND); do [ -s "$WORK/e0.rc" ] && break; sleep 1; done
RC0=$(cat "$WORK/e0.rc" 2>/dev/null)
cat "$WORK/e0.err"
if [ "$RC0" = 4 ] && grep -q "your shell access on 'charlie' ended at" "$WORK/e0.err" && no_cert_text "$WORK/e0.err"; then
  ok "gateE0: the held exec closed within ${BOUND}s of the end (exit 4), saying the access ended"
else
  bad "gateE0: the held exec was not closed as an end (rc='$RC0')"
fi

say "E1: every exec after the end says it ended, for 30 s"
E1_BAD=0; E1_N=0
T_E1=$(now)
while [ $(( $(now) - T_E1 )) -lt 30 ]; do
  E1_N=$((E1_N + 1))
  bexec "e1-$E1_N" /bin/echo E1-MARK
  echo "## +$(( $(now) - END ))s rc=$rc $(grep -v '^ *$' "$WORK/e1-$E1_N.err" | head -2 | tr '\n' ' ')"
  if [ "$rc" != 4 ] || grep -q E1-MARK "$WORK/e1-$E1_N.out" || ! grep -q "your shell access on 'charlie' ended at" "$WORK/e1-$E1_N.err" \
     || ! grep -q -- "--request" "$WORK/e1-$E1_N.err" || ! no_cert_text "$WORK/e1-$E1_N.err"; then
    E1_BAD=$((E1_BAD + 1))
  fi
  sleep 3
done
if [ "$E1_BAD" = 0 ] && [ "$E1_N" -ge 5 ]; then
  ok "gateE1: $E1_N execs after the end, each refused (exit 4) as ended with how to ask again"
else
  bad "gateE1: $E1_BAD of $E1_N execs after the end were not refused as ended"
fi

say "E2: the end is in the daemon log by device name"
if grep -q "bravo shell ended at " "$CLOG"; then
  ok "gateE2: charlie's daemon log says: $(grep -o 'bravo shell ended at [0-9:]* UTC' "$CLOG" | head -1)"
else
  bad "gateE2: no 'bravo shell ended' line in charlie's daemon log"
fi

say "R0: a revoke reads as a revoke"
access_pending_arm "gateR0: after a revoke the exec is refused (exit 4), not called an end or a revoked certificate"

kill -0 "$CHARLIE_PID" 2>/dev/null || bad "charlie's daemon died during the gates"
declare_known_red_summary
echo
echo "access-length gates: $PASS passed, $FAIL failed, $ACCESS_PENDING pending in $(( $(now) - T_START ))s"
[ "$FAIL" = 0 ]
