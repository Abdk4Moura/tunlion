#!/usr/bin/env bash
# `tunlion grant <device> <capability> --for <duration|never>`: the end it sets
# is the end of the access, on every path, and only the device that owns the
# access can push it later. Standalone, hermetic, fixture port 8241 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./grant-for-gates.sh
#
# WHY THIS EXISTS. #415 found an invitation end that unit tests called enforced
# while exec ran minutes past it and forward never stopped. An end set AFTER the
# fact is the same promise, so it gets the same proof: sessions held open across
# the new end, then every entry point tried after it.
#
# Part A, one owner (alpha) and one invited guest:
#   L0  a LATER end on the owner's own access applies: devices --json moves,
#       and the command first says "Extends all of guest's access to ..."
#   N1  `--for never` on an invited device is refused (exit 2), end unchanged
#   D1  a revoke stands: on a pair-shaped record, after `revoke vouched shell`,
#       `grant vouched shell --for` is refused (exit 2) as "no shell access to
#       extend" and the recorded deny is unchanged (the deny is what blanket
#       `up --shell` reads, #244; no daemon runs for this one)
#   L1  and the guest's exec still runs after the ORIGINAL end has passed (its
#       certificate was renewed up to the new end, not the old one)
#   E0  an EARLIER end applies at once: devices --json says the new end
#   C0  CONTROL: a held exec and a held forward are alive just before it
#   E1  the held exec is cut, exit 4, naming the expiry
#   E2  the held forward stream is cut, and the owner names the expiry
#   E3  a new exec is refused, exit 4
#   E4  a new forward --stdio is refused, exit 4, carries nothing
#   E5  a new send is refused, exit 4, nothing lands
#   E6  the owner's devices --json says expired with no effective caps
#   E7  a later end after the access ended is refused (exit 4), saying "this
#       invitation has ended; send a new code", and changes
#       nothing: the guest's exec is still refused
#
# Part B, the owner granting ON another of its devices (bravo on charlie):
#   B0  `grant bravo shell --on charlie --for` is accepted, and bravo's exec on
#       charlie runs before that end (positive control)
#   O1  on charlie, a local end for bravo (whose shell comes from the owner's
#       grant) is refused and changes neither of charlie's stores
#   B1  a LATER end through --on is refused as needing charlie's consent
#       (exit 2) and the authored end is unchanged
#   B2  a plain `grant --on` (no end) over the bounded grant is refused the same
#   BC0 CONTROL: an exec and a shell bravo holds open on charlie are both
#       alive just before the end
#   B3  after the end, bravo's exec on charlie is refused: the refused later
#       end did NOT extend the access
#   B4  the held exec on charlie was closed after the end, exit 4, saying
#       the owner's grant ended (not "access revoked")
#   B5  the held shell on charlie was closed after the end, exit 4, saying
#       the same
#
# No forward is held in Part B: `forward` names a device this one has a
# record for, and bravo knows charlie only as a sibling, so it refuses before
# connecting; an owner grant does not carry forward either (transfer, shell,
# mount only).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8241
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-grantfor.XXXXXX")"
DA="$WORK/owner"
GUEST=guest
DG="$WORK/$GUEST"
# The invitation's own lifetime; L1 runs after it. Long enough that the
# guest's 30 s renewal timer lands inside the certificate's last third (the
# renewal window), which is what carries it past the original end.
EXP=90
# The earlier end E0 sets, counted from when it is set.
SHORT=20
# The --on end B0 sets.
BEXP=60
# Live re-check cadence (5 s) with room for a loaded runner, as in
# invite-expiry-gates.
BOUND=15
COUNTER_PORT=9241
FWD_LPORT=9242

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

KNOWN_RED_ALLOW=()
O_ENV=(env TUNLION_CONFIG_DIR="$DA")
G_ENV=(env TUNLION_CONFIG_DIR="$DG")

now() { date +%s; }
inv_end() { # the owner's recorded invitation end for $1
  "${O_ENV[@]}" "$BIN" devices --json 2>/dev/null | python3 -c "
import json,sys
d=json.load(sys.stdin)
for r in d['data']['devices']:
    if r['name']==sys.argv[1]:
        print(r.get('invitationEnds') or ''); break
" "$1" 2>/dev/null
}
near() { [ -n "$1" ] && [ "$1" -ge $(($2 - 3)) ] && [ "$1" -le $(($2 + 3)) ]; }
guest_exec() { timeout 60 "${G_ENV[@]}" "$BIN" --server "$SERVER" exec alpha -- /bin/echo "$1" 2>"$WORK/$2.err" </dev/null; }

start_backend
init_owner "$DA"
start_acceptor "$DA"
OWNER_PID="${FIX_PIDS[-1]}"

python3 -c "
import socket,threading,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('127.0.0.1',$COUNTER_PORT)); s.listen(16)
def serve(c):
    i=0
    try:
        while True:
            i+=1; c.sendall(('TICK-%d\n'%i).encode()); time.sleep(1)
    except Exception: pass
    c.close()
while True:
    c,_=s.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
" >/dev/null 2>&1 &
FIX_PIDS+=($!)

T_START=$(now)
T_MINT=$(now)
enroll_delegate "$GUEST" --allow shell,transfer --expires "${EXP}s"
start_spoke "$DG" "$GUEST"
sleep 2
ORIG_END=$(inv_end "$GUEST")
[ -n "$ORIG_END" ] || fixture_die "setup: the owner records no invitation end for the guest"

# ==================================================================== GATE L0 ==
say "L0: a later end on access to this device applies"
"${O_ENV[@]}" "$BIN" grant "$GUEST" shell --for 10m >"$WORK/L0.out" 2>&1 </dev/null
rcL0=$?
LONG_END=$(inv_end "$GUEST")
echo "## rc=$rcL0 original end $ORIG_END, now $LONG_END"; cat "$WORK/L0.out"
if [ "$rcL0" = 0 ] && near "$LONG_END" $(( $(now) + 600 )) && grep -q "Extends all of $GUEST's access to" "$WORK/L0.out"; then
  ok "gateL0: grant --for 10m moved the guest's invitation end from $ORIG_END to $LONG_END"
else
  bad "gateL0: the later end did not apply (rc=$rcL0, end '$LONG_END')"
fi

# ==================================================================== GATE N1 ==
say "N1: an invitation always has an end"
"${O_ENV[@]}" "$BIN" grant "$GUEST" shell --for never >"$WORK/N1.out" 2>&1 </dev/null
rcN1=$?
cat "$WORK/N1.out"
if [ "$rcN1" = 2 ] && [ "$(inv_end "$GUEST")" = "$LONG_END" ]; then
  ok "gateN1: --for never on an invited device was refused (exit 2), the end unchanged"
else
  bad "gateN1: --for never on an invited device was not refused (rc=$rcN1, end '$(inv_end "$GUEST")')"
fi

# ==================================================================== GATE D1 ==
say "D1: --for never undoes a revoke"
# A pair-shaped record (a secret, no certificate, no invitation ceiling), in its
# own config dir: `revoke` refuses an invited device ("its access comes from the
# enrollment ceiling"), so only this shape can carry a recorded deny, and it is
# the population the blanket `up --shell` deny (#244) is about.
DV="$WORK/vouch"
init_owner "$DV"
printf '[{"name":"vouched","secret":"%s"}]\n' "$(printf 'a%.0s' $(seq 1 64))" > "$DV/devices.json"
V_ENV=(env TUNLION_CONFIG_DIR="$DV")
"${V_ENV[@]}" "$BIN" grant vouched shell --yes >"$WORK/D1-grant.out" 2>&1 </dev/null || bad "gateD1-setup: grant failed: $(cat "$WORK/D1-grant.out")"
"${V_ENV[@]}" "$BIN" revoke vouched shell --yes >"$WORK/D1-revoke.out" 2>&1 </dev/null || bad "gateD1-setup: revoke failed: $(cat "$WORK/D1-revoke.out")"
vrec() { python3 -c "
import json,sys
r=[d for d in json.load(open(sys.argv[1])) if d.get('name')=='vouched'][0]
print('shell' in (r.get('deniedCaps') or []), 'shell' in (r.get('caps') or []), 'shell' in (r.get('capExpires') or {}))
" "$DV/devices.json" 2>/dev/null; }
PRE=$(vrec)
"${V_ENV[@]}" "$BIN" grant vouched shell --for 30m >"$WORK/D1.out" 2>&1 </dev/null
rcD1=$?
POST=$(vrec)
cat "$WORK/D1.out"
echo "## (denied, caps has shell, shell has an end) before: $PRE after: $POST"
if [ "$PRE" = "True False False" ] && [ "$rcD1" = 2 ] && [ "$POST" = "$PRE" ] \
   && grep -q "vouched has no shell access to extend; grant it first" "$WORK/D1.out"; then
  ok "gateD1: after a revoke, --for was refused (exit 2) and the recorded deny stands unchanged"
else
  bad "gateD1: --for after a revoke changed the record or was not refused (rc=$rcD1, before '$PRE', after '$POST')"
fi

# ==================================================================== GATE L1 ==
say "L1: the guest still works after its original end"
sleep $(( ORIG_END - $(now) + 8 ))
OUTL1=$(guest_exec PAST-ORIGINAL-END L1)
rcL1=$?
echo "## now $(now), original end $ORIG_END, exec rc=$rcL1 out='$OUTL1'"
if [ "$rcL1" = 0 ] && [ "$OUTL1" = PAST-ORIGINAL-END ]; then
  ok "gateL1: the guest's exec ran $(( $(now) - ORIG_END ))s after its original end"
else
  cat "$WORK/L1.err"
  bad "gateL1: the extended guest was refused after its original end (rc=$rcL1)"
fi

# ======================================================== HELD SESSIONS ==
say "holding an exec and a forward stream open, then setting an earlier end"
( timeout 300 "${G_ENV[@]}" "$BIN" --server "$SERVER" exec alpha -- /bin/sleep 600 \
    </dev/null >"$WORK/held-exec.out" 2>"$WORK/held-exec.err"; echo $? >"$WORK/held-exec.rc" ) &
HELD_EXEC=$!
FIX_PIDS+=($HELD_EXEC)
"${G_ENV[@]}" "$BIN" --server "$SERVER" forward "alpha:$COUNTER_PORT" --lport "$FWD_LPORT" \
  >"$WORK/held-fwd.log" 2>&1 &
FIX_PIDS+=($!)
sleep 3
( timeout 300 nc 127.0.0.1 "$FWD_LPORT" </dev/null >"$WORK/held-nc.out" 2>/dev/null ) &
HELD_NC=$!
FIX_PIDS+=($HELD_NC)
sleep 2

# ==================================================================== GATE E0 ==
say "E0: an earlier end applies at once"
"${O_ENV[@]}" "$BIN" grant "$GUEST" shell --for "${SHORT}s" >"$WORK/E0.out" 2>&1 </dev/null
rcE0=$?
T_SET=$(now)
END=$(inv_end "$GUEST")
echo "## rc=$rcE0 new end '$END' (set at $T_SET)"; cat "$WORK/E0.out"
if [ "$rcE0" = 0 ] && near "$END" $((T_SET + SHORT)) && grep -q "Ends all of $GUEST's access at" "$WORK/E0.out"; then
  ok "gateE0: grant --for ${SHORT}s set the end to $END"
else
  fixture_die "gateE0: the earlier end was not recorded (rc=$rcE0, end '$END'), so nothing below can be timed"
fi

# ==================================================================== GATE C0 ==
say "C0: both held sessions are alive just before the new end"
sleep $(( END - $(now) - 3 ))
ticks=$(grep -c "TICK-" "$WORK/held-nc.out" 2>/dev/null || true)
if kill -0 "$HELD_NC" 2>/dev/null && [ "${ticks:-0}" -ge 1 ] && [ ! -f "$WORK/held-exec.rc" ]; then
  ok "gateC0: the held exec and the held forward ($ticks ticks) are alive 3s before the end"
else
  echo "## nc alive: $(kill -0 "$HELD_NC" 2>/dev/null && echo yes || echo no), ticks=$ticks, exec rc=$(cat "$WORK/held-exec.rc" 2>/dev/null)"
  cat "$WORK/held-exec.err" 2>/dev/null; tail -5 "$WORK/held-fwd.log"
  bad "gateC0: a held session was gone BEFORE the end, so a cut after it proves nothing"
fi
LOG_MARK=$(wc -l <"$WORK/up.log")
sleep $(( END - $(now) + BOUND ))
echo "## now $(now), end $END"

# ==================================================================== GATE E1 ==
say "E1: the held exec was cut, exit 4, naming the expiry"
rcE1=$(cat "$WORK/held-exec.rc" 2>/dev/null)
echo "## held exec rc='$rcE1'"; cat "$WORK/held-exec.err" 2>/dev/null
if [ "$rcE1" = 4 ] && grep -qi "expired" "$WORK/held-exec.err"; then
  ok "gateE1: the exec held across the new end was cut within ${BOUND}s, exit 4, naming the expiry"
else
  bad "gateE1: the held exec was not cut as an expiry (rc='$rcE1')"
fi

# ==================================================================== GATE E2 ==
say "E2: the held forward stream was cut, and the owner names the expiry"
if kill -0 "$HELD_NC" 2>/dev/null; then
  bad "gateE2: the forward stream opened before the new end still streams ${BOUND}s after it"
elif ! tail -n +"$((LOG_MARK + 1))" "$WORK/up.log" | grep -q "l2: peer access expired, closing the live stream"; then
  tail -n +"$((LOG_MARK + 1))" "$WORK/up.log" | tail -15
  bad "gateE2: the stream closed, but the owner never logged closing it for the expiry"
else
  ok "gateE2: the forward stream held across the new end was closed by the owner for the expiry"
fi

# ==================================================================== GATE E3 ==
say "E3: a new exec is refused, exit 4"
OUTE3=$(guest_exec SHOULD-NOT-RUN E3)
rcE3=$?
echo "## exec rc=$rcE3 out='$OUTE3'"; cat "$WORK/E3.err"
if [ "$rcE3" = 4 ] && ! echo "$OUTE3" | grep -q SHOULD-NOT-RUN && grep -qi "expired" "$WORK/E3.err"; then
  ok "gateE3: a new exec after the new end was refused (exit 4) as expired"
else
  bad "gateE3: a new exec after the new end was not refused as expired (rc=$rcE3)"
fi

# ==================================================================== GATE E4 ==
say "E4: a new forward --stdio is refused, exit 4"
timeout 60 "${G_ENV[@]}" "$BIN" --server "$SERVER" forward "alpha:$COUNTER_PORT" --stdio \
  </dev/null >"$WORK/E4.out" 2>"$WORK/E4.err"
rcE4=$?
echo "## forward --stdio rc=$rcE4"; cat "$WORK/E4.err"
if [ "$rcE4" = 4 ] && ! grep -q "TICK-" "$WORK/E4.out" && grep -qi "expired" "$WORK/E4.err"; then
  ok "gateE4: a new forward --stdio after the new end exited 4 and carried nothing"
else
  bad "gateE4: a new forward --stdio after the new end was not refused as expired (rc=$rcE4)"
fi

# ==================================================================== GATE E5 ==
say "E5: a new send is refused, exit 4, nothing lands"
echo "after-end $$" >"$WORK/after-end.txt"
timeout 60 "${G_ENV[@]}" "$BIN" --server "$SERVER" send "$WORK/after-end.txt" --to alpha \
  >"$WORK/E5.out" 2>&1 </dev/null
rcE5=$?
sleep 1
LANDED=0; ls "$WORK/Adrop" 2>/dev/null | grep -q "after-end" && LANDED=1
echo "## send rc=$rcE5 landed=$LANDED"; cat "$WORK/E5.out"
if [ "$rcE5" = 4 ] && [ "$LANDED" = 0 ] && grep -qi "expired" "$WORK/E5.out"; then
  ok "gateE5: a new send after the new end was refused (exit 4), nothing landed"
else
  bad "gateE5: a new send after the new end was not refused as expired (rc=$rcE5 landed=$LANDED)"
fi

# ==================================================================== GATE E6 ==
say "E6: the owner's device list agrees"
"${O_ENV[@]}" "$BIN" devices --json >"$WORK/E6.json" 2>/dev/null
if python3 - "$GUEST" "$WORK/E6.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[2]))
r=[x for x in d['data']['devices'] if x['name']==sys.argv[1]][0]
print('##', {k:r.get(k) for k in ('state','caps','certExpires','invitationEnds')})
sys.exit(0 if r.get('state')=='expired' and r.get('caps')==[] else 1)
PY
then
  ok "gateE6: devices --json shows the guest expired, with no effective caps"
else
  bad "gateE6: devices --json disagrees with the gates"
fi

# ==================================================================== GATE E7 ==
say "E7: a later end cannot bring ended access back"
"${O_ENV[@]}" "$BIN" grant "$GUEST" shell --for 1h >"$WORK/E7.out" 2>&1 </dev/null
rcE7=$?
AFTER=$(inv_end "$GUEST")
OUTE7=$(guest_exec SHOULD-NOT-RUN E7x)
rcE7x=$?
echo "## grant rc=$rcE7 end '$AFTER' (was $END); exec rc=$rcE7x"; cat "$WORK/E7.out"
if [ "$rcE7" = 4 ] && grep -q "this invitation has ended; send a new code" "$WORK/E7.out" && [ "$AFTER" = "$END" ] && [ "$rcE7x" = 4 ] && ! echo "$OUTE7" | grep -q SHOULD-NOT-RUN; then
  ok "gateE7: the later end was refused (exit 4), the end is unchanged, and exec stays refused"
else
  bad "gateE7: a later end after the access ended changed something (grant rc=$rcE7, end '$AFTER', exec rc=$rcE7x)"
fi

# ================================================================== PART B ==
for n in bravo charlie; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop" "$WORK/$n"; done
as_node() {
  local n="$1"; shift
  env HOME="$WORK/home-$n" TUNLION_CONFIG_DIR="$WORK/$n" "$BIN" --server "$SERVER" "$@"
}
up_node() {
  env HOME="$WORK/home-$1" TUNLION_CONFIG_DIR="$WORK/$1" TUNLION_L2=1 TUNLION_LOG=debug \
    "$BIN" --server "$SERVER" up --dir "$WORK/$1-drop" >>"$WORK/up-$1.log" 2>&1 &
  FIX_PIDS+=($!)
}
wait_log() { local i; for i in $(seq 1 $(( $3 * 2 ))); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.5; done; return 1; }
authored_end() {
  python3 -c "
import json,sys
for g in json.load(open(sys.argv[1])):
    if g['cap']=='shell': print(g['expires'])
" "$DA/fleet-grants.json" 2>/dev/null
}
for n in bravo charlie; do
  out=$(fs_bounded 45 "${O_ENV[@]}" "$BIN" --server "$SERVER" add --for "$n" --out "$WORK/$n-inv.txt" --yes)
  [ "$(fs_state)" = ok ] || fixture_die "setup: add --for $n: $out"
  out=$(fs_bounded 45 as_node "$n" join --invite-file "$WORK/$n-inv.txt" --name "$n" --no-interactive)
  [ "$(fs_state)" = ok ] || fixture_die "setup: $n join: $out"
done
as_node charlie set fleet.owner_grants all >"$WORK/b-set.txt" 2>&1 || fixture_die "setup: set fleet.owner_grants all on charlie: $(cat "$WORK/b-set.txt")"
up_node bravo; up_node charlie
wait_log "$WORK/up-bravo.log" "fleet device 'charlie' joined the mesh" 60 || fixture_die "setup: bravo and charlie never met"

# ==================================================================== GATE B0 ==
say "B0: an owner grant on another device, with an end"
"${O_ENV[@]}" "$BIN" grant bravo shell --on charlie --for "${BEXP}s" >"$WORK/B0.out" 2>&1 </dev/null
rcB0=$?
T_B=$(now)
BEND=$(authored_end)
echo "## grant rc=$rcB0 authored end '$BEND'"; cat "$WORK/B0.out"
wait_log "$WORK/up-charlie.log" "fleet-grants: epoch [0-9]+ from .*: Accept" 30 || true
sleep 1
fs_cli 60 as_node bravo exec charlie -- echo B0-MARK; rcB0x=$(fs_rc)
if [ "$rcB0" = 0 ] && near "$BEND" $(( T_B + BEXP )) && [ "$rcB0x" = 0 ] && fs_out | grep -q B0-MARK; then
  ok "gateB0: the bounded owner grant is accepted and bravo's exec on charlie runs before its end"
else
  fs_out | tail -3
  bad "gateB0: the positive control failed (grant rc=$rcB0, end '$BEND', exec rc=$rcB0x)"
fi

say "holding an exec and a shell from bravo on charlie"
( timeout 300 env HOME="$WORK/home-bravo" TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" exec charlie -- /bin/sleep 600 \
    </dev/null >"$WORK/bh-exec.out" 2>"$WORK/bh-exec.err"; echo $? >"$WORK/bh-exec.rc" ) &
BH_EXEC=$!; FIX_PIDS+=($BH_EXEC)
( timeout 300 env HOME="$WORK/home-bravo" TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" shell charlie -- \
    'for i in $(seq 1 300); do echo TICK-$i; sleep 1; done' </dev/null >"$WORK/bh-pty.out" 2>"$WORK/bh-pty.err"; echo $? >"$WORK/bh-pty.rc" ) &
BH_PTY=$!; FIX_PIDS+=($BH_PTY)
sleep 5

# ==================================================================== GATE O1 ==
say "O1: a local end on charlie cannot shorten the owner's grant there"
h_dev=$(sha256sum "$WORK/charlie/devices.json" 2>/dev/null | cut -c1-16)
h_cap=$(sha256sum "$WORK/charlie/caps.json" 2>/dev/null | cut -c1-16)
as_node charlie grant bravo shell --for 30s >"$WORK/O1.out" 2>&1 </dev/null
rcO1=$?
cat "$WORK/O1.out"
if [ "$rcO1" != 0 ] && [ "$(sha256sum "$WORK/charlie/devices.json" 2>/dev/null | cut -c1-16)" = "$h_dev" ] \
   && [ "$(sha256sum "$WORK/charlie/caps.json" 2>/dev/null | cut -c1-16)" = "$h_cap" ]; then
  ok "gateO1: charlie's local end for bravo was refused (rc=$rcO1) and changed neither store"
else
  bad "gateO1: a local end on charlie was not refused cleanly (rc=$rcO1)"
fi

# ==================================================================== GATE B1 ==
say "B1: a later end through --on needs charlie's consent"
"${O_ENV[@]}" "$BIN" grant bravo shell --on charlie --for 1h >"$WORK/B1.out" 2>&1 </dev/null
rcB1=$?
cat "$WORK/B1.out"
if [ "$rcB1" = 2 ] && grep -q "the target decides; nothing changed" "$WORK/B1.out" && [ "$(authored_end)" = "$BEND" ]; then
  ok "gateB1: the later end was refused as needing charlie's consent (exit 2), the authored end unchanged"
else
  bad "gateB1: a later end through --on was not refused (rc=$rcB1, authored end '$(authored_end)', was '$BEND')"
fi

# ==================================================================== GATE B2 ==
say "B2: a plain grant --on (no end) over the bounded grant is refused the same"
"${O_ENV[@]}" "$BIN" grant bravo shell --on charlie >"$WORK/B2.out" 2>&1 </dev/null
rcB2=$?
cat "$WORK/B2.out"
if [ "$rcB2" = 2 ] && grep -q "the target decides; nothing changed" "$WORK/B2.out" && [ "$(authored_end)" = "$BEND" ]; then
  ok "gateB2: no end over a bounded --on grant was refused (exit 2), the authored end unchanged"
else
  bad "gateB2: a plain grant --on removed the end (rc=$rcB2, authored end '$(authored_end)')"
fi

# =================================================================== GATE BC0 ==
say "BC0: the sessions held on charlie are alive just before the end"
sleep $(( BEND - $(now) - 3 ))
pticks=$(grep -c "TICK-" "$WORK/bh-pty.out" 2>/dev/null || true)
if [ ! -f "$WORK/bh-exec.rc" ] && [ ! -f "$WORK/bh-pty.rc" ] && [ "${pticks:-0}" -ge 1 ]; then
  ok "gateBC0: the held exec and shell ($pticks ticks) on charlie are alive 3s before the end"
else
  echo "## exec rc=$(cat "$WORK/bh-exec.rc" 2>/dev/null) pty rc=$(cat "$WORK/bh-pty.rc" 2>/dev/null) pty ticks=$pticks"
  tail -3 "$WORK/bh-exec.err" "$WORK/bh-pty.err" 2>/dev/null
  bad "gateBC0: a session held on charlie was gone BEFORE the end, so a cut after it proves nothing"
fi

# ==================================================================== GATE B3 ==
say "B3: after the end, the refused later end did not extend the access"
sleep $(( BEND - $(now) + BOUND ))
fs_cli 60 as_node bravo exec charlie -- echo B3-MARK; rcB3=$(fs_rc)
echo "## now $(now), end $BEND, exec rc=$rcB3"
HELD_MAX=$(python3 -c "
import json,sys
h=json.load(open(sys.argv[1]))
print(max([g['expires'] for g in h['grants'] if g['cap']=='shell'] or [0]))
" "$WORK/charlie/fleet-grants-held.json" 2>/dev/null)
if [ "$rcB3" = 4 ] && ! fs_out | grep -q B3-MARK && [ -n "$HELD_MAX" ] && [ "$HELD_MAX" -le "$BEND" ]; then
  ok "gateB3: bravo's exec on charlie is refused after the end (exit 4); charlie never held a later end ($HELD_MAX)"
else
  fs_out | tail -3
  bad "gateB3: the access outlived its end (exec rc=$rcB3, charlie's held end '$HELD_MAX', end $BEND)"
fi

# ==================================================================== GATE B4 ==
say "B4: the exec held on charlie was closed after the end"
rcB4=$(cat "$WORK/bh-exec.rc" 2>/dev/null)
echo "## held exec rc='$rcB4'"; tail -3 "$WORK/bh-exec.err" 2>/dev/null
# The initiator says it in its own words since #881 ("your shell access on
# 'charlie' ended at ..."; it used to print the acceptor's sentence as is).
if [ "$rcB4" = 4 ] \
   && grep -q "your shell access on 'charlie' ended at" "$WORK/bh-exec.err" \
   && ! grep -q "revoked this device's certificate" "$WORK/bh-exec.err"; then
  ok "gateB4: the exec bravo held on charlie was closed within ${BOUND}s of the end (rc=$rcB4), saying the owner's grant ended"
else
  bad "gateB4: the exec held on charlie outlived the end (rc='$rcB4')"
fi

# ==================================================================== GATE B5 ==
say "B5: the shell held on charlie was closed after the end"
rcB5=$(cat "$WORK/bh-pty.rc" 2>/dev/null)
echo "## held shell rc='$rcB5'"; tail -3 "$WORK/bh-pty.err" 2>/dev/null
if [ "$rcB5" = 4 ] \
   && cat "$WORK/bh-pty.err" "$WORK/bh-pty.out" | grep -q "the owner's grant for shell on this device has ended"; then
  ok "gateB5: the shell bravo held on charlie was closed within ${BOUND}s of the end (rc=$rcB5), saying the owner's grant ended"
else
  bad "gateB5: the shell held on charlie outlived the end (rc='$rcB5')"
fi

kill -0 "$OWNER_PID" 2>/dev/null || bad "owner daemon died during the gates"
declare_known_red_summary
echo
echo "grant-for gates: $PASS passed, $FAIL failed in $(( $(now) - T_START ))s"
[ "$FAIL" = 0 ]
