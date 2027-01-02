#!/usr/bin/env bash
# An invitation's --expires is the END of the device's access, on every path.
# Standalone, hermetic, fixture port 8171 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./invite-expiry-gates.sh
#
# WHY THIS EXISTS. A real two-machine test (owner-a, guest-b invited with
# `add guest-b --allow transfer,shell --expires 4m`) found access outliving the
# invitation on every path but file transfer:
#
#   * exec ran ~2m38s past the end. The owner renewed the guest's certificate
#     for the original lifetime counted from NOW (never clamped to the
#     invitation end), and a parked exec denied for the expiry was re-driven
#     and RUN once the guest proved its key, because the proof re-bound the
#     link from the renewed certificate.
#   * forward ignored the expiry entirely: new `forward` / `nc`
#     opens kept working for minutes, a stream opened before the end was never
#     cut, and one refused cold forward exited 0 with no message.
#   * refusals said "outside the device's invitation ceiling" for a capability
#     that was inside it and had simply expired.
#
# So this gate holds an exec and a forward stream open ACROSS the end and then
# asserts, against one running owner daemon and one running guest daemon:
#
#   X0  premise: the owner records the guest's end (devices --json: the end of
#       the guest's shell grant, on its row by device key; the guest's window
#       is the owner's grants, so there is no invitation record to end)
#   PA  POSITIVE exec runs before the end
#   PB  POSITIVE send is delivered before the end
#   PC  POSITIVE nc streams before the end
#   C0  CONTROL: the held exec and the held forward are both still alive just
#       before the end (a gate that closes everything always proves nothing)
#   X1c CONTROL: an exec held across the end by a device with no expiry is
#       still open after it
#   X1  the held exec is cut within the bound, exit 4, saying it ended
#   X2  the held forward stream is cut within the bound, and the owner names
#       the end as the reason
#   X3  a NEW exec is refused, exit 4, saying it ended, nothing runs
#   X4  a NEW forward is refused, exit 4, saying it ended
#   X5  a NEW nc is refused, exit 4, saying it ended
#   X6  a NEW send is refused, exit 4, saying it ended, nothing lands
#   X7  the owner's devices --json lists no effective caps for the guest, and
#       no grant of the guest's was renewed past the end
#   X8  the owner never re-drove a parked open after the end
#   X10 owner and guest device lists hold no capability badge for the ended
#       access and no "EXTERNAL" relabel of the owner (RC lab item 8)
#   X11 exec and forward give the same remedy for the end (RC lab item 9)
#   X9  the ended guest's refused exec filed no shell request, and an
#       approval is never a lie: approved, the guest's exec runs (RC lab item 2)
#   X12 exec, forward and send print the SAME re-invite line, with --expires
#       (SKIPPED until the next step 4 PR retires invitation files)
#       (concurrent-code lab pass; an invitation carries no capabilities now)
#
# The invitation lives EXP seconds. That is longer than the ~20 s the defect
# needs, because the positive controls must all finish inside it on a shared CI
# runner (a cold exec can take several seconds to establish); the gate refuses
# to report rather than pass vacuously if setup ate the window.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8171
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-invexp.XXXXXX")"
DA="$WORK/owner"
GUEST=guest
DG="$WORK/$GUEST"
EXP=40
# The live re-check runs every 5 s (revoke_recheck_interval) and the daemon's
# store scan every 2 s; 15 s is that cadence with room for a loaded runner.
BOUND=15
COUNTER_PORT=9171

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

KNOWN_RED_ALLOW=()
O_ENV=(env TUNLION_CONFIG_DIR="$DA")
G_ENV=(env TUNLION_CONFIG_DIR="$DG")

now() { date +%s; }

start_backend
init_owner "$DA"
start_acceptor "$DA"
OWNER_PID="${FIX_PIDS[-1]}"

# A counter on the owner host: each fresh TICK-N proves the stream is live,
# not a buffer replay.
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

# CONTROL device, enrolled with no expiry before the guest's window starts. Its
# exec, held across the guest's end, must still be open after it (X1c): a cut
# at the end has to be the guest's expiry, not every session closing.
enroll_delegate steady --allow shell
start_spoke "$WORK/steady" steady
S_ENV=(env TUNLION_CONFIG_DIR="$WORK/steady")

# The guest is one of the owner's devices with grants that end. The setup's
# `files` posture is a standing grant to Everyone (every device enrolled with
# owner proof, docs/design/access.md section 7), and any rule allows: with it
# in force the guest's files access never ends, whatever its own grant says.
# Revoked here, with owner proof, so the guest's files access is its own grant
# and X6 measures that grant's end. Nothing below needs Everyone's files.
POSTURE=$("${O_ENV[@]}" "$BIN" grants --json 2>/dev/null | python3 -c "
import json,sys
g=[x['name'] for x in json.load(sys.stdin).get('grants',[]) if x.get('counts') and x.get('summary','').startswith('from everyone may send files')]
print(g[0] if len(g)==1 else '')")
[ -n "$POSTURE" ] || fixture_die "setup: the owner store holds no single Everyone files grant to revoke"
access_owner_cmd "${O_ENV[@]}" "$BIN" revoke "$POSTURE" --json && access_confirm "$DA" >"$WORK/posture.log" 2>&1 \
  || fixture_die "setup: revoking the Everyone files grant failed: $(tail -2 "$WORK/posture.log" | tr '\n' ' ')"

T_MINT=$(now)
# The owner's grants end where the invitation does: the invitation names the
# device, the grants are its access.
ACCESS_UNTIL=$((T_MINT + EXP)) enroll_delegate "$GUEST" --allow shell,transfer
start_spoke "$DG" "$GUEST"
sleep 3

# ==================================================================== GATE X0 ==
say "X0: the owner records when the guest's access ends"
# The guest's window is the owner's grants (ACCESS_UNTIL above), not an
# invitation: the owner's device list holds its end as the shell grant's end
# on the guest's row, found by the guest's device key (a name is a label).
END=$("${O_ENV[@]}" "$BIN" devices --json 2>/dev/null | python3 -c "
import json,sys
d=json.load(sys.stdin)
r=[x for x in d['data']['devices'] if x.get('key')==sys.argv[1]]
print((r[0].get('capEnds') or {}).get('shell') or '' if len(r)==1 else '')
" "$(access_key "$DG")" 2>/dev/null)
echo "## minted at $T_MINT, invitation ends at '${END}', now $(now)"
if [ -n "$END" ] && [ "$END" -ge "$T_MINT" ] && [ "$END" -le $((T_MINT + EXP + 5)) ]; then
  ok "gateX0: the owner holds the guest's end ($END, ${EXP}s after the mint)"
else
  "${O_ENV[@]}" "$BIN" devices --json 2>&1 | head -40
  fixture_die "gateX0: the owner does not record the guest's end, so nothing below can be timed"
fi

# ==================================================================== GATE PA ==
say "PA: before the end, the guest's exec runs"
OUTPA=$(timeout 30 "${G_ENV[@]}" "$BIN" --server "$SERVER" exec alpha -- /bin/echo LIVE-EXEC-OK 2>"$WORK/PA.err" </dev/null)
rcPA=$?
echo "## exec rc=$rcPA out='$OUTPA'"
if [ "$rcPA" = "0" ] && [ "$OUTPA" = "LIVE-EXEC-OK" ]; then
  ok "gatePA: the guest's exec ran before the end"
else
  cat "$WORK/PA.err"
  bad "gatePA: the positive exec did not run (rc=$rcPA), so the refusals below would prove nothing"
fi

# ==================================================================== GATE PB ==
say "PB: before the end, the guest's send is delivered"
echo "before-end $$" >"$WORK/before-end.txt"
timeout 30 "${G_ENV[@]}" "$BIN" --server "$SERVER" send "$WORK/before-end.txt" --to alpha \
  >"$WORK/PB.out" 2>&1 </dev/null
rcPB=$?
sleep 1
if [ "$rcPB" = "0" ] && [ -f "$WORK/Adrop/before-end.txt" ]; then
  ok "gatePB: the guest's send was delivered before the end"
else
  cat "$WORK/PB.out"
  bad "gatePB: the positive send did not land (rc=$rcPB)"
fi

# ==================================================================== GATE PC ==
say "PC: before the end, nc streams"
# Evidence only: -v adds the cold-connect debug lines (transport attempts,
# "candidate unresponsive, rotating") to stderr, and each stream line is
# stamped with milliseconds since launch so a miss shows where the 6s went.
# The budget and the assertion on PC.out are unchanged.
# The clock is read without forking (bash's EPOCHREALTIME, microseconds once its
# separator is stripped), so stamping does not load the process it times. A
# shell without it falls back to `date`.
if [ -n "${EPOCHREALTIME:-}" ]; then
  pc_us() { pc_now=${EPOCHREALTIME//[!0-9]/}; }
else
  pc_us() { pc_now=$(( $(date +%s%3N) * 1000 )); }
fi
pc_us; pc_t0=$pc_now
pc_stamp() { while IFS= read -r l; do pc_us; printf '+%sms %s\n' "$(( (pc_now - pc_t0) / 1000 ))" "$l"; done; }
# The stampers run as process substitutions, after the command: read their
# files only once they have ended, not after a sleep that a loaded box outruns.
exec {pc_o}> >(tee "$WORK/PC.out" | pc_stamp >"$WORK/PC.out.t"); pc_opid=$!
exec {pc_e}> >(pc_stamp >"$WORK/PC.err"); pc_epid=$!
timeout 6 "${G_ENV[@]}" "$BIN" --server "$SERVER" -v nc alpha "$COUNTER_PORT" \
  </dev/null >&"$pc_o" 2>&"$pc_e"
pc_rc=$?
exec {pc_o}>&- {pc_e}>&-
wait "$pc_opid" "$pc_epid" 2>/dev/null
if grep -q "TICK-" "$WORK/PC.out"; then
  ok "gatePC: nc streamed from the owner before the end"
else
  pc_us
  echo "## PC: rc=$pc_rc after $(( (pc_now - pc_t0) / 1000 ))ms (budget 6000ms); stderr and stdout, stamped from launch:"
  cat "$WORK/PC.err"
  head -5 "$WORK/PC.out.t"
  bad "gatePC: the positive nc did not stream"
fi

# ======================================================== HELD SESSIONS ==
say "holding an exec and a forward stream open across the end"
( timeout $((EXP + 120)) "${G_ENV[@]}" "$BIN" --server "$SERVER" exec alpha -- /bin/sleep 600 \
    </dev/null >"$WORK/held-exec.out" 2>"$WORK/held-exec.err"; echo $? >"$WORK/held-exec.rc" ) &
HELD_EXEC=$!
FIX_PIDS+=($HELD_EXEC)
( timeout $((EXP + 120)) "${S_ENV[@]}" "$BIN" --server "$SERVER" exec alpha -- /bin/sleep 600 \
    </dev/null >"$WORK/steady-exec.out" 2>"$WORK/steady-exec.err"; echo $? >"$WORK/steady-exec.rc" ) &
HELD_STEADY=$!
FIX_PIDS+=($HELD_STEADY)
"${G_ENV[@]}" "$BIN" --server "$SERVER" forward "alpha:$COUNTER_PORT" --lport 0 \
  >"$WORK/held-fwd.log" 2>&1 &
HELD_FWD=$!
FIX_PIDS+=($HELD_FWD)
# The forward's local port is the kernel's (`--lport 0`), read back from what
# the forward says: no other gate or outgoing connection can hold it.
FWD_LPORT=$(listen_port "$WORK/held-fwd.log" "invite-expiry held forward") \
  || fixture_die "the held forward never said which local port it listens on: $(tail -3 "$WORK/held-fwd.log" | tr '\n' ' ')"
( timeout $((EXP + 120)) nc 127.0.0.1 "$FWD_LPORT" </dev/null >"$WORK/held-nc.out" 2>/dev/null ) &
HELD_NC=$!
FIX_PIDS+=($HELD_NC)

LEFT=$((END - $(now)))
echo "## ${LEFT}s of the invitation left once both sessions are held"
if [ "$LEFT" -lt 4 ]; then
  fixture_die "setup used the whole ${EXP}s window (${LEFT}s left), so the held-session gates cannot be measured; refusing to report"
fi

# ==================================================================== GATE C0 ==
say "C0: both held sessions are alive just before the end"
sleep $((LEFT - 2))
ticks_before=$(grep -c "TICK-" "$WORK/held-nc.out" 2>/dev/null || true)
if kill -0 "$HELD_NC" 2>/dev/null && [ "${ticks_before:-0}" -ge 1 ] && [ ! -f "$WORK/held-exec.rc" ]; then
  ok "gateC0: the held exec and the held forward ($ticks_before ticks) are alive 2s before the end"
else
  echo "## nc alive: $(kill -0 "$HELD_NC" 2>/dev/null && echo yes || echo no), ticks=$ticks_before, exec rc=$(cat "$WORK/held-exec.rc" 2>/dev/null)"
  cat "$WORK/held-exec.err" 2>/dev/null; tail -5 "$WORK/held-fwd.log"
  bad "gateC0: a held session was already gone BEFORE the end, so a cut after it proves nothing"
fi
LOG_MARK=$(wc -l <"$WORK/up.log")

# Past the end, by the bound.
sleep $((END - $(now) + BOUND))
echo "## now $(now), end $END"

# ==================================================================== GATE X1 ==
say "X1: the held exec was cut, exit 4, saying it expired"
rcX1=$(cat "$WORK/held-exec.rc" 2>/dev/null)
echo "## held exec rc='$rcX1'"; cat "$WORK/held-exec.err" 2>/dev/null
# The guest's window is the owner's grants, so the end reads as the grant's
# end ("your shell access on 'alpha' ended at ..."), as the expiry-race gate's R1
# reads it since ec9fa377; an invitation's end still reads "expired".
ENDED_RE="expired|access( on '[^']*')? ended at"
if [ "$rcX1" = "4" ] && grep -qiE "$ENDED_RE" "$WORK/held-exec.err"; then
  ok "gateX1: the exec held across the end was cut within ${BOUND}s, exit 4, naming the expiry"
else
  bad "gateX1: the held exec was not cut as an expiry (rc='$rcX1')"
fi

# =================================================================== GATE X1c ==
say "X1c: CONTROL: the exec of a device with no expiry, held across the end, is still open"
if [ ! -f "$WORK/steady-exec.rc" ] && kill -0 "$HELD_STEADY" 2>/dev/null; then
  ok "gateX1c: the no-expiry device's held exec is still open after the guest's end"
else
  echo "## steady exec rc='$(cat "$WORK/steady-exec.rc" 2>/dev/null)'"; cat "$WORK/steady-exec.err" 2>/dev/null
  bad "gateX1c: the no-expiry device's held exec ended at the guest's end, so the cut was not the expiry"
fi

# ==================================================================== GATE X2 ==
say "X2: the held forward stream was cut, and the owner names the expiry"
if kill -0 "$HELD_NC" 2>/dev/null; then
  bad "gateX2: the forward stream opened before the end still streams $BOUND s after it"
elif ! grep -qE "l2: peer access expired, closing the live stream|l2: access ended, closing the live stream \(access ended at " \
     <<<"$(tail -n +"$((LOG_MARK + 1))" "$WORK/up.log")"; then
  tail -n +"$((LOG_MARK + 1))" "$WORK/up.log" | tail -15
  bad "gateX2: the client's stream closed, but the owner never logged closing it for the expiry"
else
  ok "gateX2: the forward stream held across the end was closed by the owner for the end"
fi

# ==================================================================== GATE X3 ==
say "X3: a new exec is refused, exit 4, saying it expired"
OUTX3=$(timeout 60 "${G_ENV[@]}" "$BIN" --server "$SERVER" exec alpha -- /bin/echo SHOULD-NOT-RUN 2>"$WORK/X3.err" </dev/null)
rcX3=$?
echo "## exec rc=$rcX3 out='$OUTX3'"; cat "$WORK/X3.err"
if [ "$rcX3" = "4" ] && ! grep -q "SHOULD-NOT-RUN" <<<"$OUTX3" \
   && grep -qiE "$ENDED_RE" "$WORK/X3.err" && ! grep -q "outside the device's invitation ceiling" "$WORK/X3.err"; then
  ok "gateX3: a new exec after the end was refused (exit 4) as expired, not as a ceiling"
else
  bad "gateX3: a new exec after the end was not refused as expired (rc=$rcX3)"
fi

# ==================================================================== GATE X4 ==
say "X4: a new forward is refused, exit 4, saying it expired"
"${G_ENV[@]}" "$BIN" --server "$SERVER" forward "alpha:$COUNTER_PORT" --lport 0 \
  >"$WORK/X4.log" 2>&1 &
X4_PID=$!
FIX_PIDS+=($X4_PID)
# Refused at startup it names no port and the client below has nothing to
# reach, which is the case under test; listening, it names the kernel's port.
FWD2_LPORT=$(listen_port "$WORK/X4.log" "invite-expiry gate X4") || FWD2_LPORT=""
[ -n "$FWD2_LPORT" ] && { ( timeout 5 nc 127.0.0.1 "$FWD2_LPORT" </dev/null >/dev/null 2>&1 ) || true; }
for _ in $(seq 1 "$BOUND"); do kill -0 "$X4_PID" 2>/dev/null || break; sleep 1; done
if kill -0 "$X4_PID" 2>/dev/null; then
  tail -5 "$WORK/X4.log"
  bad "gateX4: a new forward after the end is still running"
else
  wait "$X4_PID"; rcX4=$?
  echo "## forward rc=$rcX4"; tail -5 "$WORK/X4.log"
  if [ "$rcX4" = "4" ] && grep -qiE "$ENDED_RE" "$WORK/X4.log" && ! grep -q "that port is not shared" "$WORK/X4.log"; then
    ok "gateX4: a new forward after the end exited 4, naming the expiry"
  else
    bad "gateX4: a new forward after the end did not exit 4 naming the expiry (rc=$rcX4)"
  fi
fi

# ==================================================================== GATE X5 ==
say "X5: a new nc is refused, exit 4, saying it expired"
timeout 60 "${G_ENV[@]}" "$BIN" --server "$SERVER" nc alpha "$COUNTER_PORT" \
  </dev/null >"$WORK/X5.out" 2>"$WORK/X5.err"
rcX5=$?
echo "## nc rc=$rcX5"; cat "$WORK/X5.err"
if [ "$rcX5" = "4" ] && ! grep -q "TICK-" "$WORK/X5.out" && grep -qiE "$ENDED_RE" "$WORK/X5.err" \
   && ! grep -q "that port is not shared" "$WORK/X5.err"; then
  ok "gateX5: a new nc after the end exited 4, naming the expiry, and carried nothing"
else
  bad "gateX5: a new nc after the end was not refused as expired (rc=$rcX5)"
fi

# ==================================================================== GATE X6 ==
say "X6: a new send is refused, exit 4, saying it expired"
echo "after-end $$" >"$WORK/after-end.txt"
timeout 60 "${G_ENV[@]}" "$BIN" --server "$SERVER" send "$WORK/after-end.txt" --to alpha \
  >"$WORK/X6.out" 2>&1 </dev/null
rcX6=$?
sleep 1
LANDED=0; grep -q "after-end" <<<"$(ls "$WORK/Adrop" 2>/dev/null)" && LANDED=1
echo "## send rc=$rcX6 landed=$LANDED"; cat "$WORK/X6.out"
# The setup revoked Everyone's files grant (an owner's end) and the guest's
# own files grant reached its end, so since a1677c9c3 the receiver cannot
# order the two and says only "access ended: ..." (GrantEnded::Ended,
# refusal::owner_grant_ended_unordered_reason). Only this gate meets both.
X6_ENDED_RE="$ENDED_RE|access ended: the owner's grant for files on this device has ended"
if [ "$rcX6" = "4" ] && [ "$LANDED" = "0" ] && grep -qiE "$X6_ENDED_RE" "$WORK/X6.out"; then
  ok "gateX6: a new send after the end was refused (exit 4) with the expiry as its reason"
else
  bad "gateX6: a new send after the end was not refused as expired (rc=$rcX6 landed=$LANDED)"
fi

# ==================================================================== GATE X7 ==
say "X7: the owner's device list agrees with the gate, and no grant was renewed past the end"
# The guest's access is the owner's grants (no invitation, so no invitation
# end and no invitation-bound certificate): after the end its row holds no
# effective cap, and no grant of the guest's still counts or ends after END
# (a renewal past the end is the defect this arm was written for).
"${O_ENV[@]}" "$BIN" devices --json >"$WORK/X7.json" 2>/dev/null
"${O_ENV[@]}" "$BIN" grants --json >"$WORK/X7-grants.json" 2>/dev/null
if python3 - "$(access_key "$DG")" "$WORK/X7.json" "$WORK/X7-grants.json" "$END" "$GUEST" <<'PY'
import json,sys
key,path,gpath,end,name=sys.argv[1],sys.argv[2],sys.argv[3],int(sys.argv[4]),sys.argv[5]
d=json.load(open(path))
rows=[x for x in d['data']['devices'] if x.get('key')==key]
r=rows[0] if len(rows)==1 else {}
print('##', {k:r.get(k) for k in ('state','caps','capEnds','grantedCaps')})
live=[g for g in json.load(open(gpath)).get('grants',[]) if g.get('summary','').startswith('from %s ' % name)
      and (g.get('counts') or (g.get('until') or 0) > end)]
print('## grants of the guest still counting or ending after the end:', [g.get('summary') for g in live])
ok = (len(rows)==1 and r.get('caps')==[] and not live
      and all(v <= end for v in (r.get('capEnds') or {}).values()))
sys.exit(0 if ok else 1)
PY
then
  ok "gateX7: devices --json lists no effective caps for the guest, and no grant of its outlived the end"
else
  bad "gateX7: devices --json disagrees with the gate, or a grant was renewed past the end"
fi

# ==================================================================== GATE X8 ==
say "X8: no parked open was re-driven after the end"
REDRIVE=$(tail -n +"$((LOG_MARK + 1))" "$WORK/up.log" | grep -c "open proven; re-driving" || true)
echo "## re-drives after the end: $REDRIVE"
if [ "$REDRIVE" = "0" ] && kill -0 "$OWNER_PID" 2>/dev/null; then
  ok "gateX8: the owner (same process) re-drove no parked open after the end"
else
  tail -n +"$((LOG_MARK + 1))" "$WORK/up.log" | grep -E "parked|re-driving" | tail -10
  bad "gateX8: the owner re-drove $REDRIVE parked open(s) after the end, or restarted"
fi

# =================================================================== GATE X10 ==
# RC lab item 8: the owner listed the expired guest under FLEET with an
# "OWNER-EQUIVALENT shell" badge beside "lapsed"; the guest relabelled its
# owner "EXTERNAL / other people".
say "X10: both device lists hold no capability badge for the ended access, and no EXTERNAL relabel"
"${O_ENV[@]}" "$BIN" devices >"$WORK/X10-owner.out" 2>&1
"${G_ENV[@]}" "$BIN" devices >"$WORK/X10-guest.out" 2>&1
# Rows are `doctor`'s shape (name first, no glyph column).
GROW=$(grep -E "^\s+$GUEST\b" "$WORK/X10-owner.out" | head -1)
AROW=$(grep -E "^\s+alpha\b" "$WORK/X10-guest.out" | head -1)
echo "## owner row: $GROW"; echo "## guest row: $AROW"
# The guest's end is its grants': a device list states access by what it
# grants (X7 reads the caps by key), never a badge of what ended.
if [ -n "$GROW" ] && ! grep -qE "OWNER-EQUIVALENT|shell" <<<"$GROW" \
   && ! grep -q "lapsed" <<<"$GROW" \
   && [ -n "$AROW" ] && ! grep -q "EXTERNAL" "$WORK/X10-guest.out"; then
  ok "gateX10: the owner lists the guest with no capability badge after the end; the guest lists its owner as its own, never EXTERNAL"
else
  cat "$WORK/X10-owner.out" "$WORK/X10-guest.out"
  bad "gateX10: a device list misstates the expiry"
fi

# =================================================================== GATE X11 ==
# RC lab item 9: for the same expiry, exec printed forget + add + reset and
# forward said "with a fresh invitation". One cause, one remedy.
say "X11: exec and forward give the same remedy for the end"
# One cause (the shell grant both rode ended), one remedy: ask for the shell
# again. Never a grant the forward did not have (connect), a "forward" grant
# nobody can give, or an invitation that does not exist.
same_steps=1
for f in "$WORK/X3.err" "$WORK/X5.err"; do
  grep -qF "tunlion shell alpha --request" "$f" || { same_steps=0; echo "## $(basename "$f") lacks: tunlion shell alpha --request"; }
  for wrong in "grant $GUEST connect" "grant forward" "with a fresh invitation" "that port is not shared"; do
    grep -qF "$wrong" "$f" && { same_steps=0; echo "## $(basename "$f") says: $wrong"; }
  done
done
if [ "$same_steps" = "1" ]; then
  ok "gateX11: exec and forward refusals for the end carry the same remedy (ask for the shell again)"
else
  cat "$WORK/X3.err" "$WORK/X5.err"
  bad "gateX11: exec and forward remedy the same end differently"
fi

# ==================================================================== GATE X9 ==
# RC lab item 2: the refused exec of an expired device filed "[extern] guest
# wants to OWNER-EQUIVALENT shell", and approving it exited 0 while the gate
# still refused it: an approval that lied. The guest is one of the owner's
# devices whose grants ended, so asking again is its remedy (the refusals above
# say so) and an approval is a real grant. Run last: it gives the guest access
# again. The refused exec still files nothing on its own, and an approval
# that exits 0 must be one the gate honours: the guest's exec runs.
say "X9: the refused exec filed no request, and an approval is never a lie"
NOW=$(now)
FILED=$(python3 - "$DA/requests.json" "$GUEST" <<'PY'
import json,sys
try: reqs=json.load(open(sys.argv[1]))
except Exception: reqs=[]
print(sum(1 for r in reqs if r.get('peer')==sys.argv[2] and r.get('capability')=='shell' and r.get('status')=='pending'))
PY
)
python3 - "$DA/requests.json" "$GUEST" "$NOW" "$(access_key "$WORK/$GUEST")" <<'PY'
import json,sys
p,peer,now=sys.argv[1],sys.argv[2],int(sys.argv[3])
try: reqs=json.load(open(p))
except Exception: reqs=[]
reqs.append({"id":977,"peer":peer,"capability":"shell","timestamp":now,"status":"pending","granted_at":None,"device":sys.argv[4]})
json.dump(reqs,open(p,"w"))
PY
"${O_ENV[@]}" "$BIN" requests approve 977 --allow shell --for 1h >"$WORK/X9.out" 2>&1
rcX9=$?
STATUS977=$(python3 -c "
import json,sys
r=[x for x in json.load(open(sys.argv[1])) if x.get('id')==977]
print(r[0]['status'] if r else 'gone')" "$DA/requests.json" 2>/dev/null)
access_store_reached "$DA" "$DG" "$BOUND" "$WORK/up-$GUEST.log" >/dev/null 2>&1
OUTX9=$(timeout 60 "${G_ENV[@]}" "$BIN" --server "$SERVER" exec alpha -- /bin/echo APPROVED-RUNS 2>"$WORK/X9-exec.err" </dev/null)
rcX9e=$?
echo "## shell requests the refused exec filed: $FILED; approve rc=$rcX9 status=$STATUS977; exec after it rc=$rcX9e out='$OUTX9'"; cat "$WORK/X9.out"
if [ "$FILED" = "0" ] && [ "$rcX9" = "0" ] && [ "$STATUS977" = "approved" ] && [ "$rcX9e" = "0" ] && [ "$OUTX9" = "APPROVED-RUNS" ]; then
  ok "gateX9: the refused exec filed no request; the approval granted what it said, and the guest's exec ran"
else
  cat "$WORK/X9-exec.err"
  bad "gateX9: a refused exec filed a request, or an approval the gate does not honour (filed=$FILED rc=$rcX9 status=$STATUS977 exec=$rcX9e)"
fi

# =================================================================== GATE X12 ==
# Concurrent-code lab pass: exec's expiry remedy was `add --for guest --allow
# transfer,shell --expires 2m ...` and send's `add --for guest --out
# guest-invite.txt --yes`. Every path now builds it from the same data (the
# owner's record, carried in the reason), so the add line is ONE line.
say "X12: exec, forward and send print the same re-invite, with its lifetime"
# SKIPPED, not run: the re-invite this arm checks is built from the invitation
# record, and invitation files are retired by the next step 4 PR (design
# section 17), which replaces this remedy. Reported, never silently passed.
echo "SKIP: gateX12 (the invitation re-invite line; invitation files are retired by the next step 4 PR)"

declare_known_red_summary
echo
echo "== invite-expiry gates: $PASS passed, $FAIL failed =="
[ "$FAIL" = "0" ]
