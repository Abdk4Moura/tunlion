#!/usr/bin/env bash
# Mesh membership: a spoke can SEE the mesh, and the access store alone says who
# is in it. Standalone, hermetic, fixture port 8120 ONLY.
# TUNLION_BIN=/path/to/tunlion ./membership-gates.sh
#
#   A   each spoke's `devices` lists the sibling (the owner's signed enrolments)
#   A2  `reach <sibling>` no longer says "no device named <sibling>"
#   B   the invariant: a frozen device is refused by the acceptor at once, though
#       it still holds a valid owner-signed certificate (a certificate is no
#       proof of membership)
#   B2  once the freeze reaches a sibling, it no longer lists the device
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8120
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-membership.XXXXXX")"
DA="$WORK/A"
DB="$WORK/bravo"
DC="$WORK/charlie"

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

# Blocks until a line matching $2 is written to $1 AFTER this call (tail -F ends
# on the line, or at the bound $3): an event, not a poll.
watch_refusal() { local n; n=$(wc -l <"$WORK/up.log"); { grep -qE "frozen or removed in access store" < <(timeout 60 tail -n +$((n+1)) -F "$WORK/up.log" 2>/dev/null); } & WATCH=$!; }
wait_new_line() { local n; n=$(wc -l <"$1"); grep -qE "$2" < <(timeout "$3" tail -n +$((n+1)) -F "$1" 2>/dev/null); }

start_backend
init_owner "$DA"
start_acceptor "$DA"
enroll_delegate bravo --allow shell
enroll_delegate charlie --allow shell

# Bring both spokes' daemons up so warm links to the owner form and the owner's
# signed objects reach them over gossip.
env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" up --dir "$WORK/bravo-drop" >"$WORK/upB.log" 2>&1 &
FIX_PIDS+=($!)
env TUNLION_CONFIG_DIR="$DC" "$BIN" --server "$SERVER" up --dir "$WORK/charlie-drop" >"$WORK/upC.log" 2>&1 &
FIX_PIDS+=($!)
# Let warm links establish and the owner's objects arrive.
sleep 12

say "A: a spoke sees the mesh"
for name in bravo charlie; do
  local_cfg="$DB"; [ "$name" = "charlie" ] && local_cfg="$DC"
  other="charlie"; [ "$name" = "bravo" ] || other="bravo"
  fs_cli 45 env TUNLION_CONFIG_DIR="$local_cfg" "$BIN" --server "$SERVER" devices 2>&1
  out=$(fs_out)
  echo "$out" | sed -n '/FLEET/,/^$/p' | grep -q "$other" \
    && ok "gateA: $name lists sibling $other under FLEET" \
    || bad "gateA: $name did not list $other under FLEET (out: $out)"
done

# The owner must stop reading as EXTERNAL on a spoke.
fs_cli 45 env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" devices 2>&1
bravo_out=$(fs_out)
if echo "$bravo_out" | grep -q "FLEET" && echo "$bravo_out" | grep -q "alpha"; then
  ok "gateA-owner: bravo files the owner under FLEET, not EXTERNAL"
else
  bad "gateA-owner: bravo did not file the owner under FLEET (out: $bravo_out)"
fi

say "A2: reach <sibling> is a known name"
fs_cli 60 env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" reach charlie 2>&1
rc_reach=$(fs_rc)
reach_out=$(fs_out)
# Positive proof of recognition (a pong, or the mesh narration),
# not mere absence of one error string: timeouts and crashes used to pass
# this gate for the wrong reason (any output without 'no device named').
echo "## (reach) rc=$rc_reach"
if [ "$rc_reach" = "0" ] && { echo "$reach_out" | grep -q "pong" || echo "$reach_out" | grep -q "in your mesh"; }; then
  ok "gateA2: reach charlie recognized the sibling (rc=0, positive proof)"
else
  bad "gateA2: reach charlie did not recognizably succeed (rc=$rc_reach out: $reach_out)"
fi

say "B: a frozen device is refused though its certificate is still valid"
# bravo can shell the owner BEFORE the revoke (positive control, owner-equivalent shell).
fs_cli 60 env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" shell alpha -- 'echo PRE-OK' 2>&1
pre=$(fs_out)
echo "$pre" | grep -q "PRE-OK" \
  && ok "gateB-pre: bravo shells the owner before revoke" \
  || bad "gateB-pre: bravo could not shell before revoke (out: $pre)"
# Freeze bravo on the owner, with owner proof. Its exit code is asserted: a revoke
# that failed leaves bravo valid, and then the refusal below would be measuring
# something other than revocation.
access_freeze "$DA" "$WORK/bravo" >"$WORK/freeze.log" 2>&1
rc_revoke=$?
echo "## freeze bravo rc=$rc_revoke"
[ "$rc_revoke" = "0" ] || bad "gateB-revoke: freezing bravo failed (rc=$rc_revoke: $(tail -2 "$WORK/freeze.log" | tr '\n' ' '))"
# The owner names the reason in its log on every refusal (fleet-cert gateD greps
# the same line). Counted, so gateB2 can require a NEW refusal of its own.
# A freeze is named in the owner's log as "frozen or removed in access store"
# (the link is closed and the hello refused before any pty request arrives).
refusals() { grep -c "frozen or removed in access store" "$WORK/up.log" 2>/dev/null || true; }
ref_before=$(refusals)
# Immediately: the acceptor refuses bravo on the freeze in its access store,
# though bravo still holds a valid owner-signed certificate: the store decides.
watch_refusal
fs_cli 60 env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" shell alpha -- 'echo POST-OK' 2>&1
post=$(fs_out)
wait "$WATCH" 2>/dev/null
# rc from the RECORDED code, not $?: $? here is the status of `fs_out`'s cat, which
# always succeeds, so rc was constant 0 and this gate could not observe a refusal at all.
rc=$(fs_rc)
# The refusal is logged by the owner when the cut device's daemon next says hello:
# wait for that event (a refusal that never comes is the failure below).
ref_after=$(refusals)
echo "## (shell after revoke) rc=$rc owner refusals: $ref_before -> $ref_after"
# A nonzero exit alone is satisfied by ANY failure (a dead link, a timeout, a
# crash), none of which is a revocation. Require the refusal itself: the owner
# logged it with the revoked reason, and the command never ran.
if [ "$rc" -eq 0 ] || echo "$post" | grep -q "POST-OK"; then
  bad "gateB: revoked bravo still got a shell (rc=$rc, out: $post)"
elif [ "$ref_after" -le "$ref_before" ]; then
  bad "gateB: shell failed (rc=$rc) but the owner logged no freeze refusal, so this was not a revocation (out: $post)"
else
  ok "gateB: frozen bravo is refused for being frozen (exit $rc), its valid certificate did not admit it"
fi

say "B2: once the freeze reaches charlie, it no longer lists the frozen device, and it is still refused"
# The freeze command returned once every linked member (charlie) held the change
# (access_freeze confirms it). The sibling's record of the device goes with the
# daemon's next sweep, which says so in its log: wait for that event.
wait_new_line "$WORK/upC.log" "lapsed or ended" 60 || true
fs_cli 45 env TUNLION_CONFIG_DIR="$DC" "$BIN" --server "$SERVER" devices 2>&1
charlie_after=$(fs_out)
# Assert on the FLEET section only, and require it to be there first: the
# absence check below passes on EMPTY output (a crashed `devices`).
fleet_block=$(echo "$charlie_after" | sed -n '/FLEET/,/^$/p')
if ! echo "$charlie_after" | grep -q "FLEET"; then
  bad "gateB2: charlie's devices printed no FLEET section, so bravo's absence proves nothing (out: $charlie_after)"
elif echo "$fleet_block" | grep -q "bravo"; then
  bad "gateB2: charlie still lists frozen bravo as a device (fleet: $fleet_block)"
else
  ok "gateB2: charlie no longer lists frozen bravo once the freeze reached it"
fi
# And the acceptor still refuses bravo if presented again (both halves).
watch_refusal
fs_cli 60 env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" shell alpha -- 'echo AGAIN-OK' 2>&1
again=$(fs_out)
wait "$WATCH" 2>/dev/null
# Same correction as gateB: $? would be the cat's status and the gate would be constant-false.
rc2=$(fs_rc)
ref_again=$(refusals)
echo "## (shell after refresh) rc=$rc2 owner refusals: $ref_after -> $ref_again"
if [ "$rc2" -eq 0 ] || echo "$again" | grep -q "AGAIN-OK"; then
  bad "gateB2: frozen bravo got a shell later (rc=$rc2, out: $again)"
elif [ "$ref_again" -le "$ref_after" ]; then
  bad "gateB2: shell failed (rc=$rc2) but the owner logged no new freeze refusal (out: $again)"
else
  ok "gateB2: frozen bravo is still refused for being frozen (exit $rc2)"
fi

echo
echo "membership gates: $PASS passed, $FAIL failed${FAILED:+ -- failed:$FAILED}"
[ "$FAIL" -eq 0 ]
