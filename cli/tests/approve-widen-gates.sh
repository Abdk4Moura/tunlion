#!/usr/bin/env bash
# `requests approve` only widens: it never shortens access a device already
# has. Standalone, hermetic, fixture port 8251 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./approve-widen-gates.sh
#
# Against a running owner daemon (approvals are answered by the daemon, as a
# grant the primary device signs on itself in its access store) and devices
# the owner made by the code ceremony (enrolled, no grant), with the asks
# written straight into requests.json, as invite-expiry-gates X9 does. An arm
# that needs a device holding nothing makes a fresh one (a grant cannot be
# withdrawn between arms yet):
#
#   A1  shell granted with no end, then an approval for 1d: "already has shell
#       with no end; nothing changed", and the record still has no end
#   A2  mount not held, approved for 1h: the record gets that end
#   A3  mount approved again for 1d: the end moves out to 1d
#   A4  mount approved for 30m: "already has mount until ...; nothing
#       changed", and the 1d end stands
#   A5  a bare `approve <id>` of an ask with no window grants 1h and says so
#   A6  a bare approve grants the window the ask named (1d)
#   A7  an ask for NO END: a bare approve off a terminal refuses (exit 2)
#       and grants nothing; A7b `--for never` grants it with no end
#   A8  `--for 2h` overrides an asked 1d
#   A9  a 1h hold leaves a 1d ask waiting (shown as partly held); a 2d owner
#       grant settles it (granted, off the list)
#   A10 the row label, the suggested commands and `requests --json` all use
#       the request's id
#   A11 a mistyped `--for` is refused (exit 2) with the valid forms
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8251
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-approve-widen.XXXXXX")"
DA="$WORK/owner"

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
KNOWN_RED_ALLOW=()
O_ENV=(env TUNLION_CONFIG_DIR="$DA")
now() { date +%s; }

start_backend
init_owner "$DA"
start_acceptor "$DA"
PEER=vouched
# subject NAME: make a fresh device NAME one of the owner's; asks below come from it.
# The ceremony alone: pairing it first (an identity of its own) only for
# access_allow to reset it left the owner a second, dead record under the
# same name, and the name then answered for the dead key.
subject() {
  mkdir -p "$WORK/$1"
  env TUNLION_CONFIG_DIR="$WORK/$1" "$BIN" set name "$1" >"$WORK/pair-$1.log" 2>&1 \
    || fixture_die "setup: naming $1 failed: $(tail -3 "$WORK/pair-$1.log" | tr '\n' ' ')"
  # Enrolled with no grant, so an approved ask counts for it.
  access_allow "$DA" "$WORK/$1" >>"$WORK/pair-$1.log" 2>&1 \
    || fixture_die "setup: enrolling $1 failed: $(tail -3 "$WORK/pair-$1.log" | tr '\n' ' ')"
  PEER=$1
}
subject vouched
access_allow "$DA" "$WORK/vouched" shell >"$WORK/grant.out" 2>&1 || fixture_die "setup: grant vouched shell failed: $(tail -3 "$WORK/grant.out")"

ask() { # ask ID CAP: file a pending request from vouched
  # A request names the asker's authenticated device key; approval grants that key.
  python3 - "$DA/requests.json" "$1" "$2" "$PEER" "$(access_key "$WORK/$PEER")" <<'PY'
import json,sys,time
p,i,c=sys.argv[1],int(sys.argv[2]),sys.argv[3]
try: reqs=json.load(open(p))
except Exception: reqs=[]
reqs.append({"id":i,"peer":sys.argv[4],"capability":c,"timestamp":int(time.time()),"status":"pending","granted_at":None,"device":sys.argv[5]})
# Written as the daemon writes it, a new file renamed over the old: the
# daemon reads the queue at any moment, and a file open("w") has just
# truncated reads as no request at all.
import os
t=p+".tmp"; json.dump(reqs,open(t,"w")); os.replace(t,p)
PY
}
owner_row() { # the owner's `devices --json` row for $PEER's device key (a name is only a label)
  "${O_ENV[@]}" "$BIN" devices --json 2>/dev/null </dev/null | python3 -c "
import json,sys
rows=json.load(sys.stdin)['data']['devices']
r=[d for d in rows if d.get('key')==sys.argv[1]]
print(json.dumps(r[0] if len(r)==1 else {}))" "$(access_key "$WORK/$PEER")"
}
cap_end() { # the end the owner holds $PEER to for CAP, or "none"
  owner_row | python3 -c "
import json,sys
print((json.load(sys.stdin).get('capEnds') or {}).get(sys.argv[1],'none'))" "$1" 2>/dev/null
}
near() { [ "$1" != none ] && [ "$1" -ge $(($2 - 5)) ] && [ "$1" -le $(($2 + 5)) ]; }
approve() { # approve ID CAP FOR -> output in $WORK/a-ID.out, rc in $rc
  timeout 60 "${O_ENV[@]}" "$BIN" requests approve "$1" --allow "$2" --for "$3" >"$WORK/a-$1.out" 2>&1 </dev/null
  rc=$?
  cat "$WORK/a-$1.out"
}

say "A1: an open-ended grant is not shortened"
ask 501 shell
approve 501 shell 1d
E=$(cap_end shell)
if [ "$rc" = 0 ] && grep -q "vouched already has shell with no end; nothing changed" "$WORK/a-501.out" && [ "$E" = none ]; then
  ok "gateA1: approving 1d over an open-ended shell changed nothing, and said so"
else
  bad "gateA1: the approval shortened or misreported an open-ended grant (rc=$rc, shell end '$E')"
fi

say "A2: an approval for something not held applies"
ask 502 mount
T=$(now); approve 502 mount 1h
E=$(cap_end mount)
if [ "$rc" = 0 ] && near "$E" $((T + 3600)); then
  ok "gateA2: mount approved for 1h ends at $E"
else
  bad "gateA2: the first approval did not apply (rc=$rc, mount end '$E')"
fi

say "A3: a longer approval extends"
ask 503 mount
T=$(now); approve 503 mount 1d
E3=$(cap_end mount)
if [ "$rc" = 0 ] && near "$E3" $((T + 86400)); then
  ok "gateA3: approving 1d extended mount from 1h to $E3"
else
  bad "gateA3: the longer approval did not extend (rc=$rc, mount end '$E3')"
fi

say "A4: a shorter approval changes nothing"
ask 504 mount
approve 504 mount 30m
E=$(cap_end mount)
if [ "$rc" = 0 ] && grep -q "vouched already has mount until .*; nothing changed" "$WORK/a-504.out" && [ "$E" = "$E3" ]; then
  ok "gateA4: approving 30m under a 1d end changed nothing, and said so"
else
  bad "gateA4: the shorter approval shortened the end (rc=$rc, mount end '$E', was '$E3')"
fi

# ---- bare approve, the asked window, no end, overrides, settling, ids ----
# (2026-12-01: `requests approve 1 --allow shell` failed asking for --for; the
# owner wants a bare approve to grant exactly what was asked, bounded.)
askw() { # askw ID CAP [wants_secs|never]: file a pending request with a window
  python3 - "$DA/requests.json" "$1" "$2" "${3:-}" "$PEER" "$(access_key "$WORK/$PEER")" <<'PY'
import json,sys,time
p,i,c,w=sys.argv[1],int(sys.argv[2]),sys.argv[3],sys.argv[4]
try: reqs=json.load(open(p))
except Exception: reqs=[]
r={"id":i,"peer":sys.argv[5],"capability":c,"timestamp":int(time.time()),"status":"pending","granted_at":None,"device":sys.argv[6]}
if w=="never": r["wants_no_end"]=True
elif w: r["wants_secs"]=int(w)
reqs.append(r)
# Written as the daemon writes it, a new file renamed over the old: the
# daemon reads the queue at any moment, and a file open("w") has just
# truncated reads as no request at all.
import os
t=p+".tmp"; json.dump(reqs,open(t,"w")); os.replace(t,p)
PY
}
has_cap() { # has_cap CAP -> yes/no
  owner_row | python3 -c "
import json,sys
print('yes' if sys.argv[1] in (json.load(sys.stdin).get('caps') or []) else 'no')" "$1" 2>/dev/null
}
req_status() {
  python3 -c "
import json,sys
r=[x for x in json.load(open(sys.argv[1])) if x.get('id')==int(sys.argv[2])]
print(r[0]['status'] if r else 'gone')" "$DA/requests.json" "$1" 2>/dev/null
}
bare() { # bare ID [args...] -> $WORK/b-ID.out, rc in $rc
  local id=$1; shift
  timeout 60 "${O_ENV[@]}" "$BIN" requests approve "$id" "$@" >"$WORK/b-$id.out" 2>&1 </dev/null
  rc=$?
  cat "$WORK/b-$id.out"
}

say "A5: a bare approve of an ask with no window grants 1h, and says so"
subject fresh5; askw 505 mount
T=$(now); bare 505
E=$(cap_end mount)
if [ "$rc" = 0 ] && near "$E" $((T + 3600)) && grep -q "(1h, the default; --for changes it)" "$WORK/b-505.out"; then
  ok "gateA5: bare approve granted the 1h default and named it"
else
  bad "gateA5: bare approve did not grant 1h (rc=$rc, mount end '$E')"
fi

say "A6: a bare approve grants the window the ask named"
subject fresh6; askw 506 mount 86400
T=$(now); bare 506
E=$(cap_end mount)
if [ "$rc" = 0 ] && near "$E" $((T + 86400)) && grep -q "(1d, the window it asked for" "$WORK/b-506.out"; then
  ok "gateA6: bare approve granted the asked 1d"
else
  bad "gateA6: bare approve did not grant the asked window (rc=$rc, mount end '$E')"
fi

say "A7: an ask for no end is never granted by a bare approve off a terminal"
subject fresh7; askw 507 mount never
bare 507
H=$(has_cap mount)
if [ "$rc" = 2 ] && grep -q -- "--for never" "$WORK/b-507.out" && [ "$H" = no ] && [ "$(req_status 507)" = pending ]; then
  ok "gateA7: bare approve of a no-end ask refused (exit 2), named --for never, granted nothing"
else
  bad "gateA7: a no-end ask was granted or misreported by a bare approve (rc=$rc, has mount=$H)"
fi
bare 507 --for never
E=$(cap_end mount); H=$(has_cap mount)
if [ "$rc" = 0 ] && [ "$H" = yes ] && [ "$E" = none ] && grep -q "NO END" "$WORK/b-507.out"; then
  ok "gateA7b: --for never granted it with no end, on purpose"
else
  bad "gateA7b: --for never did not grant with no end (rc=$rc, has=$H, end=$E)"
fi

say "A8: --for overrides the asked window"
subject fresh8; askw 508 mount 86400
T=$(now); bare 508 --for 2h
E=$(cap_end mount)
if [ "$rc" = 0 ] && near "$E" $((T + 7200)) && grep -q "(2h, as you chose with --for)" "$WORK/b-508.out"; then
  ok "gateA8: --for 2h overrode the asked 1d"
else
  bad "gateA8: --for did not override (rc=$rc, mount end '$E')"
fi

say "A9: a grant by another route settles the ask it covers, and only that"
# A 1h hold first (through an approval), then a 1d ask: partly covered.
subject fresh9; askw 5090 mount; bare 5090 --for 1h >/dev/null
askw 509 mount 86400
"${O_ENV[@]}" "$BIN" requests >"$WORK/A9-l1.out" 2>&1 </dev/null
S1=$(req_status 509)
ACCESS_UNTIL=$(( $(now) + 2 * 86400 )) access_allow "$DA" "$WORK/fresh9" folders >"$WORK/A9-g2.out" 2>&1
"${O_ENV[@]}" "$BIN" requests >"$WORK/A9-l2.out" 2>&1 </dev/null
S2=$(req_status 509)
cat "$WORK/A9-l1.out" "$WORK/A9-g2.out" "$WORK/A9-l2.out"
if [ "$S1" = pending ] && grep -q "already has it until" "$WORK/A9-l1.out" \
   && [ "$S2" = granted ] && ! grep -q "509" "$WORK/A9-l2.out"; then
  ok "gateA9: a 1h hold left the 1d ask waiting (showing what it holds); a 2d grant settled it (granted)"
else
  bad "gateA9: settling by grant was wrong (after 1h: $S1, after 2d: $S2)"
fi

say "A10: the row label, the suggested command and --json all use the request id"
# A 7d ask the 2d hold covers only in part, so it waits.
askw 910 mount 604800
"${O_ENV[@]}" "$BIN" requests >"$WORK/A10.out" 2>&1 </dev/null
"${O_ENV[@]}" "$BIN" requests --json >"$WORK/A10.json" 2>/dev/null </dev/null
JID=$(python3 -c "import json,sys; print([a['id'] for a in json.load(open(sys.argv[1]))['asks']])" "$WORK/A10.json" 2>/dev/null)
cat "$WORK/A10.out"
if grep -qE "^  910   " "$WORK/A10.out" && grep -q "tunlion requests approve 910 " "$WORK/A10.out" \
   && grep -q "tunlion requests deny 910" "$WORK/A10.out" && [ "$JID" = "[910]" ]; then
  ok "gateA10: row 910, approve 910, deny 910, and --json id 910 agree"
else
  bad "gateA10: the row label, the command and --json disagree (json ids $JID)"
fi

say "A11: a mistyped window names the valid forms"
bare 910 --for 1hr
if [ "$rc" = 2 ] && grep -q "until fri 18:00" "$WORK/b-910.out" && grep -q "2w" "$WORK/b-910.out" && [ "$(req_status 910)" = pending ]; then
  ok "gateA11: --for 1hr refused (exit 2) with the valid forms, nothing granted"
else
  bad "gateA11: a mistyped window was not answered with the forms (rc=$rc)"
fi

declare_known_red_summary
echo
echo "approve-widen gates: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
