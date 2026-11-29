#!/usr/bin/env bash
# `requests approve` only widens: it never shortens access a device already
# has. Standalone, hermetic, fixture port 8251 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./approve-widen-gates.sh
#
# Against a running owner daemon (approvals are answered by the daemon) and a
# pair-shaped record (a secret, no certificate, no invitation ceiling), with
# the asks written straight into requests.json, as invite-expiry-gates X9 does:
#
#   A1  shell granted with no end, then an approval for 1d: "already has shell
#       with no end; nothing changed", and the record still has no end
#   A2  mount not held, approved for 1h: the record gets that end
#   A3  mount approved again for 1d: the end moves out to 1d
#   A4  mount approved for 30m: "already has mount until ...; nothing
#       changed", and the 1d end stands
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
printf '[{"name":"vouched","secret":"%s"}]\n' "$(printf 'a%.0s' $(seq 1 64))" > "$DA/devices.json"
start_acceptor "$DA"
"${O_ENV[@]}" "$BIN" grant vouched shell --yes >"$WORK/grant.out" 2>&1 </dev/null || fixture_die "setup: grant vouched shell failed: $(cat "$WORK/grant.out")"

ask() { # ask ID CAP: file a pending request from vouched
  python3 - "$DA/requests.json" "$1" "$2" <<'PY'
import json,sys,time
p,i,c=sys.argv[1],int(sys.argv[2]),sys.argv[3]
try: reqs=json.load(open(p))
except Exception: reqs=[]
reqs.append({"id":i,"peer":"vouched","capability":c,"timestamp":int(time.time()),"status":"pending","granted_at":None})
json.dump(reqs,open(p,"w"))
PY
}
cap_end() { # the record's end for CAP, or "none"
  python3 -c "
import json,sys
r=[d for d in json.load(open(sys.argv[1])) if d.get('name')=='vouched'][0]
print((r.get('capExpires') or {}).get(sys.argv[2],'none'))
" "$DA/devices.json" "$1" 2>/dev/null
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

declare_known_red_summary
echo
echo "approve-widen gates: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
