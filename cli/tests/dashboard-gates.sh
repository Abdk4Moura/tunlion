#!/usr/bin/env bash
# Dashboard gates: `tunlion dashboard` against the real binary. The dashboard
# is a screen served by this device on 127.0.0.1, so the gates drive its HTTP
# surface the way a browser (and an attacker on the same machine) would.
#
#   TUNLION_BIN=/path/to/tunlion bash cli/tests/dashboard-gates.sh
#
# Gates:
#   H  a request naming another Host (DNS rebinding) is refused 403, and the
#      page itself is served with a script-src 'self' policy.
#   O  a session request from another Origin, or with no Origin, is refused.
#   S  a wrong secret is refused; the right one gives an HttpOnly,
#      SameSite=Strict cookie; the same secret a second time is refused.
#   U  a connection from another local user (a second account made with
#      sudo useradd) is refused 403 before anything is read.
#   A  the API answers only with the session cookie, and reports this device.
#   W  actions take only stored devices and shaped values: an unknown device,
#      a flag in the device slot, and an unknown verb are refused 400.
#   I  an invitation made through the dashboard comes back once and leaves no
#      file behind; the person who joins with it appears as a device.
#   G  grant and revoke through the dashboard change what the gate allows,
#      exactly as `tunlion grant`/`revoke` do; a grant past an invitation's
#      ceiling, and a revoke of a cap that came with it, are refused with the
#      CLI's own advice.
#   C  a pairing code shown by the dashboard (with its QR) pairs whoever types
#      it, and the dashboard sees the pairing finish.
#   C2 a claimer that holds its own identity leaves the owner holding its
#      certificate, not an uncertified record.
#   J  `dashboard --json` prints exactly one JSON line on stdout (api_version,
#      port, url with the secret), nothing else, and the secret on no other
#      stream; that secret opens a session. When its stdin (a pipe) closes,
#      it exits within about 2 s and its port is closed.
#   X  the dashboard closes when the background service it started beside
#      stops.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
case "$BIN" in /*) ;; *) BIN="$(pwd)/$BIN" ;; esac
PORT=8186
DPORT=8291
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-dash.XXXXXX")"
export TUNLION_NONINTERACTIVE=1

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

start_backend

DA="$WORK/a"; DB="$WORK/b"
trap 'fixture_cleanup; env TUNLION_CONFIG_DIR="$DA" "$BIN" down -y >/dev/null 2>&1' EXIT
init_owner "$DA"
t() { local d="$1"; shift; env TUNLION_CONFIG_DIR="$d" "$BIN" --server "$SERVER" "$@"; }
t "$DA" up --detach >"$WORK/up.log" 2>&1 || { echo "up --detach failed"; cat "$WORK/up.log"; exit 2; }

env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" dashboard --no-open --port "$DPORT" >"$WORK/dash.log" 2>&1 &
DASH=$!; FIX_PIDS+=($DASH)
SECRET=""
for _ in $(seq 1 40); do SECRET=$(grep -oE '#k=[0-9a-f]{64}' "$WORK/dash.log" | head -1 | cut -c4-); [ -n "$SECRET" ] && break; sleep 0.25; done
[ -n "$SECRET" ] || { echo "dashboard printed no link"; cat "$WORK/dash.log"; exit 2; }
B="http://127.0.0.1:$DPORT"
ORIGIN="Origin: http://127.0.0.1:$DPORT"
code() { curl -s -o "$WORK/body" -D "$WORK/head" -w '%{http_code}' "$@"; }

# ---------------------------------------------------------------------- H --
say "H: Host must name this listener; the page carries a strict policy"
h1=$(code -H "Host: evil.example:$DPORT" "$B/api/state")
h2=$(code "$B/")
csp=$(grep -i '^content-security-policy:' "$WORK/head" | tr -d '\r')
echo "## rebinding Host -> $h1, page -> $h2, $csp"
if [ "$h1" = 403 ] && [ "$h2" = 200 ] && echo "$csp" | grep -q "script-src 'self'" && echo "$csp" | grep -q "frame-ancestors 'none'"; then
  ok "H: another Host is refused and the page is served with script-src 'self'"
else
  bad "H host check ($h1/$h2)"
fi

# ---------------------------------------------------------------------- O --
say "O: a session request from another site, or with no Origin, is refused"
o1=$(code -X POST -H 'Origin: https://evil.example' -H 'Content-Type: application/json' --data "{\"secret\":\"$SECRET\"}" "$B/api/session")
o2=$(code -X POST -H 'Content-Type: application/json' --data "{\"secret\":\"$SECRET\"}" "$B/api/session")
echo "## cross-origin -> $o1, no origin -> $o2"
if [ "$o1" = 403 ] && [ "$o2" = 403 ]; then ok "O: cross-site and Origin-less session requests are refused (and did not spend the secret)"; else bad "O origin check ($o1/$o2)"; fi

# ---------------------------------------------------------------------- S --
say "S: the secret works once"
s1=$(code -X POST -H "$ORIGIN" -H 'Content-Type: application/json' --data "{\"secret\":\"$(printf '0%.0s' $(seq 64))\"}" "$B/api/session")
s2=$(code -X POST -H "$ORIGIN" -H 'Content-Type: application/json' --data "{\"secret\":\"$SECRET\"}" "$B/api/session")
cookie=$(grep -i '^set-cookie:' "$WORK/head" | tr -d '\r')
TOKEN=$(echo "$cookie" | grep -oE 'tl_dash=[0-9a-f]+' | cut -d= -f2)
s3=$(code -X POST -H "$ORIGIN" -H 'Content-Type: application/json' --data "{\"secret\":\"$SECRET\"}" "$B/api/session")
echo "## wrong -> $s1, right -> $s2 ($cookie), again -> $s3"
if [ "$s1" = 401 ] && [ "$s2" = 200 ] && [ -n "$TOKEN" ] && echo "$cookie" | grep -q HttpOnly && echo "$cookie" | grep -q 'SameSite=Strict' && [ "$s3" = 401 ]; then
  ok "S: wrong secret refused, the right one gives an HttpOnly SameSite=Strict cookie, a second use is refused"
else
  bad "S secret exchange ($s1/$s2/$s3)"
fi
CK="Cookie: tl_dash=$TOKEN"

# ---------------------------------------------------------------------- U --
# A connection from another local user is refused before anything is read
# (/proc/net/tcp names the client socket's owner). Needs a second account:
# CI runners allow `sudo useradd`; without it the gate says so and fails.
say "U: a connection from another local user is refused"
OTHER="tlgate$$"
if sudo -n true 2>/dev/null && sudo -n useradd -M -s /usr/sbin/nologin "$OTHER" 2>/dev/null; then
  # Its answer on stdout: the other account cannot write into $WORK.
  uout=$(cd / && sudo -n -u "$OTHER" curl -s -w '\n%{http_code}' "$B/" 2>/dev/null)
  u1=$(printf '%s\n' "$uout" | tail -1)
  ubody=$(printf '%s\n' "$uout" | sed '$d')
  u2=$(code "$B/")
  sudo -n userdel "$OTHER" >/dev/null 2>&1
  echo "## other user -> $u1 ($ubody), this user -> $u2"
  if [ "$u1" = 403 ] && echo "$ubody" | grep -q "belongs to another user" && [ "$u2" = 200 ]; then
    ok "U: a connection from another local user is refused (403); this user's is served"
  else
    bad "U other-user refusal ($u1/$u2)"
  fi
else
  bad "U: cannot run as a second local user here (needs passwordless sudo and useradd)"
fi

# ---------------------------------------------------------------------- A --
say "A: the API needs the session"
a1=$(code "$B/api/state")
a2=$(code -H "$CK" "$B/api/state")
name=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["me"]["name"])' "$WORK/body" 2>/dev/null)
echo "## no cookie -> $a1, cookie -> $a2 (me=$name)"
if [ "$a1" = 401 ] && [ "$a2" = 200 ] && [ "$name" = alpha ]; then ok "A: no cookie is refused; with it the state names this device (alpha)"; else bad "A session ($a1/$a2/$name)"; fi

act() { code -X POST -H "$ORIGIN" -H "$CK" -H 'Content-Type: application/json' --data "$1" "$B/api/act"; }

# ---------------------------------------------------------------------- W --
say "W: actions take only stored devices and shaped values"
w1=$(act '{"verb":"grant","device":"nobody","cap":"shell"}')
w2=$(act '{"verb":"grant","device":"--all","cap":"shell"}')
w3=$(act '{"verb":"reset"}')
echo "## unknown device -> $w1, flag as device -> $w2, unknown verb -> $w3"
if [ "$w1" = 400 ] && [ "$w2" = 400 ] && [ "$w3" = 400 ]; then ok "W: unknown device, a flag in the device slot and an unknown verb are refused"; else bad "W whitelist ($w1/$w2/$w3)"; fi

# ---------------------------------------------------------------------- I --
say "I: an invitation comes back once, leaves no file, and the joiner appears"
i1=$(code -X POST -H "$ORIGIN" -H "$CK" -H 'Content-Type: application/json' --data '{"kind":"person","name":"dana","allow":["transfer","shell"],"expires":"3d"}' "$B/api/invite")
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); open(sys.argv[2],"w").write(d.get("invitation") or ""); print("ok" if d.get("ok") else d)' "$WORK/body" "$WORK/dana.invite" >"$WORK/i.out"
chmod 600 "$WORK/dana.invite"
left=$(ls "$DA" | grep -c '^dashboard-invite-' || true)
mkdir -p "$DB"
fs_bounded 60 env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" join "$WORK/dana.invite" --name dana -y >"$WORK/join.log" 2>&1
jr=$(fs_rc)
sleep 2
code -H "$CK" "$B/api/state" >/dev/null
has=$(python3 -c 'import json,sys; print(any(d["name"]=="dana" for d in json.load(open(sys.argv[1]))["devices"]))' "$WORK/body" 2>/dev/null)
echo "## invite -> $i1 $(cat "$WORK/i.out"), leftover files: $left, join rc=$jr, dana listed: $has"
if [ "$i1" = 200 ] && grep -q ok "$WORK/i.out" && [ -s "$WORK/dana.invite" ] && [ "$left" = 0 ] && [ "$jr" = 0 ] && [ "$has" = True ]; then
  ok "I: the invitation came back once, no file was left, and dana joined and is listed"
else
  bad "I invitation ($i1, left $left, join $jr, listed $has)"; cat "$WORK/join.log"
fi

# ---------------------------------------------------------------------- G --
say "G: grant and revoke through the dashboard change what the gate allows; a ceiling holds"
# kim pairs by code (no invitation, so no ceiling): grant and revoke are plain
# cap-store writes, exactly as `tunlion grant`/`revoke` make them.
DK="$WORK/k"; mkdir -p "$DK"
timeout 120 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --name kim --word gigantic-element </dev/null >"$WORK/k-add.log" 2>&1 &
KA=$!; FIX_PIDS+=($KA)
KC=""
for _ in $(seq 1 60); do KC=$(grep -oiE 'gigantic-element-[0-9]{3,5}' "$WORK/k-add.log" | head -1); [ -n "$KC" ] && break; sleep 0.3; done
[ -n "$KC" ] && timeout 90 env TUNLION_CONFIG_DIR="$DK" "$BIN" --server "$SERVER" join "$KC" --name alpha </dev/null >"$WORK/k-join.log" 2>&1
wait $KA; kpair=$?
capsof() { env TUNLION_CONFIG_DIR="$DA" "$BIN" devices --json 2>/dev/null | python3 -c 'import json,sys; print(" ".join(next((d["caps"] for d in json.load(sys.stdin)["data"]["devices"] if d["name"]==sys.argv[1]), ["absent"])))' "$1"; }
okf() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ok"])' "$WORK/body"; }
msgf() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("message",""))' "$WORK/body"; }
k0=$(capsof kim)
act '{"verb":"grant","device":"kim","cap":"shell"}' >/dev/null; k1b=$(okf); k1=$(capsof kim)
act '{"verb":"revoke-cap","device":"kim","cap":"shell"}' >/dev/null; k2b=$(okf); k2=$(capsof kim)
# dana joined with an invitation whose ceiling is transfer and shell.
act '{"verb":"grant","device":"dana","cap":"mount"}' >/dev/null; d1b=$(okf); d1m=$(msgf)
act '{"verb":"revoke-cap","device":"dana","cap":"shell"}' >/dev/null; d2b=$(okf); d2m=$(msgf)
echo "## kim pair rc=$kpair caps '$k0' -> grant $k1b '$k1' -> revoke $k2b '$k2'"
echo "## dana grant mount (past its ceiling) ok=$d1b; revoke shell (from its ceiling) ok=$d2b"
if [ "$kpair" = 0 ] && [ "$k1b" = True ] && echo " $k1 " | grep -q ' shell ' && [ "$k2b" = True ] && ! echo " $k2 " | grep -q ' shell ' \
   && [ "$d1b" = False ] && echo "$d1m" | grep -q "cannot widen a ceiling" \
   && [ "$d2b" = False ] && echo "$d2m" | grep -q -- "demote .* --to cut"; then
  ok "G: grant and revoke changed kim's caps; a grant past dana's ceiling and a revoke of a ceiling cap were refused with the CLI's own advice"
else
  bad "G grant/revoke"; echo "$d1m"; echo "$d2m"; tail -n 5 "$WORK/k-add.log" "$WORK/k-join.log"
fi

# ---------------------------------------------------------------------- C --
say "C: a code shown by the dashboard pairs whoever types it"
c1=$(code -X POST -H "$ORIGIN" -H "$CK" -H 'Content-Type: application/json' --data '{"kind":"person","name":"lee"}' "$B/api/code")
CODE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("code") or "")' "$WORK/body")
QRW=$(python3 -c 'import json,sys; q=json.load(open(sys.argv[1])).get("qr") or {}; print(q.get("width",0))' "$WORK/body")
DL="$WORK/l"; mkdir -p "$DL"
[ -n "$CODE" ] && timeout 90 env TUNLION_CONFIG_DIR="$DL" "$BIN" --server "$SERVER" join "$CODE" --name alpha </dev/null >"$WORK/l-join.log" 2>&1
lj=$?
cdone=""
for _ in $(seq 1 40); do code -H "$CK" "$B/api/code" >/dev/null; cdone=$(python3 -c 'import json,sys; d=(json.load(open(sys.argv[1])).get("done") or {}); print(d.get("ok",""))' "$WORK/body"); [ -n "$cdone" ] && break; sleep 0.5; done
lee=$(capsof lee)
echo "## code -> $c1 '$CODE' (qr width $QRW), join rc=$lj, dashboard says done ok=$cdone, lee caps '$lee'"
if [ "$c1" = 200 ] && echo "$CODE" | grep -qE '^[a-z]+-[a-z]+-[0-9]{3,5}$' && [ "$QRW" -gt 20 ] && [ "$lj" = 0 ] && [ "$cdone" = True ] && [ "$lee" != absent ]; then
  ok "C: the dashboard's code (with its QR) paired lee, and the dashboard saw it finish"
else
  bad "C spoken code"; tail -n 8 "$WORK/l-join.log"; cat "$WORK/body"
fi

# A joiner that already holds its own identity: the owner must end up holding
# its certificate (EXTERNAL with a cert), never "no certificate". The 0.9.2
# launch matrix once left a dashboard-paired device uncertified on the owner
# while both sides reported success; this asserts the owner's record directly.
say "C2: a code claimed by a machine with its own identity leaves the owner holding its certificate"
DM="$WORK/m"; mkdir -p "$DM"
env TUNLION_CONFIG_DIR="$DM" "$BIN" init --name mira --recovery-file "$DM/rec.txt" --yes >/dev/null 2>&1
code -X POST -H "$ORIGIN" -H "$CK" -H 'Content-Type: application/json' --data '{"kind":"person","name":"mira"}' "$B/api/code" >/dev/null
CODE2=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("code") or "")' "$WORK/body")
[ -n "$CODE2" ] && timeout 90 env TUNLION_CONFIG_DIR="$DM" "$BIN" --server "$SERVER" join "$CODE2" </dev/null >"$WORK/m-join.log" 2>&1
mj=$?
for _ in $(seq 1 40); do code -H "$CK" "$B/api/code" >/dev/null; cdone=$(python3 -c 'import json,sys; d=(json.load(open(sys.argv[1])).get("done") or {}); print(d.get("ok",""))' "$WORK/body"); [ -n "$cdone" ] && break; sleep 0.5; done
mcert=$(env TUNLION_CONFIG_DIR="$DA" "$BIN" devices --json 2>/dev/null | python3 -c 'import json,sys; print(next((d.get("certExpires") for d in json.load(sys.stdin)["data"]["devices"] if d["name"]==sys.argv[1]), "absent"))' mira)
echo "## code '$CODE2', join rc=$mj, dashboard done ok=$cdone, owner's certExpires for mira: $mcert"
if [ "$mj" = 0 ] && [ "$cdone" = True ] && [ "$mcert" != absent ] && [ "$mcert" != None ]; then
  ok "C2: the owner holds mira's certificate after a dashboard code"
else
  bad "C2 claimer certificate"; tail -n 8 "$WORK/m-join.log"; cat "$WORK/body"
fi

# ---------------------------------------------------------------------- J --
say "J: dashboard --json prints one JSON line on stdout, and the secret nowhere else"
JPORT=$((DPORT + 1))
# Its stdin is a pipe this script holds open (fd 7), as a desktop app's would
# be: closing it is the parent going away, and the dashboard must end then.
mkfifo "$WORK/dj.in"; exec 7<>"$WORK/dj.in"
env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" dashboard --json --port "$JPORT" <"$WORK/dj.in" >"$WORK/dj.out" 2>"$WORK/dj.err" 7>&- &
DJ=$!; FIX_PIDS+=($DJ)
for _ in $(seq 1 40); do [ -s "$WORK/dj.out" ] && break; sleep 0.25; done
JS=$(python3 - "$WORK/dj.out" "$JPORT" <<'PY'
import json, re, sys
lines = open(sys.argv[1]).read().splitlines()
d = json.loads(lines[0]) if len(lines) == 1 else {}
port = int(sys.argv[2])
m = re.fullmatch(r"http://127\.0\.0\.1:%d/#k=([0-9a-f]{64})" % port, d.get("url", ""))
ok = sorted(d) == ["api_version", "port", "url"] and isinstance(d["api_version"], int) and d["port"] == port and m
print(m.group(1) if ok else "")
PY
)
j1=000
[ -n "$JS" ] && j1=$(code -X POST -H "Origin: http://127.0.0.1:$JPORT" -H 'Content-Type: application/json' --data "{\"secret\":\"$JS\"}" "http://127.0.0.1:$JPORT/api/session")
# The parent goes away: close its stdin. It must exit within about 2 s and
# leave nothing listening on its port.
exec 7>&-
jgone=no
for _ in $(seq 1 10); do kill -0 "$DJ" 2>/dev/null || { jgone=yes; break; }; sleep 0.25; done
jport=closed
curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$JPORT/" && jport=open
kill "$DJ" 2>/dev/null; wait "$DJ" 2>/dev/null
jl=$(wc -l <"$WORK/dj.out" | tr -d ' ')
leak=no
[ -n "$JS" ] && grep -q "$JS" "$WORK/dj.err" && leak=yes
echo "## stdout lines after stop: $jl, line: $(head -c 60 "$WORK/dj.out")..., session -> $j1, secret on stderr: $leak, exited 2.5 s after stdin closed: $jgone, port after: $jport"
if [ -n "$JS" ] && [ "$jl" = 1 ] && [ "$j1" = 200 ] && [ "$leak" = no ] && [ "$jgone" = yes ] && [ "$jport" = closed ]; then
  ok "J: --json printed one line (api_version, port, url) and nothing else on stdout; its secret opened a session; stderr never carried it; it exited when its stdin closed and freed its port"
else
  bad "J dashboard --json (secret '${JS:0:6}', lines $jl, session $j1, leak $leak, gone $jgone, port $jport)"; cat "$WORK/dj.out" "$WORK/dj.err"
fi

# ---------------------------------------------------------------------- X --
say "X: the dashboard closes when the background service stops"
t "$DA" down -y >"$WORK/down.log" 2>&1
gone=no
for _ in $(seq 1 40); do kill -0 "$DASH" 2>/dev/null || { gone=yes; break; }; sleep 0.25; done
echo "## dashboard exited after down: $gone"; tail -n 2 "$WORK/dash.log"
if [ "$gone" = yes ] && grep -q "background service stopped" "$WORK/dash.log"; then
  ok "X: the dashboard closed within 10 s of tunlion down, and said why"
else
  bad "X close on daemon stop"; kill "$DASH" 2>/dev/null
fi

echo
echo "== dashboard gates: $PASS passed, $FAIL failed =="
[ "$FAIL" = "0" ]
