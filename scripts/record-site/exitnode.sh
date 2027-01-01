#!/usr/bin/env bash
# exitnode.sh SHA OUTDIR: a real exit node, on build-1, in network namespaces.
#
# The owner-approved root helper (scripts/owner-rehearsal/exit-router.sh,
# installed as /usr/local/sbin/owner-rehearsal-root and reached through
# REHEARSAL_ROOT_HELPER) builds one lab network and runs commands in it as
# this user with CAP_NET_ADMIN only:
#
#   host 10.231.N.1 --veth-- [router netns: exit-box, 10.231.N.2 | 198.51.100.1]
#                                 --veth-- [target netns: laptop, 198.51.100.99]
#
# laptop (the owner's first device, kernel TUN) sits on its own small network
# whose only way out is the router; exit-box is one of the owner's devices
# (joined with an --own-devices key) with route-snat on. The signaling backend
# of this commit runs inside the router namespace (reachable only from the
# lab). A "what address do you come from" server listens on the host side of
# the lab (10.231.N.1): laptop's own network does not reach it (the router
# namespace drops plain forwarding from laptop's network, as a network that
# blocks a site would), and through the exit node it does, and it sees
# exit-box's address. The recording: curl it,
# turn the exit node on, curl again, turn it off. Nothing leaves the lab: the
# host does not forward it to the internet, and the host's own tunlion and
# its tunlion0 are never touched (exit-box's tunlion0 is in its namespace).
#
# Publishes OUTDIR/publish/exitnode-*.svg/.txt and manifest-exitnode.json.
set -uo pipefail
SHA=$1 OUTDIR=$2
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
: "${RS_WORK:=/work/builder/agents/site-record}"
: "${TUNLION_TEST_VENV:=/work/builder/agents/b1-worker/venv/bin/python}"
: "${REHEARSAL_ROOT_HELPER:=ssh -i /work/builder/agents/owner-rehearsal/.root-helper/id_ed25519 -o IdentitiesOnly=yes -o BatchMode=yes root@127.0.0.1}"
read -r -a H <<< "$REHEARSAL_ROOT_HELPER"
C=$RS_WORK/cache/$SHA
BIN=$C/cli/tunlion
W=$OUTDIR/raw/exitnode
rm -rf "$W"; mkdir -p "$W/laptop/home" "$W/laptop/cfg" "$W/exit-box/home" "$W/exit-box/cfg" "$W/exit-box/drop" \
  "$W/laptop/drop" "$W/work"
log() { echo "exitnode: $*" >&2; }
[ -x "$BIN" ] || { log "no CLI at $BIN (run fetch.sh first)"; exit 3; }

ID=$(printf '%02x%02x' $((0x20 + RANDOM % 0x40)) $((RANDOM % 256)))
UP=$("${H[@]}" up "$ID") || { log "the root helper made no lab network"; exit 3; }
HOST_IP=$(sed -n 's/.* host \([0-9.]*\) .*/\1/p' <<< "$UP")
ROUTER_IP=$(sed -n 's/^router [^ ]* \([0-9.]*\) .*/\1/p' <<< "$UP")
log "lab $ID: host $HOST_IP router $ROUTER_IP"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  "${H[@]}" down "$ID" >/dev/null 2>&1
  rm -rf "$W/laptop/home" "$W/exit-box/home" "$W/laptop/cfg" "$W/exit-box/cfg" "$W/backend-src"
}
trap cleanup EXIT
# in_ns router|target -- ARGV. The helper is a forced ssh command that splits
# its words on spaces, so no word may hold one: anything longer goes into a
# small script file that is run instead.
in_ns() { "${H[@]}" run "$ID" "$@"; }

# ---- the backend, inside the router namespace (the lab's own server)
PORT=18$((RANDOM % 900 + 100))
cp -a "$C/src/backend" "$W/backend-src"; rm -rf "$W/backend-src/__pycache__"
sed -i 's/host="0.0.0.0"/host="198.51.100.1"/' "$W/backend-src/app.py"
grep -q 'host="198.51.100.1"' "$W/backend-src/app.py" || { log "could not bind the backend to the lab"; exit 1; }
cat > "$W/run-backend.sh" <<EOF
cd $W/backend-src && exec env PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 FIL_CLAIM_LIMIT=1000000 \\
  FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25 $TUNLION_TEST_VENV app.py
EOF
in_ns router -- sh "$W/run-backend.sh" > "$W/backend.log" 2>&1 < /dev/null &
PIDS+=($!)
SERVER=http://198.51.100.1:$PORT
for _ in $(seq 60); do in_ns target -- curl -fsS -m 2 "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
in_ns target -- curl -fsS -m 2 "$SERVER/api/health" >/dev/null || { log "the lab backend did not start"; tail "$W/backend.log"; exit 1; }

denv() { echo "HOME=$W/$1/home TUNLION_CONFIG_DIR=$W/$1/cfg TUNLION_SERVER=$SERVER TUNLION_AUTO_PROXY=0 TUNLION_NONINTERACTIVE=1 NO_COLOR=1"; }
ns_of() { [ "$1" = laptop ] && echo target || echo router; }
dev() { local n=$1; shift; in_ns "$(ns_of "$n")" -- env $(denv "$n") "$BIN" "$@"; }

# ---- laptop: the owner's first device
dev laptop setup --posture files --primary-device --name laptop --phrase-out "$W/laptop/home/phrase.txt" --yes \
  > "$W/setup.log" 2>&1 || { log "setup failed"; tail -5 "$W/setup.log"; exit 1; }
dev laptop up --detach --dir "$W/laptop/drop" > "$W/laptop-up.log" 2>&1
TOKEN=$(dev laptop join-key create --own-devices --name exit-box --expires 1h --phrase-file - --json \
  < "$W/laptop/home/phrase.txt" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read().strip().splitlines()[-1])["token"])')
[ -n "$TOKEN" ] || { log "no join key for exit-box"; exit 1; }
# ---- exit-box: one of the owner's devices, the router
dev exit-box set route-snat true >/dev/null
in_ns router -- env $(denv exit-box) TUNLION_JOIN_KEY="$TOKEN" "$BIN" up --detach --name-as exit-box \
  --dir "$W/exit-box/drop" > "$W/exit-box-up.log" 2>&1
unset TOKEN
online() { dev laptop devices --json 2>/dev/null | python3 -c "
import json,sys
d=json.load(sys.stdin); d=d.get('data',d)
sys.exit(0 if any('$1' in (r.get('name'),r.get('commandName')) and (r.get('online') or r.get('status')=='online') for r in (d.get('devices',[]) if isinstance(d,dict) else [])) else 1)"; }
for _ in $(seq 60); do online exit-box && break; sleep 2; done
online exit-box || { log "exit-box never came online"; exit 1; }
r=0; dev laptop grant laptop route:0.0.0.0/0 --on exit-box --json > "$W/grant.log" 2>&1 || r=$?
[ $r = 17 ] && dev laptop pending confirm --phrase-file - --yes < "$W/laptop/home/phrase.txt" >> "$W/grant.log" 2>&1
[ $r = 0 ] || [ $r = 17 ] || { log "the exit grant failed ($r)"; cat "$W/grant.log"; exit 1; }
rm -f "$W/laptop/home/phrase.txt"
allowed() { dev laptop status --json 2>/dev/null | python3 -c "
import json,sys; d=json.load(sys.stdin); d=d.get('data',d)
sys.exit(0 if ((d.get('l3') or {}).get('exits') or {}).get('allowed') else 1)"; }
for _ in $(seq 60); do allowed && break; dev laptop reach exit-box >/dev/null 2>&1; sleep 2; done
allowed || { log "laptop never saw exit-box as an exit node it may use"; dev laptop status --json > "$W/laptop-status.json" 2>&1; exit 1; }

# ---- the far side: a site at 203.0.113.80 (RFC 5737), on exit-box's side of
# the lab. An exit route carries everything but private ranges (they stay on
# the local network), so the site has a public-range address. laptop's own
# network does not reach it (the router drops it from laptop's network, as a
# network that blocks a site would); through the exit node the request
# arrives on exit-box's tunlion0 and is answered. It answers with the address
# the request came from.
FAR=203.0.113.80
WPORT=$((28000 + RANDOM % 1000))
in_ns router -- ip addr add "$FAR/32" dev lo || { log "could not give the lab its far side"; exit 1; }
in_ns router -- iptables -I INPUT 1 -i "orh${ID}x" -d "$FAR" -j DROP \
  || { log "could not close the plain path in the lab"; exit 1; }
cat > "$W/whoami.py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"hello from {sys.argv[1]}: you came from {self.client_address[0]}\n".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PY
in_ns router -- python3 "$W/whoami.py" "$FAR" "$WPORT" > "$W/whoami.log" 2>&1 < /dev/null &
PIDS+=($!)
sleep 1

if [ -n "${RS_EXIT_DEBUG:-}" ]; then
  in_ns target -- curl -sS -m 3 "http://$FAR:$WPORT/"
  dev laptop set exit-node exit-box; sleep 4
  in_ns target -- curl -sS -m 3 "http://$FAR:$WPORT/"
  dev laptop set exit-node none
fi

# A granted exit node is used by default (exit-node: granted); the recording
# starts from off, so the first curl shows laptop's own network.
dev laptop set exit-node none >/dev/null 2>&1

# ---- the recording, from laptop's own terminal in its namespace
sed "s/FAR/$FAR:$WPORT/g" "$HERE/exitnode/exit.json" > "$W/work/exit.json"
mkdir -p "$W/work/bin"; ln -sf "$BIN" "$W/work/bin/tunlion"
cat > "$W/run-record.sh" <<EOF
cd $W/work && exec env $(denv laptop) PATH=$W/work/bin:/usr/bin:/bin python3 $HERE/lib/record.py $W/work/exit.json $W/work/exit.cast
EOF
in_ns target -- sh "$W/run-record.sh" < /dev/null || log "the exit recording is incomplete"
dev laptop set exit-node none >/dev/null 2>&1

sed "s#CASTS#$W/work#" "$HERE/exitnode/render.json" > "$W/render.json"
"$RS_WORK/venv/bin/python" "$HERE/lib/render_casts.py" exitnode "$SHA" "$OUTDIR" "$W/render.json"
