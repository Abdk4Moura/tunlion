#!/usr/bin/env bash
# Named services between two real daemons, through the REAL systemd-resolved:
# the owner's daemon on this host (as root, so it registers its names with
# resolved) and a second device in a network namespace, paired over a local
# signaling server. The second device (one of the owner's own) shares a web
# server as `jellyfin` with the owner's devices and another as `secret` with
# itself only. Passes only
# when, on the owner's host:
#   - the bare service name resolves through the system resolver to the peer;
#   - http://jellyfin/ with no port reaches the shared port (the peer's front
#     door on overlay port 80), byte-exact;
#   - http://secret/ is refused in one sentence (HTTP 403), never a hang;
#   - a rename moves the name, and `--off` stops it resolving;
#   - `tunlion status` lists the service by name.
#
#   $1 = tunlion binary   $2 = backend dir   $3 = evidence dir
#
# Needs root (sudo) and systemd-resolved. Disposable runner only.
set -uo pipefail
BIN="$(readlink -f "$1")"; BACKEND="$(readlink -f "$2")"; EV="$3"
mkdir -p "$EV"; EV="$(readlink -f "$EV")"
WORK="$(mktemp -d)"; OWN_CFG="$WORK/owner"; PEER_CFG="$WORK/peer"; mkdir -p "$OWN_CFG" "$PEER_CFG"
URL="http://10.78.0.1:8078"; NS=tlsvc
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$EV/run.log"; }
dump() {
  { echo "--- resolvectl"; resolvectl status tunlion0
    echo "--- owner daemon"; tail -80 "$EV/owner-daemon.log"
    echo "--- peer daemon"; tail -80 "$EV/peer-daemon.log"
    echo "--- backend"; tail -30 "$WORK/backend.log"
    echo "--- owner status --json (names, services)"; O status --json
    echo "--- resolvectl query jellyfin"; resolvectl query jellyfin; } >"$EV/failure.txt" 2>&1
  tail -120 "$EV/failure.txt"
}
die() { log "FAIL: $*"; dump; exit 1; }
O() { sudo env TUNLION_CONFIG_DIR="$OWN_CFG" HOME="$WORK" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" "$@"; }
P() { sudo ip netns exec $NS env TUNLION_CONFIG_DIR="$PEER_CFG" HOME="$WORK" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" "$@"; }

systemctl is-active systemd-resolved >/dev/null || die "systemd-resolved is not running"
log "systemd $(systemctl --version | head -1)"

sudo ip netns add $NS
sudo ip link add tsv0 type veth peer name tsv1
sudo ip link set tsv1 netns $NS
sudo ip addr add 10.78.0.1/24 dev tsv0; sudo ip link set tsv0 up
sudo ip netns exec $NS ip addr add 10.78.0.2/24 dev tsv1
sudo ip netns exec $NS ip link set tsv1 up; sudo ip netns exec $NS ip link set lo up

( cd "$BACKEND" && PORT=8078 FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 FIL_CLAIM_LIMIT=1000000 \
    python3 app.py >"$WORK/backend.log" 2>&1 & echo $! >"$WORK/backend.pid" )
for _ in $(seq 1 60); do curl -fsS "$URL/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$URL/api/health" >/dev/null || die "signaling server did not start"

ready() { "$@" addr --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); l=d.get("l3") or (d.get("data") or {}).get("l3") or {}; sys.exit(0 if l.get("state")=="ready" and l.get("mode")=="kernel" else 1)'; }

O set server "$URL" >>"$EV/run.log" 2>&1 || die "set server"
O setup --posture files --primary-device --name owner --phrase-out "$WORK/phrase.txt" --yes >>"$EV/run.log" 2>&1 || die "setup"
O set l3-mode kernel >>"$EV/run.log" 2>&1 || die "set l3-mode"
( O up --dir "$WORK/owner-drop" >"$EV/owner-daemon.log" 2>&1 </dev/null & )
for _ in $(seq 1 60); do ready O && break; sleep 2; done
ready O || die "owner kernel L3 never became ready"

P set server "$URL" >>"$EV/run.log" 2>&1 || die "peer set server"
P set name peer >>"$EV/run.log" 2>&1 || die "peer set name"
# The second device becomes one of the owner's own, as a person does it: the
# owner offers a code, the device joins with it, the owner says yes
# (cli/tests/lib/ceremony.sh). Its side runs in the namespace; both as root.
REAL_BIN="$BIN"
cat >"$WORK/tl" <<WRAP
#!/usr/bin/env bash
if [ "\$TUNLION_CONFIG_DIR" = "$PEER_CFG" ]; then
  exec sudo ip netns exec $NS env TUNLION_CONFIG_DIR="$PEER_CFG" HOME="$WORK" NO_COLOR=1 TUNLION_COLOR=never "$REAL_BIN" "\$@"
fi
exec sudo env TUNLION_CONFIG_DIR="$OWN_CFG" HOME="$WORK" NO_COLOR=1 TUNLION_COLOR=never "$REAL_BIN" "\$@"
WRAP
chmod +x "$WORK/tl"
SERVER="$URL"
HERE="$(cd "$(dirname "$0")/.." && pwd)/cli/tests"
# shellcheck source=cli/tests/lib/ceremony.sh
BIN="$WORK/tl" source "$HERE/lib/ceremony.sh"
BIN="$WORK/tl" own_device_by_code "$OWN_CFG" "$PEER_CFG" peer || { tail -20 "$WORK/peer.owner.log" "$WORK/peer.join.log"; die "the peer did not become one of the owner's devices"; }
BIN="$REAL_BIN"
P set l3-mode kernel >>"$EV/run.log" 2>&1 || die "peer l3-mode"
( P up --dir "$WORK/peer-drop" >"$EV/peer-daemon.log" 2>&1 </dev/null & )
for _ in $(seq 1 60); do ready P && break; sleep 2; done
ready P || die "peer kernel L3 never became ready"
PEER_V6=$(P addr --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["overlayV6"])')
log "peer overlay $PEER_V6"
for _ in $(seq 1 60); do grep -q peer <<<"$(O devices 2>/dev/null)" && break; sleep 2; done
grep -q peer <<<"$(O devices 2>&1 | tee -a "$EV/run.log")" || die "the owner does not list the peer"
for _ in $(seq 1 45); do grep -q 'fdf1:1af7:c30d::53' <<<"$(resolvectl dns tunlion0 2>/dev/null)" && break; sleep 2; done
resolvectl status tunlion0 2>&1 | tee -a "$EV/run.log"
# Bare names reach the system resolver only when the host's lookups go through
# systemd-resolved with its search list (doctor's names row). The job makes
# that so; tunlion's own verdict is the check, so a host outside it fails here
# in one line rather than as a name that never resolves.
wide=$(O status --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); n=d.get("names") or (d.get("data") or {}).get("names") or {}; print(n.get("system_wide"))')
[ "$wide" = True ] || { O doctor 2>&1 | grep -i names | tee -a "$EV/run.log"; die "tunlion says device names are not system-wide on this host (system_wide=$wide), so a bare name cannot resolve through it"; }
log "tunlion says names are system-wide here"

# The peer's two web servers, on its own localhost.
mkdir -p "$WORK/www" && echo "hello from jellyfin" >"$WORK/www/index.html"
sudo ip netns exec $NS bash -c "cd '$WORK/www' && nohup python3 -m http.server 18096 --bind 127.0.0.1 >'$WORK/web.log' 2>&1 &"
sudo ip netns exec $NS bash -c "cd '$WORK/www' && nohup python3 -m http.server 18097 --bind 127.0.0.1 >'$WORK/web2.log' 2>&1 &"
key_of() { sudo python3 -c "import sys;print(open(sys.argv[1],'rb').read()[-32:].hex())" "$1/overlay.ed25519"; }
OWNER_KEY=$(key_of "$OWN_CFG"); PEER_KEY=$(key_of "$PEER_CFG")
P expose 18096 jellyfin --peer mine 2>&1 | tee -a "$EV/run.log"
# Shared with the peer itself only: the owner holds no grant on it.
P expose 18097 secret --peer "$PEER_KEY" 2>&1 | tee -a "$EV/run.log"
P expose --list 2>&1 | tee -a "$EV/run.log"

resolve() { getent ahostsv6 "$1" | awk '{print $1}' | sort -u | tr '\n' ' '; }
got=""
# Until the peer's own address is in the answer: the host's resolver may
# still hold a negative answer from before the name existed, for one family.
for _ in $(seq 1 60); do got=$(resolve jellyfin); case "$got" in *"$PEER_V6"*) break;; esac; sleep 2; done
log "getent jellyfin -> $got"
case "$got" in *"$PEER_V6"*) ;; *) die "the service name jellyfin resolved to '$got', not the peer $PEER_V6";; esac
log "PASS: the bare service name resolves through systemd-resolved"
t0=$(date +%s)
body=$(curl -fsS --max-time 20 http://jellyfin/ 2>&1) || die "http://jellyfin/ with no port failed: $body"
[ "$body" = "hello from jellyfin" ] || die "http://jellyfin/ answered '$body'"
log "PASS: http://jellyfin/ reaches the peer's shared port with no port given ($(( $(date +%s) - t0 )) s)"
for _ in $(seq 1 30); do [ -n "$(resolve secret)" ] && break; sleep 2; done
t0=$(date +%s)
refused=$(curl -sS --max-time 20 -w ' [%{http_code}]' http://secret/ 2>&1)
log "http://secret/ -> $refused ($(( $(date +%s) - t0 )) s)"
case "$refused" in *"Secret refused: no grant allows it."*"[403]"*) ;; *) die "http://secret/ was not refused in one sentence: $refused";; esac
log "PASS: a service not shared with this device is refused in one sentence"
O status >"$EV/status.txt" 2>&1
grep -q "http://jellyfin" "$EV/status.txt" || die "status does not list http://jellyfin"
log "PASS: status lists the service by name"

# A rename moves the name; who may use it follows.
P expose 18096 media 2>&1 | tee -a "$EV/run.log"
got=""
for _ in $(seq 1 60); do got=$(resolve media); case "$got" in *"$PEER_V6"*) break;; esac; sleep 2; done
case "$got" in *"$PEER_V6"*) ;; *) die "after the rename, media resolved to '$got'";; esac
body=$(curl -fsS --max-time 20 http://media/ 2>&1) || die "http://media/ after the rename failed: $body"
[ "$body" = "hello from jellyfin" ] || die "http://media/ answered '$body'"
log "PASS: the rename moved the name and the grant followed it"
# Stop: the name resolves nowhere.
P expose 18096 --off --yes 2>&1 | tee -a "$EV/run.log"
gone=""
for _ in $(seq 1 60); do [ -z "$(resolve media)" ] && gone=1 && break; sleep 2; done
[ -n "$gone" ] || die "after --off, media still resolves"
log "PASS: a stopped service resolves nowhere"

sudo ip netns exec $NS pkill -f "$BIN" 2>/dev/null
sudo pkill -f "$BIN up" 2>/dev/null
kill "$(cat "$WORK/backend.pid")" 2>/dev/null
exit 0
