#!/usr/bin/env bash
# Prove device names resolve through the REAL systemd-resolved: an owner daemon
# installed as the system service (`up --install --system`, kernel L3, runs as
# the invoking user with only CAP_NET_ADMIN) and a second device in a network
# namespace, paired over a local signaling server. Passes only when `ping
# <device>` works by name on the owner's host.
#
#   $1 = tunlion binary   $2 = backend dir   $3 = evidence dir
#
# Needs root (sudo), systemd-resolved running, polkit. Disposable runner only:
# it installs a system unit, a polkit rule and a sudoers drop-in.
set -uo pipefail
BIN="$(readlink -f "$1")"; BACKEND="$(readlink -f "$2")"; EV="$3"
mkdir -p "$EV"; EV="$(readlink -f "$EV")"
WORK="$(mktemp -d)"; PEER_CFG="$WORK/peer"; mkdir -p "$PEER_CFG"
URL="http://10.77.0.1:8077"; NS=tlpeer
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$EV/run.log"; }
dump() {
  { echo "--- journal"; sudo journalctl -u tunlion --no-pager -n 120
    echo "--- resolvectl"; resolvectl status tunlion0
    echo "--- polkit"; sudo ls -l /etc/polkit-1/rules.d/; sudo cat /etc/polkit-1/rules.d/50-tunlion-resolved.rules
    echo "--- backend"; tail -30 "$WORK/backend.log"
    echo "--- peer daemon"; tail -60 "$EV/peer-daemon.log"; } >"$EV/failure.txt" 2>&1
  tail -80 "$EV/failure.txt"
}
die() { log "FAIL: $*"; dump; exit 1; }
O() { env TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" "$@"; }
P() { sudo ip netns exec $NS env TUNLION_CONFIG_DIR="$PEER_CFG" HOME="$WORK" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" "$@"; }

systemctl is-active systemd-resolved >/dev/null || die "systemd-resolved is not running"
command -v pkaction >/dev/null || sudo apt-get install -y polkitd pkexec >/dev/null 2>&1 || true
log "systemd $(systemctl --version | head -1); $(resolvectl --version 2>&1 | head -1 || true)"

# Topology: this host (with resolved) and the peer namespace, joined by a veth.
sudo ip netns add $NS
sudo ip link add tlv0 type veth peer name tlv1
sudo ip link set tlv1 netns $NS
sudo ip addr add 10.77.0.1/24 dev tlv0; sudo ip link set tlv0 up
sudo ip netns exec $NS ip addr add 10.77.0.2/24 dev tlv1
sudo ip netns exec $NS ip link set tlv1 up; sudo ip netns exec $NS ip link set lo up

( cd "$BACKEND" && PORT=8077 FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 FIL_CLAIM_LIMIT=1000000 \
    python3 app.py >"$WORK/backend.log" 2>&1 & echo $! >"$WORK/backend.pid" )
for _ in $(seq 1 60); do curl -fsS "$URL/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$URL/api/health" >/dev/null || die "signaling server did not start"

# The owner: set up, then installed as the system service, TWICE. The second
# install must replace the running unit's process (a restart), and both
# leave the polkit rule in place.
O set server "$URL" >>"$EV/run.log" 2>&1 || die "set server"
O setup --posture files --primary-device --name owner --phrase-out "$WORK/phrase.txt" --yes >>"$EV/run.log" 2>&1 || die "setup"
O set l3-mode kernel >>"$EV/run.log" 2>&1 || die "set l3-mode"
O up --install --system >>"$EV/run.log" 2>&1 || die "first install"
pid1=$(systemctl show -p MainPID --value tunlion)
[ "$pid1" != 0 ] || die "the unit is not running after install"
sudo test -f /etc/polkit-1/rules.d/50-tunlion-resolved.rules || die "install did not write the polkit rule"
O up --install --system >>"$EV/run.log" 2>&1 || die "second install"
pid2=$(systemctl show -p MainPID --value tunlion)
[ "$pid2" != 0 ] && [ "$pid2" != "$pid1" ] || die "a running unit was not restarted by install ($pid1 -> $pid2)"
log "install restarted the running unit: $pid1 -> $pid2"

ready() { "$@" addr --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); l=d.get("l3") or (d.get("data") or {}).get("l3") or {}; sys.exit(0 if l.get("state")=="ready" and l.get("mode")=="kernel" else 1)'; }
for _ in $(seq 1 60); do ready O && break; sleep 2; done
ready O || die "owner kernel L3 never became ready"

# The second device, in the namespace, joined by a one-claim invitation.
O add --for peer --expires 1h --out "$WORK/peer.key" --yes >>"$EV/run.log" 2>&1 || die "invitation"
P set server "$URL" >>"$EV/run.log" 2>&1 || die "peer set server"
P join --invite-file "$WORK/peer.key" --name peer --yes >>"$EV/run.log" 2>&1 || die "peer join"
P set l3-mode kernel >>"$EV/run.log" 2>&1 || die "peer l3-mode"
( P up --dir "$WORK/peer-drop" >"$EV/peer-daemon.log" 2>&1 </dev/null & )
for _ in $(seq 1 60); do ready P && break; sleep 2; done
ready P || die "peer kernel L3 never became ready"
PEER_V6=$(P addr --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["overlayV6"])')
log "peer overlay $PEER_V6"
for _ in $(seq 1 60); do grep -q peer <<<"$(O devices 2>/dev/null)" && break; sleep 2; done
grep -q peer <<<"$(O devices 2>&1 | tee -a "$EV/run.log")" || die "the owner does not list the peer"

# What the service registered, then the lookup itself.
for _ in $(seq 1 45); do grep -q 'fdf1:1af7:c30d::53' <<<"$(resolvectl dns tunlion0 2>/dev/null)" && break; sleep 2; done
resolvectl status tunlion0 2>&1 | tee -a "$EV/run.log"
grep -q 'fdf1:1af7:c30d::53' <<<"$(resolvectl dns tunlion0 2>/dev/null)" || die "the service did not register the name responder with systemd-resolved"
got=""
for _ in $(seq 1 30); do got=$(getent ahostsv6 peer | awk '{print $1}' | sort -u | tr '\n' ' '); [ -n "$got" ] && break; sleep 2; done
log "getent peer -> $got"
case "$got" in *"$PEER_V6"*) ;; *) die "peer resolved to '$got', not $PEER_V6";; esac
ping -6 -c 3 -W 5 peer 2>&1 | tee "$EV/ping.txt" || die "ping peer by name failed"
log "PASS: ping by name works through systemd-resolved"

# Named services, between the two daemons: the peer shares a web server as
# `jellyfin` with the owner's devices and one as `secret` with nobody else.
# The owner resolves the bare service name through systemd-resolved, reaches
# http://jellyfin/ with no port (the peer's front door on overlay port 80),
# and is refused http://secret/ in one sentence, never a hang.
mkdir -p "$WORK/www" && echo "hello from jellyfin" >"$WORK/www/index.html"
sudo ip netns exec $NS bash -c "cd '$WORK/www' && nohup python3 -m http.server 18096 --bind 127.0.0.1 >'$WORK/web.log' 2>&1 &"
sudo ip netns exec $NS bash -c "cd '$WORK/www' && nohup python3 -m http.server 18097 --bind 127.0.0.1 >'$WORK/web2.log' 2>&1 &"
P expose 18096 jellyfin --peer mine >>"$EV/run.log" 2>&1 || die "peer expose jellyfin"
# Shared with the peer itself only: the owner holds no grant on it.
P expose 18097 secret --peer peer >>"$EV/run.log" 2>&1 || die "peer expose secret"
got=""
for _ in $(seq 1 45); do got=$(getent ahostsv6 jellyfin | awk '{print $1}' | sort -u | tr '\n' ' '); [ -n "$got" ] && break; sleep 2; done
log "getent jellyfin -> $got"
case "$got" in *"$PEER_V6"*) ;; *) die "the service name jellyfin resolved to '$got', not the peer $PEER_V6";; esac
body=$(curl -fsS --max-time 20 http://jellyfin/ 2>&1) || die "http://jellyfin/ with no port failed: $body"
[ "$body" = "hello from jellyfin" ] || die "http://jellyfin/ answered '$body'"
log "PASS: http://jellyfin/ reaches the peer's shared port with no port given"
for _ in $(seq 1 30); do getent ahostsv6 secret >/dev/null && break; sleep 2; done
refused=$(curl -sS --max-time 20 -w ' [%{http_code}]' http://secret/ 2>&1)
log "http://secret/ -> $refused"
case "$refused" in *"Secret refused: no grant allows it."*"[403]"*) ;; *) die "http://secret/ was not refused in one sentence: $refused";; esac
log "PASS: a service not shared with this device is refused in one sentence"
O status 2>&1 | tee "$EV/status.txt" | grep -q "http://jellyfin" || die "status does not list http://jellyfin"
log "PASS: status lists the service by name"
sudo ip netns exec $NS pkill -f "$BIN" 2>/dev/null
sudo systemctl stop tunlion 2>/dev/null
kill "$(cat "$WORK/backend.pid")" 2>/dev/null
exit 0
