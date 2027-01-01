#!/usr/bin/env bash
# The Linux end of .github/workflows/macos-utun-helper.yml: a throwaway owner
# with a kernel L3 daemon, and a probe server the Mac reaches over the overlay.
# A second daemon in its own network namespace is a device that is NOT one of
# the owner's: it joins the owner's mesh with a group join key (a temporary
# member, so it has no overlay route to the owner's devices), and the Mac's
# inbound checks use it as the peer that must not get in. The owner's own
# devices reach services on the tunlion interface without `expose`, by design.
#
#   $1 = start|wait   $2 = tunlion binary   $3 = work dir (evidence: $3/evidence)
#
# The probe server (exposed on overlay port 8766, so the owner's explicit-only
# gate lets the Mac in) answers:
#   GET /token.txt            a random body the Mac must fetch byte for byte
#   GET /probe/<addr>/<port>  runs `curl` from THIS box to http://<addr>:<port>/
#                             and returns {"rc": <curl exit>, "out": ...}, so
#                             the Mac can test its own inbound gate from a peer
#   GET /outsider/<addr>/<port>  the same curl from the non-owner's namespace,
#                             with its L3 state and its unrouted-packet counter
#                             before and after: {"rc", "out", "state", "mode",
#                             "joined", "no_route_before", "no_route_after"}
#   GET /claimed              the Mac joined (the invitation artifact can go)
#   GET /done                 the Mac finished
#   GET /chaos/grant/<key>    sign the owner device a shell grant on the Mac
#   GET /exit/grant/<key>     sign the Mac an exit route through this device
#                             (route:0.0.0.0/0, recovery phrase: rank 3); this
#                             device forwards and NATs the overlay to the
#                             internet, so it is a real exit node
#   POST /chaos/exec          start a remote exec on the Mac whose setsid child
#                             holds the inherited utun fd on an unfixed build
#
# `start` brings the owner, daemon and server up and writes a one-claim
# invitation to $3/invite (published as a run artifact). `wait` deletes that
# artifact once claimed and exits 0 only when the Mac fetched /done.
set -uo pipefail
MODE="$1"; BIN="$2"; WORK="$3"
EV="$WORK/evidence"; CFG="$WORK/config"; INV="$WORK/invite"
mkdir -p "$EV" "$CFG" "$INV"
# Root with a private config dir: the kernel TUN needs CAP_NET_ADMIN.
# Disposable runner, no --shell.
T() { sudo env TUNLION_CONFIG_DIR="$CFG" TUNLION_COLOR=never "$BIN" "$@"; }
PEER_NAME="${PEER_NAME:-ci-linux-owner}"; MAC_NAME="${MAC_NAME:-mac-utun}"
# The non-owner: a group-key member in its own namespace (its own kernel TUN
# and routes), with its own config dir.
NS=tlout; OUT_NAME="${OUT_NAME:-ci-outsider}"; CFG2="$WORK/config-outsider"
T2() { sudo ip netns exec "$NS" env TUNLION_CONFIG_DIR="$CFG2" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 "$BIN" "$@"; }
REPO="${GITHUB_REPOSITORY:?}"; RUN="${GITHUB_RUN_ID:?}"
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$EV/peer.log"; }
die() { log "FAIL: $*"; tail -60 "$EV/daemon.log" 2>/dev/null; exit 1; }

T --version | tee -a "$EV/peer.log"
if [ "$MODE" = start ]; then
T setup --posture files --primary-device --name "$PEER_NAME" --phrase-out "$WORK/rec.txt" --yes >>"$EV/peer.log" 2>&1 || die "init"
T set l3-mode kernel >>"$EV/peer.log" 2>&1 || die "set l3-mode kernel"
OWNER_KEY=$(sudo python3 -c 'import sys; print(open(sys.argv[1],"rb").read()[-32:].hex())' "$CFG/overlay.ed25519") \
  || die "owner overlay key"
nohup sudo env TUNLION_CONFIG_DIR="$CFG" TUNLION_COLOR=never "$BIN" up --dir "$WORK/drop" \
  >"$EV/daemon.log" 2>&1 </dev/null &
ready=""
for _ in $(seq 1 90); do
  j=$(T addr --json 2>/dev/null) || true
  if printf '%s' "$j" | python3 -c 'import json,sys; d=json.load(sys.stdin); l=d.get("l3") or {}; sys.exit(0 if l.get("state")=="ready" and l.get("mode")=="kernel" else 1)' 2>/dev/null; then
    ready=1; break
  fi
  sleep 2
done
printf '%s\n' "$j" > "$EV/addr-json.txt"
[ -n "$ready" ] || die "kernel L3 never became ready: $j"
V4=$(printf '%s' "$j" | python3 -c 'import json,sys; print(json.load(sys.stdin)["overlayV4"])')
V6=$(printf '%s' "$j" | python3 -c 'import json,sys; print(json.load(sys.stdin)["overlayV6"])')
log "overlay v4=$V4 v6=$V6"

TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf 'tunlion-macos-utun %s\n' "$TOKEN" > "$WORK/token.txt"
# One-run secret for the Mac's chaos probe requests, carried only in the
# private invitation artifact and never printed or placed in a URL.
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$INV/chaos.secret"
chmod 600 "$INV/chaos.secret"
cat > "$WORK/probe.py" <<'PY'
import hashlib, hmac, http.server, ipaddress, json, os, shlex, subprocess, sys
TOKEN = open(sys.argv[1], "rb").read()
BIN, CFG2, NS, OUTDIR = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
CFG, PHRASE, OWNER_KEY, MAC_NAME = sys.argv[6], sys.argv[7], sys.argv[8], sys.argv[9]
SECRET = open(sys.argv[10], "rb").read().strip().decode()
CHAOS_FIFO = "/private/tmp/tl-chaos-" + hashlib.sha256(SECRET.encode()).hexdigest()[:32] + "/fifo"
def owner_argv(*args):
    return ["sudo", "-n", "env", f"TUNLION_CONFIG_DIR={CFG}", "TUNLION_COLOR=never",
            "TUNLION_NONINTERACTIVE=1", BIN, *args]
def outsider_status():
    p = subprocess.run(["sudo", "ip", "netns", "exec", NS, "env", f"TUNLION_CONFIG_DIR={CFG2}", "TUNLION_COLOR=never",
                        BIN, "status", "--json"], capture_output=True, text=True)
    try:
        d = json.loads(p.stdout)
    except ValueError:
        return {}, p.stdout[-300:] + p.stderr[-300:]
    return d, ""
def curl(argv, host, port):
    return subprocess.run(argv + ["curl", "-sS", "--max-time", "6", "-g", f"http://{host}:{port}/"],
                          capture_output=True, text=True)
class H(http.server.BaseHTTPRequestHandler):
    def reply(self, body, ctype="text/plain"):
        self.send_response(200); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        parts = self.path.strip("/").split("/")
        if parts == ["token.txt"]:
            return self.reply(TOKEN)
        if parts in (["done"], ["claimed"]):
            return self.reply(b"done\n")
        if len(parts) == 3 and parts[0] == "chaos" and parts[1] == "grant":
            if not hmac.compare_digest(self.headers.get("X-Chaos-Secret", ""), SECRET):
                self.send_response(403); self.end_headers(); return
            key = parts[2]
            if len(key) != 64 or any(c not in "0123456789abcdef" for c in key):
                return self.reply(b"bad key\n")
            try:
                phrase = subprocess.check_output(["sudo", "-n", "cat", PHRASE])
                queued = subprocess.run(owner_argv("grant", OWNER_KEY, "shell", "--on", key, "--json"),
                                        capture_output=True)
                if queued.returncode not in (0, 17):
                    return self.reply(("grant failed rc %d\n" % queued.returncode).encode())
                if queued.returncode == 17:
                    confirmed = subprocess.run(owner_argv("pending", "confirm", "--phrase-file", "-",
                                                          "--yes", "--json"),
                                               input=phrase, capture_output=True)
                    if confirmed.returncode != 0:
                        return self.reply(("pending confirm failed rc %d\n" % confirmed.returncode).encode())
            except Exception:
                return self.reply(b"grant setup error\n")
            return self.reply(b"ok\n")
        if len(parts) == 3 and parts[0] == "exit" and parts[1] == "grant":
            if not hmac.compare_digest(self.headers.get("X-Chaos-Secret", ""), SECRET):
                self.send_response(403); self.end_headers(); return
            key = parts[2]
            if len(key) != 64 or any(c not in "0123456789abcdef" for c in key):
                return self.reply(b"bad key\n")
            try:
                phrase = subprocess.check_output(["sudo", "-n", "cat", PHRASE])
                # Unattended, a grant only queues (owner_sign::mode); the
                # phrase signs it at `pending confirm`.
                g = subprocess.run(owner_argv("grant", key, "route:0.0.0.0/0", "--on", OWNER_KEY, "--json"),
                                   capture_output=True)
                if g.returncode in (0, 17):
                    g = subprocess.run(owner_argv("pending", "confirm", "--phrase-file", "-", "--yes", "--json"),
                                       input=phrase, capture_output=True)
                if g.returncode != 0:
                    return self.reply(("exit grant failed rc %d: %s\n" % (g.returncode, (g.stdout + g.stderr)[-300:].decode(errors="replace"))).encode())
            except Exception as e:
                return self.reply(("exit grant setup error %s\n" % e).encode())
            return self.reply(b"ok\n")
        if len(parts) == 3 and parts[0] == "probe":
            addr = ipaddress.ip_address(parts[1]); port = int(parts[2])
            host = f"[{addr}]" if addr.version == 6 else str(addr)
            p = curl([], host, port)
            return self.reply(json.dumps({"rc": p.returncode, "out": (p.stdout + p.stderr)[-300:]}).encode(),
                              "application/json")
        if len(parts) == 3 and parts[0] == "outsider":
            addr = ipaddress.ip_address(parts[1]); port = int(parts[2])
            host = f"[{addr}]" if addr.version == 6 else str(addr)
            before, err = outsider_status()
            p = curl(["sudo", "ip", "netns", "exec", NS], host, port)
            after, err2 = outsider_status()
            l3b, l3a = before.get("l3") or {}, after.get("l3") or {}
            joined = open(os.path.join(OUTDIR, "joined")).read().strip() if os.path.exists(os.path.join(OUTDIR, "joined")) else ""
            return self.reply(json.dumps({
                "rc": p.returncode, "out": (p.stdout + p.stderr)[-300:],
                "state": l3a.get("state"), "mode": l3a.get("mode"), "joined": joined,
                "role": after.get("role"), "membership": after.get("membership"),
                "no_route_before": (l3b.get("access") or {}).get("no_route"),
                "no_route_after": (l3a.get("access") or {}).get("no_route"),
                "status_error": err + err2,
            }).encode(), "application/json")
        self.send_response(404); self.end_headers()
    def do_POST(self):
        if self.path.strip("/") != "chaos/exec":
            self.send_response(404); self.end_headers(); return
        if not hmac.compare_digest(self.headers.get("X-Chaos-Secret", ""), SECRET):
            self.send_response(403); self.end_headers(); return
        child = ("import os,signal,sys;os.setsid();"
                 "f=os.open(sys.argv[1],os.O_WRONLY);"
                 "os.write(f,(str(os.getpid())+'\\n').encode());"
                 "os.close(f);signal.pause()")
        leader = "import signal;signal.pause()"
        cmd = ("/usr/bin/python3 -c %s %s </dev/null >/dev/null 2>&1 & "
               "exec /usr/bin/python3 -c %s" %
               (shlex.quote(child), shlex.quote(CHAOS_FIFO), shlex.quote(leader)))
        log = open(os.path.join(OUTDIR, "chaos-exec.log"), "ab")
        try:
            p = subprocess.Popen(owner_argv("exec", MAC_NAME, "--",
                                            "/bin/sh", "-c", cmd),
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                 start_new_session=True)
        except Exception:
            self.send_response(500); self.end_headers(); return
        self.reply(("ok %d\n" % p.pid).encode())
http.server.ThreadingHTTPServer(("127.0.0.1", 9766), H).serve_forever()
PY
mkdir -p "$WORK/outsider"
nohup python3 "$WORK/probe.py" "$WORK/token.txt" "$BIN" "$CFG2" "$NS" "$WORK/outsider" \
  "$CFG" "$WORK/rec.txt" "$OWNER_KEY" "$MAC_NAME" "$INV/chaos.secret" >"$EV/http.log" 2>&1 </dev/null &
sleep 1
curl -fsS --max-time 5 http://127.0.0.1:9766/token.txt >/dev/null || die "probe server not answering"
# `expose` binds the v6 overlay address only, so the v4 arm gets its own
# plain server on the v4 overlay address (same shared port).
mkdir -p "$WORK/www" && cp "$WORK/token.txt" "$WORK/www/token.txt"
( cd "$WORK/www" && nohup python3 -m http.server 8766 --bind "$V4" >"$EV/http-v4.log" 2>&1 </dev/null & )
# The owner is explicit-only by default: share the port, as a person would.
# Shared under a name: the Mac opens it as http://probe/, no port (the named
# services front door on this device's overlay port 80).
T expose 8766 probe --to 127.0.0.1:9766 --peer mine >>"$EV/peer.log" 2>&1 || die "expose 8766"

# The non-owner: a namespace with NAT to the internet (signaling, STUN), its
# own kernel L3, joined to the owner's mesh with a single-use group key (no
# terminal: it joins as a temporary member). Failures here are recorded, not
# fatal: the Mac's inbound checks report them.
outsider() {
  sudo ip netns add "$NS" || return 1
  sudo ip link add tlout0 type veth peer name tlout1 || return 1
  sudo ip link set tlout1 netns "$NS"
  sudo ip addr add 10.231.0.1/24 dev tlout0 && sudo ip link set tlout0 up
  sudo ip netns exec "$NS" ip addr add 10.231.0.2/24 dev tlout1
  sudo ip netns exec "$NS" ip link set tlout1 up
  sudo ip netns exec "$NS" ip link set lo up
  sudo ip netns exec "$NS" ip route add default via 10.231.0.1 || return 1
  sudo sysctl -qw net.ipv4.ip_forward=1
  local dev; dev=$(ip route show default | awk '{print $5; exit}')
  sudo iptables -t nat -A POSTROUTING -s 10.231.0.0/24 -o "$dev" -j MASQUERADE
  # Docker on the runner sets FORWARD to DROP.
  sudo iptables -I FORWARD -s 10.231.0.0/24 -j ACCEPT
  sudo iptables -I FORWARD -d 10.231.0.0/24 -j ACCEPT
  sudo mkdir -p "/etc/netns/$NS" && echo "nameserver 8.8.8.8" | sudo tee "/etc/netns/$NS/resolv.conf" >/dev/null
  sudo ip netns exec "$NS" curl -sS -o /dev/null --max-time 15 https://github.com || { log "outsider namespace has no internet"; return 1; }
  sudo mkdir -p "$CFG2"
  sudo cat "$WORK/rec.txt" | T join-key create --group ci-outsiders --expires 2h --phrase-file - --json >"$WORK/out-key.json" 2>>"$EV/peer.log" \
    || { log "join-key create --group failed"; return 1; }
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$WORK/out-key.json" > "$WORK/out.key" || return 1
  T2 set l3-mode kernel >>"$EV/outsider.log" 2>&1 || return 1
  T2 --name-as "$OUT_NAME" up --join-key-file - --detach <"$WORK/out.key" >>"$EV/outsider.log" 2>&1 \
    || { log "outsider: up with the group key failed"; return 1; }
  local oj=""
  for _ in $(seq 1 60); do
    oj=$(T2 addr --json 2>/dev/null) || true
    printf '%s' "$oj" | python3 -c 'import json,sys; l=json.load(sys.stdin).get("l3") or {}; sys.exit(0 if l.get("state")=="ready" else 1)' 2>/dev/null && break
    sleep 2
  done
  printf '%s\n' "$oj" > "$EV/outsider-addr.json"
  T2 status --json > "$EV/outsider-status.json" 2>&1
  echo ok > "$WORK/outsider/joined"
  log "outsider $OUT_NAME up: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("role"), d.get("membership"), (d.get("l3") or {}).get("state"), (d.get("l3") or {}).get("mode"))' "$EV/outsider-status.json" 2>&1)"
}
outsider || { log "outsider setup failed"; echo "setup failed (see peer.log, outsider.log)" > "$WORK/outsider/joined"; }

# This device is a real exit node for the Mac's exit arm: it forwards the
# overlay's IPv4 to the internet with NAT, and says its public address.
dev=$(ip route show default | awk '{print $5; exit}')
sudo sysctl -qw net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -s 198.18.0.0/15 -o "$dev" -j MASQUERADE
sudo iptables -I FORWARD -s 198.18.0.0/15 -j ACCEPT
sudo iptables -I FORWARD -d 198.18.0.0/15 -j ACCEPT
curl -fsS --max-time 15 https://ifconfig.me > "$INV/peer-public-ip.txt" 2>>"$EV/peer.log" || log "no public address for the exit arm"
log "exit node: forwarding 198.18.0.0/15 out $dev as $(cat "$INV/peer-public-ip.txt" 2>/dev/null)"

# The mesh's names are the owner's: a local mesh name, signed here with the
# recovery phrase, reaches the Mac by gossip; the Mac runs no `setup`.
MESH="cimesh$(printf '%05d' $((RANDOM % 100000)))"
T set mesh-name "$MESH" >>"$EV/peer.log" 2>&1 || die "set mesh-name $MESH"
sudo cat "$WORK/rec.txt" | T pending confirm --phrase-file - --yes >>"$EV/peer.log" 2>&1 || die "pending confirm (mesh name)"
T status --json > "$EV/status-names.json" 2>&1
LABEL=$(python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("names") or {}).get("label") or "")' "$EV/status-names.json")
[ -n "$LABEL" ] || die "the owner has no mesh label"
log "mesh label $LABEL, local mesh name $MESH"

# The Mac becomes one of the owner's devices (a member, so it gets the overlay
# route and the names) with an owned join key, signed with the recovery phrase;
# a legacy invitation file would make it a delegated pairing, never a member.
sudo cat "$WORK/rec.txt" | T join-key create --own-devices --name "$MAC_NAME" --expires 2h --phrase-file - --json >"$WORK/mac-key.json" 2>>"$EV/peer.log" \
  || die "join-key create --own-devices"
python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$WORK/mac-key.json" > "$INV/mac.key" || die "join key token"
chmod 600 "$INV/mac.key"
printf '%s\n' "$V4" > "$INV/peer-v4.txt"; printf '%s\n' "$V6" > "$INV/peer-v6.txt"
printf '%s\n' "$PEER_NAME" > "$INV/peer-name.txt"
printf '%s\n' "$LABEL" > "$INV/mesh-label.txt"; printf '%s\n' "$MESH" > "$INV/mesh-name.txt"
sha256sum "$WORK/token.txt" | cut -d' ' -f1 > "$INV/token.sha256"
sudo chown -R "$(id -u):$(id -g)" "$INV"
log "invitation written; the workflow publishes it"
exit 0
fi

claimed=""; finished=""
deadline=$(( $(date +%s) + 100*60 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  pgrep -f "$BIN up" >/dev/null || die "daemon exited"
  # The Mac fetches /claimed over the overlay right after it joins; a
  # `devices` listing would name the pending invitation before any claim.
  if [ -z "$claimed" ] && grep -q 'GET /claimed' "$EV/http.log" 2>/dev/null; then
    claimed=1; log "claimed by $MAC_NAME"
    ids=$(gh api "repos/$REPO/actions/runs/$RUN/artifacts" --jq ".artifacts[] | select(.name==\"macos-utun-invite-$RUN\") | .id")
    for id in $ids; do gh api -X DELETE "repos/$REPO/actions/artifacts/$id" && log "invitation artifact $id deleted"; done
  fi
  if grep -q 'GET /done' "$EV/http.log" 2>/dev/null; then finished=1; break; fi
  # The Mac's evidence upload is its last step: if it exists and /done never
  # came, the Mac ended without reaching us. Stop waiting.
  # Read the whole listing first: a piped grep -q under pipefail can call a
  # listed name missing (cli/tests/lib/output.sh).
  names=$(gh api "repos/$REPO/actions/runs/$RUN/artifacts" --jq '.artifacts[].name' 2>/dev/null)
  if grep -qx "macos-utun-mac-$RUN" <<<"$names"; then
    sleep 5; grep -q 'GET /done' "$EV/http.log" 2>/dev/null && finished=1; break
  fi
  sleep 10
done
T devices >>"$EV/peer.log" 2>&1
T2 status --json > "$EV/outsider-status-end.json" 2>&1
sudo cp "$CFG2/daemon.log" "$EV/outsider-daemon.log" 2>/dev/null; sudo chmod a+r "$EV/outsider-daemon.log" 2>/dev/null
grep -E 'GET ' "$EV/http.log" | sed 's/^/  http: /' | tee -a "$EV/peer.log"
pkill -f "$WORK/probe.py" 2>/dev/null; T2 down --yes >/dev/null 2>&1; sudo pkill -f "$BIN up" 2>/dev/null
[ -n "$finished" ] || die "the Mac never reached /done"
log "Mac acceptance reached /done"
