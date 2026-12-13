#!/usr/bin/env bash
# The Linux end of .github/workflows/macos-utun-helper.yml: a throwaway owner
# with a kernel L3 daemon, and a probe server the Mac reaches over the overlay.
#
#   $1 = start|wait   $2 = tunlion binary   $3 = work dir (evidence: $3/evidence)
#
# The probe server (exposed on overlay port 8766, so the owner's explicit-only
# gate lets the Mac in) answers:
#   GET /token.txt            a random body the Mac must fetch byte for byte
#   GET /probe/<addr>/<port>  runs `curl` from THIS box to http://<addr>:<port>/
#                             and returns {"rc": <curl exit>, "out": ...}, so
#                             the Mac can test its own inbound gate from a peer
#   GET /claimed              the Mac joined (the invitation artifact can go)
#   GET /done                 the Mac finished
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
REPO="${GITHUB_REPOSITORY:?}"; RUN="${GITHUB_RUN_ID:?}"
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$EV/peer.log"; }
die() { log "FAIL: $*"; tail -60 "$EV/daemon.log" 2>/dev/null; exit 1; }

T --version | tee -a "$EV/peer.log"
if [ "$MODE" = start ]; then
T init --name "$PEER_NAME" --recovery-file "$WORK/rec.txt" --yes >>"$EV/peer.log" 2>&1 || die "init"
# The access store is what turns an expose binding into grants the L3 gate
# honours; without it the share step is skipped and the Mac is dropped at
# the gate however the binding reads locally.
T setup --posture files --phrase-out "$WORK/setup.phrase" --yes >>"$EV/peer.log" 2>&1 || die "setup"
sudo chmod 644 "$WORK/setup.phrase" 2>/dev/null || true
T set l3-mode kernel >>"$EV/peer.log" 2>&1 || die "set l3-mode kernel"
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
cat > "$WORK/probe.py" <<'PY'
import http.server, ipaddress, json, subprocess, sys
TOKEN = open(sys.argv[1], "rb").read()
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
        if len(parts) == 3 and parts[0] == "probe":
            addr = ipaddress.ip_address(parts[1]); port = int(parts[2])
            host = f"[{addr}]" if addr.version == 6 else str(addr)
            p = subprocess.run(["curl", "-sS", "--max-time", "6", "-g", f"http://{host}:{port}/"],
                               capture_output=True, text=True)
            return self.reply(json.dumps({"rc": p.returncode, "out": (p.stdout + p.stderr)[-300:]}).encode(),
                              "application/json")
        self.send_response(404); self.end_headers()
http.server.ThreadingHTTPServer(("127.0.0.1", 9766), H).serve_forever()
PY
nohup python3 "$WORK/probe.py" "$WORK/token.txt" >"$EV/http.log" 2>&1 </dev/null &
sleep 1
curl -fsS --max-time 5 http://127.0.0.1:9766/token.txt >/dev/null || die "probe server not answering"
# `expose` binds the v6 overlay address only, so the v4 arm gets its own
# plain server on the v4 overlay address (same shared port).
mkdir -p "$WORK/www" && cp "$WORK/token.txt" "$WORK/www/token.txt"
( cd "$WORK/www" && nohup python3 -m http.server 8766 --bind "$V4" >"$EV/http-v4.log" 2>&1 </dev/null & )
# The owner is explicit-only by default: share the port, as a person would.
# `expose` requires its audience. The Mac's device key is unknowable until
# it enrols from the invitation below, so the audience is `all` (every mesh
# member): once the Mac joins it is a member and the gate admits it. Naming
# the not-yet-enrolled device would publish to nobody.
T expose 8766 --to 127.0.0.1:9766 --peer all >>"$EV/peer.log" 2>&1 || die "expose 8766"

T add --for device --name "$MAC_NAME" --expires 2h --out "$INV/mac.key" --yes >>"$EV/peer.log" 2>&1 || die "add --for device"
printf '%s\n' "$V4" > "$INV/peer-v4.txt"; printf '%s\n' "$V6" > "$INV/peer-v6.txt"
printf '%s\n' "$PEER_NAME" > "$INV/peer-name.txt"
sha256sum "$WORK/token.txt" | cut -d' ' -f1 > "$INV/token.sha256"
sudo chown -R "$(id -u):$(id -g)" "$INV"
log "invitation written; the workflow publishes it"
exit 0
fi

claimed=""; finished=""; enrolled=""
deadline=$(( $(date +%s) + 100*60 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  pgrep -f "$BIN up" >/dev/null || die "daemon exited"
  # The Mac is a mesh member only once this owner confirms its enrolment;
  # until then the gate drops its overlay traffic. `pending --json` never
  # queues that Enrol (the own-device backfill runs only at an interactive
  # prompt), so queue it explicitly, as cli/tests/lib/access.sh does, once
  # the daemon reports the join landed; the Mac retries its claim fetch
  # meanwhile. Exit 17 from enrol is "queued", the expected outcome.
  if [ -z "$enrolled" ] && grep -q "$MAC_NAME is not in your mesh" "$EV/daemon.log" 2>/dev/null; then
    T enrol "$MAC_NAME" --json >>"$EV/peer.log" 2>&1; rc=$?
    if [ "$rc" = 0 ] || [ "$rc" = 17 ]; then
      if T pending confirm --phrase-file - --yes < "$WORK/setup.phrase" >>"$EV/peer.log" 2>&1; then
        enrolled=1; log "enrolment confirmed for $MAC_NAME"
      else
        log "pending confirm failed; will retry next tick"
      fi
    else
      log "enrol queue rc=$rc; will retry next tick"
    fi
  fi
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
  if gh api "repos/$REPO/actions/runs/$RUN/artifacts" --jq '.artifacts[].name' 2>/dev/null | grep -qx "macos-utun-mac-$RUN"; then
    sleep 5; grep -q 'GET /done' "$EV/http.log" 2>/dev/null && finished=1; break
  fi
  sleep 10
done
T devices >>"$EV/peer.log" 2>&1
grep -E 'GET ' "$EV/http.log" | sed 's/^/  http: /' | tee -a "$EV/peer.log"
pkill -f "$WORK/probe.py" 2>/dev/null; sudo pkill -f "$BIN up" 2>/dev/null
[ -n "$finished" ] || die "the Mac never reached /done"
log "Mac acceptance reached /done"
