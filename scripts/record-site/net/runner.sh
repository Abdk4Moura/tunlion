#!/usr/bin/env bash
# runner.sh ci-runner|exit-box: one GitHub runner's side of the cross-network
# recordings (record-net.yml). Runs as root (sudo), so the overlay is the
# kernel TUN, as on a server the owner installed; every file of the device
# lives under $RS_DIR (its own TUNLION_CONFIG_DIR and HOME), never the
# runner's own.
#
# Environment (from the workflow):
#   TL            the commit's tunlion
#   RS_SERVER     the isolated backend's URL (a throwaway quick tunnel)
#   CI_JOIN_KEY   this runner's join key (a masked secret; single use)
#   RS_SSH_PUB    the owner device's ssh public key (ci-runner only)
#   RS_OUT        where the casts go (uploaded as the artifact)
#   RS_HOLD       minutes to stay up at most (default 30)
#
# ci-runner records, in order:
#   join      joins with its expiring key, lists devices, runs one exec
#   reach     tunlion reach vps (the owner's server, another network), also
#             wide (devices + reach, no wrapping) and narrow (48 columns)
#   doctor    tunlion doctor (environment preflight) and tunlion doctor vps
# then holds for the owner's side. laptop (one of the owner's own devices,
# joined with an --own-devices key) records the exit node: curl ifconfig.me,
# tunlion set exit-node exit-box, curl again, off. exit-box joins, turns route-snat on and serves as the exit
# node until the owner device sends it a file named done (or RS_HOLD ends).
set -euo pipefail
ROLE=$1
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
: "${RS_HOLD:=30}"
RS_DIR=/var/lib/rs-$ROLE
mkdir -p "$RS_DIR/home" "$RS_DIR/cfg" "$RS_DIR/drop" "$RS_DIR/work" "$RS_OUT"
export HOME=$RS_DIR/home TUNLION_CONFIG_DIR=$RS_DIR/cfg TUNLION_SERVER=$RS_SERVER TUNLION_AUTO_PROXY=0 \
  TUNLION_NONINTERACTIVE=1 NO_COLOR=1
install -m 755 "$TL" /usr/local/bin/tunlion
log() { echo "[$ROLE $(date -u +%H:%M:%S)] $*"; }
jq_status() { tunlion status --json 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); d=d.get('data',d); print($1)" 2>/dev/null || true; }
wait_until() { # wait_until SECONDS WHAT CMD...
  local end=$(( $(date +%s) + $1 )) what=$2; shift 2
  until "$@"; do
    [ "$(date +%s)" -lt "$end" ] || { log "gave up waiting: $what"; return 1; }
    sleep 2
  done
}
rec() { # rec NAME: record demos/NAME.json into $RS_OUT/NAME.cast
  log "recording $1"
  ( cd "$RS_DIR/work" && python3 "$HERE/../lib/record.py" "$HERE/demos/$1.json" "$RS_OUT/$1.cast" ) \
    || log "recording $1 incomplete"
}
online() { tunlion devices --json 2>/dev/null | python3 -c "
import json,sys
d=json.load(sys.stdin); d=d.get('data',d)
rows=d.get('devices',[]) if isinstance(d,dict) else []
sys.exit(0 if any('$1' in (r.get('name'),r.get('commandName')) and (r.get('online') or r.get('status')=='online') for r in rows) else 1)"; }

if [ "$ROLE" = exit-box ]; then
  tunlion set route-snat true >/dev/null
  TUNLION_JOIN_KEY=$CI_JOIN_KEY nohup tunlion up --name-as exit-box --dir "$RS_DIR/drop" > "$RS_OUT/exit-box-up.log" 2>&1 &
  wait_until 120 "the daemon is up" bash -c 'tunlion status --json >/dev/null 2>&1'
  log "l3: $(jq_status "json.dumps(d.get('l3',{}).get('mode'))")"
  end=$(( $(date +%s) + RS_HOLD * 60 ))
  while [ "$(date +%s)" -lt "$end" ]; do
    ls "$RS_DIR/drop" 2>/dev/null | grep -q done && { log "the owner said done"; break; }
    sleep 5
  done
  tunlion status --json > "$RS_OUT/exit-box-status.json" 2>&1 || true
  grep -iE "route|exit|l3|forward" "$TUNLION_CONFIG_DIR/daemon.log" | tail -200 > "$RS_OUT/exit-box-route.log" 2>/dev/null || true
  tunlion down --yes >/dev/null 2>&1 || true
  exit 0
fi

if [ "$ROLE" = laptop ]; then
  # One of the owner's own devices (its key came from join-key create
  # --own-devices), away from home: it uses exit-box as its exit node.
  TUNLION_JOIN_KEY=$CI_JOIN_KEY tunlion up --detach --name-as laptop --dir "$RS_DIR/drop" > "$RS_OUT/laptop-up.log" 2>&1
  unset CI_JOIN_KEY
  log "l3: $(jq_status "json.dumps(d.get('l3',{}).get('mode'))")"
  # The owner grants this device the exit route on exit-box (dovm does it once
  # both are online); the recording starts when the grant has arrived.
  # A device judges exit routes from routers it is linked to; reach makes
  # the link (as using the device would).
  allowed() {
    tunlion reach exit-box >/dev/null 2>&1 || true
    [ -n "$(jq_status "' '.join(((d.get('l3') or {}).get('exits') or {}).get('allowed') or [])")" ]
  }
  EXIT_OK=1; wait_until 900 "an exit node allowed" allowed || EXIT_OK=0
  log "exits: $(jq_status "json.dumps(((d.get('l3') or {}).get('exits')))")"
  # For diagnosis only (sealed with the casts, never published).
  tunlion status --json > "$RS_OUT/laptop-status.json" 2>&1 || true
  grep -iE "route|exit|l3" "$TUNLION_CONFIG_DIR/daemon.log" | tail -200 > "$RS_OUT/laptop-route.log" 2>/dev/null || true
  sleep 2
  # A guard: whatever happens in the recording, the exit node is off again
  # within two minutes, so the runner never stays cut off from GitHub.
  if [ "$EXIT_OK" = 1 ]; then
    ( sleep 120; tunlion set exit-node none >/dev/null 2>&1 ) &
    GUARD=$!
    rec exit
    kill "$GUARD" 2>/dev/null || true
  else
    # Nothing to show: a recording of an exit node that carries nothing is
    # not published (render_casts reports it missing).
    log "no exit node is allowed here; the exit recording is skipped"
  fi
  tunlion set exit-node none >/dev/null 2>&1 || true
  # Tell the owner device the exit recording is over (a file, over tunlion).
  echo done > "$RS_DIR/work/exit-done.txt"
  tunlion send "$RS_DIR/work/exit-done.txt" --to vps >/dev/null 2>&1 || log "could not tell vps"
  tunlion down --yes >/dev/null 2>&1 || true
  exit 0
fi

# ---- ci-runner
# The runner's own sshd, with the owner device's key, for the ssh timing run
# the owner device records from the other side.
if ! command -v sshd >/dev/null; then apt-get install -y -qq openssh-server >/dev/null; fi
# The daemon runs as root, so the device lends root (tunlion ssh's default
# account here): the key is authorized for root.
install -d -m 700 /root/.ssh
echo "$RS_SSH_PUB" >> /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
systemctl start ssh 2>/dev/null || systemctl start sshd 2>/dev/null || /usr/sbin/sshd
export CI_JOIN_KEY

rec join            # joins here: `TUNLION_JOIN_KEY=$CI_JOIN_KEY tunlion up --detach ...`
unset CI_JOIN_KEY
wait_until 120 "vps online" online vps || true
log "l3: $(jq_status "json.dumps(d.get('l3',{}).get('mode'))")"
rec reach
rec reach-wide
rec reach-narrow
rec doctor
rec doctor-vps
# Hold for the owner's side (reach and the ssh timing run from vps), until
# the owner device sends a file named done.
end=$(( $(date +%s) + RS_HOLD * 60 ))
while [ "$(date +%s)" -lt "$end" ]; do
  # (the recorded `up --detach` keeps the default inbox, somewhere under HOME)
  find "$RS_DIR" -name 'done*' 2>/dev/null | grep -q . && { log "the owner said done"; break; }
  sleep 5
done
tunlion status --json > "$RS_OUT/ci-runner-status.json" 2>&1 || true
tunlion down --yes >/dev/null 2>&1 || true
