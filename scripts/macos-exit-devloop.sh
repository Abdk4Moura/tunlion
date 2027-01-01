#!/usr/bin/env bash
# The Mac end of .github/workflows/macos-exit-devloop.yml. Sets up once
# (join, the network helper, the exit grant), then runs .devloop/mac-cmd.sh
# from the branch whenever it or the head changes, with the helpers below in
# scope, and pushes its output to ci/mac-exit-results (commit message: a
# one-line status; file: out.txt).
set -uo pipefail
WORK="$1"; INV="$2"
ROOT="$PWD"; BIN="$ROOT/target/debug/tunlion"
EV="$WORK/evidence"; CFG="$WORK/config"; H="$WORK/home"
mkdir -p "$EV" "$CFG" "$H"
T() { env HOME="$H" TUNLION_CONFIG_DIR="$CFG" TUNLION_COLOR=never TUNLION_NONINTERACTIVE=1 TUNLION_LOG=debug "$BIN" "$@" </dev/null; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
PEER_V6=$(cat "$INV/peer-v6.txt"); PEER_NAME=$(cat "$INV/peer-name.txt")
SECRET=$(cat "$INV/chaos.secret"); EXIT_IP=$(cat "$INV/peer-public-ip.txt")
export BIN CFG H EV PEER_V6 PEER_NAME EXIT_IP
TUNLION_JOIN_KEY="$(cat "$INV/mac.key")" T up --detach >"$EV/setup.log" 2>&1
T down --yes >>"$EV/setup.log" 2>&1; sleep 2
T up --install --yes >>"$EV/setup.log" 2>&1
launchctl bootout "gui/$(id -u)/autumated.tunlion" >/dev/null 2>&1 || true
T set exit-node none >>"$EV/setup.log" 2>&1
T up --detach >>"$EV/setup.log" 2>&1
for _ in $(seq 1 60); do T addr --json 2>/dev/null | grep -q '"kernel"' && break; sleep 2; done
curl -fsS --max-time 15 -g "http://[$PEER_V6]:8766/claimed" >/dev/null 2>&1
KEY=$(python3 -c 'import sys; print(open(sys.argv[1],"rb").read()[-32:].hex())' "$CFG/overlay.ed25519")
curl -fsS --max-time 60 -H "X-Chaos-Secret: $SECRET" -g "http://[$PEER_V6]:8766/exit/grant/$KEY" >>"$EV/setup.log" 2>&1
echo "setup done; exit ip $EXIT_IP; mac ip $(curl -fsS --max-time 10 https://ifconfig.me)" >>"$EV/setup.log"

RES="$WORK/results"
git clone -q --depth=1 "https://x-access-token:$GITHUB_TOKEN@github.com/$GITHUB_REPOSITORY" "$RES"
publish() { # publish STATUS FILE
  ( cd "$RES" && git checkout -q -B ci/mac-exit-results && cp "$2" out.txt && git add out.txt \
    && git -c user.name=devloop -c user.email=devloop@local commit -q --allow-empty -m "$1" && git push -q -f origin ci/mac-exit-results ) >/dev/null 2>&1
}
publish "setup head=$(git rev-parse --short HEAD)" "$EV/setup.log"
deadline=$(( $(date +%s) + ${LEASE_MINUTES:-90}*60 )); last=""
while [ "$(date +%s)" -lt "$deadline" ]; do
  git fetch -q --depth=1 origin "$LEASE_BRANCH" && git reset -q --hard FETCH_HEAD
  [ -f .devloop/stop ] && break
  key="$(git rev-parse --short HEAD)|$(shasum .devloop/mac-cmd.sh 2>/dev/null | cut -c1-12)"
  if [ -f .devloop/mac-cmd.sh ] && [ "$key" != "$last" ]; then
    out="$WORK/out-$(date +%s).txt"
    start=$(date +%s)
    ( source .devloop/mac-cmd.sh ) >"$out" 2>&1; rc=$?
    publish "result rc=$rc secs=$(( $(date +%s) - start )) key=$key" "$out"
    last="$key"
  fi
  sleep 10
done
T set exit-node none >/dev/null 2>&1
curl -fsS --max-time 10 -g "http://[$PEER_V6]:8766/done" >/dev/null 2>&1
T down --yes >/dev/null 2>&1
# rerun 1798822250
