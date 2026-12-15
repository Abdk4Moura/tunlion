#!/usr/bin/env bash
# Record: `tunlion forward` and its live status panel.
#
#   scripts/demo/recordings/forward-panel.sh HOST_A HOST_B BIN OUT.cast
#
# HOST_A serves HTTP on 127.0.0.1:8780 (an index page and a 200 MiB file),
# reachable by nobody. HOST_B is enrolled into A's fleet (an invitation file
# allowing shell, off camera) and both run a daemon. On camera, two panes on B:
#   left   tunlion forward fwd-a:8780   (the panel: status dot, route, traffic)
#   right  curl localhost:8780/ and the big file through it
# then q in the left pane, which prints the forward's own summary.
set -euo pipefail
HA=${1:?HOST_A}; HB=${2:?HOST_B}; BIN=${3:?BIN}; CAST=${4:?OUT.cast}
PORT=${PORT:-8780}
# A forward is refused outside the shell capability (the refusal says so).
CAP=${CAP:-shell}
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$here/lib.sh"

teardown "$HA" fwd-a; teardown "$HB" fwd-b
trap 'teardown "$HA" fwd-a; teardown "$HB" fwd-b' EXIT

# A, off camera: identity, daemon, the private web server, an invitation.
d=/tmp/tl-demo/fwd-a
TA="env HOME=$d/home TUNLION_CONFIG_DIR=$d/cfg $BIN"
on "$HA" "set -e; mkdir -p $d/home $d/cfg $d/www
  $TA setup --posture files --primary-device --yes --name fwd-a --phrase-out $d/recovery.txt >/dev/null
  $TA up --detach >/dev/null
  cd $d/www && echo 'hello from fwd-a' >index.html && head -c 200M /dev/urandom >big.bin
  setsid nohup python3 -m http.server $PORT --bind 127.0.0.1 >$d/http.log 2>&1 </dev/null & echo \$! >$d/http.pid
  $TA add --for device --name fwd-b --allow $CAP --expires 2h --out $d/inv.key --yes >/dev/null"
INV=$(on "$HA" "base64 -w0 $d/inv.key")
[ -n "$INV" ] || { echo "no invitation from $HA" >&2; exit 1; }

rig_start "B: $HB  (forward)" "B: $HB  (client)"
enter_lease 0 "$HB" fwd-b
quiet_wait 0 "echo $INV | base64 -d >inv.key && chmod 600 inv.key && tunlion join --invite-file inv.key --name fwd-b --yes </dev/null >/dev/null 2>&1 && rm inv.key && tunlion up --detach >/dev/null && tunlion reach fwd-a --until-direct >/dev/null 2>&1" 120
KEEP=1 enter_lease 1 "$HB" fwd-b
clear_all

rec_start "$CAST"
say 0 "tunlion --version"
wait_prompt 0
say 0 "tunlion forward fwd-a:$PORT"
wait_for 0 'Traffic' 60
sleep 3
say 1 "curl -s localhost:$PORT/"
wait_prompt 1
sleep 2
say 1 "curl -o /dev/null localhost:$PORT/big.bin"
wait_prompt 1 180
sleep 4
tmux send-keys -t "$SESSION:0.0" q
wait_prompt 0 30
sleep 3
rec_stop "$CAST"
