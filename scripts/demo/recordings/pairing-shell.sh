#!/usr/bin/env bash
# Record: pairing by spoken code, then a shell, then the access ending.
#
#   scripts/demo/recordings/pairing-shell.sh HOST_A HOST_B BIN OUT.cast
#
# HOST_A and HOST_B are leased Linux machines this host can `tunlion shell`
# into; BIN is the tunlion binary under test, already at that path on both.
# Left pane A, right pane B, both typed into live:
#   A  tunlion add --for device ... --allow shell --expires 1m --via code
#   B  tunlion join <the code A shows>
#   B  tunlion up --detach; tunlion shell demo-a; hostname; exit
#   B  tunlion reach demo-a --until-direct
#   B  tunlion shell demo-a           (left open until the minute runs out)
#   A  tunlion devices                (demo-b: no access, expired)
# Off camera, before recording: A gets a fresh identity (`init`, whose recovery
# words go to a file) and its daemon. The wait for the expiry has no output,
# so asciinema's idle limit (IDLE, default 2 s) cuts it short.
set -euo pipefail
HA=${1:?HOST_A}; HB=${2:?HOST_B}; BIN=${3:?BIN}; CAST=${4:?OUT.cast}
EXPIRES=${EXPIRES:-1m}
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$here/lib.sh"

teardown "$HA" demo-a; teardown "$HB" demo-b
trap 'teardown "$HA" demo-a; teardown "$HB" demo-b' EXIT

rig_start "A: $HA" "B: $HB"
enter_lease 0 "$HA" demo-a
enter_lease 1 "$HB" demo-b
quiet_wait 0 "tunlion setup --posture files --primary-device --yes --name demo-a --phrase-out /tmp/tl-demo/demo-a/recovery.txt >/dev/null 2>&1; tunlion up --detach >/dev/null"
sleep 3
clear_all

rec_start "$CAST"
say 0 "tunlion --version"; say 1 "tunlion --version"
wait_prompt 1

say 0 "tunlion add --for device --name demo-b --allow shell --expires $EXPIRES --via code"
wait_for 0 'choose words'
sleep 1; tmux send-keys -t "$SESSION:0.0" Enter
wait_for 0 '[A-Z]+-[A-Z]+-[0-9]{3,}'
code=$(shown 0 | grep -oE '[A-Z]+-[A-Z]+-[0-9]{3,}' | head -1)
sleep 2

say 1 "tunlion join $code"
wait_for 1 'Keep this device reachable' 90
sleep 1.5; tmux send-keys -t "$SESSION:0.1" 2
wait_prompt 1
say 1 "tunlion up --detach"
wait_prompt 1

wait_prompt 0
say 0 "clear; tunlion devices"

say 1 "tunlion shell demo-a"
wait_for 1 '^runner@[^ ]*:~\$ ?$' 60
say 1 "hostname"
sleep 1.5
say 1 "exit"
wait_prompt 1
say 1 "tunlion reach demo-a --until-direct"
wait_for 1 'pong via|relay' 60
wait_prompt 1
sleep 2
say 1 "tunlion shell demo-a"
wait_for 1 'runner@[^ ]*:~\$ ?$' 60
sleep 1
# The minute runs out with the shell open: B is cut off, A says why.
wait_for 1 'access expired' 180
wait_prompt 1
say 0 "clear; tunlion devices"
wait_for 0 'expired' 30
sleep 4
rec_stop "$CAST"
