#!/usr/bin/env bash
# Record: connections and file transfers keep working while the introduction
# server is unreachable; devices that can reach each other directly reconnect
# on their own; two devices both behind NAT stay apart until it returns.
#
#   scripts/demo/recordings/server-down.sh HOST_A HOST_B BIN OUT.cast
#
# HOST_A and HOST_B are leased Linux machines this host can `tunlion shell`
# into; BIN is the tunlion binary under test, already at that path on both.
# HOST_A also needs a python with the backend's requirements (SIM_PY) and a
# copy of backend/ (SIM_BACKEND), for the simulated network of part 2.
#
# Part 1, two real machines and the production server (window 0). Each pane's
# shell, and so its daemon, runs as runner with group nogroup; the server is
# "down" for that group only (an iptables owner match on both machines), so
# the leases' own fleet daemons and production are never touched.
#   both  --version and the binary's sha256; `id -gn` (nogroup)
#   B     reach sd-a --until-direct                     (server up)
#   both  iptables DROP for gid nogroup to the server; curl times out
#   A     tunlion status: not connected to the server; the DROP counter
#   B     tunlion shell sd-a: A's eth0 address, exit     (server down)
#   A     tunlion send a 5 MB file to sd-b; B checks its sha256
#   A     a new pairing (add --via code) fails, as it must
#   A     the DROP counter again, higher
#   A     daemon restarted: B's reach to sd-a fails (both behind NAT)
#   both  the DROP rule removed; B reaches sd-a again
# Part 2, a SIMULATED network on HOST_A (window 1, labelled on screen): the
# `nat` topology of cli/tests/lan-discovery-gates.sh with a local copy of the
# server (server-down-sim.sh). B is a "cloud VM" with a public address A can
# dial; A accepts nothing unsolicited.
#   A     reach sim-b (direct to B's public address); the path A remembered
#   A     server off; A's daemon restarted; reach sim-b answers over that path
#   A     send a file to sim-b; B checks its sha256; the drop counters
# Off camera: identities, daemons and pairing (an invitation file, then join),
# and the simulated network's setup. Pauses with no output longer than IDLE
# seconds (default 2) are cut to IDLE.
set -euo pipefail
HA=${1:?HOST_A}; HB=${2:?HOST_B}; BIN=${3:?BIN}; CAST=${4:?OUT.cast}
SIM_PY=${SIM_PY:-/tmp/tl-demo/venv/bin/python}
SIM_BACKEND=${SIM_BACKEND:-/tmp/tl-demo/backend}
API=${API:-api.tunlion.autumated.com}
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
. "$here/lib.sh"

RULE="OUTPUT -m owner --gid-owner nogroup -d $API -j DROP"
DROPPED="sudo iptables -L OUTPUT -v -n -x | grep -E 'DROP .*owner GID match 65534'"

cleanup() {
  for h in "$HA" "$HB"; do
    on "$h" "while sudo iptables -D $RULE 2>/dev/null; do :; done" >/dev/null || true
  done
  on "$HA" "bash /tmp/tl-demo/server-down-sim.sh teardown" >/dev/null || true
  teardown "$HA" sd-a; teardown "$HB" sd-b
  tmux kill-session -t "$SESSION" 2>/dev/null || true
  # A pane's remote shell outlived its closed `tunlion shell` in testing, and
  # enough of them make the lease refuse new shells ("too many streams").
  for h in "$HA" "$HB"; do
    on "$h" "sudo pkill -KILL -f 'setpriv --reuid=runner --regid=nogrou[p] .*tl-demo/sd-'" >/dev/null || true
  done
  on "$HA" "pkill -HUP -f 'bash --rcfile /tmp/tl-demo/server-down-sim.s[h]'" >/dev/null || true
}
cleanup
trap cleanup EXIT

# The binary under test must be the same on both machines.
sum_a=$(on "$HA" "sha256sum $BIN" | cut -d' ' -f1)
sum_b=$(on "$HB" "sha256sum $BIN" | cut -d' ' -f1)
[ -n "$sum_a" ] && [ "$sum_a" = "$sum_b" ] || { echo "BIN differs or is missing: $sum_a vs $sum_b" >&2; exit 3; }
on "$HA" "cat > /tmp/tl-demo/server-down-sim.sh" < "$here/server-down-sim.sh"

# enter_nogroup PANE HOST LABEL: a shell on HOST as runner with group nogroup,
# in LABEL's own HOME and config dir, prompt "LABEL user@host $".
enter_nogroup() {
  local p=$1 h=$2 label=$3 d=/tmp/tl-demo/$3
  quiet "$p" "tunlion shell $h"
  wait_prompt "$p" 90
  quiet "$p" "rm -rf $d && mkdir -p $d/home $d/cfg && exec sudo setpriv --reuid=runner --regid=nogroup --clear-groups env -i HOME=$d/home TUNLION_CONFIG_DIR=$d/cfg PATH=$(dirname "$BIN"):/usr/local/bin:/usr/sbin:/usr/bin:/bin TERM=\$TERM LANG=C.UTF-8 PS1='\\[\\e[1;33m\\]$label\\[\\e[0m\\] \\u@\\h \\$ ' bash --norc --noprofile"
  sleep 1
  quiet "$p" "cd; export HISTFILE=/dev/null"
  wait_prompt "$p"
}

# ---- part 1 rig: two real machines -------------------------------------
rig_start "A: $HA (real VM, production server)" "B: $HB (real VM, production server)"
enter_nogroup 0 "$HA" sd-a
enter_nogroup 1 "$HB" sd-b
quiet_wait 0 "tunlion setup --posture files --primary-device --yes --name sd-a --phrase-out ~/recovery.txt >/dev/null 2>&1; tunlion up --detach >/dev/null; tunlion add --for device --name sd-b --allow shell,transfer --expires 2h --yes --out ~/sd-b.invite >/dev/null 2>&1"
invite=$(on "$HA" "base64 -w0 /tmp/tl-demo/sd-a/home/sd-b.invite")
[ -n "$invite" ] || { echo "no invitation" >&2; exit 2; }
quiet_wait 1 "echo $invite | base64 -d > ~/sd-a.invite; chmod 600 ~/sd-a.invite; tunlion join --invite-file ~/sd-a.invite --name sd-b </dev/null >/dev/null 2>&1; tunlion up --detach >/dev/null" 180

# ---- part 2 rig: the simulated network, on HOST_A ----------------------
tmux new-window -t "$SESSION:1"
tmux set -t "$SESSION:1" pane-border-status top
tmux set -t "$SESSION:1" pane-border-format ' #{pane_title} '
tmux select-pane -t "$SESSION:1.0" -T "SIMULATED NETWORK on $HA: A, a home machine (takes nothing unsolicited)"
tmux split-window -h -t "$SESSION:1"
tmux select-pane -t "$SESSION:1.1" -T "SIMULATED: B, a cloud VM (one-to-one NAT, public 10.67.0.2)"
for p in 1.0 1.1; do
  quiet "$p" "tunlion shell $HA"
  wait_prompt "$p" 90
done
quiet_wait 1.0 "bash /tmp/tl-demo/server-down-sim.sh setup $BIN $SIM_PY $SIM_BACKEND" 180
grep -q '^sim ready' <<<"$(shown 1.0)" || { echo "the simulated network did not come up" >&2; shown 1.0 | tail -8 >&2; exit 2; }
for p in 1.0 1.1; do
  l=SIM-A; [ "$p" = 1.1 ] && l=SIM-B
  quiet "$p" "exec bash --rcfile /tmp/tl-demo/server-down-sim.sh -i"
  sleep 1
  quiet "$p" "export HISTFILE=/dev/null; cd /tmp/tl-demo; PS1='\\[\\e[1;36m\\]$l\\[\\e[0m\\] \\$ '"
done
tmux select-window -t "$SESSION:0"
sleep 2
clear_all
for p in 1.0 1.1; do quiet "$p" clear; done
sleep 1

# ---- recording ----------------------------------------------------------
rec_start "$CAST"
say 0 "# Two real VMs, the production introduction server. This shell and its daemon run as group:"
say 0 "id -gn; tunlion --version; sha256sum \$(command -v tunlion)"
say 1 "id -gn; tunlion --version; sha256sum \$(command -v tunlion)"
wait_prompt 1
say 1 "tunlion reach sd-a --until-direct"
wait_for 1 'pong via' 90
wait_prompt 1 60

say 0 "# The server goes down for group nogroup on both machines:"
say 0 "sudo iptables -I $RULE"
say 1 "sudo iptables -I $RULE"
wait_prompt 1
say 1 "curl -sS -m 5 https://$API/ ; echo \"curl exit \$?\""
wait_for 1 'curl exit 28' 20
say 0 "until tunlion status --json | jq -e '.signaling.connected == false' >/dev/null; do sleep 2; done; tunlion status 2>&1 | head -1"
wait_prompt 0 120
say 0 "$DROPPED"
wait_prompt 0

say 0 "ip -4 -br addr show eth0"
say 1 "# Server down. A shell over the link we already have:"
say 1 "tunlion shell sd-a"
wait_for 1 'runner@' 60
sleep 1
say 1 "ip -4 -br addr show eth0"
sleep 1.5
say 1 "exit"
wait_prompt 1

say 0 "head -c 5000000 /dev/urandom > photo.bin; sha256sum photo.bin"
wait_prompt 0
say 0 "tunlion send photo.bin --to sd-b"
wait_prompt 0 120
say 1 "sha256sum ~/Tunlion/photo.bin"
wait_prompt 1

say 0 "# A new pairing needs the server, so this fails:"
say 0 "tunlion add --for device --name new-laptop --allow shell --via code --word 'amber falcon'"
wait_prompt 0 90
say 0 "$DROPPED"
wait_prompt 0

say 0 "# Both VMs are behind NAT. Restart A's daemon while the server is down:"
say 0 "tunlion down --yes; tunlion up --detach"
wait_prompt 0 60
say 1 "tunlion reach sd-a --timeout 30"
wait_prompt 1 90
say 0 "# Server back:"
say 0 "sudo iptables -D $RULE"
say 1 "sudo iptables -D $RULE"
wait_prompt 1
say 1 "tunlion reach sd-a --until-direct"
wait_for 1 'pong via' 180
wait_prompt 1 60
sleep 2

# ---- part 2 -------------------------------------------------------------
tmux select-window -t "$SESSION:1"
sleep 1
say 1.0 "# SIMULATED NETWORK: two namespaces on one VM, and a local copy of the server."
say 1.0 "A tunlion reach sim-b --until-direct"
wait_for 1.0 'pong via' 90
wait_prompt 1.0 60
say 1.0 "jq -c '.\"sim-b\" | {path, addrs: [.addrs[].ip]}' sim/A/lan-peers.json"
wait_prompt 1.0
say 1.0 "server off; restart A"
wait_prompt 1.0 60
say 1.0 "until A tunlion reach sim-b --timeout 5 2>&1 | grep 'pong via'; do sleep 2; done"
wait_prompt 1.0 120
say 1.0 "head -c 3000000 /dev/urandom > sim/hA/notes.bin; sha256sum sim/hA/notes.bin"
wait_prompt 1.0
say 1.0 "A tunlion send sim/hA/notes.bin --to sim-b"
wait_prompt 1.0 120
say 1.1 "sha256sum sim/hB/Tunlion/notes.bin; server"
wait_prompt 1.1
sleep 4
rec_stop "$CAST"
