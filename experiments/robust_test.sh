#!/usr/bin/env bash
# Robust-connection test driver. Rebuilds cleanly, resets state, runs scenarios,
# reports PASS/FAIL deterministically. Avoids the degraded one-off-command traps:
# explicit cwd for cargo, self-safe kill (excludes this script + app.py), lock clear.
set -u
ROOT=/root/wt-transport
BIN=/root/.local/bin/tunlion

# Required test wiring. There are no defaults: a placeholder name either tests
# a machine that is not there, or silently tests the wrong one. Both are read
# and validated before any process is touched.
PEER=${PEER:-}
SSH_TARGET=${SSH_TARGET:-}

die() { echo "!! $*"; exit 2; }

# Globally routable IPv4 only. The self-connect check compares this against
# the tunnel's remote address, so a response that is not an address (an error
# page, a forwarded header) must never be accepted.
is_public_ipv4() {
  local ip=$1 a b c d o
  [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  a=${BASH_REMATCH[1]}; b=${BASH_REMATCH[2]}
  c=${BASH_REMATCH[3]}; d=${BASH_REMATCH[4]}
  for o in "$a" "$b" "$c" "$d"; do
    [ "$((10#$o))" -le 255 ] || return 1
  done
  (( 10#$a == 0 || 10#$a == 10 || 10#$a == 127 || 10#$a >= 224 )) && return 1
  (( 10#$a == 100 && 10#$b >= 64 && 10#$b <= 127 )) && return 1
  (( 10#$a == 169 && 10#$b == 254 )) && return 1
  (( 10#$a == 172 && 10#$b >= 16 && 10#$b <= 31 )) && return 1
  (( 10#$a == 192 && 10#$b == 168 )) && return 1
  (( 10#$a == 192 && 10#$b == 0 && (10#$c == 0 || 10#$c == 2) )) && return 1
  (( 10#$a == 198 && (10#$b == 18 || 10#$b == 19) )) && return 1
  (( 10#$a == 198 && 10#$b == 51 && 10#$c == 100 )) && return 1
  (( 10#$a == 203 && 10#$b == 0 && 10#$c == 113 )) && return 1
  return 0
}

case "$PEER" in
  "") die "PEER is not set: export PEER=<remote tunlion device name>" ;;
  [!A-Za-z0-9]*|*[!A-Za-z0-9._-]*) die "PEER='$PEER' is not a plain device name" ;;
esac
case "$SSH_TARGET" in
  "") die "SSH_TARGET is not set: export SSH_TARGET=<user@host>" ;;
  [!A-Za-z0-9]*|*[!A-Za-z0-9._@:-]*) die "SSH_TARGET='$SSH_TARGET' is not a user@host target" ;;
esac

# This host's own external IP: a tunnel whose remote is SELF is the #9
# self-connect trap, not a success. An explicit SELF_IP wins; otherwise the
# lookup must succeed over HTTPS and answer with a public IPv4.
if [ -z "${SELF_IP:-}" ]; then
  SELF_IP=$(curl -fsS --proto '=https' --max-time 10 --max-filesize 64 \
                 https://api.ipify.org 2>/dev/null) || SELF_IP=""
fi
is_public_ipv4 "$SELF_IP" || \
  die "need this host's public IPv4: set SELF_IP=<public IPv4> or allow https://api.ipify.org (got '${SELF_IP:-<empty>}')"

kill_tunlion() {
  python3 - <<'PY'
import os, glob
me = os.getpid()
for c in glob.glob('/proc/[0-9]*/cmdline'):
    try: cmd = open(c, 'rb').read().decode('latin1')
    except Exception: continue
    pid = int(c.split('/')[2])
    if pid != me and '/.local/bin/tunlion' in cmd and 'app.py' not in cmd:
        try: os.kill(pid, 9)
        except Exception: pass
PY
  rm -f /root/.config/tunlion/*.lock /root/.config/tunlion/daemon.* /root/.config/tunlion/up.pid 2>/dev/null
}

rebuild() {
  echo "== rebuild =="
  ( cd "$ROOT/cli" && cargo build --release 2>&1 | grep -E "Finished|error" | tail -1 )
  cp "$ROOT/cli/target/release/tunlion" "$BIN"
  echo "installed: $("$BIN" --version 2>/dev/null | head -1)"
}

start_up() {  # $1 = log file
  kill_tunlion; sleep 2
  rm -f "$1"
  nohup env TUNLION_L2=1 "$BIN" up >"$1" 2>&1 & disown
  for i in $(seq 1 25); do grep -qiE "trusted devices" "$1" 2>/dev/null && return 0; sleep 1; done
  echo "!! up failed to start: $(grep -ivE '█|▀|▄' "$1" | tail -1)"; return 1
}

tunnel_ok() {  # $1 = log file
  grep -q "tunnel up\|SSH-2" "$1" && ! grep -Fq -e "remote=$SELF_IP" -e "remote=127." "$1"
}

netcat_once() {  # returns 0 on connect
  echo | timeout 16 "$BIN" netcat "$PEER" 22 >/tmp/rt-nc.log 2>&1
  tunnel_ok /tmp/rt-nc.log
}

scenario_repeat() {  # $1 = count — flakiness check
  echo "== scenario: $1x sequential netcat (flakiness) =="
  start_up /tmp/rt-up.log || return 1
  sleep 3
  local ok=0
  for n in $(seq 1 "$1"); do
    if netcat_once; then ok=$((ok+1)); printf "."; else printf "x"; fi
    sleep 1
  done
  echo ""
  echo "  RESULT single-connect: $ok/$1 $([ "$ok" -eq "$1" ] && echo PASS || echo FAIL)"
  kill_tunlion
  [ "$ok" -eq "$1" ]
}

STUDIO="tailscale ssh $SSH_TARGET"

# -x: match the process NAME only. A -f pattern would match the tailscale ssh
# wrapper's own embedded command line and kill the session mid-flight (255).
studio_up_restart() {
  $STUDIO "bash -c 'pkill -9 -x tunlion; sleep 1; rm -f /tmp/fil-up.log \$HOME/.config/tunlion/*.lock; setsid nohup env TUNLION_L2=1 \$HOME/.local/bin/tunlion up >/tmp/fil-up.log 2>&1 </dev/null & sleep 5; pgrep -x tunlion | wc -l'" 2>/dev/null | tail -1
}

studio_up_kill() {
  $STUDIO "bash -c 'pkill -9 -x tunlion; sleep 1'" >/dev/null 2>&1
}

scenario_ghost() {  # connect with a freshly killed netcat's sid still on the channel
  echo "== scenario: ghost (SIGKILL'd netcat litters the channel, then connect) =="
  start_up /tmp/rt-up.log || return 1
  sleep 3
  local ok=0
  for n in 1 2 3; do
    timeout -s KILL 3 "$BIN" netcat "$PEER" 22 >/dev/null 2>&1  # dies mid-handshake -> ghost sid
    if netcat_once; then ok=$((ok+1)); printf "."; else printf "x"; fi
  done
  echo ""
  echo "  RESULT ghost: $ok/3 $([ $ok -eq 3 ] && echo PASS || echo FAIL)"
  kill_tunlion
  [ $ok -eq 3 ]
}

scenario_multi() {  # two initiators at once; both must tunnel
  echo "== scenario: multi-client (2 simultaneous netcats) =="
  start_up /tmp/rt-up.log || return 1
  sleep 3
  ( echo | timeout 25 "$BIN" netcat "$PEER" 22 >/tmp/rt-nc1.log 2>&1 ) &
  local p1=$!
  ( echo | timeout 25 "$BIN" netcat "$PEER" 22 >/tmp/rt-nc2.log 2>&1 ) &
  local p2=$!
  wait $p1 $p2
  local ok=0
  tunnel_ok /tmp/rt-nc1.log && ok=$((ok+1))
  tunnel_ok /tmp/rt-nc2.log && ok=$((ok+1))
  echo "  RESULT multi: $ok/2 $([ $ok -eq 2 ] && echo PASS || echo FAIL)"
  kill_tunlion
  [ $ok -eq 2 ]
}

scenario_latejoin() {  # initiator first, acceptor comes up late
  echo "== scenario: late-join (netcat waits, peer up starts 6s later) =="
  start_up /tmp/rt-up.log || return 1
  studio_up_kill
  ( echo | timeout 40 "$BIN" netcat "$PEER" 22 >/tmp/rt-nc.log 2>&1 ) &
  local ncpid=$!
  sleep 6
  studio_up_restart >/dev/null
  wait $ncpid
  if tunnel_ok /tmp/rt-nc.log; then
    echo "  RESULT late-join: PASS"; kill_tunlion; return 0
  fi
  echo "  RESULT late-join: FAIL"; kill_tunlion; return 1
}

scenario_suite() {
  local fails=0
  scenario_repeat "${1:-10}" || fails=$((fails+1))
  scenario_ghost   || fails=$((fails+1))
  scenario_multi   || fails=$((fails+1))
  scenario_latejoin || fails=$((fails+1))
  echo ""
  if [ $fails -eq 0 ]; then echo "== SUITE: ALL PASS =="; else echo "== SUITE: $fails scenario(s) FAILED =="; fi
  return $fails
}

case "${1:-all}" in
  rebuild) rebuild ;;
  repeat)  rebuild; scenario_repeat "${2:-10}" ;;
  noredeploy) scenario_repeat "${2:-10}" ;;  # skip rebuild, test current binary
  ghost)   scenario_ghost ;;
  multi)   scenario_multi ;;
  latejoin) scenario_latejoin ;;
  suite)   scenario_suite "${2:-10}" ;;      # full PASS/FAIL gate, current binary
  all)     rebuild; scenario_repeat "${2:-10}" ;;
esac
