#!/usr/bin/env bash
# `tunlion ssh` is reliable between two of the owner's devices: the path the
# owner uses (a member with no pairing reaches another device over the link
# its own daemon holds), run many times warm and right after a daemon start,
# over a direct link or over a TURN relay. Counts and timings are printed;
# every failure is a gate failure with its stderr shown.
#
#   TUNLION_BIN=/path/to/tunlion TUNLION_TEST_VENV=/path/to/venv/bin/python \
#     VARIANT=direct ./ssh-reliability-gates.sh
#   (VARIANT=relayed needs coturn (`turnserver`) and the `--features test-hooks`
#   binary; WARM_N and COLD_N set the run counts, 50 and 10 by default)
#
# Topology: owner alpha (`tunlion up`, its ssh host key reported through
# TUNLION_SSH_HOSTKEY, HOME sandboxed) and member bravo, enrolled by the
# owner with a shell grant. A throwaway sshd on 127.0.0.1 serves alpha's
# reported host key and authorizes the user's own key, served by the user's
# own ssh-agent (tunlion installs no key). bravo runs
# `tunlion ssh <alpha's address> -- true`. Without root there is no overlay,
# so ssh rides the L2 tunnel: the `tunlion nc` ProxyCommand over bravo's
# daemon link, the same path `ssh build-1` takes from dovm.
#
# Gates:
#   W  WARM_N runs with bravo's daemon holding its link: every run exits 0
#   C  COLD_N runs, each right after bravo's daemon starts (its control
#      socket answers, no link yet): every run exits 0. Odd runs start with
#      the ssh pin cache cleared (the bootstrap runs), even runs keep it (the
#      data link opens at once).
#   N  no run prints a device's key name where it should say a name (no
#      "<key> -> <key>" resolution line on stderr)
#   R  relayed only: the link bravo holds to alpha is route=webrtc and coturn
#      logged an ALLOCATE success; otherwise the gate refuses (exit 3)
#   R2 relayed only: every ssh data link bravo's daemon placed (its
#      `warm-open ... placed on` line) was on a route=webrtc link
#
# Exit 0 all passed, 1 a gate failed, 2 setup failed, 3 refused.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/../target/release/tunlion}"
PYV="${TUNLION_TEST_VENV:-python3}"
VARIANT=${VARIANT:-direct}
WARM_N=${WARM_N:-50}
COLD_N=${COLD_N:-10}
free_port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
PORT=${PORT:-$(free_port)}
SERVER="http://127.0.0.1:$PORT"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-ssh-rel.XXXXXX")"
DA="$WORK/alpha"

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
KNOWN_RED_ALLOW=()
refuse() { echo "REFUSED: $1"; exit 3; }

case "$VARIANT" in
  direct) ;;
  relayed) command -v turnserver >/dev/null || refuse "VARIANT=relayed needs coturn (turnserver)" ;;
  *) echo "setup: VARIANT is direct or relayed, got '$VARIANT'"; exit 2 ;;
esac
for t in ssh sshd ssh-agent ssh-keygen python3; do
  command -v "$t" >/dev/null || [ -x "/usr/sbin/$t" ] || refuse "needs $t"
done
SSHD_BIN=$(command -v sshd || echo /usr/sbin/sshd)

# ------------------------------------------------------------ the relay --
LINK_ENV=()
if [ "$VARIANT" = relayed ]; then
  TURN_PORT=$(free_port)
  TURN_USER=tlrelay
  TURN_PASS="$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  turnserver -n --log-file=stdout --simple-log -v \
    --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 --listening-port="$TURN_PORT" \
    --min-port=49200 --max-port=49400 --realm=tunlion.test --lt-cred-mech --no-tls --no-dtls \
    --allow-loopback-peers --user="$TURN_USER:$TURN_PASS" --no-cli \
    --pidfile="$WORK/turnserver.pid" --userdb="$WORK/turndb" >"$WORK/coturn.log" 2>&1 &
  FIX_PIDS+=($!)
  wait_log "$WORK/coturn.log" 1 "UDP listener opened on: 127\.0\.0\.1:$TURN_PORT" 20 \
    || refuse "coturn did not open its listener: $(tail -5 "$WORK/coturn.log" | tr '\n' ' ')"
  # The backend hands these to every device as its ICE servers.
  export FIL_ICE_SERVERS="[{\"urls\":\"stun:127.0.0.1:$TURN_PORT\"},{\"urls\":\"turn:127.0.0.1:$TURN_PORT?transport=udp\",\"username\":\"$TURN_USER\",\"credential\":\"$TURN_PASS\"}]"
  # Every rung but the relay is off: WebRTC relay-only, no direct QUIC, no
  # hole punching, no local discovery (a LAN link would carry it otherwise).
  LINK_ENV=(TUNLION_TEST_WEBRTC_RELAY_ONLY=1 TUNLION_TEST_NO_DIRECT=1 TUNLION_DIRECT_TEST_BLOCK=1 TUNLION_HOLEPUNCH=0
            TUNLION_TRANSPORTS=direct,relay)
fi

# ------------------------------------------------------------ the sshd --
SSHD="$WORK/sshd"; mkdir -p "$SSHD"
SSHD_PORT=$(free_port)
ssh-keygen -q -t ed25519 -f "$SSHD/hostkey" -N ""
USERNAME=$(id -un)
AHOME="$WORK/home-alpha"; BHOME="$WORK/home-bravo"
mkdir -p "$AHOME/.ssh" "$BHOME"; chmod 700 "$AHOME/.ssh"
ssh-keygen -q -t ed25519 -f "$WORK/userkey" -N "" -C "the-users-own-key"
eval "$(ssh-agent -s)" >/dev/null
FIX_PIDS+=("$SSH_AGENT_PID")
ssh-add -q "$WORK/userkey" 2>/dev/null
AK="$AHOME/.ssh/authorized_keys"
cat "$WORK/userkey.pub" >"$AK"; chmod 600 "$AK"
cat >"$SSHD/sshd_config" <<CFG
Port $SSHD_PORT
ListenAddress 127.0.0.1
HostKey $SSHD/hostkey
PidFile $SSHD/sshd.pid
AuthorizedKeysFile $AK
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
StrictModes no
MaxStartups 100:30:200
LogLevel VERBOSE
CFG
"$SSHD_BIN" -f "$SSHD/sshd_config" -E "$SSHD/sshd.log" -D &
FIX_PIDS+=($!)
wait_log "$SSHD/sshd.log" 1 "Server listening on 127\.0\.0\.1 port $SSHD_PORT" 20 \
  || { echo "setup: sshd did not listen"; cat "$SSHD/sshd.log"; exit 2; }

# ------------------------------------------------------------ the fleet --
start_backend
init_owner "$DA"
# Both daemons take the variant's transports.
[ ${#LINK_ENV[@]} -gt 0 ] && export "${LINK_ENV[@]}"
# alpha reports the throwaway sshd's host key and serves as this account.
HOME="$AHOME" USER="$USERNAME" TUNLION_SSH_HOSTKEY="$SSHD/hostkey.pub" ACCEPTOR_LOG=debug start_acceptor "$DA"
enroll_delegate bravo --allow shell
# By the name its owner gave it, as a person types it.
ALPHA=alpha

B_ENV=(env HOME="$BHOME" TUNLION_CONFIG_DIR="$WORK/bravo" SSH_AUTH_SOCK="$SSH_AUTH_SOCK"
       TUNLION_SSH_PORT="$SSHD_PORT" TUNLION_SSH_USER="$USERNAME")
UPB=0
start_bravo() {
  UPB=$((UPB + 1))
  env HOME="$BHOME" TUNLION_CONFIG_DIR="$WORK/bravo" TUNLION_LOG=debug \
    "$BIN" --server "$SERVER" up --dir "$WORK/bravo-drop" >"$WORK/up-bravo.$UPB.log" 2>&1 &
  BRAVO_PID=$!
  FIX_PIDS+=("$BRAVO_PID")
}
stop_bravo() {
  kill "$BRAVO_PID" 2>/dev/null
  wait "$BRAVO_PID" 2>/dev/null
}
# bravo's daemon serves: its banner is said only once its control socket
# accepts (it may hold no link yet).
control_answers() {
  wait_log "$WORK/up-bravo.$UPB.log" 1 'tunlion up, [0-9]+ known device' 20
}
# bravo's daemon holds its link to alpha.
link_held() {
  local log="$WORK/up-bravo.$UPB.log"
  if [ "$VARIANT" = direct ]; then
    "${B_ENV[@]}" "$BIN" reach "$ALPHA" --until-direct --timeout 45 >/dev/null 2>&1
  else
    wait_log "$log" 1 'link opened' 90
  fi
}

start_bravo
control_answers || fixture_die "setup: bravo's daemon never answered its control socket"
link_held || fixture_die "setup: bravo's daemon holds no link to alpha: $(tail -3 "$WORK/up-bravo.$UPB.log" | tr '\n' ' ')"
"${B_ENV[@]}" "$BIN" exec "$ALPHA" -- true </dev/null >/dev/null 2>"$WORK/first.err" \
  || fixture_die "setup: the first exec bravo -> alpha failed: $(cat "$WORK/first.err")"

if [ "$VARIANT" = relayed ]; then
  say R
  route=$(grep -aE 'link opened' "$WORK/up-bravo.$UPB.log" | tail -1)
  echo "## bravo's link: $route"
  case "$route" in *webrtc*) ;; *) refuse "bravo's link to alpha is not over WebRTC: $route" ;; esac
  grep -Eqi 'ALLOCATE.*success' "$WORK/coturn.log" || refuse "coturn logged no ALLOCATE success"
  ok "R: the link rides the TURN relay"
fi
# Relayed: every stream bravo's daemon placed for ssh rode a WebRTC (relayed) link.
placed_off_relay() {
  [ "$VARIANT" = relayed ] || return 1
  grep -ahE 'warm-open: .* placed on' "$WORK"/up-bravo.*.log | grep -v 'route=webrtc' | head -3 | grep .
}

# One `tunlion ssh`: prints "<rc> <ms>" and keeps its stderr as $WORK/ssh.<tag>.err.
one_ssh() {
  local tag=$1 t0 t1 rc
  t0=$(date +%s%N)
  timeout 90 "${B_ENV[@]}" "$BIN" --server "$SERVER" ssh "$ALPHA" -- true </dev/null >/dev/null 2>"$WORK/ssh.$tag.err"
  rc=$?
  t1=$(date +%s%N)
  echo "$rc $(( (t1 - t0) / 1000000 ))"
}
stats() {  # stdin: one ms value per line
  python3 -c 'import sys
v=sorted(int(x) for x in sys.stdin.read().split())
if not v: print("n=0"); sys.exit()
p=lambda q: v[min(len(v)-1, int(round(q*(len(v)-1))))]
print(f"n={len(v)} p50={p(0.5)}ms p95={p(0.95)}ms min={v[0]}ms max={v[-1]}ms")'
}
key_lines() {  # a resolution line that names a key, not a device
  grep -aE '[0-9a-f]{20} (→|->) [0-9a-f]{20}' "$@" 2>/dev/null | head -3
}

# ------------------------------------------------------------ W: warm --
say "W ($VARIANT, $WARM_N warm runs)"
: >"$WORK/warm.times"; warm_ok=0; warm_bad=()
for ((i = 1; i <= WARM_N; i++)); do
  read -r rc ms < <(one_ssh "w$i")
  if [ "$rc" = 0 ]; then warm_ok=$((warm_ok + 1)); echo "$ms" >>"$WORK/warm.times"
  else warm_bad+=("w$i rc=$rc ${ms}ms: $(tr '\n' ' ' <"$WORK/ssh.w$i.err" | head -c 400)"); fi
done
echo "## warm: $warm_ok/$WARM_N succeeded; $(stats <"$WORK/warm.times")"
for b in ${warm_bad[@]+"${warm_bad[@]}"}; do echo "##   $b"; done
[ "$warm_ok" = "$WARM_N" ] && ok "W: $WARM_N/$WARM_N warm runs" || bad "W: $warm_ok/$WARM_N warm runs"

# ------------------------------------------------------------ C: cold --
say "C ($VARIANT, $COLD_N runs right after bravo's daemon starts)"
: >"$WORK/cold.times"; : >"$WORK/cold-fresh.times"; cold_ok=0; cold_bad=()
for ((i = 1; i <= COLD_N; i++)); do
  stop_bravo
  if [ $((i % 2)) = 1 ]; then rm -f "$WORK/bravo/ssh/bootstrap-cache.json" "$WORK/bravo/ssh/known_hosts"; fi
  start_bravo
  control_answers || { cold_bad+=("c$i: the daemon never answered"); continue; }
  read -r rc ms < <(one_ssh "c$i")
  if [ "$rc" = 0 ]; then
    cold_ok=$((cold_ok + 1))
    if [ $((i % 2)) = 1 ]; then echo "$ms" >>"$WORK/cold-fresh.times"; else echo "$ms" >>"$WORK/cold.times"; fi
  else cold_bad+=("c$i rc=$rc ${ms}ms: $(tr '\n' ' ' <"$WORK/ssh.c$i.err" | head -c 400)"); fi
done
echo "## cold: $cold_ok/$COLD_N succeeded"
echo "##   pin cache cleared (bootstrap runs): $(stats <"$WORK/cold-fresh.times")"
echo "##   pin cache kept (data link at once): $(stats <"$WORK/cold.times")"
for b in ${cold_bad[@]+"${cold_bad[@]}"}; do echo "##   $b"; done
[ "$cold_ok" = "$COLD_N" ] && ok "C: $COLD_N/$COLD_N cold runs" || bad "C: $cold_ok/$COLD_N cold runs"

if [ "$VARIANT" = relayed ]; then
  say "R2 (every ssh data link rode the relay)"
  off=$(placed_off_relay)
  [ -z "$off" ] && ok "R2: every data link was placed on route=webrtc ($(cat "$WORK"/up-bravo.*.log | grep -acE 'warm-open: .* placed on') placed)" || bad "R2: a data link rode another route: $off"
fi

# ------------------------------------------------------------ N: names --
say N
named=$(key_lines "$WORK"/ssh.*.err)
[ -z "$named" ] && ok "N: no run printed a key name as a device" || bad "N: a key name where a device name belongs: $named"

echo
echo "ssh-reliability ($VARIANT): $PASS passed, $FAIL failed${FAILED:+ (${FAILED# })}"
[ "$FAIL" = 0 ]
