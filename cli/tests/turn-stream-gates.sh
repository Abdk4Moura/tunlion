#!/usr/bin/env bash
# E2E: the CLI relays over TURN-over-TCP and TURN-over-TLS(443) when UDP is
# blocked, and still uses UDP when UDP works.
#
# A real CLI runs inside a network namespace whose OUTPUT chain drops every UDP
# packet (and, in the strict cell, every TCP packet not to port 443). Its peer
# is a CLI or a real headless Chromium on the unblocked host. Both talk to the
# real signaling server and the TURN servers it hands out (`/api/config`
# mints short-lived TURN credentials per fetch; nothing long-lived is used or
# copied here).
#
#   ns 10.214.<n>.2 --veth-- host 10.214.<n>.1 --MASQUERADE--> internet
#
# Every claim is read off an instrument, not inferred from success:
#   - the ns firewall's per-endpoint counters (new TCP connections to each TURN
#     TCP/TLS endpoint, UDP packets dropped, UDP packets to each TURN UDP port);
#   - the sender's own route line ("route: relay (TURN over tcp|tls|udp)");
#   - the bytes: sha256 of what landed equals sha256 of what was sent.
#
# Cells:
#   C1 tcp      CLI->CLI      UDP dropped              relay over TCP, no TLS dialled
#   C2 tcp      CLI->browser  UDP dropped              relay over TCP
#   C3 tls443   CLI->CLI      UDP dropped, TCP!=443    relay over TLS 443
#   C4 tls443   CLI->browser  UDP dropped, TCP!=443    relay over TLS 443
#   C5 open     CLI->CLI      nothing blocked          direct; no TURN stream dialled
#   C6 open     CLI->CLI      nothing blocked, --relay relay over UDP; no TURN stream dialled
#   C7 timing   open --relay, bridge on vs TUNLION_TURN_STREAM=0, K runs each:
#               the link phase within 1000 ms; the data phase off the bridges
#   C8 tcp      CLI->browser  UDP dropped              ICE restarts mid-transfer
#   C9 tls443   CLI->browser  UDP dropped, TCP!=443    ICE restarts mid-transfer
#
# C8/C9 send a big file with the browser's upgrade prober due 1.5 s after the
# relay route (?upgradefirstms=1500), and the browser itself calls restartIce()
# on the live link twice mid-transfer. C8 (RESTART_MIB, default 80 MiB)
# restarts at 40% and 80%. In C9 the CLI is still gathering for ~10 s (its
# blocked TCP/TLS dials time out), so it sends RESTART_MIB_TLS (default 240)
# MiB and restarts 2 s into the transfer (held by the CLI until its gathering
# ends) and again 16 s in (after it), or at 85% if that comes first: a fast
# link finishes 240 MiB in under 16 s, and 85% of it is still past gathering. Each
# asserts the bytes, that the prober never restarted ICE under the transfer
# (it waits for idle), and that a forced restart reached the CLI (a second ICE
# gathering round after connect): a restart that happens is survived.
#   C12 tcp     CLI->browser  UDP dropped              a forced same-link resume
#   C10 tcp     browser shell on a CLI `up` (desktop width)   ICE restarts, shell open
#   C11 tcp     the same at phone width (Pixel 7 emulation)
#
# C12 sends RESTART_MIB MiB; at 50% the browser asks the sender, on the same
# link, to stream again from 25% (what it does after a gap or a short
# file-end), while the first stream is still running. It asserts the bytes,
# that the sender resumed on the same link (no rebuild), that the browser
# dropped the overlap (placement by offset was exercised), and that the
# overlap stayed under half the file: the resumed stream replaced the running
# one (two streams would overlap by about three quarters). A run in which the
# resume did not happen fails as NOT EXERCISED. The page sends that file-accept
# itself, so C12 skips the browser's own re-request wiring (gapAt and
# awaitingRestream in webrtc.js); only their pure functions are unit-tested.
#
# C10/C11: the README demo inside the ns: the CLI runs `tunlion add --allow
# shell --expires 10m` (in a pty, as a person would), the browser enters the
# printed code, accepts the shared scope and opens the live shell over the
# TURN/TCP relay. With the prober due at 1.5 s, the browser restarts ICE twice
# with the shell open; after each, a command must answer from the SAME shell
# session (a variable set before the restarts), the prober must not have
# restarted ICE, and the CLI must not have rebuilt the link.
# Requires: passwordless sudo, ip, iptables, python3, getent, node with
# playwright + chromium (cli/tests: npm ci && npx playwright install chromium).
# Refuses (exit 2) when one is missing; never skips a cell silently.
# Honors TUNLION_BIN, TUNLION_SERVER, TUNLION_APP, TURN_GATE_EVIDENCE, TURN_GATE_K,
# TURN_GATE_CELLS (space-separated subset, e.g. "C1 C3"), TURN_GATE_APP_DIST (a
# frontend build served under TUNLION_APP's origin, so the browser cells test
# this tree's frontend), RESTART_MIB.

set -uo pipefail
exec 3>&- 2>/dev/null || true
HERE="$(cd "$(dirname "$0")" && pwd)"

wait_bounded() {
  local pid="$1" end=$((SECONDS + $2))
  while [ "$SECONDS" -lt "$end" ]; do
    kill -0 "$pid" 2>/dev/null || { wait "$pid"; return $?; }
    # allowance: time (the sampling period of a wall-clock bound)
    sleep 0.25
  done
  kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; return 124
}

# The bytes the browser has received on its file channel: the largest count in
# its "[stats ...]" lines (TSG_STATS), empty before the first.
rx_of() { grep -oE 'dc\[tunlion:open\]=tx[0-9]+/rx[0-9]+' "$1" 2>/dev/null | sed 's/.*rx//' | sort -n | tail -1; }

# wait_progress PID LOG STALL: wait for the sender PID while the transfer the
# browser logs in LOG keeps moving. Returns the sender's status, or 125 once no
# new file data (64 KiB: more than the control frames a stopped stream still
# carries) reached the browser for STALL seconds (STALLED_AT is then the bytes
# it had; the caller stops the sender). A restart cell asserts that ICE
# restarts are survived: the failure it looks for is a transfer that STOPS. A
# wall-clock bound instead failed C9 on 2ca529010 while every second of it was
# moving 1.3 to 1.8 MB: the public TURN relay ran at 1.5 MiB/s that run (every
# relayed cell did, the UDP ones that never touch a bridge included), and
# 240 MiB at 1.5 MiB/s is 169 s against a 150 s bound.
STALLED_AT=0
wait_progress() {
  local pid="$1" log="$2" stall="$3" last=0 since=$SECONDS rx
  while kill -0 "$pid" 2>/dev/null; do
    rx=$(rx_of "$log"); rx=${rx:-0}
    if [ "$rx" -ge $((last + 65536)) ]; then last=$rx; since=$SECONDS
    elif [ $((SECONDS - since)) -ge "$stall" ]; then STALLED_AT=$last; return 125; fi
    # allowance: time (the sampling period of a watch whose verdict is a span of time)
    sleep 0.25
  done
  wait "$pid"
}

# --self-test-waits: the two waits above against a fake sender and a fake
# browser log; needs nothing the gate itself needs (no sudo, no binary).
if [ "${1:-}" = --self-test-waits ]; then
  T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT; st_fail=0
  feed() { # feed LOG STEPS: one stats line every 0.3 s, rx growing, STEPS lines
    local i=0
    while [ "$i" -lt "$2" ]; do
      i=$((i + 1)); echo "[stats t] x dc[tunlion:open]=tx1/rx$((i * 100000)) buf=0" >>"$1"
      # allowance: time (a fake transfer paced in time is the input under test)
      sleep 0.3
    done; }
  # 1. A sender slower than a wall bound but always moving: the bound kills it,
  #    the progress wait lets it finish.
  : >"$T/a.log"; feed "$T/a.log" 12 & sleep 3.6 & p=$!
  wait_bounded "$p" 2; rc=$?
  [ "$rc" = 124 ] && echo "ok: a wall bound fails a moving transfer that outlasts it (rc=$rc)" || { echo "FAIL: wall bound rc=$rc"; st_fail=1; }
  wait
  : >"$T/b.log"; feed "$T/b.log" 12 & sleep 3.6 & p=$!
  wait_progress "$p" "$T/b.log" 2; rc=$?
  [ "$rc" = 0 ] && echo "ok: the progress wait lets a moving transfer finish (rc=$rc)" || { echo "FAIL: progress wait rc=$rc on a moving transfer"; st_fail=1; }
  wait
  # 2. A transfer that stops: the progress wait names it a stall, at the bytes it had.
  : >"$T/c.log"; feed "$T/c.log" 3 & sleep 30 & p=$!
  t0=$SECONDS; wait_progress "$p" "$T/c.log" 2; rc=$?; took=$((SECONDS - t0)); kill "$p" 2>/dev/null
  [ "$rc" = 125 ] && [ "$STALLED_AT" = 300000 ] && [ "$took" -le 5 ] \
    && echo "ok: a stopped transfer is a stall after the bound (rc=$rc at $STALLED_AT bytes, ${took}s)" \
    || { echo "FAIL: stopped transfer rc=$rc at=$STALLED_AT took=${took}s"; st_fail=1; }
  wait 2>/dev/null
  exit $st_fail
fi
BIN="${TUNLION_BIN:?set TUNLION_BIN to the tunlion binary under test}"
SERVER="${TUNLION_SERVER:-https://api.tunlion.autumated.com}"
APP="${TUNLION_APP:-https://tunlion.autumated.com}"
K="${TURN_GATE_K:-3}"
CELLS="${TURN_GATE_CELLS:-}"; [ -n "$CELLS" ] || CELLS="C1 C2 C3 C4 C5 C6 C7 C8 C9 C10 C11 C12"
# C8/C9 are judged against the same run's UDP relay (C6, C7): selecting one
# selects C6 too, so the reference is never missing.
case " $CELLS " in *" C8 "*|*" C9 "*) case " $CELLS " in *" C6 "*|*" C7 "*) ;; *) CELLS="$CELLS C6" ;; esac ;; esac
APP_DIST="${TURN_GATE_APP_DIST:-}"
RESTART_MIB="${RESTART_MIB:-80}"
RESTART_MIB_TLS="${RESTART_MIB_TLS:-240}"
# A restart cell fails as stalled when no byte reaches the browser for this long.
STALL_S="${TURN_GATE_STALL_S:-30}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/turn-stream.XXXXXX")"
EVID="${TURN_GATE_EVIDENCE:-$WORK/evidence}"
mkdir -p "$EVID"
ME="$(id -un)"

PASS=0; FAIL=0; FAILED=""
say() { printf '\n== %s ==\n' "$*" | tee -a "$EVID/summary.txt"; }
ok()  { echo "PASS: $1" | tee -a "$EVID/summary.txt"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1" | tee -a "$EVID/summary.txt"; FAIL=$((FAIL+1)); FAILED="$FAILED $2"; }
note() { echo "  $1" | tee -a "$EVID/summary.txt"; }

run_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo -n "$@"; fi; }

SUF="$(printf '%02x' $((BASHPID % 200 + 20)))"
NET="10.214.$((BASHPID % 200 + 20))"
NS="tsg${SUF}"
H_IF="tsh${SUF}"
N_IF="tsn${SUF}"
PIDS=()
# Everything still running in the namespace (a `sudo -u` wrapper's pid is not
# the process it started).
ns_kill_all() {
  local p
  for p in $(run_root ip netns pids "$NS" 2>/dev/null); do run_root kill "$p" 2>/dev/null || true; done
  sleep 1
  for p in $(run_root ip netns pids "$NS" 2>/dev/null); do run_root kill -9 "$p" 2>/dev/null || true; done
}
cleanup() {
  local p
  ns_kill_all
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  run_root iptables -D FORWARD -i "$H_IF" -j ACCEPT 2>/dev/null || true
  run_root iptables -D FORWARD -o "$H_IF" -j ACCEPT 2>/dev/null || true
  run_root iptables -t nat -D POSTROUTING -s "$NET.0/30" ! -o "$H_IF" -j MASQUERADE 2>/dev/null || true
  run_root ip netns del "$NS" 2>/dev/null || true
  run_root ip link del "$H_IF" 2>/dev/null || true
  run_root rm -rf "/etc/netns/$NS"
  rm -rf "$WORK/home-"* 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# ----------------------------------------------------------------- preflight
for cmd in ip iptables python3 getent sha256sum node; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "REFUSED: $cmd is required"; exit 2; }
done
[ -x "$BIN" ] || { echo "REFUSED: no tunlion binary at $BIN"; exit 2; }
if [ "$(id -u)" -ne 0 ]; then sudo -n true 2>/dev/null || { echo "REFUSED: passwordless sudo is required"; exit 2; }; fi
( cd "$HERE" && node -e 'require("playwright")' ) 2>/dev/null \
  || { echo "REFUSED: playwright missing (cd cli/tests && npm ci && npx playwright install chromium)"; exit 2; }

CFG_JSON="$(curl -fsS --max-time 10 "$SERVER/api/config")" || { echo "REFUSED: $SERVER/api/config unreachable"; exit 2; }
# Only the URL list is kept; the minted credentials are not written anywhere.
printf '%s' "$CFG_JSON" | python3 -c '
import json,sys
d=json.load(sys.stdin)
for s in d["iceServers"]:
    u=s["urls"]; u=[u] if isinstance(u,str) else u
    for x in u: print(x)' >"$EVID/ice-urls.txt"
note "ICE URLs handed out by $SERVER/api/config:"; sed 's/^/    /' "$EVID/ice-urls.txt" | tee -a "$EVID/summary.txt"

ip4() { getent ahostsv4 "$1" | awk 'NR==1{print $1}'; }
SRV_HOST="$(printf '%s' "$SERVER" | sed -E 's#^[a-z]+://([^/:]+).*#\1#')"
CF_HOST=turn.cloudflare.com
CO_TLS_HOST=turn.tunlion.autumated.com
SRV_IP="$(ip4 "$SRV_HOST")"; CF_IP="$(ip4 "$CF_HOST")"; CO_TLS_IP="$(ip4 "$CO_TLS_HOST")"
STUN_IP="$(ip4 stun.l.google.com)"
CO_UDP_IP="$(grep -oE '^turn:[0-9.]+:3478$' "$EVID/ice-urls.txt" | head -1 | sed -E 's/^turn:([0-9.]+):.*/\1/')"
for v in SRV_IP CF_IP CO_TLS_IP STUN_IP CO_UDP_IP; do
  [ -n "${!v}" ] || { echo "REFUSED: could not resolve $v"; exit 2; }
done
note "pinned: $SRV_HOST=$SRV_IP $CF_HOST=$CF_IP $CO_TLS_HOST=$CO_TLS_IP coturn-udp=$CO_UDP_IP"

# ------------------------------------------------------------------ topology
run_root ip netns add "$NS"
run_root ip -n "$NS" link set lo up
run_root ip link add "$H_IF" type veth peer name "$N_IF"
run_root ip link set "$N_IF" netns "$NS"
run_root ip addr add "$NET.1/30" dev "$H_IF"
run_root ip link set "$H_IF" up
run_root ip -n "$NS" addr add "$NET.2/30" dev "$N_IF"
run_root ip -n "$NS" link set "$N_IF" up
run_root ip -n "$NS" route add default via "$NET.1"
# IPv4 only, so the v4 rules below are the whole firewall: no link-local v6
# path to the host can carry the UDP this namespace is denied.
run_root ip netns exec "$NS" sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
run_root sysctl -q -w net.ipv4.ip_forward=1
run_root iptables -I FORWARD 1 -i "$H_IF" -j ACCEPT
run_root iptables -I FORWARD 1 -o "$H_IF" -j ACCEPT
run_root iptables -t nat -I POSTROUTING 1 -s "$NET.0/30" ! -o "$H_IF" -j MASQUERADE
# Names resolve from a pinned hosts file: DNS is UDP, and this namespace has
# none. The resolver points at a closed loopback port so any other lookup fails
# at once instead of hiding a UDP path.
run_root mkdir -p "/etc/netns/$NS"
printf '127.0.0.1 localhost\n%s %s\n%s %s\n%s %s\n%s stun.l.google.com\n' \
  "$SRV_IP" "$SRV_HOST" "$CF_IP" "$CF_HOST" "$CO_TLS_IP" "$CO_TLS_HOST" "$STUN_IP" \
  | run_root tee "/etc/netns/$NS/hosts" >/dev/null
printf 'nameserver 127.0.0.1\n' | run_root tee "/etc/netns/$NS/resolv.conf" >/dev/null
nsx() { run_root ip netns exec "$NS" "$@"; }

# TURN stream endpoints by class. Counted as NEW connections.
TCP_EPS="$CF_IP:3478 $CF_IP:80"
TLS_EPS="$CF_IP:5349 $CF_IP:443 $CO_TLS_IP:443"
UDP_EPS="$CO_UDP_IP:3478 $CF_IP:3478 $CF_IP:443"

firewall() { # mode: tcp | tls443 | open
  local mode="$1" ep
  nsx iptables -F OUTPUT
  nsx iptables -Z OUTPUT
  nsx iptables -A OUTPUT -o lo -j ACCEPT
  for ep in $TCP_EPS; do
    local verdict=ACCEPT; [ "$mode" = tls443 ] && verdict=DROP
    nsx iptables -A OUTPUT -p tcp -d "${ep%:*}" --dport "${ep#*:}" -m conntrack --ctstate NEW \
      -m comment --comment "tcp:$ep" -j "$verdict"
  done
  for ep in $TLS_EPS; do
    local verdict=ACCEPT; [ "$mode" = tls443 ] && [ "${ep#*:}" != 443 ] && verdict=DROP
    nsx iptables -A OUTPUT -p tcp -d "${ep%:*}" --dport "${ep#*:}" -m conntrack --ctstate NEW \
      -m comment --comment "tls:$ep" -j "$verdict"
  done
  # Count-only (no target): UDP reaching a TURN UDP port, before any drop.
  for ep in $UDP_EPS; do
    nsx iptables -A OUTPUT -p udp -d "${ep%:*}" --dport "${ep#*:}" -m comment --comment "udpturn:$ep"
  done
  case "$mode" in
    tcp)    nsx iptables -A OUTPUT -p udp -m comment --comment udpdrop -j DROP ;;
    tls443) nsx iptables -A OUTPUT -p udp -m comment --comment udpdrop -j DROP
            nsx iptables -A OUTPUT -p tcp ! --dport 443 -m comment --comment tcpdrop -j DROP ;;
    open)   : ;;
  esac
}
# Sum of packet counters for rules whose comment starts with $1.
counter() {
  nsx iptables -L OUTPUT -v -n -x | grep -F "/* $1" | awk '{s+=$1} END {print s+0}'
}
counters_dump() { nsx iptables -L OUTPUT -v -n -x >"$1"; }


# A pty driver for the interactive `tunlion add` picker (C10/C11): PTY_KEYS is
# a '|'-separated list of TEXT=>KEY steps, each sent once TEXT is on screen.
cat >"$WORK/ptydrive.py" <<'PY'
import os, pty, re, select, sys, time
log = open(sys.argv[1], 'wb'); cmd = sys.argv[2:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)
steps = [x.split('=>', 1) for x in os.environ.get('PTY_KEYS', '').split('|') if x]
strip = lambda b: re.sub(rb'\x1b\[[0-9;?]*[a-zA-Z]', b'', b)
screen, t0, i = b'', time.time(), 0
while time.time() - t0 < float(os.environ.get('PTY_BOUND', '120')):
    r, _, _ = select.select([fd], [], [], 0.05)
    if r:
        try:
            b = os.read(fd, 65536)
        except OSError:
            break
        if not b:
            break
        log.write(b); log.flush(); screen += b
    if i < len(steps) and steps[i][0].encode() in strip(screen):
        time.sleep(0.5); os.write(fd, steps[i][1].encode()); screen = b''; i += 1
PY

want_cell() { case " $CELLS " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
want_any() { local c; for c in "$@"; do want_cell "$c" && return 0; done; return 1; }

# ----------------------------------------------------------------- identities
mkid() {
  local dir="$1" name="$2"
  mkdir -p "$dir"
  timeout -k 5 60 env HOME="$dir" TUNLION_CONFIG_DIR="$dir" "$BIN" --server "$SERVER" setup --posture files --primary-device --name "$name" \
    --phrase-out "$dir.rec.txt" --yes >"$WORK/init-$name.log" 2>&1 \
    || { echo "REFUSED: setup $name failed"; tail -20 "$WORK/init-$name.log"; exit 2; }
}
S="$WORK/home-sender"; R="$WORK/home-receiver"
mkid "$S" turn-gate-sender
mkid "$R" turn-gate-receiver

PAY="$WORK/payload.bin"
head -c $((4 * 1024 * 1024 + 77)) /dev/urandom >"$PAY"
PAYHASH="$(sha256sum "$PAY" | cut -d' ' -f1)"
if want_any C8 C12; then
  BIG_PAY_C8="$WORK/big-c8/payload.bin"; mkdir -p "$WORK/big-c8"
  head -c $((RESTART_MIB * 1024 * 1024 + 77)) /dev/urandom >"$BIG_PAY_C8"
  BIG_HASH_C8="$(sha256sum "$BIG_PAY_C8" | cut -d' ' -f1)"
fi
if want_cell C9; then
  BIG_PAY_C9="$WORK/big-c9/payload.bin"; mkdir -p "$WORK/big-c9"
  head -c $((RESTART_MIB_TLS * 1024 * 1024 + 77)) /dev/urandom >"$BIG_PAY_C9"
  BIG_HASH_C9="$(sha256sum "$BIG_PAY_C9" | cut -d' ' -f1)"
fi


# Each line of the sender's log carries the wall-clock time it was written
# (UTC, ms), so its events line up with the browser's timestamped console.
stamp() { python3 -uc 'import sys,datetime
for l in sys.stdin: sys.stdout.write(datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S.%f")[:12]+" "+l)'; }

# send_in_ns LOGPREFIX ROOM [extra env/args...]: run the sender inside the ns
# as this user (never root: HOME and config are the scratch identity).
send_in_ns() {
  local log="$1" room="$2"; shift 2
  local envs=() args=() t0; t0="$(date +%s)"
  while [ $# -gt 0 ]; do case "$1" in *=*) envs+=("$1") ;; *) args+=("$1") ;; esac; shift; done
  nsx sudo -n -u "$ME" env HOME="$S" TUNLION_CONFIG_DIR="$S" TUNLION_NONINTERACTIVE=1 "${envs[@]}" \
    "$BIN" --server "$SERVER" send "$PAY" --room "$room" --timeout 90 -vv "${args[@]}" \
    </dev/null >"$log.out" 2> >(stamp >"$log.err")
  local rc=$?
  wait $! 2>/dev/null
  # wall-clock evidence: when the sender started and ended, so a red names the side that was late
  echo "sender_start=$t0 sender_end=$(date +%s) rc=$rc" >"$log.times"
  return $rc
}

# cli_transfer NAME [sender args/env...]: sets T_SRC T_RRC T_HASH LAST_SEND_MS.
LAST_SEND_MS=0; T_SRC=1; T_RRC=1; T_HASH=""
cli_transfer() {
  local name="$1"; shift
  local room="tsg-$name-$RANDOM$RANDOM" inbox="$WORK/inbox-$name"
  rm -rf "$inbox"; mkdir -p "$inbox"
  env HOME="$R" TUNLION_CONFIG_DIR="$R" TUNLION_NONINTERACTIVE=1 "$BIN" --server "$SERVER" receive \
    --room "$room" --yes --dir "$inbox" --timeout 150 -v </dev/null >"$EVID/$name-recv.out" 2>"$EVID/$name-recv.err" &
  local rpid=$!; PIDS+=("$rpid")
  sleep 3
  local t0 t1; t0=$(date +%s%3N)
  send_in_ns "$EVID/$name-send" "$room" "$@" &
  local spid=$!; PIDS+=("$spid")
  wait_bounded "$spid" 150; local src=$?
  t1=$(date +%s%3N); LAST_SEND_MS=$((t1 - t0))
  wait_bounded "$rpid" 30; local rrc=$?
  local got; got="$(find "$inbox" -type f -name 'payload.bin*' | head -1)"
  T_HASH=""; [ -n "$got" ] && T_HASH="$(sha256sum "$got" | cut -d' ' -f1)"
  T_SRC=$src; T_RRC=$rrc
}

# Each line of the sender's stamped log starts HH:MM:SS.mmm.
phase_ms() { # phase_ms LOG FROM_RE TO_RE: ms between the first lines matching each (FROM_RE '' = the first line)
  python3 - "$@" <<'PY'
import re, sys
log, a, b = sys.argv[1], sys.argv[2], sys.argv[3]
ts = lambda l: (lambda h, m, s: (int(h) * 3600 + int(m) * 60 + float(s)))(*re.match(r"(\d\d):(\d\d):(\d\d\.\d+) ", l).groups())
t0 = t1 = None
for l in open(log, errors="replace"):
    if not re.match(r"\d\d:\d\d:\d\d\.\d+ ", l): continue
    if t0 is None and (not a or re.search(a, l)): t0 = ts(l)
    elif t0 is not None and t1 is None and re.search(b, l): t1 = ts(l)
print(-1 if t0 is None or t1 is None else round(((t1 - t0) % 86400) * 1000))
PY
}

route_of() { grep -hoE 'route: [^[:cntrl:]]*' "$1" 2>/dev/null | sed -E 's/\x1b\[[0-9;]*m//g' | head -1; }

cli_cell() {
  local cell="$1" mode="$2" want="$3"; shift 3
  say "$cell: CLI (ns, $mode) -> CLI (host)"
  firewall "$mode"
  cli_transfer "$cell" "$@"
  local src=$T_SRC rrc=$T_RRC gothash=$T_HASH
  counters_dump "$EVID/$cell-counters.txt"
  local route; route="$(route_of "$EVID/$cell-send.err")"
  note "sender rc=$src receiver rc=$rrc wall=${LAST_SEND_MS}ms $route"
  note "counters: udpdrop=$(counter udpdrop) tcp=$(counter tcp:) tls=$(counter tls:) udpturn=$(counter udpturn:) tcpdrop=$(counter tcpdrop)"
  grep -hE 'TURN over|relay candidate' "$EVID/$cell-send.err" | sed 's/^/    /' | head -20 | tee -a "$EVID/summary.txt"
  if [ "$src" -eq 0 ] && [ "$gothash" = "$PAYHASH" ]; then
    ok "$cell: transfer delivered byte for byte (sha256 $PAYHASH)"
  else bad "$cell: transfer failed (send rc=$src recv rc=$rrc hash=${gothash:-none})" "$cell"; fi
  if grep -Eq "$want" <<<"$route"; then ok "$cell: sender route matches /$want/ ($route)"
  else bad "$cell: sender route '$route' does not match /$want/" "$cell"; fi
}

browser_cell() {
  local cell="$1" mode="$2" want="$3" query="${4:-}" force="${5:-}" resume="${6:-}"
  say "$cell: CLI (ns, $mode) -> Chromium (host)"
  firewall "$mode"
  local room="tsg-$cell-$RANDOM$RANDOM"
  ( cd "$HERE" && TSG_APP_DIST="$APP_DIST" TSG_FORCE_RESTARTS="$force" TSG_FORCE_RESUME="$resume" TSG_BROWSER_TRACE="${force:+1}${resume:+1}" TSG_STATS="${force:+1}${resume:+1}" \
      node turn-stream-browser.cjs "$APP/rooms/$room$query" "$WORK/dl-$cell" ) \
    >"$EVID/$cell-browser.log" 2>&1 &
  local bpid=$!; PIDS+=("$bpid")
  sleep 8
  send_in_ns "$EVID/$cell-send" "$room" &
  local spid=$!; PIDS+=("$spid")
  local src t0=$SECONDS
  if [ -n "$force$resume" ]; then
    # The big restart payloads: judged on progress, not on the relay's speed.
    wait_progress "$spid" "$EVID/$cell-browser.log" "$STALL_S"; src=$?
    if [ "$src" = 125 ]; then
      note "STALL: no file data reached the browser for ${STALL_S}s (it had ${STALLED_AT}); stopping the sender"
      kill "$spid" 2>/dev/null; ns_kill_all; wait "$spid" 2>/dev/null
    fi
  else
    wait_bounded "$spid" 150; src=$?
  fi
  note "sender wall $((SECONDS - t0))s"
  wait_bounded "$bpid" 60; local brc=$?
  counters_dump "$EVID/$cell-counters.txt"
  local route; route="$(route_of "$EVID/$cell-send.err")"
  local res; res="$(grep -h '^RESULT ' "$EVID/$cell-browser.log" | tail -1)"
  note "sender rc=$src browser rc=$brc $route"
  note "browser: ${res:-none}"
  note "counters: udpdrop=$(counter udpdrop) tcp=$(counter tcp:) tls=$(counter tls:) tcpdrop=$(counter tcpdrop)"
  if [ "$src" -eq 0 ] && [ "$brc" -eq 0 ] && grep -q "sha256=$PAYHASH" <<<"$res"; then
    ok "$cell: browser received byte for byte (sha256 $PAYHASH)"
  else bad "$cell: CLI->browser failed (send rc=$src browser rc=$brc)" "$cell"; tail -5 "$EVID/$cell-browser.log"; fi
  # The badge is watched from the start and logged when it shows; a browser
  # that timed out prints no RESULT, and C12 on 7ad46f091 read "no badge" off
  # a log that said "[pw] relay badge visible" two seconds in.
  if grep -q 'relay_badge=true' <<<"$res" || grep -q '^\[pw\] relay badge visible' "$EVID/$cell-browser.log"; then ok "$cell: browser shows the RELAY route badge"
  else bad "$cell: browser did not show the relay badge" "$cell"; fi
  if grep -Eq "$want" <<<"$route"; then ok "$cell: sender route matches /$want/ ($route)"
  else bad "$cell: sender route '$route' does not match /$want/" "$cell"; fi
}


assert_blocked_udp_tcp() { # cell: UDP was tried and dropped; TCP TURN carried it; TLS never dialled
  local c="$1"
  local d t s; d=$(counter udpdrop); t=$(counter tcp:); s=$(counter tls:)
  if [ "$d" -gt 0 ]; then ok "$c: UDP egress was attempted and dropped ($d packets): the block was real"
  else bad "$c: no UDP was dropped; the block was not exercised" "$c"; fi
  if [ "$t" -gt 0 ]; then ok "$c: $t new TCP connection(s) to TURN TCP endpoints"
  else bad "$c: no TCP connection to a TURN TCP endpoint" "$c"; fi
  if [ "$s" -eq 0 ]; then ok "$c: TLS was never dialled (TCP came first and sufficed)"
  else bad "$c: TLS was dialled ($s) although TCP worked" "$c"; fi
}
assert_blocked_tls() {
  local c="$1"
  local d t tl; d=$(counter udpdrop); t=$(counter tcp:)
  tl=$(nsx iptables -L OUTPUT -v -n -x | grep -F '/* tls:' | grep -F ':443 */' | grep -w ACCEPT | awk '{s+=$1} END {print s+0}')
  if [ "$d" -gt 0 ]; then ok "$c: UDP egress was attempted and dropped ($d packets)"
  else bad "$c: no UDP was dropped" "$c"; fi
  if [ "$t" -gt 0 ]; then ok "$c: TCP TURN was tried first and dropped ($t SYNs)"
  else bad "$c: TCP TURN was never tried before TLS" "$c"; fi
  if [ "$tl" -gt 0 ]; then ok "$c: $tl new TLS connection(s) to TURN on 443"
  else bad "$c: no TLS connection to TURN on 443" "$c"; fi
}
assert_no_stream() {
  local c="$1"
  local t s; t=$(counter tcp:); s=$(counter tls:)
  if [ "$t" -eq 0 ] && [ "$s" -eq 0 ]; then ok "$c: no TURN TCP/TLS connection was opened (tcp=$t tls=$s)"
  else bad "$c: UDP worked but TURN streams were dialled (tcp=$t tls=$s)" "$c"; fi
}

if want_cell C1; then cli_cell C1 tcp 'relay \(TURN over tcp\)'; assert_blocked_udp_tcp C1; fi
if want_cell C2; then browser_cell C2 tcp 'relay \(TURN over tcp\)'; assert_blocked_udp_tcp C2; fi
if want_cell C3; then cli_cell C3 tls443 'relay \(TURN over tls\)'; assert_blocked_tls C3; fi
if want_cell C4; then browser_cell C4 tls443 'relay \(TURN over tls\)'; assert_blocked_tls C4; fi
# A restart cell: the big payload, the prober due at 1.5 s, two forced
# restarts. browser_cell checks the bytes, the badge and the route.
declare -A RESTART_KIBS=()
restart_cell() {
  local cell="$1" mode="$2" want="$3" marks="$4"
  local pay="$PAY" hash="$PAYHASH" bp="BIG_PAY_$1" bh="BIG_HASH_$1"
  PAY="${!bp}"; PAYHASH="${!bh}"
  browser_cell "$cell" "$mode" "$want" '?test=1&upgradefirstms=1500' "$marks"
  PAY="$pay"; PAYHASH="$hash"
  local forced probed regather builds
  forced=$(grep -c '^\[pw\] forced restartIce at' "$EVID/$cell-browser.log")
  # Only restarts BEFORE the transfer completes count as "under the transfer": the
  # prober rightly fires once the link goes idle after the file is in.
  probed=$(sed '/\] info \[tunlion\] transfer complete /q' "$EVID/$cell-browser.log" | grep -c 'upgrade probe: restartIce')
  # Connected once, then a gathering round: the CLI's agent took a restart.
  regather=$(sed -n '/\[pc-state\] .* -> connected/,$p' "$EVID/$cell-send.err" | grep -c '\[ice-gathering\] state=gathering')
  builds=$(grep -c 'tunlion: ESTABLISH peer=' "$EVID/$cell-send.err")
  note "restart offers the CLI held until its gathering finished: $(grep -c 'held a renegotiation offer' "$EVID/$cell-send.err")"
  note "forced restarts=$forced prober restarts=$probed CLI gathering rounds after connect=$regather link builds=$builds"
  local dms bytes; dms=$(phase_ms "$EVID/$cell-send.err" 'type=file-accept' 'type=delivery-ack'); bytes=$(stat -c %s "${!bp}")
  [ "$dms" -gt 0 ] && RESTART_KIBS[$cell]=$(( bytes * 1000 / 1024 / dms ))
  note "data phase: $bytes bytes in ${dms} ms (${RESTART_KIBS[$cell]:-?} KiB/s)"
  if [ "$builds" -eq 1 ]; then ok "$cell: the restarts were absorbed in place (one link build, no rebuild)"
  else bad "$cell: the CLI built the link $builds times: a restart cost the link" "$cell"; fi
  if [ "$forced" -eq 2 ]; then ok "$cell: the browser restarted ICE twice mid-transfer ($marks)"
  else bad "$cell: forced restarts did not both happen ($forced of 2)" "$cell"; fi
  if [ "$probed" -eq 0 ]; then ok "$cell: the upgrade prober never restarted ICE under the transfer"
  else bad "$cell: the upgrade prober restarted ICE $probed time(s) under the transfer" "$cell"; fi
  if [ "$regather" -gt 0 ]; then ok "$cell: a restart reached the CLI's ICE agent ($regather gathering round(s)) and the transfer survived it"
  else bad "$cell: no restart reached the CLI's ICE agent, the restart path was not exercised" "$cell"; fi
}
# resume_cell CELL: see C12 above.
resume_cell() {
  local cell="$1"
  local pay="$PAY" hash="$PAYHASH"
  PAY="$BIG_PAY_C8"; PAYHASH="$BIG_HASH_C8"
  browser_cell "$cell" tcp 'relay \(TURN over tcp\)' '?test=1' '' 0.5:0.25
  PAY="$pay"; PAYHASH="$hash"
  local size forced resumed overlap builds
  size=$((RESTART_MIB * 1024 * 1024 + 77))
  forced=$(grep -c '^\[pw\] forced resume at' "$EVID/$cell-browser.log")
  resumed=$(grep -c 'resuming at .* (the receiver kept the first part)' "$EVID/$cell-send.err")
  overlap=$(grep -oh 'placed by offset: [0-9]* overlapping bytes dropped' "$EVID/$cell-browser.log" | grep -o '[0-9]*' | tail -1)
  overlap=${overlap:-0}
  builds=$(grep -c 'tunlion: ESTABLISH peer=' "$EVID/$cell-send.err")
  note "forced resume=$forced sender resumes=$resumed overlap dropped=${overlap} of $size bytes link builds=$builds"
  if [ "$forced" -eq 1 ] && [ "$resumed" -ge 1 ]; then
    ok "$cell: the sender resumed on the same link while its first stream was running"
  else bad "$cell: NOT EXERCISED: no same-link resume happened (forced=$forced resumed=$resumed)" "$cell"; fi
  if [ "$overlap" -gt 0 ]; then ok "$cell: the browser dropped $overlap overlapping bytes (placement by offset exercised)"
  else bad "$cell: NOT EXERCISED: no overlapping bytes reached the browser" "$cell"; fi
  if [ "$overlap" -lt $((size / 2)) ]; then ok "$cell: the resumed stream replaced the running one (overlap under half the file)"
  else bad "$cell: overlap $overlap of $size: the first stream kept sending beside the resumed one" "$cell"; fi
  if [ "$builds" -eq 1 ]; then ok "$cell: one link build (a same-link resume, not a rebuild)"
  else bad "$cell: the CLI built the link $builds times" "$cell"; fi
  # The browser (controlling) nominates its first working pair and then a
  # better one, usually with the file already moving; the CLI must move with
  # it. On 7ad46f091 it kept the first (the browser's TURN-over-TLS relay):
  # the pair the browser had selected received 0 bytes in 115 of 115 samples
  # while the file crawled in at 0.6 MB/s over the one it had left.
  local samples followed
  samples=$(sed '/\] info \[tunlion\] transfer complete /q' "$EVID/$cell-browser.log" | grep -c '^\[stats .* st=succeeded .*dc\[tunlion:open\]')
  followed=$(sed '/\] info \[tunlion\] transfer complete /q' "$EVID/$cell-browser.log" | grep '^\[stats .* st=succeeded .*dc\[tunlion:open\]' | grep -cv ' tx=[0-9]* rx=0 ')
  note "stats samples with the file moving: $samples; with bytes on the browser's selected pair: $followed"
  if [ "$samples" -gt 0 ] && [ $((followed * 2)) -ge "$samples" ]; then
    ok "$cell: the CLI sent on the pair the browser selected ($followed of $samples samples)"
  else bad "$cell: the browser's selected pair received nothing in $((samples - followed)) of $samples samples: the CLI sent on a pair the browser had left" "$cell"; fi
}

# shell_cell CELL FORM: see C10/C11 above.
shell_cell() {
  local cell="$1" form="$2"
  say "$cell: browser shell ($form) from \`tunlion add --allow shell\` (ns, tcp), ICE restarts with the shell open"
  firewall tcp
  local P="$WORK/home-shell-$cell" D="$WORK/rdv-$cell"
  rm -rf "$D"; mkdir -p "$D"
  mkid "$P" "turn-gate-shell-$cell"
  ( cd "$HERE" && TSG_APP_DIST="$APP_DIST" TSG_BROWSER_TRACE=1 \
      node turn-stream-shell.cjs "$APP/?test=1&upgradefirstms=1500" "$D" "$form" ) >"$EVID/$cell-browser.log" 2>&1 &
  local bpid=$!; PIDS+=("$bpid")
  nsx sudo -n -u "$ME" env HOME="$P" TUNLION_CONFIG_DIR="$P" TERM=xterm-256color PTY_BOUND=280 \
    python3 "$WORK/ptydrive.py" "$EVID/$cell-add.raw" "$BIN" --server "$SERVER" add --allow shell --expires 10m -vv &
  local apid=$!; PIDS+=("$apid")
  local code="" i
  for i in $(seq 1 120); do
    code=$(sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' "$EVID/$cell-add.raw" 2>/dev/null | grep -oiE '\b[a-z]+-[a-z]+-[0-9]{2,}\b' | head -1 | tr '[:upper:]' '[:lower:]')
    [ -n "$code" ] && break; sleep 0.5
  done
  printf '%s' "$code" >"$D/code"
  note "temporary-access code: ${code:-none}"
  wait_bounded "$bpid" 300; local brc=$?
  # Read the CLI's output before stopping it: the link drops when the browser goes.
  sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' "$EVID/$cell-add.raw" | tr '\r' '\n' >"$EVID/$cell-add.at-end.txt" 2>/dev/null
  ns_kill_all
  counters_dump "$EVID/$cell-counters.txt"
  local res; res="$(grep -h '^RESULT ' "$EVID/$cell-browser.log" | tail -1)"
  local probed builds route
  # Prober restarts once the shell is open (before it, an idle link may probe).
  probed=$(sed -n '/^\[pw\] shell opened/,$p' "$EVID/$cell-browser.log" | grep -c 'upgrade probe: restartIce')
  builds=$(grep -c 'tunlion: ESTABLISH peer=' "$EVID/$cell-add.at-end.txt" 2>/dev/null)
  route=$(route_of "$EVID/$cell-add.at-end.txt")
  note "browser rc=$brc ${res:-none}"
  note "CLI: ${route:-no route line}, link builds=$builds; prober restarts=$probed; counters: udpdrop=$(counter udpdrop) tcp=$(counter tcp:)"
  if grep -q 'shell=ok restarts=2 survived=2 same_session=true' <<<"$res"; then
    ok "$cell: the web shell kept answering, same session, across 2 forced ICE restarts"
  else bad "$cell: the web shell did not survive the forced restarts (${res:-no result})" "$cell"; fi
  if grep -q 'relay_badge=true' <<<"$res" && [ "$(counter udpdrop)" -gt 0 ] && [ "$(counter tcp:)" -gt 0 ]; then
    ok "$cell: the shell rode the TURN/TCP relay (UDP dropped, TCP TURN dialled, relay badge)"
  else bad "$cell: the shell was not shown riding the TURN/TCP relay (${res:-no result})" "$cell"; fi
  if [ "$probed" -eq 0 ] && grep -q 'upgrade probe deferred' "$EVID/$cell-browser.log"; then
    ok "$cell: the upgrade prober came due and deferred: no ICE restart with the shell open"
  elif [ "$probed" -gt 0 ]; then bad "$cell: the upgrade prober restarted ICE $probed time(s) with the shell open" "$cell"
  else bad "$cell: no upgrade probe deferral was logged (the prober never came due with the shell open)" "$cell"; fi
  if [ "$builds" -le 1 ]; then ok "$cell: the CLI never rebuilt the shell's link (builds=$builds)"
  else bad "$cell: the CLI built the shell's link $builds times" "$cell"; fi
}

if want_cell C8; then restart_cell C8 tcp 'relay \(TURN over tcp\)' 0.4,0.8; fi
if want_cell C9; then restart_cell C9 tls443 'relay \(TURN over tls\)' 't2,t16|0.85'; fi
if want_cell C12; then resume_cell C12; fi
if want_cell C10; then shell_cell C10 desktop; fi
if want_cell C11; then shell_cell C11 phone; fi

if want_cell C5; then cli_cell C5 open '^route: direct'; assert_no_stream C5; fi
if want_cell C6; then
  cli_cell C6 open 'relay \(TURN over udp\)' --relay
  assert_no_stream C6
  u=$(counter udpturn:)
  if [ "$u" -gt 0 ]; then ok "C6: $u UDP packets to TURN UDP endpoints: the relay rode UDP"
  else bad "C6: no UDP reached a TURN UDP endpoint" C6; fi
fi

# C7 phases, from the sender's stamped log (HH:MM:SS.mmm): the LINK phase is
# from its first line to the receiver's file-accept: the bridges' setup, their
# hold on the stream relays, gathering, ICE, the settle that closes their
# streams, keying. The DATA phase is from file-accept to delivery-ack: the
# 4 MiB over the UDP relay, after the bridges closed their streams. The
# allowance applies to the link phase, the only one a bridge can touch; the
# data phase is shown, and every bridge-on run must have settled off the
# bridges before it, so no byte of it rode one. Measured on 19 runs
# (2026-12-21 to 2026-12-26): link phase medians on vs off within 0.2 s in
# every run; the data phase alone spread up to 2.8 s between runs of ONE arm
# (51459719933: 3.61, 0.79, 3.40 s), which a 1000 ms bound on the sum judged
# as the bridge's cost (C7 on 2ca529010: on 14944 ms, off 13170 ms, with link
# phases 10.99/10.87/10.89 s on vs 10.84/10.87/10.86 s off).
if want_cell C7; then
  say "C7: a UDP relay with the bridge on vs TUNLION_TURN_STREAM=0 (K=$K each, alternating)"
  firewall open
  ON=(); OFF=(); DON=(); DOFF=(); WALL_ON=(); WALL_OFF=(); unsettled=""
  for i in $(seq 1 "$K"); do
    for arm in on off; do
      if [ "$arm" = on ]; then cli_transfer "C7-on-$i" --relay; else cli_transfer "C7-off-$i" --relay TUNLION_TURN_STREAM=0; fi
      log="$EVID/C7-$arm-$i-send.err"
      if [ "$T_SRC" -ne 0 ] || [ "$T_HASH" != "$PAYHASH" ]; then bad "C7: run $arm-$i failed" C7; continue; fi
      lp=$(phase_ms "$log" '' 'type=file-accept'); dp=$(phase_ms "$log" 'type=file-accept' 'type=delivery-ack')
      if [ "$lp" -lt 0 ] || [ "$dp" -lt 0 ]; then bad "C7: run $arm-$i: no file-accept or delivery-ack in $log" C7; continue; fi
      if [ "$arm" = on ]; then
        ON+=("$lp"); DON+=("$dp"); WALL_ON+=("$LAST_SEND_MS")
        grep -q '^-' <<<"$(phase_ms "$log" 'link settled off the TURN bridges' 'type=file-accept')" && unsettled="$unsettled on-$i"
      else OFF+=("$lp"); DOFF+=("$dp"); WALL_OFF+=("$LAST_SEND_MS"); fi
    done
  done
  med() { printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END {if (NR==0) print -1; else print a[int((NR+1)/2)]}'; }
  MON=$(med "${ON[@]:-}"); MOFF=$(med "${OFF[@]:-}")
  note "link phase, bridge on:  ${ON[*]:-} ms (median $MON)"
  note "link phase, bridge off: ${OFF[*]:-} ms (median $MOFF)"
  note "data phase (4 MiB on the UDP relay), on: ${DON[*]:-} ms; off: ${DOFF[*]:-} ms"
  note "whole delivery, on: ${WALL_ON[*]:-} ms; off: ${WALL_OFF[*]:-} ms"
  if [ "${#ON[@]}" -eq "$K" ] && [ "${#OFF[@]}" -eq "$K" ] && [ "$MON" -le $((MOFF + 1000)) ]; then
    ok "C7: the bridge costs the link no time with UDP available (link phase median on=${MON}ms off=${MOFF}ms, bound off+1000ms)"
  else bad "C7: bridge-on link phase median ${MON}ms exceeds off ${MOFF}ms + 1000ms (or runs failed)" C7; fi
  if [ "${#ON[@]}" -eq "$K" ] && [ -z "$unsettled" ]; then
    ok "C7: every bridge-on run settled off the bridges before its data moved (no byte of it rode a bridge)"
  else bad "C7: bridge-on run(s)${unsettled:- (failed)} carried data before the bridges settled" C7; fi
fi

# The restart cells' speed, against the same run's UDP relay: the median of
# the 4 MiB data phases of C6 and C7 (both arms). Public-relay speed moves
# whole runs (the UDP relay ran 1.0 to 14.5 MiB/s over 19 runs, 2026-12-21 to
# 2026-12-26), so the reference is taken in the run it judges. Over those runs
# the restart cells ran at 0.42 to 1.33 (C8, TURN over TCP) and 0.50 to 1.39
# (C9, TLS 443) times their run's UDP relay, lowest when the UDP relay was
# fastest. A cell under a third of it fails: 1.26 times below the worst seen,
# so a bridge or stack three times slower than today fails, noise does not.
RESTART_FACTOR=3
if [ "${#RESTART_KIBS[@]}" -gt 0 ]; then
  say "C8/C9 speed against this run's UDP relay (at least 1/$RESTART_FACTOR of it)"
  udp=()
  for f in "$EVID"/C6-send.err "$EVID"/C7-on-*-send.err "$EVID"/C7-off-*-send.err; do
    [ -f "$f" ] || continue
    d=$(phase_ms "$f" 'type=file-accept' 'type=delivery-ack')
    [ "$d" -gt 0 ] && udp+=("$(( $(stat -c %s "$PAY") * 1000 / 1024 / d ))")
  done
  ref=$(printf '%s\n' "${udp[@]:-}" | sort -n | awk 'NF{a[++n]=$1} END {print n ? a[int((n+1)/2)] : 0}')
  note "UDP relay data phases: ${udp[*]:-none} KiB/s (median $ref)"
  for c in "${!RESTART_KIBS[@]}"; do
    r=${RESTART_KIBS[$c]}
    if [ "$ref" -le 0 ]; then bad "$c: NOT EXERCISED: no UDP-relay data phase in this run to judge its speed by" "$c"
    elif [ $(( r * RESTART_FACTOR )) -ge "$ref" ]; then ok "$c: ${r} KiB/s, within a factor of $RESTART_FACTOR of this run's UDP relay (${ref} KiB/s)"
    else bad "$c: ${r} KiB/s, under 1/$RESTART_FACTOR of this run's UDP relay (${ref} KiB/s): the stream path got slower" "$c"; fi
  done
fi

echo | tee -a "$EVID/summary.txt"
if [ "$FAIL" -eq 0 ]; then
  echo "RESULT turn-stream PASS $PASS checks" | tee -a "$EVID/summary.txt"; exit 0
fi
echo "RESULT turn-stream FAIL $FAIL check(s):$FAILED" | tee -a "$EVID/summary.txt"; exit 1
