#!/usr/bin/env bash
# An idle daemon is idle. Two paired daemons on loopback, linked and left
# alone (nobody polls them), may not spend more than a few percent of a core
# between them. Hermetic, fixture port 8198 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./idle-cpu-gates.sh   (the `--features test-hooks` binary: TUNLION_NAME)
#
# The field shape (dovm, 2026-12-17): `tunlion up` had used 12 h of CPU in 20 h
# with two tokio workers spinning in userspace and a silent log, and spawned
# `ip` about 2.5 times a second. The slow terminal link was that daemon.
#
# Gates:
#   I1  idle    after the link is up and settled, the CPU time (user + system)
#               each daemon uses over a 20 s window is under the budget
#   I2  polled  the same while a client asks A for its links (`list-warm`, what
#               `devices`, the tray and the window do) 2.5 times a second: a
#               status read is cheap, it does not run programs or rebuild state
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
# shellcheck source=cli/tests/lib/procs.sh
source "$HERE/lib/procs.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
case "$BIN" in /*) ;; *) BIN="$(pwd)/$BIN" ;; esac
PORT=8198
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-idle-cpu.XXXXXX")"
SETTLE_SECS=15
WINDOW_SECS=20
# Percent of one core per daemon. A debug build of a daemon doing nothing
# uses about 5; the dovm spin (a release build) was about 60.
BUDGET_PCT=25

# Returns when REGEX is in FILE, by blocking on the file's own writes; fails
# after SECS. No polling, no sleep: the condition is the line.
wait_line() {  # $1 file, $2 regex, $3 seconds
  grep -qE "$2" < <(timeout "$3" tail -n +1 -F "$1" 2>/dev/null)
}
# A measurement interval, not a readiness wait: the CPU used over exactly this
# long is what the gate reads.
interval() { timeout "$1" tail -f /dev/null; return 0; }

PASS=0; FAIL=0; FAILED=""
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED|$1"; }

a_pid= b_pid=
# `up` leaves a daemon of its own behind the process this script started, so
# the daemons are found by the config dir they run with, not by $!
# (lib/procs.sh: a daemon that exits while it is looked up is not ours).
stop_daemons() {  # $@ config dirs
  local p
  for p in $(config_dir_pids "$BIN" "$@"); do kill "$p" 2>/dev/null; done
  return 0
}
cleanup() {
  stop_daemons "$WORK/A" "$WORK/B"
  backend_stop "${BACKEND_PID:-}"
}
# What the gate is doing, for a stop from outside: a gate stopped by its
# runner's guard says where it was and how long it had run, instead of ending
# with the gates it passed and nothing after them.
phase="setup"
stopped() {  # $1 signal, $2 exit code
  echo "STOPPED: $1 during ${phase}, ${SECONDS}s into the gate"
  exit "$2"
}
trap cleanup EXIT
trap 'stopped INT 130' INT
trap 'stopped TERM 143' TERM

[ -x "$BIN" ] || { echo "build first: (cd $CLI_DIR && cargo build)"; exit 2; }
if ! [ -r /proc/self/stat ]; then
  echo "SKIP: the gate reads /proc"; exit 0
fi

# Never kill what is on the port: it is not ours to stop.
if grep -q ":$PORT " <<<"$(ss -tln 2>/dev/null)"; then
  echo "setup: port $PORT is in use by another process; refusing to start"; exit 2
fi
backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
wait_line "$WORK/backend.log" "wsgi starting up|Running on|Listening" 30
curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; cat "$WORK/backend.log"; exit 2; }

# $1 config dir, $2 name, $3 drop dir, $4 log.
start_daemon() {
  env TUNLION_LOG=debug TUNLION_TEST_STORE_READ_TRACE=1 TUNLION_CONFIG_DIR="$1" TUNLION_NAME="$2" TUNLION_TRANSPORTS="${GATE_TRANSPORTS:-direct,relay}" \
    "$BIN" up --dir "$3" --server "$SERVER" >"$4" 2>&1 &
  case "$2" in boxa) a_pid=$! ;; boxb) b_pid=$! ;; esac
}

# Cumulative CPU ticks (utime + stime, all threads) of a process.
cpu_ticks() { awk '{print $14 + $15}' "/proc/$1/stat"; }

# Every reading of a daemon goes through here: FN's value for a daemon that
# is running, or "gone:NAME" when it is not (exited, killed, or a zombie not
# yet reaped). A daemon that is gone reads as no CPU and no sockets, which
# would pass every budget below; each gate fails instead.
read_daemon() {  # $1 name, $2 pid, $3 fn
  local state
  state=$(awk '{print $3}' "/proc/$2/stat" 2>/dev/null)
  if [ -z "$2" ] || [ -z "$state" ] || [ "$state" = Z ] || [ "$state" = X ]; then
    echo "gone:$1"
    return
  fi
  "$3" "$2"
}
# The daemons named by "gone:" among the readings given, or nothing.
gone_in() { printf '%s\n' "$@" | sed -n 's/^gone://p' | sort -u | tr '\n' ' ' | sed 's/ $//'; }

mkdir -p "$WORK/A" "$WORK/B" "$WORK/Adrop" "$WORK/Bdrop"
access_identity "$WORK/A" boxa >"$WORK/pair.log" 2>&1 \
  && access_allow "$WORK/A" "$WORK/B" >>"$WORK/pair.log" 2>&1 \
  || { echo "setup: pairing failed"; tail -5 "$WORK/pair.log"; exit 2; }
start_daemon "$WORK/B" boxb "$WORK/Bdrop" "$WORK/upB.log"
start_daemon "$WORK/A" boxa "$WORK/Adrop" "$WORK/upA.log"

# Wait (bounded) until A's link to boxb is Up (the daemon's own verdict line),
# then leave both alone. A has no other link, and the Up line names the peer
# only if its fleet hello was indexed before the first heartbeat answer: a
# line naming "fleet: unverified" is the same link, Up.
wait_line "$WORK/upA.log" 'link verdict .* -> Up ' 60 && linked=1 || linked=0
[ "$linked" = 1 ] || { echo "setup: A's link to boxb never came Up"; tail -20 "$WORK/upA.log"; exit 2; }
echo "## setup (backend, pairing, link Up) took ${SECONDS}s"
phase="I1 idle"
interval "$SETTLE_SECS"

hz=$(getconf CLK_TCK)
a0=$(read_daemon boxa "$a_pid" cpu_ticks); b0=$(read_daemon boxb "$b_pid" cpu_ticks); t0=$(date +%s.%N)
interval "$WINDOW_SECS"
a1=$(read_daemon boxa "$a_pid" cpu_ticks); b1=$(read_daemon boxb "$b_pid" cpu_ticks); t1=$(date +%s.%N)
pct() { python3 -c "print(round(($2 - $1) / $hz / ($4 - $3) * 100, 1))" "$1" "$2" "$3" "$4"; }
gone=$(gone_in "$a0" "$a1" "$b0" "$b1")
[ -n "$gone" ] || { pa=$(pct "$a0" "$a1" "$t0" "$t1"); pb=$(pct "$b0" "$b1" "$t0" "$t1"); }
echo "## idle for ${WINDOW_SECS}s after ${SETTLE_SECS}s settled: boxa ${pa:-?}% of a core, boxb ${pb:-?}% (budget ${BUDGET_PCT}%)"
if [ -n "$gone" ]; then
  bad "I1 idle: ${gone} gone during the window"
elif python3 -c "import sys; sys.exit(0 if max($pa, $pb) < $BUDGET_PCT else 1)"; then
  ok "I1 idle: boxa ${pa}% and boxb ${pb}% of a core over ${WINDOW_SECS}s, under ${BUDGET_PCT}%"
else
  grep -c "" "$WORK/upA.log" "$WORK/upB.log"
  bad "I1 idle: boxa ${pa}% and boxb ${pb}% of a core over ${WINDOW_SECS}s, budget ${BUDGET_PCT}%"
fi

# I2: a client polling the control socket, as the owner's tools do.
phase="I2 polled"
cat >"$WORK/poll.py" <<'PY'
import socket, sys, threading, time
sock_path, secs = sys.argv[1], float(sys.argv[2])
end = time.time() + secs
n = 0
while time.time() < end:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(sock_path)
    s.sendall(b'{"op":"list-warm"}\n')
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    n += 1
    threading.Event().wait(0.4)
print(n)
PY
a0=$(read_daemon boxa "$a_pid" cpu_ticks); t0=$(date +%s.%N)
polls=$(python3 "$WORK/poll.py" "$WORK/A/control.sock" "$WINDOW_SECS")
a1=$(read_daemon boxa "$a_pid" cpu_ticks); t1=$(date +%s.%N)
gone=$(gone_in "$a0" "$a1")
[ -n "$gone" ] || pp=$(pct "$a0" "$a1" "$t0" "$t1")
echo "## polled ${polls} times in ${WINDOW_SECS}s: boxa ${pp:-?}% of a core (budget ${BUDGET_PCT}%)"
if [ -n "$gone" ]; then
  bad "I2 polled: ${gone} gone during the window"
elif python3 -c "import sys; sys.exit(0 if $pp < $BUDGET_PCT else 1)"; then
  ok "I2 polled: boxa ${pp}% of a core over ${WINDOW_SECS}s of ${polls} link reads, under ${BUDGET_PCT}%"
else
  bad "I2 polled: boxa ${pp}% of a core over ${WINDOW_SECS}s of ${polls} link reads, budget ${BUDGET_PCT}%"
fi

# I3: a peer that comes and goes. dovm saw its Mac link rebuilt every 1-2
# minutes (2900 rebuilds in 27 h) and ended with 202 UDP sockets: a link that
# ends must give back what it held. B is stopped and started CHURN times; A's
# open sockets afterwards may not exceed what it held after the first
# reconnect by more than FD_SLACK, every socket of a direct link that ended is
# freed by its own chain (close with a deadline, drain, transport let go,
# free; RFC 9000 10.2 sets the drain), and A stays under the CPU budget.
phase="I3 churn"
CHURN=${CHURN:-8}
FD_SLACK=6
socks() { local n=0 f; for f in /proc/"$1"/fd/*; do case "$(readlink "$f" 2>/dev/null)" in socket:*) n=$((n+1)) ;; esac; done; echo "$n"; }
churn_once() {
  stop_daemons "$WORK/B"; wait "$b_pid" 2>/dev/null; b_pid=
  rm -f "$WORK/B/control.sock"
  local mark; mark=$(wc -l <"$WORK/upA.log")
  start_daemon "$WORK/B" boxb "$WORK/Bdrop" "$WORK/upB.log"
  # The next Up verdict for boxb after the restart: read only what A logged since.
  grep -qE 'link verdict .* -> Up ' < <(timeout 60 tail -n +"$((mark + 1))" -F "$WORK/upA.log" 2>/dev/null)
}
churn_once || echo "setup: A did not relink to boxb after the first restart"
s_first=$(read_daemon boxa "$a_pid" socks)
locals_of() { ss -uanpH 2>/dev/null | grep "pid=$1," | awk '{print $4}' | sort | uniq -c | sort -rn; }
first_locals=$(locals_of "$a_pid")
for ((c = 0; c < CHURN; c++)); do churn_once || echo "note: A did not relink within 60 s"; done
# Each restart leaves A holding a peer connection toward the sid that is gone
# until its link ends or its retry ladder does ("ladder ended sid="), and each
# one logs "peer connection freed" when the connection is dropped, its ICE
# agent and sockets with it. A link that went direct holds a UDP socket of its
# own: its end logs "direct link ended port=", and the socket's census logs
# "direct socket freed port=" when the endpoint and every connection on it
# have let go. Read the sockets once every peer connection but the live
# link's is freed and every ended direct link's socket is freed. The live
# link has not ended, so its socket is the only one not waited for; a peer
# connection is not waited for only while it is the live link, Up on WebRTC
# (its last verdict line, not closed since), and neither are the ICE sockets
# its candidates ride. Every other ICE socket must have closed: a peer
# connection's "freed" line says its gatherer went, an ICE socket's census
# line says the socket did.
# The census rule, one program for both uses: in "wait" it exits 0 at the
# first line where every peer connection, ICE socket and direct socket that
# belongs to an ended attempt is freed (and want peer connections were
# built); in "report" it reads the whole log and prints one line per one
# still open, naming it, so the read can fail on what the census sees.
CENSUS_AWK='
    function field(k) { if (!match($0, k "=[^ ]+")) return ""; return substr($0, RSTART + length(k) + 1, RLENGTH - length(k) - 1) }
    /tunlion: peer connection built peer=/ { built++; held[field("peer")]++ }
    /tunlion: peer connection freed peer=/ { p = field("peer"); if ((p in held) && --held[p] == 0) delete held[p] }
    /link verdict .* -> Up / { if (field("route") == "webrtc") on_webrtc[field("pid")] = 1; else delete on_webrtc[field("pid")] }
    /link closed / { delete on_webrtc[field("pid")] }
    /tunlion: peer connection socket peer=/ { rides[field("port")] = field("peer") }
    /tunlion: ice socket bound port=/ { ice[field("port")]++ }
    /tunlion: ice socket freed port=/ { p = field("port"); if ((p in ice) && --ice[p] == 0) delete ice[p] }
    /tunlion: direct link ended port=/ { owed[field("port")]++ }
    /tunlion: direct socket freed port=/ { p = field("port"); if ((p in owed) && --owed[p] == 0) delete owed[p] }
    mode == "wait" {
      n = 0; for (k in owed) n++
      m = 0; for (k in held) if (!(k in on_webrtc)) m++
      i = 0; for (k in ice) if (!((k in rides) && (rides[k] in on_webrtc))) i++
      if (built >= want && m == 0 && n == 0 && i == 0) { released = 1; exit }
    }
    END {
      if (mode == "wait") exit !released
      for (k in held) if (!(k in on_webrtc)) print "peer connection of ended attempt peer=" k " still open"
      for (k in ice) if (!((k in rides) && (rides[k] in on_webrtc))) print "ICE socket port=" k " peer=" ((k in rides) ? rides[k] : "unknown") " of ended attempt still open"
      for (k in owed) print "direct socket port=" k " of ended link still open"
    }
'
peers_released() {  # $1 log, $2 seconds, $3 peer connections to have seen
  awk -v mode=wait -v want="$3" "$CENSUS_AWK" < <(timeout "$2" tail -n +1 -F "$1" 2>/dev/null)
}
census_held() {  # $1 log, $2 its lines at the read: what the census saw open of ended attempts then, "; "-joined
  head -n "$2" "$1" | awk -v mode=report -v want=0 "$CENSUS_AWK" | sort | paste -sd ';' | sed 's/;/; /g'
}
# Every direct link that ended, against the census of its socket: the close
# set a deadline within the release rule (release_by), the endpoint then
# drained, the link's transport let go, and the socket was freed after both,
# with nothing of ours pending: the free is caused by the last of those, not
# by a timer of ours. When the scheduler ran each step is not part of the
# verdict. One line per link that broke the chain, naming its port and
# owner; empty when every one held.
slow_releases() {  # $1 log
  python3 - "$1" <<'PY'
import re, sys
ended, out = {}, []
order = []
for line in open(sys.argv[1], errors="replace"):
    for kind, pat in (
        ("ended", r"tunlion: direct link ended port=(\d+) owner=(\S+) at_us=(\d+) release_by_us=(\d+)"),
        ("drained", r"tunlion: direct endpoint drained port=(\d+) at_us=(\d+)"),
        ("dropped", r"tunlion: direct transport dropped port=(\d+) at_us=(\d+)"),
        ("freed", r"tunlion: direct socket freed port=(\d+) at_us=(\d+)"),
    ):
        m = re.search(pat, line)
        if m:
            order.append((kind, m.groups()))
            break
open_links = {}
for kind, g in order:
    port = g[0]
    if kind == "ended":
        open_links[port] = {"owner": g[1], "at": int(g[2]), "by": int(g[3]), "drained": False, "dropped": False}
    elif port in open_links:
        link = open_links[port]
        if kind in ("drained", "dropped"):
            link[kind] = True
        elif kind == "freed":
            if not link["drained"]:
                out.append(f"port {port} ({link['owner']}) freed before its endpoint drained")
            if not link["dropped"]:
                out.append(f"port {port} ({link['owner']}) freed before its transport was let go")
            if link["by"] < link["at"]:
                out.append(f"port {port} ({link['owner']}) closed with a deadline before its close")
            del open_links[port]
for port, link in open_links.items():
    if not link["drained"]:
        out.append(f"port {port} ({link['owner']}) never drained")
    elif not link["dropped"]:
        out.append(f"port {port} ({link['owner']}) drained, but its transport was never let go")
    else:
        out.append(f"port {port} ({link['owner']}) drained and its transport let go, but the socket was never freed")
print("; ".join(out))
PY
}
peers_released "$WORK/upA.log" 120 $((CHURN + 2)) || echo "note: A still held peer connections or ended links' sockets 120 s after the last restart"
s_last=$(read_daemon boxa "$a_pid" socks)
read_at=$(wc -l < "$WORK/upA.log")
echo "## sockets held by boxa: ${s_first} after the first reconnect, ${s_last} after ${CHURN} more"
slow=$(slow_releases "$WORK/upA.log")
open_at_read=$(census_held "$WORK/upA.log" "$read_at")
gone=$(gone_in "$s_first" "$s_last")
if [ -n "$gone" ]; then
  bad "I3 churn: ${gone} gone at the read"
elif [ -n "$open_at_read" ]; then
  # The census covers every peer connection and every ICE and direct socket:
  # one of an ended attempt still open at the read fails, whatever the slack.
  # The slack below is only for sockets it does not cover (mDNS).
  bad "I3 churn: the census still holds what ended attempts owned at the read: $open_at_read"
elif [ -n "$slow" ]; then
  bad "I3 churn: an ended link's socket release broke its chain: $slow"
elif [ "$s_last" -le $((s_first + FD_SLACK)) ]; then
  ok "I3 churn: boxa holds ${s_last} sockets after ${CHURN} reconnects of boxb (${s_first} after the first)"
else
  ss -anpH 2>/dev/null | grep "pid=$a_pid," | awk '{print $1, $2}' | sort | uniq -c | sed 's/^/  held: /'
  echo "$first_locals" | sed 's/^/  after first: /'; locals_of "$a_pid" | head -40 | sed 's/^/  after last:  /'
  bad "I3 churn: boxa holds ${s_last} sockets after ${CHURN} reconnects of boxb, ${s_first} after the first (slack ${FD_SLACK})"
fi
phase="I4 after churn"
a0=$(read_daemon boxa "$a_pid" cpu_ticks); t0=$(date +%s.%N)
interval "$WINDOW_SECS"
a1=$(read_daemon boxa "$a_pid" cpu_ticks); t1=$(date +%s.%N)
gone=$(gone_in "$a0" "$a1")
[ -n "$gone" ] || pc=$(pct "$a0" "$a1" "$t0" "$t1")
if [ -n "$gone" ]; then
  bad "I4 after churn: ${gone} gone during the window"
elif python3 -c "import sys; sys.exit(0 if $pc < $BUDGET_PCT else 1)"; then
  ok "I4 after churn: boxa ${pc}% of a core over ${WINDOW_SECS}s, under ${BUDGET_PCT}%"
else
  bad "I4 after churn: boxa ${pc}% of a core over ${WINDOW_SECS}s, budget ${BUDGET_PCT}%"
fi

# The loop reads the store through its facts (recv/store/loop_facts.rs). Both
# daemons ran with the read trace on for the whole gate, churn included: any
# store read the loop made itself, a disk read or a path its facts did not
# hold, is a line in its log with the frames that asked.
phase="I5 loop reads"
loop_reads=$(cat "$WORK/upA.log" "$WORK/upB.log" | grep -c 'STORE-READ-ON-LOOP' || true)
if [ "$loop_reads" -eq 0 ]; then
  ok "I5 loop reads: neither daemon's loop read the store itself (idle, polled and through the churn)"
else
  grep -h 'STORE-READ-ON-LOOP' "$WORK/upA.log" "$WORK/upB.log" | cut -c1-260 | sort | uniq -c | sort -rn | head -8 | sed 's/^/  /'
  bad "I5 loop reads: the daemons' loops made ${loop_reads} store read(s) of their own"
fi

echo
echo "idle-cpu gates: $PASS passed, $FAIL failed${FAILED:+ - failed:$FAILED} in ${SECONDS}s"
echo "work: $WORK"
[ "$FAIL" = "0" ]
