#!/usr/bin/env bash
# A warm link is as fast as ssh over a reused connection, and a daemon at rest
# is at rest. Three devices of one owner (the owner's own device holds the
# owner key; two members), linked over loopback in a network namespace of the
# gate's own whose loopback carries an emulated round trip (netem), the way
# the fleet does over the internet.
#
#   sudo TUNLION_BIN=/path/to/tunlion TUNLION_TEST_VENV=/path/to/python ./link-latency-gates.sh
#   (the `--features test-hooks` binary; RTT_MS=100 by default)
#
# The field shape (2026-12-18, fleet on 563d2e3c): every daemon used 47-57% of
# a core at rest, re-reading and re-verifying its whole access log several
# times a second; a warm `exec -- true` took 1.1-4.8 s over a 103 ms path
# where ssh reusing its connection takes 222-237 ms; a keystroke in a shell
# took about 2 s to echo over 250 ms.
#
# Gates (RTT is measured by ping over the emulated path, not assumed):
#   L1 idle      each daemon's CPU (user + system) over a 20 s window at rest
#                is under IDLE_PCT of a core
#   L2 reads     at rest no daemon reads its access log or devices.json more
#                often than the file changed (an append is read once, only the
#                appended objects verified; nothing that did not change is read)
#   L3 exec      20 consecutive warm `exec <member> -- true` from a member:
#                each one <= 2 RTT + 50 ms
#   L4 echo      a keystroke typed into a warm `shell <member>` is echoed
#                within RTT + 20 ms (10 ms the most a keystroke waits behind
#                gossip, lane::BACKGROUND_WAIT; 10 ms handling), 20 keystrokes
#   L5 silent    a warm shell running a command that prints nothing until
#                typed to (`cat`) opens and carries input
#   L6 size      a client terminal that reports 0x0 is served 80x24
#   L7 refused   an exec right after an access change (a freeze) made on the
#                device by another process returned is refused
#   L8 same pass a warm exec is served on the member daemon's loop pass its
#                request arrived in, not after a store read on a later pass
#   L9 budget    no pass of either daemon's loop spends over 25 ms of its own
#                thread's CPU time while the warm execs run
#                (TUNLION_TEST_LOOP_BUDGET_MS); wall time alone is preemption
#                on a busy machine, noted and not failed
#   L10 slow disk 20 more warm execs with every fsync of both members' access
#                stores stalled 300 ms (TUNLION_TEST_DISK_STALL_FILE): each
#                one still <= 2 RTT + 50 ms
#
# Needs root (a network namespace, netem on its loopback, a tmpfs over
# /etc/ssh in the gate's own mount namespace). Never touches the host's
# network, its daemon or its config: every config dir is under $WORK.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"

if [ -z "${LINK_LATENCY_INSIDE:-}" ]; then
  if [ "$(id -u)" != 0 ]; then echo "SKIP: the gate needs root (a network namespace and netem)"; exit 0; fi
  command -v tc >/dev/null && command -v unshare >/dev/null || { echo "SKIP: needs tc and unshare"; exit 0; }
  exec env LINK_LATENCY_INSIDE=1 unshare --net --mount --propagation private "$0" "$@"
fi

# Inside: our own network and mount namespaces.
mount -t tmpfs none /etc/ssh 2>/dev/null || { echo "setup: could not cover /etc/ssh"; exit 2; }
ip link set lo up
modprobe sch_netem 2>/dev/null

BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
case "$BIN" in /*) ;; *) BIN="$(pwd)/$BIN" ;; esac
PORT=8197
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/var/tmp}/wt-link-latency.XXXXXX")"
export HOME="$WORK/home"; mkdir -p "$HOME"
RTT_MS=${RTT_MS:-100}
IDLE_PCT=${IDLE_PCT:-3}
WINDOW_SECS=20
CALLS=20
DA="$WORK/owner"

# shellcheck source=cli/tests/lib/fixture.sh
source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
# Returns when REGEX is in FILE, by blocking on the file's own writes.
wait_line() { grep -qE "$2" < <(timeout "$3" tail -n +1 -F "$1" 2>/dev/null); }
# A measurement interval, not a readiness wait.
interval() { timeout "$1" tail -f /dev/null; return 0; }

start_backend
# The owner's device holds the owner key; m1 and m2 are devices it made, and
# m1 may run commands on m2 (exec rides the shell grant). The member pair is
# the fleet's dovm -> build-1 shape: neither end holds the owner key.
init_owner "$DA"
# The owner's daemon rebuilds its store facts only when something is due (a
# write it finished, an access-sync), never on the periodic tick: L7 then
# sees a change another process made only if that process told the daemon.
TUNLION_TEST_FACTS_EVERY_MS=600000 start_acceptor "$DA"
O_PID=${FIX_PIDS[-1]}
enroll_delegate m1
enroll_delegate m2
up_member() {  # $1 name
  mkdir -p "$WORK/$1-drop"
  env TUNLION_CONFIG_DIR="$WORK/$1" TUNLION_L2=1 TUNLION_LOG=debug TUNLION_TEST_LATMARK=1 TUNLION_TEST_LOOP_BUDGET_MS=25 TUNLION_TEST_DISK_STALL_FILE="$WORK/disk-stall-ms" "$BIN" --server "$SERVER" up --dir "$WORK/$1-drop" \
    >"$WORK/up-$1.log" 2>&1 &
  FIX_PIDS+=($!)
}
up_member m1; M1_PID=${FIX_PIDS[-1]}
up_member m2; M2_PID=${FIX_PIDS[-1]}
access_grant "$DA" "$WORK/m1" "$WORK/m2" shell >"$WORK/grant.log" 2>&1 || fixture_die "setup: the shell grant failed: $(tail -3 "$WORK/grant.log")"
# And on the owner's device itself, for L7.
access_grant "$DA" "$WORK/m1" "$DA" shell >>"$WORK/grant.log" 2>&1 || fixture_die "setup: the shell grant on the owner failed: $(tail -3 "$WORK/grant.log")"
# A fleet's log is hundreds of objects (dovm's held about 600): the owner
# signs LOG_GRANTS more, each a grant with its own end, so every daemon holds
# a log whose re-verification would show (a few ms per hundred objects).
LOG_GRANTS=${LOG_GRANTS:-200}
m1key=$(access_key "$WORK/m1"); m2key=$(access_key "$WORK/m2")
base_until=$(( $(date +%s) + 30 * 86400 ))
for ((i = 1; i <= LOG_GRANTS; i++)); do
  access_owner_cmd env TUNLION_CONFIG_DIR="$DA" "$BIN" grant "$m1key" files --on "$m2key" --until "$((base_until + i))" --json \
    || fixture_die "setup: grant $i of $LOG_GRANTS failed"
done
access_confirm "$DA" >>"$WORK/grant.log" 2>&1 || fixture_die "setup: confirming the grants failed"
access_store_reached "$DA" "$WORK/m2" 120 "$WORK/up-m2.log" || fixture_die "setup: $ACCESS_REACHED_WHY"
echo "## access log: $(stat -c %s "$DA/access/objects.log") bytes at the owner, $(stat -c %s "$WORK/m2/access/objects.log") at m2"
access_link_up "$WORK/m1" "$WORK/m2" || fixture_die "setup: m1 has no direct link to m2"
M1_ENV=(env TUNLION_CONFIG_DIR="$WORK/m1")
"${M1_ENV[@]}" "$BIN" --server "$SERVER" exec m2 -- true </dev/null >/dev/null 2>"$WORK/first.err" \
  || fixture_die "setup: the first exec m1 -> m2 failed: $(cat "$WORK/first.err")"

# The emulated path: every loopback packet waits RTT/2, so a round trip is RTT.
tc qdisc add dev lo root netem delay "$((RTT_MS / 2))ms" || { echo "SKIP: netem is not available"; exit 0; }
rtt=$(ping -c 5 -i 0.2 -q 127.0.0.1 | awk -F/ '/rtt|round-trip/ {print $5}')
echo "## emulated path: ping RTT ${rtt} ms (asked ${RTT_MS})"
# Counts, per config dir, the reads (a read-only open closed) and the
# changes (a write closed, a file renamed into place) of each file while the
# window runs (inotify: the daemons are not traced or slowed). Inotify names
# no process, and every CLI command reads the store it runs on (the state
# check, the device-name lookup), so the reads are also counted by who made
# them (fanotify, which names the process): `:daemon-read` is the daemons'
# (OPENS_DAEMONS, their pids), `:other-read` any other process's. A daemon
# thread reports its process id.
cat >"$WORK/opens.py" <<'PY'
import ctypes, os, struct, sys, select, time, json
libc = ctypes.CDLL(None, use_errno=True)
IN_MODIFY, IN_CLOSE_WRITE, IN_CLOSE_NOWRITE, IN_MOVED_TO = 0x2, 0x8, 0x10, 0x80
secs = float(sys.argv[1]); dirs = sys.argv[2:]
import signal
stop = []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
fd = libc.inotify_init1(os.O_NONBLOCK)
wd = {}
for d in dirs:
    for sub in ("access", ""):
        p = os.path.join(d, sub) if sub else d
        w = libc.inotify_add_watch(fd, p.encode(), IN_MODIFY | IN_CLOSE_WRITE | IN_CLOSE_NOWRITE | IN_MOVED_TO)
        if w >= 0: wd[w] = (d, sub)
counts = {}
dirty = set()
daemons = {int(p) for p in os.environ.get("OPENS_DAEMONS", "").split()}
fan = -1
if daemons:
    FAN_CLOSE_WRITE, FAN_CLOSE_NOWRITE, FAN_MODIFY, FAN_EVENT_ON_CHILD = 0x8, 0x10, 0x2, 0x08000000
    FAN_CLOEXEC, FAN_NONBLOCK, FAN_CLASS_NOTIF, FAN_MARK_ADD, AT_FDCWD = 0x1, 0x2, 0x0, 0x1, -100
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    fan = libc.fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK | FAN_CLASS_NOTIF, os.O_RDONLY | os.O_LARGEFILE)
    if fan < 0:
        sys.exit(f"opens.py: fanotify_init: {os.strerror(ctypes.get_errno())}")
    fan_dirs = {}
    for d in dirs:
        for sub in ("access", ""):
            p = os.path.realpath(os.path.join(d, sub) if sub else d)
            if libc.fanotify_mark(fan, FAN_MARK_ADD, FAN_CLOSE_WRITE | FAN_CLOSE_NOWRITE | FAN_MODIFY | FAN_EVENT_ON_CHILD, AT_FDCWD, p.encode()) != 0:
                sys.exit(f"opens.py: fanotify_mark {p}: {os.strerror(ctypes.get_errno())}")
            fan_dirs[p] = os.path.basename(d) + ":" + (sub + "/" if sub else "")
    fan_dirty = set()
def fan_drain():
    try:
        data = os.read(fan, 65536)
    except BlockingIOError:
        return
    i = 0
    while i + 24 <= len(data):
        ln, _, _, _, mask, efd, pid = struct.unpack_from("IBBHQii", data, i)
        i += ln
        if efd < 0: continue
        try:
            path = os.readlink(f"/proc/self/fd/{efd}")
        finally:
            os.close(efd)
        parent, name = os.path.split(path)
        if parent not in fan_dirs: continue
        base = fan_dirs[parent] + name
        who = (pid, base)
        if mask & FAN_MODIFY:
            fan_dirty.add(who)
        # fanotify merges a process's queued events on one file: a write and
        # its close can arrive as one event, with a read's close too. A close
        # that wrote is a change (inotify counts those); a read-only close, or
        # one opened for writing that wrote nothing, is that process's read.
        wrote = bool(mask & FAN_CLOSE_WRITE) and who in fan_dirty
        if wrote:
            fan_dirty.discard(who)
        if mask & FAN_CLOSE_NOWRITE or (mask & FAN_CLOSE_WRITE and not wrote):
            key = base + (":daemon-read" if pid in daemons else ":other-read")
            counts[key] = counts.get(key, 0) + 1
end = time.monotonic() + secs
while True:
    left = end - time.monotonic()
    if left <= 0 or stop: break
    r, _, _ = select.select([fd] + ([fan] if fan >= 0 else []), [], [], min(left, 0.2))
    if not r: continue
    if fan in r: fan_drain()
    if fd not in r: continue
    try:
        data = os.read(fd, 65536)
    except BlockingIOError:
        continue
    i = 0
    while i < len(data):
        w, mask, cookie, ln = struct.unpack_from("iIII", data, i)
        name = data[i+16:i+16+ln].rstrip(b"\0").decode(errors="replace")
        i += 16 + ln
        d, sub = wd.get(w, ("?", ""))
        base = os.path.basename(d) + ":" + (sub + "/" if sub else "") + name
        if mask & IN_MODIFY:
            dirty.add(base); continue
        # A file opened for writing but not written (the log is opened
        # read-write to cut a torn tail) is a read when it closes.
        if mask & IN_MOVED_TO or (mask & IN_CLOSE_WRITE and base in dirty):
            what = "change"
        else:
            what = "read"
        dirty.discard(base)
        key = base + ":" + what
        counts[key] = counts.get(key, 0) + 1
print(json.dumps(counts))
PY
# Precondition: the disk is not still writing back what ran before the gate.
# The job builds the daemon (gigabytes of debug artifacts) and copies its
# binary just before this; the kernel writes those dirty pages back about
# 30 s later (dirty_expire), which lands on the warm execs. Every fsync the
# daemons make then waits for the journal behind that writeback, and a spike
# was the disk, not the daemons: a 347 ms exec on a CI runner with the
# system's IO "full" stall at 261 ms in its window and the daemons' threads
# in jbd2_log_wait_commit and rq_qos_wait (l3-sampler.txt). The backlog is
# written now, and how much there was is said.
dirty_kb() { awk '/^(Dirty|Writeback):/ {s += $2} END {print s + 0}' /proc/meminfo; }
echo "## disk backlog before the measurements: $(dirty_kb) kB dirty or under writeback"
sync
echo "## disk backlog after sync: $(dirty_kb) kB"
# The reads are counted from before the last exec of the setup, so a change
# it causes and the reads that follow it fall in the same count.
OPENS_DAEMONS="$O_PID $M1_PID $M2_PID" python3 "$WORK/opens.py" "$((WINDOW_SECS + 3))" "$DA" "$WORK/m1" "$WORK/m2" >"$WORK/opens.json" &
opens_pid=$!
# The links carry on over the slower path; one exec proves it before measuring.
"${M1_ENV[@]}" "$BIN" --server "$SERVER" exec m2 -- true </dev/null >/dev/null 2>"$WORK/warm.err" \
  || fixture_die "setup: exec over the emulated path failed: $(cat "$WORK/warm.err")"

# ------------------------------------------------------------------ L1 + L2 --
cpu_ticks() { awk '{print $14 + $15}' "/proc/$1/stat"; }
hz=$(getconf CLK_TCK)
declare -A c0
for n in O M1 M2; do p_var="${n}_PID"; c0[$n]=$(cpu_ticks "${!p_var}"); done
t0=$(date +%s.%N)
interval "$WINDOW_SECS"
t1=$(date +%s.%N)
wait "$opens_pid"
worst=0; line=""
for n in O M1 M2; do
  p_var="${n}_PID"; c1=$(cpu_ticks "${!p_var}")
  pct=$(python3 -c "print(round(($c1 - ${c0[$n]}) / $hz / ($t1 - $t0) * 100, 1))")
  line="$line $n=${pct}%"
  worst=$(python3 -c "print(max($worst, $pct))")
done
echo "## at rest for ${WINDOW_SECS}s:$line of a core (budget ${IDLE_PCT}%)"
if python3 -c "import sys; sys.exit(0 if $worst < $IDLE_PCT else 1)"; then
  ok "L1 idle:$line of a core, each under ${IDLE_PCT}%"
else
  bad "L1 idle:$line of a core, budget ${IDLE_PCT}%"
fi
echo "## opens at rest: $(cat "$WORK/opens.json")"
# A read follows a change, never a poll: each file is read at most once per
# change per holder of it in the window, so at rest it is not read at all.
# The reads are the daemons' own (fanotify names the reader): the setup's
# last exec runs in the window, and the command's own reads of the store it
# runs on are not a daemon's.
reads=$(python3 -c "
import json,sys
c=json.load(open(sys.argv[1]))
out=[]
for dev in sys.argv[2:]:
    for f in ('access/objects.log', 'devices.json'):
        r=c.get(f'{dev}:{f}:daemon-read',0); w=c.get(f'{dev}:{f}:change',0)
        # A change is read once by each holder of the store (the store lane's
        # writer and the shared reader), never more, and nothing unchanged is.
        if r > 2 * w: out.append(f'{dev}:{f} read {r}x for {w} change(s)')
        # The attribution must see the daemons' reads at all: a changed access
        # log that no daemon read means the count missed them, not a pass.
        if f == 'access/objects.log' and w > 0 and r == 0:
            out.append(f'{dev}:{f} changed {w}x but no daemon read was seen (NOT MEASURED: fanotify or OPENS_DAEMONS)')
print('; '.join(out))" "$WORK/opens.json" owner m1 m2)
if [ -z "$reads" ]; then
  ok "L2 reads: no daemon read its access log or devices.json more often than they changed in ${WINDOW_SECS}s at rest"
else
  bad "L2 reads: $reads in ${WINDOW_SECS}s at rest"
fi

# The gate network's UDP drops (its own namespace's /proc/net/snmp): a
# datagram a daemon's socket had no room for is a QUIC packet lost, and a
# lost packet is a retransmission one probe timeout later (about 2 RTT).
udp_drops() {
  awk '/^Udp:/ { if (!h) { for (i = 2; i <= NF; i++) n[i] = $i; h = 1 } else { for (i = 2; i <= NF; i++) if (n[i] ~ /InErrors|RcvbufErrors|SndbufErrors/) printf "%s=%s ", n[i], $i } }' /proc/net/snmp
}
# ----------------------------------------------------------------------- L3 --
echo "## udp drops before L3: $(udp_drops)"
rtt_int=$(python3 -c "print(round(float('$rtt')))")
exec_budget=$((2 * rtt_int + 50))
# While the warm execs run, a sampler records every 10 ms what a spike would
# be waiting on outside the marks: the kernel's IO and CPU pressure stall
# totals (PSI, microseconds), the CPUs' steal time, and every thread of the
# daemons and of a running `tunlion` command blocked in the kernel (state D)
# with the kernel function it waits in (wchan), its system call and the file
# that call names. l3-sampler.txt; a spike's
# window then says whether its processes were blocked on the disk, starved,
# or neither.
cat >"$WORK/l3-sampler.py" <<'PY'
import os, sys, time
out = open(sys.argv[1], "w", buffering=1)
daemons = set(sys.argv[2:])
def read(p):
    try:
        with open(p) as f: return f.read()
    except OSError: return ""
def psi(kind):
    t = {}
    for line in read(f"/proc/pressure/{kind}").splitlines():
        parts = line.split()
        t[parts[0]] = parts[-1].split("=")[1]
    return f"{t.get('some', '-')}/{t.get('full', '-')}"
def steal():
    f = read("/proc/stat").split("\n", 1)[0].split()
    return f[8] if len(f) > 8 else "-"
last = None
while True:
    pids = set(daemons)
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        # A tunlion command, or a daemon's child (a served command, before
        # and after its exec).
        if b"tunlion" in (read(f"/proc/{d}/comm").encode()):
            pids.add(d)
        else:
            st = read(f"/proc/{d}/stat").rsplit(")", 1)[-1].split()
            if len(st) > 1 and st[1] in daemons:
                pids.add(d)
    blocked = []
    for pid in pids:
        try: tids = os.listdir(f"/proc/{pid}/task")
        except OSError: continue
        for tid in tids:
            st = read(f"/proc/{pid}/task/{tid}/stat")
            if not st: continue
            state = st.rsplit(")", 1)[-1].split()[0]
            if state == "D":
                comm = read(f"/proc/{pid}/task/{tid}/comm").strip().replace(" ", "_")
                # The call it is in, and the file it names (fsync, write: the
                # first argument is the descriptor), so a stall names its file.
                sc = read(f"/proc/{pid}/task/{tid}/syscall").split()
                what = ""
                if len(sc) > 1 and sc[0].isdigit():
                    try:
                        fd = int(sc[1], 16)
                        what = f":sys{sc[0]}:{os.path.basename(os.readlink(f'/proc/{pid}/fd/{fd}'))}"
                    except (OSError, ValueError):
                        what = f":sys{sc[0]}"
                blocked.append(f"{pid}/{tid}({comm}):{read(f'/proc/{pid}/task/{tid}/wchan').strip() or '?'}{what}")
    dirty = sum(int(l.split()[1]) for l in read("/proc/meminfo").splitlines() if l.startswith(("Dirty:", "Writeback:")))
    line = f"io={psi('io')} cpu={psi('cpu')} steal={steal()} dirty_kb={dirty} D=[{' '.join(sorted(blocked))}]"
    if line != last or blocked:
        out.write(f"{time.time_ns() // 1000} {line}\n")
        last = line
    # allowance: time (the sampler's 10 ms period; nothing to wait for)
    time.sleep(0.01)
PY
echo "## sampler pids: owner=$O_PID m1=$M1_PID m2=$M2_PID"
# Which state files the daemons read while the warm execs run, and how often
# (inotify, as L2 counts them at rest): each read is a trip to the disk on
# the path a warm exec waits for.
python3 "$WORK/opens.py" 3600 "$DA" "$WORK/m1" "$WORK/m2" >"$WORK/opens-l3.json" &
opens_l3_pid=$!
python3 "$WORK/l3-sampler.py" "$WORK/l3-sampler.txt" "$O_PID" "$M1_PID" "$M2_PID" &
sampler_pid=$!
times=()
fails=0
for ((i = 1; i <= CALLS; i++)); do
  s=$(date +%s%N)
  "${M1_ENV[@]}" TUNLION_TEST_LATMARK=1 "$BIN" --server "$SERVER" exec m2 -- true </dev/null >/dev/null 2>"$WORK/exec.$i.err" || fails=$((fails + 1))
  e=$(date +%s%N)
  times+=($(( (e - s) / 1000000 )))
  echo "$i $((s / 1000)) $((e / 1000))" >>"$WORK/exec.windows"
done
kill "$sampler_pid" 2>/dev/null; wait "$sampler_pid" 2>/dev/null
kill -TERM "$opens_l3_pid" 2>/dev/null; wait "$opens_l3_pid" 2>/dev/null
echo "## state-file reads during the ${CALLS} warm execs: $(cat "$WORK/opens-l3.json" 2>/dev/null)"
# Per call, from the sampler: the IO and CPU stall time (PSI some/full, ms)
# and the steal ticks over the call's window, and the threads seen blocked.
python3 - "$WORK" <<'PY' || true
import os, re, sys
w = sys.argv[1]
rows = []
for line in open(os.path.join(w, "l3-sampler.txt"), errors="replace"):
    m = re.match(r"(\d+) io=(\d+)/(\d+) cpu=(\d+)/(\d+) steal=(\d+) dirty_kb=(\d+) D=\[(.*)\]", line.strip())
    if m:
        rows.append((int(m.group(1)), [int(m.group(k)) for k in range(2, 8)], m.group(8)))
def at(us):
    best = None
    for t, v, _ in rows:
        if t <= us: best = v
    return best
for line in open(os.path.join(w, "exec.windows")):
    i, s, e = (int(x) for x in line.split())
    a, b = at(s), at(e)
    if not a or not b: continue
    d = [(y - x) for x, y in zip(a, b)]
    blocked = sorted({x for t, _, bl in rows if s <= t <= e for x in bl.split() if x})
    print(f"## stalls {i} io_some={d[0] // 1000}ms io_full={d[1] // 1000}ms cpu_some={d[2] // 1000}ms steal={d[4]} dirty_kb={a[5]} blocked={' '.join(blocked)[:600]}")
PY
echo "## warm exec m1 -> m2 x${CALLS} (ms): ${times[*]}"
# Where each call spent its time: the marks of the client (exec.N.err), the
# member daemon (up-m1.log) and the acceptor (up-m2.log), in ms from the
# call's start, and the facts rebuilds each daemon ran during the call.
python3 - "$WORK" <<'PY'
import sys, os, collections, re
w = sys.argv[1]
def marks(path):
    out = []
    try:
        for line in open(path, errors="replace"):
            if line.startswith("LATMARK "):
                _, us, pid, what = line.rstrip("\n").split(" ", 3)
                out.append((int(us), what))
    except OSError:
        pass
    return out
m1, m2 = marks(os.path.join(w, "up-m1.log")), marks(os.path.join(w, "up-m2.log"))
later = []
over_budget = []
preempted = []
for line in open(os.path.join(w, "exec.windows")):
    i, s, e = (int(x) for x in line.split())
    seen = [(us, "cli " + what) for us, what in marks(os.path.join(w, f"exec.{i}.err"))]
    seen += [(us, "m1 " + what) for us, what in m1 if s <= us <= e]
    seen += [(us, "m2 " + what) for us, what in m2 if s <= us <= e]
    seen.sort()
    refresh = collections.Counter(who.split()[0] for _, who in seen if who.endswith("FACTS-REFRESH"))
    steps = " ".join(f"{who.replace('exec ', '')}@{(us - s) / 1000:.0f}" for us, who in seen if not who.endswith("FACTS-REFRESH"))
    print(f"## phases {i} total={(e - s) / 1000:.0f}ms refresh m1={refresh['m1']} m2={refresh['m2']}: {steps}")
    # Served on the pass its request woke the loop for: no new pass of the
    # member's loop between waking for the request and sending the open.
    for _, who in seen:
        if "LOOP-BUDGET-EXCEEDED" not in who:
            continue
        # The loop's own work (its thread's CPU time over the budget) fails;
        # wall time alone (blocked, or the thread descheduled on a busy
        # machine) is preemption: noted, not failed. No CPU figure: failed.
        cpu = re.search(r"cpu_ms=([0-9]+)", who)
        budget = re.search(r"budget_ms=([0-9]+)", who)
        if cpu and budget and int(cpu.group(1)) < int(budget.group(1)):
            preempted.append(f"call {i}: {who}")
        else:
            over_budget.append(f"call {i}: {who}")
    m1_seen = [who for _, who in seen if who.startswith("m1 ")]
    if "m1 exec daemon-req" in m1_seen:
        b = m1_seen.index("m1 exec daemon-req")
        a = max((k for k, who in enumerate(m1_seen[:b]) if who == "m1 exec loop-ctl"), default=-1)
        # The last wake for a control request before the open: the exec's.
        if a < 0 or "m1 exec loop-heartbeats" in m1_seen[a:b]:
            later.append(i)
    else:
        later.append(i)
open(os.path.join(w, "exec.later"), "w").write(" ".join(map(str, later)))
open(os.path.join(w, "exec.overbudget"), "w").write("\n".join(over_budget))
for line in preempted:
    print(f"## preemption (not loop work): {line}")
PY
later=$(cat "$WORK/exec.later" 2>/dev/null)
overbudget=$(cat "$WORK/exec.overbudget" 2>/dev/null)
if [ -z "$overbudget" ]; then
  ok "L9 budget: no loop pass of either daemon spent over 25 ms of its own CPU time during the ${CALLS} warm execs"
else
  bad "L9 budget: loop passes over 25 ms of loop CPU time during warm execs: $(printf '%s' "$overbudget" | head -5 | tr '\n' ';')"
fi
if [ -z "$later" ]; then
  ok "L8 same pass: each of ${CALLS} warm execs was served on the loop pass its request arrived in"
else
  bad "L8 same pass: warm execs served a pass later than their request arrived (or unmarked): calls $later"
fi
over=$(for t in "${times[@]}"; do [ "$t" -gt "$exec_budget" ] && echo "$t"; done | wc -l)
if [ "$fails" = 0 ] && [ "$over" = 0 ]; then
  ok "L3 exec: ${CALLS} warm execs each <= ${exec_budget} ms (2 RTT + 50), max $(printf '%s\n' "${times[@]}" | sort -n | tail -1) ms"
else
  bad "L3 exec: ${over} of ${CALLS} warm execs over ${exec_budget} ms (2 RTT + 50), ${fails} failed: ${times[*]}"
fi

echo "## udp drops after L3: $(udp_drops)"
# ----------------------------------------------------------------------- L4 --
echo "## udp drops before L4: $(udp_drops)"
# The bound is derived, not a margin: the round trip, plus the most a
# keystroke can wait behind access gossip already on the wire (the background
# lane carries at most the link's rate times lane::BACKGROUND_WAIT, 10 ms,
# per round trip), plus 10 ms for the two ends' handling (the pty, the loops).
background_wait_ms=10
echo_budget=$((rtt_int + background_wait_ms + 10))
python3 "$WORK/l3-sampler.py" "$WORK/l4-sampler.txt" "$O_PID" "$M1_PID" "$M2_PID" &
l4_sampler_pid=$!
eout=$(ECHO_PROBE_WINDOWS="$WORK/echo.windows" TUNLION_TEST_LATMARK=1 timeout 120 python3 "$HERE/lib/echo_probe.py" "$CALLS" "${M1_ENV[@]}" "$BIN" --server "$SERVER" shell m2 2>"$WORK/echo.err")
kill "$l4_sampler_pid" 2>/dev/null; wait "$l4_sampler_pid" 2>/dev/null
echo "## keystroke echo over a warm shell (ms): $eout"
# Where each slow keystroke waited: both members' marks in its window.
python3 - "$WORK" "$echo_budget" <<'PY' || true
import os, sys
w, budget = sys.argv[1], int(sys.argv[2])
def marks(path):
    out = []
    try:
        for line in open(path, errors="replace"):
            if line.startswith("LATMARK "):
                _, us, _, what = line.rstrip("\n").split(" ", 3)
                out.append((int(us), what))
    except OSError:
        pass
    return out
m1, m2 = marks(os.path.join(w, "up-m1.log")), marks(os.path.join(w, "up-m2.log"))
import re
srows = []
try:
    for line in open(os.path.join(w, "l4-sampler.txt"), errors="replace"):
        m = re.match(r"(\d+) io=(\d+)/(\d+) cpu=(\d+)/(\d+) steal=(\d+) dirty_kb=(\d+) D=\[(.*)\]", line.strip())
        if m:
            srows.append((int(m.group(1)), [int(m.group(k)) for k in range(2, 8)], m.group(8)))
except OSError:
    pass
def at(us):
    best = None
    for t, v, _ in srows:
        if t <= us: best = v
    return best
try:
    rows = [tuple(int(x) for x in l.split()) for l in open(os.path.join(w, "echo.windows"))]
except OSError:
    rows = []
for i, s, e in rows:
    if (e - s) < budget * 1000:
        continue
    seen = [(us, "m1 " + what) for us, what in m1 if s <= us <= e] + [(us, "m2 " + what) for us, what in m2 if s <= us <= e]
    seen.sort()
    # The loop's own phase marks repeat every pass; the busy passes say more.
    seen = [(us, who) for us, who in seen if not any(k in who for k in ("loop-verdicts", "loop-routes"))]
    print(f"## keystroke phases {i} total={(e - s) / 1000:.0f}ms: " + " ".join(f"{who.replace('exec ', '')}@{(us - s) / 1000:.0f}" for us, who in seen)[:6000])
    # What the machine did meanwhile (the sampler, as for the warm execs).
    a, b = at(s), at(e)
    if a and b:
        d = [(y - x) for x, y in zip(a, b)]
        blocked = sorted({x for t, _, bl in srows if s <= t <= e for x in bl.split() if x})
        print(f"## keystroke stalls {i} io_some={d[0] // 1000}ms io_full={d[1] // 1000}ms cpu_some={d[2] // 1000}ms steal={d[4]} blocked={' '.join(blocked)[:600]}")
PY
if python3 -c "
import json,sys
d=json.loads(sys.argv[1]); ms=d.get('ms',[])
sys.exit(0 if 'error' not in d and len(ms)==$CALLS and max(ms) <= $echo_budget else 1)" "$eout" 2>/dev/null; then
  ok "L4 echo: ${CALLS} keystrokes each echoed within ${echo_budget} ms (RTT + ${background_wait_ms} ms behind gossip + 10 ms handling)"
else
  bad "L4 echo: keystrokes over ${echo_budget} ms (RTT + ${background_wait_ms} ms behind gossip + 10 ms handling) or not echoed: $eout"
fi

echo "## udp drops after L4: $(udp_drops)"
# ----------------------------------------------------------------- L5, L6 --
# L5: a warm shell running a command that prints nothing until it is typed to
# opens (the open is the acceptor's ack, not the command's first output).
# L6: a client terminal that cannot tell its size (0x0) is served 80x24.
cat >"$WORK/ptyprobe.py" <<'PY'
import os, pty, select, sys, time, json, fcntl, termios, struct
mode, argv = sys.argv[1], sys.argv[2:]
pid, fd = pty.fork()
if pid == 0:
    if mode == "silent":
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    os.execvp(argv[0], argv)
buf = b""
def until(want, secs):
    global buf
    end = time.monotonic() + secs
    while want not in buf:
        left = end - time.monotonic()
        if left <= 0: return False
        r, _, _ = select.select([fd], [], [], left)
        if r:
            try: c = os.read(fd, 65536)
            except OSError: return False
            if not c: return False
            buf += c
    return True
if mode == "silent":
    # cat answers a typed line with the line: once echoed, once from cat.
    t = time.monotonic()
    os.write(fd, b"ping\r")
    ok = until(b"ping\r\nping", 15)
    print(json.dumps({"ok": ok, "ms": round((time.monotonic() - t) * 1000), "seen": buf[-200:].decode(errors="replace")}))
    os.write(fd, b"\x04")
else:
    # `stty size` prints "rows cols" and the shell ends: the output, or EOF.
    ok = until(b"24 80", 15)
    print(json.dumps({"ok": ok, "seen": buf[-200:].decode(errors="replace")}))
PY
sout=$(timeout 60 python3 "$WORK/ptyprobe.py" silent "${M1_ENV[@]}" "$BIN" --server "$SERVER" shell m2 cat 2>"$WORK/silent.err")
echo "## warm shell running cat: $sout"
if python3 -c "import json,sys; sys.exit(0 if json.loads(sys.argv[1]).get('ok') else 1)" "$sout" 2>/dev/null; then
  ok "L5 silent: a warm shell running a command that prints nothing opens and carries input"
else
  bad "L5 silent: a warm shell running cat did not open: $sout"
fi
zout=$(timeout 60 python3 "$WORK/ptyprobe.py" size "${M1_ENV[@]}" "$BIN" --server "$SERVER" shell m2 stty size 2>"$WORK/size.err")
echo "## remote size for a 0x0 terminal: $zout"
if python3 -c "import json,sys; sys.exit(0 if json.loads(sys.argv[1]).get('ok') else 1)" "$zout" 2>/dev/null; then
  ok "L6 size: a terminal that cannot tell its size is served 80x24"
else
  bad "L6 size: a 0x0 terminal was not served 80x24: $zout"
fi

# ---------------------------------------------------------------------- L10 --
echo "## udp drops before L10: $(udp_drops)"
# A slow disk is not a slow exec. After the shells (L4-L6), so the stalled
# writes it leaves behind (gossip of its execs' records, applied at 300 ms an
# fsync) land on no latency gate; before L7, which freezes m1. Every fsync of both members' access stores
# now first waits 300 ms (`TUNLION_TEST_DISK_STALL_FILE`): the writer stalls
# holding the store's lock, as a disk whose journal is behind does (seen on
# CI runners: 150-260 ms IO stalls, daemon threads in jbd2_log_wait_commit).
# 20 more warm execs must each take what a warm exec takes, 2 RTT + 50 ms:
# nothing an exec waits for may wait on the disk (the audit record of the
# exec it serves included).
echo 300 >"$WORK/disk-stall-ms"
stall_times=()
stall_fails=0
for ((i = CALLS + 1; i <= 2 * CALLS; i++)); do
  s=$(date +%s%N)
  "${M1_ENV[@]}" TUNLION_TEST_LATMARK=1 "$BIN" --server "$SERVER" exec m2 -- true </dev/null >/dev/null 2>"$WORK/exec.$i.err" || stall_fails=$((stall_fails + 1))
  e=$(date +%s%N)
  stall_times+=($(( (e - s) / 1000000 )))
  echo "$i $((s / 1000)) $((e / 1000))" >>"$WORK/exec.windows"
done
rm -f "$WORK/disk-stall-ms"
echo "## warm exec m1 -> m2 x${CALLS} with every store fsync stalled 300 ms (ms): ${stall_times[*]}"
# Where each slow one waited: its marks, as for L3.
python3 - "$WORK" "$((CALLS + 1))" <<'PY'
import os, sys
w, first = sys.argv[1], int(sys.argv[2])
def marks(path):
    out = []
    try:
        for line in open(path, errors="replace"):
            if line.startswith("LATMARK "):
                _, us, _, what = line.rstrip("\n").split(" ", 3)
                if not any(k in what for k in ("loop-heartbeats", "loop-verdicts", "loop-routes")):
                    out.append((int(us), what))
    except OSError:
        pass
    return out
m1, m2 = marks(os.path.join(w, "up-m1.log")), marks(os.path.join(w, "up-m2.log"))
for line in open(os.path.join(w, "exec.windows")):
    i, s, e = (int(x) for x in line.split())
    if i < first or (e - s) < 200_000:
        continue
    seen = [(us, "cli " + what) for us, what in marks(os.path.join(w, f"exec.{i}.err"))]
    seen += [(us, "m1 " + what) for us, what in m1 if s <= us <= e]
    seen += [(us, "m2 " + what) for us, what in m2 if s <= us <= e]
    seen.sort()
    print(f"## stalled-disk phases {i} total={(e - s) / 1000:.0f}ms: " + " ".join(f"{who.replace('exec ', '')}@{(us - s) / 1000:.0f}" for us, who in seen))
PY
stall_over=$(for t in "${stall_times[@]}"; do [ "$t" -gt "$exec_budget" ] && echo "$t"; done | wc -l)
if [ "$stall_fails" = 0 ] && [ "$stall_over" = 0 ]; then
  ok "L10 slow disk: ${CALLS} warm execs with every store fsync stalled 300 ms each <= ${exec_budget} ms, max $(printf '%s\n' "${stall_times[@]}" | sort -n | tail -1) ms"
else
  bad "L10 slow disk: ${stall_over} of ${CALLS} warm execs over ${exec_budget} ms with every store fsync stalled 300 ms, ${stall_fails} failed: ${stall_times[*]}"
fi

echo "## udp drops after L10: $(udp_drops)"
# ----------------------------------------------------------------------- L7 --
# Removed means refused: the moment an access change made on a device by
# another process returns (the owner freezing m1, on the owner's device), the
# daemon there refuses m1, with no window. Admissions decide over the loop's
# facts; an owner-signed change returns only after the daemon answered its
# access-sync (`membership_confirm::after_change`, from `sign_now_checked`).
# An end-to-end guard of the property: it does not isolate that sync. With
# the sync removed it still passed, because any reload of the owner's store
# (here, gossip arriving from a member) republishes the cut set too.
"${M1_ENV[@]}" "$BIN" --server "$SERVER" exec alpha -- true </dev/null >/dev/null 2>"$WORK/l7-before.err" \
  || fixture_die "setup: m1 is not admitted on the owner: $(tail -2 "$WORK/l7-before.err")"
# The owner freezes m1 at the prompt on its own device (confirmed, and signed
# by the command itself with the owner key the device holds), and nothing in
# the fixture asks the daemon anything before the exec.
echo '[{"expect": "Freeze m1 now\\? \\[y/N\\]", "send": "y\r"}]' >"$WORK/freeze.steps"
env TUNLION_CONFIG_DIR="$DA" python3 "$HERE/lib/pty_steps.py" "$WORK/freeze.log" "$WORK/freeze.steps" -- \
  "$BIN" freeze "$(access_key "$WORK/m1")" >/dev/null 2>&1 \
  || fixture_die "setup: the freeze at the prompt failed: $(tail -c 600 "$WORK/freeze.log")"
"${M1_ENV[@]}" "$BIN" --server "$SERVER" exec alpha -- true </dev/null >/dev/null 2>"$WORK/l7-after.err"; rc=$?
if [ "$rc" != 0 ] && [ "$rc" != 124 ]; then
  ok "L7 refused: an exec right after the freeze returned was refused (exit $rc)"
else
  bad "L7 refused: an exec right after the freeze returned was admitted (exit $rc): $(tail -2 "$WORK/l7-after.err")"
fi

# LINK_LATENCY_HOLD=1 keeps the fleet up for a person to look (until the
# fifo it names is written).
if [ -n "${LINK_LATENCY_HOLD:-}" ]; then
  mkfifo "$WORK/hold"; echo "## holding: write to $WORK/hold to end (pid $$)"; read -r _ <"$WORK/hold"
fi
echo
echo "link-latency gates: $PASS passed, $FAIL failed${FAILED:+ ($FAILED)}"
[ "$FAIL" = 0 ]
