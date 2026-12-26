#!/usr/bin/env bash
# Enrolment pickup, live: a store change on the owner starts the members'
# fanout at once, whoever wrote it. `add --for device` signs the new device's
# Enrol in the CLI process, not in the daemon; the owner's daemon must start
# gossiping it on that write, not on its periodic round. Before the fix the
# daemon noticed it 0.3 to 5.8 s later on a LAN netns fleet (2026-12-19).
# Standalone, hermetic, fixture port 8213.
#
#   TUNLION_BIN=/path/to/tunlion ./enrol-pickup-gates.sh
#
# Topology, each node with its own HOME and config dir:
#   alpha    owner, daemon up
#   bravo    joined device, daemon up (the member that must hear the change)
#   charlie  joined while both run: its Enrol is the change measured
#
# Every daemon's output is stamped with wall-clock milliseconds as it is
# written, and the owner's access/objects.log is watched through inotify for
# the write (an event, not a poll), so the numbers are times, not log-second
# guesses. Every wait follows a log or an event under one bound: no sleep.
#
# Gates:
#   P0  the instruments are present: the write is seen, the owner logs its
#       gossip sends, bravo logs what it applies
#   P1  the owner's first gossip send after charlie's Enrol is written comes
#       within PICKUP_MS (200) of the write
#   P2  bravo applies the owner's new object within APPLY_MS (1000) of the write
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=${PORT:-8213}
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-enrol-pickup.XXXXXX")"
DA="$WORK/alpha"
PICKUP_MS=${PICKUP_MS:-200}
APPLY_MS=${APPLY_MS:-1000}

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

for n in alpha bravo charlie; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop"; done
mkdir -p "$WORK/Adrop"
export HOME="$WORK/home-alpha"

stamp() { # stamp FILE: append stdin to FILE, each line prefixed with epoch seconds.millis
  python3 -u -c 'import sys, time
out = open(sys.argv[1], "a")
for line in sys.stdin:
    out.write("%.3f %s" % (time.time(), line)); out.flush()' "$1"
}
up_stamped() { # up_stamped NAME CONFIG_DIR DROP_DIR
  # The log exists before the daemon starts. The stamper opens it only once
  # its interpreter is up (22 to 152 ms on a loaded box), and
  # access_store_reached, run right after, refuses a log that is not there
  # yet: that read as "the owner's grants never reached bravo".
  : > "$WORK/up-$1.log"
  env HOME="$WORK/home-$1" TUNLION_CONFIG_DIR="$2" TUNLION_L2=1 TUNLION_LOG=debug \
    "$BIN" --server "$SERVER" up --dir "$3" > >(stamp "$WORK/up-$1.log") 2>&1 &
  FIX_PIDS+=($!)
}
first_after() { # first_after FILE EPOCH REGEX: the stamp of the first matching line at or after EPOCH
  awk -v t="$2" -v re="$3" '$1 >= t && $0 ~ re { print $1; exit }' "$1" 2>/dev/null
}
ms_between() { python3 -c 'import sys; print(int(round((float(sys.argv[2]) - float(sys.argv[1])) * 1000)))' "$1" "$2"; }
follow_until() { # follow_until FILE FROM_LINE REGEX SECS: block until a line from FROM_LINE on matches
  # grep decides; the follower is stopped once it has (a pipeline's status
  # under pipefail would be the follower's SIGPIPE, not the match).
  local fd pid rc=1
  exec {fd}< <(exec timeout "$4" tail -n +"$2" -F "$1" 2>/dev/null)
  pid=$!
  grep -qm1 -E "$3" <&"$fd" && rc=0
  kill "$pid" 2>/dev/null
  exec {fd}<&-
  return $rc
}
lines_in() { wc -l <"$1"; }

echo "bin=$BIN ($(sha256sum "$BIN" | cut -c1-16))"
"$BIN" --version

start_backend
init_owner "$DA"
up_stamped alpha "$DA" "$WORK/Adrop"
follow_until "$WORK/up-alpha.log" 1 "tunlion up, " 30 || fixture_die "setup: the owner's daemon never said it was up"
enroll_delegate bravo
up_stamped bravo "$WORK/bravo" "$WORK/bravo-drop"
access_store_reached "$DA" "$WORK/bravo" 60 "$WORK/up-bravo.log" || fixture_die "setup: $ACCESS_REACHED_WHY"
# The measured window starts only once bravo's daemon answers the owner's
# store as equal: the owner's access-sync reply lists the members that
# confirmed. A daemon still starting holds its store lane for seconds, and a
# window opened then measures its start, not the fanout.
# Fault injection for the ordering below (HOLD_BRAVO_AT_LINK=SECS): bravo's
# daemon is stopped the moment the owner opens its link, so the link cannot
# reach Up until it resumes. With the sync sent on admission, as before, this
# answered {"confirmed":[]} 3 of 3 times on build-1: the CI failure, on demand.
if [ -n "${HOLD_BRAVO_AT_LINK:-}" ]; then
  follow_until "$WORK/up-alpha.log" 1 'link opened .*name="bravo"' 60 || fixture_die "setup: the owner never opened bravo's link"
  bravo_pid=$(cat "$WORK/bravo/up.pid" 2>/dev/null)
  [ -n "$bravo_pid" ] && kill -STOP "$bravo_pid" || fixture_die "setup: HOLD_BRAVO_AT_LINK set but bravo's daemon pid is unknown"
  ( sleep "$HOLD_BRAVO_AT_LINK"; kill -CONT "$bravo_pid" ) &
fi
follow_until "$WORK/up-alpha.log" 1 "fleet device 'bravo' joined the mesh" 60 || fixture_die "setup: the owner never admitted bravo's link"
# Admission ("joined the mesh") is logged on the fleet hello, which can come
# before the owner has applied bravo's identity proof: on CI (2ca529010) the
# link was still Dialing with no key for 106 ms after it. access-sync asks only the links that are Up with a
# key, so a sync sent in that window asks nobody and answers at once with an
# empty confirmation. The owner's verdict that makes bravo's link Up, keyed by
# bravo's device key, is the event access-sync's selection reads.
bravo_key=$(access_key "$WORK/bravo")
follow_until "$WORK/up-alpha.log" 1 "link verdict [A-Za-z]+ -> Up .*name=\"bravo\" .*key=${bravo_key:0:20}" 60 \
  || fixture_die "setup: the owner never held bravo's link Up with bravo's key"
synced=$(python3 - "$DA/control.sock" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(60)
try:
    s.connect(sys.argv[1]); s.sendall(b'{"op":"access-sync"}\n')
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk: break
        buf += chunk
    print(buf.decode().strip())
except OSError as e:
    print("error: %s" % e)
PY
)
case "$synced" in *"$(access_key "$WORK/bravo")"*) ;; *) fixture_die "setup: bravo never confirmed the owner's store: ${synced:-no reply}" ;; esac

# The write, as an event: the first change to the owner's object log after
# the watch is armed, its time taken when the kernel reports it.
OBJ="$DA/access/objects.log"
[ -f "$OBJ" ] || fixture_die "setup: no owner store log at $OBJ"
exec {watchfd}< <(exec timeout 120 python3 -u -c 'import ctypes, os, sys, time
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.inotify_init()
if fd < 0 or libc.inotify_add_watch(fd, sys.argv[1].encode(), 0x2) < 0:  # IN_MODIFY
    print("no-inotify", flush=True); sys.exit(0)
print("armed", flush=True)
os.read(fd, 4096)
print("%.6f" % time.time(), flush=True)' "$OBJ")
read -r -t 30 -u "$watchfd" armed || armed=""
[ "$armed" = armed ] || fixture_die "setup: the write watch did not arm (${armed:-no answer}): P1 and P2 would measure nothing"
bravo_from=$(( $(lines_in "$WORK/up-bravo.log") + 1 ))
enroll_delegate charlie
sig=""
read -r -t 60 -u "$watchfd" sig || sig=""
exec {watchfd}<&-
# bravo holds the change when it logs the apply: followed, under the bound a
# late pickup (the periodic round) still lands in.
follow_until "$WORK/up-bravo.log" "$bravo_from" 'access store: .* applied from' 30

say "P0: instruments present"
sends=$(grep -c "gossip trace send" "$WORK/up-alpha.log" 2>/dev/null)
applies=$(grep -c "access store: .* applied from" "$WORK/up-bravo.log" 2>/dev/null)
if [ -n "$sig" ] && [ "${sends:-0}" -gt 0 ] && [ "${applies:-0}" -gt 0 ]; then
  ok "gateP0: the Enrol write was seen ($sig), the owner logs gossip sends ($sends), bravo logs applies ($applies)"
else
  bad "gateP0: an instrument is missing: write=${sig:-none} owner sends=${sends:-0} bravo applies=${applies:-0}; P1/P2 would measure nothing"
  exit 1
fi

say "P1: the owner starts the fanout on the write"
pick=$(first_after "$WORK/up-alpha.log" "$sig" 'gossip trace send')
if [ -n "$pick" ]; then
  pms=$(ms_between "$sig" "$pick")
  if [ "$pms" -le "$PICKUP_MS" ]; then ok "gateP1: the owner's first gossip send came ${pms} ms after the Enrol write (bound ${PICKUP_MS} ms)"
  else bad "gateP1: the owner's first gossip send came ${pms} ms after the Enrol write (bound ${PICKUP_MS} ms): the write waited for the periodic round"; fi
else bad "gateP1: the owner sent no gossip after the Enrol write"; fi

say "P2: the member holds the change"
got=$(first_after "$WORK/up-bravo.log" "$sig" 'access store: .* applied from')
if [ -n "$got" ]; then
  ams=$(ms_between "$sig" "$got")
  if [ "$ams" -le "$APPLY_MS" ]; then ok "gateP2: bravo applied the owner's new object ${ams} ms after the write (bound ${APPLY_MS} ms)"
  else bad "gateP2: bravo applied the owner's new object ${ams} ms after the write (bound ${APPLY_MS} ms)"; fi
else bad "gateP2: bravo never applied the owner's new object"; fi

declare_known_red_summary
[ "$FAIL" = 0 ]
