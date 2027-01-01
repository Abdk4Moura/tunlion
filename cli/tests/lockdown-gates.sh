#!/usr/bin/env bash
# Lockdown, end to end on one host: a primary device in lockdown refuses every
# remote shell whatever it granted, ends the one already open, still accepts
# files, and only a command run on it turns lockdown off. Standalone,
# hermetic, fixture port 8291 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./lockdown-gates.sh
#
# Topology: alpha is the primary device (it holds the owner key) and serves;
# bravo is enrolled with a shell grant on alpha.
#
# Gates:
#   G  `tunlion set lockdown off` run inside a served shell is refused: lockdown
#      is turned off only by someone at the device
#   A  the granted shell streams before lockdown                (positive control)
#   B0 the remote shell is dead when `tunlion set lockdown on` returns: the
#      daemon ends every served session before it answers
#   B1 a process a remote shell left behind with `setsid` (its shell already
#      exited) is gone when `set lockdown on` returns
#   B  `tunlion set lockdown on` at alpha ends the open shell: nonzero, with
#      "in lockdown" on the initiator's stderr, within the recheck grace
#   C  a new shell is refused, by name, with the way off and the files line,
#      and never as "can't reach"
#   D  alpha's status says it is locked down (text and --json)
#   E  files still arrive at alpha while it is locked down
#   H1 a settings-file edit to off (any process as the user) leaves lockdown on
#   H2 removing the latch as well leaves the running daemon in lockdown
#   K1-K3 without a terminal join-key create is refused (no Touch ID here); from
#      a served session join-key create and lockdown off are refused first
#   H3 without a terminal, `set lockdown off` is refused (exit 4): it needs a
#      person at the device, and lockdown holds
#   F  `tunlion set lockdown off` at alpha, approved with the recovery phrase
#      at its terminal: the granted shell runs again
set -uo pipefail
# Run clean of a served-session marker: a gate itself run inside a served
# exec would otherwise be among the processes lockdown ends.
if [ -n "${TUNLION_REMOTE_SESSION:-}" ]; then exec env -u TUNLION_REMOTE_SESSION bash "$0" "$@"; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8291
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-lockdown.XXXXXX")"
DA="$WORK/A"
GRACE=15   # > the 5 s recheck, with slack for a slow box

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

start_backend
init_owner "$DA"
start_acceptor "$DA"
enroll_delegate bravo --allow transfer,shell
# bravo is one of alpha's devices: its verbs ride its own daemon's link (a member is never dialed cold).
start_member "$WORK/bravo" bravo

at_alpha() { env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" "$@"; }
from_bravo() { env TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" "$@"; }
# Each tick also leaves a file on alpha (this host), so the gate can tell when
# the REMOTE shell stopped, not only when the client noticed.
shell_tick() {
  from_bravo shell alpha -- "for i in \$(seq 1 60); do echo TICK-\$i; touch $WORK/remote-tick-\$i; sleep 1; done"
}
ticks() { ls "$WORK" | grep -c '^remote-tick-'; }

say G
fs_cli 60 env TUNLION_CONNECT_SECS=45 TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" \
  shell alpha -- "$BIN set lockdown off; echo rc=\$?" </dev/null
fs_out >"$WORK/G.out"; cat "$WORK/G.out"
if grep -q "never from a remote session" "$WORK/G.out" && grep -qE "rc=[1-9]" "$WORK/G.out"; then
  ok "gateG: lockdown off is refused inside a served shell"
else bad "gateG: a served shell could run set lockdown off: $(tail -3 "$WORK/G.out" | tr '\n' ' ')"; fi

say A
shell_tick >"$WORK/pty.out" 2>"$WORK/pty.err" &
SHELL_PID=$!; FIX_PIDS+=($SHELL_PID)
sleep 6
if grep -q "TICK-" <<<"$(tail -3 "$WORK/pty.out")"; then
  ok "gateA: the granted shell streams before lockdown"
else
  bad "gateA: shell never established, the rest proves nothing"
  tail -5 "$WORK/pty.err"
  exit 1
fi

# A remote shell leaves a process behind in its own session and exits.
fs_cli 60 env TUNLION_CONNECT_SECS=45 TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" \
  shell alpha -- "setsid sh -c 'echo \$\$ > $WORK/orphan.pid; exec sleep 1000' </dev/null >/dev/null 2>&1 & sleep 2" </dev/null
fs_out >"$WORK/orphan.out"
for _ in $(seq 1 20); do [ -s "$WORK/orphan.pid" ] && break; sleep 0.5; done
ORPHAN=$(cat "$WORK/orphan.pid" 2>/dev/null)
echo "## left-behind process: ${ORPHAN:-none} ($(tail -2 "$WORK/orphan.out" | tr '\n' ' '))"

# Whether PID is still running. `kill -0` also succeeds on a zombie: a
# process already killed whose parent has not reaped it yet, which made B1
# flake. Gone means no such process, or state Z (zombie).
running() { # running PID
  local st
  if [ -r "/proc/$1/stat" ]; then
    st=$(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f1)
  else
    st=$(ps -o stat= -p "$1" 2>/dev/null | tr -d ' ')
  fi
  [ -n "$st" ] && [ "${st#Z}" = "$st" ]
}

say B
at_alpha set lockdown on >"$WORK/on.out" 2>&1; on_rc=$?
orphan_alive=0; [ -n "$ORPHAN" ] && running "$ORPHAN" && orphan_alive=1
n_at_return=$(ticks)
cat "$WORK/on.out"
sleep 3
n_after=$(ticks)
echo "## remote ticks when set returned: $n_at_return; 3 s later: $n_after"
if [ "$n_at_return" -gt 0 ] && [ "$n_after" = "$n_at_return" ]; then
  ok "gateB0: the remote shell was dead when \`set lockdown on\` returned"
else bad "gateB0: the remote shell kept running after set returned ($n_at_return then $n_after ticks)"; fi
if [ -z "$ORPHAN" ]; then bad "gateB1: the remote shell never left its process behind, so nothing was measured"
elif [ "$orphan_alive" = 0 ]; then ok "gateB1: the process a remote shell left behind (setsid) was gone when set returned"
else bad "gateB1: the left-behind process $ORPHAN survived lockdown"; kill "$ORPHAN" 2>/dev/null; fi
sleep "$GRACE"
wedged=0
if kill -0 "$SHELL_PID" 2>/dev/null; then wedged=1; kill "$SHELL_PID" 2>/dev/null; fi
wait "$SHELL_PID" 2>/dev/null; rc=$?
echo "## set rc=$on_rc; shell rc=$rc wedged=$wedged; stderr: $(tail -3 "$WORK/pty.err" | tr '\n' ' ')"
if [ "$on_rc" != 0 ]; then bad "gateB: tunlion set lockdown on failed (rc $on_rc)"
elif [ "$wedged" = 1 ]; then bad "gateB: the open shell kept running ${GRACE}s after lockdown"
elif [ "$rc" = 0 ]; then bad "gateB: the cut shell exited 0 (false success)"
elif grep -q "in lockdown" "$WORK/pty.err"; then ok "gateB: lockdown ended the open shell, nonzero, saying why"
else bad "gateB: the shell ended without the lockdown reason"; fi

say C
fs_cli 60 env TUNLION_CONNECT_SECS=45 TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" \
  shell alpha -- echo SHELL-MARK-C </dev/null
rcC=$(fs_rc); fs_out >"$WORK/C.out"; cat "$WORK/C.out"
if grep -q SHELL-MARK-C "$WORK/C.out"; then bad "gateC1: a locked-down device opened a shell"
elif [ "$rcC" != 0 ] && ! grep -q "can't reach" "$WORK/C.out"; then ok "gateC1: refused (rc $rcC), not reported as unreachable"
else bad "gateC1: rc=$rcC"; fi
if grep -q "alpha is in lockdown, so it refuses shells and folders" "$WORK/C.out" \
   && grep -qE "To turn it off from your own device:  tunlion set lockdown off --device alpha|Only its owner can turn lockdown off" "$WORK/C.out" \
   && grep -q "Sending files still works:  tunlion send <file> --to alpha" "$WORK/C.out"; then
  ok "gateC2: the refusal names lockdown, the way off and the files line"
else bad "gateC2: the lockdown refusal text is missing"; fi
if grep -qi "primary" "$WORK/C.out"; then bad "gateC3: the refusal names the primary device"
else ok "gateC3: the refusal does not say what kind of device alpha is"; fi

say D
at_alpha status >"$WORK/D.out" 2>&1
at_alpha status --json >"$WORK/D.json" 2>/dev/null
if grep -q "Locked down: no remote access to this device" "$WORK/D.out" \
   && "$PYV" -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["lockdown"] is True else 1)' "$WORK/D.json"; then
  ok "gateD: status says alpha is locked down (text and --json)"
else bad "gateD: status does not say it: $(head -5 "$WORK/D.out" | tr '\n' ' ')"; fi

say E
echo "lockdown files $$" >"$WORK/while-locked.txt"
timeout 60 env TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" send "$WORK/while-locked.txt" --to alpha \
  >"$WORK/E.out" 2>&1 </dev/null; rcE=$?
sleep 1
if [ "$rcE" = 0 ] && [ -f "$WORK/Adrop/while-locked.txt" ]; then ok "gateE: files still arrive while locked down"
else bad "gateE: send rc=$rcE: $(tail -3 "$WORK/E.out" | tr '\n' ' ')"; fi

# A shell from bravo: refused while lockdown holds, run once it is off.
remote_refused() { # remote_refused TAG
  fs_cli 60 env TUNLION_CONNECT_SECS=45 TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" \
    shell alpha -- echo "MARK-$1" </dev/null
  ! grep -q "MARK-$1" <<<"$(fs_out)" && grep -q "in lockdown" <<<"$(fs_out)"
}

say H
# Any process running as the user (a leftover of a served shell, say) edits
# the settings file to off, then also removes the latch: lockdown holds.
sed -i 's/^lockdown on$/lockdown off/' "$DA/config"
sleep 3
if remote_refused H1 && grep -q "^lockdown off$" "$DA/config"; then
  ok "gateH1: a settings-file edit to off leaves lockdown on"
else bad "gateH1: the file edit turned lockdown off: $(fs_out | tail -2 | tr '\n' ' ')"; fi
rm -f "$DA/lockdown.latch"
sleep 3
if remote_refused H2; then ok "gateH2: removing the latch too leaves the running daemon in lockdown"
else bad "gateH2: lockdown went off without the owner's approval"; fi
sed -i 's/^lockdown off$/lockdown on/' "$DA/config"
# Without a terminal, lockdown off needs a person: refused, and it holds.
at_alpha set lockdown off >"$WORK/H3.out" 2>&1 </dev/null; rcH3=$?
if [ "$rcH3" = 4 ] && grep -q "needs your approval from a person at this device" "$WORK/H3.out" && remote_refused H3; then
  ok "gateH3: without a terminal, lockdown off is refused (exit 4) and lockdown holds"
else bad "gateH3: rc=$rcH3: $(tail -2 "$WORK/H3.out" | tr '\n' ' ')"; fi
# The desktop's no-terminal owner actions: join-key create signs only with Touch
# ID (none here: refused, no key, no phrase prompt), and a served session is
# refused before anything is asked, with or without a terminal flag.
at_alpha join-key create --group ci --json >"$WORK/K1.out" 2>&1 </dev/null; rcK1=$?
if [ "$rcK1" = 4 ] && grep -q "a join key is made only with Touch ID" "$WORK/K1.out" \
   && ! grep -q "tlk_" "$WORK/K1.out" && ! grep -qi "recovery phrase:" "$WORK/K1.out"; then
  ok "gateK1: without a terminal and Touch ID, join-key create is refused (exit 4), no key made"
else bad "gateK1: rc=$rcK1: $(tail -2 "$WORK/K1.out" | tr '\n' ' ')"; fi
# Record this script as a served session's root for config dir $1, as a
# serving daemon records a shell it serves (served_procs::ROOTS_DIR): every
# command the script runs from here is inside that session. Linux (/proc).
served_here() {
  local rest; rest=$(cat /proc/$$/stat); rest=${rest##*) }
  # shellcheck disable=SC2086
  set -- $rest
  mkdir -p "$SERVED_CFG/served" && printf 'daemon 1 -1 -1\nroot %s %s %s %s\n' "$$" "$3" "$4" "${20}" >"$SERVED_CFG/served/1"
}
SERVED_CFG="$DA" served_here
TUNLION_REMOTE_SESSION=1 at_alpha join-key create --group ci >"$WORK/K2.out" 2>&1 </dev/null; rcK2=$?
if [ "$rcK2" = 4 ] && grep -q "never from a remote session" "$WORK/K2.out" && ! grep -q "tlk_" "$WORK/K2.out"; then
  ok "gateK2: from a served session, join-key create is refused before any prompt"
else bad "gateK2: rc=$rcK2: $(tail -2 "$WORK/K2.out" | tr '\n' ' ')"; fi
TUNLION_REMOTE_SESSION=1 at_alpha set lockdown off --json >"$WORK/K3.out" 2>&1 </dev/null; rcK3=$?
rm -f "$DA/served/1"
if [ "$rcK3" = 4 ] && grep -q "never from a remote session" "$WORK/K3.out" && remote_refused K3; then
  ok "gateK3: from a served session, lockdown off is refused before any prompt, and it holds"
else bad "gateK3: rc=$rcK3: $(tail -2 "$WORK/K3.out" | tr '\n' ' ')"; fi

say F
# The owner approves at alpha's terminal with the recovery phrase.
T="tmux -L ldoff-$$"
$T new-session -d -x 160 -y 20 "env TUNLION_CONFIG_DIR=$DA $BIN --server $SERVER set lockdown off; echo rc=\$? > $WORK/off.rc; sleep 5"
for _ in $(seq 1 40); do grep -qi "recovery phrase" <<<"$($T capture-pane -p 2>/dev/null)" && break; sleep 0.5; done
$T send-keys "$(tr -s ' \n' ' ' <"$(access_phrase "$DA")" | sed 's/^ *//; s/ *$//')" Enter
for _ in $(seq 1 60); do [ -s "$WORK/off.rc" ] && break; sleep 0.5; done
$T capture-pane -p >"$WORK/off.out" 2>/dev/null
$T kill-server 2>/dev/null
echo "## lockdown off: $(cat "$WORK/off.rc" 2>/dev/null) $(tail -2 "$WORK/off.out" 2>/dev/null | tr '\n' ' ')"
sleep 2
fs_cli 60 env TUNLION_CONNECT_SECS=45 TUNLION_CONFIG_DIR="$WORK/bravo" "$BIN" --server "$SERVER" \
  shell alpha -- echo SHELL-MARK-F </dev/null
if grep -q "rc=0" "$WORK/off.rc" 2>/dev/null && [ "$(fs_rc)" = 0 ] && grep -q SHELL-MARK-F <<<"$(fs_out)"; then ok "gateF: lockdown off with the owner's approval, the granted shell runs again"
else bad "gateF: rc=$(fs_rc): $(fs_out | tail -3 | tr '\n' ' ')"; fi

echo
echo "lockdown gates: $PASS passed, $FAIL failed${FAILED:+ ($FAILED )}"
echo "work: $WORK"
[ "$FAIL" = 0 ]
