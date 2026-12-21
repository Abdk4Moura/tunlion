#!/usr/bin/env bash
# A held access lock never stops a daemon. Standalone, hermetic, fixture port
# 8184 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./access-lock-hold-gates.sh
#
# WHY THIS EXISTS. An access decision (an exec, shell, stream or route
# admission, and the rechecks of what is open) read the access store under its
# cross-process lock, `access.lock`, and waited for it with no bound, on the
# thread it ran on: the daemon's event loop among them. Any other process
# holding the lock (a CLI command, a stopped process) stopped the loop for as
# long as it held it; the peers' links died and execs to the device failed
# (dovm, 2026-12-10: a 37 s stall). Reproduced by holding the lock for 40 s on
# a key-joined runner with an owner exec'ing to it once a second: the runner's
# loop stalled for the whole hold, its links died, execs got rc 6 after 10 s.
#
# Against one owner daemon and one runner box, both pinned to two CPUs (the
# size of the box it happened on), the runner's lock is held for HOLD seconds:
#
#   H0  premise: the owner reaches the box (exec runs) before the hold
#   H1  the runner's event loop never stalls during the hold
#   H2  every exec during the hold is REFUSED, and none waits for the lock:
#       each ends, refused, within 15 s
#   H3  the runner's link to the owner does not die during the hold
#   H4  POSITIVE once the lock is free, an exec runs again

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
REAL_BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8184
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
HOLD="${HOLD:-40}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-lockhold.XXXXXX")"
DA="$WORK/owner"
W1="$WORK/w1"

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

[ -x "$REAL_BIN" ] || { echo "no tunlion binary at $REAL_BIN"; exit 2; }
command -v flock >/dev/null || { echo "flock(1) is required"; exit 2; }
# Two CPUs, as on the box it happened on: two runtime workers.
BIN="$WORK/tunlion"
if command -v taskset >/dev/null && taskset -c 0,1 true 2>/dev/null; then
  printf '#!/bin/sh\nexec taskset -c 0,1 %s "$@"\n' "$REAL_BIN" >"$BIN.new.$$"
else
  printf '#!/bin/sh\nexec %s "$@"\n' "$REAL_BIN" >"$BIN.new.$$"
fi
chmod +x "$BIN.new.$$"
mv -f "$BIN.new.$$" "$BIN"

O_ENV=(env TUNLION_CONFIG_DIR="$DA")

start_backend
init_owner "$DA"
start_acceptor "$DA"

fs_cli 45 "${O_ENV[@]}" "$BIN" --server "$SERVER" add --for runner --name worker \
  --allow transfer,shell --reuse 3 --expires 1h --out "$WORK/runner-inv.txt" --yes --no-interactive \
  || fixture_die "setup: minting the runner invitation failed: $(fs_out | tail -2 | tr '\n' ' ')"

env TUNLION_CONFIG_DIR="$W1" TUNLION_JOIN_KEY="$(cat "$WORK/runner-inv.txt")" TUNLION_LEASE=900s \
  "$BIN" --server "$SERVER" up --dir "$W1-drop" --no-interactive >"$WORK/runner.log" 2>&1 &
FIX_PIDS+=($!)
# The runner invitation is the grant: the box adopts the owner's mesh objects
# and signs, as itself, the invitation's verbs (files, shell) to the owner's
# devices (own_enrol::adopt_runner). It is not a member, so its store is not
# activated, and an inactive store with files still decides every admission
# (access_gate::decide_for) under the same lock. It says so once adopted.
# The read blocks on the box's log until the line is written (lib/ceremony.sh).
_ceremony_wait "$WORK/runner.log" "devices may use this box for: files, shell" 30 \
  || fixture_die "setup: the box never adopted the owner's grants: $(tail -3 "$WORK/runner.log" | tr '\n' ' ')"
LOCK="$W1/access/access.lock"
[ -s "$W1/access/objects.log" ] && [ -e "$LOCK" ] || fixture_die "setup: the box holds no access store to decide from"

# ==================================================================== GATE H0 ==
say "H0: the owner reaches the box before the hold"
rc0=1
for _ in $(seq 1 30); do
  timeout 20 "${O_ENV[@]}" "$BIN" --server "$SERVER" exec worker -- /bin/true </dev/null >/dev/null 2>"$WORK/H0.err" && { rc0=0; break; }
  sleep 1
done
if [ "$rc0" = 0 ]; then
  ok "gateH0: exec to the box ran"
else
  cat "$WORK/H0.err"
  bad "gateH0: exec to the box did not run, so the hold below would prove nothing"
fi

# ============================================================== GATES H1-H3 ==
say "H1-H3: the box's access lock is held for ${HOLD}s"
probe() {
  # Stop well before the release, so no probe straddles it.
  local end=$(( $(date +%s) + HOLD - 6 ))
  while [ "$(date +%s)" -lt "$end" ]; do
    local t0 t1 rc
    t0=$(date +%s%N)
    timeout 40 "${O_ENV[@]}" "$BIN" --server "$SERVER" exec worker -- /bin/true </dev/null >/dev/null 2>>"$WORK/probe.err"
    rc=$?
    t1=$(date +%s%N)
    echo "rc=$rc ms=$(( (t1 - t0) / 1000000 ))"
    sleep 1
  done
}
MARK=$(wc -l <"$WORK/runner.log")
flock "$LOCK" sleep "$HOLD" &
HOLDER=$!
sleep 1
probe >"$WORK/probe.log"
wait "$HOLDER"
# A link that died while the loop was held is dropped on the first pass
# after it: look past the release too.
sleep 6
DURING=$(tail -n +"$((MARK + 1))" "$WORK/runner.log")
echo "## probes:"; cat "$WORK/probe.log"
if printf '%s\n' "$DURING" | grep -q "event loop stalled"; then
  printf '%s\n' "$DURING" | grep "event loop"
  bad "gateH1: the box's event loop stalled while its access lock was held"
else
  ok "gateH1: the box's event loop kept running through the hold"
fi
SLOW=$(awk -F'ms=' '$2 > 15000' "$WORK/probe.log" | wc -l)
RAN=$(grep -c '^rc=0 ' "$WORK/probe.log")
N=$(wc -l <"$WORK/probe.log")
if [ "$N" -ge 3 ] && [ "$SLOW" = 0 ] && [ "$RAN" = 0 ]; then
  ok "gateH2: every exec during the hold was refused within 15 s ($N probes)"
else
  bad "gateH2: of $N execs during the hold, $RAN ran and $SLOW took over 15 s (they must be refused, fast)"
fi
if printf '%s\n' "$DURING" | grep -q "died, dropping so it can re-connect"; then
  printf '%s\n' "$DURING" | grep "died, dropping"
  bad "gateH3: a link of the box died during the hold"
else
  ok "gateH3: the box's links stayed up through the hold"
fi

# ==================================================================== GATE H4 ==
say "H4: once the lock is free, an exec runs again"
OUT4=$(timeout 30 "${O_ENV[@]}" "$BIN" --server "$SERVER" exec worker -- /bin/echo LOCK-FREE-OK 2>"$WORK/H4.err" </dev/null)
rc4=$?
if [ "$rc4" = 0 ] && [ "$OUT4" = "LOCK-FREE-OK" ]; then
  ok "gateH4: exec ran after the hold"
else
  cat "$WORK/H4.err"
  bad "gateH4: exec after the hold did not run (rc=$rc4 out='$OUT4')"
fi

echo
echo "== access-lock-hold gates: $PASS passed, $FAIL failed =="
[ "$FAIL" = "0" ]
