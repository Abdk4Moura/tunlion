#!/usr/bin/env bash
# `tunlion shell --ssh` gates. Standalone, hermetic, fixture port 8098 ONLY.
# tunlion writes NOTHING into the system ssh setup: ssh authenticates with the
# user's own key (here: a key in the initiator's own ssh-agent, authorized in
# the throwaway sshd by the fixture, the way a user would set it up).
#
#   ./ssh-gates.sh            (TUNLION_BIN overrides the binary)
#
# Gates:
#   B  NEGATIVE no-cap refusal: a paired device WITHOUT the shell cap is REFUSED
#      at the bootstrap (shell-bootstrap-deny); ssh never runs. Zero shell.
#   A  POSITIVE: with the cap granted, `shell --ssh boxb hostname` returns the
#      acceptor's hostname, authenticating with the user's own key.
#   C  nothing written: the sshd's authorized_keys is byte-identical after the
#      grant and the ssh session (tunlion installed no key).
#   D  host-key pin is REAL: a second connection with StrictHostKeyChecking=yes
#      (no accept-new) against the pinned known_hosts succeeds, proving the pin
#      matched (not a silent TOFU).
#   E-1 warm ssh median under the 5 s ceiling.
#   E-2 the L3 revive path is exercised (synthetic L3-down peer).
#
# Topology mirrors l2-gates.sh: side B = acceptor (`tunlion up`, TUNLION_L2=1),
# side A = initiator. Reciprocal pair secret => B trusts A. A throwaway sshd
# serves a hostkey the acceptor reports via TUNLION_SSH_HOSTKEY.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/../target/release/tunlion}"
PORT=8098
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-/root/.claude/jobs/330c2366/tmp/venv/bin/python}"
WORK="$(mktemp -d /root/.claude/jobs/330c2366/tmp/wt-ssh-gates.XXXXXX 2>/dev/null || mktemp -d /tmp/wt-ssh-gates.XXXXXX)"

PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== ssh gate %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED $1"; }

pids=()
SUDO=""; [ -w /etc/hosts ] || SUDO="sudo -n"
OWN_BACKEND=""
FAKE_L3_ADDR="fdf1:1af7:c30d:dead:beef::1"
HOSTS_ADDED=0
cleanup() {
  [ "$HOSTS_ADDED" = 1 ] && { sed "/$FAKE_L3_ADDR boxb$/d" /etc/hosts > "$WORK/hosts.new" && cat "$WORK/hosts.new" | $SUDO tee /etc/hosts >/dev/null; }
  [ -n "${SSH_AGENT_PID:-}" ] && kill "$SSH_AGENT_PID" 2>/dev/null
  backend_stop "${BACKEND_PID:-}"
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done
  [ -n "$OWN_BACKEND" ] && kill "$OWN_BACKEND" 2>/dev/null
}
trap cleanup EXIT

# --- own fixture backend on $PORT ---
for pid in $(ss -tlnp 2>/dev/null | grep ":$PORT " | grep -oP 'pid=\K[0-9]+' | sort -u); do kill "$pid" 2>/dev/null; done
sleep 1
backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
OWN_BACKEND=$BACKEND_PID
for _ in $(seq 1 30); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; cat "$WORK/backend.log"; exit 2; }
[ -x "$BIN" ] || { echo "build first: (cd $CLI_DIR && cargo build --release)"; exit 2; }

# --- throwaway sshd (serves the acceptor's reported host key) ---
SSHD="$WORK/sshd"; mkdir -p "$SSHD"; mkdir -p /run/sshd 2>/dev/null
SSHD_PORT=9133
ssh-keygen -q -t ed25519 -f "$SSHD/hostkey" -N ""
USERNAME=$(id -un)
# Acceptor's HOME sandbox. sshd reads THIS authorized_keys; the fixture puts the
# user's own key there (tunlion never writes it).
BHOME="$WORK/Bhome"; mkdir -p "$BHOME/.ssh"; chmod 700 "$BHOME/.ssh"
AK="$BHOME/.ssh/authorized_keys"
# The user's own key, served by the user's own agent.
ssh-keygen -q -t ed25519 -f "$WORK/userkey" -N "" -C "the-users-own-key"
eval "$(ssh-agent -s)" >/dev/null
ssh-add -q "$WORK/userkey" 2>/dev/null
{ echo "# a line the user wrote"; cat "$WORK/userkey.pub"; } > "$AK"; chmod 600 "$AK"
cp "$AK" "$WORK/ak.before"
cat > "$SSHD/sshd_config" <<CFG
Port $SSHD_PORT
ListenAddress 127.0.0.1
HostKey $SSHD/hostkey
PidFile $SSHD/sshd.pid
AuthorizedKeysFile $AK
PasswordAuthentication no
PubkeyAuthentication yes
UsePAM no
StrictModes no
LogLevel VERBOSE
CFG
/usr/sbin/sshd -f "$SSHD/sshd_config" -E "$SSHD/sshd.log" -D &
pids+=($!)
sleep 1
ss -tlnp 2>/dev/null | grep -q ":$SSHD_PORT " || { echo "## sshd FAILED"; cat "$SSHD/sshd.log"; exit 2; }

# --- two mutually-trusted devices: reciprocal pair secret ---
DA="$WORK/A"; DB="$WORK/B"; mkdir -p "$DA" "$DB"
SECRET=$(head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf '[{"name":"boxb","secret":"%s"}]\n' "$SECRET" > "$DA/devices.json"
printf '[{"name":"boxa","secret":"%s"}]\n' "$SECRET" > "$DB/devices.json"

# Acceptor (side B): HOME sandboxed; reports the throwaway hostkey; TUNLION_L2=1.
B_DROP="$WORK/Bdrop"; mkdir -p "$B_DROP"
start_acceptor() {
  env HOME="$BHOME" TUNLION_CONFIG_DIR="$DB" TUNLION_L2=1 TUNLION_NAME=boxb \
      TUNLION_SSH_HOSTKEY="$SSHD/hostkey.pub" USER="$USERNAME" \
      "$BIN" up --dir "$B_DROP" --server "$SERVER" >"$WORK/up.log" 2>&1 &
  pids+=($!)
}
start_acceptor
sleep 3

# Initiator env (side A): the user's agent carries the key.
AHOME="$WORK/Ahome"; mkdir -p "$AHOME"
A_ENV=(env HOME="$AHOME" TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa \
       SSH_AUTH_SOCK="$SSH_AUTH_SOCK" \
       TUNLION_SSH_PORT="$SSHD_PORT" TUNLION_SSH_USER="$USERNAME")

# ===================================================================== GATE B ==
# NEGATIVE: no shell cap granted yet. The bootstrap must be REFUSED and ssh must
# NOT run. We run it BEFORE the grant so the deny path is clean.
say B
OUTB=$(timeout 45 "${A_ENV[@]}" "$BIN" --server "$SERVER" shell --ssh boxb 'echo SHOULD-NOT-RUN; hostname' 2>"$WORK/sshB.err" </dev/null)
rcB=$?
echo "## (no-cap) rc=$rcB out='$OUTB'"
if [ "$rcB" != "0" ] \
   && ! echo "$OUTB" | grep -q "SHOULD-NOT-RUN" \
   && { grep -qi "refused\|not granted\|grant" "$WORK/sshB.err" || true; } \
   && grep -q "shell bootstrap refused" "$WORK/up.log"; then
  ok "gateB: no-cap device REFUSED a shell (deny before ssh; zero shell)"
else
  echo "-- sshB.err --"; cat "$WORK/sshB.err"; echo "-- up.log tail --"; tail -20 "$WORK/up.log"
  bad "gateB: no-cap refusal NOT clean (rc=$rcB)"
fi

# ===================================================================== grant ===
# Acceptor-side consent: grant boxa the shell cap. (Mutates devices.json; the
# running acceptor reads caps live from disk in the bootstrap arm.)
env HOME="$BHOME" TUNLION_CONFIG_DIR="$DB" "$BIN" grant boxa shell >"$WORK/grant.log" 2>&1
echo "## grant: $(cat "$WORK/grant.log")"
grep -q '"shell"' "$DB/devices.json" || { echo "## grant did not persist"; cat "$DB/devices.json"; }

# ===================================================================== GATE A ==
# POSITIVE: with the cap granted and NO pre-existing ssh setup on the client,
# `tunlion ssh boxb hostname` lands a shell and returns the acceptor's hostname.
say A
ACCEPTOR_HOST=$(hostname)
OUTA=$(timeout 60 "${A_ENV[@]}" "$BIN" --server "$SERVER" shell --ssh boxb 'hostname' 2>"$WORK/sshA.err" </dev/null)
rcA=$?
echo "## (granted) rc=$rcA out='$OUTA' expect-host='$ACCEPTOR_HOST'"
if [ "$rcA" = "0" ] && echo "$OUTA" | grep -qx "$ACCEPTOR_HOST"; then
  ok "gateA: shell --ssh returned the peer's hostname with the user's own key (rc=0)"
else
  echo "-- sshA.err --"; tail -25 "$WORK/sshA.err"; echo "-- up.log tail --"; tail -25 "$WORK/up.log"
  bad "gateA: shell --ssh FAILED (rc=$rcA)"
fi

# ===================================================================== GATE C ==
# Nothing written: the authorized_keys sshd reads is byte-identical after the
# grant and the session. tunlion installs no key.
say C
if cmp -s "$WORK/ak.before" "$AK"; then
  ok "gateC: authorized_keys byte-identical after grant + ssh (no key installed)"
else
  echo "-- diff --"; diff "$WORK/ak.before" "$AK" | head -10
  bad "gateC: authorized_keys CHANGED"
fi

# ===================================================================== GATE D ==
# Host-key pin is REAL: connect once with StrictHostKeyChecking=yes (NO accept-new)
# straight to the throwaway sshd, using the known_hosts tunlion PINNED during
# gate A. If the pin never matched, strict mode rejects the host key and this
# fails - so a green here proves the pin actually functioned (not a silent TOFU).
say D
KH="$DA/ssh/known_hosts"
HOST="tunlion-boxb"
if [ -f "$KH" ] && grep -q "^$HOST " "$KH"; then
  # Connect to 127.0.0.1 (the real sshd) but force the known_hosts lookup to use
  # the PINNED alias via HostKeyAlias, so strict mode checks against the pin.
  OUTD=$(timeout 20 ssh \
      -o IdentityFile="$WORK/userkey" -o IdentitiesOnly=yes \
      -o UserKnownHostsFile="$KH" -o GlobalKnownHostsFile=/dev/null \
      -o HostKeyAlias="$HOST" \
      -o StrictHostKeyChecking=yes -o BatchMode=yes \
      -p "$SSHD_PORT" "$USERNAME@127.0.0.1" \
      'echo PIN-OK' 2>"$WORK/sshD.err")
  rcD=$?
  echo "## (strict-pin) rc=$rcD out='$OUTD'"
  if [ "$rcD" = "0" ] && echo "$OUTD" | grep -q "PIN-OK"; then
    ok "gateD: host-key pin matched under StrictHostKeyChecking=yes (pin is real, not TOFU)"
  else
    echo "-- sshD.err --"; tail -15 "$WORK/sshD.err"; echo "-- known_hosts --"; cat "$KH"
    bad "gateD: strict host-key check FAILED - pin did not match"
  fi
else
  echo "-- known_hosts ($KH) --"; cat "$KH" 2>/dev/null
  bad "gateD: no pinned host key for $HOST in tunlion known_hosts"
fi

# ===================================================================== GATE E ==
# SSH-CEILING GUARDRAIL: warm ssh must complete under a time ceiling.
# This catches the 18s L3-revive regression (fixed by Kimi's background-revive).
# We test against a SYNTHETIC L3-DOWN peer to exercise the L3 revive path.
# ASSERTION: warm ssh < 5s AND L3 path is exercised.
say E

# SYNTHETIC L3-DOWN REPRO: register boxb in /etc/hosts with a fake overlay
# address so l3_mesh_addr() returns Some (the L3 path is triggered), but keep the
# overlay DOWN so the revive path is exercised (same condition as popos/agboola).
echo "$FAKE_L3_ADDR boxb" | $SUDO tee -a /etc/hosts >/dev/null && HOSTS_ADDED=1

# Use the existing boxb setup (sshd already running, bootstrap cached).
# The first ssh already cached bootstrap, so subsequent ones are warm.
# Measure 3 ssh runs and assert median < 5s.
SSH_TIMES=()
L3_PATH_HIT=0
for i in 1 2 3; do
  START_SSH=$(date +%s%N)
  SSH_STDERR=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" shell --ssh boxb 'echo SSH-CEILING-OK' 2>&1 </dev/null)
  rcS=$?
  END_SSH=$(date +%s%N)
  SSH_MS=$(( (END_SSH - START_SSH) / 1000000 ))
  SSH_TIMES+=($SSH_MS)
  echo "## ssh run $i: ${SSH_MS}ms (rc=$rcS)"
  # Check if L3 path was exercised
  if echo "$SSH_STDERR" | grep -q "L3 overlay to 'boxb' down"; then
    L3_PATH_HIT=1
    echo "## L3 REVIVE PATH EXERCISED"
  fi
done

# Sort and take median (middle of 3)
IFS=$'\n' SORTED=($(sort -n <<<"${SSH_TIMES[*]}")); unset IFS
MEDIAN_SSH=${SORTED[1]}
echo "## median ssh: ${MEDIAN_SSH}ms"

# ASSERT 1: median < 5000ms (5s ceiling)
if [ "$MEDIAN_SSH" -lt 5000 ] 2>/dev/null; then
  ok "gateE-1: warm ssh median ${MEDIAN_SSH}ms < 5000ms ceiling"
else
  bad "gateE-1: warm ssh median ${MEDIAN_SSH}ms >= 5000ms ceiling (L3-revive regression?)"
fi

# ASSERT 2: L3 path was exercised (the revive path was triggered)
if [ "$L3_PATH_HIT" -eq 1 ]; then
  ok "gateE-2: L3 revive path exercised (synthetic L3-DOWN repro works)"
else
  bad "gateE-2: L3 revive path NOT exercised (gate is false-safe!)"
fi

# ========================================================================= sum =
echo
echo "==========================================="
echo "ssh gates: $PASS passed, $FAIL failed${FAILED:+ - failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
