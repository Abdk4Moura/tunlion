#!/usr/bin/env bash
# Seamless-ssh bootstrap gates (docs/design-seamless-ssh.md). Standalone,
# hermetic, fixture port 8098 ONLY. Proves the zero-setup `tunlion shell --ssh`
# bootstrap is certificate-only: nothing that outlives a grant is installed.
#
#   TUNLION_BIN=/path/to/tunlion ./ssh-gates.sh
#
# Gates:
#   A  POSITIVE zero-setup login: the client has NO ssh keypair and NO ~/.ssh;
#      boxb's owner granted boxa shell; `tunlion shell --ssh boxb -- hostname`
#      returns boxb's hostname. Host-key pin + a short-lived certificate, zero
#      prompts. The throwaway sshd trusts ONLY what boxb's daemon wrote to its
#      authorized_keys (the CA trust line), so the login is the certificate.
#   B  NEGATIVE no grant: a paired device (boxc) WITHOUT a shell grant is
#      refused at the bootstrap; ssh never runs.
#   C  NOTHING INSTALLED: after A, boxb's authorized_keys holds the CA trust
#      block and no per-device `tunlion-managed` key block; and a device block
#      an older build wrote before `up` was removed when `up` started.
#   D  host-key pin is REAL: the pinned known_hosts entry is the sshd's real
#      host key, and a strict (StrictHostKeyChecking=yes, no accept-new)
#      connect against it succeeds.
#
# Topology: side B = acceptor (`tunlion up`, access store, HOME sandboxed so
# its authorized_keys write lands in the work dir), side A and side C =
# initiators paired with B. A throwaway sshd reads B's sandboxed
# authorized_keys and serves a hostkey B reports via TUNLION_SSH_HOSTKEY.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8098
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-ssh-gates.XXXXXX")"

PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== ssh gate %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED $1"; }

pids=()
OWN_BACKEND=""
cleanup() {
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
# Acceptor's HOME sandbox: sshd reads THIS authorized_keys, where B's daemon
# writes its CA trust line. It starts with a per-device key block of the shape
# older builds installed, which `up` must remove (gate C).
BHOME="$WORK/Bhome"; mkdir -p "$BHOME/.ssh"; chmod 700 "$BHOME/.ssh"
AK="$BHOME/.ssh/authorized_keys"
ssh-keygen -q -t ed25519 -f "$WORK/oldkey" -N ""
printf '# BEGIN tunlion-managed oldbox\n%s\n# END tunlion-managed oldbox\n' "$(cat "$WORK/oldkey.pub")" > "$AK"
chmod 600 "$AK"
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

# --- two paired devices; boxa's authority on boxb is a grant in boxb's store ---
DA="$WORK/A"; DB="$WORK/B"; DC="$WORK/C"; mkdir -p "$DA" "$DB" "$DC"
access_pair "$DA" boxa "$DB" boxb || { echo "setup: pairing boxa and boxb failed"; exit 2; }
access_pair "$DC" boxc "$DB" boxb || { echo "setup: pairing boxc and boxb failed"; exit 2; }
# The grant exists before B starts: a daemon whose store holds a shell grant
# naming it arms the CA trust at start. boxc holds nothing.
access_allow "$DB" "$DA" shell >"$WORK/grant.log" 2>&1 || { echo "setup: shell grant failed"; cat "$WORK/grant.log"; exit 2; }
# boxc is enrolled in boxb's mesh but holds no grant: gate B then meets the
# engine's no-grant refusal, not an identity that is still being proven.
access_allow "$DB" "$DC" >"$WORK/enrol-c.log" 2>&1 || { echo "setup: enrolling boxc failed"; cat "$WORK/enrol-c.log"; exit 2; }

# Acceptor (side B): HOME sandboxed; reports the throwaway hostkey; TUNLION_L2=1.
B_DROP="$WORK/Bdrop"; mkdir -p "$B_DROP"
# The system-wide fallback paths point into the work dir, so arming can never
# touch the runner's /etc/ssh even if the per-user write failed.
start_acceptor() {
  env HOME="$BHOME" TUNLION_CONFIG_DIR="$DB" TUNLION_L2=1 TUNLION_NAME=boxb \
      TUNLION_SSH_HOSTKEY="$SSHD/hostkey.pub" USER="$USERNAME" \
      TUNLION_SSH_SSHD_CONFIG="$WORK/hooked-sshd-config" TUNLION_SSH_PRINCIPALS_DIR="$WORK/hooked-principals" \
      TUNLION_SSH_CA_PUB_ANCHOR="$WORK/hooked-ca.pub" \
      "$BIN" up --dir "$B_DROP" --server "$SERVER" >"$WORK/up.log" 2>&1 &
  pids+=($!)
}
start_acceptor
for _ in $(seq 1 30); do grep -q '^# BEGIN tunlion-ca-trust' "$AK" 2>/dev/null && break; sleep 0.5; done

# Initiator envs. NO ssh keypair anywhere: HOME is an empty dir with no ~/.ssh,
# proving zero pre-existing setup. TUNLION_NO_L3_SSH keeps ssh on the tunnel.
AHOME="$WORK/Ahome"; mkdir -p "$AHOME"
A_ENV=(env HOME="$AHOME" TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa TUNLION_NO_L3_SSH=1 \
       TUNLION_SSH_PORT="$SSHD_PORT" TUNLION_SSH_USER="$USERNAME")
CHOME="$WORK/Chome"; mkdir -p "$CHOME"
C_ENV=(env HOME="$CHOME" TUNLION_CONFIG_DIR="$DC" TUNLION_NAME=boxc TUNLION_NO_L3_SSH=1 \
       TUNLION_SSH_PORT="$SSHD_PORT" TUNLION_SSH_USER="$USERNAME")

# Sanity: the client truly has no ssh key/known_hosts at the start.
[ ! -e "$AHOME/.ssh" ] && [ ! -e "$DA/ssh" ] || echo "## NOTE: pre-existing ssh material (unexpected)"

# ===================================================================== GATE B ==
# NEGATIVE: boxc is enrolled in boxb's mesh but holds no shell grant there.
# The bootstrap is REFUSED and ssh never runs.
say B
OUTB=$(timeout 60 "${C_ENV[@]}" "$BIN" --server "$SERVER" shell --ssh boxb -- 'echo SHOULD-NOT-RUN; hostname' 2>"$WORK/sshB.err" </dev/null)
rcB=$?
echo "## (no grant) rc=$rcB out='$OUTB'"
if [ "$rcB" != "0" ] \
   && ! echo "$OUTB" | grep -q "SHOULD-NOT-RUN" \
   && grep -qi "refused" "$WORK/sshB.err" \
   && grep -q "shell bootstrap refused" "$WORK/up.log" \
   && ! grep -q "Accepted publickey" "$SSHD/sshd.log"; then
  ok "gateB: a device without a shell grant is REFUSED at the bootstrap (ssh never ran)"
else
  echo "-- sshB.err --"; cat "$WORK/sshB.err"; echo "-- up.log tail --"; tail -20 "$WORK/up.log"
  bad "gateB: no-grant refusal NOT clean (rc=$rcB)"
fi

# ===================================================================== GATE A ==
# POSITIVE: granted, NO pre-existing ssh setup on the client: `tunlion shell
# --ssh boxb -- hostname` lands and returns the acceptor's hostname, and sshd
# accepted a CERTIFICATE (the only thing it can trust here).
say A
ACCEPTOR_HOST=$(hostname)
OUTA=$(timeout 90 "${A_ENV[@]}" "$BIN" --server "$SERVER" shell --ssh boxb -- hostname 2>"$WORK/sshA.err" </dev/null)
rcA=$?
echo "## (granted) rc=$rcA out='$OUTA' expect-host='$ACCEPTOR_HOST'"
if [ "$rcA" = "0" ] && echo "$OUTA" | grep -qx "$ACCEPTOR_HOST" \
   && grep -qE "Accepted publickey for $USERNAME .*-CERT " "$SSHD/sshd.log"; then
  ok "gateA: zero-setup bootstrap and certificate login returned the peer's hostname (rc=0)"
else
  echo "-- sshA.err --"; tail -25 "$WORK/sshA.err"; echo "-- up.log tail --"; tail -25 "$WORK/up.log"
  echo "-- sshd accept lines --"; grep -E "Accepted|Failed|denied" "$SSHD/sshd.log" | tail -3
  bad "gateA: zero-setup certificate login FAILED (rc=$rcA)"
fi

# ===================================================================== GATE C ==
# NOTHING INSTALLED: the bootstrap and the login wrote no per-device key; the
# only tunlion lines are the CA trust block; and the block an older build left
# (oldbox) was removed when `up` started.
say C
if [ "$rcA" != "0" ]; then
  bad "gateC: gate A did not log in, so the absence of a key block proves nothing"
elif ! grep -q "tunlion-managed" "$AK" \
   && grep -qx '# BEGIN tunlion-ca-trust' "$AK" \
   && [ "$(grep -c '^cert-authority' "$AK")" = "1" ] \
   && ! grep -qF "$(awk '{print $2}' "$WORK/oldkey.pub")" "$AK" \
   && grep -q "removed 1 ssh key block(s) that an older build wrote: oldbox" "$WORK/up.log"; then
  ok "gateC: no per-device key was installed, and the old block was removed at up"
else
  echo "-- authorized_keys --"; cat "$AK"; echo "-- up.log (ssh) --"; grep -i "ssh\|key block" "$WORK/up.log" | head -8
  bad "gateC: authorized_keys holds a per-device key, or the old block survived up"
fi

# ===================================================================== GATE D ==
# Host-key pin is REAL: the entry tunlion pinned for boxb is the sshd's own
# host key, and a strict connect (StrictHostKeyChecking=yes, no accept-new)
# against that known_hosts succeeds. The connect authenticates with a key this
# gate installs for itself (test-owned, removed after), since only the HOST key
# is under test here.
say D
KH="$DA/ssh/known_hosts"
HOST="tunlion-boxb"
WANT_HK=$(awk '{print $1" "$2}' "$SSHD/hostkey.pub")
if [ -f "$KH" ] && grep "^$HOST " "$KH" | awk '{print $2" "$3}' | grep -qxF "$WANT_HK"; then
  ssh-keygen -q -t ed25519 -f "$WORK/pinkey" -N ""
  cp "$AK" "$WORK/ak.before-d"
  cat "$WORK/pinkey.pub" >> "$AK"
  OUTD=$(timeout 20 ssh \
      -o IdentityFile="$WORK/pinkey" -o IdentitiesOnly=yes \
      -o UserKnownHostsFile="$KH" -o GlobalKnownHostsFile=/dev/null \
      -o HostKeyAlias="$HOST" \
      -o StrictHostKeyChecking=yes -o BatchMode=yes \
      -p "$SSHD_PORT" "$USERNAME@127.0.0.1" \
      'echo PIN-OK' 2>"$WORK/sshD.err")
  rcD=$?
  cp "$WORK/ak.before-d" "$AK"
  echo "## (strict-pin) rc=$rcD out='$OUTD'"
  if [ "$rcD" = "0" ] && echo "$OUTD" | grep -q "PIN-OK"; then
    ok "gateD: the pinned host key is the sshd's own and matched under StrictHostKeyChecking=yes"
  else
    echo "-- sshD.err --"; tail -15 "$WORK/sshD.err"; echo "-- known_hosts --"; cat "$KH"
    bad "gateD: strict host-key check FAILED: pin did not match"
  fi
else
  echo "-- known_hosts ($KH) --"; cat "$KH" 2>/dev/null; echo "-- want: $WANT_HK"
  bad "gateD: the pinned host key for $HOST is not the sshd's own"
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
FAKE_L3_ADDR="fdf1:1af7:c30d:dead:beef::1"
echo "$FAKE_L3_ADDR boxb" >> /etc/hosts
cleanup_hosts() { sed -i "/$FAKE_L3_ADDR boxb$/d" /etc/hosts 2>/dev/null; }
trap cleanup_hosts EXIT

# Use the existing boxb setup (sshd already running, bootstrap cached).
# The first ssh already cached bootstrap, so subsequent ones are warm.
# Measure 3 ssh runs and assert median < 5s.
SSH_TIMES=()
L3_PATH_HIT=0
for i in 1 2 3; do
  START_SSH=$(date +%s%N)
  SSH_STDERR=$(timeout 30 "${A_ENV[@]}" "$BIN" --server "$SERVER" ssh boxb 'echo SSH-CEILING-OK' 2>&1 </dev/null)
  rcS=$?
  END_SSH=$(date +%s%N)
  SSH_MS=$(( (END_SSH - START_SSH) / 1000000 ))
  SSH_TIMES+=($SSH_MS)
  echo "## ssh run $i: ${SSH_MS}ms (rc=$rcS)"
  # Check if L3 path was exercised
  if echo "$SSH_STDERR" | grep -q "L3 overlay to 'boxb' down"; then
    L3_PATH_HIT=1
    echo "## L3 REVIVE PATH EXERCISED ✓"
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
echo "ssh gates: $PASS passed, $FAIL failed, $ACCESS_PENDING pending${FAILED:+; failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
