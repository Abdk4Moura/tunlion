#!/usr/bin/env bash
# `tunlion ssh` and `tunlion nc` gates. Standalone, hermetic, fixture port 8098 ONLY.
# tunlion writes NOTHING into the system ssh setup: ssh authenticates with the
# user's own key (here: a key in the initiator's own ssh-agent, authorized in
# the throwaway sshd by the fixture, the way a user would set it up).
#
#   TUNLION_BIN=/path/to/tunlion ./ssh-gates.sh
#
# Gates:
#   B  NEGATIVE no grant: a paired device (boxc) WITHOUT a shell grant is
#      refused at the bootstrap; ssh never runs.
#   A0 POSITIVE: `tunlion ssh boxb -o BatchMode=yes true` passes ssh args through.
#   A  POSITIVE: boxb's owner granted boxa shell; `tunlion ssh boxb hostname`
#      returns boxb's hostname, authenticating with the user's own key.
#   NC POSITIVE: plain ssh with `ProxyCommand tunlion nc %n %p` and `Host *.tl`
#      runs a command (nc accepts boxb.tl).
#   C  nothing written: the sshd's authorized_keys is byte-identical after the
#      grant and the ssh session (tunlion installed no key).
#   D  host-key pin is REAL: a connection with StrictHostKeyChecking=yes (no
#      accept-new) against the pinned known_hosts succeeds.
#
# Topology: side B = acceptor (`tunlion up`, access store, HOME sandboxed),
# side A and side C = initiators paired with B. A throwaway sshd reads B's
# sandboxed authorized_keys and serves a hostkey B reports via
# TUNLION_SSH_HOSTKEY.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/../target/release/tunlion}"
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

# --- two paired devices; boxa's authority on boxb is a grant in boxb's store ---
DA="$WORK/A"; DB="$WORK/B"; DC="$WORK/C"; mkdir -p "$DA" "$DB" "$DC"
access_pair "$DA" boxa "$DB" boxb || { echo "setup: pairing boxa and boxb failed"; exit 2; }
access_pair "$DC" boxc "$DB" boxb || { echo "setup: pairing boxc and boxb failed"; exit 2; }
# The grant exists before B starts. boxc holds nothing.
access_allow "$DB" "$DA" shell >"$WORK/grant.log" 2>&1 || { echo "setup: shell grant failed"; cat "$WORK/grant.log"; exit 2; }
# boxc is enrolled in boxb's mesh but holds no grant: gate B then meets the
# engine's no-grant refusal, not an identity that is still being proven.
access_allow "$DB" "$DC" >"$WORK/enrol-c.log" 2>&1 || { echo "setup: enrolling boxc failed"; cat "$WORK/enrol-c.log"; exit 2; }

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
# boxa and boxc reach boxb over the link their own daemon holds (no cold dial to a member).
access_daemon_up "$DA" boxa "$WORK/upA.log" || { echo "setup: boxa daemon failed"; exit 2; }
pids+=("$ACCESS_DAEMON_PID")
access_daemon_up "$DC" boxc "$WORK/upC.log" || { echo "setup: boxc daemon failed"; exit 2; }
pids+=("$ACCESS_DAEMON_PID")
access_link_up "$DA" "$DB" || echo "## boxa holds no link to boxb"
access_link_up "$DC" "$DB" || echo "## boxc holds no link to boxb"

# Initiator envs: the user's agent carries the key.
AHOME="$WORK/Ahome"; mkdir -p "$AHOME"
A_ENV=(env HOME="$AHOME" TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa SSH_AUTH_SOCK="$SSH_AUTH_SOCK" \
       TUNLION_SSH_PORT="$SSHD_PORT" TUNLION_SSH_USER="$USERNAME")
CHOME="$WORK/Chome"; mkdir -p "$CHOME"
C_ENV=(env HOME="$CHOME" TUNLION_CONFIG_DIR="$DC" TUNLION_NAME=boxc SSH_AUTH_SOCK="$SSH_AUTH_SOCK" \
       TUNLION_SSH_PORT="$SSHD_PORT" TUNLION_SSH_USER="$USERNAME")

# ===================================================================== GATE B ==
# NEGATIVE: boxc is enrolled in boxb's mesh but holds no shell grant there.
# The bootstrap is REFUSED and ssh never runs.
say B
OUTB=$(timeout 60 "${C_ENV[@]}" "$BIN" --server "$SERVER" ssh boxb -- 'echo SHOULD-NOT-RUN; hostname' 2>"$WORK/sshB.err" </dev/null)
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

# ===================================================================== GATE A0 ==
# POSITIVE: ssh args pass through exactly. `-o BatchMode=yes true` is an option
# with its value and then a remote command, which a flag-only split misreads.
say A0
timeout 90 "${A_ENV[@]}" "$BIN" --server "$SERVER" ssh boxb -o BatchMode=yes true 2>"$WORK/sshA0.err" </dev/null
rcA0=$?
echo "## (args pass through) rc=$rcA0"
if [ "$rcA0" = "0" ]; then
  ok "gateA0: tunlion ssh boxb -o BatchMode=yes true passed the args through (rc=0)"
else
  echo "-- sshA0.err --"; tail -25 "$WORK/sshA0.err"
  bad "gateA0: tunlion ssh args pass-through FAILED (rc=$rcA0)"
fi

# ===================================================================== GATE A ==
# POSITIVE: granted: `tunlion ssh boxb hostname` lands and returns the
# acceptor's hostname, authenticating with the user's own key.
say A
ACCEPTOR_HOST=$(hostname)
OUTA=$(timeout 90 "${A_ENV[@]}" "$BIN" --server "$SERVER" ssh boxb hostname 2>"$WORK/sshA.err" </dev/null)
rcA=$?
echo "## (granted) rc=$rcA out='$OUTA' expect-host='$ACCEPTOR_HOST'"
if [ "$rcA" = "0" ] && echo "$OUTA" | grep -qx "$ACCEPTOR_HOST"; then
  ok "gateA: tunlion ssh returned the peer's hostname with the user's own key (rc=0)"
else
  echo "-- sshA.err --"; tail -25 "$WORK/sshA.err"; echo "-- up.log tail --"; tail -25 "$WORK/up.log"
  bad "gateA: tunlion ssh FAILED (rc=$rcA)"
fi

# ===================================================================== GATE NC ==
# POSITIVE: a plain ssh client with the documented config line (`Host *.tl`,
# `ProxyCommand tunlion nc %n %p`) runs a command; nc accepts the .tl name ssh
# hands it.
say NC
cat > "$WORK/ssh_config" <<CFG
Host *.tl
    ProxyCommand $BIN --server $SERVER nc %n %p
    IdentityFile $WORK/userkey
    IdentitiesOnly yes
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    BatchMode yes
CFG
OUTNC=$(timeout 60 env HOME="$AHOME" TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa \
  ssh -F "$WORK/ssh_config" -p "$SSHD_PORT" "$USERNAME@boxb.tl" 'echo PROXY-NC-OK' 2>"$WORK/sshNC.err")
rcNC=$?
echo "## (proxy nc) rc=$rcNC out='$OUTNC'"
if [ "$rcNC" = "0" ] && echo "$OUTNC" | grep -q "PROXY-NC-OK"; then
  ok "gateNC: plain ssh with ProxyCommand tunlion nc %n %p ran a command (rc=0)"
else
  echo "-- sshNC.err --"; tail -25 "$WORK/sshNC.err"; echo "-- up.log tail --"; tail -25 "$WORK/up.log"
  bad "gateNC: plain ssh ProxyCommand nc FAILED (rc=$rcNC)"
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
# Host-key pin is REAL: the entry tunlion pinned for boxb is the sshd's own
# host key, and a strict connect (StrictHostKeyChecking=yes, no accept-new)
# against that known_hosts succeeds, with the user's own key.
say D
KH="$DA/ssh/known_hosts"
# A member known only by its key is pinned under its key name (the one name this device has for it).
HOST="tunlion-$(access_key "$DB" | cut -c1-20)"
WANT_HK=$(awk '{print $1" "$2}' "$SSHD/hostkey.pub")
if [ -f "$KH" ] && grep "^$HOST " "$KH" | awk '{print $2" "$3}' | grep -qxF "$WANT_HK"; then
  cp "$AK" "$WORK/ak.before-d"
  OUTD=$(timeout 20 ssh \
      -o IdentityFile="$WORK/userkey" -o IdentitiesOnly=yes \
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

# Gate E (warm ssh bootstrap under 5 s with a synthetic L3-down peer) is not
# here: its old fixture wrote the runner's real /etc/hosts, which bare names no
# longer go through.

# ========================================================================= sum =
echo
echo "==========================================="
echo "ssh gates: $PASS passed, $FAIL failed, $ACCESS_PENDING pending${FAILED:+; failed:$FAILED}"
echo "work: $WORK"
[ "$FAIL" = "0" ]
