#!/usr/bin/env bash
# Login accounts end to end. Standalone, hermetic, fixture port 8195 ONLY.
#
#   TUNLION_BIN=/path/to/tunlion ./login-accounts-gates.sh
#
# `exec account@device -- cmd` opens the command as one of the accounts the
# device lends, if the owner's grant covers it. Two locks, both must say yes:
# the machine's (`--shell-user`, only a root daemon can switch accounts) and
# the owner's (the shell grant's account set). The refusal names the lock.
#
# Gates:
#   N1  NOT ROOT -- an unprivileged daemon lends only the account it runs as:
#       a plain exec lands as that account, `other@boxb` is refused naming the
#       machine ("does not lend"), an option-shaped name is refused.
#   N2  GRANT -- `grants` shows the account set the owner signed.
#   R1  TWO ACCOUNTS (root or passwordless sudo, as CI runners have) -- a root
#       daemon lends this runner's account and `nobody`; a plain shell grant
#       lands as the default (never root, never nobody), `nobody@boxb` is
#       refused naming the GRANT, root is refused naming the machine.
#   R2  after the owner signs `nobody` into the grant, `nobody@boxb` runs as
#       nobody (`id -un` and `id -u` match the account itself).
#   R3  READ SOCKET -- another local account (nobody) reads `devices` from the
#       read-only socket and gets no answer to any other op.
#   Without root, R1-R3 are skipped (reported, and CI's count assertion
#   catches a runner that lost sudo).

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT=8195
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-login-accounts.XXXXXX")"
chmod 755 "$WORK"
ME="$(id -un)"
DA="$WORK/A"; DB="$WORK/B"; mkdir -p "$DA" "$DB"

PASS=0; FAIL=0
say() { printf '\n\033[1m== login accounts gate %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

# shellcheck source=cli/tests/lib/fixture.sh
. "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
start_backend

access_pair "$DA" boxa "$DB" boxb || { echo "setup: pairing boxa and boxb failed"; exit 2; }
access_root "$DB" || { echo "setup: access store on boxb failed"; exit 2; }
access_allow "$DB" "$DA" shell >"$WORK/grant.log" 2>&1 || { echo "setup: the shell grant failed"; cat "$WORK/grant.log"; exit 2; }
A_ENV=(env TUNLION_CONFIG_DIR="$DA" TUNLION_NAME=boxa)

# The initiator's daemon holds the link a member reaches boxb over.
start_initiator() {
  access_daemon_up "$DA" boxa "$WORK/upA.log" || return 1
  [ -n "${ACCESS_DAEMON_PID:-}" ] && FIX_PIDS+=("$ACCESS_DAEMON_PID")
  return 0
}
run_exec() { # account-at-device, then the command; sets OUT RC and leaves stderr in $WORK/x.err
  OUT=$(timeout 40 "${A_ENV[@]}" "$BIN" --server "$SERVER" exec "$@" 2>"$WORK/x.err" </dev/null); RC=$?
  echo "## exec $1 rc=$RC out='$OUT' err='$(tr '\n' ' ' <"$WORK/x.err" | cut -c1-200)'"
}

# ===================================================================== GATE N ==
say N
env TUNLION_L2=1 TUNLION_CONFIG_DIR="$DB" TUNLION_NAME=boxb \
  "$BIN" up --detach --dir "$WORK/Bdrop" --server "$SERVER" >"$WORK/upB.log" 2>&1 || { echo "setup: boxb's daemon did not start"; exit 2; }
BPID=$(env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" status --json | python3 -c "import json,sys; print(json.load(sys.stdin)['pid'])")
FIX_PIDS+=("$BPID")
start_initiator || { echo "setup: boxa's daemon did not start"; exit 2; }
access_link_up "$DA" "$DB" || echo "## the link to boxb is not up yet"

run_exec boxb -- id -un
if [ "$RC" = "0" ] && [ "$OUT" = "$ME" ]; then ok "N1: a plain exec lands as the account the daemon runs as ($ME)"; else bad "N1: plain exec rc=$RC out='$OUT' (wanted $ME)"; fi

run_exec "other@boxb" -- id -un
if [ "$RC" != "0" ] && [ -z "$OUT" ] && grep -q "does not lend other" "$WORK/x.err" && grep -q "lends only $ME" "$WORK/x.err"; then
  ok "N1: an account the machine does not lend is refused naming the machine"
else bad "N1: other@boxb rc=$RC out='$OUT'"; fi

run_exec "-p@boxb" -- id -un
if [ "$RC" != "0" ] && [ -z "$OUT" ]; then ok "N1: an option-shaped account name is refused"; else bad "N1: -p@boxb rc=$RC out='$OUT'"; fi

# N2: the owner signs an account set into a grant; `grants` says so.
KEYB=$(access_key "$DB"); KEYA=$(access_key "$DA")
env TUNLION_CONFIG_DIR="$DB" "$BIN" grant "$KEYA" shell --on "$ME@$KEYB" --json >/dev/null 2>&1
access_confirm "$DB"
GRANTS=$(env TUNLION_CONFIG_DIR="$DB" "$BIN" grants 2>&1)
if grep -q "as $ME" <<<"$GRANTS"; then ok "N2: grants names the accounts the grant covers"; else bad "N2: grants does not show the account set"; echo "$GRANTS" | head; fi
env TUNLION_CONFIG_DIR="$DB" "$BIN" down --yes >/dev/null 2>&1

# ===================================================================== GATE R ==
say R
if [ "$(uname -s)" != "Linux" ]; then
  echo "SKIP gateR: account switching is unix only"
elif [ "$(id -u)" != "0" ] && ! sudo -n true 2>/dev/null; then
  echo "SKIP gateR: needs root or passwordless sudo"
else
  # Another account runs this binary here (R3), so nobody must be able to
  # reach it. A build under a private home (a CI runner's /home/runner is
  # 0750) is not reachable: the gate runs its own copy from $WORK (0755)
  # rather than skipping the arm, so all of R runs.
  if ! sudo -n -u nobody test -x "$BIN" 2>/dev/null; then
    mkdir -p "$WORK/bin" && chmod 755 "$WORK/bin" && cp "$BIN" "$WORK/bin/tunlion.new.$$" && chmod 755 "$WORK/bin/tunlion.new.$$" && mv -f "$WORK/bin/tunlion.new.$$" "$WORK/bin/tunlion" \
      || { echo "setup: could not copy $BIN where nobody can run it"; exit 2; }
    BIN="$WORK/bin/tunlion"
    sudo -n -u nobody test -x "$BIN" || { echo "setup: nobody cannot run $BIN even from $WORK"; exit 2; }
  fi
  if [ "$(id -u)" = "0" ]; then AS_ROOT=(); else AS_ROOT=(sudo -n); fi
  DR="$WORK/Broot"; RHOME="$WORK/Broot-home"; RDROP="$WORK/Broot-drop"; RRT="$WORK/rt"
  start_root_acceptor() {
    rm -rf "$DR"; mkdir -p "$DR" "$RHOME" "$RDROP" "$RRT"; chmod 755 "$RRT"
    cp -a "$DB/." "$DR/"
    rm -f "$DR/up.pid" "$DR"/*.sock "$DR/exec.groups"
    "${AS_ROOT[@]}" env HOME="$RHOME" XDG_CONFIG_HOME="$RHOME/.config" TUNLION_L2=1 RUNTIME_DIRECTORY="$RRT" \
      TUNLION_CONFIG_DIR="$DR" TUNLION_NAME=boxb \
      "$BIN" up --detach --dir "$RDROP" --server "$SERVER" --shell-user "$ME,nobody" >"$WORK/upR.log" 2>&1
    # A member is reached only over the link boxa's daemon holds, and that
    # link died with the acceptor this one replaces. `up --detach` returns
    # when this daemon is ready, not when boxa's daemon has linked to it: an
    # exec in between finds no link (rc 6). Block on the event that the link
    # answers again.
    access_link_up "$DA" "$DB" || echo "## the link to the root acceptor is not up"
  }
  stop_root_acceptor() {
    "${AS_ROOT[@]}" env HOME="$RHOME" XDG_CONFIG_HOME="$RHOME/.config" RUNTIME_DIRECTORY="$RRT" \
      TUNLION_CONFIG_DIR="$DR" "$BIN" down --yes >/dev/null 2>&1
  }
  # A plain grant: the default account only.
  start_root_acceptor
  run_exec boxb -- id -un
  if [ "$RC" = "0" ] && [ "$OUT" = "$ME" ]; then ok "R1: the default account is the first lent that is not root ($ME)"; else bad "R1: default rc=$RC out='$OUT'"; tail -5 "$WORK/upR.log"; fi
  run_exec "nobody@boxb" -- id -un
  if [ "$RC" != "0" ] && [ -z "$OUT" ] && grep -q "your grant does not cover nobody" "$WORK/x.err"; then ok "R1: nobody is refused naming the grant (the machine lends it)"; else bad "R1: nobody@boxb rc=$RC out='$OUT'"; fi
  run_exec "root@boxb" -- id -un
  if [ "$RC" != "0" ] && [ -z "$OUT" ] && grep -q "does not lend root" "$WORK/x.err"; then ok "R1: root is refused naming the machine"; else bad "R1: root@boxb rc=$RC out='$OUT'"; fi
  stop_root_acceptor

  # R2: the owner signs nobody into the grant.
  env TUNLION_CONFIG_DIR="$DB" "$BIN" grant "$KEYA" shell --on "nobody@$KEYB" --json >/dev/null 2>&1
  access_confirm "$DB"
  start_root_acceptor
  run_exec "nobody@boxb" -- /bin/sh -c 'printf "%s %s" "$(id -un)" "$(id -u)"'
  WANT="nobody $(id -u nobody)"
  if [ "$RC" = "0" ] && [ "$OUT" = "$WANT" ]; then ok "R2: nobody@boxb ran as nobody (id matches)"; else bad "R2: rc=$RC out='$OUT' (wanted '$WANT')"; fi
  # A detached daemon logs to its own daemon.log (upR.log holds only what
  # `up --detach` printed), and that file is root's.
  "${AS_ROOT[@]}" grep -q "login: $KEYA as nobody on " "$DR/daemon.log" && ok "R2: the login is logged once with the caller's key" || bad "R2: no login line in $DR/daemon.log"

  # R3: the read-only socket, from another local account.
  RD=$(sudo -n -u nobody env RUNTIME_DIRECTORY="$RRT" "$BIN" devices --json 2>&1 | head -c 400)
  echo "## nobody devices: $RD"
  if echo "$RD" | grep -q '"devices"\|\[\]\|boxa'; then ok "R3: another account reads devices from the read-only socket"; else bad "R3: nobody could not read devices"; fi
  NO=$(sudo -n -u nobody "$PYV" - "$RRT/read.sock" <<'PY'
import socket, sys
out = []
for op in ('{"op":"exec","peer":"x","argv":["id"]}', '{"op":"reconfigure","key":"shell-user","value":"root"}', '{"op":"pty","peer":"x","session":"s"}'):
    s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1]); s.sendall((op + "\n").encode())
    try: out.append(s.recv(100).decode())
    except Exception as e: out.append("")
print("|".join(out))
PY
)
  if [ "$NO" = "||" ]; then ok "R3: the read-only socket answers no other op"; else bad "R3: the read socket answered '$NO'"; fi
  stop_root_acceptor
  "${AS_ROOT[@]}" chown -R "$(id -u):$(id -g)" "$DR" "$RHOME" "$RDROP" "$RRT" 2>/dev/null
fi

echo
echo "login accounts gates: $PASS passed, $FAIL failed"
[ "$FAIL" = "0" ]
