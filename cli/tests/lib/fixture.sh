#!/usr/bin/env bash
# Shared hermetic-gate fixture. Source this from a gate script (which must set
# PORT, SERVER, WORK, BIN, CLI_DIR, PYV, DA before sourcing), then call the
# helpers below. See mount-revoke-gates.sh / pty-revoke-gates.sh /
# l2-revoke-gates.sh for the pattern.
#
# `TUNLION_L2=1` on the acceptor is baked into `start_acceptor`, not left to the
# caller, because pty-open / mount-open / l2-open are all gated on `l2_enabled`
# and a plain `up` leaves it off with a failure that is silent on both sides.

# The backend launcher records the real child PID and closes the inherited build
# lock descriptors for that child only. Sourced by absolute path so a gate that
# changes directory still gets this file, not a copy.
FIXTURE_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=cli/tests/lib/backend.sh
source "$FIXTURE_LIB_DIR/backend.sh"
unset FIXTURE_LIB_DIR

# --- Preconditions and refusal ---
# A HARNESS THAT CANNOT DISTINGUISH "the code is broken" from "the box cannot
# hold the build" MUST REFUSE TO REPORT, with an exit code distinct from both
# pass and fail. Assert your preconditions (free space, a warm toolchain, a free
# port, a writable temp dir) BEFORE measuring, and when one is unmet print a
# single line naming it instead of a result -- a result produced under a broken
# precondition is indistinguishable from a defect and will be read as one.
# There is no exit code that means "probably fine".
#
# Reference implementation: `scripts/flake-check.sh` (exit 0 = clean, 1 = a real
# failure, 3 = refused). A full disk once made a test target report 20/20
# failures that looked like product defects, with the only tell a single
# `No space left on device` line nothing was watching for.

# --- assertion bookkeeping ---
PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); PASSED_LIST+=("$1"); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED $1"; FAILED_LIST+=("$1"); }

# A gate whose failure is a NAMED, TRACKED defect rather than a regression.
# Same philosophy as gates-ratchet.sh: a still-broken gate does not fail the
# build (it was already broken and this job is not where that is discovered),
# but the list only ever SHRINKS -- a known-red gate that starts passing fails
# the run so the entry gets removed in the same commit, with evidence.
#
# Usage: declare KNOWN_RED_ALLOW=( "<substring of the FAIL text>" ... ) in the
# gate script, and end with `declare_known_red_summary`; see
# fleet-cert-gates.sh's AUTH-A for the worked example.
# Entries are "<pass-text>|<fail-text>" pairs, following gates-ratchet.sh: a
# gate almost never announces failure under the name it announces success, so a
# single substring cannot tell "it passed" from "it never ran".
KNOWN_RED_ALLOW=()
KNOWN_RED_HIT=()
FAILED_LIST=()
PASSED_LIST=()
declare_known_red_summary() {
  # Array-based on purpose: gate texts contain spaces, so word-splitting the
  # accumulated string would compare fragments and silently fail to match.
  local entry f hit pass_txt fail_txt
  local remaining=()
  for f in ${FAILED_LIST[@]+"${FAILED_LIST[@]}"}; do
    hit=0
    for entry in ${KNOWN_RED_ALLOW[@]+"${KNOWN_RED_ALLOW[@]}"}; do
      fail_txt="${entry#*|}"
      case "$f" in *"$fail_txt"*) hit=1 ;; esac
    done
    if [ "$hit" = "1" ]; then
      echo "KNOWN-RED: $f"
      KNOWN_RED_HIT+=("$f")
    else
      remaining+=("$f")
    fi
  done
  # The ratchet: the list only ever SHRINKS, and only with evidence.
  for entry in ${KNOWN_RED_ALLOW[@]+"${KNOWN_RED_ALLOW[@]}"}; do
    pass_txt="${entry%%|*}"
    fail_txt="${entry#*|}"
    case " ${PASSED_LIST[*]-} " in
      *"$pass_txt"*)
        echo "KNOWN-RED handled: the known-red gate '$pass_txt' now PASSES."
        echo "FAIL: a known-red gate started passing; remove its entry from KNOWN_RED_ALLOW in this commit (the list only shrinks)."
        remaining+=("known-red-gate-started-passing:$pass_txt")
        ;;
      *)
        case " ${FAILED_LIST[*]-} " in
          *"$fail_txt"*) : ;;  # reported above as KNOWN-RED
          *)
            echo "FAIL: the known-red gate '$fail_txt' neither passed nor failed -- it did not run."
            remaining+=("known-red-gate-did-not-run:$fail_txt")
            ;;
        esac
        ;;
    esac
  done
  FAILED=""
  for f in ${remaining[@]+"${remaining[@]}"}; do FAILED="$FAILED $f"; done
  FAIL=${#remaining[@]}
}

FIX_PIDS=()
# A signal ends the gate through its EXIT trap (fixture_cleanup), never around it.
trap 'exit 130' INT
trap 'exit 143' TERM HUP
fixture_cleanup() {
  local rc=$? p f
  backend_stop "${BACKEND_PID:-}"
  # Every daemon the gate started, detached ones included (`up --detach` is not
  # in FIX_PIDS): each config dir under $WORK holds its daemon's up.pid. On a
  # pass, a failure or a signal alike, none outlives the gate.
  if [ -n "${WORK:-}" ] && [ -d "$WORK" ]; then
    while IFS= read -r f; do
      p=$(cat "$f" 2>/dev/null)
      [ -n "$p" ] && kill "$p" 2>/dev/null && FIX_PIDS+=("$p")
    done < <(find "$WORK" -maxdepth 4 -name up.pid 2>/dev/null)
  fi
  for p in "${FIX_PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
  for p in "${FIX_PIDS[@]:-}"; do
    for _ in $(seq 1 20); do kill -0 "$p" 2>/dev/null || break; sleep 0.25; done
    kill -9 "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  # A passing run leaves nothing behind: $WORK holds the config dirs, logs and
  # on some gates a copy of the binaries (tens to hundreds of MB), and every run
  # used to leave one in /tmp. A run with a failed gate or a nonzero exit keeps
  # it for the post-mortem (KEEP_GATE_WORK=1 keeps it always). Only a directory
  # `mktemp -d` made under the temp dir is ever removed.
  if [ "$rc" = 0 ] && [ "${FAIL:-0}" = 0 ] && [ -z "${KEEP_GATE_WORK:-}" ] && [ -n "${WORK:-}" ] \
     && [ -d "$WORK" ] && [[ "$WORK" == "${TMPDIR:-/tmp}"/*.?????? ]]; then
    rm -rf -- "$WORK"
  fi
}

# Start the fixture signaling backend on $PORT and block until healthy.
# backend_start uses `exec`, so the recorded PID is `python app.py` itself and
# backend_stop can kill and reap that process, not a wrapper. The caller keeps
# fd 3/fd 9 and its build lock; only the backend child closes them.
start_backend() {
  for pid in $(ss -tlnp 2>/dev/null | grep ":$PORT " | grep -oP 'pid=\K[0-9]+' | sort -u); do kill "$pid" 2>/dev/null; done
  sleep 1
  # backend_start uses `exec`, so the recorded PID is `python app.py` itself
  # and cleanup kills the process that owns the port and any inherited build
  # lock descriptor (the helper also closes fd 3/fd 9 for the child only).
  backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
    PORT="$PORT" FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
    FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
  FIX_PIDS+=("$BACKEND_PID")
  for _ in $(seq 1 30); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
  curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; cat "$WORK/backend.log"; exit 2; }
  [ -x "$BIN" ] || { echo "build first: (cd $CLI_DIR && cargo build --release)"; exit 2; }
}

# $1 = the log of a listener the product bound on port 0 (`forward --lport 0`,
# `forward --socks --port 0`), $2 = the gate it serves, $3 = what precedes the
# port in the line that names it (default: the forward's `localhost:`). Prints
# the port the listener took. The kernel picks it at the bind, so no two gates
# and no outgoing connection of the job can hold the same one (a fixed port in
# the ephemeral range was taken by this job's own connections). Waits, bounded,
# for the listener to say where it is; prints nothing when it never does. A
# bind still reported as taken fails loudly, naming the gate.
# shellcheck source=wait_log.sh
. "$(dirname "${BASH_SOURCE[0]}")/wait_log.sh"
listen_port() {
  local log="$1" gate="$2" pre="${3:-localhost:}" p
  # An event wait on the listener's own line (wait_log: no sleep, no poll).
  wait_log "$log" 1 "${pre}[0-9]+|already in use" 20 || return 1
  if grep -qs 'already in use' "$log"; then
    echo "FATAL: $gate: a bind on a kernel-chosen port collided: $(grep -a 'already in use' "$log" | head -1)" >&2
    return 1
  fi
  p=$(grep -aoE "${pre}[0-9]+" "$log" | head -1 | grep -oE '[0-9]+$')
  [ -n "$p" ] && [ "$p" != "0" ] || return 1
  echo "$p"
}

# $1 = config dir. Create an owner identity named alpha there.
# shellcheck source=access.sh
. "$(dirname "${BASH_SOURCE[0]}")/access.sh"

init_owner() {
  mkdir -p "$1"
  env TUNLION_CONFIG_DIR="$1" "$BIN" setup --posture files --primary-device --name alpha --phrase-out "$1.rec.txt" --yes >/dev/null 2>&1 \
    || { echo "init failed"; exit 2; }
}

# $1 = acceptor config dir. Start the acceptor daemon (TUNLION_L2=1 baked in).
start_acceptor() {
  # ACCEPTOR_LOG (e.g. debug) raises the acceptor's log level, so a gate that
  # fails on timing can show what the daemon decided.
  env TUNLION_CONFIG_DIR="$1" TUNLION_L2=1 ${ACCEPTOR_LOG:+TUNLION_LOG="$ACCEPTOR_LOG"} "$BIN" --server "$SERVER" up --dir "$WORK/Adrop" >"$WORK/up.log" 2>&1 &
  FIX_PIDS+=($!)
  sleep 2
}

# $1 = device name, $2... = `--allow VERBS` (what the device may do on the owner).
# Make a delegated device one of the owner's, the way a person does: the owner
# runs `add --for device`, the device runs `join <code>` (lib/ceremony.sh), once.
# A device is enrolled by the ceremony only: an earlier invitation-file join left
# a certificate and records under a key that `access_allow` then reset and
# replaced, so the owner kept records of a device that no longer existed. What the
# device may do is a grant the owner signs (`ACCESS_UNTIL` ends it).
enroll_delegate() {
  local name="$1"; shift
  local ddir="$WORK/$name"; mkdir -p "$ddir"
  env TUNLION_CONFIG_DIR="$ddir" "$BIN" set name "$name" >/dev/null 2>&1 \
    || fixture_die "setup: naming $name failed"
  local verbs=() prev=""
  for a in "$@"; do
    case "$prev" in
      --allow) IFS=, read -r -a verbs <<<"$a"; prev=""; continue ;;
    esac
    case "$a" in
      --allow) prev=$a ;;
      --allow=*) IFS=, read -r -a verbs <<<"${a#--allow=}" ;;
      *) fixture_die "setup: enroll_delegate takes --allow only (got '$a'); a time limit is ACCESS_UNTIL=<unix secs> on the owner's grant" ;;
    esac
  done
  access_allow "$DA" "$ddir" "${verbs[@]}" >"$WORK/$name-access.log" 2>&1 \
    || fixture_die "setup: access for $name failed: $(tail -3 "$WORK/$name-access.log" | tr '\n' ' ')"
  sleep 2
}

# Report a setup failure that makes the rest of the gate meaningless, name it, count it and
# stop. Called from inside the fixture rather than from the gate's tail, because a wedged
# setup never reaches the tail.
fixture_die() {
  bad "$1"
  declare_known_red_summary
  exit 1
}

# Run `$@` with a HARD bound that can distinguish a refusal from a hang.
#
# `timeout` is not enough and neither is SIGKILL: a client waiting on a server
# that never replies can sit in uninterruptible D state, where no signal lands.
# So run detached, poll for a completion marker, and if the marker never appears
# declare it WEDGED. A wedge is a FAILURE, not a pass: "the output stopped" is
# satisfied by a hang exactly as well as by a refusal.
# Echoes the output; writes ok|err|wedged to $WORK/fs.state (a FILE, because
# callers use $(...) and a variable set inside a command substitution dies with
# its subshell). Read it with fs_state.
fs_bounded() {  # $1 = seconds, rest = command
  local secs="$1"; shift
  local out="$WORK/fs.out" done="$WORK/fs.done"
  rm -f "$out" "$done"
  ( "$@" >"$out" 2>&1; echo $? >"$done" ) &
  local fs_pid=$!
  for _ in $(seq 1 $((secs * 2))); do [ -f "$done" ] && break; sleep 0.5; done
  if [ -f "$done" ]; then
    cat "$done" > "$WORK/fs.rc"
    [ "$(cat "$done")" = "0" ] && echo ok >"$WORK/fs.state" || echo err >"$WORK/fs.state"
  else
    : > "$WORK/fs.rc"
    echo wedged >"$WORK/fs.state"
    fs_forensics "$fs_pid" "$out" "$*" >&2
  fi
  cat "$out" 2>/dev/null
}
# A wedge used to leave nothing behind but its own name, and a rare one cannot
# be reproduced on demand. The establishment stall was found by looking at the
# HUNG process (which socket it held, what it waited on), not by reading code,
# so capture exactly that at the moment of the wedge, then kill the tree so the
# gates after this one start clean. Goes to stderr: callers capture stdout.
fs_forensics() {  # $1 = subshell pid, $2 = output file, $3 = command
  local root="$1" pids p
  pids="$root $(pgrep -P "$root" 2>/dev/null) $(for c in $(pgrep -P "$root" 2>/dev/null); do pgrep -P "$c" 2>/dev/null; done)"
  echo "===== WEDGE FORENSICS: $3"
  echo "--- its own output so far:"; sed 's/^/    /' "$2" 2>/dev/null | tail -40
  echo "--- process tree:"; ps -o pid,ppid,stat,etimes,wchan:24,args -p "$(echo $pids | tr ' ' ',')" 2>/dev/null
  for p in $pids; do
    [ -d "/proc/$p" ] || continue
    echo "--- pid $p sockets:"; ss -tunxp 2>/dev/null | grep -E "pid=$p[,)]" | sed 's/^/    /' | head -20
    echo "--- pid $p threads/wchan:"; for t in /proc/$p/task/*; do printf '    %s %s\n' "${t##*/}" "$(cat "$t/wchan" 2>/dev/null)"; done | sort -k2 | uniq -c -f1 | head -10
    sudo -n cat "/proc/$p/stack" 2>/dev/null | sed 's/^/    stack: /' | head -12
  done
  echo "--- every daemon/server log in \$WORK (tail):"
  for f in "$WORK"/*.log; do [ -f "$f" ] || continue; echo "  [${f##*/}]"; tail -25 "$f" | sed 's/^/    /'; done
  echo "===== END WEDGE FORENSICS"
  for p in $pids; do kill "$p" 2>/dev/null; done
}
fs_state() { cat "$WORK/fs.state" 2>/dev/null; }
# The child's exit code, empty when it wedged. Bounded callers still need it: the gates assert
# on refusals (`exit $rc`), so a bound that discarded the code would quietly weaken them.
fs_rc() { cat "$WORK/fs.rc" 2>/dev/null; }

# A CLI call with a BOUND that aborts the gate by name when it wedges. Echoes the command's
# output (which the gates already capture and assert on) and returns the child's exit code so
# `rc=$?` keeps meaning what it meant. This is the shape every CLI call in a gate should use:
# a gate that hangs cannot report anything, and "the output stopped" is satisfied by a hang
# exactly as well as by a refusal, which is what fs_bounded's own comment says.
# DOES NOT CAPTURE, and that is the whole point: `out=$(fs_bounded ...)` cannot return when the
# command it bounded left a descendant holding the capture pipe, which is what the CLI does here,
# so the bound fired and the gate stayed wedged anyway. The output is read from $WORK/fs.out with
# fs_out after the call, which no pipe can hold open.
fs_cli() {  # $1 = seconds, rest = command
  local secs="$1"; shift
  fs_bounded "$secs" "$@" >/dev/null 2>&1
  if [ "$(fs_state)" = "wedged" ]; then
    fixture_die "CLI WEDGED after ${secs}s with no result: $* -- a hang is a failure, not a slow pass"
  fi
  return "$(fs_rc)"
}
fs_out() { cat "$WORK/fs.out" 2>/dev/null; }

# --- enrolled fleet pair (two daemons, real enrolment) -----------------------
#
# `enroll_delegate` above stops at the join: it leaves the spoke enrolled but
# no daemon behind it, and it asserts nothing about whether either end
# actually RESOLVED an identity. Both matter for any gate about membership,
# because a secret-paired link resolves no identity at all, so
# `cert_revoked_for(None)` is false there and a cert-revocation gate written on
# such a link passes whatever the product does. The two helpers below close
# that: one brings the spoke's own daemon up (the product topology is two
# daemons, not a daemon plus a one-shot client), the other asserts the
# enrolled relationship BEFORE any gate leans on it.

# $1 = spoke config dir, $2 = spoke name. Start the joined device's daemon.
start_spoke() {
  env TUNLION_CONFIG_DIR="$1" "$BIN" --server "$SERVER" up --dir "$WORK/$2-drop" \
    >"$WORK/up-$2.log" 2>&1 &
  FIX_PIDS+=($!)
  sleep 2
}

# $1 = member config dir, $2 = member name. A device the owner made (an
# enroll_delegate device) has no pairing and is never dialed cold: every verb it
# runs against the owner rides the link its own daemon holds (cli/src/l2.rs
# dials_cold). A gate that runs shell, exec, mount or forward FROM such a device
# starts that daemon here and blocks until it holds the link to the owner at
# $DA (`reach --until-direct` returns on that event), so the gate's first verb
# never meets "no daemon is running here". The daemon's pid is MEMBER_UP_PID and
# FIX_PIDS[-1], its log $WORK/up-$2.log, as with start_spoke.
start_member() {
  start_spoke "$1" "$2"
  MEMBER_UP_PID="${FIX_PIDS[-1]}"
  access_link_up "$1" "$DA" \
    || fixture_die "setup: the daemon of $2 holds no link to the owner: $(tail -3 "$WORK/up-$2.log" | tr '\n' ' ')"
}

# $1 = owner config dir, $2 = spoke config dir, $3 = spoke name.
# Three verdicts, all of them about membership rather than reachability, read
# from the access store (one mesh per owner: a device is the owner's by the
# store's signed Enrol, and no certificate is proof of membership):
#   the owner's store enrols the spoke under the spoke's own device key
#   the spoke holds the owner's mesh: it files the owner FLEET under the
#   owner's key, and holds no owner key of its own
#   the owner's device list files the spoke FLEET, not NEEDS REVIEW
# The third is the one that catches a harness that "worked" by hand-seeding a
# pair secret: such a device is not enrolled, and never lists as FLEET.
assert_enrolled() {
  local odir="$1" sdir="$2" name="$3"
  local okey skey ojson sjson
  okey=$(access_key "$odir"); skey=$(access_key "$sdir")
  ojson=$(env TUNLION_CONFIG_DIR="$odir" "$BIN" id --json 2>/dev/null)
  sjson=$(env TUNLION_CONFIG_DIR="$sdir" "$BIN" id --json 2>/dev/null)

  # `id --json` on an owner lists the devices its store enrolled with owner
  # proof, each under its device key.
  if printf '%s' "$ojson" | python3 -c "
import json,sys
d=json.load(sys.stdin)
sys.exit(0 if d.get('role')=='owner' and any(x.get('name')==sys.argv[1] and x.get('devicePub')==sys.argv[2] for x in d.get('devices',[])) else 1)
" "$name" "$skey" 2>/dev/null; then
    ok "enrolment: the owner's store enrols '$name' under its own device key"
  else
    echo "-- owner id --json --"; printf '%s\n' "$ojson"
    bad "enrolment: the owner's store does not enrol '$name' under its key"
  fi

  if fleet_tier_is "$sdir" "$okey" FLEET \
     && SJ="$sjson" python3 -c "
import json,os,sys
s=json.loads(os.environ['SJ'])
sys.exit(0 if s.get('configured') and s.get('holdsOwnerSigningKey') is not True else 1)
" 2>/dev/null; then
    ok "enrolment: '$name' holds the owner's mesh (it files the owner FLEET) and no owner key"
  else
    echo "-- spoke id --json --"; printf '%s\n' "$sjson"
    env TUNLION_CONFIG_DIR="$sdir" "$BIN" devices 2>&1 | sed 's/^/    spoke| /' | tail -8
    bad "enrolment: '$name' is not a member of the owner's mesh"
  fi

  if fleet_tier_is "$odir" "$skey" FLEET; then
    ok "enrolment: owner files '$name' FLEET by its store enrolment, not NEEDS REVIEW"
  else
    echo "-- primary devices --"; env TUNLION_CONFIG_DIR="$odir" "$BIN" devices 2>&1
    bad "enrolment: owner does not file '$name' FLEET"
  fi
}

# $1 config dir, $2 device key (hex), $3 tier: exit 0 when $1's `devices
# --json` lists that key, and every row it has for the key is that tier.
fleet_tier_is() {
  env TUNLION_CONFIG_DIR="$1" "$BIN" devices --json 2>/dev/null | python3 -c "
import json,sys
rows=[r for r in json.load(sys.stdin).get('data',{}).get('devices',[]) if r.get('key')==sys.argv[1]]
sys.exit(0 if rows and all(r.get('tier')==sys.argv[2] for r in rows) else 1)
" "$2" "$3" 2>/dev/null
}

# shellcheck source=cli/tests/lib/ceremony.sh
source "$(dirname "${BASH_SOURCE[0]}")/ceremony.sh"
# shellcheck source=cli/tests/lib/records.sh
source "$(dirname "${BASH_SOURCE[0]}")/records.sh"
