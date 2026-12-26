#!/usr/bin/env bash
# Access fixture for gates: what a device may do on another is the access
# engine's decision over signed objects (docs/design-access.md). A gate that
# opens shells, exec, mounts, syncs or sends to a daemon sets that up here:
#
#   access_pair  A_DIR A_NAME B_DIR B_NAME   two identities paired with a code
#                                            (the link and its identity, not authority)
#   access_root  DIR                         an access store on DIR (phrase in DIR.rec.txt,
#                                            outside the config dir, as setup requires)
#   access_allow DIR SUBJECT_DIR VERB...     make SUBJECT one of DIR's devices (the pair ceremony, once) and grant it
#                                            VERBs on DIR (DIR signs); ACCESS_UNTIL=<unix secs> ends the grants, or
#                                            ACCESS_FOR=<secs> ends them that long after they are made (the enrolment
#                                            before them takes as long as it takes); the end is left in DIR.until
#   access_grant OWNER_DIR SUBJECT_DIR TARGET_DIR VERB...
#                                            the owner at OWNER_DIR grants SUBJECT VERBs on
#                                            TARGET, a device of its mesh (owner proof,
#                                            confirmed with OWNER_DIR.rec.txt); ACCESS_UNTIL as above
#   access_store_reached OWNER_DIR DIR SECS LOG
#                                            wait until DIR lists every grant OWNER_DIR lists
#                                            (LOG: DIR's daemon log, read for its applied lines)
#   access_freeze DIR SUBJECT_DIR            freeze SUBJECT with owner proof
#   access_never DIR VERB                    switch VERB off on DIR (its own never switch)
#   access_key   DIR                         the device key of DIR (hex)
#
# Every call talks to $BIN with --server "$SERVER"; HOME stays the gate's.
# Sourced by gates; nothing here starts a daemon.

# A test daemon never takes the host's shared SOCKS range (127.0.0.1:1080-1089):
# a gate's daemons do not start the automatic proxy unless that gate tests it
# and says so (TUNLION_AUTO_PROXY=1 on that daemon). One place for every gate
# that sources the fixture.
export TUNLION_AUTO_PROXY="${TUNLION_AUTO_PROXY:-0}"

source "$(dirname "${BASH_SOURCE[0]}")/ceremony.sh"
source "$(dirname "${BASH_SOURCE[0]}")/records.sh"

access_key() {
  python3 -c "import sys;print(open(sys.argv[1],'rb').read()[-32:].hex())" "$1/overlay.ed25519"
}

# $1 dir, $2 name. An identity, once.
access_identity() {
  [ -f "$1/overlay.ed25519" ] && [ -d "$1/access" ] && return 0
  mkdir -p "$1"
  env TUNLION_CONFIG_DIR="$1" "$BIN" setup --posture files --primary-device --name "$2" --phrase-out "$(access_phrase "$1")" --yes >/dev/null 2>&1 \
    || { echo "access fixture: init $2 failed"; return 1; }
}

# Pair A (offers the code) with B (claims it). Each records the other's
# certificate, which is how a link learns the peer's device key.
access_pair() {
  local da=$1 an=$2 db=$3 bn=$4 words code="" apid
  access_identity "$da" "$an" || return 1
  access_identity "$db" "$bn" || return 1
  words="violet-harbor-$(printf '%s' "$an$bn" | md5sum | tr -dc 'a-f' | head -c 6 | tr 'a-f' 'g-l')"
  env TUNLION_CONFIG_DIR="$da" timeout 150 "$BIN" --server "$SERVER" add --for person --name "$bn" --word "$words" \
    </dev/null >"$da/pair-add.log" 2>&1 &
  apid=$!
  for _ in $(seq 1 120); do
    code=$(grep -oE "using your words: [a-z0-9-]+" "$da/pair-add.log" 2>/dev/null | head -1 | awk '{print $4}' | sed 's/\x1b\[[0-9;]*m//g')
    [ -n "$code" ] && grep -qiE "keep this window open|enter this code" "$da/pair-add.log" && break
    sleep 0.5
  done
  [ -n "$code" ] || { echo "access fixture: no pairing code"; tail -5 "$da/pair-add.log"; kill "$apid" 2>/dev/null; return 1; }
  env TUNLION_CONFIG_DIR="$db" timeout 150 "$BIN" --server "$SERVER" join "$code" --name "$an" </dev/null >"$db/pair-join.log" 2>&1 \
    || { echo "access fixture: join failed"; tail -5 "$db/pair-join.log"; kill "$apid" 2>/dev/null; return 1; }
  wait "$apid" || { echo "access fixture: add failed"; tail -5 "$da/pair-add.log"; return 1; }
}

# An access store on $1: genesis, mesh, $1 enrolled. Posture files (a files
# grant to every enrolled device), as `tl setup` offers by default.
access_phrase() { printf '%s.rec.txt' "${1%/}"; }

access_root() {
  [ -f "$(access_phrase "$1")" ] && return 0
  env TUNLION_CONFIG_DIR="$1" "$BIN" setup --posture files --phrase-out "$(access_phrase "$1")" --yes --json \
    >"$1/setup.json" 2>"$1/setup.err" || { echo "access fixture: setup failed"; cat "$1/setup.err"; return 1; }
}

# Run an owner-proof command that queues here (no prompt): exit 17 is
# "queued for owner proof", the expected outcome; 0 is signed by this device.
access_owner_cmd() {
  "$@" >/dev/null 2>&1; local rc=$?
  [ "$rc" -eq 0 ] || [ "$rc" -eq 17 ]
}

access_confirm() {
  # Nothing queued (every change was this device's own to sign): nothing to confirm.
  env TUNLION_CONFIG_DIR="$1" "$BIN" pending --json 2>/dev/null | grep -q '"count": *0' && return 0
  env TUNLION_CONFIG_DIR="$1" "$BIN" pending confirm --phrase-file - --yes --json <"$(access_phrase "$1")" >"$1/confirm.json" 2>&1 \
    || { echo "access fixture: confirm failed"; cat "$1/confirm.json"; return 1; }
}

# $1 owner dir, $2 device dir. The device becomes one of the owner's devices
# the way a person makes it one: the owner runs `add --for device`, the device
# runs `join <code>` (lib/ceremony.sh). A device that holds a mesh of its own is
# not joined by anyone: it is reset first, as its person would.
access_make_device() {
  local d=$1 s=$2 name old="" label
  name=$(env TUNLION_CONFIG_DIR="$s" "$BIN" set name 2>/dev/null)
  if [ -d "$s/access" ] || [ -f "$s/identity/device-cert.json" ]; then
    old=$(access_key "$s")
    env TUNLION_CONFIG_DIR="$s" "$BIN" reset --yes >/dev/null 2>&1 || { echo "access fixture: reset $s failed"; return 1; }
  fi
  # The reset took the device's old key. What the owner filed under that key
  # (a pairing made before, or the device as it joined then) is forgotten
  # there, as the re-link hint tells a person to, so the device the ceremony
  # enrols takes its name instead of meeting a record that holds another key.
  if [ -n "$old" ]; then
    for label in $(store_labels_for_key "$d/devices.json" "$old"); do
      access_owner_cmd env TUNLION_CONFIG_DIR="$d" "$BIN" devices forget "$label" -y \
        || { echo "access fixture: forgetting $label (the old key of $s) on $d failed"; return 1; }
    done
    access_confirm "$d" || return 1
  fi
  # The device keeps the name its person gave it (reset clears it).
  [ -n "$name" ] && env TUNLION_CONFIG_DIR="$s" "$BIN" set name "$name" >/dev/null 2>&1
  own_device_by_code "$d" "$s" "member-$(basename "$s")" \
    || { echo "access fixture: $s did not become a device of $d"; tail -5 "$WORK/member-$(basename "$s").owner.log" "$WORK/member-$(basename "$s").join.log" 2>/dev/null; return 1; }
}

access_allow() {
  local d=$1 s=$2; shift 2
  local me subj
  access_root "$d" || return 1
  if ! grep -qx "$s" "$d/enrolled.txt" 2>/dev/null; then
    access_make_device "$d" "$s" || return 1
    echo "$s" >>"$d/enrolled.txt"
  fi
  me=$(access_key "$d"); subj=$(access_key "$s")
  local until_at=${ACCESS_UNTIL:-}
  [ -n "${ACCESS_FOR:-}" ] && until_at=$(( $(date +%s) + ACCESS_FOR ))
  [ -n "$until_at" ] && echo "$until_at" >"$d.until"
  for v in "$@"; do
    case "$v" in transfer) v=files ;; mount) v=folders ;; esac
    local gout
    gout=$(env TUNLION_CONFIG_DIR="$d" "$BIN" grant "$subj" "$v" --on "$me" \
      ${until_at:+--until "$until_at"} --json 2>&1) \
      || { echo "access fixture: grant $v failed: $(printf '%s' "$gout" | tr '\n' ' ' | cut -c1-300)"; return 1; }
  done
  access_confirm "$d"
}

# One mesh per owner: a device the owner made holds the mesh's store, not one
# of its own to grant from (`setup` there refuses), so a grant on it is the
# owner's, signed at the owner's device with owner proof. Every member gets it
# from the store over the links.
access_grant() {
  local d=$1 s=$2 t=$3; shift 3
  local subj on
  subj=$(access_key "$s"); on=$(access_key "$t")
  for v in "$@"; do
    case "$v" in transfer) v=files ;; mount) v=folders ;; esac
    access_owner_cmd env TUNLION_CONFIG_DIR="$d" "$BIN" grant "$subj" "$v" --on "$on" \
      ${ACCESS_UNTIL:+--until "$ACCESS_UNTIL"} --json \
      || { echo "access fixture: grant $v on $t failed"; return 1; }
  done
  access_confirm "$d"
}

# $1 owner dir, $2 member dir, $3 seconds. Block until every grant the owner's
# store lists is listed at the member too, in the same state (a revoke counts): the owner's objects reach a member
# over the links the daemons hold, so a gate that has just signed a grant on a
# member waits for it here instead of sleeping. Exit 1 at the bound, 2 when
# there is nothing to measure (the owner's grants could not be read, or the
# member's daemon log is not there). ACCESS_REACHED_WHY says which, for the
# caller's verdict: a missing log is never "the grants never reached".
ACCESS_REACHED_WHY=""
access_store_reached() {
  local d=$1 m=$2 secs=$3 log=$4 want from line tailfd tailpid
  ACCESS_REACHED_WHY=""
  want=$(env TUNLION_CONFIG_DIR="$d" "$BIN" grants --json 2>/dev/null | python3 -c "
import json,sys
print(' '.join(sorted(g['name'] + '=' + str(g.get('state')) for g in json.load(sys.stdin).get('grants',[]))))")
  if [ -z "$want" ]; then
    ACCESS_REACHED_WHY="the owner's grants could not be read at $d"
    echo "access fixture: $ACCESS_REACHED_WHY"; return 2
  fi
  if [ ! -f "$log" ]; then
    ACCESS_REACHED_WHY="no daemon log at $log for $m, so nothing to watch"
    echo "access fixture: $ACCESS_REACHED_WHY"; return 2
  fi
  # The member's store changes only when its daemon applies access objects,
  # and the daemon says so ("access store: N object(s) applied from ...").
  # Read the grants once now, then again on each such line written after
  # this point, all under one deadline: no poll.
  from=$(( $(wc -l <"$log") + 1 ))
  exec {tailfd}< <(exec timeout "$secs" tail -n +"$from" -F "$log" 2>/dev/null)
  tailpid=$!
  if access_grants_held "$m" "$want"; then
    kill "$tailpid" 2>/dev/null; exec {tailfd}<&-; return 0
  fi
  while IFS= read -r line <&"$tailfd"; do
    case "$line" in
      *"access store: "*" applied from "*)
        if access_grants_held "$m" "$want"; then
          kill "$tailpid" 2>/dev/null; exec {tailfd}<&-; return 0
        fi ;;
    esac
  done
  exec {tailfd}<&-
  ACCESS_REACHED_WHY="the owner's grants never reached $m within ${secs}s ($want)"
  echo "access fixture: $ACCESS_REACHED_WHY"
  return 1
}

# $1 member dir, $2 the owner's grants ("name=state ..."): does the member
# list every one of them?
access_grants_held() {
  env TUNLION_CONFIG_DIR="$1" "$BIN" grants --json 2>/dev/null | python3 -c "
import json,sys
have={g['name'] + '=' + str(g.get('state')) for g in json.load(sys.stdin).get('grants',[])}
sys.exit(0 if set(sys.argv[1].split()) <= have else 1)" "$2" 2>/dev/null
}

# $1 dir, $2 name, $3 log file. A device the owner made reaches its owner's
# other devices over the link its own daemon holds (there is no cold dial to a
# member), so a gate that execs, mounts, syncs or sends FROM such a device
# starts that daemon here, once. Waits until it answers; the pid is in
# ACCESS_DAEMON_PID for the gate's own cleanup.
access_daemon_up() {
  local d=$1 name=$2 log=$3 drop
  drop="$d.drop"; mkdir -p "$drop"
  # `up --detach` returns when the daemon is running (or says one already is).
  env TUNLION_LOG=debug TUNLION_CONFIG_DIR="$d" TUNLION_NAME="$name" "$BIN" up --detach --dir "$drop" --server "$SERVER" >"$log" 2>&1 \
    || { echo "access fixture: the daemon of $name did not start"; tail -5 "$log"; return 1; }
  ACCESS_DAEMON_PID=$(env TUNLION_CONFIG_DIR="$d" "$BIN" --server "$SERVER" status --json 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin).get('pid') or '')")
}

access_freeze() {
  access_owner_cmd env TUNLION_CONFIG_DIR="$1" "$BIN" freeze "$(access_key "$2")" --json --yes || return 1
  access_confirm "$1"
}

access_never() {
  env TUNLION_CONFIG_DIR="$1" "$BIN" never "$(access_key "$1")" "$2" --json >/dev/null 2>&1 || return 1
  access_confirm "$1"
}

# An arm that revokes an owner grant waits on Revoke naming a grant inside a
# confirmed batch (each batch item gets its own object hash; engine lane). It
# is reported, never silently skipped, and counted apart from PASS and FAIL.
ACCESS_PENDING=0
access_pending_arm() {
  echo "PENDING: $1 (waits on batch-item revoke: Revoke/Unfreeze naming a batch item hash)"
  ACCESS_PENDING=$((ACCESS_PENDING + 1))
}

# $1 dir, $2 peer dir. Block until $1's daemon holds a direct link to the
# device at $2: `reach --until-direct` returns on that event.
access_link_up() {
  local d=$1 peer=$2
  env TUNLION_CONFIG_DIR="$d" "$BIN" reach "$(access_key "$peer")" --until-direct --timeout 45 >/dev/null 2>&1
}
