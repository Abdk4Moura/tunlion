#!/usr/bin/env bash
# Access fixture for gates: what a device may do on another is the access
# engine's decision over signed objects (docs/design-access.md). A gate that
# opens shells, exec, mounts, syncs or sends to a daemon sets that up here:
#
#   access_pair  A_DIR A_NAME B_DIR B_NAME   two identities paired with a code
#                                            (the link and its identity, not authority)
#   access_root  DIR                         an access store on DIR (phrase in DIR.phrase.txt,
#                                            outside the config dir, as setup requires)
#   access_allow DIR SUBJECT_DIR VERB...     make SUBJECT one of DIR's devices (the pair ceremony, once) and grant it
#                                            VERBs on DIR (DIR signs); ACCESS_UNTIL=<unix secs> ends the grants
#   access_freeze DIR SUBJECT_DIR            freeze SUBJECT with owner proof
#   access_never DIR VERB                    switch VERB off on DIR (its own never switch)
#   access_key   DIR                         the device key of DIR (hex)
#
# Every call talks to $BIN with --server "$SERVER"; HOME stays the gate's.
# Sourced by gates; nothing here starts a daemon.

source "$(dirname "${BASH_SOURCE[0]}")/ceremony.sh"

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
access_phrase() { printf '%s.phrase.txt' "${1%/}"; }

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
  local d=$1 s=$2 name
  name=$(env TUNLION_CONFIG_DIR="$s" "$BIN" set name 2>/dev/null)
  if [ -d "$s/access" ] || [ -f "$s/identity/device-cert.json" ]; then
    env TUNLION_CONFIG_DIR="$s" "$BIN" reset --yes >/dev/null 2>&1 || { echo "access fixture: reset $s failed"; return 1; }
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
  for v in "$@"; do
    case "$v" in transfer) v=files ;; mount) v=folders ;; esac
    env TUNLION_CONFIG_DIR="$d" "$BIN" grant "$subj" "$v" --on "$me" \
      ${ACCESS_UNTIL:+--until "$ACCESS_UNTIL"} --json \
      >/dev/null 2>&1 || { echo "access fixture: grant $v failed"; return 1; }
  done
  access_confirm "$d"
}

# $1 dir, $2 name, $3 log file. A device the owner made reaches its owner's
# other devices over the link its own daemon holds (there is no cold dial to a
# member), so a gate that execs, mounts, syncs or sends FROM such a device
# starts that daemon here, once. Waits until it answers; the pid is in
# ACCESS_DAEMON_PID for the gate's own cleanup.
access_daemon_up() {
  local d=$1 name=$2 log=$3 drop _
  if env TUNLION_CONFIG_DIR="$d" "$BIN" --server "$SERVER" status --json 2>/dev/null | grep -q '"responding": *true\|"responding":true'; then return 0; fi
  drop="$d.drop"; mkdir -p "$drop"
  env TUNLION_LOG=debug TUNLION_CONFIG_DIR="$d" TUNLION_NAME="$name" "$BIN" up --dir "$drop" --server "$SERVER" >"$log" 2>&1 &
  ACCESS_DAEMON_PID=$!
  for _ in $(seq 1 60); do
    env TUNLION_CONFIG_DIR="$d" "$BIN" --server "$SERVER" status --json 2>/dev/null | grep -q '"responding": *true\|"responding":true' && return 0
    sleep 0.5
  done
  echo "access fixture: the daemon of $name never answered"; tail -5 "$log"; return 1
}

access_freeze() {
  access_owner_cmd env TUNLION_CONFIG_DIR="$1" "$BIN" freeze "$(access_key "$2")" --json || return 1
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

# $1 dir, $2 peer dir. Wait until $1's daemon holds a live link to the device
# at $2 (its `devices` row for that key says online), up to 45 s.
access_link_up() {
  local d=$1 peer=$2 key _
  key=$(access_key "$peer")
  for _ in $(seq 1 90); do
    env TUNLION_CONFIG_DIR="$d" "$BIN" devices --json 2>/dev/null | python3 -c "
import json,sys
rows=json.load(sys.stdin).get('data',{}).get('devices',[])
sys.exit(0 if any(r.get('key')==sys.argv[1] and r.get('online') for r in rows) else 1)" "$key" && return 0
    sleep 0.5
  done
  return 1
}
