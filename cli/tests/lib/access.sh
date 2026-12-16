#!/usr/bin/env bash
# Access fixture for gates: what a device may do on another is the access
# engine's decision over signed objects (docs/design-access.md). A gate that
# opens shells, exec, mounts, syncs or sends to a daemon sets that up here:
#
#   access_pair  A_DIR A_NAME B_DIR B_NAME   two identities paired with a code
#                                            (the link and its identity, not authority)
#   access_root  DIR                         an access store on DIR (phrase in DIR.phrase.txt,
#                                            outside the config dir, as setup requires)
#   access_allow DIR SUBJECT_DIR VERB...     enrol SUBJECT (owner proof) and grant it VERBs on DIR (DIR signs)
#                                            (ACCESS_UNTIL=<unix secs> ends the enrolment and grants)
#   access_freeze DIR SUBJECT_DIR            freeze SUBJECT with owner proof
#   access_never DIR VERB                    switch VERB off on DIR (its own never switch)
#   access_key   DIR                         the device key of DIR (hex)
#
# Every call talks to $BIN with --server "$SERVER"; HOME stays the gate's.
# Sourced by gates; nothing here starts a daemon.

access_key() {
  python3 -c "import sys;print(open(sys.argv[1],'rb').read()[-32:].hex())" "$1/overlay.ed25519"
}

# $1 dir, $2 name. An identity, once.
access_identity() {
  [ -f "$1/overlay.ed25519" ] && [ -f "$1/identity/device-cert.json" ] && return 0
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

access_allow() {
  local d=$1 s=$2; shift 2
  local me subj
  access_root "$d" || return 1
  me=$(access_key "$d"); subj=$(access_key "$s")
  if ! grep -qx "$subj" "$d/enrolled.txt" 2>/dev/null; then
    access_owner_cmd env TUNLION_CONFIG_DIR="$d" "$BIN" enrol "$subj" ${ACCESS_UNTIL:+--until "$ACCESS_UNTIL"} --json \
      || { echo "access fixture: enrol failed"; return 1; }
    echo "$subj" >>"$d/enrolled.txt"
  fi
  for v in "$@"; do
    case "$v" in transfer) v=files ;; mount) v=folders ;; esac
    env TUNLION_CONFIG_DIR="$d" "$BIN" grant "$subj" "$v" --on "$me" \
      ${ACCESS_UNTIL:+--until "$ACCESS_UNTIL"} --json \
      >/dev/null 2>&1 || { echo "access fixture: grant $v failed"; return 1; }
  done
  access_confirm "$d"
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
