#!/usr/bin/env bash
# Writes the released-store fixture: the access store as the LAST RELEASED
# binary leaves it, for the guard test
# `access_store::tests::the_last_releases_store_opens` (filament-peerloop).
# A wire-shape change that leaves the previous release's store unreadable
# (0.9.8: groups by id, the 0.9.7 join key refused, the whole mesh unseen)
# passes every other gate, since nothing else opens a store an older binary
# wrote.
#
# At each release, regenerate it with the binary just released, then update
# the expectations in that test (and RELEASE there):
#
#   TUNLION_TEST_VENV=<venv with backend/requirements.txt> \
#   cli/tests/gen-release-store-fixture.sh <released tunlion binary> \
#     crates/filament-peerloop/tests/fixtures/released-store
#
# Throwaway keys only: a fresh owner, phrase and devices made here on a
# loopback backend (fixture port 8219), deleted afterwards. Never point it at
# a real config directory. What it makes, in order:
#   alpha    the owner (setup), its daemon up
#   bravo    a member, enrolled by the owner
#   ci key   a join key with the group "ci"
#   charlie  a device joined with that key (its redemption)
#   rename   bravo renamed to "bravo-two" by the owner
#   ---- base: access/objects.log, access/local.json, keys.json ----
#   never    bravo-two never shell (owner proof)
#   ---- never.tail: the frames the never appended ----
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="$1"; OUT="$2"
case "$BIN" in /*) ;; *) BIN="$(pwd)/$BIN" ;; esac
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
PORT=${PORT:-8219}
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-relstore.XXXXXX")"
DA="$WORK/alpha"
export TUNLION_SHUTDOWN_GRACE_MS=1500
# Owner proof from a script: this is a scratch mesh, not a served session.
unset TUNLION_REMOTE_SESSION
source "$HERE/lib/fixture.sh"
source "$HERE/lib/wait_log.sh"
cleanup() { fixture_cleanup; rm -rf "$WORK"; }
trap cleanup EXIT
KNOWN_RED_ALLOW=()
for n in alpha bravo charlie; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop"; done
export HOME="$WORK/home-alpha"
phrase() { cat "$DA.rec.txt"; }

start_backend
init_owner "$DA"
env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" up --dir "$WORK/alpha-drop" >"$WORK/up-alpha.log" 2>&1 &
FIX_PIDS+=($!)
wait_log "$WORK/up-alpha.log" 1 "tunlion up" 30 || fixture_die "the owner daemon never came up"
enroll_delegate bravo

tok=$(phrase | env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" join-key create --group ci --reusable --phrase-file - --yes --json 2>"$WORK/key.err" \
  | "$PYV" -I -c 'import json,sys; d=json.load(sys.stdin); print(d["data"]["token"] if "data" in d else d["token"])') \
  || fixture_die "join-key create: $(tail -2 "$WORK/key.err")"
env TUNLION_CONFIG_DIR="$WORK/charlie" "$BIN" set name charlie >/dev/null 2>&1
env HOME="$WORK/home-charlie" TUNLION_CONFIG_DIR="$WORK/charlie" TUNLION_JOIN_KEY="$tok" "$BIN" --server "$SERVER" up --dir "$WORK/charlie-drop" >"$WORK/up-charlie.log" 2>&1 &
FIX_PIDS+=($!)
for _ in $(seq 1 60); do grep -aq redeem "$DA/access/objects.log" 2>/dev/null && break; sleep 1; done
grep -aq redeem "$DA/access/objects.log" || fixture_die "the owner never held charlie's redemption: $(tail -3 "$WORK/up-charlie.log")"

# Owner changes queue (exit 17) and are confirmed with the phrase.
access_owner_cmd env TUNLION_CONFIG_DIR="$DA" "$BIN" devices rename bravo bravo-two --yes \
  || fixture_die "rename bravo failed"
access_confirm "$DA" || fixture_die "confirm after rename"

key() { "$PYV" -I -c "import sys;print(open(sys.argv[1],'rb').read()[-32:].hex())" "$1/overlay.ed25519"; }
mkdir -p "$OUT"
cp "$DA/access/objects.log" "$OUT/objects.log"
cp "$DA/access/local.json" "$OUT/local.json"
printf '{"release":"%s","alpha":"%s","bravo":"%s","charlie":"%s"}\n' \
  "$("$BIN" --version | awk '{print $2}')" "$(key "$DA")" "$(key "$WORK/bravo")" "$(key "$WORK/charlie")" >"$OUT/keys.json"

base=$(stat -c %s "$OUT/objects.log")
access_owner_cmd env TUNLION_CONFIG_DIR="$DA" "$BIN" never bravo-two shell --yes \
  || fixture_die "never bravo-two shell failed"
access_confirm "$DA" || fixture_die "confirm after never"
tail -c +$((base + 1)) "$DA/access/objects.log" >"$OUT/never.tail"
[ -s "$OUT/never.tail" ] || fixture_die "the never appended nothing"
echo "fixture written to $OUT: $(ls "$OUT" | tr '\n' ' ')"
