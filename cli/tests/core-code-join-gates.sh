#!/usr/bin/env bash
# Joining by a spoken pairing code through the shared Core API.
#
# The creator is the normal CLI (`tunlion add --word ...`). The claimer is
# `Core::join_code` in the join-code helper binary, from its own config
# directory, with no terminal. This proves the library pairing driver
# (`filament_peerloop::pair`) runs headless end to end, not only that a code
# parses.
#
# Gates:
#   C1  a plain code: both sides record the pairing (the creator lists the
#       Core device, the Core holds the creator's record) and no question is
#       asked
#   C2  an own-device code from an owner to a blank Core: the Core is
#       certified, the owner question comes back worded as the other device's
#       claim, nothing is recorded before an answer, and answer_owner yes
#       records it
#   C3  a code nobody shows is refused cleanly, and nothing is stored
#   C4  the code text appears nowhere in the joiner's output or files
#
# Requires a built CLI and core helper:
#   cargo build --release -p tunlion --bin tunlion
#   cargo build --release -p tunlion-core --bin join-code
#
# Honors: TUNLION_BIN, TUNLION_CORE_CODE_BIN, TUNLION_TEST_VENV.
# Refuses (exit 2) when either binary or the backend is unavailable.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
CORE_BIN="${TUNLION_CORE_CODE_BIN:-$(dirname "$BIN")/join-code}"
PORT="${TUNLION_CORE_CODE_PORT:-8217}"
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/core-code-join.XXXXXX")"
WORDS="copper-lantern"
export TUNLION_NONINTERACTIVE=1
export TUNLION_SHUTDOWN_GRACE_MS=1500

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

[ -x "$BIN" ] || { echo "no tunlion binary at $BIN (build: cargo build --release -p tunlion)"; exit 2; }
[ -x "$CORE_BIN" ] || {
  echo "no Core join-code helper at $CORE_BIN"
  echo "  build: cargo build --release -p tunlion-core --bin join-code"
  exit 2
}

start_backend

fresh_cli() { # fresh_cli NAME -> an initialized CLI device dir
  local d="$WORK/$1"
  mkdir -p "$d"
  env TUNLION_CONFIG_DIR="$d" "$BIN" init --name "$1" --recovery-file "$d.rec" --yes >/dev/null 2>&1 \
    || { echo "init $1 failed"; exit 2; }
  echo "$d"
}

fresh_core() { # fresh_core NAME -> a blank Core config dir pointed at the fixture
  local d="$WORK/$1"
  mkdir -p "$d"
  printf 'server %s\n' "$SERVER" >"$d/config"
  echo "$d"
}

# start_creator DIR "ADD ARGS" OUT: runs `add` in the background; sets CODE
# and CREATOR_PID once the code is out.
start_creator() {
  local dir="$1" args="$2" out="$3"
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$dir" TUNLION_NAME=boxa "$BIN" --server "$SERVER" add $args >"$out" 2>"$out.err" &
  CREATOR_PID=$!
  CODE=""
  for _ in $(seq 1 60); do
    CODE=$(cat "$out" "$out.err" 2>/dev/null | grep -aoE '\b[a-z]+(-[a-z]+)+-[0-9]{4}\b' | head -1)
    [ -n "$CODE" ] && break
    sleep 0.5
  done
}

core_join() { # core_join DIR OUTFILE: code on stdin, never argv
  printf '%s' "$CODE" | timeout 120 "$CORE_BIN" --config-dir "$1" --name phone --timeout 90 >"$2" 2>"$2.err"
}

# ---------------------------------------------------------------- C1 plain code
DA=$(fresh_cli boxa)
DG=$(fresh_core phone)
start_creator "$DA" "--word $WORDS" "$WORK/c1.add"
[ -n "$CODE" ] || { cat "$WORK/c1.add.err"; echo "## the creator showed no code"; exit 1; }
PLAIN_CODE="$CODE"
core_join "$DG" "$WORK/c1.join"; rc1=$?
wait "$CREATOR_PID"; arc1=$?
echo "## C1 join rc=$rc1 creator rc=$arc1 $(cat "$WORK/c1.join")"
if [ "$rc1" = 0 ] && [ "$arc1" = 0 ] \
   && JOINED="$(cat "$WORK/c1.join")" DG="$DG" "$PYV" - <<'PY'
import json, os
doc = json.loads(os.environ["JOINED"])
assert doc["name"] == "boxa", doc
assert doc["owner_consent"] is None, doc
assert doc["ceiling"] == ["transfer"], doc
assert doc["expires"] > 0, doc
store = json.load(open(os.path.join(os.environ["DG"], "devices.json")))
rec = next(r for r in store if r.get("name") == "boxa")
assert rec.get("secret"), "the Core holds the pairing secret"
assert not os.path.exists(os.path.join(os.environ["DG"], "own-inviter.pending.json")), "a plain pair holds no question"
PY
then
  if JSON=$(timeout 30 env TUNLION_CONFIG_DIR="$DA" "$BIN" devices --json 2>/dev/null) \
     && JSON="$JSON" "$PYV" -c 'import json,os; rows={d["name"] for d in json.loads(os.environ["JSON"])["data"]["devices"]}; assert "phone" in rows, rows'; then
    ok "C1: a plain code pairs the Core with the CLI creator, and both sides record it"
  else
    bad "C1: the creator does not list the Core device"
  fi
else
  cat "$WORK/c1.join.err" "$WORK/c1.add.err"
  bad "C1: the plain code pairing did not complete"
fi

# ---------------------------------------------------------- C2 own-device code
DO=$(fresh_cli boxa-owner)
env TUNLION_CONFIG_DIR="$DO" "$BIN" --server "$SERVER" setup --posture files --phrase-out "$DO.phrase" --yes --json >/dev/null 2>&1 \
  || { echo "## owner setup failed"; exit 2; }
DB=$(fresh_core blank)
start_creator "$DO" "--for device --via code --word $WORDS --json" "$WORK/c2.add"
[ -n "$CODE" ] || { cat "$WORK/c2.add.err"; echo "## the owner showed no code"; exit 1; }
OWN_CODE="$CODE"
core_join "$DB" "$WORK/c2.join"; rc2=$?
wait "$CREATOR_PID"; arc2=$?
echo "## C2 join rc=$rc2 creator rc=$arc2 $(cat "$WORK/c2.join")"
if [ "$rc2" = 0 ] && [ "$arc2" = 0 ] \
   && JOINED="$(cat "$WORK/c2.join")" DB="$DB" "$PYV" - <<'PY'
import json, os
doc = json.loads(os.environ["JOINED"])
q = doc["owner_consent"]
assert q and q.startswith('The other device says its owner is "boxa"'), doc
assert "full control of this device" in q and q.endswith("Continue?"), doc
assert doc["owner_name"] == "boxa", doc
assert len(doc["device_pub"]) == 64, doc
db = os.environ["DB"]
assert os.path.exists(os.path.join(db, "identity", "device-cert.json")), "certified by the owner"
assert os.path.exists(os.path.join(db, "own-inviter.pending.json")), "the question is held"
assert not os.path.exists(os.path.join(db, "own-inviter.json")), "recorded before any answer"
PY
then
  DEV=$(JOINED="$(cat "$WORK/c2.join")" "$PYV" -c 'import json,os; print(json.loads(os.environ["JOINED"])["device_pub"])')
  ANS=$("$CORE_BIN" --config-dir "$DB" --answer-owner "$DEV" yes 2>&1)
  if [ "$ANS" = '{"answer":"Recorded"}' ] && [ -f "$DB/own-inviter.json" ] && [ ! -f "$DB/own-inviter.pending.json" ]; then
    ok "C2: an own-device code certifies the Core, asks as the other device's claim, and records only on yes"
  else
    echo "## answer: $ANS"
    bad "C2: answer_owner yes did not record the inviter"
  fi
else
  cat "$WORK/c2.join.err" "$WORK/c2.add.err"
  bad "C2: the own-device code join did not return the held question"
fi

# ---------------------------------------------------------------- C3 wrong code
DW=$(fresh_core wrong)
CODE="quiet-lamp-1234"
core_join "$DW" "$WORK/c3.join"; rc3=$?
echo "## C3 join rc=$rc3 $(cat "$WORK/c3.join.err")"
stored=0
if [ -s "$DW/devices.json" ] && grep -q '"name"' "$DW/devices.json"; then stored=1; fi
if [ "$rc3" != 0 ] && grep -q "code rejected" "$WORK/c3.join.err" \
   && ! grep -q "quiet-lamp" "$WORK/c3.join.err" && [ "$stored" = 0 ]; then
  ok "C3: a code nobody shows is refused, without echoing it, and nothing is stored"
else
  bad "C3: a wrong code was not refused cleanly (rc=$rc3 stored=$stored)"
fi

# ----------------------------------------------------- C4 the code is nowhere
LEAK=""
for code in "$PLAIN_CODE" "$OWN_CODE"; do
  for d in "$DG" "$DB"; do
    if grep -rIlF -e "$code" -e "$WORDS" "$d" 2>/dev/null | grep -q .; then LEAK="$LEAK $d"; fi
  done
  for f in "$WORK"/c1.join "$WORK"/c1.join.err "$WORK"/c2.join "$WORK"/c2.join.err; do
    if grep -qF -e "$code" -e "$WORDS" "$f" 2>/dev/null; then LEAK="$LEAK $f"; fi
  done
done
if [ -z "$LEAK" ]; then
  ok "C4: the code text appears nowhere in the joiner's output or files"
else
  bad "C4: the code text leaked into:$LEAK"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "FAILED:${FAILED}"
  exit 1
fi
exit 0
