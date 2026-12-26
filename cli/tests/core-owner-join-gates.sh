#!/usr/bin/env bash
# One of the owner's own devices joins by code, hosted by the shared Core.
#
# The owner is `Core::owner_join_begin` in the owner-join helper binary, on a
# config directory the normal CLI set up (`tunlion setup`, so it holds the
# owner-device key). The joiner is the normal CLI, `tunlion join <code>`, from
# a blank config directory, on a terminal. This proves the core path end to
# end: the code, the one question with the joiner's full key, the signed
# `Enrol`, and that the device is the owner's by the access store alone: both
# the Core and the CLI list it as one of the owner's devices, and no record in
# devices.json carries a mark of whose it is.
#
# Requires a built CLI and core helper in the same target directory:
#   cargo build --release -p tunlion --bin tunlion
#   cargo build --release -p tunlion-core --bin owner-join
#
# Honors: TUNLION_BIN, TUNLION_CORE_OWNER_JOIN_BIN, TUNLION_TEST_VENV.
# Refuses (exit 2) when either binary or the backend is unavailable.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
CORE_BIN="${TUNLION_CORE_OWNER_JOIN_BIN:-$(dirname "$BIN")/owner-join}"
PORT="${TUNLION_CORE_OWNER_JOIN_PORT:-8193}"
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/core-owner-join.XXXXXX")"
DA="$WORK/owner"
export TUNLION_NONINTERACTIVE=1
export TUNLION_SHUTDOWN_GRACE_MS=1500

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

[ -x "$BIN" ] || { echo "no tunlion binary at $BIN (build: cargo build --release -p tunlion)"; exit 2; }
[ -x "$CORE_BIN" ] || {
  echo "no Core owner-join helper at $CORE_BIN"
  echo "  build: cargo build --release -p tunlion-core --bin owner-join"
  exit 2
}

key_of() { python3 -c "import sys;print(open(sys.argv[1],'rb').read()[-32:].hex())" "$1/overlay.ed25519"; }

start_backend
init_owner "$DA"
# The Core reads only its config directory: name the fixture server there.
printf 'server %s\n' "$SERVER" >>"$DA/config"
OKEY=$(key_of "$DA")

# host_and_join TAG ANSWER: the Core hosts, a blank CLI device joins with the
# code it shows, on a terminal, and answers "Not now" to the background
# question. The host's lines are $WORK/TAG.host, the joiner's $WORK/TAG.join.
host_and_join() {
  local tag=$1 answer=$2 jd="$WORK/$1" jfd hpid jpid code=""
  mkdir -p "$jd"
  "$CORE_BIN" --config-dir "$DA" --answer "$answer" --timeout 240 >"$WORK/$tag.host" 2>"$WORK/$tag.host.err" &
  hpid=$!
  # The code line, as the helper prints it (read as the bytes arrive).
  _ceremony_wait "$WORK/$tag.host" '"code":"[a-z0-9-]+"' 60 \
    && code=$(python3 -c 'import json,sys
for l in open(sys.argv[1]):
    d=json.loads(l)
    if "code" in d: print(d["code"]); break' "$WORK/$tag.host" 2>/dev/null)
  if [ -z "$code" ]; then
    echo "## $tag: no code"; cat "$WORK/$tag.host" "$WORK/$tag.host.err"
    kill "$hpid" 2>/dev/null
    return 1
  fi
  rm -f "$WORK/$tag.jin"; mkfifo "$WORK/$tag.jin"
  exec {jfd}<>"$WORK/$tag.jin"
  local jcmd
  jcmd=$(printf '%q ' env -u TUNLION_NONINTERACTIVE TUNLION_CONFIG_DIR="$jd" NO_COLOR=1 "$BIN" --server "$SERVER" join "$code")
  script -qec "$jcmd" /dev/null <&"$jfd" >"$WORK/$tag.join" 2>&1 &
  jpid=$!
  # The device's own last question (keep it reachable in the background): Not now.
  _ceremony_wait "$WORK/$tag.join" "reachable when this window is closed" 90 && printf 'n' >&"$jfd"
  timeout 120 tail --pid="$hpid" -f /dev/null
  timeout 30 tail --pid="$jpid" -f /dev/null
  kill "$hpid" "$jpid" 2>/dev/null
  exec {jfd}>&-
  if grep -q "installed as a user service\|installed as a system service" "$WORK/$tag.join" 2>/dev/null; then
    echo "## $tag: the device installed a background service"
    return 1
  fi
  return 0
}

# ------------------------------------------------------------------ O1 to O5: yes
host_and_join yes yes
JKEY=$(key_of "$WORK/yes" 2>/dev/null)
echo "## host said:"; cat "$WORK/yes.host"; tail -5 "$WORK/yes.host.err" 2>/dev/null

if HOST="$WORK/yes.host" JKEY="$JKEY" "$PYV" - <<'PY'
import json, os
lines = [json.loads(l) for l in open(os.environ["HOST"])]
q = [l["question"] for l in lines if "question" in l]
assert len(q) == 1, lines
assert q[0]["device_pub"] == os.environ["JKEY"], q
assert any(os.environ["JKEY"] in line for line in q[0]["lines"]), q
PY
then
  ok "O1: the Core asked once, showing the joining device's full key"
else
  bad "O1: the Core's question is missing or names another key"
fi

if HOST="$WORK/yes.host" JKEY="$JKEY" "$PYV" - <<'PY'
import json, os
lines = [json.loads(l) for l in open(os.environ["HOST"])]
end = [l for l in lines if "state" in l][-1]
assert end["state"] == "Enrolled", end
assert end["joined"]["device_pub"] == os.environ["JKEY"], end
assert end["joined"]["owner_proof"] == "Enrolled", end
rows = [l for l in lines if "devices" in l][-1]["devices"]
mine = [r for r in rows if r["device_key"] == os.environ["JKEY"]]
assert mine and all(r["relationship"] == "Fleet" for r in mine), rows
PY
then
  ok "O2: the device is enrolled, and the Core lists it as one of the owner's devices"
else
  bad "O2: the Core did not enrol the device or does not list it as the owner's"
fi

if "$PYV" - "$DA/devices.json" <<'PY'
import json, sys
try:
    rows = json.load(open(sys.argv[1]))
except FileNotFoundError:
    rows = []
marked = [r for r in rows if "invitedAs" in r]
assert not marked, marked
PY
then
  ok "O3: no record in the owner's devices.json carries a mark of whose it is"
else
  bad "O3: a devices.json record carries an invitedAs mark"
fi

if fleet_tier_is "$DA" "$JKEY" FLEET; then
  ok "O4: the CLI on the owner's directory files the device FLEET, from the store's Enrol"
else
  env TUNLION_CONFIG_DIR="$DA" "$BIN" devices 2>&1 | sed 's/^/    owner| /' | tail -8
  bad "O4: the CLI does not file the device FLEET"
fi

if fleet_tier_is "$WORK/yes" "$OKEY" FLEET && grep -q "one of .* devices\|Joining .*'s devices\|this device becomes theirs" "$WORK/yes.join"; then
  ok "O5: the device holds the owner's mesh and said whose devices it joined"
else
  tail -15 "$WORK/yes.join" | sed 's/^/    join| /'
  bad "O5: the device does not hold the owner's mesh"
fi

# --------------------------------------------------------------------- O6: no
host_and_join no no
NKEY=$(key_of "$WORK/no" 2>/dev/null)
if HOST="$WORK/no.host" NKEY="$NKEY" "$PYV" - <<'PY'
import json, os
lines = [json.loads(l) for l in open(os.environ["HOST"])]
end = [l for l in lines if "state" in l][-1]
assert end["state"] == "Declined", end
rows = [l for l in lines if "devices" in l][-1]["devices"]
assert not any(r["device_key"] == os.environ["NKEY"] and r["relationship"] == "Fleet" for r in rows), rows
PY
then
  ok "O6: a no adds nothing: the device is not one of the owner's"
else
  cat "$WORK/no.host"
  bad "O6: a no still added the device"
fi

echo
echo "core owner join: $PASS passed, $FAIL failed${FAILED:+ ($FAILED )}"
echo "work: $WORK"
[ "$FAIL" = 0 ]
