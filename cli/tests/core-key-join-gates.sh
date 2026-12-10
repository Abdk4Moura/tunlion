#!/usr/bin/env bash
# Real join-key join through the shared Core API.
#
# The owner is the normal CLI (`tunlion init`, `setup`, `key create` and
# `up`). The joiner is `Core::join_with_key` in the join-key helper binary,
# from a blank config directory. This proves the library auth-key join driver
# end to end, not only a token parse, and that the key never shows up in the
# joiner's output.
#
# Requires a built CLI and core helper in the same target directory:
#   cargo build --release -p tunlion --bin tunlion
#   cargo build --release -p tunlion-core --bin join-key
#
# Honors: TUNLION_BIN, TUNLION_CORE_KEY_BIN, TUNLION_TEST_VENV.
# Refuses (exit 2) when either binary or the backend is unavailable.

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
CORE_BIN="${TUNLION_CORE_KEY_BIN:-$(dirname "$BIN")/join-key}"
PORT="${TUNLION_CORE_KEY_PORT:-8191}"
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/core-key-join.XXXXXX")"
DA="$WORK/owner"
DJ="$WORK/joiner"
DX="$WORK/again"
export TUNLION_NONINTERACTIVE=1
export TUNLION_SHUTDOWN_GRACE_MS=1500

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

[ -x "$BIN" ] || { echo "no tunlion binary at $BIN (build: cargo build --release -p tunlion)"; exit 2; }
[ -x "$CORE_BIN" ] || {
  echo "no Core key-join helper at $CORE_BIN"
  echo "  build: cargo build --release -p tunlion-core --bin join-key"
  exit 2
}

start_backend
init_owner "$DA"
env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" setup --posture files --phrase-out "$WORK/phrase" --yes --json \
  >"$WORK/setup.log" 2>&1 || { echo "owner setup failed"; cat "$WORK/setup.log"; exit 2; }
start_acceptor "$DA"

# The key, written to a file only; never echoed by this script.
KEYJSON=$(timeout 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" \
  key create --group ci --phrase-file "$WORK/phrase" --json 2>"$WORK/keycreate.err" </dev/null)
if ! KEYJSON="$KEYJSON" "$PYV" -c 'import json,os,sys; t=json.loads(os.environ["KEYJSON"])["token"]; assert t.startswith("tlk_"); open(sys.argv[1],"w").write(t)' "$WORK/key"; then
  echo "## key create failed:"; cat "$WORK/keycreate.err"
  exit 2
fi
KEYTEXT=$(cat "$WORK/key")
echo "## made a join key (not printed)"

for d in "$DJ" "$DX"; do mkdir -p "$d"; printf 'server %s\n' "$SERVER" >"$d/config"; done

# ------------------------------------------------------------------ K0 refusals
printf 'not-a-key' >"$WORK/bad"
head -c 4096 /dev/zero | tr '\0' 'x' >"$WORK/huge"
OUT0=$( { timeout 20 "$CORE_BIN" --config-dir "$DX" --key-file "$WORK/bad" --timeout 5; \
          timeout 20 "$CORE_BIN" --config-dir "$DX" --key-file "$WORK/huge" --timeout 5; } 2>&1)
if [ "$(printf '%s\n' "$OUT0" | grep -c 'that is not a join key')" = 2 ] && [ ! -e "$DX/access" ]; then
  ok "K0: a malformed or oversized key is refused before anything is sent"
else
  echo "## $OUT0"
  bad "K0: a bad key was not refused cleanly"
fi

# ---------------------------------------------------------------------- K1 join
JOINED=$(timeout 90 "$CORE_BIN" --config-dir "$DJ" --key-file "$WORK/key" --name runner --timeout 60 2>"$WORK/join.err")
rcJ=$?
echo "## join rc=$rcJ $JOINED"
if [ "$rcJ" = 0 ] && JOINED="$JOINED" "$PYV" - <<'PY'
import json, os
doc = json.loads(os.environ["JOINED"])
assert doc["name"] == "runner", doc
assert doc["ceiling"] == ["ci"], doc
assert doc["owner_consent"] is None, doc
assert len(doc["device_pub"]) == 64, doc
PY
then
  ok "K1: Core joined with the key, into its group, with no owner question"
else
  cat "$WORK/join.err"
  bad "K1: Core key join did not complete"
fi

# ------------------------------------------------------- K2 the key never shows
if ! grep -qF -- "$KEYTEXT" <<<"$JOINED$(cat "$WORK/join.err")$OUT0"; then
  ok "K2: the key appears in none of the joiner's output"
else
  bad "K2: the joiner printed the key"
fi

# -------------------------------------------------------- K3 the joiner's state
if [ -d "$DJ/access" ] && [ ! -f "$DJ/identity.ed25519" ]; then
  ok "K3: the joiner holds the key's mesh and minted no owner key"
else
  find "$DJ" -maxdepth 2 -printf '%P\n' | sort
  bad "K3: the joiner's state is wrong"
fi

# ---------------------------------------------- K4 a second join is refused here
OUT4=$(timeout 30 "$CORE_BIN" --config-dir "$DJ" --key-file "$WORK/key" --timeout 5 2>&1)
if printf '%s' "$OUT4" | grep -q 'already belongs to a mesh'; then
  ok "K4: a device that holds a mesh is refused before anything is sent"
else
  echo "## $OUT4"
  bad "K4: a second join was not refused"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "FAILED:${FAILED}"
  exit 1
fi
exit 0
