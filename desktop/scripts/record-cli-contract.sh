#!/usr/bin/env bash
# Record the real CLI's --json output for the desktop's contract tests.
# An owner daemon, a key-joined device that stays Temporary (runner), and a
# key-joined device asking to be "one of my devices" (lab, a pending join ask),
# all real daemons on a local backend. Writes the raw outputs to $OUT, one file
# each. The key and phrase are never printed. Hermetic: fixture port 8311 only.
#
#   TUNLION_BIN=... TUNLION_CORE_KEY_BIN=... OUT=desktop/popover/fixtures/real ./record-cli-contract.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CLI_DIR="$ROOT/cli"
BIN="${TUNLION_BIN:-$ROOT/target/debug/tunlion}"
CORE_BIN="${TUNLION_CORE_KEY_BIN:-$(dirname "$BIN")/join-key}"
PORT=8311
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
OUT="${OUT:?set OUT to the directory for the recordings}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-record.XXXXXX")"
DA="$WORK/owner"; DJ="$WORK/runner"; DM="$WORK/lab"
export TUNLION_NONINTERACTIVE=1 TUNLION_SHUTDOWN_GRACE_MS=1500
source "$CLI_DIR/tests/lib/fixture.sh"
trap fixture_cleanup EXIT
mkdir -p "$OUT" "$DJ" "$DM"
start_backend
init_owner "$DA"
env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" setup --posture files --phrase-out "$WORK/phrase" --yes --json >"$WORK/setup.log" 2>&1 || { echo "owner setup failed"; exit 2; }
start_acceptor "$DA"
mkkey() { # mkkey FILE
  timeout 45 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" join-key create --group ci --phrase-file - --json 2>"$WORK/key.err" <"$WORK/phrase" \
    | "$PYV" -c 'import json,sys; open(sys.argv[1],"w").write(json.load(sys.stdin)["token"])' "$1" || { echo "key failed"; exit 2; }
}
for d in "$DJ" "$DM"; do printf 'server %s\n' "$SERVER" >"$d/config"; done
mkkey "$WORK/k1"; mkkey "$WORK/k2"
timeout 90 "$CORE_BIN" --config-dir "$DJ" --key-file "$WORK/k1" --name runner --timeout 60 >"$WORK/j1.json" 2>"$WORK/j1.err" || { echo "runner join failed"; exit 2; }
timeout 90 "$CORE_BIN" --config-dir "$DM" --key-file "$WORK/k2" --name lab --timeout 60 --mine >"$WORK/j2.json" 2>"$WORK/j2.err" || { echo "lab join failed"; exit 2; }
ASK=$("$PYV" -c 'import json,sys; print(json.load(open(sys.argv[1]))["approval"]["ask_id"][:12])' "$WORK/j2.json")
for n in "$DJ:runner" "$DM:lab"; do
  env TUNLION_CONFIG_DIR="${n%%:*}" "$BIN" --server "$SERVER" up --dir "$WORK/${n##*:}-drop" >"$WORK/up-${n##*:}.log" 2>&1 &
  FIX_PIDS+=($!)
done
for _ in $(seq 1 60); do
  grep -qF -- "$ASK" <<<"$(timeout 20 env TUNLION_CONFIG_DIR="$DA" "$BIN" requests --json 2>/dev/null)" && break
  sleep 1
done
sleep 3
rec() { # rec NAME args...
  local n="$1"; shift
  timeout 30 env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" "$@" >"$OUT/$n.json" 2>/dev/null
}
rec devices devices --json
rec requests requests --json
rec pending pending --json
rec grants grants --json
rec join-keys join-keys --json
rec set set --json
echo "recorded to $OUT"
