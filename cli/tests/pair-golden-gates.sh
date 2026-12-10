#!/usr/bin/env bash
# Pairing output, byte for byte: the guard for moving the pairing driver out
# of the CLI. Each scenario pairs two real CLI devices against the local
# backend without a terminal and compares both sides' output and exit codes,
# normalized (codes, times, keys, paths), with cli/tests/golden/pair/<name>.txt.
#
#   TUNLION_BIN=... bash cli/tests/pair-golden-gates.sh            # compare
#   PAIR_GOLDEN_RECORD=1 TUNLION_BIN=... bash cli/tests/pair-golden-gates.sh  # record
#
# Honors: TUNLION_BIN, TUNLION_TEST_VENV, PAIR_GOLDEN_ONLY (one scenario).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
PORT="${PAIR_GOLDEN_PORT:-8197}"
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
GOLD="$HERE/golden/pair"
mkdir -p "$GOLD"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/pair-golden.XXXXXX")"
export TUNLION_NONINTERACTIVE=1
export TUNLION_SHUTDOWN_GRACE_MS=1500

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT
[ -x "$BIN" ] || { echo "no tunlion binary at $BIN"; exit 2; }
start_backend

# Variable parts out: codes, times, nearby numbers, hex, paths, durations.
normalize() {
  "$PYV" -c '
import re, sys
t = sys.stdin.read()
t = t.replace(sys.argv[1], "<WORK>")
t = re.sub(r"\b[a-z]+(-[a-z]+)+-\d{3,5}\b", "<code>", t)
t = re.sub(r"\b[A-Z]+(-[A-Z]+)+-\d{3,5}\b", "<CODE>", t)
t = re.sub(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2})?( UTC|Z)?", "<time>", t)
t = re.sub(r"(nearby: )\d+", r"\1<n>", t)
t = re.sub(r"\b\d{1,2}:\d{2}( UTC)?\b", "<time>", t)
t = re.sub(r"\b[0-9a-f]{8,}\b", "<hex>", t)
t = re.sub(r"\b\d+(\.\d+)?\s?(ms|s)\b", "<dur>", t)
t = re.sub(r"\"(expires|created|at|until|ts|time)\":\s*\d+", r"\"\1\":<n>", t)
# A race in the main CLI, kept as it is: on an own-device code, the creator may
# print "Certified" before "Verified end to end". Fixed order here, so the
# golden pins every line and the order of all the others.
t = t.replace("  \u2713 Certified with your owner key \u00b7 it may send you files\n  \u2713 Verified end to end\n",
              "  \u2713 Verified end to end\n  \u2713 Certified with your owner key \u00b7 it may send you files\n")
sys.stdout.write(t)
' "$WORK"
}

fresh() { # fresh NAME -> a new device dir with that name
  local d="$WORK/$1-$RANDOM"
  mkdir -p "$d"
  env TUNLION_CONFIG_DIR="$d" "$BIN" init --name "$1" --recovery-file "$d/rec" --yes >/dev/null 2>&1 || { echo "init $1 failed"; exit 2; }
  echo "$d"
}

# pair SCENARIO "ADD ARGS" "JOIN ARGS" [owner]
# The creator runs `add ARGS`; once its code is out, the joiner runs `join CODE JOIN-ARGS`.
pair() {
  local name="$1" add_args="$2" join_args="$3" owner="${4:-}" joiner="${5:-}"
  [ -n "${PAIR_GOLDEN_ONLY:-}" ] && [ "$PAIR_GOLDEN_ONLY" != "$name" ] && return 0
  local A B out
  A=$(fresh boxa)
  if [ "$joiner" = blank ]; then B="$WORK/blank-$RANDOM"; mkdir -p "$B"; else B=$(fresh boxb); fi
  if [ "$owner" = owner ]; then
    env TUNLION_CONFIG_DIR="$A" "$BIN" --server "$SERVER" setup --posture files --phrase-out "$A.phrase" --yes --json >/dev/null 2>&1 \
      || { echo "setup failed"; exit 2; }
  fi
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$A" TUNLION_NAME=boxa "$BIN" --server "$SERVER" add $add_args >"$WORK/$name.a.out" 2>"$WORK/$name.a.err" &
  local apid=$! code=""
  for _ in $(seq 1 60); do
    code=$(cat "$WORK/$name.a.out" "$WORK/$name.a.err" | grep -aoE '\b[a-z]+(-[a-z]+)+-[0-9]{3,5}\b' | head -1)
    [ -n "$code" ] && break
    sleep 0.5
  done
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$B" TUNLION_NAME=boxb timeout 60 "$BIN" --server "$SERVER" join "${code:-no-code-0000}" $join_args \
    >"$WORK/$name.b.out" 2>"$WORK/$name.b.err" </dev/null
  local brc=$?
  wait "$apid"; local arc=$?
  out="$WORK/$name.txt"
  {
    echo "# add $add_args  (rc=$arc)"
    echo "## stdout"; cat "$WORK/$name.a.out"
    echo "## stderr"; cat "$WORK/$name.a.err"
    echo "# join <code> $join_args  (rc=$brc)"
    echo "## stdout"; cat "$WORK/$name.b.out"
    echo "## stderr"; cat "$WORK/$name.b.err"
  } | normalize >"$out"
  compare "$name" "$out"
}

# join_only SCENARIO "JOIN ARGS": a join with no creator.
join_only() {
  local name="$1" join_args="$2"
  [ -n "${PAIR_GOLDEN_ONLY:-}" ] && [ "$PAIR_GOLDEN_ONLY" != "$name" ] && return 0
  local B; B=$(fresh boxb)
  # shellcheck disable=SC2086
  env TUNLION_CONFIG_DIR="$B" timeout 60 "$BIN" --server "$SERVER" join $join_args >"$WORK/$name.b.out" 2>"$WORK/$name.b.err" </dev/null
  local brc=$?
  { echo "# join $join_args  (rc=$brc)"; echo "## stdout"; cat "$WORK/$name.b.out"; echo "## stderr"; cat "$WORK/$name.b.err"; } \
    | normalize >"$WORK/$name.txt"
  compare "$name" "$WORK/$name.txt"
}

compare() {
  if [ "${PAIR_GOLDEN_RECORD:-0}" = 1 ]; then
    cp "$2" "$GOLD/$1.txt"; ok "recorded $1"
  elif diff -u "$GOLD/$1.txt" "$2" >"$WORK/$1.diff"; then
    ok "$1: both sides print exactly the golden output"
  else
    cat "$WORK/$1.diff"; bad "$1: output differs from the golden"
  fi
}

pair plain           '--word brave-otter'                  ''
pair plain-json      '--word brave-otter --json'           '--json'
pair allow-shell     '--word brave-otter --allow shell'    ''
pair expires         '--word brave-otter --expires 2h'     ''
pair person-code     '--for person --via code --word brave-otter --json' '--json'
pair device-code     '--for device --via code --word brave-otter --json' '--json' owner
pair device-blank    '--for device --via code --word brave-otter --json' '--json' owner blank
join_only wrong-code   'quiet-lamp-1234 --timeout-secs 8'
join_only malformed    'not-a-code'

if [ "$FAIL" -ne 0 ]; then echo "FAILED:${FAILED}"; exit 1; fi
exit 0
