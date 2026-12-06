#!/usr/bin/env bash
# Every commit of the pinned webrtc-rs fork must keep the upstream test suites
# of the crates it touches green: each test, run alone with a time bound, must
# pass at the pinned rev if it passes at stock v0.17.1. No new failures.
# (Each test runs alone because some upstream tests hang under a parallel run.)
#
#   scripts/fork-suite-check.sh [REV]
#
# REV defaults to the webrtc-ice rev pinned in the workspace Cargo.toml.
# Honors FORK_SUITE_TEST_SECS (default 60) and FORK_SUITE_WORK (scratch dir).
# Prints one line per crate (tests run and passed at stock and at the pin) and
# the tests that pass at stock but fail or are missing at the pin; exits 1 if
# there are any. Every test target of the crate runs (--tests: the lib and any
# integration tests), each test named by its target.
# Fails closed: a pinned fork that changes files but no crate this finds, or a
# changed crate whose suite ran no test, exits 2 "NOT EXERCISED".
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FORK=https://github.com/Abdk4Moura/webrtc
STOCK=v0.17.1
BOUND="${FORK_SUITE_TEST_SECS:-60}"
REV="${1:-$(grep -oE 'Abdk4Moura/webrtc", rev = "[0-9a-f]{40}"' "$ROOT/Cargo.toml" | head -1 | grep -oE '[0-9a-f]{40}' || true)}"
[ -n "$REV" ] || { echo "no fork rev pinned in $ROOT/Cargo.toml"; exit 2; }
WORK="${FORK_SUITE_WORK:-$(mktemp -d)}"
mkdir -p "$WORK"
SRC="$WORK/webrtc"
[ -d "$SRC/.git" ] || git clone -q "$FORK" "$SRC"
git -C "$SRC" fetch -q origin "$REV" "refs/tags/$STOCK:refs/tags/$STOCK"
export CARGO_TARGET_DIR="$WORK/target"

# The crates the fork changes: top-level directories with a Cargo.toml, read
# at the pinned rev (the clone's own checkout may have another layout).
changed=$(git -C "$SRC" diff --name-only "$STOCK" "$REV")
[ -n "$changed" ] || { echo "the fork at $REV is stock $STOCK"; exit 0; }
crates=()
for d in $(printf '%s\n' "$changed" | cut -d/ -f1 | sort -u); do
  git -C "$SRC" cat-file -e "$REV:$d/Cargo.toml" 2>/dev/null || continue
  crates+=("$d:$(git -C "$SRC" show "$REV:$d/Cargo.toml" | sed -n 's/^name = "\(.*\)"/\1/p' | head -1)")
done
[ "${#crates[@]}" -gt 0 ] || { echo "RESULT fork-suite NOT EXERCISED: the fork at $REV changes files but no crate was found: $changed"; exit 2; }

# run_suite DIR CRATE LABEL: one result line per test, "ok TARGET::NAME" or
# "FAIL(rc) TARGET::NAME", for every test target of the crate.
run_suite() {
  local dir=$1 crate=$2 label=$3 bins bin target
  bins=$(cd "$SRC" && cargo test -q -p "$crate" --tests --no-run --message-format=json 2>/dev/null \
    | python3 -c 'import sys, json
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("profile", {}).get("test") and m.get("executable"):
        print(m["target"]["name"], m["executable"])')
  [ -n "$bins" ] || { echo "could not build the $crate tests at $label"; exit 2; }
  : >"$WORK/$crate-$label.txt"
  while read -r target bin; do
    "$bin" --list 2>/dev/null | sed -n 's/: test$//p' | while read -r t; do
      if (cd "$SRC/$dir" && timeout "$BOUND" "$bin" --exact "$t" -q </dev/null >/dev/null 2>&1); then
        echo "ok $target::$t"
      else
        echo "FAIL($?) $target::$t"
      fi
    done
  done <<<"$bins" >"$WORK/$crate-$label.txt"
}

new=0
for entry in "${crates[@]}"; do
  dir=${entry%%:*}; crate=${entry#*:}
  git -C "$SRC" checkout -q "$STOCK"
  run_suite "$dir" "$crate" stock
  git -C "$SRC" checkout -q "$REV"
  run_suite "$dir" "$crate" pinned
  s_ok=$(grep -c '^ok ' "$WORK/$crate-stock.txt" || true); s_all=$(wc -l <"$WORK/$crate-stock.txt")
  p_ok=$(grep -c '^ok ' "$WORK/$crate-pinned.txt" || true); p_all=$(wc -l <"$WORK/$crate-pinned.txt")
  echo "$crate: stock $STOCK $s_ok/$s_all passed, pinned ${REV:0:10} $p_ok/$p_all passed"
  if [ "$s_all" -eq 0 ] || [ "$p_all" -eq 0 ]; then
    echo "RESULT fork-suite NOT EXERCISED: $crate ran no test (stock $s_all, pinned $p_all)"; exit 2
  fi
  # Passed at stock and not passed at the pin: failed there, or gone.
  regressions=$(comm -23 <(sed -n 's/^ok //p' "$WORK/$crate-stock.txt" | sort) \
    <(sed -n 's/^ok //p' "$WORK/$crate-pinned.txt" | sort))
  if [ -n "$regressions" ]; then
    echo "$crate: passes at stock, fails or is missing at ${REV:0:10}:"
    for t in $regressions; do
      grep -q "^FAIL([0-9]*) $t\$" "$WORK/$crate-pinned.txt" && echo "  $t (fails)" || echo "  $t (missing)"
    done
    new=$((new + $(printf '%s\n' "$regressions" | wc -l)))
  fi
done
[ "$new" -eq 0 ] && echo "RESULT fork-suite PASS: no new failures" && exit 0
echo "RESULT fork-suite FAIL: $new test(s) pass at stock and fail or are missing at the pinned rev"; exit 1
