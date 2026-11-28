#!/usr/bin/env bash
# The runner side of the warm CI pool (docs/fast-test-loop.md, "Warm pool").
#
# Runs ON a leased worker (a ci-dogfood worker lease, joined to the owner's
# fleet), driven by scripts/warm-pool/pool.py over `tunlion exec`. The owner box
# never builds; this script does all of it here.
#
#   runner.sh setup                 install cargo-nextest, clone the repo
#   runner.sh job ID HEAD BASE [--all]
#                                   run the fast lane for commit HEAD; BASE is
#                                   the commit the change is measured from
#   runner.sh wait ID               reattach to a job after a dropped link
#   runner.sh state                 print this runner's warm state (JSON)
#
# Warmth is the whole design: ONE git checkout (`src`) moved commit to commit
# with `git checkout`, which rewrites only files whose content differs (so only
# their mtimes change), and ONE target dir. A one-line change then recompiles
# one crate and its dependents, not the workspace. Never extract an archive
# over `src` or reset mtimes: cargo would rebuild everything, or worse, keep a
# stale build when an old mtime looks older than the last compile.
#
# Every job prints one final line `FASTLANE_RESULT {json}`; the pool reads the
# verdict from it. The job itself runs detached (setsid) with its own log, so a
# dropped exec link loses nothing: `wait` follows it to the end.
set -uo pipefail

WORKER_ENV=/home/runner/work/_temp/tunlion-work/worker.env
# shellcheck disable=SC1090
[ -f "$WORKER_ENV" ] && . "$WORKER_ENV"
ROOT=${TUNLION_WORKER_ROOT:-/home/runner/work/_temp/tunlion-work}
POOL="$ROOT/warm-pool"
SRC="$POOL/src"
BIN="$POOL/bin"
JOBS="$POOL/jobs"
REPO_URL=${WARM_POOL_REPO_URL:-https://github.com/Abdk4Moura/tunlion.git}
NEXTEST_VERSION=${WARM_POOL_NEXTEST:-0.9}

export PATH="$HOME/.cargo/bin:$PATH"
# worker.env sets CARGO_BUILD_JOBS=2 for builds that share the box; the pool
# runs one job per runner, so use every core.
export CARGO_BUILD_JOBS="$(nproc)"
export CARGO_TARGET_DIR="$POOL/target"
export CARGO_INCREMENTAL=1
export CARGO_TERM_COLOR=never
unset CARGO_PROFILE_DEV_DEBUG CARGO_PROFILE_TEST_DEBUG
# nextest: stop after a minute on a hung test instead of the job timeout.
export NEXTEST_HIDE_PROGRESS_BAR=1

now() { date +%s.%N; }
since() { python3 -c "import sys; print(round(float(sys.argv[2]) - float(sys.argv[1]), 2))" "$1" "$(now)"; }

cmd_setup() {
  mkdir -p "$POOL" "$JOBS"
  local t0; t0=$(now)
  if ! command -v cargo-nextest >/dev/null 2>&1; then
    curl -LsSf "https://get.nexte.st/${NEXTEST_VERSION}/linux" | tar zxf - -C "$HOME/.cargo/bin" \
      || { echo "setup: could not install cargo-nextest" >&2; return 3; }
  fi
  local t_nextest; t_nextest=$(since "$t0")
  t0=$(now)
  if [ ! -d "$SRC/.git" ]; then
    rm -rf "$SRC"
    git clone -q --filter=blob:none --no-checkout "$REPO_URL" "$SRC" || { echo "setup: clone failed" >&2; return 3; }
  fi
  local t_clone; t_clone=$(since "$t0")
  printf 'SETUP_OK nextest=%s clone_s=%s nextest_s=%s\n' "$(cargo-nextest --version 2>/dev/null | head -1 | awk '{print $2}')" "$t_clone" "$t_nextest"
}

# Fetch a commit: by SHA (GitHub serves any reachable commit), retried, bounded.
fetch() {
  local i
  for i in 1 2 3; do
    timeout 60 git -C "$SRC" fetch -q --no-tags origin "$@" && return 0
    sleep "$i"
  done
  return 1
}

# The body of a job; runs detached, writes $dir/result.json last.
job_body() {
  local id=$1 head=$2 base=$3 all=$4 dir="$JOBS/$1"
  local t_start t0 rc=0 verdict=pass summary="" timings="{}"
  t_start=$(now)
  write_result() {
    python3 - "$dir/result.json" "$id" "$head" "$verdict" "$summary" "$timings" "$(since "$t_start")" "$(hostname)" <<'PY'
import json, sys
path, id_, head, verdict, summary, timings, total, host = sys.argv[1:9]
r = {"id": id_, "head": head, "verdict": verdict, "summary": summary[:300],
     "timings": json.loads(timings or "{}"), "total_s": float(total), "host": host}
try:
    r["plan"] = json.load(open(path.rsplit("/", 1)[0] + "/plan.json"))
except Exception:
    pass
tmp = path + ".tmp"
json.dump(r, open(tmp, "w"))
import os; os.replace(tmp, path)
PY
  }
  add_t() { timings=$(python3 -c "import json,sys; d=json.loads(sys.argv[1]); d[sys.argv[2]]=float(sys.argv[3]); print(json.dumps(d))" "$timings" "$1" "$2"); }

  t0=$(now)
  if ! git -C "$SRC" cat-file -e "$head^{commit}" 2>/dev/null || ! git -C "$SRC" cat-file -e "$base^{commit}" 2>/dev/null; then
    if ! fetch "$head" "$base"; then
      verdict=error; summary="could not fetch $head from origin"; write_result; return 0
    fi
  fi
  add_t fetch "$(since "$t0")"

  t0=$(now)
  # Moves only files whose content differs; everything else keeps its mtime.
  if ! git -C "$SRC" checkout -q -f --detach "$head"; then
    verdict=error; summary="checkout of $head failed"; write_result; return 0
  fi
  git -C "$SRC" clean -ffdxq
  add_t checkout "$(since "$t0")"

  t0=$(now)
  local mb
  # BASE == HEAD (a push to main): the change is what the commit itself did.
  if [ "$base" = "$head" ]; then base=$(git -C "$SRC" rev-parse -q --verify "$head^1" 2>/dev/null || echo "$head"); fi
  mb=$(git -C "$SRC" merge-base "$base" "$head" 2>/dev/null || true)
  if [ -n "$mb" ]; then
    git -C "$SRC" diff --name-only "$mb" "$head" > "$dir/paths.txt" 2>/dev/null || : > "$dir/paths.txt"
  else
    : > "$dir/paths.txt"   # empty list: the plan fails open to every crate
  fi
  ( cd "$SRC" && cargo metadata --no-deps --format-version 1 --locked > "$dir/metadata.json" 2>"$dir/metadata.err" ) || : > "$dir/metadata.json"
  local planflag=""; [ "$all" = 1 ] && planflag="--all"
  if ! python3 -I "$BIN/fast_lane_plan.py" --metadata "$dir/metadata.json" --paths "$dir/paths.txt" --src "$SRC" $planflag > "$dir/plan.json"; then
    verdict=error; summary="the fast-lane planner failed"; write_result; return 0
  fi
  add_t plan "$(since "$t0")"
  echo "== plan: $(python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(p["scope"], "-", p["why"])' "$dir/plan.json")"

  # Build and run the test sets (fast_lane_exec.py: pipelined builds, test
  # runs overlapping the next build, every set run to the end).
  t0=$(now)
  python3 -I "$BIN/fast_lane_exec.py" --plan "$dir/plan.json" --src "$SRC" --target-base "$CARGO_TARGET_DIR" \
    --out "$dir" > /dev/null 2> "$dir/exec.err"
  add_t exec "$(since "$t0")"
  local name
  for f in "$dir"/build-*.log; do
    [ -f "$f" ] || continue
    name=${f##*/build-}; name=${name%.log}
    # Errors only (warnings are noise here), plus cargo's closing line.
    if grep -q '^error' "$f"; then
      echo "== build $name"
      awk '/^error/{e=1} e{print} /^$/{e=0}' "$f" | tail -n 60
    fi
  done
  for f in "$dir"/test-*.log; do
    [ -f "$f" ] || continue
    name=${f##*/test-}; name=${name%.log}
    echo "== test $name"
    grep -E '^\s+(FAIL|SIGSEGV|SIGABRT|TIMEOUT|LEAK)|Summary|^error' "$f" | tail -n 40
  done
  if [ ! -f "$dir/exec.json" ]; then
    verdict=error; summary="the fast-lane executor failed: $(tail -c 200 "$dir/exec.err" 2>/dev/null)"
    write_result; return 0
  fi
  timings=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d.update(json.load(open(sys.argv[2]))["timings"]); print(json.dumps(d))' "$timings" "$dir/exec.json")
  verdict=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["verdict"])' "$dir/exec.json")
  if [ "$verdict" = fail ]; then
    local first failed
    failed=$(python3 -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1]))["failed"]))' "$dir/exec.json")
    first=$(grep -hoE '^\s+FAIL \[[^]]*\] [^ ]+ [^ ]+' "$dir"/test-*.log 2>/dev/null | head -1 | awk '{print $NF}')
    summary="failed: ${failed}${first:+; first: $first}"
  else
    summary=$(python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); e=json.load(open(sys.argv[2])); print(p["scope"] + ": " + p["why"] + ("; " + ", ".join(k + " " + v.split(":")[0] for k, v in e["counts"].items()) if e["counts"] else ""))' "$dir/plan.json" "$dir/exec.json")
  fi
  write_result
}

print_result() {
  local dir="$JOBS/$1"
  [ -f "$dir/result.json" ] || return 1
  printf 'FASTLANE_RESULT %s\n' "$(tr -d '\n' < "$dir/result.json")"
}

follow() {
  local dir="$JOBS/$1" pid
  pid=$(cat "$dir/pid" 2>/dev/null || true)
  if [ -n "$pid" ]; then
    tail -n +1 -F "$dir/log" --pid="$pid" 2>/dev/null
  fi
  print_result "$1" || { echo "FASTLANE_RESULT {\"id\":\"$1\",\"verdict\":\"error\",\"summary\":\"job ended without a result\"}"; }
}

cmd_job() {
  local id=${1:?id} head=${2:?head sha} base=${3:?base sha} all=0
  [ "${4:-}" = "--all" ] && all=1
  case "$id$head$base" in *[!A-Za-z0-9._-]*) echo "bad job arguments" >&2; return 2;; esac
  [ -d "$SRC/.git" ] || { echo "FASTLANE_RESULT {\"id\":\"$id\",\"verdict\":\"error\",\"summary\":\"runner not set up\"}"; return 0; }
  local dir="$JOBS/$id"
  if [ -d "$dir" ]; then follow "$id"; return 0; fi   # already started: reattach
  mkdir -p "$dir"
  # One job at a time on this runner. The pool already guarantees it; the lock
  # makes a second caller wait instead of sharing the target dir.
  setsid nohup bash -c 'exec 9>"$1/job.lock"; flock 9; shift; "$@"' _ "$POOL" bash "$0" __body "$id" "$head" "$base" "$all" \
    > "$dir/log" 2>&1 < /dev/null &
  echo $! > "$dir/pid"
  follow "$id"
}

cmd_state() {
  local head=""
  [ -d "$SRC/.git" ] && head=$(git -C "$SRC" rev-parse HEAD 2>/dev/null || true)
  printf '{"head":"%s","target_bytes":%s,"free_bytes":%s}\n' "$head" \
    "$(du -sb "$CARGO_TARGET_DIR" 2>/dev/null | cut -f1 || echo 0)" \
    "$(df -B1 --output=avail "$POOL" 2>/dev/null | tail -1 | tr -d ' ' || echo 0)"
}

case "${1:-}" in
  setup) shift; cmd_setup "$@" ;;
  job) shift; cmd_job "$@" ;;
  wait) shift; follow "${1:?id}" ;;
  state) shift; cmd_state ;;
  __body) shift; job_body "$@" ;;
  *) echo "usage: runner.sh setup | job ID HEAD BASE [--all] | wait ID | state" >&2; exit 2 ;;
esac
