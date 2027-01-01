#!/usr/bin/env bash
# Edit-to-run times for the dev loop, as recorded in docs/contributing/dev-loop.md.
#
#   scripts/dev_bench.sh [reps]            dev.sh (fast-dev + fast linker)
#   scripts/dev_bench.sh --cranelift [reps]
#   DEV_BENCH_PLAIN=1 scripts/dev_bench.sh  plain `cargo` on the dev profile
#
# For each target it appends a private function with a fresh constant to one
# source file (a one-line change that must be compiled), times the command
# that runs the result, restores the file and rebuilds all targets untimed, so
# each timed run pays only for its own edit. It prints CSV:
# target,rep,seconds,compile seconds (cargo's Finished line),exit status,
# 1-minute load. The first pass warms the
# target dir and is reported as rep 0.
#
# Targets: tunlion-access unit tests (filter::), tunlion-peerloop unit tests
# (refusal::), and `tunlion --version` through cargo run.

set -eo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
FLAGS=()
[ "${1:-}" = "--cranelift" ] && { FLAGS=(--cranelift); shift; }
REPS=${1:-3}

now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
load() {
  if [ -r /proc/loadavg ]; then cut -d' ' -f1 /proc/loadavg
  else sysctl -n vm.loadavg | awk '{print $2}'; fi
}
cmd_for() {
  if [ -n "${DEV_BENCH_PLAIN:-}" ]; then
    case $1 in
      access) echo "cargo test -p tunlion-access --lib -- filter::" ;;
      peerloop) echo "cargo test -p tunlion-peerloop --lib -- refusal::" ;;
      cli) echo "cargo run -p tunlion --bin tunlion -- --version" ;;
    esac
  else
    case $1 in
      access) echo "scripts/dev.sh ${FLAGS[*]} test access filter::" ;;
      peerloop) echo "scripts/dev.sh ${FLAGS[*]} test peerloop refusal::" ;;
      cli) echo "scripts/dev.sh ${FLAGS[*]} run -- --version" ;;
    esac
  fi
}
file_for() {
  case $1 in
    access) echo crates/tunlion-access/src/filter.rs ;;
    peerloop) echo crates/filament-peerloop/src/refusal.rs ;;
    cli) echo cli/src/main.rs ;;
  esac
}
LOG=$(mktemp)
# cargo's own "Finished ... in Ns" for the last command: the compile part.
compiled() { grep -o 'Finished .* in [0-9.]*s' "$LOG" | tail -1 | grep -o '[0-9.]*s$' || true; }
trap 'for t in access peerloop cli; do f=$(file_for $t); [ -f "$f.devbench" ] && mv "$f.devbench" "$f"; done; rm -f "$LOG"' EXIT

echo "target,rep,seconds,compile,status,load"
for t in access peerloop cli; do
  c=$(cmd_for $t)
  s=$(now); rc=0; $c > "$LOG" 2>&1 || rc=$?
  echo "$t,0,$(echo "$(now) - $s" | bc),$(compiled),$rc,$(load)"
done
for rep in $(seq 1 "$REPS"); do
  for t in access peerloop cli; do
    c=$(cmd_for $t); f=$(file_for $t)
    cp "$f" "$f.devbench"
    printf '\n#[allow(dead_code)] fn dev_bench_probe() -> u64 { %s }\n' "$RANDOM$RANDOM" >> "$f"
    s=$(now); rc=0; $c > "$LOG" 2>&1 || rc=$?
    echo "$t,$rep,$(echo "$(now) - $s" | bc),$(compiled),$rc,$(load)"
    cp "$f.devbench" "$f"; rm "$f.devbench"
    # Rebuild every target, untimed: `cargo test --lib` does not rebuild the
    # crate's plain rlib, so without this the next target would also pay for
    # recompiling the crate this edit touched.
    for u in access peerloop cli; do $(cmd_for $u) > "$LOG" 2>&1 || true; done
  done
done
