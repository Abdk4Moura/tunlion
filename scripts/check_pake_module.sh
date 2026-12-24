#!/usr/bin/env bash
# check_pake_module.sh [rev]: the committed browser PAKE module
# (frontend/src/pake/) is the build of rev's source.
#
# The module embeds its build path, so a local build never equals the
# CI-built bytes that are committed. What a local check can decide: the commit
# that last rebuilt the module (module_source) and rev must build to the same
# bytes when built in one place. Any change since that commit in a crate the
# module compiles (pake, filament-pair, filament-proto, a lockfile) makes them
# differ, and then the module must be rebuilt from rev
# (.github/workflows/pake-wasm.yml uploads the bytes as the pake-wasm artifact).
#
# Comparing a base branch to rev instead misses a source change that lands
# after a rebuild in the same range: the module changed in the range, so the
# check passed while the committed bytes were already stale.
#
# Needs the pinned toolchain of pake-wasm.yml (Rust 1.88.0 with the wasm32
# target, wasm-bindgen-cli 0.2.122 on PATH).
set -euo pipefail
REV=${1:-HEAD}
ROOT=$(git rev-parse --show-toplevel)

# The commit whose source the committed module was built from: the last
# commit at or before $1 that changed frontend/src/pake/.
module_source() { git -C "$ROOT" log -1 --format=%H "$1" -- frontend/src/pake/; }

W=$(mktemp -d "${TMPDIR:-/tmp}/pake-module.XXXXXX")
trap 'rm -rf "$W"' EXIT
build() {  # <rev> -> sha256 of the four module files, built at $W/tree
  rm -rf "$W/tree"; mkdir "$W/tree"
  git -C "$ROOT" archive "$1" Cargo.toml Cargo.lock pake crates frontend/src/pake | tar -x -C "$W/tree"
  if ! (cd "$W/tree" && env -u CARGO_TARGET_DIR -u CARGO_BUILD_JOBS bash pake/build-wasm.sh) >"$W/build.log" 2>&1; then
    cat "$W/build.log" >&2; return 1
  fi
  (cd "$W/tree/frontend/src/pake" && sha256sum filament_pake.js filament_pake.d.ts filament_pake_bg.wasm filament_pake_bg.wasm.d.ts | sha256sum | cut -d' ' -f1)
}

src=$(module_source "$REV")
[ -n "$src" ] || { echo "FAIL: no commit at or before $REV has frontend/src/pake/"; exit 1; }
a=$(build "$src") || { echo "FAIL: the module did not build from $src"; exit 1; }
b=$(build "$REV") || { echo "FAIL: the module did not build from $REV"; exit 1; }
echo "module rebuilt at $src: $a"
echo "source at $REV: $b"
if [ "$a" != "$b" ]; then
  echo "FAIL: the module's source changed after $src rebuilt frontend/src/pake/; rebuild it (pake-wasm.yml artifact pake-wasm)"
  exit 1
fi
echo "ok: the browser PAKE module is the build of $REV"
