#!/usr/bin/env bash
# Fast local edit-to-run loop. See docs/dev-fast-loop.md.
#
# Everything here is opt-in and local: it builds with `--profile fast-dev`
# into the usual target dir (or target/cranelift with --cranelift), and it
# never touches the release profile, CI or a global cargo config. The fast
# linker and the Cranelift backend are passed on the command line, so a plain
# `cargo build --release` in the same checkout is unaffected.
#
# Works with the bash 3.2 that macOS ships (no associative arrays, no mapfile).

set -eo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

# The nightly used only for --cranelift and miri. Pinned so a nightly
# regression cannot break the loop overnight; bump it deliberately.
FASTDEV_NIGHTLY=${FASTDEV_NIGHTLY:-nightly-2026-12-05}

usage() {
  cat <<'EOF'
Usage: scripts/dev.sh <command> [args]

Build and run (profile fast-dev, fast linker):
  test <target> [filter] [-- args]  run the unit tests of a target
  run [-- args]                     build and run the tunlion CLI
  build <target>...                 build the targets' libs and tests, no run
  check [target]                    cargo check, short messages (dev profile)

Targets: access (tunlion-access), peerloop (tunlion-peerloop), cli (tunlion),
owner-proof (tunlion-owner-proof), or any workspace package name.

Options before the command:
  --cranelift   workspace crates on Cranelift (nightly), deps and the CLI on LLVM
  --no-linker   keep the platform default linker (Linux: skip mold)

Prototype:
  repl [target...]                  evcxr REPL with the targets as dependencies
  miri <target> [args]              run a pure crate's tests under Miri (nightly)

Other:
  setup [--nightly]                 install the pinned nightly (Cranelift, miri)
  env                               print the flags the loop would use
EOF
}

USE_CRANELIFT=0
USE_LINKER=1
while [ $# -gt 0 ]; do
  case "$1" in
    --cranelift) USE_CRANELIFT=1; shift ;;
    --no-linker) USE_LINKER=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) break ;;
  esac
done
CMD=${1:-}
[ -n "$CMD" ] || { usage; exit 2; }
shift

pkg_of() {
  case "$1" in
    access) echo tunlion-access ;;
    peerloop) echo tunlion-peerloop ;;
    cli|tunlion) echo tunlion ;;
    owner-proof) echo tunlion-owner-proof ;;
    objects) echo tunlion-objects ;;
    *) echo "$1" ;;
  esac
}

host_os=$(uname -s)

# The toolchain's own lld. Every rustup toolchain ships it under
# lib/rustlib/<host>/bin/gcc-ld, so nothing has to be installed.
toolchain_lld() {
  local sysroot host
  sysroot=$(rustc ${RUSTUP_TOOLCHAIN:++$RUSTUP_TOOLCHAIN} --print sysroot)
  host=$(rustc ${RUSTUP_TOOLCHAIN:++$RUSTUP_TOOLCHAIN} -vV | sed -n 's/^host: //p')
  echo "$sysroot/lib/rustlib/$host/bin/gcc-ld/ld64.lld"
}

# Flags for the fast linker. Linux: mold through clang when both exist.
# macOS: Apple's ld, which measured as fast as or faster than the toolchain's
# ld64.lld on an M1 Pro (docs/dev-fast-loop.md); DEV_LINKER=lld selects lld.
linker_flags() {
  [ "$USE_LINKER" -eq 1 ] || return 0
  case "$host_os" in
    Linux)
      if command -v mold >/dev/null 2>&1 && command -v clang >/dev/null 2>&1; then
        echo "-Clinker=clang -Clink-arg=-fuse-ld=mold"
      fi
      ;;
    Darwin)
      if [ "${DEV_LINKER:-}" = lld ]; then
        local lld
        lld=$(toolchain_lld)
        [ -x "$lld" ] && echo "-Clink-arg=--ld-path=$lld"
      fi
      ;;
  esac
}

CARGO=(cargo)
if [ "$USE_CRANELIFT" -eq 1 ]; then
  export RUSTUP_TOOLCHAIN=$FASTDEV_NIGHTLY
  export CARGO_UNSTABLE_CODEGEN_BACKEND=true
  # A separate target dir: switching backends in one dir rebuilds everything.
  export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target}/cranelift
  # Third-party crates stay on LLVM: ring and curve25519-dalek abort under
  # Cranelift on x86_64 (AVX-512 intrinsics), and they are built once anyway.
  CARGO+=(--config 'profile.fast-dev.codegen-backend="cranelift"'
          --config 'profile.fast-dev.package."*".codegen-backend="llvm"')
  # The CLI crate stays on LLVM: on x86_64 Linux Clap's deep command tree once
  # overflowed the stack under Cranelift (docs/fast-test-loop.md), and on both
  # Linux and macOS putting it on Cranelift measured no faster than LLVM
  # (docs/dev-fast-loop.md). DEV_CLI_BACKEND=cranelift overrides.
  cli_backend=${DEV_CLI_BACKEND:-llvm}
  CARGO+=(--config "profile.fast-dev.package.tunlion.codegen-backend=\"$cli_backend\"")
  ncpu=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)
  extra="-Zthreads=$ncpu"
else
  extra=""
fi
if [ "$CMD" = test ] || [ "$CMD" = run ] || [ "$CMD" = build ]; then
  lf=$(linker_flags || true)
  RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }${lf}${extra:+ $extra}"
  export RUSTFLAGS
fi
# fast-dev is incremental for workspace crates; dependencies are built once.
# With sccache as RUSTC_WRAPPER, SCCACHE_ALLOW_INCREMENTAL=1 lets it cache the
# dependencies and pass the incremental workspace crates through.
if [ "${RUSTC_WRAPPER##*/}" = sccache ]; then
  export SCCACHE_ALLOW_INCREMENTAL=${SCCACHE_ALLOW_INCREMENTAL:-1}
fi
PROFILE=(--profile fast-dev)

case "$CMD" in
  test)
    target=${1:?test needs a target}; shift
    pkg=$(pkg_of "$target")
    if [ "$pkg" = tunlion ]; then kind=(--bin tunlion); else kind=(--lib); fi
    exec "${CARGO[@]}" test -p "$pkg" "${kind[@]}" "${PROFILE[@]}" -- "$@"
    ;;
  run)
    [ "${1:-}" = "--" ] && shift
    exec "${CARGO[@]}" run -p tunlion --bin tunlion "${PROFILE[@]}" -- "$@"
    ;;
  build)
    [ $# -gt 0 ] || { echo "dev.sh: build needs a target" >&2; exit 2; }
    sel=(); rest=()
    for a in "$@"; do
      case "$a" in -*) rest+=("$a") ;; *) sel+=(-p "$(pkg_of "$a")") ;; esac
    done
    exec "${CARGO[@]}" test "${sel[@]}" "${PROFILE[@]}" --no-run ${rest[@]+"${rest[@]}"}
    ;;
  check)
    if [ -n "${1:-}" ]; then
      pkg=$(pkg_of "$1"); shift
      exec cargo check -p "$pkg" --tests --message-format short "$@"
    fi
    exec cargo check --workspace --tests --message-format short
    ;;
  repl)
    # evcxr with the named crates (default tunlion-access) already declared.
    # Its own config dir, so a personal ~/.config/evcxr is left alone.
    [ $# -gt 0 ] || set -- access
    export EVCXR_CONFIG_DIR=${CARGO_TARGET_DIR:-$ROOT/target}/evcxr
    mkdir -p "$EVCXR_CONFIG_DIR"
    {
      echo ":cache 2000"
      for t in "$@"; do
        pkg=$(pkg_of "$t")
        dir=$(cargo metadata --format-version 1 --no-deps --locked | python3 -c '
import json, sys, os
m = json.load(sys.stdin)
for p in m["packages"]:
    if p["name"] == sys.argv[1]:
        print(os.path.dirname(p["manifest_path"]))' "$pkg")
        [ -n "$dir" ] || { echo "dev.sh: no workspace package $pkg" >&2; exit 2; }
        echo ":dep $pkg = { path = \"$dir\" }"
      done
    } > "$EVCXR_CONFIG_DIR/init.evcxr"
    echo "dev.sh: evcxr with $* (init: $EVCXR_CONFIG_DIR/init.evcxr)" >&2
    exec evcxr
    ;;
  miri)
    # Interpret a pure crate's tests under Miri (pinned nightly). Crates that
    # call C or assembly (ring, and so tunlion-objects and the owner-proof
    # crate) cannot run under Miri; see docs/dev-fast-loop.md.
    pkg=$(pkg_of "${1:?miri needs a target}"); shift
    export RUSTUP_TOOLCHAIN=$FASTDEV_NIGHTLY
    export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target}/miri
    exec cargo miri test -p "$pkg" "$@"
    ;;
  setup)
    if [ "${1:-}" = "--nightly" ]; then
      rustup toolchain install "$FASTDEV_NIGHTLY" --profile minimal \
        --component rustc-codegen-cranelift-preview,miri,rust-src
    fi
    if [ "$host_os" = Linux ] && ! command -v mold >/dev/null 2>&1; then
      echo "dev.sh: install mold and clang for the fast linker (apt-get install mold clang)" >&2
    fi
    echo "dev.sh: optional tools: cargo install --locked bacon cargo-nextest just evcxr_repl sccache"
    ;;
  env)
    echo "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-<default>}"
    echo "RUSTFLAGS=$RUSTFLAGS"
    echo "CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-<default>}"
    echo "cargo args: ${CARGO[*]:1} ${PROFILE[*]}"
    ;;
  *)
    echo "dev.sh: unknown command '$CMD'" >&2
    usage >&2
    exit 2
    ;;
esac
