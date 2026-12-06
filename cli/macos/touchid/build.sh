#!/usr/bin/env bash
# Build tunlion-touchid, the Mac's Touch ID owner-key helper (cli/src/touchid.rs).
#
#   cli/macos/touchid/build.sh helper TRIPLE OUT   the helper for TRIPLE
#                                                  (aarch64-apple-darwin or
#                                                  x86_64-apple-darwin) at OUT
#   cli/macos/touchid/build.sh selftest OUT        the protocol self-test
#
# The helper is a thin Mach-O, signed ad hoc with the hardened runtime. Build
# the CLI with TUNLION_TOUCHID_HELPER=OUT so it pins this helper's digest.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mode=${1:?usage: build.sh helper TRIPLE OUT | selftest OUT}
case "$mode" in
  helper)
    triple=${2:?triple}
    out=${3:?output path}
    case "$triple" in
      aarch64-apple-darwin) target=arm64-apple-macos11 ;;
      x86_64-apple-darwin) target=x86_64-apple-macos11 ;;
      *) echo "build.sh: no Touch ID helper for $triple" >&2; exit 2 ;;
    esac
    mkdir -p "$(dirname "$out")"
    swiftc -O -target "$target" -o "$out" "$here/core.swift" "$here/main.swift"
    codesign --force --sign - --options runtime --identifier com.autumated.tunlion.touchid "$out"
    codesign --verify --strict "$out"
    lipo -info "$out"
    ;;
  selftest)
    out=${2:?output path}
    mkdir -p "$(dirname "$out")"
    swiftc -o "$out" "$here/core.swift" "$here/selftest/main.swift"
    ;;
  *)
    echo "usage: build.sh helper TRIPLE OUT | selftest OUT" >&2
    exit 2
    ;;
esac
