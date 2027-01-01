#!/usr/bin/env bash
# The installed Windows desktop app has wintun.dll beside tunlion.exe, the
# same bytes stage.sh fetched (scripts/fetch-wintun.ps1: pinned, hash- and
# signature-checked). Without it the kernel overlay is refused.
#
#   check-wintun.sh INSTALL_DIR
set -euo pipefail
inst=${1:?usage: check-wintun.sh INSTALL_DIR}
staged="$(cd "$(dirname "$0")/.." && pwd)/src-tauri/binaries/wintun.dll"
fail() { echo "check-wintun: FAIL: $*" >&2; exit 1; }
[ -f "$inst/tunlion.exe" ] || fail "no tunlion.exe in $inst"
[ -f "$inst/wintun.dll" ] || fail "no wintun.dll beside tunlion.exe in $inst"
[ -f "$staged" ] || fail "no staged wintun.dll at $staged (run stage.sh)"
cmp -s "$inst/wintun.dll" "$staged" || fail "$inst/wintun.dll is not the staged, verified wintun.dll"
echo "wintun ok: $inst/wintun.dll"
