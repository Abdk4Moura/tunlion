#!/usr/bin/env bash
# The installed Windows desktop app holds every file packaging/windows-payload.txt
# ships, its wintun.dll is the pinned one, and it is the
# same bytes stage.sh fetched (scripts/fetch-wintun.ps1: pinned, hash- and
# signature-checked). Without it the kernel overlay is refused.
#
#   check-wintun.sh INSTALL_DIR
set -euo pipefail
inst=${1:?usage: check-wintun.sh INSTALL_DIR}
staged="$(cd "$(dirname "$0")/.." && pwd)/src-tauri/binaries/wintun.dll"
fail() { echo "check-wintun: FAIL: $*" >&2; exit 1; }
manifest="$(cd "$(dirname "$0")/../.." && pwd)/packaging/windows-payload.txt"
[ -f "$manifest" ] || fail "no $manifest"
# Every file the one Windows payload manifest ships.
for f in $(awk '$1 == "ship" { print $2 }' "$manifest"); do
  [ -f "$inst/$f" ] || fail "no $f beside tunlion.exe in $inst (packaging/windows-payload.txt ships it)"
done
pin=$(awk '$1 == "wintun-dll-sha256" && $2 == "amd64" { print $3 }' "$manifest")
# Hash stdin: GNU sha256sum prefixes the line with "\\" when the file name holds a backslash (every Windows path).
got=$(sha256sum < "$inst/wintun.dll" | cut -d' ' -f1)
[ "$got" = "$pin" ] || fail "$inst/wintun.dll is not the pinned wintun.dll ($got)"
[ -f "$staged" ] || fail "no staged wintun.dll at $staged (run stage.sh)"
cmp -s "$inst/wintun.dll" "$staged" || fail "$inst/wintun.dll is not the staged, verified wintun.dll"
echo "wintun ok: $inst/wintun.dll"
