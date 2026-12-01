#!/usr/bin/env bash
# Run a `tauri build` command and fail it if the bundler downloaded anything.
# Every tool it would fetch is pinned in build-tools.sha256 and placed by
# build-tools.sh; a download here means a pin is missing or stale.
#
#   desktop/scripts/tauri-build.sh npx @tauri-apps/cli@VERSION build ...
#
# The bundler logs each fetch as "Downloading <url>" (tauri-bundler 2.11,
# utils/http_utils.rs), before it fetches.
set -uo pipefail
log=$(mktemp)
trap 'rm -f "$log"' EXIT
"$@" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
fetched=$(sed -e 's/\x1b\[[0-9;]*m//g' -e 's/\r$//' "$log" | grep -E 'Downloading https?://' || true)
count=0
[ -z "$fetched" ] || count=$(printf '%s\n' "$fetched" | wc -l | tr -d ' ')
echo "downloads during the build: $count"
if [ "$count" -gt 0 ]; then
  printf '%s\n' "$fetched"
  echo "::error::The Tauri bundler downloaded $count file(s) during the build. Pin them in desktop/scripts/build-tools.sha256."
  [ "$status" -ne 0 ] || status=1
fi
exit "$status"
