#!/usr/bin/env bash
# Run a `tauri build` command and fail it if anything downloaded a file.
# Every tool the bundler would fetch is pinned in build-tools.sha256 and
# placed by build-tools.sh; a download here means a pin is missing or stale.
#
#   desktop/scripts/tauri-build.sh npx @tauri-apps/cli@VERSION build ...
#
# Counted: the bundler's "Downloading <url>" (tauri-bundler 2.11,
# utils/http_utils.rs) and appimagetool's "Downloading runtime file from
# <url>". appimagetool runs inside linuxdeploy, whose output the Tauri CLI
# shows only with --verbose, so the Linux builds pass --verbose.
set -uo pipefail

if [ "$(uname -s)" = Linux ]; then
  # The pinned AppImage runtime, so appimagetool does not fetch one.
  runtime=${XDG_CACHE_HOME:-$HOME/.cache}/tauri/type2-runtime-20251108/runtime-x86_64
  export LDAI_RUNTIME_FILE=${LDAI_RUNTIME_FILE:-$runtime}
  export APPIMAGETOOL_RUNTIME_FILE=${APPIMAGETOOL_RUNTIME_FILE:-$LDAI_RUNTIME_FILE}
  # The AppImage tools unpack themselves instead of mounting (no FUSE 2).
  export APPIMAGE_EXTRACT_AND_RUN=1
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT
"$@" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
fetched=$(sed -e 's/\x1b\[[0-9;]*m//g' -e 's/\r$//' "$log" | grep -E 'Downloading.*https?://' || true)
count=0
[ -z "$fetched" ] || count=$(printf '%s\n' "$fetched" | wc -l | tr -d ' ')
echo "downloads during the build: $count"
if [ "$count" -gt 0 ]; then
  printf '%s\n' "$fetched"
  echo "::error::$count file(s) were downloaded during the build. Pin them in desktop/scripts/build-tools.sha256."
  [ "$status" -ne 0 ] || status=1
fi
exit "$status"
