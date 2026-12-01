#!/usr/bin/env bash
# Place the pinned Linux build tools (build-tools.sha256) in the Tauri tools
# cache, each verified by sha256, so `tauri build` downloads nothing.
#
#   desktop/scripts/build-tools.sh [CACHE_DIR]   (default ~/.cache/tauri)
#
# A file already in the cache (actions/cache restores them) is checked, not
# trusted: a wrong hash is replaced. A download that does not match its pin
# fails the build; nothing unverified is ever left in the cache.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cache=${1:-${XDG_CACHE_HOME:-$HOME/.cache}/tauri}
mkdir -p "$cache"

check() { [ -f "$1" ] && [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ]; }

grep -v '^\s*#' "$here/build-tools.sha256" | grep -v '^\s*$' | while read -r sha rel url; do
  dest="$cache/$rel"
  if check "$dest" "$sha"; then
    echo "build-tools: ok (cached) $rel"
    continue
  fi
  mkdir -p "$(dirname "$dest")"
  tmp=$(mktemp "$cache/.dl.XXXXXX")
  ok=""
  for attempt in 1 2 3; do
    if curl -fsSL --retry 2 -o "$tmp" "$url" && check "$tmp" "$sha"; then
      ok=1
      break
    fi
    echo "build-tools: attempt $attempt for $rel did not match its pin" >&2
    sleep $((attempt * 3))
  done
  if [ -z "$ok" ]; then
    rm -f "$tmp"
    echo "build-tools: $rel does not match its pinned sha256 $sha; refusing to build with it" >&2
    exit 1
  fi
  chmod +x "$tmp"
  mv "$tmp" "$dest"
  echo "build-tools: ok (downloaded, verified) $rel"
done
