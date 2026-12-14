#!/usr/bin/env bash
# Slint live preview and subsecond .slint check without a Rust build.
# Requires slint-viewer 1.19.1 on PATH (with display/fontconfig libs).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
UI_LIB="tunlion=$ROOT/desktop/ui-slint/index.slint"
ENTRY="$ROOT/desktop/popover/ui/app.slint"

if ! command -v slint-viewer >/dev/null 2>&1; then
  echo "live-preview: slint-viewer 1.19.1 not found on PATH" >&2
  exit 2
fi

mode="${1:-reload}"
shift || true

case "$mode" in
  reload)
    exec slint-viewer -L "$UI_LIB" --auto-reload "$ENTRY" "$@"
    ;;
  check)
    exec slint-viewer -L "$UI_LIB" --check "$ENTRY" "$@"
    ;;
  screenshot)
    out="${1:-/tmp/tl-popover-preview.png}"
    shift || true
    exec slint-viewer -L "$UI_LIB" --component Popover --screenshot "$out" "$ENTRY" "$@"
    ;;
  *)
    echo "usage: $0 [reload|check|screenshot [out.png]]" >&2
    exit 2
    ;;
esac
