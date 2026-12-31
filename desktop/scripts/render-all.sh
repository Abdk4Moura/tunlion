#!/usr/bin/env bash
# Render every window state in light and dark and check them, the way CI does.
#
#   desktop/scripts/render-all.sh OUT_DIR [path/to/tunlion-popover]
#
# The binary must be built with `--features renders`. Names are
# OUT_DIR/<state, / as ->-<theme>.png (sheet- and -preview as in CI). Exits non-zero if a render fails or
# check-renders rejects one.
set -euo pipefail
out=${1:?usage: render-all.sh OUT_DIR [tunlion-popover]}
bin=${2:-$(dirname "$0")/../target/debug/tunlion-popover}
mkdir -p "$out"
# `--states --window` prints "STATE live" or "STATE preview" (a state whose
# command has not landed renders only with --preview).
while read -r state kind; do
    extra=()
    name=${state//\//-}
    # The states drawn under a sheet's scrim get the sheet- prefix, which
    # check-renders reads. Keep this list in step with desktop-weight.yml.
    case "$state" in
        C/sheet|C/shell|C/code|C/codedone|C/remote|C/rwait|C/rcode|C/make|C/making|C/mcode|C/mdone|C/cancelled|C/connect|C/key|C/keynone|C/keymaking|C/keyshow|C/keyshown|F/keyask|F/keydeclined|A/join|A/rename) name="sheet-$name" ;;
    esac
    if [ "$kind" = preview ]; then extra=(--preview); name="$name-preview"; fi
    for theme in light dark; do
        "$bin" --window --state "$state" "${extra[@]}" --png "$out/$name-$theme.png" --theme "$theme" >/dev/null
    done
done < <("$bin" --states --window | grep '/')
python3 "$(dirname "$0")/check-renders.py" --window "$out"
