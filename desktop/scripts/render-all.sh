#!/usr/bin/env bash
# Render every window state in light and dark and check them, the way CI does.
#
#   desktop/scripts/render-all.sh OUT_DIR [path/to/tunlion-popover] [POPOVER_DIR]
#
# With POPOVER_DIR, also the popover in the B states (pop-<state>-<theme>.png).
#
# The binary must be built with `--features renders`. Names are
# OUT_DIR/<state, / as ->-<theme>.png (sheet- and -preview as in CI). Exits non-zero if a render fails or
# check-renders rejects one. OUT_DIR/declared.txt (and POPOVER_DIR's) lists every
# name this run means to render, so a reader can tell a missing render.
set -euo pipefail
out=${1:?usage: render-all.sh OUT_DIR [tunlion-popover] [POPOVER_DIR]}
bin=${2:-$(dirname "$0")/../target/debug/tunlion-popover}
pop=${3:-}
mkdir -p "$out" ${pop:+"$pop"}
# Clock times in renders must not depend on where they are made.
export TZ=UTC
# `--states --window` prints "STATE live" or "STATE preview" (a state whose
# command has not landed renders only with --preview).
states=$("$bin" --states --window | grep '/')
# name_of STATE KIND: the file name. The states drawn under a sheet's scrim get
# the sheet- prefix, which check-renders reads.
name_of() {
    local n=${1//\//-}
    case "$1" in A/join|A/rename) n="sheet-$n" ;; esac
    if [ "$2" = preview ]; then n="$n-preview"; fi
    echo "$n"
}
# B/loading is a pulse and one line: the window's render is its evidence.
in_popover() { case "$1" in B/loading) false ;; B/*) true ;; *) false ;; esac; }
while read -r state kind; do name_of "$state" "$kind"; done <<<"$states" > "$out/declared.txt"
if [ -n "$pop" ]; then
    { while read -r state kind; do if in_popover "$state"; then echo "pop-${state#B/}"; fi; done <<<"$states"
      printf 'pop-first\npop-expect-preview\n'; } > "$pop/declared.txt"
fi
while read -r state kind; do
    extra=()
    name=$(name_of "$state" "$kind")
    if [ "$kind" = preview ]; then extra=(--preview); fi
    for theme in light dark; do
        "$bin" --window --state "$state" "${extra[@]}" --png "$out/$name-$theme.png" --theme "$theme" >/dev/null
        [ -n "$pop" ] || continue
        in_popover "$state" || continue
        pflag=()
        case "$state" in B/files|B/other|B/touch|B/cancelledproof) pflag=(--preview) ;; esac
        "$bin" --state "$state" "${pflag[@]}" --png "$pop/pop-${state#B/}-$theme.png" --theme "$theme" >/dev/null
    done
done <<<"$states"
if [ -n "$pop" ]; then
    for theme in light dark; do
        "$bin" --png "$pop/pop-first-$theme.png" --theme "$theme" --state B/first >/dev/null
        "$bin" --png "$pop/pop-expect-preview-$theme.png" --theme "$theme" --state B/expect --preview >/dev/null
    done
    python3 "$(dirname "$0")/check-renders.py" "$pop"
fi
python3 "$(dirname "$0")/check-renders.py" --window "$out"
