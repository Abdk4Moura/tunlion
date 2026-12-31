#!/usr/bin/env bash
# build-1: capture every client of one commit into OUT/<id>/<client>/, published by one rename.
#
#   publish.sh OUT_DIR ANDROID_CRAWL_BUNDLE CLI_BINARY POPOVER_BINARY [sha] [branch]
#
# Run from a checkout of that commit with frontend/ `npm ci` done. Binaries are built from the
# same commit (CLI: cargo build -p tunlion; popover: with --features renders). Browser and
# fontconfig library paths come from the caller's environment. Without Android nothing is
# published; another client whose adapter fails is left out, and the server shows it as not
# captured.
set -uo pipefail
out=${1:?OUT_DIR} crawl=${2:?ANDROID_CRAWL_BUNDLE} cli=${3:?CLI_BINARY} popover=${4:?POPOVER_BINARY}
here=$(cd "$(dirname "$0")" && pwd)
sha=$(git -C "$here" rev-parse "${5:-HEAD}^{commit}") || exit 1
branch=${6:-$(git -C "$here" rev-parse --abbrev-ref HEAD)}
id=$(date -u +%Y%m%d-%H%M)-${sha:0:12}
part=$out/.$id.part
rm -rf "$part"; mkdir -p "$part"
failed=()
run() { # client, command...
    local client=$1; shift
    "$@" || { failed+=("$client"); rm -rf "${part:?}/$client"; }
}
# The adapter refuses a crawl of a commit whose android/ differs from this one's.
# No set without Android: a newest build that lacks it hides the phone review. Publish nothing.
python3 "$here/android/bundle.py" "$part/android" "$crawl" --sha "$sha" --branch "$branch" \
    || { echo "no Android captures: nothing published" >&2; rm -rf "$part"; exit 1; }
run desktop python3 "$here/desktop/bundle.py" "$part/desktop" "$popover" --sha "$sha" --branch "$branch"
run web python3 "$here/web/bundle.py" "$part/web" --sha "$sha" --branch "$branch"
run cli python3 "$here/cli/bundle.py" "$part/cli" "$cli" --sha "$sha" --branch "$branch"
[ -n "$(ls -A "$part")" ] || { echo "nothing was captured" >&2; rm -rf "$part"; exit 1; }
mv "$part" "$out/$id"
# Keep the newest sets; dovm has its own copy of what it ingested.
ls -1d "$out"/2* | sort -r | tail -n +$((${KEEP:-8} + 1)) | while read -r old; do rm -rf "${old:?}"; done
echo "published $out/$id; failed: ${failed[*]:-none}"
[ ${#failed[@]} -eq 0 ]
