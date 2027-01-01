#!/usr/bin/env bash
# desktop-ci.sh SHA OUTDIR: the Windows and macOS desktop app windows, from
# fresh GitHub Actions runners (record-desktop.yml). Runs on dovm.
#
# It dispatches record-desktop.yml on RS_REF (default ci/record-site) for
# SHA, waits for it, downloads its artifacts to a folder on disk (never
# /tmp: on dovm that is RAM), sends the PNGs to build-1 under
# OUTDIR/raw/desktop-ci/<os>/ and converts them there
# (desktop-ci/publish.py) into OUTDIR/publish/desktop-<os>-<page>-<theme>.webp
# and OUTDIR/publish/manifest-desktop-ci.json.
#
# Environment: RS_REF, RS_OS (windows, macos or both; default both),
# RS_REPO, RS_B1, RS_WORK, RS_PY (the image venv's python on build-1),
# RS_RUN (reuse a finished run instead of dispatching one).
set -euo pipefail
SHA=$1 OUT=$2
SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
: "${RS_REF:=ci/record-site}"
: "${RS_OS:=both}"
: "${RS_REPO:=Abdk4Moura/tunlion}"
: "${RS_B1:=build-1}"
: "${RS_WORK:=/work/builder/agents/site-record}"
: "${RS_PY:=$RS_WORK/venv/bin/python}"
say() { echo "desktop-ci: $*" >&2; }
b1() { ssh -o ServerAliveInterval=30 "$RS_B1" "$@"; }

# ---- dispatch (one run at a time) and wait
if [ -z "${RS_RUN:-}" ]; then
  before=$(gh run list -R "$RS_REPO" --workflow record-desktop.yml --branch "$RS_REF" --event workflow_dispatch \
    --limit 1 --json databaseId --jq '.[0].databaseId // 0')
  gh workflow run record-desktop.yml -R "$RS_REPO" --ref "$RS_REF" -f sha="$SHA" -f os="$RS_OS"
  for _ in $(seq 30); do
    sleep 10
    RS_RUN=$(gh run list -R "$RS_REPO" --workflow record-desktop.yml --branch "$RS_REF" --event workflow_dispatch \
      --limit 1 --json databaseId --jq '.[0].databaseId // 0')
    [ "$RS_RUN" != "$before" ] && break
  done
  [ "$RS_RUN" != "$before" ] || { say "the dispatched run never showed up"; exit 3; }
fi
URL="https://github.com/$RS_REPO/actions/runs/$RS_RUN"
say "run $URL"
# Poll every 45 s (the API is shared by every agent on the account).
while [ "$(gh run view "$RS_RUN" -R "$RS_REPO" --json status --jq .status)" != completed ]; do sleep 45; done
concl=$(gh run view "$RS_RUN" -R "$RS_REPO" --json conclusion --jq .conclusion)
say "run finished: $concl"

# ---- artifacts to disk, then to build-1
mkdir -p /root/scratch
DL=$(mktemp -d /root/scratch/desktop-ci.XXXXXX)
trap 'rm -rf "$DL"' EXIT
for os in windows macos; do
  [ "$RS_OS" = both ] || [ "$RS_OS" = "$os" ] || continue
  gh run download "$RS_RUN" -R "$RS_REPO" -n "record-desktop-$os-$SHA" -D "$DL/$os" \
    || say "no artifact for $os"
done
b1 "mkdir -p '$OUT/raw/desktop-ci' '$OUT/publish' '$RS_WORK/scripts/desktop-ci'"
rsync -a --delete "$DL/" "$RS_B1:$OUT/raw/desktop-ci/"
rsync -a "$SELF/desktop-ci/publish.py" "$RS_B1:$RS_WORK/scripts/desktop-ci/"
if b1 "$RS_PY '$RS_WORK/scripts/desktop-ci/publish.py' '$OUT/raw/desktop-ci' '$OUT' '$SHA' '$URL'"; then
  [ "$concl" = success ] || { say "the run ended $concl (see $URL)"; exit 1; }
else
  say "some desktop captures are missing (see above and $URL)"
  exit 1
fi
