#!/usr/bin/env bash
# Record every capture for the marketing site against one commit, with no
# owner in the loop.
#
#   scripts/record-site.sh <commit> [--only PART[,PART]] [--out DIR]
#
# Run it on dovm (the coordinator box): heavy work happens on build-1 over
# ssh and on fresh GitHub Actions runners; dovm itself only runs one
# throwaway tunlion daemon for the cross-network part.
#
# Parts (each is scripts/record-site/<part>.sh SHA OUTDIR, run where noted):
#   net       dovm + runners  an isolated backend (build-1, published through a
#                      throwaway quick tunnel), the owner device on dovm (as
#                      nobody), and workflow record-net.yml: cross-network
#                      reach (direct), a CI runner joining with an expiring
#                      join key, tunlion doctor, the ssh 50-of-50 timing run,
#                      and a real exit node (curl before and after)
#   desktop   build-1  the Linux desktop app window (Xvfb, window only)
#   desktop-ci runners record-desktop.yml: the Windows and macOS desktop app
#                      windows on fresh runners
#   android   build-1  the Android app on an emulator (own AVD and port)
#   agent     build-1  the agent-ready story: a scripted coding agent on tunlion exec,
#                      its ask accepted in the desktop app, the owner ending it
#                      (scripts/record-agent-demo.sh runs this part alone)
#   browser   build-1  the browser app (the commit's frontend, served locally)
#                      receiving a file and opening a shell from a code
#
# Every device has its own TUNLION_CONFIG_DIR and HOME and talks only to a
# backend this run started. The owner's daemons and mesh are never touched.
#
# Contract for each part (OUTDIR is a folder on build-1, $RS_WORK/runs/...):
#   - publishable files go to OUTDIR/publish/<name> (SVG, WebM, WebP, AVIF,
#     TXT transcripts), already redacted, named <part>-<what>[-light|-dark]
#   - OUTDIR/publish/manifest-<part>.json: a list of
#       {"file", "what", "page", "device", "commit", "command",
#        "redactions", "theme", "notes"}
#   - raw material (casts, PNG frames, logs) under OUTDIR/raw/<part>/, never
#     published
#   - parts that run on dovm push their files to build-1 with rsync
#   - exit 0 when every capture it owns was made; non-zero otherwise, with
#     the reason on its last line (partial files are still published)
# The last step copies publish/ into the site's media/rec-<date>/ and merges
# the manifests into manifest.json and MANIFEST.md.
#
# Artifacts come from CI (scripts/record-site/fetch.sh): the desktop-weight
# and Android workflows of the commit, dispatched on ci/record-bld-<sha9>
# when the commit has none yet.
#
# Paths (environment):
#   RS_B1        ssh alias of build-1 (build-1)
#   RS_WORK      the working folder on build-1 (/work/builder/agents/site-record)
#   RS_SITE      the site folder on dovm (/root/Projects/stitch-designs/site)
set -euo pipefail
SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ $# -ge 1 ] && [ "${1#-}" = "$1" ] || { sed -n '2,47p' "$0"; exit 2; }
COMMIT=$1; shift
ONLY=""; OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --only) ONLY=$2; shift 2;;
    --out) OUT=$2; shift 2;;
    *) echo "unknown argument $1"; exit 2;;
  esac
done
: "${RS_B1:=build-1}"
: "${RS_WORK:=/work/builder/agents/site-record}"
: "${RS_SITE:=/root/Projects/stitch-designs/site}"
: "${RS_REPO:=Abdk4Moura/tunlion}"
export RS_B1 RS_WORK RS_SITE RS_REPO

SHA=$(gh api "repos/$RS_REPO/commits/$COMMIT" -q .sha) || { echo "unknown commit $COMMIT"; exit 2; }
DATE=$(date -u +%Y-%m-%d)
: "${OUT:=$RS_SITE/media/rec-$DATE}"
B1OUT=$RS_WORK/runs/$DATE-${SHA:0:9}
export SHA B1OUT
want() { [ -z "$ONLY" ] || [[ ",$ONLY," == *",$1,"* ]]; }
b1() { ssh -o ServerAliveInterval=30 "$RS_B1" "$@"; }

echo "record-site: ${SHA:0:9} -> $OUT (build-1: $B1OUT)"
# The scripts go to build-1 as they are in this checkout.
b1 "mkdir -p $RS_WORK/scripts $B1OUT"
rsync -a --delete "$SELF/record-site/" "$RS_B1:$RS_WORK/scripts/"
rsync -a "$SELF/owner-rehearsal/" "$RS_B1:$RS_WORK/scripts/owner-rehearsal/"

b1 "RS_WORK=$RS_WORK $RS_WORK/scripts/fetch.sh $SHA" >/dev/null
declare -A RC
run_b1() { # run_b1 PART
  want "$1" || return 0
  echo "== $1 (build-1)"
  if b1 "RS_WORK=$RS_WORK bash $RS_WORK/scripts/$1.sh $SHA $B1OUT" </dev/null; then RC[$1]=ok; else RC[$1]="failed ($?)"; fi
}
run_here() { # run_here PART
  want "$1" || return 0
  echo "== $1 (dovm + runners)"
  if bash "$SELF/record-site/$1.sh" "$SHA" "$B1OUT"; then RC[$1]=ok; else RC[$1]="failed ($?)"; fi
}

# The Windows and macOS runners work on their own while the rest runs.
DCI_PID=""
if want desktop-ci; then
  echo "== desktop-ci (runners, in the background; log /var/tmp/record-site-desktop-ci.log)"
  bash "$SELF/record-site/desktop-ci.sh" "$SHA" "$B1OUT" > "/var/tmp/record-site-desktop-ci.log" 2>&1 &
  DCI_PID=$!
fi
run_here net
run_b1 desktop
run_b1 android
run_b1 browser
run_b1 agent
if [ -n "$DCI_PID" ]; then
  if wait "$DCI_PID"; then RC[desktop-ci]=ok; else RC[desktop-ci]="failed (see /var/tmp/record-site-desktop-ci.log)"; fi
fi

mkdir -p "$OUT"
rsync -a --exclude '*.cast' --exclude '*.png' "$RS_B1:$B1OUT/publish/" "$OUT/"
python3 "$SELF/record-site/manifest.py" "$OUT" "$SHA"
echo
for p in "${!RC[@]}"; do echo "$p: ${RC[$p]}"; done
echo "manifest: $OUT/MANIFEST.md"
