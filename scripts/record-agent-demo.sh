#!/usr/bin/env bash
# Record the "agent-ready" story against one commit (the record-site part
# `agent`, scripts/record-site/agent.sh), from dovm, and copy what it
# publishes into the site folder with its manifest.
#
#   scripts/record-agent-demo.sh <commit> [--out DIR]
#
# Heavy work runs on build-1 over ssh: a throwaway mesh (the owner's desktop
# app on a private Xvfb, a build box and a key-joined agent sandbox) on a
# local backend from the commit's source. The owner's daemons and mesh are
# never touched. Needs the commit's desktop-weight Linux artifact (the
# AppImage); with AGENT_CLI / AGENT_APPDIR / AGENT_SRC set (paths on
# build-1) it uses those instead. The same part runs inside
# scripts/record-site.sh as `--only agent`.
#
# Default DIR: /root/Projects/stitch-designs/site/media/rec-agent-demo
# Paths (environment): RS_B1 (build-1), RS_WORK (/work/builder/agents/site-record).
set -euo pipefail
SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ $# -ge 1 ] && [ "${1#-}" = "$1" ] || { sed -n '2,20p' "$0"; exit 2; }
COMMIT=$1; shift
OUT=/root/Projects/stitch-designs/site/media/rec-agent-demo
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2;;
    *) echo "unknown argument $1"; exit 2;;
  esac
done
: "${RS_B1:=build-1}"
: "${RS_WORK:=/work/builder/agents/site-record}"
: "${RS_REPO:=Abdk4Moura/tunlion}"
SHA=$(git -C "$SELF/.." rev-parse --verify --quiet "$COMMIT^{commit}" 2>/dev/null || true)
[ -n "$SHA" ] || SHA=$(gh api "repos/$RS_REPO/commits/$COMMIT" -q .sha) || { echo "unknown commit $COMMIT"; exit 2; }
B1OUT=$RS_WORK/runs/agent-$(date -u +%Y%m%dT%H%M%SZ)-${SHA:0:9}
b1() { ssh -o ServerAliveInterval=30 "$RS_B1" "$@"; }

echo "record-agent-demo: ${SHA:0:9} -> $OUT (build-1: $B1OUT)"
b1 "mkdir -p $RS_WORK/scripts $B1OUT"
rsync -a --delete "$SELF/record-site/" "$RS_B1:$RS_WORK/scripts/"
rsync -a "$SELF/owner-rehearsal/" "$RS_B1:$RS_WORK/scripts/owner-rehearsal/"
pass=""
for v in AGENT_CLI AGENT_APPDIR AGENT_SRC; do [ -n "${!v:-}" ] && pass="$pass $v=$(printf %q "${!v}")"; done
rc=0
b1 "RS_WORK=$RS_WORK$pass bash $RS_WORK/scripts/agent.sh $SHA $B1OUT" || rc=$?
mkdir -p "$OUT"
rsync -a "$RS_B1:$B1OUT/publish/" "$OUT/"
python3 "$SELF/record-site/manifest.py" "$OUT" "$SHA"
echo "manifest: $OUT/MANIFEST.md (raw material stays on build-1: $B1OUT/raw)"
exit $rc
