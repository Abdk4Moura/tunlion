#!/usr/bin/env bash
# agent.sh SHA OUTDIR: the "agent-ready" story, on build-1 (agent/record.py).
#
# Needs from the commit: its source (the backend runs from it), its Linux
# desktop AppImage (the owner's window; its bundled tunlion is also the CLI
# of every other device). Both come from $RS_WORK/cache/SHA as fetch.sh
# leaves them; when the cache has no extracted app yet, this fetches only the
# desktop-weight Linux artifact of SHA (not the Android one). Overrides for a
# local build: AGENT_CLI, AGENT_APPDIR, AGENT_SRC.
#
# Publishes OUTDIR/publish/agent-*.svg|txt (terminal casts),
# agent-desktop-*.webp (the app's window only) and manifest-agent.json.
set -uo pipefail
SHA=$1 OUTDIR=$2
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
: "${RS_WORK:=/work/builder/agents/site-record}"
: "${RS_REPO:=Abdk4Moura/tunlion}"
: "${XROOT:=/work/builder/agents/flowcheck/xroot}"
: "${TUNLION_TEST_VENV:=/work/builder/agents/b1-worker/venv/bin/python}"
C=$RS_WORK/cache/$SHA
log() { echo "agent: $*" >&2; }

# ---- the commit's source and app (only what this part needs)
if [ -z "${AGENT_SRC:-}" ] && [ ! -e "$C/src/.git" ]; then
  [ -d "$RS_WORK/clone/.git" ] || git clone -q --filter=blob:none "https://github.com/$RS_REPO.git" "$RS_WORK/clone"
  git -C "$RS_WORK/clone" fetch -q origin "$SHA" && git -C "$RS_WORK/clone" worktree add -f --detach "$C/src" "$SHA" >/dev/null
fi
if [ -z "${AGENT_APPDIR:-}" ] && [ ! -x "$C/app/usr/bin/tunlion" ]; then
  id=$(gh api -X GET "repos/$RS_REPO/actions/artifacts" -f name="tunlion-desktop-Linux-$SHA" -f per_page=100 \
    --jq "[.artifacts[] | select(.expired|not) | select(.workflow_run.head_sha==\"$SHA\")] | last | .workflow_run.id // empty")
  [ -n "$id" ] || { log "no desktop-weight Linux artifact for ${SHA:0:9} (run desktop-weight.yml at it)"; exit 3; }
  mkdir -p "$C/desktop/linux"
  gh run download "$id" -R "$RS_REPO" -n "tunlion-desktop-Linux-$SHA" -D "$C/desktop/linux" || exit 3
  find "$C/desktop/linux" -type f \( -name '*.deb' -o -name '*.rpm' \) -delete
  AI=$(find "$C/desktop/linux" -name '*.AppImage' | head -1)
  chmod +x "$AI" && ( cd "$C" && rm -rf squashfs-root app && "$AI" --appimage-extract >/dev/null && mv squashfs-root app )
fi
APPDIR=${AGENT_APPDIR:-$C/app}
CLI=${AGENT_CLI:-$APPDIR/usr/bin/tunlion}
SRC=${AGENT_SRC:-$C/src}
v=$("$CLI" --version)
case "$v" in *"(${SHA:0:7}"*|*"(${SHA:0:8}"*) ;; *) log "the CLI says '$v', not ${SHA:0:7}"; exit 3;; esac
v=$("$APPDIR/usr/bin/tunlion" --version)
case "$v" in *"(${SHA:0:7}"*|*"(${SHA:0:8}"*) ;; *) log "the app's tunlion says '$v', not ${SHA:0:7}"; exit 3;; esac

# ---- the X tools and fonts (as owner-rehearsal.sh and desktop.sh set them)
export XROOT TUNLION_TEST_VENV PATH="$XROOT/wrap:$PATH"
ln -sfn "$XROOT/usr/bin" /tmp/fcx
[ -e "$RS_WORK/fonts/Inter-Regular.ttf" ] || [ -e "$RS_WORK/fonts/Inter-Regular.otf" ] && export RS_FONTS=$RS_WORK/fonts
PY=$RS_WORK/venv/bin/python
[ -x "$PY" ] || PY=python3

# One run at a time: the agent's folder and the display are this part's.
exec 9>"$RS_WORK/agent.lock"
flock -n 9 || { log "another agent recording is running"; exit 3; }
python3 -u "$HERE/agent/record.py" "$SHA" "$OUTDIR" --cli "$CLI" --appdir "$APPDIR" --src "$SRC" --py "$PY"
