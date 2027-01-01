#!/usr/bin/env bash
# fetch.sh SHA: the commit's artifacts for the site recordings, on build-1.
#
# Fills $RS_WORK/cache/SHA/ with:
#   src/            the source at SHA (a worktree; the backend runs from it)
#   desktop/        the desktop-weight artifacts (Linux AppImage, Windows
#                   installer, macOS app/dmg), one folder per OS
#   app/            the AppImage extracted (app/usr/bin/tunlion is the CLI)
#   cli/tunlion     the Linux CLI of this commit (the AppImage's own)
#   apk/            the Android workflow's debug APK
#   versions.txt    what each artifact reports
#
# When the commit has no CI artifacts yet, it points a branch
# ci/record-bld-<sha9> at the commit and dispatches desktop-weight.yml and
# android.yml there, then waits for them (up to RS_BUILD_WAIT seconds).
set -euo pipefail
SHA=$1
: "${RS_WORK:=/work/builder/agents/site-record}"
: "${RS_REPO:=Abdk4Moura/tunlion}"
: "${RS_BUILD_WAIT:=5400}"
C=$RS_WORK/cache/$SHA
mkdir -p "$C"
say() { echo "fetch: $*" >&2; }

# ---- source at SHA (shared clone, one worktree per commit)
if [ ! -d "$RS_WORK/clone/.git" ]; then
  git clone -q --filter=blob:none "https://github.com/$RS_REPO.git" "$RS_WORK/clone"
fi
if [ ! -e "$C/src/.git" ]; then
  git -C "$RS_WORK/clone" fetch -q origin "$SHA"
  git -C "$RS_WORK/clone" worktree add -f --detach "$C/src" "$SHA" >/dev/null
fi

# ---- CI artifacts
newest_run() { # newest_run ARTIFACT_NAME -> run id of an unexpired artifact built from SHA
  gh api -X GET "repos/$RS_REPO/actions/artifacts" -f name="$1" -f per_page=100 \
    --jq "[.artifacts[] | select(.expired|not) | select(.workflow_run.head_sha==\"$SHA\")] | sort_by(.created_at) | last | .workflow_run.id // empty"
}
have_all() {
  [ -n "$(newest_run "tunlion-desktop-Linux-$SHA")" ] && [ -n "$(newest_run tunlion-android-debug)" ]
}
if ! have_all; then
  BR=ci/record-bld-${SHA:0:9}
  if ! gh api "repos/$RS_REPO/branches/$BR" >/dev/null 2>&1; then
    gh api -X POST "repos/$RS_REPO/git/refs" -f ref="refs/heads/$BR" -f sha="$SHA" >/dev/null
  fi
  running() { gh run list -R "$RS_REPO" --branch "$BR" --workflow "$1" --json status --jq '[.[]|select(.status!="completed")]|length'; }
  [ -n "$(newest_run "tunlion-desktop-Linux-$SHA")" ] || [ "$(running desktop-weight.yml)" != 0 ] || {
    say "dispatching desktop-weight on $BR"; gh workflow run desktop-weight.yml -R "$RS_REPO" --ref "$BR"; }
  [ -n "$(newest_run tunlion-android-debug)" ] || [ "$(running android.yml)" != 0 ] || {
    say "dispatching Android on $BR"; gh workflow run android.yml -R "$RS_REPO" --ref "$BR"; }
  end=$(( $(date +%s) + RS_BUILD_WAIT ))
  until have_all; do
    [ "$(date +%s)" -lt "$end" ] || { say "artifacts of ${SHA:0:9} still missing after ${RS_BUILD_WAIT}s"; exit 3; }
    sleep 60
  done
fi

dl() { # dl ARTIFACT DEST
  [ -n "$(ls -A "$2" 2>/dev/null)" ] && return 0
  local id; id=$(newest_run "$1")
  [ -n "$id" ] || { say "no artifact $1 for ${SHA:0:9}"; return 1; }
  mkdir -p "$2"
  gh run download "$id" -R "$RS_REPO" -n "$1" -D "$2"
}
dl "tunlion-desktop-Linux-$SHA" "$C/desktop/linux"
dl "tunlion-desktop-Windows-$SHA" "$C/desktop/windows" || say "no Windows desktop build (the Windows captures will be skipped)"
dl "tunlion-desktop-macOS-$SHA" "$C/desktop/macos" || say "no macOS desktop build (the macOS captures will be skipped)"
dl tunlion-android-debug "$C/apk"

# ---- the AppImage, extracted; its tunlion is the CLI of this commit
AI=$(find "$C/desktop/linux" -name '*.AppImage' | head -1)
[ -n "$AI" ] || { say "the Linux desktop artifact holds no AppImage"; exit 3; }
# Only the extracted tree is kept: the .deb and .rpm are not used.
find "$C/desktop/linux" -type f \( -name '*.deb' -o -name '*.rpm' \) -delete
if [ ! -x "$C/app/usr/bin/tunlion" ]; then
  chmod +x "$AI"
  ( cd "$C" && rm -rf squashfs-root && "$AI" --appimage-extract >/dev/null && rm -rf app && mv squashfs-root app )
fi
mkdir -p "$C/cli"
cp -f "$C/app/usr/bin/tunlion" "$C/cli/tunlion"

v=$("$C/cli/tunlion" --version)
case "$v" in *"(${SHA:0:7}"*) ;; *) say "the AppImage's tunlion says '$v', not ${SHA:0:7}"; exit 3;; esac
{
  echo "commit  $SHA"
  echo "cli     $v"
  echo "apk     $(ls "$C"/apk/**/app-debug.apk "$C"/apk/app-debug.apk 2>/dev/null | head -1)"
  echo "windows $(cd "$C/desktop" && ls windows 2>/dev/null | tr '\n' ' ')"
  echo "macos   $(cd "$C/desktop" && ls macos 2>/dev/null | tr '\n' ' ')"
} > "$C/versions.txt"
cat "$C/versions.txt" >&2
echo "$C"
