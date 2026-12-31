#!/usr/bin/env bash
# build-1: publish one capture set for each new head of the watched branch. Run by
# deploy/ui-review-publish.timer; safe to run by hand. A head is published once.
#
# The head is checked out in its own worktree with the review branch merged in (never
# committed or pushed), so the adapters and the desktop link crawl are the current ones.
set -uo pipefail
WORK=${REVIEW_WORK:-/work/builder/agents/review-publish}
OUT=${REVIEW_OUT:-/work/builder/review-bundles}
BRANCH=${REVIEW_BRANCH:-work/fresh-mesh}
TOOL=${REVIEW_TOOL_BRANCH:-work/review-tool}
MOCKUP=${REVIEW_MOCKUP:-/work/builder/agents/mockup}
SYSROOT=${REVIEW_SYSROOT:-/work/builder/localdev/root}
REPO=${REVIEW_REPO:-$WORK/repo}
log() { echo "[$(date '+%F %T')] $*"; }
mkdir -p "$WORK" "$OUT"
exec 9>"$WORK/lock"; flock -n 9 || exit 0

[ -d "$REPO/.git" ] || git clone -q "${REVIEW_ORIGIN:?set REVIEW_ORIGIN to the repository to clone}" "$REPO" || exit 1
git -C "$REPO" fetch -q origin "$BRANCH" "$TOOL" || exit 1
sha=$(git -C "$REPO" rev-parse "origin/$BRANCH") tool=$(git -C "$REPO" rev-parse "origin/$TOOL")
if ls -d "$OUT"/2*-"${sha:0:12}" >/dev/null 2>&1; then exit 0; fi
[ "$(cat "$WORK/failed" 2>/dev/null)" != "$sha $tool" ] || exit 0 # tried; wait for either branch to move
log "publishing $BRANCH ${sha:0:12} with the tool at ${tool:0:12}"
fail() { log "$1"; echo "$sha $tool" >"$WORK/failed"; exit 1; }

src=$WORK/src
[ -e "$src/.git" ] || git -C "$REPO" worktree add -q --detach "$src" "$sha" || fail "no worktree"
git -C "$src" merge --abort 2>/dev/null
git -C "$src" checkout -q -f --detach "$sha" || fail "checkout failed"
git -C "$src" clean -q -fd -e node_modules -e target
git -C "$src" -c user.name=review -c user.email=review@localhost merge -q --no-commit --no-ff "$tool" \
    || fail "the review branch does not merge into $BRANCH: update it"

export PKG_CONFIG_SYSROOT_DIR=$SYSROOT PKG_CONFIG_PATH=$SYSROOT/usr/lib/x86_64-linux-gnu/pkgconfig:$SYSROOT/usr/share/pkgconfig
export LD_LIBRARY_PATH=$SYSROOT/usr/lib/x86_64-linux-gnu:$(cat "$MOCKUP/pw/ldpath") FONTCONFIG_FILE=$MOCKUP/pw/fonts.conf
export CARGO_TARGET_DIR=$WORK/target
(cd "$src" && nice -n 10 cargo build -q -p tunlion) || fail "the CLI did not build"
# Optimised, so the hundreds of renders and the link crawl take minutes rather than tens.
export CARGO_PROFILE_DEV_OPT_LEVEL=2 CARGO_PROFILE_TEST_OPT_LEVEL=2
(cd "$src/desktop/popover" && CARGO_TARGET_DIR=$WORK/target-desktop nice -n 10 cargo build -q --features renders) \
    || fail "the renderer did not build"
(cd "$src/frontend" && npm ci --silent --no-audit --no-fund) || log "npm ci failed: the browser client will be missing"

# The Android crawl is the mockup lane's; ask for one of this commit if it has none.
# A crawl of any commit with the same android/ is a crawl of this one.
crawl_of() {
    local dir of want
    want=$(git -C "$src" rev-parse "$sha:android")
    for dir in $(ls -d "$MOCKUP"/bundles/2* | sort -r); do
        of=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sha"])' "$dir/meta.json" 2>/dev/null) || continue
        [ "$(git -C "$src" rev-parse -q --verify "$of:android")" != "$want" ] || { echo "$dir"; return; }
    done
}
crawl=$(crawl_of)
if [ -z "$crawl" ]; then
    "$MOCKUP/regen.sh" "$sha" "$BRANCH" >"$WORK/regen.log" 2>&1 || log "the Android crawl failed ($WORK/regen.log)"
    crawl=$(crawl_of)
fi

# The desktop crawl builds inside the adapter, so it needs the desktop target.
CARGO_TARGET_DIR=$WORK/target-desktop nice -n 10 bash "$src/tools/review/adapters/publish.sh" \
    "$OUT" "${crawl:-/nonexistent}" "$WORK/target/debug/tunlion" "$WORK/target-desktop/debug/tunlion-popover" "$sha" "$BRANCH"
ls -d "$OUT"/2*-"${sha:0:12}" >/dev/null 2>&1 || fail "nothing was published"
log "published ${sha:0:12}"
