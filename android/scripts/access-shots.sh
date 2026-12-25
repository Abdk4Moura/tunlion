#!/usr/bin/env bash
# access-shots.sh [state,...]: the access screens as PNGs on the JVM (Robolectric, no device),
# light and dark, into $ACCESS_SHOTS_DIR (default android/app/build/access-shots) as
# <state>-<theme>.png. A warm Gradle daemon keeps a Compose edit to new PNGs short.
#   states: rules rule-open composer refused device group group-default group-create
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
export ACCESS_SHOTS_DIR=${ACCESS_SHOTS_DIR:-$here/app/build/access-shots}
[ -n "${1:-}" ] && export ACCESS_SHOTS_ONLY=$1
mkdir -p "$ACCESS_SHOTS_DIR"
cd "$here"
exec gradle --daemon --console=plain -q :app:testDebugUnitTest --tests 'com.tunlion.android.AccessShots' --rerun
