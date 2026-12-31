#!/usr/bin/env bash
# dovm: pull finished capture sets from build-1 and ingest each once.
set -uo pipefail
R=${REVIEW_ROOT:-/root/Projects/ui-review}
REMOTE=${REVIEW_REMOTE:-/work/builder/review-bundles}
HOST=${REVIEW_HOST:-build-1}
mkdir -p "$R/incoming" "$R/data"
touch "$R/ingested"
exec 9>"$R/.sync.lock"; flock -n 9 || exit 0
ids=$(ssh -o ConnectTimeout=20 -o BatchMode=yes "$HOST" "ls -1 $REMOTE | grep -E '^2[0-9]{7}-[0-9]{4}-[0-9a-f]{12}\$'") || { echo "cannot list $HOST:$REMOTE" >&2; exit 1; }
failed=0
for id in $ids; do
    grep -qxF "$id" "$R/ingested" && continue
    rm -rf "${R:?}/incoming/$id"
    if ! rsync -a "$HOST:$REMOTE/$id/" "$R/incoming/$id/"; then echo "pull of $id failed" >&2; failed=1; continue; fi
    ok=1
    for bundle in "$R/incoming/$id"/*/; do
        PYTHONPATH="$R/review/core" python3 -m reviewcore ingest --data "$R/data" "$bundle" || ok=0
    done
    if [ $ok = 1 ]; then echo "$id" >>"$R/ingested"; else failed=1; fi
    rm -rf "${R:?}/incoming/$id"
done
exit $failed
