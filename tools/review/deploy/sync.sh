#!/usr/bin/env bash
# dovm: pull finished capture sets from build-1 and ingest each once. Runs as root for the
# pull (root has the ssh key); everything that reads what was pulled runs as REVIEW_USER.
set -uo pipefail
R=${REVIEW_ROOT:-/srv/ui-review}
REMOTE=${REVIEW_REMOTE:-/work/builder/review-bundles}
HOST=${REVIEW_HOST:-build-1}
USER_=${REVIEW_USER-uireview}
as=()
[ -z "$USER_" ] || as=(runuser -u "$USER_" --)
mkdir -p "$R/incoming" "$R/data"
touch "$R/ingested"
exec 9>"$R/.sync.lock"; flock -n 9 || exit 0
ids=$(ssh -o ConnectTimeout=20 -o BatchMode=yes "$HOST" "ls -1 $REMOTE | grep -E '^2[0-9]{7}-[0-9]{4}-[0-9a-f]{12}\$'") || { echo "cannot list $HOST:$REMOTE" >&2; exit 1; }
failed=0
for id in $ids; do
    grep -qxF "$id" "$R/ingested" && continue
    rm -rf "${R:?}/incoming/$id"
    if ! rsync -a --no-owner --no-group --chmod=D755,F644 "$HOST:$REMOTE/$id/" "$R/incoming/$id/"; then echo "pull of $id failed" >&2; failed=1; continue; fi
    ok=1
    for bundle in "$R/incoming/$id"/*/; do
        "${as[@]}" env PYTHONPATH="$R/review/core" REVIEW_ODIFF="$R/bin/node_modules/.bin/odiff" python3 -m reviewcore ingest --data "$R/data" "$bundle" || ok=0
    done
    if [ $ok = 1 ]; then echo "$id" >>"$R/ingested"; else failed=1; fi
    rm -rf "${R:?}/incoming/$id"
done
exit $failed
