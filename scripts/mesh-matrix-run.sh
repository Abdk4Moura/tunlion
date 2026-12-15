#!/usr/bin/env bash
# The mesh-matrix workflow's one entry: run the rule book on a real mesh as root.
#   $1 = journeys|fuzz   $2 = root|user   $3 = shard number (fuzz)
# Needs: bin/tunlion, $MESH_PY (a Python with backend/requirements.txt), sudo.
set -uo pipefail
mode="$1"; service="$2"; shard="${3:-1}"
mkdir -p mesh-out
args=(--mesh netns --service "$service" --tunlion "$PWD/bin/tunlion" --backend-py "$MESH_PY" --backend-dir "$PWD/backend")
run() { sudo env "PATH=$PATH" RULEBOOK_UID="$(id -u)" RULEBOOK_DIAG="$PWD/mesh-out/diag" RULEBOOK_L3="${RULEBOOK_L3:-kernel}" python3 -m "$@"; }
case "$mode" in
  journeys) run proofs.rulebook.run --journey all "${args[@]}" --out "mesh-out/journeys-$service.json"; rc=$? ;;
  fuzz) run proofs.rulebook.fuzz "${args[@]}" --seqs "${SEQS_PER_SHARD:-20}" --len "${RULEBOOK_LEN:-8}" \
          --seed "$((shard * 1000 + $(date +%s) % 1000))" --out "mesh-out/fuzz-$service-$shard.json"; rc=$? ;;
esac
sudo chown -R "$(id -u):$(id -g)" mesh-out
exit $rc
