#!/usr/bin/env bash
# The mesh-matrix workflow's one entry: run the rule book on a real mesh as root.
#   $1 = journeys|fuzz   $2 = root|user   $3 = shard number (fuzz)   $4 = lane name
# Needs: bin/tunlion, $MESH_PY (a Python with backend/requirements.txt), sudo.
set -uo pipefail
mode="$1"; service="$2"; shard="${3:-1}"; lane="${4:-$service}"
mkdir -p mesh-out
args=(--mesh netns --service "$service" --tunlion "$PWD/bin/tunlion" --backend-py "$MESH_PY" --backend-dir "$PWD/backend")
run() { sudo env "PATH=$PATH" RULEBOOK_UID="$(id -u)" RULEBOOK_DIAG="$PWD/mesh-out/diag" RULEBOOK_L3="${RULEBOOK_L3:-kernel}" python3 -m "$@"; }
case "$mode" in
  journeys) prev=(); [ -x "$PWD/bin-prev/tunlion" ] && prev=(--previous-tunlion "$PWD/bin-prev/tunlion" --require-previous)
            run proofs.rulebook.run --journey all "${args[@]}" "${prev[@]}" --lane "$lane" --out "mesh-out/journeys-$lane.json"; rc=$?
            # A remove is followed at once by a refused exec: no settle wait between them.
            run proofs.rulebook.gate_remove_refuses --mesh netns --service "$service" --tunlion "$PWD/bin/tunlion" --backend-py "$MESH_PY" --backend-dir "$PWD/backend" \
              | tee "mesh-out/remove-refuses-$lane.txt"; [ "${PIPESTATUS[0]}" -eq 0 ] || rc=1 ;;
  fuzz) run proofs.rulebook.fuzz "${args[@]}" --seqs "${SEQS_PER_SHARD:-20}" --len "${RULEBOOK_LEN:-8}" \
          --seed "${FUZZ_SEED:-$((shard * 1000 + $(date +%s) % 1000))}" --lane "$lane" --out "mesh-out/fuzz-$lane-$shard.json"; rc=$? ;;
esac
sudo chown -R "$(id -u):$(id -g)" mesh-out
exit $rc
