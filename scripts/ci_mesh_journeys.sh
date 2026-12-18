#!/usr/bin/env bash
# One shard of the mesh-matrix journeys: the fixed journeys this shard owns in
# scripts/ci_shards.py's plan, each one run exactly as
# `scripts/mesh-matrix-run.sh journeys` runs `--journey all` (same mesh, same
# service, same previous build, same --require-previous), merged into one
# journeys-<lane>-<shard>.json of the same shape for scripts/mesh_gate_report.py.
#   $1 = root|user (service)   $2 = lane   $3 = shard number   $4 = shard count
# Needs: bin/tunlion, $MESH_PY, sudo (see scripts/mesh-matrix-run.sh).
set -uo pipefail
service="$1"; lane="$2"; shard="$3"; shards="$4"
mkdir -p mesh-out
plan="$RUNNER_TEMP/journeys-plan.json"
python3 scripts/ci_shards.py journeys --shards "$shards" --out "$plan" || exit 1
python3 scripts/ci_shards.py check-plan "$plan" || exit 1
mapfile -t names < <(python3 scripts/ci_shards.py names "$plan" "$shard") || exit 1
[ "${#names[@]}" -gt 0 ] || { echo "::error::journeys shard $shard has no journeys"; exit 1; }
echo "lane $lane, shard $shard of $shards: ${names[*]}"
args=(--mesh netns --service "$service" --tunlion "$PWD/bin/tunlion" --backend-py "$MESH_PY" --backend-dir "$PWD/backend")
prev=(); [ -x "$PWD/bin-prev/tunlion" ] && prev=(--previous-tunlion "$PWD/bin-prev/tunlion" --require-previous)
run() { sudo env "PATH=$PATH" RULEBOOK_UID="$(id -u)" RULEBOOK_DIAG="$PWD/mesh-out/diag" RULEBOOK_L3="${RULEBOOK_L3:-kernel}" python3 -m "$@"; }
rc=0; parts=()
for n in "${names[@]}"; do
  part="mesh-out/part-$lane-$n.json"
  run proofs.rulebook.run --journey "$n" "${args[@]}" "${prev[@]}" --lane "$lane" --out "$part" || rc=1
  [ -f "$part" ] || { echo "::error::journey $n wrote no result"; rc=1; continue; }
  parts+=("$part")
done
sudo chown -R "$(id -u):$(id -g)" mesh-out
if [ "${#parts[@]}" -gt 0 ]; then
  python3 scripts/ci_shards.py merge-journeys "mesh-out/journeys-$lane-$shard.json" "$lane" "${parts[@]}" || rc=1
  rm -f "${parts[@]}"
fi
exit $rc
