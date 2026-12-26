#!/usr/bin/env bash
# Drive one ci-dogfood run from this machine.
#
#   scripts/ci-dogfood.sh [--runner NAME] [--ref BRANCH]
#
# What it does, in order:
#   1. dispatches .github/workflows/ci-dogfood.yml on `--ref`; the box joins
#      with the standing TUNLION_CI_AUTH_KEY secret into the group `ci`
#   2. finds the box by the device ID its own run uploads (artifact
#      lease-identity-NAME), as the one device redeemed into `ci` with that ID;
#      a name is never trusted, the box chose it
#   3. sends the payload to that device key, then pulls the bundle back over
#      exec and verifies its sha256
#
# Requires: tunlion (this machine's daemon up, in the key's mesh), gh
# (authenticated), python3, tar, sha256sum, and the owner's grants from this
# machine to group:ci: shell and files.
set -euo pipefail

RUNNER="ci-$(date +%Y%m%d-%H%M%S)"
REF="$(git rev-parse --abbrev-ref HEAD)"
PAYLOAD_DIR=""
OUT=""
WORK_REMOTE=/home/runner/work/_temp/tunlion-work

while [ $# -gt 0 ]; do
  case "$1" in
    --runner) RUNNER="$2"; shift 2 ;;
    --ref) REF="$2"; shift 2 ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

cleanup() {
  [ -n "$PAYLOAD_DIR" ] && rm -rf "$PAYLOAD_DIR"
  [ -n "$OUT" ] && rm -rf "$OUT"
}
trap cleanup EXIT

repo() { gh repo view --json nameWithOwner -q .nameWithOwner; }

say() { printf '\n== %s\n' "$*"; }

say "building the payload"
PAYLOAD_DIR="$(mktemp -d)"
mkdir -p "$PAYLOAD_DIR/src"
cat > "$PAYLOAD_DIR/job.json" <<JSON
{
  "id": "$RUNNER",
  "cmd": ["sh", "build.sh"],
  "outputs": ["out.tar"],
  "timeout_s": 600
}
JSON
cat > "$PAYLOAD_DIR/build.sh" <<'SH'
set -eu
rustc --version > build-info.txt
uname -a >> build-info.txt
tar -cf out.tar build-info.txt
echo "built out.tar"
SH
tar -cf "$PAYLOAD_DIR/payload-$RUNNER.tar" -C "$PAYLOAD_DIR" job.json build.sh

say "dispatching ci-dogfood.yml on $REF"
gh workflow run ci-dogfood.yml -R "$(repo)" --ref "$REF" -f runner_name="$RUNNER"

# The run whose job is named for this runner: the one that will upload its
# device ID.
RUN_ID=""
for i in $(seq 1 30); do
  sleep 2
  for id in $(gh run list -R "$(repo)" --workflow ci-dogfood.yml --limit 5 --json databaseId --jq '.[].databaseId'); do
    if grep -qx "job on $RUNNER" <<<"$(gh api "repos/$(repo)/actions/runs/$id/jobs" --jq '.jobs[].name' 2>/dev/null)"; then
      RUN_ID=$id
      break 2
    fi
  done
done
[ -n "$RUN_ID" ] || { echo "could not find the run for $RUNNER" >&2; exit 6; }
say "run: https://github.com/$(repo)/actions/runs/$RUN_ID"

# The box's device key: the ID its run uploaded, matched against the devices
# redeemed under a live key into `ci` on this machine. Exactly one, or none.
device_key() {
  local art blob
  art=$(gh api "repos/$(repo)/actions/runs/$RUN_ID/artifacts" \
    --jq ".artifacts[] | select(.name == \"lease-identity-$RUNNER\") | .id" 2>/dev/null | head -n1)
  [ -n "$art" ] || return 1
  blob="$OUT/identity.zip"
  gh api "repos/$(repo)/actions/artifacts/$art/zip" > "$blob" 2>/dev/null || return 1
  tunlion join-keys --json | python3 -c '
import json, re, sys, time, zipfile
dev = zipfile.ZipFile(sys.argv[1]).read("device-id").decode().strip().lower()
if not re.fullmatch(r"[0-9a-f]{16,64}", dev):
    sys.exit(1)
hits = set()
for k in json.load(sys.stdin).get("keys", []):
    if "ci" not in k.get("groups", []) or k.get("revoked") or k.get("expired"):
        continue
    if k.get("expires") and k["expires"] <= time.time():
        continue
    hits.update(d for d in k.get("devices", []) if d.startswith(dev))
if len(hits) != 1:
    sys.exit(1)
print(hits.pop())
' "$blob"
}

OUT="$(mktemp -d)"
say "waiting for $RUNNER to join and serve (up to 15 min)"
KEY=""
deadline=$(( $(date +%s) + 900 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  if [ -z "$KEY" ]; then KEY=$(device_key || true); fi
  # A key member is reached only over this daemon's link, so the warm path
  # stays on (no TUNLION_NO_WARM_REUSE); the key is unique to this lease.
  if [ -n "$KEY" ] && tunlion exec "$KEY" -- true >/dev/null 2>&1; then
    break
  fi
  sleep 5
done
if [ -z "$KEY" ] || [ "$(date +%s)" -ge "$deadline" ]; then
  echo "the box never served; check run $RUN_ID" >&2
  exit 6
fi
say "$RUNNER is device ${KEY:0:16}"

say "sending the payload"
tunlion send "$PAYLOAD_DIR/payload-$RUNNER.tar" --to "$KEY" --timeout 300 --json >/dev/null

say "waiting for the bundle"
REMOTE=""
deadline=$(( $(date +%s) + 900 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  REMOTE=$(tunlion exec "$KEY" -- cat "$WORK_REMOTE/bundle.ready" 2>/dev/null || true)
  [ -n "$REMOTE" ] && break
  sleep 5
done
if [ -z "$REMOTE" ]; then
  echo "no bundle was ready; check run $RUN_ID" >&2
  exit 6
fi

say "pulling and verifying the bundle"
tunlion exec "$KEY" -- cat "$REMOTE" > "$OUT/bundle.tar"
tunlion exec "$KEY" -- touch "$WORK_REMOTE/bundle.pulled"
mkdir -p "$OUT/b"
tar -xf "$OUT/bundle.tar" -C "$OUT/b"
( cd "$OUT/b" && sha256sum -c out.sha256 )
echo
cat "$OUT/b/build-info.txt"
echo "done: $RUNNER"
