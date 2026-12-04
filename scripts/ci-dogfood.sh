#!/usr/bin/env bash
# Drive one ci-dogfood run from this machine.
#
#   scripts/ci-dogfood.sh [--runner NAME] [--host NAME] [--ref BRANCH]
#
# What it does, in order:
#   1. dispatches .github/workflows/ci-dogfood.yml on `--ref`; the box joins
#      with the standing TUNLION_CI_AUTH_KEY secret into the group `ci`
#   2. waits until the box is online, then sends the payload over tunlion
#   3. waits for the bundle in the inbox, verifies its sha256, prints the result
#
# Requires: tunlion (this machine's daemon up, in the key's mesh), gh
# (authenticated), tar, sha256sum, and the owner's grants to group:ci: files
# from this machine, and files from group:ci to this machine for the bundle.
set -euo pipefail

RUNNER="ci-$(date +%Y%m%d-%H%M%S)"
# This machine's tunlion petname, not its hostname: the box sends the bundle to
# a tunlion device name. Override with --host.
HOST_NAME="dovm"
REF="$(git rev-parse --abbrev-ref HEAD)"
PAYLOAD_DIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    --runner) RUNNER="$2"; shift 2 ;;
    --host) HOST_NAME="$2"; shift 2 ;;
    --ref) REF="$2"; shift 2 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

cleanup() {
  [ -n "$PAYLOAD_DIR" ] && rm -rf "$PAYLOAD_DIR"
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
gh workflow run ci-dogfood.yml -R "$(repo)" --ref "$REF" \
  -f runner_name="$RUNNER" -f host_name="$HOST_NAME"

# The run id is the one thing a human needs when this stalls, and it takes a
# moment to appear. Print it now rather than only on failure.
RUN_URL=""
for i in $(seq 1 10); do
  sleep 2
  RUN_URL=$(gh run list -R "$(repo)" --workflow ci-dogfood.yml --limit 1 --json url --jq '.[0].url' 2>/dev/null || true)
  [ -n "$RUN_URL" ] && break
done
say "run: ${RUN_URL:-<could not resolve the run url>}"

# `devices --json` answering `online: false` is NOT "cannot send to it": a
# connected daemon that is not mid-transfer reports `status: idle`. The question
# a caller has is "can I reach it", which is exactly what `reach` answers.
# (docs/ci-ux.md keeps this as the case for a `wait <device>` verb.)
online() {
  tunlion reach "$RUNNER" --timeout 15 --json >/dev/null 2>&1
}

say "waiting for $RUNNER to come online (up to 15 min)"
deadline=$(( $(date +%s) + 900 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  if online; then
    say "$RUNNER is online"
    break
  fi
  sleep 5
done
if [ "$(date +%s)" -ge "$deadline" ]; then
  echo "the box never came online; check ${RUN_URL:-the workflow run}" >&2
  exit 6
fi

say "sending the payload"
tunlion send "$PAYLOAD_DIR/payload-$RUNNER.tar" --to "$RUNNER" --timeout 300 --json >/dev/null

say "waiting for the bundle in the inbox"
INBOX="${TUNLION_INBOX:-$HOME/Tunlion}"
deadline=$(( $(date +%s) + 900 ))
BUNDLE=""
while [ "$(date +%s)" -lt "$deadline" ]; do
  BUNDLE=$(find "$INBOX" -maxdepth 2 -type f -name 'bundle*.tar' -newermt '-20 minutes' -print -quit 2>/dev/null || true)
  [ -n "$BUNDLE" ] && break
  sleep 5
done
if [ -z "$BUNDLE" ]; then
  echo "no bundle arrived in $INBOX; check the workflow run" >&2
  exit 6
fi

say "verifying $BUNDLE"
OUT="$(mktemp -d)"
tar -xf "$BUNDLE" -C "$OUT"
( cd "$OUT" && sha256sum -c out.sha256 )
echo
cat "$OUT/build-info.txt"
say "verified: $BUNDLE"

echo "done: $RUNNER"
