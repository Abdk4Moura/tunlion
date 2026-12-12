#!/usr/bin/env bash
# Dry-run contract for browser-deploy.sh: the plan must name the rollback
# tag, the pinned pull, the api-only recreate, the health gate, and the
# Pages deploy, and must not execute docker/curl/wrangler for real.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="$(PAGES_PROJECT=test PREV_FRONTEND_DIST=/prev/dist bash "$here/browser-deploy.sh" abcdef1234567890 --dry-run 2>&1)"
echo "$out"
grep -q "tunlion-api-rollback-" <<<"$out"
grep -q "docker pull ghcr.io/abdk4moura/filament-api:abcdef1234567890" <<<"$out"
grep -q "up -d --no-deps api" <<<"$out"
grep -q "healthcheck https://api.filament.autumated.com/api/health" <<<"$out"
grep -q "wrangler pages deploy" <<<"$out"
grep -q "dry_run=1" <<<"$out"
if grep -Eq 'api\.filament.*health.*attempt 12.*rollback complete' <<<"$out"; then
  echo "unexpected forced rollback in dry-run" >&2; exit 1
fi
echo "browser-deploy dry-run: PASS"
