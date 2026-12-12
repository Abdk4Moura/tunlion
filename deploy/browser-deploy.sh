#!/usr/bin/env bash
# Beta deploy for the signaling api + web frontend (the #1260/#1261 pair).
#
# Manual-only, owner-run on the droplet. NOT wired into CI and never run by
# lanes. Backend: pull the CI-built GHCR api image for a pinned git SHA,
# recreate ONLY the api service, health-gate it, and roll back to the
# previously running image on any failure. Frontend: deploy a built dist
# to Cloudflare Pages and re-deploy the previous dist on failure.
#
# Usage:
#   deploy/browser-deploy.sh <git-sha> [--dry-run] [--backend-only] [--frontend-only]
#
# Environment:
#   DEPLOY_PATH       droplet checkout (default /opt/tunlion)
#   HEALTH_URL        api health endpoint (default https://api.filament.autumated.com/api/health)
#   FRONTEND_URL      pages site root (default https://tunlion.autumated.com/)
#   PAGES_PROJECT     Cloudflare Pages project name (required unless --backend-only)
#   FRONTEND_DIST     prebuilt dist dir (default: build from frontend/)
#   PREV_FRONTEND_DIST previous dist to redeploy on rollback (required unless --backend-only)
#   VITE_TUNLION_API  api origin baked into a fresh frontend build
#                     (default https://api.filament.autumated.com)
set -euo pipefail

SHA="${1:-}"
DRY_RUN=0; BACKEND_ONLY=0; FRONTEND_ONLY=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY_RUN=1 ;;
    --backend-only) BACKEND_ONLY=1 ;;
    --frontend-only) FRONTEND_ONLY=1 ;;
  esac
done
[ -n "$SHA" ] && [ "${SHA#--}" = "$SHA" ] || { echo "usage: browser-deploy.sh <git-sha> [--dry-run] [--backend-only] [--frontend-only]" >&2; exit 2; }

DEPLOY_PATH="${DEPLOY_PATH:-/opt/tunlion}"
HEALTH_URL="${HEALTH_URL:-https://api.filament.autumated.com/api/health}"
FRONTEND_URL="${FRONTEND_URL:-https://tunlion.autumated.com/}"
IMAGE="ghcr.io/abdk4moura/filament-api"
ROLLBACK_TAG="tunlion-api-rollback-$(date +%s)-${SHA:0:12}"
FLIPPED=0
FRONTEND_DEPLOYED=0

run() {
  if [ "$DRY_RUN" = 1 ]; then printf '+ %s\n' "$*"; else "$@"; fi
}

health() {
  # Bounded deploy health gate (operational check, not a product retry):
  # 12 tries, 5s apart, then the caller rolls back.
  local i
  for i in $(seq 1 12); do
    if [ "$DRY_RUN" = 1 ]; then echo "+ healthcheck $HEALTH_URL (attempt $i)"; return 0; fi
    if curl -fsS --max-time 10 "$HEALTH_URL" >/dev/null 2>&1; then return 0; fi
    sleep 5
  done
  return 1
}

rollback() {
  echo "browser-deploy: rolling back (api -> $ROLLBACK_TAG)" >&2
  run docker tag "$ROLLBACK_TAG" "$IMAGE:latest"
  run docker compose -f "$DEPLOY_PATH/deploy/docker-compose.yml" up -d --no-deps api
  if [ "$FRONTEND_DEPLOYED" = 1 ] && [ -n "${PREV_FRONTEND_DIST:-}" ]; then
    run wrangler pages deploy "$PREV_FRONTEND_DIST" --project-name "${PAGES_PROJECT:?}" --commit-dirty=true --branch main
  fi
  health || { echo "browser-deploy: rollback health FAILED, manual intervention required" >&2; return 1; }
  echo "browser-deploy: rollback complete" >&2
}

on_failure() {
  local rc=$?
  if [ "$FLIPPED" = 1 ] || [ "$FRONTEND_DEPLOYED" = 1 ]; then
    rollback || true
  fi
  exit "$rc"
}
trap on_failure ERR

if [ "$DRY_RUN" = 0 ]; then
  command -v docker >/dev/null || { echo "browser-deploy: docker not found" >&2; exit 1; }
  [ -f "$DEPLOY_PATH/deploy/docker-compose.yml" ] || { echo "browser-deploy: compose file missing at $DEPLOY_PATH/deploy" >&2; exit 1; }
  [ -f "$DEPLOY_PATH/deploy/.env" ] || { echo "browser-deploy: deploy/.env missing" >&2; exit 1; }
  if [ "$BACKEND_ONLY" = 0 ]; then
    command -v wrangler >/dev/null || { echo "browser-deploy: wrangler not found (frontend deploy needs it, or pass --backend-only)" >&2; exit 1; }
    [ -n "${PAGES_PROJECT:-}" ] || { echo "browser-deploy: PAGES_PROJECT unset" >&2; exit 1; }
    [ -n "${PREV_FRONTEND_DIST:-}" ] || { echo "browser-deploy: PREV_FRONTEND_DIST unset (rollback target required)" >&2; exit 1; }
  fi
fi

# --- backend: pin, pull, recreate only api, health-gate --------------------
if [ "$FRONTEND_ONLY" = 0 ]; then
  run git -C "$DEPLOY_PATH" fetch --depth=1 origin "$SHA"
  run git -C "$DEPLOY_PATH" checkout --detach "$SHA"
  # Snapshot the currently running image as the rollback target.
  run docker tag "$IMAGE:latest" "$ROLLBACK_TAG"
  run docker pull "$IMAGE:$SHA"
  run docker tag "$IMAGE:$SHA" "$IMAGE:latest"
  FLIPPED=1
  run docker compose -f "$DEPLOY_PATH/deploy/docker-compose.yml" up -d --no-deps api
  health
  echo "browser-deploy: api healthy at $IMAGE:$SHA (rollback tag $ROLLBACK_TAG)"
fi

# --- frontend: build (unless provided) and deploy to Pages ------------------
if [ "$BACKEND_ONLY" = 0 ]; then
  DIST="${FRONTEND_DIST:-}"
  if [ -z "$DIST" ]; then
    DIST="$DEPLOY_PATH/frontend/dist"
    if [ "$DRY_RUN" = 1 ]; then
      echo "+ (cd $DEPLOY_PATH/frontend && npm ci && VITE_TUNLION_API=${VITE_TUNLION_API:-https://api.filament.autumated.com} npm run build)"
    else
      (cd "$DEPLOY_PATH/frontend" && npm ci && VITE_TUNLION_API="${VITE_TUNLION_API:-https://api.filament.autumated.com}" npm run build)
    fi
  fi
  run wrangler pages deploy "$DIST" --project-name "${PAGES_PROJECT:-tunlion}" --commit-dirty=true --branch main
  FRONTEND_DEPLOYED=1
  if [ "$DRY_RUN" = 1 ]; then
    echo "+ frontcheck $FRONTEND_URL"
  else
    curl -fsSL --max-time 15 "$FRONTEND_URL" >/dev/null
  fi
  echo "browser-deploy: frontend deployed from $DIST"
fi

trap - ERR
echo "browser-deploy: done ($SHA) rollback-tag=$ROLLBACK_TAG dry_run=$DRY_RUN"
