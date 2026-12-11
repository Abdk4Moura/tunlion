#!/usr/bin/env bash
# Install Playwright browsers and their system packages without
# `playwright install --with-deps`, whose own apt run has no retry and fails the
# whole step on one mirror hiccup ("Unable to locate package ...").
#
#   cd frontend && bash "$GITHUB_WORKSPACE/scripts/ci-playwright.sh" chromium [webkit]
#
# Playwright itself names the packages the browsers need on this machine
# (`install-deps --dry-run` lists the missing ones); they go through
# scripts/ci-apt.sh, which retries update and install, and then only the
# browser download is left to `playwright install`. Run it where Playwright is
# installed (the frontend directory after `npm ci`).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The dry run exits non-zero when packages are missing; the list is the point.
listing="$(npx playwright install-deps --dry-run "$@" 2>&1 || true)"
mapfile -t pkgs < <(printf '%s\n' "$listing" | awk '/^Missing system dependencies/ {on=1; next} on && /^[[:space:]]+[a-z0-9][a-z0-9.+-]*[[:space:]]*$/ {print $1}')

if [ "${#pkgs[@]}" -gt 0 ]; then
  echo "playwright: ${#pkgs[@]} system packages to install"
  bash "$here/ci-apt.sh" "${pkgs[@]}"
elif printf '%s\n' "$listing" | grep -q "^Missing system dependencies"; then
  echo "::error::playwright listed missing system packages but none could be read from its output"
  printf '%s\n' "$listing" | head -20
  exit 1
fi

npx playwright install "$@"
