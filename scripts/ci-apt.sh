#!/usr/bin/env bash
# Install apt packages on a CI runner, tolerating a flaky mirror.
#
#   bash "$GITHUB_WORKSPACE/scripts/ci-apt.sh" PACKAGE...
#
# Hosted runners sometimes answer `apt-get update` or an install with a
# mirror error ("Unable to locate package", exit 100) that a rerun clears.
# This retries the whole update + install up to CI_APT_TRIES times (default
# 3) with a growing pause (CI_APT_DELAY seconds times the attempt, default
# 10), and asks apt itself to retry each download. Packages that are already
# installed are skipped, so an image that has them pays nothing and a runner
# without sudo (a container) is not asked for it.
set -uo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: ci-apt.sh PACKAGE..." >&2
  exit 2
fi

missing=()
for pkg in "$@"; do
  dpkg -s "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
done
if [ "${#missing[@]}" -eq 0 ]; then
  exit 0
fi

SUDO=""
if [ "$(id -u)" != 0 ]; then
  SUDO="sudo -n"
fi
export DEBIAN_FRONTEND=noninteractive
opts=(-o Acquire::Retries=5 -o Acquire::http::Timeout=30 -o Dpkg::Lock::Timeout=120)
tries="${CI_APT_TRIES:-3}"
delay="${CI_APT_DELAY:-10}"

attempt=1
while :; do
  if $SUDO apt-get "${opts[@]}" update -qq && $SUDO apt-get "${opts[@]}" install -y -qq "${missing[@]}"; then
    exit 0
  fi
  if [ "$attempt" -ge "$tries" ]; then
    echo "::error::apt could not install ${missing[*]} after $tries tries"
    exit 1
  fi
  echo "apt failed (try $attempt of $tries), retrying in $((delay * attempt))s" >&2
  sleep "$((delay * attempt))"
  attempt=$((attempt + 1))
done
