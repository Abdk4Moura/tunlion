#!/usr/bin/env bash
# Install the repository tooling on an Ubuntu 24.04 GitHub runner:
# nfpm (pinned and checksummed), apt-ftparchive, createrepo_c, rpmsign.
# The AWS CLI v2 is preinstalled on the runner image.
set -euo pipefail
NFPM_VERSION=2.41.1
NFPM_SHA256=0a188f8bcf4ba4ba6414a514bc1f1d59f5cc92ba86160462d7aa7dab5930d327
sudo apt-get update -qq
sudo apt-get install -y -qq apt-utils createrepo-c rpm gnupg xz-utils file >/dev/null
tmp="$(mktemp -d)"
curl -fsSL -o "$tmp/nfpm.deb" \
  "https://github.com/goreleaser/nfpm/releases/download/v${NFPM_VERSION}/nfpm_${NFPM_VERSION}_amd64.deb"
echo "$NFPM_SHA256  $tmp/nfpm.deb" | sha256sum -c -
sudo dpkg -i "$tmp/nfpm.deb" >/dev/null
rm -rf "$tmp"
nfpm --version | grep -i version | head -n 1 || true
createrepo_c --version
rpmsign --version 2>/dev/null || rpm --version
aws --version
