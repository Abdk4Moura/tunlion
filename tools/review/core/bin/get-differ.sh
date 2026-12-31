#!/usr/bin/env bash
# Install the pinned odiff (MIT) beside the core. Needs npm.
set -euo pipefail
cd "$(dirname "$0")"
npm install --no-audit --no-fund --no-save --no-package-lock --prefix . odiff-bin@4.5.1
./node_modules/.bin/odiff --version
