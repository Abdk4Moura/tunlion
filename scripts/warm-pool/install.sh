#!/usr/bin/env bash
# Install the warm pool manager on the owner box from this checkout.
#
#   scripts/warm-pool/install.sh          copy the code, install the unit
#   systemctl enable --now tunlion-warm-pool
#
# Copies only the files the manager and the runners need into
# /root/warm-pool/app, so a later checkout or branch switch in the repo never
# changes the running service under it. Re-run after pulling a change.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$here/../.." && pwd)
app=${WARM_POOL_DIR:-/root/warm-pool}/app
mkdir -p "$app/scripts/warm-pool"
install -m 0755 "$here/pool.py" "$here/runner.sh" "$here/fast_lane_exec.py" "$here/bench.py" "$app/scripts/warm-pool/"
install -m 0644 "$src/scripts/fast_lane_plan.py" "$src/scripts/ci_changes.py" "$app/scripts/"
install -m 0644 "$src/deploy/warm-pool/tunlion-warm-pool.service" /etc/systemd/system/tunlion-warm-pool.service
systemctl daemon-reload
echo "installed to $app; start with: systemctl enable --now tunlion-warm-pool"
