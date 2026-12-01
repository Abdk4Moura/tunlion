#!/bin/sh
# The popover benchmark. A thin wrapper: popover_bench.py does the work and
# documents the contract.
#
#   desktop/scripts/popover-bench.sh --direct BIN --label NAME [--idle-tray TRAY] [--budget desktop/weight-budget.json]
#
# Common options: --cycles 20, --asks 3, --ask 3, --at X,Y, --out FILE.
# It never touches a real daemon: data comes from a fake `tunlion` fed from a
# fixture, state lives in a temp dir, autostart and notifications are off.
# Windows: run popover_bench.py with python directly (pip install psutil).
here=$(cd "$(dirname "$0")" && pwd)
exec "${PYTHON:-python3}" "$here/popover_bench.py" "$@"
