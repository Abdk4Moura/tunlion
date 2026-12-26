#!/usr/bin/env bash
# Record: the L3 inbound filter, every arm, by running scripts/demo/access-filter.sh.
#
#   scripts/demo/recordings/access-filter.sh HOST_A HOST_B BIN OUT.cast
#
# Same arguments as the demo itself (see its header). One pane on the
# recording host, in the repo root, types the demo command; the demo drives
# both leases over `tunlion exec` and prints each arm as it goes: allowed,
# denied, the drop counters, the control arm. Its step 0 prints BIN's version
# and hash on both machines. Waits with no output are cut to IDLE seconds.
set -euo pipefail
HA=${1:?HOST_A}; HB=${2:?HOST_B}; BIN=${3:?BIN}; CAST=${4:?OUT.cast}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
COLS=${COLS:-140}
# shellcheck source=lib.sh
. "$here/lib.sh"

rig_start "scripts/demo/access-filter.sh: A = $HA, B = $HB"
quiet 0 "cd $repo && export HISTFILE=/dev/null && PS1='\\[\\e[1;33m\\]$\\[\\e[0m\\] ' && clear"
sleep 1

rec_start "$CAST"
say 0 "bash scripts/demo/access-filter.sh $HA $HB $BIN"
wait_for 0 '(every arm held|check\(s\) failed)' 900
wait_prompt 0 120
sleep 3
rec_stop "$CAST"
grep -q 'every arm held' <<<"$(shown 0)"
