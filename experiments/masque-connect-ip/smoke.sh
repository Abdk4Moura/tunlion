#!/bin/bash
# Loopback smoke of the per-run contract: one run of each phase, no namespaces.
set -euo pipefail
B=/var/tmp/masque/bin/masque-bench.new
O=/var/tmp/masque/out/smoke
mkdir -p $O
coproc S { exec $B serve 127.0.0.1:4433; }
trap 'kill $S_PID 2>/dev/null || true' EXIT
read -r l <&"${S[0]}"
$B run 127.0.0.1:4433 connect-ip flood 1 $O/cip-flood.json >/dev/null
$B run 127.0.0.1:4433 quinn flood 1 $O/quinn-flood.json >/dev/null
$B run 127.0.0.1:4433 quinn stream 1 $O/quinn-stream.json >/dev/null
$B run 127.0.0.1:4433 connect-ip ping 1 $O/cip-ping.json >/dev/null
$B run 127.0.0.1:4433 quinn ping 1 $O/quinn-ping.json >/dev/null
echo done
