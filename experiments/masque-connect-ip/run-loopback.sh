#!/bin/bash
# Loopback interop: the prototype server against connect-ip-go. No root, no netns.
# usage: run-loopback.sh <hybrid-only|hybrid-first|classical>
set -euo pipefail
kx=${1:?kx}
T=/var/tmp/masque/target/debug/masque-proto
C=/var/tmp/masque/bin/masque-goclient
coproc SRV { exec "$T" --kx "$kx"; }
trap 'kill "$SRV_PID" 2>/dev/null || true' EXIT
read -r -t 60 line <&"${SRV[0]}"                    # blocks until the server prints ready
echo "$line"
get() { sed -E "s/.*(^| )$1=([^ ]*).*/\2/" <<<"$line"; }
timeout 60 "$C" -quic "$(get quic)" -ctl "$(get ctl)" -spki "$(get spki_sha256)" -own "$(get own)"
