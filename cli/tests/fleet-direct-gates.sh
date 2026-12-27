#!/usr/bin/env bash
# Two fleet daemons meet direct: an owner and an enrolled member, both on
# their defaults, hold a direct-QUIC link, and `reach` says so. Standalone,
# hermetic, loopback only (no sudo), fixture port 8217.
#
#   TUNLION_BIN=/path/to/tunlion ./fleet-direct-gates.sh
#
# Since the 2026-12-25 install no daemon pair in the fleet held a direct-QUIC
# link; every link was WebRTC. Siblings dial direct only when they meet on the
# fleet channel, named by the fleet secret. A device without the secret file
# (dovm joined the fresh mesh without one) or a daemon that started before
# the file existed (the owner's daemon, up before its first enrolment minted
# it) never joined that channel and met the others only on the mesh channel,
# where a link is WebRTC. The secret is now the mesh's own, derived by every
# enrolled member and written before the daemon's first subscription.
#
#   F1  The owner's daemon is up BEFORE the member enrols, and the member's
#       fleet secret file is removed before its daemon starts (both shapes
#       that met only on the mesh channel). Within 60 s the owner's daemon
#       holds a link to the member with route direct-quic and direct true,
#       and both daemons logged a DIRECT-CONNECT.
#   F2  `reach bravo --json` from the owner names the link's carrier:
#       data.carrier is "quic". A WebRTC link over a host-to-host pair has a
#       non-relayed route too, so the route alone never said which it was.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
case "$BIN" in /*) ;; *) BIN="$(pwd)/$BIN" ;; esac
PORT=${PORT:-8217}
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-fleetdirect.XXXXXX")"
DA="$WORK/alpha"
export TUNLION_SHUTDOWN_GRACE_MS=1500

source "$HERE/lib/fixture.sh"
source "$HERE/lib/wait_log.sh"
trap fixture_cleanup EXIT
KNOWN_RED_ALLOW=()

if grep -qiE "mingw|msys|cygwin|windows" <<<"$(uname -s)"; then
  echo "SKIP: the daemon control socket is unix only"; exit 0
fi

for n in alpha bravo; do mkdir -p "$WORK/home-$n" "$WORK/$n-drop"; done
export HOME="$WORK/home-alpha"

# The owner's daemon's links, one JSON object per line.
links_of() {
  "$PYV" -I - "$1/control.sock" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1])
s.sendall(b'{"op":"list-warm"}\n'); b = b""
while not b.endswith(b"\n"):
    c = s.recv(65536)
    if not c: break
    b += c
for l in json.loads(b).get("links", []):
    print(json.dumps({k: l.get(k) for k in ("name", "route", "direct")}))
PY
}
direct_to() { # $1 config dir, $2 peer name
  links_of "$1" 2>/dev/null | "$PYV" -I -c '
import json, sys
name = sys.argv[1]
sys.exit(0 if any((l := json.loads(x))["name"] == name and l["route"] == "direct-quic" and l["direct"] is True for x in sys.stdin) else 1)' "$2"
}

start_backend
init_owner "$DA"
env HOME="$WORK/home-alpha" TUNLION_CONFIG_DIR="$DA" TUNLION_LOG=debug "$BIN" --server "$SERVER" up --dir "$WORK/alpha-drop" >"$WORK/up-alpha.log" 2>&1 &
FIX_PIDS+=($!)
wait_log "$WORK/up-alpha.log" 1 "tunlion up" 30 || fixture_die "setup: the owner daemon never came up: $(tail -3 "$WORK/up-alpha.log" | tr '\n' ' ')"
enroll_delegate bravo
rm -f "$WORK/bravo/fleet.rv"
env HOME="$WORK/home-bravo" TUNLION_CONFIG_DIR="$WORK/bravo" TUNLION_LOG=debug "$BIN" --server "$SERVER" up --dir "$WORK/bravo-drop" >"$WORK/up-bravo.log" 2>&1 &
FIX_PIDS+=($!)

say "F1: owner and member, both on defaults, hold a direct-QUIC link"
# Each daemon logs its DIRECT-CONNECT when a direct link is up, and the
# owner its verdict when that link to bravo is Up; then the owner's link to
# bravo, as list-warm reports it, must be that link, not WebRTC.
got=1
if wait_log "$WORK/up-alpha.log" 1 '-> Up .*name="bravo".*route=direct-quic' 60 \
   && wait_log "$WORK/up-alpha.log" 1 "DIRECT-CONNECT ok" 5 \
   && wait_log "$WORK/up-bravo.log" 1 "DIRECT-CONNECT ok" 30 \
   && direct_to "$DA" bravo; then got=0; fi
if [ "$got" = 0 ]; then
  ok "F1: the owner's link to bravo is direct-quic, direct true, DIRECT-CONNECT on both ends"
else
  echo "-- alpha's links --"; links_of "$DA"
  echo "-- DIRECT-CONNECT: alpha $(grep -c 'DIRECT-CONNECT ok' "$WORK/up-alpha.log"), bravo $(grep -c 'DIRECT-CONNECT ok' "$WORK/up-bravo.log")"
  ls -l "$DA/fleet.rv" "$WORK/bravo/fleet.rv" 2>&1
  bad "F1: no direct-QUIC link between the owner and bravo"
fi

say "F2: reach names the link's carrier"
wait_log "$WORK/up-alpha.log" 1 "fleet device 'bravo' joined the mesh" 30 \
  || echo "(the owner never logged bravo joining; reach runs anyway)"
out=$(env HOME="$WORK/home-alpha" TUNLION_CONFIG_DIR="$DA" timeout 45 "$BIN" --server "$SERVER" reach bravo --json 2>/dev/null | tail -1)
if "$PYV" -I -c 'import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d.get("ok") is True and d["data"].get("carrier") == "quic" else 1)' "$out" 2>/dev/null; then
  ok "F2: reach bravo --json reports carrier quic"
else
  echo "-- reach --"; echo "$out"
  bad "F2: reach bravo --json does not report carrier quic"
fi

echo
echo "logs: $WORK"
echo "fleet-direct gates: $PASS passed, $FAIL failed${FAILED:+ ($FAILED)}"
[ "$FAIL" = 0 ]
