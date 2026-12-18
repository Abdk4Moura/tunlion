#!/usr/bin/env bash
# Tunlion — rung-1 DIRECT CLI<->CLI transport gates (TUNLION_DIRECT=1).
#
# OPT-IN. These exercise the additive QUIC transport (docs/design-direct-cli-
# transport.md realized over quinn). They are SEPARATE from gates.sh and never
# run by default — the direct path is gated behind TUNLION_DIRECT.
#
# THREE gates (the negative-auth one is the security claim):
#   1. direct-connect : two known-device CLIs (TUNLION_DIRECT=1) connect over
#                       QUIC (route: direct-quic, NOT relayed/webrtc) + byte-exact.
#   2. NEGATIVE auth   : a peer with the WRONG pair secret cannot establish —
#                       the keying-material MAC fails, peer rejected, ZERO bytes
#                       (and the WebRTC fallback also can't auto-accept it).
#   3. fallback        : direct blocked (TUNLION_DIRECT_TEST_BLOCK=1) and
#                       hole-punching off (TUNLION_HOLEPUNCH=0) → WebRTC
#                       fallback still completes the transfer with the flag ON.
#                       Before hole-punching was on by default the block alone
#                       made every QUIC path fail; now the punched path, raced
#                       beside rung 1, would win on a host whose STUN view
#                       reaches itself, so the gate turns it off to keep testing
#                       the fallback it exists for (relay-quic-gates P1 covers
#                       the punched path).
#
# Port 8098 ONLY for the fixture backend. Run from cli/:
#   ./tests/transport-gates.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="$CLI_DIR/target/release/tunlion"
PORT="${TUNLION_TEST_PORT:-8098}"          # 8098 ONLY (task constraint)
SERVER="http://127.0.0.1:$PORT"
WORK="$(mktemp -d /tmp/wt-transport-gates.XXXXXX)"
PYV="${TUNLION_TEST_VENV:-python3}"

PASS=0; FAIL=0; FAILED=""
say()  { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
ok()   { echo "PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED|$1"; }
hashof() { sha256sum "$1" | cut -d' ' -f1; }
pids=()
cleanup() {
  backend_stop "${BACKEND_PID:-}"
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null; done
  [ -n "${OWN_BACKEND:-}" ] && kill "$OWN_BACKEND" 2>/dev/null
}
trap cleanup EXIT

# ---- own fixture backend on 8098 -------------------------------------------
for pid in $(ss -tlnp 2>/dev/null | grep ":$PORT " | grep -oP 'pid=\K[0-9]+' | sort -u); do kill "$pid" 2>/dev/null; done
sleep 1
backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  PORT="$PORT" FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
OWN_BACKEND=$BACKEND_PID
for _ in $(seq 1 40); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; tail "$WORK/backend.log"; exit 2; }
# whoami must exist (we added it for candidate gathering)
curl -fsS "$SERVER/api/whoami" | grep -q '"ip"' || { echo "no /api/whoami"; exit 2; }

[ -x "$BIN" ] || { echo "build first: cargo build --release"; exit 2; }

# ---- payloads --------------------------------------------------------------
SMALL="$WORK/small.bin"; head -c 200000 /dev/urandom >"$SMALL"; H_SMALL=$(hashof "$SMALL")
BIG="$WORK/big.bin";     head -c 5000000 /dev/urandom >"$BIG";  H_BIG=$(hashof "$BIG")

# ---- pair two devices (A<->B), each stores the other's secret --------------
# Reuse the shipped --remember handshake over a code; this is the prerequisite
# for the known-device direct path. WebRTC (flag OFF) for the pairing itself.
DA="$WORK/devA"; DB="$WORK/devB"; DDROP="$WORK/drop"; mkdir -p "$DA" "$DB" "$DDROP"
pair() {
  # `tunlion add` without --for is INTERACTIVE and refuses automation outright:
  #   "add is interactive (it needs consent on both ends). For automation,
  #    create a bounded invitation instead: tunlion add --for device"
  # and `send/receive --remember` silently stores nothing (#256), which is why
  # this gate's original setup produced two unpaired stores while reporting a
  # successful transfer. The invitation flow is the supported non-interactive
  # ceremony; the owner's daemon must be UP or `join` only times out.
  # `add --for` needs an owner identity ("no identity. Run `tunlion init` first").
  env TUNLION_CONFIG_DIR="$DA" "$BIN" setup --posture files --primary-device --name boxa --phrase-out "$DA.rec.txt" --yes \
      >"$WORK/pair-a-init.log" 2>&1 || { echo "init failed"; cat "$WORK/pair-a-init.log"; return 1; }
  env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" up --dir "$DDROP" \
      >"$WORK/pair-a-daemon.log" 2>&1 &
  PAIR_DAEMON=$!
  sleep 3
  env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for boxb \
      --out "$WORK/inv.txt" --yes >"$WORK/pair-a.log" 2>&1
  env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" join --invite-file "$WORK/inv.txt" \
      --name boxb --no-interactive >"$WORK/pair-b.log" 2>&1
  kill "$PAIR_DAEMON" 2>/dev/null; sleep 2
  # boxa sends to boxb's daemon on an owner grant of files in boxb's store.
  access_allow "$DB" "$DA" files >"$WORK/pair-grant.log" 2>&1 \
    || { echo "files grant on boxb failed"; cat "$WORK/pair-grant.log"; return 1; }
}
say "setup: pairing A<->B (bounded invitation + join)"
pair
if TUNLION_CONFIG_DIR="$DA" "$BIN" devices 2>/dev/null | grep -q 'boxb' \
   && [ -s "$DB/devices.json" ]; then
  ok "paired (A knows boxb by name)"
else
  bad "pairing setup"; tail -n 5 "$WORK/pair-a.log" "$WORK/pair-b.log"
  echo "RESULT: $PASS passed, $FAIL failed"; exit 1
fi

# ===========================================================================
say "GATE 1: direct-connect (TUNLION_DIRECT=1) — route: direct-quic + byte-exact"
DG="$WORK/g1drop"; mkdir -p "$DG"
# -v on both ends: the "DIRECT-CONNECT ok (route: ...)" marker is a DEBUG
# (direct-connect diagnostic) line; the user-facing route label is "route:" on
# its own. The transfer itself is verbosity-independent.
TUNLION_CONFIG_DIR="$DB" timeout 60 "$BIN" -v up --dir "$DG" --server "$SERVER" >"$WORK/g1-up.log" 2>&1 &
UP=$!; pids+=($UP); sleep 3
G1=0
TUNLION_CONFIG_DIR="$DA" timeout 60 "$BIN" -v send "$BIG" --to boxb --server "$SERVER" >"$WORK/g1-send.log" 2>&1 || G1=1
sleep 1; kill $UP 2>/dev/null; wait $UP 2>/dev/null
GOT="$DG/big.bin"
if [ $G1 -eq 0 ] \
   && [ -f "$GOT" ] && [ "$(hashof "$GOT")" = "$H_BIG" ] \
   && grep -hq "DIRECT-CONNECT ok (route: direct-quic)" "$WORK/g1-send.log" "$WORK/g1-up.log" \
   && ! grep -hq "route: relayed" "$WORK/g1-send.log" "$WORK/g1-up.log"; then
  echo "  marker: $(grep -h 'DIRECT-CONNECT ok' "$WORK/g1-send.log" "$WORK/g1-up.log" | head -1)"
  echo "  bytes:  $(stat -c%s "$GOT") / $(stat -c%s "$BIG")  hash-match"
  ok "GATE 1 direct-connect over QUIC, byte-exact"
else
  bad "GATE 1 direct-connect"
  echo "  G1=$G1 got=$([ -f "$GOT" ] && hashof "$GOT") want=$H_BIG"
  grep -h "DIRECT-\|route:" "$WORK/g1-send.log" "$WORK/g1-up.log" | head
  tail -n 4 "$WORK/g1-send.log" "$WORK/g1-up.log"
fi

# ===========================================================================
say "GATE 2: NEGATIVE auth — WRONG pair secret => no transfer, no trust"
# The direct-auth MAC primitive (wrong secret -> wrong transport_key -> wrong
# auth_tag -> ct_eq fail -> DIRECT-AUTH-FAIL) is proven deterministically by the
# `auth_tags_directional_and_secret_bound` unit test in src/direct.rs. THIS gate
# is the END-TO-END property: a peer holding the WRONG stored secret transfers
# ZERO bytes and is NEVER trusted. A wrong secret derives a DIFFERENT known-device
# rendezvous AND a failing MAC/pair-proof, so the attacker can neither meet nor
# authenticate on EITHER transport — both defenses point the same way, which is
# why DIRECT-AUTH-FAIL may not even appear (the peers never reach the handshake).
# The contrast with GATE 1 — same machinery, CORRECT secret, full byte-exact
# transfer — is what makes BYTES=0 here meaningful rather than incidental.
DBX="$WORK/devBwrong"; cp -r "$DB" "$DBX"
"$PYV" - "$DBX/devices.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p))
for e in d:
    if e.get("name")=="boxa":
        # flip every hex nibble -> a valid-length but WRONG 64-hex secret
        e["secret"]="".join("0" if c!="0" else "f" for c in e["secret"])[:64]
json.dump(d,open(p,"w"))
print("tampered boxa secret")
PY
DG2="$WORK/g2drop"; mkdir -p "$DG2"
# B (wrong secret) receives; no -y, stdin from /dev/null => untrusted offer declined.
TUNLION_CONFIG_DIR="$DBX" TUNLION_REJOIN_SECS=4 timeout 45 \
  "$BIN" up --dir "$DG2" --server "$SERVER" </dev/null >"$WORK/g2-recv.log" 2>&1 &
RP=$!; pids+=($RP); sleep 3
# A (correct secret) tries to send.
TUNLION_CONFIG_DIR="$DA" timeout 25 \
  "$BIN" send "$SMALL" --to boxb --server "$SERVER" </dev/null >"$WORK/g2-send.log" 2>&1
sleep 2; kill $RP 2>/dev/null; wait $RP 2>/dev/null
# zero bytes: no completed file in the drop dir
BYTES=0; [ -f "$DG2/small.bin" ] && BYTES=$(stat -c%s "$DG2/small.bin" 2>/dev/null || echo 0)
# PASS iff zero bytes delivered AND the receiver never trusted the wrong-secret
# sender. (DIRECT-AUTH-FAIL is printed as bonus evidence when present, but is NOT
# required — see the header note; the MAC primitive is unit-tested separately.)
if [ "$BYTES" = "0" ] && ! grep -hq "identity verified" "$WORK/g2-recv.log"; then
  if grep -hq "DIRECT-AUTH-FAIL" "$WORK/g2-send.log" "$WORK/g2-recv.log"; then
    echo "  marker: $(grep -h 'DIRECT-AUTH-FAIL' "$WORK/g2-send.log" "$WORK/g2-recv.log" | head -1)"
  fi
  echo "  bytes delivered: $BYTES (zero); receiver never trusted the wrong-secret peer"
  ok "GATE 2 negative-auth: wrong secret -> zero bytes, no trust"
else
  bad "GATE 2 negative-auth"
  echo "  bytes=$BYTES (expected 0); trusted=$(grep -hq 'identity verified' "$WORK/g2-recv.log" && echo YES-SECURITY-HOLE || echo no)"
  grep -h "DIRECT-\|identity\|verified\|MAC" "$WORK/g2-send.log" "$WORK/g2-recv.log" | head
fi

# ===========================================================================
say "GATE 3: fallback — direct blocked (flag ON) -> WebRTC still transfers"
DG3="$WORK/g3drop"; mkdir -p "$DG3"
TUNLION_CONFIG_DIR="$DB" TUNLION_DIRECT_TEST_BLOCK=1 TUNLION_HOLEPUNCH=0 timeout 90 \
  "$BIN" up --dir "$DG3" --server "$SERVER" >"$WORK/g3-up.log" 2>&1 &
UP=$!; pids+=($UP); sleep 3
G3=0
TUNLION_CONFIG_DIR="$DA" TUNLION_DIRECT_TEST_BLOCK=1 TUNLION_HOLEPUNCH=0 timeout 75 \
  "$BIN" send "$BIG" --to boxb --server "$SERVER" >"$WORK/g3-send.log" 2>&1 || G3=1
sleep 1; kill $UP 2>/dev/null; wait $UP 2>/dev/null
GOT3="$DG3/big.bin"
if [ $G3 -eq 0 ] && [ -f "$GOT3" ] && [ "$(hashof "$GOT3")" = "$H_BIG" ] \
   && grep -hq "DIRECT-FALLBACK\|DIRECT-BLOCKED" "$WORK/g3-send.log" "$WORK/g3-up.log" \
   && ! grep -hq "DIRECT-CONNECT ok" "$WORK/g3-send.log" "$WORK/g3-up.log"; then
  echo "  marker: $(grep -h 'DIRECT-FALLBACK\|DIRECT-BLOCKED' "$WORK/g3-send.log" "$WORK/g3-up.log" | head -1)"
  echo "  route:  $(grep -h 'route:' "$WORK/g3-up.log" "$WORK/g3-send.log" | head -1)"
  ok "GATE 3 fallback to WebRTC completed byte-exact"
else
  bad "GATE 3 fallback"
  echo "  G3=$G3 got=$([ -f "$GOT3" ] && hashof "$GOT3") want=$H_BIG"
  grep -h "DIRECT-\|route:" "$WORK/g3-send.log" "$WORK/g3-up.log" | head
  tail -n 4 "$WORK/g3-send.log" "$WORK/g3-up.log"
fi

echo
echo "================ RESULT: $PASS passed, $FAIL failed ================"
[ -n "$FAILED" ] && echo "failed:${FAILED//|/ }"
echo "logs + work dir: $WORK"
[ $FAIL -eq 0 ]
