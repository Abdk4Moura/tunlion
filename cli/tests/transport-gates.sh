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
#   2. NEGATIVE auth   : a sender that cannot prove a pairing with the
#                       receiver is refused with ZERO bytes and is never
#                       trusted (no MAC, no pair-proof, no WebRTC auto-accept).
#                         2a  the paired owner device itself, against a
#                             receiver store whose secret for it is flipped
#                         2b  a stranger: another owner's primary device that
#                             calls itself boxa and holds boxb's public record
#                             with a forged secret
#                         2c  a device of another mesh: enrolled by another
#                             owner (a valid certificate, the wrong owner key),
#                             also called boxa, same forged record
#                       Each case checks its forgery took effect first, so a
#                       store schema change fails the gate instead of making
#                       a case vacuous.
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
grep -q '"ip"' <<<"$(curl -fsS "$SERVER/api/whoami")" || { echo "no /api/whoami"; exit 2; }

[ -x "$BIN" ] || { echo "build first: cargo build --release"; exit 2; }

# ---- payloads --------------------------------------------------------------
SMALL="$WORK/small.bin"; head -c 200000 /dev/urandom >"$SMALL"; H_SMALL=$(hashof "$SMALL")
BIG="$WORK/big.bin";     head -c 5000000 /dev/urandom >"$BIG";  H_BIG=$(hashof "$BIG")

# ---- pair two devices (A<->B), each stores the other's secret --------------
# Reuse the shipped --remember handshake over a code; this is the prerequisite
# for the known-device direct path. WebRTC (flag OFF) for the pairing itself.
DA="$WORK/devA"; DB="$WORK/devB"; DDROP="$WORK/drop"; mkdir -p "$DA" "$DB" "$DDROP"
# daemon_up LOG FROM SECS: return once the daemon writing LOG says it is up
# ("tunlion up, ", printed after its control socket is bound), reading the
# lines after line FROM as they arrive; fail after SECS seconds.
daemon_up() {
  local log=$1 from=$2 secs=$3 line tfd tpid rc=1
  exec {tfd}< <(exec timeout "$secs" tail -n "+$((from + 1))" -F "$log" 2>/dev/null)
  tpid=$!
  while IFS= read -r line <&"$tfd"; do
    if [[ $line == *"tunlion up, "* ]]; then rc=0; break; fi
  done
  kill "$tpid" 2>/dev/null; exec {tfd}<&-
  return $rc
}
# stop_daemon PID: end it and return once it has exited.
stop_daemon() { kill "$1" 2>/dev/null; wait "$1" 2>/dev/null; return 0; }
# enrol OWNER_DIR OWNER_NAME JOINER_DIR JOINER_NAME: give OWNER_DIR a primary
# identity of its own, then enrol JOINER_DIR into its mesh through the bounded
# invitation ceremony.
enrol() {
  local od="$1" on="$2" jd="$3" jn="$4" tag="$2-$4"
  env TUNLION_CONFIG_DIR="$od" "$BIN" setup --posture files --primary-device --name "$on" --phrase-out "$od.rec.txt" --yes \
      >"$WORK/enrol-$tag-init.log" 2>&1 || { echo "init $on failed"; cat "$WORK/enrol-$tag-init.log"; return 1; }
  env TUNLION_CONFIG_DIR="$od" "$BIN" --server "$SERVER" up --dir "$DDROP" \
      >"$WORK/enrol-$tag-daemon.log" 2>&1 &
  local daemon=$!
  daemon_up "$WORK/enrol-$tag-daemon.log" 0 60 \
    || { echo "$on's daemon never said it was up"; tail -5 "$WORK/enrol-$tag-daemon.log"; stop_daemon "$daemon"; return 1; }
  env TUNLION_CONFIG_DIR="$od" "$BIN" --server "$SERVER" add --for "$jn" \
      --out "$WORK/inv-$tag.txt" --yes >"$WORK/enrol-$tag-add.log" 2>&1
  env TUNLION_CONFIG_DIR="$jd" "$BIN" --server "$SERVER" join --invite-file "$WORK/inv-$tag.txt" \
      --name "$jn" --no-interactive >"$WORK/enrol-$tag-join.log" 2>&1
  stop_daemon "$daemon"
}
pair() {
  # `tunlion add` without --for is INTERACTIVE and refuses automation outright:
  #   "add is interactive (it needs consent on both ends). For automation,
  #    create a bounded invitation instead: tunlion add --for device"
  # and `send/receive --remember` silently stores nothing (#256), which is why
  # this gate's original setup produced two unpaired stores while reporting a
  # successful transfer. The invitation flow is the supported non-interactive
  # ceremony; the owner's daemon must be UP or `join` only times out.
  enrol "$DA" boxa "$DB" boxb || return 1
  # boxa sends to boxb's daemon on an owner grant of files in boxb's store.
  access_allow "$DB" "$DA" files >"$WORK/pair-grant.log" 2>&1 \
    || { echo "files grant on boxb failed"; cat "$WORK/pair-grant.log"; return 1; }
}
say "setup: pairing A<->B (bounded invitation + join)"
pair
if grep -q 'boxb' <<<"$(TUNLION_CONFIG_DIR="$DA" "$BIN" devices 2>/dev/null)" \
   && [ -s "$DB/devices.json" ]; then
  ok "paired (A knows boxb by name)"
else
  bad "pairing setup"; tail -n 5 "$WORK/enrol-boxa-boxb-add.log" "$WORK/enrol-boxa-boxb-join.log"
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
say "GATE 2: NEGATIVE auth: no provable pairing => no transfer, no trust"
# The direct-auth MAC primitive (wrong secret -> wrong transport_key -> wrong
# auth_tag -> ct_eq fail -> DIRECT-AUTH-FAIL) is proven deterministically by the
# `auth_tags_directional_and_secret_bound` unit test in src/direct.rs. THIS gate
# is the END-TO-END property: a sender that cannot prove a pairing with the
# receiver transfers ZERO bytes and is NEVER trusted, whoever it claims to be
# and whatever certificate it holds. A wrong secret derives a DIFFERENT
# known-device rendezvous AND a failing MAC/pair-proof, so the peers may never
# reach the handshake; DIRECT-AUTH-FAIL is bonus evidence, not required.
# The contrast with GATE 1 (same machinery, CORRECT secret, byte-exact
# transfer) is what makes BYTES=0 here meaningful rather than incidental.
#
# Every forgery is checked before its case runs. The devices store is keyed by
# device key and names a record by its `label` field; an earlier version of
# this gate matched a `name` field that no longer exists, so its tamper changed
# nothing, the receiver held the CORRECT secret, and the gate failed on its own
# fixture.

# flip_secret DIR LABEL: rewrite the pair secret of the one record labelled
# LABEL in DIR's devices store to a valid-length but different 64-hex value.
flip_secret() {
  "$PYV" - "$1/devices.json" "$2" <<'PY'
import json,sys
p,label=sys.argv[1],sys.argv[2]; d=json.load(open(p))
hits=[e for e in d if e.get("label")==label]
if len(hits)!=1 or len(hits[0].get("secret",""))!=64:
    sys.exit("forgery not applied: %d record(s) labelled %s" % (len(hits), label))
old=hits[0]["secret"]
hits[0]["secret"]="".join("0" if c!="0" else "f" for c in old)[:64]
assert hits[0]["secret"]!=old
json.dump(d,open(p,"w"))
PY
}
# plant_record SRC LABEL DST: copy SRC's record for LABEL (its key and
# certificate, both public) into DST's store with a forged secret: all that a
# device which never paired with LABEL can know about it.
plant_record() {
  "$PYV" - "$1/devices.json" "$2" "$3/devices.json" <<'PY'
import json,os,sys
src,label,dst=sys.argv[1:4]
recs=[e for e in json.load(open(src)) if e.get("label")==label]
if len(recs)!=1:
    sys.exit("forgery not applied: no record labelled %s in the source" % label)
rec=dict(recs[0]); real=rec["secret"]
rec["secret"]="".join("0" if c!="0" else "f" for c in real)[:64]
assert rec["secret"]!=real
d=json.load(open(dst)) if os.path.exists(dst) else []
d=[e for e in d if e.get("label")!=label]+[rec]
json.dump(d,open(dst,"w"))
PY
  [ -f "$3/devices.format" ] || cp "$1/devices.format" "$3/devices.format"
}
# neg_case ID RECV_DIR SEND_DIR WHAT: RECV_DIR's daemon receives (no -y, stdin
# /dev/null, so an untrusted offer is declined) and SEND_DIR sends SMALL to
# boxb. PASS iff zero bytes landed and the receiver never verified, proved or
# admitted the sender.
neg_case() {
  local n="$1" rd="$2" sd="$3" what="$4" drop="$WORK/g2$1drop"
  mkdir -p "$drop"
  TUNLION_CONFIG_DIR="$rd" TUNLION_REJOIN_SECS=4 timeout 45 \
    "$BIN" -v up --dir "$drop" --server "$SERVER" </dev/null >"$WORK/g2$n-recv.log" 2>&1 &
  local rp=$!; pids+=($rp)
  # The send needs the receiver online: wait until it says it is up.
  if ! daemon_up "$WORK/g2$n-recv.log" 0 30; then
    stop_daemon "$rp"
    bad "GATE 2$n setup: the receiver never said it was up"; return
  fi
  TUNLION_CONFIG_DIR="$sd" timeout 25 \
    "$BIN" -v send "$SMALL" --to boxb --server "$SERVER" </dev/null >"$WORK/g2$n-send.log" 2>&1
  stop_daemon "$rp"
  local bytes=0 f
  for f in "$drop"/*; do [ -f "$f" ] && bytes=$((bytes + $(stat -c%s "$f"))); done
  local trusted=no
  grep -hqE "identity verified|identity proven|transfer-gate:.*allowed=true" "$WORK/g2$n-recv.log" && trusted=YES
  if [ "$bytes" = "0" ] && [ "$trusted" = "no" ]; then
    if grep -hq "DIRECT-AUTH-FAIL" "$WORK/g2$n-send.log" "$WORK/g2$n-recv.log"; then
      echo "  marker: $(grep -h 'DIRECT-AUTH-FAIL' "$WORK/g2$n-send.log" "$WORK/g2$n-recv.log" | head -1)"
    fi
    echo "  bytes delivered: 0; the receiver never trusted the sender"
    ok "GATE 2$n negative-auth: $what"
  else
    bad "GATE 2$n negative-auth: $what"
    echo "  bytes=$bytes (expected 0); trusted=$trusted"
    grep -hE "DIRECT-|identity|verified|transfer-gate|link opened" "$WORK/g2$n-send.log" "$WORK/g2$n-recv.log" | head
  fi
}

# 2a: the paired owner device, against a receiver whose secret for it is wrong.
DBX="$WORK/devBwrong"; cp -r "$DB" "$DBX"
if flip_secret "$DBX" boxa; then
  neg_case a "$DBX" "$DA" "paired device, the receiver holds a wrong secret -> zero bytes, no trust"
else
  bad "GATE 2a forgery not applied (devices store shape changed?)"
fi

# 2b: a stranger. Another owner's primary device that calls itself boxa and
# holds boxb's public record with a forged secret.
DC="$WORK/devC"; mkdir -p "$DC"
env TUNLION_CONFIG_DIR="$DC" "$BIN" setup --posture files --primary-device --name boxa --phrase-out "$DC.rec.txt" --yes \
  >"$WORK/g2b-init.log" 2>&1
if plant_record "$DA" boxb "$DC" \
   && grep -q boxb <<<"$(TUNLION_CONFIG_DIR="$DC" "$BIN" devices 2>/dev/null)"; then
  neg_case b "$DB" "$DC" "another owner's device with a forged record -> zero bytes, no trust"
else
  bad "GATE 2b forgery not applied (the stranger does not list boxb)"
fi

# 2c: a device of another mesh. Owner boxc enrols a device named boxa: its
# certificate is valid but chains to boxc's owner key, not to boxb's.
DO="$WORK/devOther"; DD="$WORK/devD"; mkdir -p "$DO" "$DD"
if enrol "$DO" boxc "$DD" boxa \
   && grep -q boxc <<<"$(TUNLION_CONFIG_DIR="$DD" "$BIN" devices 2>/dev/null)" \
   && plant_record "$DA" boxb "$DD" \
   && grep -q boxb <<<"$(TUNLION_CONFIG_DIR="$DD" "$BIN" devices 2>/dev/null)"; then
  neg_case c "$DB" "$DD" "a device enrolled in another mesh, forged record -> zero bytes, no trust"
else
  bad "GATE 2c setup (other mesh enrolment or forged record not in place)"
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
