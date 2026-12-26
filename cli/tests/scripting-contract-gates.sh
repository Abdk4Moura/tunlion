#!/usr/bin/env bash
# Scripting-contract gates: what a blind DevOps tester scripting the launch
# candidate relied on, end to end against the real binary.
#
#   TUNLION_BIN=/path/to/tunlion bash cli/tests/scripting-contract-gates.sh
#
# Gates:
#   J1a  `send f --to B 2>&1 | head -1` (the reader leaves after one line):
#        exit 0 only when the file was delivered, byte for byte; any other
#        outcome is nonzero and nothing delivered. It exited 0 in 0.6 s with
#        nothing delivered.
#   J1b  the same with --json and stdout closed after one byte.
#   J2   `reach B --json` with no local daemon (a cold probe): ok and exit 0
#        agree, and the JSON says what the human line says: warm false, link
#        "cold", a connect time, and the path the probe took. It said
#        established true with route, addr and rtt all null.
#   J3a  `send --json` interrupted by SIGINT: exit 130 and ONE JSON failure
#        object on stdout, code "interrupted". It printed nothing.
#   J3b  the same for SIGTERM: exit 143.
#   J6   `send --json`: progress events (throttled, one final 100%) on stdout,
#        then the result line with the same keys as before.
#   J5   a send into a receiver whose disk is too small, with --json: exit 4,
#        error.reason "no_space", the receiver's sentence (with both sizes) in
#        error.message and in files[0].refusal. It said "failed (denied)".
#   K1   `receive -y --json` into a disk too small for the offer: exit 12
#        (local_resource, reason no_space) within seconds. It held the line
#        25 s and then blamed the sender: "unreachable", exit 6.
#   K2   `receive --json` with no tty and no -y: exit 2 (usage, reason
#        no_tty) naming -y, within seconds. It was the same exit 6 after 30 s.
#   K3   a corrupt devices.json: `devices`, `devices --json` and `send --to`
#        exit 2 naming the file, and nothing writes over it. It listed no
#        devices with exit 0 and `send --to` said "no such device" (3).
#   K5   an EMPTY devices.json or revoked-keys.json:
#        exit 2 (corrupt_state) naming the file, which stays as it was. An
#        empty devices.json listed "No devices yet." with exit 0 and an
#        empty revoked-keys.json silently dropped every revocation.
#   K4   `send --code --json`: the code arrives on stdout as an event line
#        first, then progress events, then the result object. It was on
#        stderr only.
#   K6   `add --for person --via code --json` with no terminal: the code is
#        the first stdout line, joining with it pairs, and the result line
#        says `"outcome":"paired"`. It refused for want of a terminal.
#   K6b  the same with `--for device` on an owner: a script signs nothing.
#        With the device's key expected (`--expect-key`, as the first run's
#        hint names it) the Enrol is queued: `"outcome":"queued"`, exit 17.
#        The owner confirms it with the phrase, and its devices then list it
#        as one of the owner's own (FLEET).
#   K6c  the same joined by a device with its own identity: never
#        `member` (`external`): nothing was certified.
#   K7   its stdin is a pipe that closes (the program showing the code went
#        away): add ends within seconds with one failure object.
#   K8   `add --allow shell --expires 10m --json` with no terminal is still
#        refused (exit 2): only `--for` codes are for a program.
#
# J5 mounts a small tmpfs, so it needs passwordless sudo (GitHub's ubuntu
# runners have it). Without it the script REFUSES (exit 2) rather than report
# a result it did not measure.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
# shellcheck source=cli/tests/lib/backend.sh
source "$HERE/lib/backend.sh"
# shellcheck source=cli/tests/lib/access.sh
source "$HERE/lib/access.sh"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
case "$BIN" in /*) ;; *) BIN="$(pwd)/$BIN" ;; esac
PORT=8147
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-scripting.XXXXXX")"
# A bounded teardown on interrupt, so J3 measures the JSON, not a long grace.
export TUNLION_SHUTDOWN_GRACE_MS=1500

PASS=0; FAIL=0; FAILED=""
say() { printf '\n\033[1m== scripting-contract gate %s ==\033[0m\n' "$*"; }
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); FAILED="$FAILED|$1"; }

MOUNTS=()
pids=()
cleanup() {
  backend_stop "${BACKEND_PID:-}"
  for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  for d in "$WORK"/cfg-*; do
    [ -d "$d" ] && TUNLION_CONFIG_DIR="$d" timeout 10 "$BIN" down -y >/dev/null 2>&1
  done
  for m in "${MOUNTS[@]:-}"; do [ -n "$m" ] && sudo -n umount -l "$m" 2>/dev/null; done
}
trap cleanup EXIT

[ -x "$BIN" ] || { echo "build first: (cd $CLI_DIR && cargo build --release)"; exit 2; }
sudo -n true 2>/dev/null || { echo "REFUSED: gate J5 mounts a tmpfs and needs passwordless sudo"; exit 2; }

for pid in $(ss -tlnp 2>/dev/null | grep ":$PORT " | grep -oP 'pid=\K[0-9]+' | sort -u); do kill "$pid" 2>/dev/null; done
sleep 1
backend_start "$CLI_DIR/../backend" "$PYV" "$WORK/backend.log" \
  PORT=$PORT FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
  FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
pids+=("$BACKEND_PID")
for _ in $(seq 1 30); do curl -fsS "$SERVER/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$SERVER/api/health" >/dev/null || { echo "no backend at $SERVER"; cat "$WORK/backend.log"; exit 2; }

# ================================================================ fixture ======
# Owner A; B joins A's fleet and runs a daemon. A sends as a one-shot, with NO
# daemon of its own (that is also J2's "local daemon down").
DA="$WORK/cfg-A"; DB="$WORK/cfg-B"; mkdir -p "$DA" "$DB"
A() { env TUNLION_CONFIG_DIR="$DA" "$@"; }
env TUNLION_CONFIG_DIR="$DA" "$BIN" setup --posture files --primary-device --name boxa --phrase-out "$DA.rec.txt" --yes >/dev/null 2>&1
env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" up --dir "$WORK/A-drop" >"$WORK/A-up.log" 2>&1 &
ADAEMON=$!; pids+=($ADAEMON)
sleep 3
env TUNLION_CONFIG_DIR="$DA" timeout 45 "$BIN" --server "$SERVER" add --for boxb --out "$WORK/inv.txt" --yes >"$WORK/add.log" 2>&1
env TUNLION_CONFIG_DIR="$DB" timeout 45 "$BIN" --server "$SERVER" join --invite-file "$WORK/inv.txt" --name boxb --no-interactive >"$WORK/join.log" 2>&1
kill "$ADAEMON" 2>/dev/null; sleep 2
if ! grep -q boxb <<<"$(TUNLION_CONFIG_DIR="$DA" "$BIN" devices 2>/dev/null)"; then
  echo "setup: boxb did not join"; tail -5 "$WORK/add.log" "$WORK/join.log"; exit 2
fi
# boxa sends to boxb's daemon on the owner's files grant on boxb (boxb joined
# boxa: it holds no store of its own to grant from).
access_grant "$DA" "$DA" "$DB" files >"$WORK/grant.log" 2>&1 \
  || { echo "setup: files grant on boxb failed"; cat "$WORK/grant.log"; exit 2; }
DROP="$WORK/B-drop"; mkdir -p "$DROP"
start_b() {
  env TUNLION_CONFIG_DIR="$DB" "$BIN" --server "$SERVER" up --dir "$1" >>"$WORK/B-up.log" 2>&1 &
  BDAEMON=$!; pids+=($BDAEMON)
  sleep 4
}
start_b "$DROP"

# A delivery check: the file landed under its name, byte-identical.
delivered() { [ -f "$DROP/$(basename "$1")" ] && cmp -s "$1" "$DROP/$(basename "$1")"; }

# ==================================================================== J1a ======
say "J1a: send 2>&1 | head -1 is truthful"
head -c 200000 /dev/urandom >"$WORK/pipetest.txt"
env TUNLION_CONFIG_DIR="$DA" timeout 120 "$BIN" --server "$SERVER" send "$WORK/pipetest.txt" --to boxb 2>&1 | head -1 >"$WORK/j1a.head"
rc=${PIPESTATUS[0]}
sleep 1
d=no; delivered "$WORK/pipetest.txt" && d=yes
echo "## rc=$rc delivered=$d first line: $(cat "$WORK/j1a.head")"
if { [ "$rc" = 0 ] && [ "$d" = yes ]; } || { [ "$rc" != 0 ] && [ "$rc" != 124 ] && [ "$d" = no ]; }; then
  ok "J1a: send through a closed pipe exits $rc and delivered=$d (0 only with the bytes on the far side)"
else
  bad "J1a: send through a closed pipe (rc=$rc delivered=$d)"
  tail -8 "$WORK/B-up.log"
fi

# ==================================================================== J1b ======
say "J1b: send --json | head -c 1 is truthful"
head -c 200000 /dev/urandom >"$WORK/pipejson.txt"
env TUNLION_CONFIG_DIR="$DA" timeout 120 "$BIN" --server "$SERVER" send "$WORK/pipejson.txt" --to boxb --json 2>"$WORK/j1b.err" | head -c 1 >/dev/null
rc=${PIPESTATUS[0]}
sleep 1
d=no; delivered "$WORK/pipejson.txt" && d=yes
echo "## rc=$rc delivered=$d"
if { [ "$rc" = 0 ] && [ "$d" = yes ]; } || { [ "$rc" != 0 ] && [ "$rc" != 124 ] && [ "$d" = no ]; }; then
  ok "J1b: send --json into a closed stdout exits $rc and delivered=$d"
else
  bad "J1b: send --json into a closed stdout (rc=$rc delivered=$d)"
  tail -5 "$WORK/j1b.err"
fi

# ===================================================================== J6 ======
# Progress events under --json (NDJSON before the result object). The result
# line's shape is pinned key by key, so a script that reads the last line reads
# exactly what it read before progress existed.
say "J6: send --json streams progress events, then the unchanged result line"
head -c 40000000 /dev/urandom >"$WORK/progress.bin"
t0=$(date +%s%N)
env TUNLION_CONFIG_DIR="$DA" timeout 120 "$BIN" --server "$SERVER" send "$WORK/progress.bin" --to boxb --json \
  >"$WORK/j6.json" 2>"$WORK/j6.err" </dev/null
rc=$?
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
echo "## rc=$rc in ${ms}ms, $(wc -l <"$WORK/j6.json") lines on stdout"; head -3 "$WORK/j6.json"; tail -1 "$WORK/j6.json"
if [ "$rc" = 0 ] && delivered "$WORK/progress.bin" && "$PYV" - "$WORK/j6.json" "$WORK/progress.bin" "$ms" <<'PY'
import hashlib, json, os, sys
raw = [l for l in open(sys.argv[1]) if l.strip()]
docs = [json.loads(l) for l in raw]
size = os.path.getsize(sys.argv[2]); ms = int(sys.argv[3])
events, res = docs[:-1], docs[-1]
assert events, "no progress event before the result"
for e in events:
    assert sorted(e) == ["bytes", "event", "file", "rate_bps", "total", "verb"], e
    assert e["event"] == "progress" and e["verb"] == "send" and "ok" not in e, e
    assert e["file"] == "progress.bin" and e["total"] == size, e
    assert isinstance(e["rate_bps"], int) and e["rate_bps"] >= 0, e
b = [e["bytes"] for e in events]
assert b == sorted(b), f"bytes went backwards: {b}"
assert b[-1] == size and b.count(size) == 1, f"one final 100% event: {b[-3:]}"
# At most 4 a second (plus the final line, plus one for a partial window).
assert len(events) <= ms // 250 + 2, f"{len(events)} events in {ms} ms"
# The result line: the same keys, in the same order, as before progress.
assert list(res) == ["bytes", "file", "files", "ok", "peer", "refusal", "sha256", "stored_name", "verb"], list(res)
assert list(res["files"][0]) == ["bytes", "declined", "delivered", "file", "refusal", "refused", "sha256", "stored_name"], res["files"][0]
want = hashlib.sha256(open(sys.argv[2], "rb").read()).hexdigest()
assert res["ok"] is True and res["verb"] == "send" and res["peer"] == "boxb", res
assert res["bytes"] == size and res["sha256"] == want and res["files"][0]["delivered"] is True, res
assert raw[-1].rstrip("\n") == json.dumps(res, separators=(",", ":")), "the result is one compact line"
print(f"## {len(events)} progress events in {ms} ms, then the result line")
PY
then
  ok "J6: send --json printed throttled progress events, one final 100% event, then the unchanged result line"
else
  bad "J6: send --json progress events (rc=$rc)"
  tail -5 "$WORK/j6.err"
fi

# ===================================================================== J2 ======
say "J2: reach --json with no local daemon"
env TUNLION_CONFIG_DIR="$DA" timeout 60 "$BIN" --server "$SERVER" reach boxb --json >"$WORK/j2.json" 2>"$WORK/j2.err"
rc=$?
echo "## rc=$rc"; cat "$WORK/j2.json"
if "$PYV" - "$WORK/j2.json" "$rc" <<'PY'
import json, sys
docs = [l for l in open(sys.argv[1]) if l.strip()]
assert len(docs) == 1, f"{len(docs)} documents"
d = json.loads(docs[0]); rc = int(sys.argv[2])
assert d["ok"] is (rc == 0), f"ok={d['ok']} but exit {rc}"
assert rc == 0, "B's daemon is up: the cold probe must connect"
assert d["warm"] is False and d["link"] == "cold", d
assert isinstance(d["connect_ms"], int) and d["connect_ms"] > 0, d
assert d["data"]["connect_ms"] == d["connect_ms"], d
assert d["data"]["route"] is not None, d["data"]
assert d["data"]["direct"] is (d["data"]["route"] != "relay"), d["data"]
assert d["data"]["rtt_ms"] is None, "an establish time is not an RTT"
PY
then
  ok "J2: a cold reach --json says cold, its connect time and its path, ok == (exit 0)"
else
  bad "J2: cold reach --json (rc=$rc)"
  tail -5 "$WORK/j2.err"
fi

# ===================================================================== J3 ======
# The send waits on stdin (a producer that never finishes), so the signal
# lands while the command is mid-work, every run.
j3() {  # $1 signal name, $2 expected exit
  local out="$WORK/j3-$1.json" rc
  ( sleep 60 ) | env TUNLION_CONFIG_DIR="$DA" timeout --preserve-status -s "$1" 4 \
      "$BIN" --server "$SERVER" send - --to boxb --json >"$out" 2>"$WORK/j3-$1.err"
  rc=${PIPESTATUS[1]}
  echo "## $1: rc=$rc stdout: $(cat "$out")"
  "$PYV" - "$out" "$rc" "$2" "SIG$1" <<'PY'
import json, sys
out, rc, want, sig = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
docs = [l for l in open(out) if l.strip()]
assert rc == want, f"exit {rc}, want {want}"
assert len(docs) == 1, f"{len(docs)} JSON documents on stdout"
d = json.loads(docs[0])
assert d["ok"] is False and d["verb"] == "send", d
assert d["error"]["code"] == "interrupted" and d["error"]["exit"] == want, d
assert d["error"]["signal"] == sig, d
PY
}
say "J3a: send --json interrupted by SIGINT"
if j3 INT 130; then ok "J3a: SIGINT under --json exits 130 with one failure object"; else bad "J3a: SIGINT under --json"; tail -3 "$WORK/j3-INT.err"; fi
say "J3b: send --json terminated by SIGTERM"
if j3 TERM 143; then ok "J3b: SIGTERM under --json exits 143 with one failure object"; else bad "J3b: SIGTERM under --json"; tail -3 "$WORK/j3-TERM.err"; fi

# ===================================================================== J5 ======
say "J5: a full receiver's typed reason reaches --json"
kill "$BDAEMON" 2>/dev/null; sleep 2
TINY="$WORK/tiny"; mkdir -p "$TINY"
sudo -n mount -t tmpfs -o "size=2m,uid=$(id -u),gid=$(id -g),mode=0700" tmpfs "$TINY" \
  || { echo "REFUSED: cannot mount a tmpfs at $TINY"; exit 2; }
MOUNTS+=("$TINY")
start_b "$TINY"
head -c 3000000 /dev/urandom >"$WORK/three.bin"
env TUNLION_CONFIG_DIR="$DA" timeout 120 "$BIN" --server "$SERVER" send "$WORK/three.bin" --to boxb --json >"$WORK/j5.json" 2>"$WORK/j5.err"
rc=$?
echo "## rc=$rc"; cat "$WORK/j5.json"
if "$PYV" - "$WORK/j5.json" "$rc" <<'PY'
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
# Progress event lines may come first; the result object is the one with ok.
assert all(l.get("event") == "progress" for l in lines[:-1]), lines[:-1]
docs = [l for l in lines if "event" not in l]
assert len(docs) == 1, f"{len(docs)} result objects"
d = docs[0]; rc = int(sys.argv[2])
assert rc == 4, f"exit {rc}"
assert d["ok"] is False and d["error"]["code"] == "denied" and d["error"]["exit"] == 4, d
assert d["error"].get("reason") == "no_space", d["error"]
msg = d["error"]["message"]
assert "out of disk space" in msg and "needs" in msg and "failed (denied)" not in msg, msg
f = d["files"][0]
assert f["refused"] is True and f["declined"] is False and f["delivered"] is False, f
assert f["refusal"]["reason"] == "no_space" and "needs" in f["refusal"]["message"], f
PY
then
  ok "J5: disk full under --json: exit 4, error.reason no_space, the receiver's sentence per file and at the top"
else
  bad "J5: disk-full reason in --json (rc=$rc)"
  tail -5 "$WORK/j5.err"; tail -5 "$WORK/B-up.log"
fi

# ===================================================================== K* ======
# The receiver tells the truth about itself, and state files are never "empty".
# The receivers below are fresh config dirs with no identity and no pairing,
# meeting the sender in an explicit room, so nothing auto-accepts.
kill "$BDAEMON" 2>/dev/null; sleep 2
since() { echo $(( $(date +%s) - $1 )); }

# One receive --json result object, checked against what the gate expects.
# $1 json file, $2 rc, $3 want exit, $4 want code, $5 want reason, $6 elapsed, $7 bound
check_recv() {
  "$PYV" - "$@" <<'PY'
import json, sys
out, rc, want, code, reason, took, bound = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5], int(sys.argv[6]), int(sys.argv[7])
docs = [l for l in open(out) if l.strip()]
assert rc == want, f"exit {rc}, want {want}"
assert len(docs) == 1, f"{len(docs)} documents"
d = json.loads(docs[0])
assert d["ok"] is (rc == 0) and d["verb"] == "receive", d
e = d["error"]
assert e["code"] == code and e["exit"] == want and e.get("reason") == reason, e
assert "unreachable" not in e["message"], e["message"]
f = d["files"][0]
assert f["received"] is False and f["refusal"]["reason"] == reason, f
assert took < bound, f"took {took}s: the receive held the line after refusing"
PY
}

say "K1: receive into a full disk: exit 12 with its reason, promptly, in --json"
TINY2="$WORK/tiny2"; mkdir -p "$TINY2"
sudo -n mount -t tmpfs -o "size=2m,uid=$(id -u),gid=$(id -g),mode=0700" tmpfs "$TINY2" \
  || { echo "REFUSED: cannot mount a tmpfs at $TINY2"; exit 2; }
MOUNTS+=("$TINY2")
DK1="$WORK/cfg-K1"; mkdir -p "$DK1"
t0=$(date +%s)
env TUNLION_CONFIG_DIR="$DK1" timeout 90 "$BIN" --server "$SERVER" receive --room k1room --dir "$TINY2" -y --json \
  >"$WORK/k1.json" 2>"$WORK/k1.err" &
K1PID=$!
sleep 4
env TUNLION_CONFIG_DIR="$DA" timeout 90 "$BIN" --server "$SERVER" send "$WORK/three.bin" --room k1room >"$WORK/k1-send.log" 2>&1
src=$?
wait "$K1PID"; rc=$?
took=$(since "$t0")
echo "## receive rc=$rc in ${took}s, send rc=$src"; cat "$WORK/k1.json"; tail -3 "$WORK/k1.err"
if check_recv "$WORK/k1.json" "$rc" 12 local_resource no_space "$took" 30; then
  ok "K1: a receiver out of disk space exits 12 (local_resource, no_space) at once, not 6 after holding the line"
else
  bad "K1: receive disk full (rc=$rc, ${took}s)"
fi

say "K2: receive with no tty and no -y: exit 2 naming -y, promptly, in --json"
DK2="$WORK/cfg-K2"; mkdir -p "$DK2" "$WORK/k2-drop"
head -c 1000 /dev/urandom >"$WORK/small.bin"
t0=$(date +%s)
env TUNLION_CONFIG_DIR="$DK2" timeout 90 "$BIN" --server "$SERVER" receive --room k2room --dir "$WORK/k2-drop" --json \
  </dev/null >"$WORK/k2.json" 2>"$WORK/k2.err" &
K2PID=$!
sleep 4
env TUNLION_CONFIG_DIR="$DA" timeout 90 "$BIN" --server "$SERVER" send "$WORK/small.bin" --room k2room >"$WORK/k2-send.log" 2>&1
src=$?
wait "$K2PID"; rc=$?
took=$(since "$t0")
echo "## receive rc=$rc in ${took}s, send rc=$src"; cat "$WORK/k2.json"; tail -3 "$WORK/k2.err"
if check_recv "$WORK/k2.json" "$rc" 2 usage no_tty "$took" 30 \
   && grep -q -- "-y" "$WORK/k2.json"; then
  ok "K2: a receive that cannot ask exits 2 (usage, no_tty) naming -y, not 6 after 30 s"
else
  bad "K2: receive without a tty or -y (rc=$rc, ${took}s)"
fi

say "K3: a corrupt devices.json is an error naming it, and is never written over"
DK3="$WORK/cfg-K3"; cp -a "$DA" "$DK3"
printf '{garbage\n' >"$DK3/devices.json"
env TUNLION_CONFIG_DIR="$DK3" timeout 20 "$BIN" devices >"$WORK/k3-dev.out" 2>"$WORK/k3-dev.err"; r1=$?
env TUNLION_CONFIG_DIR="$DK3" timeout 20 "$BIN" devices --json >"$WORK/k3-json.out" 2>"$WORK/k3-json.err"; r2=$?
env TUNLION_CONFIG_DIR="$DK3" timeout 30 "$BIN" --server "$SERVER" send "$WORK/small.bin" --to boxb >"$WORK/k3-send.out" 2>&1; r3=$?
echo "## devices rc=$r1 devices --json rc=$r2 send rc=$r3"
cat "$WORK/k3-dev.err" "$WORK/k3-json.out"
if [ "$r1" = 2 ] && [ "$r2" = 2 ] && [ "$r3" = 2 ] \
   && grep -q "devices.json" "$WORK/k3-dev.err" && grep -q "devices.json" "$WORK/k3-send.out" \
   && [ "$(cat "$DK3/devices.json")" = "{garbage" ] \
   && "$PYV" - "$WORK/k3-json.out" <<'PY'
import json, sys
docs = [l for l in open(sys.argv[1]) if l.strip()]
assert len(docs) == 1, docs
d = json.loads(docs[0])
assert d["ok"] is False and d["error"]["code"] == "corrupt_state" and d["error"]["exit"] == 2, d
assert "devices.json" in d["error"]["message"], d
PY
then
  ok "K3: corrupt devices.json: devices, devices --json and send exit 2 naming it; nothing overwrote it"
else
  bad "K3: corrupt devices.json (devices=$r1 json=$r2 send=$r3)"
  cat "$WORK/k3-send.out"
fi

say "K5: an EMPTY devices.json / revoked-keys.json is refused by name and left alone"
DK5="$WORK/cfg-K5"; cp -a "$DA" "$DK5"
: >"$DK5/devices.json"
env TUNLION_CONFIG_DIR="$DK5" timeout 20 "$BIN" devices >"$WORK/k5-dev.out" 2>"$WORK/k5-dev.err"; r1=$?
env TUNLION_CONFIG_DIR="$DK5" timeout 20 "$BIN" devices --json >"$WORK/k5-json.out" 2>"$WORK/k5-json.err"; r2=$?
env TUNLION_CONFIG_DIR="$DK5" timeout 30 "$BIN" --server "$SERVER" send "$WORK/small.bin" --to boxb >"$WORK/k5-send.out" 2>&1; r3=$?
DK5R="$WORK/cfg-K5R"; cp -a "$DA" "$DK5R"
: >"$DK5R/revoked-keys.json"
env TUNLION_CONFIG_DIR="$DK5R" timeout 20 "$BIN" devices >"$WORK/k5-rev.out" 2>"$WORK/k5-rev.err"; r4=$?
echo "## empty devices.json: devices=$r1 json=$r2 send=$r3; empty revoked-keys.json: devices=$r4"
cat "$WORK/k5-dev.err" "$WORK/k5-json.out" "$WORK/k5-rev.err"
if [ "$r1" = 2 ] && [ "$r2" = 2 ] && [ "$r3" = 2 ] && [ "$r4" = 2 ] \
   && grep -q "devices.json" "$WORK/k5-dev.err" && grep -q "devices.json" "$WORK/k5-send.out" \
   && grep -q "revoked-keys.json" "$WORK/k5-rev.err" \
   && [ -e "$DK5/devices.json" ] && [ ! -s "$DK5/devices.json" ] \
   && [ -e "$DK5R/revoked-keys.json" ] && [ ! -s "$DK5R/revoked-keys.json" ] \
   && ! grep -qi "no devices yet" "$WORK/k5-dev.out" \
   && "$PYV" - "$WORK/k5-json.out" <<'PY'
import json, sys
docs = [l for l in open(sys.argv[1]) if l.strip()]
assert len(docs) == 1, docs
d = json.loads(docs[0])
assert d["ok"] is False and d["error"]["code"] == "corrupt_state" and d["error"]["exit"] == 2, d
assert "devices.json" in d["error"]["message"], d
PY
then
  ok "K5: empty devices.json and empty revoked-keys.json exit 2 (corrupt_state) naming the file; none was written over"
else
  bad "K5: empty/truncated state file (devices=$r1 json=$r2 send=$r3 revoked=$r4)"
  cat "$WORK/k5-dev.out" "$WORK/k5-send.out" "$WORK/k5-rev.out"
fi

say "K4: send --json with a code prints the code on stdout before it ends"
DK4="$WORK/cfg-K4"; mkdir -p "$DK4" "$WORK/k4-drop"
env TUNLION_CONFIG_DIR="$DA" timeout 120 "$BIN" --server "$SERVER" send "$WORK/small.bin" --code --json \
  >"$WORK/k4.json" 2>"$WORK/k4.err" &
K4PID=$!
CODE=""
for _ in $(seq 1 30); do
  CODE=$("$PYV" -c 'import json,sys
l=open(sys.argv[1]).readline()
d=json.loads(l) if l.strip() else {}
print(d.get("code","") if d.get("event")=="code" else "")' "$WORK/k4.json" 2>/dev/null)
  [ -n "$CODE" ] && break
  sleep 0.5
done
echo "## code from stdout: '$CODE'"
[ -n "$CODE" ] && env TUNLION_CONFIG_DIR="$DK4" timeout 60 "$BIN" --server "$SERVER" receive "$CODE" -y --dir "$WORK/k4-drop" \
  >"$WORK/k4-recv.log" 2>&1
wait "$K4PID"; rc=$?
echo "## send rc=$rc"; cat "$WORK/k4.json"
if [ -n "$CODE" ] && "$PYV" - "$WORK/k4.json" "$rc" "$CODE" <<'PY'
import json, sys
docs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
rc, code = int(sys.argv[2]), sys.argv[3]
# The code event, then progress events while the bytes stream, then the result.
assert len(docs) >= 3, f"{len(docs)} lines"
ev, res = docs[0], docs[-1]
assert ev["event"] == "code" and ev["code"] == code and ev["expires_in_secs"] == 600, ev
assert "ok" not in ev, ev
mid = docs[1:-1]
assert mid and all(m.get("event") == "progress" and "ok" not in m for m in mid), mid
assert mid[-1]["bytes"] == mid[-1]["total"], mid[-1]
assert res["ok"] is True and rc == 0 and res["verb"] == "send", (rc, res)
PY
then
  ok "K4: code send --json: the code event first on stdout, progress events, then the result object"
else
  bad "K4: code send --json (rc=$rc code='$CODE')"
  tail -5 "$WORK/k4.err"; tail -5 "$WORK/k4-recv.log"
fi

say "K6: add --via code --json prints the pairing code on stdout first, and the code works"
DK6="$WORK/cfg-K6"; mkdir -p "$DK6"
env TUNLION_CONFIG_DIR="$DA" timeout 120 "$BIN" --server "$SERVER" add --for person --name pal --via code --json \
  >"$WORK/k6.json" 2>"$WORK/k6.err" &
K6PID=$!
CODE6=""
for _ in $(seq 1 30); do
  CODE6=$("$PYV" -c 'import json,sys
l=open(sys.argv[1]).readline()
d=json.loads(l) if l.strip() else {}
print(d.get("code","") if d.get("event")=="code" else "")' "$WORK/k6.json" 2>/dev/null)
  [ -n "$CODE6" ] && break
  sleep 0.5
done
echo "## code from stdout: '$CODE6'"
[ -n "$CODE6" ] && env TUNLION_CONFIG_DIR="$DK6" timeout 60 "$BIN" --server "$SERVER" join "$CODE6" -y \
  >"$WORK/k6-join.log" 2>&1
jrc=$?
wait "$K6PID"; rc=$?
echo "## add rc=$rc join rc=$jrc"; cat "$WORK/k6.json"
if [ -n "$CODE6" ] && [ "$rc" = 0 ] && [ "$jrc" = 0 ] && "$PYV" - "$WORK/k6.json" "$CODE6" <<'PY'
import json, sys
docs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
ev = docs[0]
assert ev == {"event": "code", "code": sys.argv[2]}, ev
assert all("event" not in d for d in docs[1:]), docs
# The result line names what the pairing became: a person is paired.
assert docs[-1].get("ok") is True and docs[-1].get("outcome") == "paired", docs
PY
then
  ok "K6: add --via code --json: the code event first on stdout; joining with it pairs; the result says paired"
else
  bad "K6: add --via code --json (rc=$rc join=$jrc code='$CODE6')"
  tail -5 "$WORK/k6.err"; tail -5 "$WORK/k6-join.log"
fi

# One `add --via code --json` run in the background: its code from the first
# stdout line, then (optionally) a join with it from a fresh config.
k_add() { # NAME KIND OUT [ADD ARGS...]
  env TUNLION_CONFIG_DIR="$DA" timeout 120 "$BIN" --server "$SERVER" add --for "$2" --name "$1" --via code --json "${@:4}" >"$3" 2>"$3.err" &
  KPID=$!
  KCODE=""
  for _ in $(seq 1 30); do
    KCODE=$("$PYV" -c 'import json,sys
l=open(sys.argv[1]).readline()
d=json.loads(l) if l.strip() else {}
print(d.get("code","") if d.get("event")=="code" else "")' "$3" 2>/dev/null)
    [ -n "$KCODE" ] && break
    sleep 0.5
  done
}

say "K6b: add --for device --via code --json on a primary device: queued, confirmed, then one of its devices"
DK6B="$WORK/cfg-K6b"; mkdir -p "$DK6B"
k6b_round() { # OUT [ADD ARGS...]: one add and its join; sets rc and jrc
  k_add laptop6b device "$@"
  jrc=none
  if [ -n "$KCODE" ]; then
    env TUNLION_CONFIG_DIR="$DK6B" timeout 60 "$BIN" --server "$SERVER" join "$KCODE" -y >"$1.join.log" 2>&1; jrc=$?
  fi
  wait "$KPID"; rc=$?
  echo "## $(basename "$1"): add rc=$rc join rc=$jrc"; cat "$1"
}
k6b_outcome() { # OUT OK OUTCOME: the code event first, then the result line saying OUTCOME
  "$PYV" - "$@" <<'PY'
import json, sys
docs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
assert docs[0].get("event") == "code", docs
assert docs[-1].get("ok") is (sys.argv[2] == "true") and docs[-1].get("outcome") == sys.argv[3], docs
PY
}
# A script has no person to sign: the first run names the key it saw.
k6b_round "$WORK/k6b-1.json"
KEY=$(grep -oE -- '--expect-key [0-9a-f]{64}' "$WORK/k6b-1.json.err" | head -1 | awk '{print $2}')
# With that key expected the Enrol is queued, not signed (exit 17).
q_rc=none; q_ok=no; c_ok=no
if [ -n "$KEY" ]; then
  k6b_round "$WORK/k6b-2.json" --expect-key "$KEY"; q_rc=$rc
  [ "$rc" = 17 ] && [ "$jrc" = 0 ] && k6b_outcome "$WORK/k6b-2.json" false queued && q_ok=yes
  # The owner confirms it with the phrase.
  access_confirm "$DA" >"$WORK/k6b-confirm.log" 2>&1 && c_ok=yes
fi
# Confirmed, it is one of the owner's devices. Adding the same name again is
# refused (one name, one device), so check the list the confirmation produced.
TUNLION_CONFIG_DIR="$DA" timeout 20 "$BIN" devices --json >"$WORK/k6b-devices.json" 2>"$WORK/k6b-devices.err"
drc=$?
k6b_member() { # FILE: the owner lists laptop6b as its own device (FLEET)
  "$PYV" - "$1" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1])).get("data", {}).get("devices", [])
row = [r for r in rows if r.get("name") == "laptop6b"]
assert row and all(r.get("tier") == "FLEET" and r.get("membership", {}).get("by") == "owner" for r in row), rows
PY
}
if [ "$q_ok" = yes ] && [ "$c_ok" = yes ] && [ "$drc" = 0 ] && k6b_member "$WORK/k6b-devices.json"; then
  ok "K6b: add --for device --via code --json: queued (exit 17), confirmed by the owner, then one of its devices"
else
  bad "K6b: add --for device --via code --json (key=${KEY:+seen} queued rc=$q_rc ok=$q_ok, confirmed=$c_ok, devices rc=$drc)"
  tail -5 "$WORK/k6b-1.json.err"; cat "$WORK/k6b-confirm.log" 2>/dev/null; cat "$WORK/k6b-devices.json" 2>/dev/null; cat "$WORK/k6b-devices.err" 2>/dev/null
fi

say "K6c: add --for device --via code --json joined by a device with its own identity: external, never member"
DK6C="$WORK/cfg-K6c"; mkdir -p "$DK6C"
env TUNLION_CONFIG_DIR="$DK6C" "$BIN" setup --posture files --primary-device --name boxc --phrase-out "$DK6C.rec.txt" --yes >/dev/null 2>&1
k_add laptop6c device "$WORK/k6c.json"
[ -n "$KCODE" ] && env TUNLION_CONFIG_DIR="$DK6C" timeout 60 "$BIN" --server "$SERVER" join "$KCODE" -y >"$WORK/k6c-join.log" 2>&1
jrc=$?
wait "$KPID"; rc=$?
echo "## add rc=$rc join rc=$jrc"; cat "$WORK/k6c.json"
if [ -n "$KCODE" ] && "$PYV" - "$WORK/k6c.json" <<'PY'
import json, sys
docs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
assert docs[0].get("event") == "code", docs
last = docs[-1]
assert last.get("ok") is True and last.get("outcome") == "external", docs
PY
then
  ok "K6c: a joiner of another owner is never reported as member"
else
  bad "K6c: add --for device reported a joiner of another owner as member (rc=$rc join=$jrc)"
  tail -5 "$WORK/k6c.json.err"; tail -5 "$WORK/k6c-join.log"
fi

say "K7: add --via code --json whose stdin pipe closes withdraws the code (the program showing it went away)"
K7FIFO="$WORK/k7.fifo"; mkfifo "$K7FIFO"
env TUNLION_CONFIG_DIR="$DA" timeout 120 "$BIN" --server "$SERVER" add --for person --name pal7 --via code --json <"$K7FIFO" >"$WORK/k7.json" 2>"$WORK/k7.err" &
K7PID=$!
exec 7>"$K7FIFO"
for _ in $(seq 1 30); do grep -q '"event":"code"' "$WORK/k7.json" 2>/dev/null && break; sleep 0.5; done
shown=$(grep -c '"event":"code"' "$WORK/k7.json" 2>/dev/null)
exec 7>&-
t0=$(date +%s)
wait "$K7PID"; rc=$?
took=$(( $(date +%s) - t0 ))
echo "## code shown=$shown rc=$rc after ${took}s"; cat "$WORK/k7.json"
if [ "$shown" = 1 ] && [ "$rc" != 0 ] && [ "$took" -le 10 ] && grep -q '"ok":false' "$WORK/k7.json"; then
  ok "K7: closing the pipe ended add in ${took}s with one failure object; the code is withdrawn"
else
  bad "K7: add outlived its closed stdin pipe (shown=$shown rc=$rc took=${took}s)"
  tail -5 "$WORK/k7.err"
fi

say "K8: temporary access under --json with no terminal is still refused (exit 2): only --for codes are for a program"
# The documented temporary-access line (README), with --json and no terminal.
env TUNLION_CONFIG_DIR="$DA" timeout 30 "$BIN" --server "$SERVER" add --allow shell --expires 10m --json </dev/null >"$WORK/k8.json" 2>"$WORK/k8.err"
rc=$?
echo "## rc=$rc"; cat "$WORK/k8.json"; tail -3 "$WORK/k8.err"
# Refused for want of a person, not for its arguments: no code, and not a
# usage complaint about the values.
if [ "$rc" = 2 ] && ! grep -q '"event":"code"' "$WORK/k8.json" && ! grep -q "unknown --allow" "$WORK/k8.json" "$WORK/k8.err"; then
  ok "K8: add --allow shell --expires 10m --json without a terminal: exit 2, no code"
else
  bad "K8: temporary access under --json with no terminal (rc=$rc)"
  tail -5 "$WORK/k8.err"
fi

# ========================================================================= sum =
echo
echo "==========================================="
echo "scripting-contract gates: $PASS passed, $FAIL failed${FAILED:+ - failed:$FAILED}"
[ "$FAIL" = 0 ]
