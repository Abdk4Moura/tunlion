#!/usr/bin/env bash
# The `reader` setting between real accounts: the service account runs the
# daemon; a second account, named as the reader, reads `devices`, `addr` and
# `status` from it and can change nothing; a third account reads nothing; unset
# revokes at once. Needs root (useradd), so it runs only on a disposable runner.
#   scripts/reader-two-accounts.sh target/debug/tunlion evidence-dir
set -euo pipefail
BIN=$(readlink -f "$1")
OUT=$(mkdir -p "${2:-reader-evidence}" && readlink -f "${2:-reader-evidence}")
SVC=tlsvc RDR=tlrdr OTH=tloth
CFG=/var/lib/tunlion-reader-test
TOOL=/usr/local/bin/tunlion-readertest

sudo install -m 755 "$BIN" "$TOOL"
for u in $SVC $RDR $OTH; do id "$u" >/dev/null 2>&1 || sudo useradd -m "$u"; done
sudo rm -rf "$CFG" && sudo mkdir -p "$CFG" && sudo chown "$SVC" "$CFG" && sudo chmod 700 "$CFG"

as() { # as USER ARGS...
  local u=$1; shift
  sudo -u "$u" env TUNLION_CONFIG_DIR="$CFG" TUNLION_SERVER=http://127.0.0.1:9 \
    TUNLION_NONINTERACTIVE=1 NO_COLOR=1 HOME="/home/$u" "$TOOL" "$@"
}
raw() { # raw USER JSON : one line on the control socket, as USER
  sudo -u "$1" python3 - "$CFG/control.sock" "$2" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10)
try:
    s.connect(sys.argv[1]); s.sendall((sys.argv[2] + "\n").encode()); print(s.makefile().readline().strip())
except OSError as e:
    print("connect refused: %s" % e)
PY
}
pass() { echo "PASS $*" | tee -a "$OUT/results.txt"; }
fail() { echo "FAIL $*" | tee -a "$OUT/results.txt"; exit 1; }

as $SVC setup --posture files --primary-device --name svc --phrase-out "$CFG/phrase.txt" --yes >"$OUT/setup.txt" 2>&1
as $SVC up --detach --userspace --dir "$CFG/inbox" >"$OUT/up.txt" 2>&1
as $SVC devices --json >"$OUT/svc-devices.json"
as $SVC addr --json >"$OUT/svc-addr.json"

# Before a reader is set, the second account reaches nothing.
if as $RDR devices --json >"$OUT/rdr-before.txt" 2>&1; then fail "reader read devices before it was set"; fi
pass "no reader set: the second account reads nothing"

as $SVC set reader $RDR >"$OUT/set-reader.txt" 2>&1
as $RDR devices --json >"$OUT/rdr-devices.json" || fail "reader: devices --json"
as $RDR addr --json >"$OUT/rdr-addr.json" || fail "reader: addr --json"
as $RDR status --json >"$OUT/rdr-status.json" || fail "reader: status --json"
cmp "$OUT/svc-devices.json" "$OUT/rdr-devices.json" || fail "reader's devices differ from the service account's"
cmp "$OUT/svc-addr.json" "$OUT/rdr-addr.json" || fail "reader's addr differs from the service account's"
pass "the reader reads devices, addr and status, byte for byte what the service account reads"

raw $RDR '{"op":"reconfigure","key":"lockdown","value":"on"}' | tee "$OUT/rdr-change.txt" | grep -q "read-only" \
  || fail "a change from the reader was not refused as read-only"
as $SVC status --json | grep -q '"running":true' || fail "the daemon is not running after the reader's attempt"
as $SVC get lockdown 2>&1 | grep -qi "off" || fail "the reader changed lockdown"
pass "a change from the reader is refused with its reason, and nothing changed"

raw $OTH '{"op":"list-warm"}' | tee "$OUT/oth-socket.txt" | grep -Eq "not permitted|refused" \
  || fail "a third account was not refused"
if as $OTH devices --json >"$OUT/oth-devices.txt" 2>&1; then fail "a third account read devices"; fi
pass "a third account reads nothing"

as $SVC unset reader >"$OUT/unset-reader.txt" 2>&1
if as $RDR devices --json >"$OUT/rdr-after.txt" 2>&1; then fail "the reader still reads after unset"; fi
pass "unset reader revokes at once"
echo "ALL PASS" | tee -a "$OUT/results.txt"
