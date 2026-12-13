#!/usr/bin/env bash
# End-to-end enrolment matrix harness: asserts final state on BOTH sides
# (`tunlion devices --json`, owned vs paired vs temporary, and device names),
# not just "joined".
#
# Covers:
#   C1: own + loadable -> fresh CLI (FLEET on both sides, names preserved)
#   C2: own + loadable -> already set up CLI (different owner -> EXTERNAL)
#   C3: own + no owner key (joined member) -> refuses before showing code
#   C4: person -> fresh CLI (EXTERNAL on owner, PAIRED on fresh joiner)
#   C5: temporary -> fresh CLI (no FLEET/PAIRED row on either side)
#   A1: own + loadable -> Android emulator clean install (pm clear, name="EmuOwn" -> FLEET)
#   A2: person -> Android emulator clean install (pm clear, taps "One of my devices", name="EmuPerson" -> EXTERNAL, non-owned UI)
#
# Usage:
#   cli/tests/enrol-matrix-gates.sh
#   ENROL_MATRIX_EMU=1 cli/tests/enrol-matrix-gates.sh

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
ROOT_DIR="$(dirname "$CLI_DIR")"
BIN="${TUNLION_BIN:-$ROOT_DIR/target/debug/tunlion}"
PORT="${TUNLION_MATRIX_PORT:-$((18200 + ($$ % 1000)))}"
SERVER="http://127.0.0.1:$PORT"
PYV="${TUNLION_TEST_VENV:-/work/builder/agents/b1-worker/venv/bin/python3}"
[ -x "$PYV" ] || PYV="python3"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/enrol-matrix.XXXXXX")"
DA="$WORK/owner"
export TUNLION_NONINTERACTIVE=1
export TUNLION_SHUTDOWN_GRACE_MS=1500
export TUNLION_TEST_KEEP_PORT=1

source "$HERE/lib/fixture.sh"
trap fixture_cleanup EXIT

[ -x "$BIN" ] || { echo "REFUSED: no tunlion binary at $BIN (build: cargo build --locked -p tunlion)"; exit 2; }

start_backend

mkdir -p "$DA"
timeout -k 5 30 env TUNLION_CONFIG_DIR="$DA" "$BIN" init --name owner-host --recovery-file "$DA/recovery.txt" --yes > "$WORK/init.log" 2>&1 \
  || { echo "REFUSED: owner init failed"; cat "$WORK/init.log"; exit 2; }

# Extract a code from `tunlion add --json` event stream.
extract_code() {
  python3 - "$1" <<'PY'
import json, sys
for line in open(sys.argv[1], errors="replace"):
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        ev = json.loads(line)
    except ValueError:
        continue
    if ev.get("event") == "code" and ev.get("code"):
        print(ev["code"])
        break
PY
}

wait_for_code() {
  local json_log="$1" pid="$2" fifo tail_pid code
  fifo="$(mktemp -u "$WORK/code.fifo.XXXXXX")"
  mkfifo "$fifo"
  tail -n +1 -f --pid="$pid" "$json_log" 2>/dev/null > "$fifo" &
  tail_pid=$!
  code="$(timeout 15 python3 -u -c '
import json, sys
for line in sys.stdin:
    try:
        ev = json.loads(line)
    except ValueError:
        continue
    if ev.get("event") == "code" and ev.get("code"):
        print(ev["code"], flush=True)
        sys.exit(0)
sys.exit(1)
' < "$fifo" || true)"
  kill "$tail_pid" 2>/dev/null || true
  wait "$tail_pid" 2>/dev/null || true
  rm -f "$fifo"
  [ -n "$code" ] || return 1
  echo "$code"
}

device_tier() {
  local cfg="$1" name="$2"
  TUNLION_CONFIG_DIR="$cfg" "$BIN" devices --json 2>/dev/null | python3 -c "
import json, sys
d = json.load(sys.stdin)
for row in d.get('data', {}).get('devices', []):
    if row.get('name') == sys.argv[1]:
        print(row.get('tier', ''))
        sys.exit(0)
print('')
" "$name"
}

device_count() {
  local cfg="$1"
  TUNLION_CONFIG_DIR="$cfg" "$BIN" devices --json 2>/dev/null | python3 -c "
import json, sys
d = json.load(sys.stdin)
print(len(d.get('data', {}).get('devices', [])))
"
}

# --- C1: own + loadable -> fresh CLI ---
say "C1: own + loadable -> fresh CLI"
DJ="$WORK/cli-fresh"
mkdir -p "$DJ"
timeout -k 5 15 env TUNLION_CONFIG_DIR="$DJ" "$BIN" set name cli-fresh > /dev/null 2>&1 || true
: > "$WORK/c1-add.log"
env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for device --via code --json > "$WORK/c1-add.log" 2>&1 &
ADD_PID=$!
CODE_C1="$(wait_for_code "$WORK/c1-add.log" "$ADD_PID" || true)"
if [ -z "$CODE_C1" ]; then
  bad "C1: add did not emit a code"
  kill "$ADD_PID" 2>/dev/null || true
else
  timeout -k 5 30 env TUNLION_CONFIG_DIR="$DJ" "$BIN" --server "$SERVER" join "$CODE_C1" > "$WORK/c1-join.log" 2>&1
  J_RC=$?
  wait "$ADD_PID"; A_RC=$?
  T_INV="$(device_tier "$DA" "cli-fresh")"
  T_JOIN="$(device_tier "$DJ" "owner-host")"
  if [ "$A_RC" -eq 0 ] && [ "$J_RC" -eq 0 ] && [ "$T_INV" = "FLEET" ] && [ "$T_JOIN" = "FLEET" ]; then
    ok "C1: FLEET on both sides (inviter=cli-fresh:FLEET, joiner=owner-host:FLEET)"
  else
    bad "C1: expected FLEET on both sides (A_RC=$A_RC J_RC=$J_RC inv=$T_INV join=$T_JOIN)"
  fi
fi

# --- C2: own + loadable -> already set up CLI (different owner) ---
say "C2: own + loadable -> different owner CLI"
DX="$WORK/cli-other"
mkdir -p "$DX"
timeout -k 5 30 env TUNLION_CONFIG_DIR="$DX" "$BIN" init --name cli-other --recovery-file "$DX/recovery.txt" --yes > /dev/null 2>&1
: > "$WORK/c2-add.log"
env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for device --via code --json > "$WORK/c2-add.log" 2>&1 &
ADD_PID=$!
CODE_C2="$(wait_for_code "$WORK/c2-add.log" "$ADD_PID" || true)"
if [ -z "$CODE_C2" ]; then
  bad "C2: add did not emit a code"
  kill "$ADD_PID" 2>/dev/null || true
else
  timeout -k 5 30 env TUNLION_CONFIG_DIR="$DX" "$BIN" --server "$SERVER" join "$CODE_C2" > "$WORK/c2-join.log" 2>&1 || true
  wait "$ADD_PID"; A_RC=$?
  T_INV="$(device_tier "$DA" "cli-other")"
  if [ "$T_INV" = "EXTERNAL" ] && grep -qi "different\|another\|external" "$WORK/c2-add.log"; then
    ok "C2: different owner did not become FLEET (A_RC=$A_RC inv=$T_INV)"
  else
    bad "C2: expected EXTERNAL and notice (A_RC=$A_RC inv=$T_INV)"
  fi
fi

# --- C3: own + no owner key (joined member device) -> refuses before showing code ---
say "C3: own + no owner key (joined member) refuses before code"
timeout -k 5 15 env TUNLION_CONFIG_DIR="$DJ" "$BIN" --server "$SERVER" add --for device --via code --json > "$WORK/c3-add.log" 2>&1
C3_RC=$?
C3_CODE="$(extract_code "$WORK/c3-add.log")"
C3_CHECK="$(python3 - "$WORK/c3-add.log" <<'PY'
import json, sys
for line in open(sys.argv[1], errors="replace"):
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        ev = json.loads(line)
    except ValueError:
        continue
    err = ev.get("error") if isinstance(ev.get("error"), dict) else {}
    msg = err.get("message", "").lower()
    if ev.get("ok") is False and err.get("code") == "usage" and err.get("exit") == 2 and ("no owner key" in msg or "your owner key is on" in msg):
        print("OK")
        sys.exit(0)
sys.exit(1)
PY
)"
if [ "$C3_RC" -eq 2 ] && [ -z "$C3_CODE" ] && [ "$C3_CHECK" = "OK" ]; then
  ok "C3: joined member refused add --for device before minting a code (rc=$C3_RC, kind=usage)"
else
  bad "C3: joined member must refuse with exit 2, usage error, and no code (rc=$C3_RC has_code=$([ -n "$C3_CODE" ] && echo yes || echo no) check=$C3_CHECK)"
fi

# --- C4: person -> fresh CLI ---
say "C4: person -> fresh CLI"
DP="$WORK/cli-person"
mkdir -p "$DP"
timeout -k 5 15 env TUNLION_CONFIG_DIR="$DP" "$BIN" set name cli-person > /dev/null 2>&1 || true
: > "$WORK/c4-add.log"
env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for person --via code --json > "$WORK/c4-add.log" 2>&1 &
ADD_PID=$!
CODE_C4="$(wait_for_code "$WORK/c4-add.log" "$ADD_PID" || true)"
if [ -z "$CODE_C4" ]; then
  bad "C4: add --for person did not emit a code"
  kill "$ADD_PID" 2>/dev/null || true
else
  timeout -k 5 30 env TUNLION_CONFIG_DIR="$DP" "$BIN" --server "$SERVER" join "$CODE_C4" > "$WORK/c4-join.log" 2>&1
  J_RC=$?
  wait "$ADD_PID"; A_RC=$?
  T_INV="$(device_tier "$DA" "cli-person")"
  T_JOIN="$(device_tier "$DP" "owner-host")"
  if [ "$A_RC" -eq 0 ] && [ "$J_RC" -eq 0 ] && [ "$T_INV" = "EXTERNAL" ] && [ "$T_JOIN" = "PAIRED" ]; then
    ok "C4: person is EXTERNAL on owner and PAIRED on fresh joiner (inv=$T_INV join=$T_JOIN)"
  else
    bad "C4: expected EXTERNAL/PAIRED (A_RC=$A_RC J_RC=$J_RC inv=$T_INV join=$T_JOIN)"
  fi
fi

# --- C5: temporary -> fresh CLI ---
say "C5: temporary -> fresh CLI"
DT="$WORK/cli-temp"
mkdir -p "$DT"
BEFORE_INV="$(device_count "$DA")"
: > "$WORK/c5-add.log"
script -qec "env -u TUNLION_NONINTERACTIVE TUNLION_CONFIG_DIR='$DA' '$BIN' --server '$SERVER' add --allow shell --expires 10m" /dev/null > "$WORK/c5-add.log" 2>&1 &
ADD_PID=$!
C5_FIFO="$(mktemp -u "$WORK/c5.fifo.XXXXXX")"
mkfifo "$C5_FIFO"
tail -n +1 -f --pid="$ADD_PID" "$WORK/c5-add.log" 2>/dev/null > "$C5_FIFO" &
C5_TAIL_PID=$!
CODE_C5="$(timeout 15 grep -m1 -ioE '[a-z]+-[a-z]+-[0-9]{4}' < "$C5_FIFO" | tr '[:upper:]' '[:lower:]' || true)"
kill "$C5_TAIL_PID" 2>/dev/null || true
wait "$C5_TAIL_PID" 2>/dev/null || true
rm -f "$C5_FIFO"
if [ -z "$CODE_C5" ]; then
  bad "C5: temporary add did not emit a code"
  kill "$ADD_PID" 2>/dev/null || true
else
  timeout -k 5 30 env TUNLION_CONFIG_DIR="$DT" "$BIN" --server "$SERVER" join "$CODE_C5" > "$WORK/c5-join.log" 2>&1 || true
  wait "$ADD_PID" || true
  AFTER_INV="$(device_count "$DA")"
  AFTER_JOIN="$(device_count "$DT")"
  if [ "$BEFORE_INV" = "$AFTER_INV" ] && [ "$AFTER_JOIN" = "0" ]; then
    ok "C5: temporary left no FLEET/PAIRED row on either side"
  else
    bad "C5: expected no stored device rows (inv $BEFORE_INV->$AFTER_INV join=$AFTER_JOIN)"
  fi
fi

# --- C6: owner-Mac-shaped fixture (access/owner-device.pkcs8 + identity/device-cert.json only) -> fresh CLI ---
say "C6: owner-Mac-shaped fixture (registry only, identity/ has only device-cert.json) -> fresh CLI"
DO="$WORK/owner-registry-only"
DJ2="$WORK/cli-mesh-joiner"
mkdir -p "$DO" "$DJ2"
timeout -k 5 30 env TUNLION_CONFIG_DIR="$DO" "$BIN" init --name owner-mesh --recovery-file "$DO/recovery.txt" --yes > /dev/null 2>&1
cp "$DJ/identity/device-cert.json" "$DO/identity/device-cert.json"
timeout -k 5 15 env TUNLION_CONFIG_DIR="$DJ2" "$BIN" set name cli-mesh-joiner > /dev/null 2>&1 || true
: > "$WORK/c6-add.log"
T_C6_START=$(date +%s%3N)
env TUNLION_CONFIG_DIR="$DO" "$BIN" --server "$SERVER" add --for device --via code --json > "$WORK/c6-add.log" 2>&1 &
ADD_PID=$!
CODE_C6="$(wait_for_code "$WORK/c6-add.log" "$ADD_PID" || true)"
T_C6_CODE=$(date +%s%3N)
if [ -z "$CODE_C6" ]; then
  bad "C6: add --for device with owner-device registry key did not emit a code: $(cat "$WORK/c6-add.log" 2>/dev/null)"
  kill "$ADD_PID" 2>/dev/null || true
else
  timeout -k 5 30 env TUNLION_CONFIG_DIR="$DJ2" "$BIN" --server "$SERVER" join "$CODE_C6" > "$WORK/c6-join.log" 2>&1
  J_RC=$?
  wait "$ADD_PID"; A_RC=$?
  T_C6_DONE=$(date +%s%3N)
  T_INV="$(device_tier "$DO" "cli-mesh-joiner")"
  T_JOIN="$(device_tier "$DJ2" "owner-mesh")"
  ID_FILES="$(ls -1 "$DO/identity" 2>/dev/null | tr '\n' ' ')"
  if [ "$A_RC" -eq 0 ] && [ "$J_RC" -eq 0 ] && [ "$T_INV" = "FLEET" ] && [ "$T_JOIN" = "FLEET" ] \
     && [ -f "$DO/access/owner-device.pkcs8" ] && [ "$ID_FILES" = "device-cert.json " ]; then
    ok "C6: FLEET on both sides with owner-Mac fixture (code=$((T_C6_CODE - T_C6_START))ms total=$((T_C6_DONE - T_C6_START))ms inv=$T_INV join=$T_JOIN)"
  else
    bad "C6: expected FLEET on both sides and identity/=[device-cert.json] (A_RC=$A_RC J_RC=$J_RC inv=$T_INV join=$T_JOIN id_files='$ID_FILES')"
  fi
fi

# --- Android Emulator rows (A1, A2) ---
if [ "${ENROL_MATRIX_EMU:-0}" = "1" ]; then
  ADB_BIN="${ADB:-/work/builder/agents/android/tools/sdk/platform-tools/adb}"
  EMU_SERIAL="${EMU_SERIAL:-emulator-5584}"
  EMU_PKG="${EMU_PKG:-com.tunlion.android}"
  A="$ADB_BIN -s $EMU_SERIAL"

  emu_dump_texts() {
    $A shell rm -f /sdcard/u.xml >/dev/null 2>&1 || true
    $A shell uiautomator dump /sdcard/u.xml >/dev/null 2>&1 || return 1
    $A shell cat /sdcard/u.xml 2>/dev/null | tr ">" "\n" | grep -oE 'text="[^"]+"' || true
  }

  emu_wait_event() {
    local secs="$1"
    # Wait for one AccessibilityEvent, then release UiAutomation before uiautomator dump runs.
    timeout "$secs" $A shell uiautomator events 2>/dev/null | grep -m1 -q . || true
  }

  emu_wait_text() {
    local target="$1" deadline=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$deadline" ]; do
      if emu_dump_texts | grep -Fq "text=\"$target\""; then
        return 0
      fi
      emu_wait_event 2
    done
    emu_dump_texts | grep -Fq "text=\"$target\""
  }

  emu_tap_text() {
    local target="$1" b="" deadline=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$deadline" ]; do
      $A shell rm -f /sdcard/u.xml >/dev/null 2>&1 || true
      if $A shell uiautomator dump /sdcard/u.xml >/dev/null 2>&1; then
        b=$($A shell cat /sdcard/u.xml 2>/dev/null | tr ">" "\n" | grep -F "text=\"$target\"" | head -1 | grep -oE 'bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"' | grep -oE '[0-9]+' | tr "\n" " ")
        [ -n "$b" ] && break
      fi
      emu_wait_event 2
    done
    if [ -z "$b" ]; then
      $A shell rm -f /sdcard/u.xml >/dev/null 2>&1 || true
      if $A shell uiautomator dump /sdcard/u.xml >/dev/null 2>&1; then
        b=$($A shell cat /sdcard/u.xml 2>/dev/null | tr ">" "\n" | grep -F "text=\"$target\"" | head -1 | grep -oE 'bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"' | grep -oE '[0-9]+' | tr "\n" " ")
      fi
    fi
    [ -n "$b" ] || { echo "UI NOT FOUND: $target" >&2; return 1; }
    set -- $b
    $A shell input tap $((($1+$3)/2)) $((($2+$4)/2))
  }

  emu_prepare_clean() {
    $A shell pm clear "$EMU_PKG" >/dev/null
    $A shell pm grant "$EMU_PKG" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
    $A shell run-as "$EMU_PKG" mkdir -p files/tunlion/state
    $A shell "run-as $EMU_PKG sh -c 'printf \"server http://10.0.2.2:$PORT\\n\" > files/tunlion/state/config'"
    $A shell am start -W -n "$EMU_PKG/com.tunlion.android.MainActivity" >/dev/null
  }

  hide_kbd() {
    if $A shell dumpsys input_method 2>/dev/null | grep -q "mInputShown=true"; then
      $A shell input keyevent 4
      $A shell dumpsys input_method 2>/dev/null | grep -q "mInputShown=false" || true
    fi
  }

  emu_drive_join() {
    local code="$1" name="$2" b
    emu_tap_text "I have a code or an invitation" || return 1
    emu_tap_text "Paste or type a code" || return 1
    $A shell input text "$code"
    emu_tap_text "One of my devices" || return 1
    hide_kbd
    $A shell rm -f /sdcard/u.xml >/dev/null 2>&1 || true
    $A shell uiautomator dump /sdcard/u.xml >/dev/null 2>&1 || { echo "UI DUMP FAILED: NameField" >&2; return 1; }
    b=$($A shell cat /sdcard/u.xml 2>/dev/null | tr ">" "\n" | grep -F "content-desc=\"This phone's name\"" | head -1 | grep -oE 'bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"' | grep -oE '[0-9]+' | tr "\n" " ")
    [ -n "$b" ] || { echo "UI NOT FOUND: NameField" >&2; return 1; }
    set -- $b
    $A shell input tap $((($1+$3)/2)) $((($2+$4)/2))
    $A shell input keyevent 123 >/dev/null 2>&1 || true
    $A shell input keyevent 67 67 67 67 67 67 67 67 67 67 67 67 67 67 67 67 67 67 67 67 67 67 67 67
    $A shell input text "$name"
    hide_kbd
    $A shell input swipe 540 1800 540 900 300 || true
    emu_tap_text "Join with this code" || return 1
  }

  wait_pid_bounded() {
    local pid="$1" secs="$2"
    (
      timeout "$secs" python3 -c "import threading; threading.Event().wait()" 2>/dev/null || true
      kill "$pid" 2>/dev/null || true
    ) &
    local wd=$!
    wait "$pid"
    local rc=$?
    kill "$wd" 2>/dev/null || true
    wait "$wd" 2>/dev/null || true
    return "$rc"
  }

  say "A1: own + loadable -> Android emulator clean install (name=EmuOwn)"
  emu_prepare_clean
  : > "$WORK/a1-add.log"
  T_A1_START=$(date +%s%3N)
  env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for device --via code --json > "$WORK/a1-add.log" 2>&1 &
  ADD_PID=$!
  CODE_A1="$(wait_for_code "$WORK/a1-add.log" "$ADD_PID" || true)"
  T_A1_CODE=$(date +%s%3N)
  if [ -z "$CODE_A1" ]; then
    bad "A1: add did not emit a code"
    kill "$ADD_PID" 2>/dev/null || true
  else
    if emu_drive_join "$CODE_A1" "EmuOwn"; then
      T_A1_TAPPED=$(date +%s%3N)
      wait_pid_bounded "$ADD_PID" 35; A_RC=$?
      T_A1_ENROLLED=$(date +%s%3N)
    else
      T_A1_TAPPED=$(date +%s%3N)
      T_A1_ENROLLED=$T_A1_TAPPED
      kill "$ADD_PID" 2>/dev/null || true; A_RC=1
    fi
    UI_JOINED=0
    if emu_wait_text "This phone joined"; then
      UI_JOINED=1
    fi
    T_A1_VERIFIED=$(date +%s%3N)
    T_INV="$(device_tier "$DA" "EmuOwn")"
    UI_TXT="$(emu_dump_texts)"
    UI_HOME_FLEET=0
    if [ "$UI_JOINED" -eq 1 ] && emu_tap_text "Done"; then
      if emu_wait_text "owner-host"; then
        UI_HOME_FLEET=1
      elif emu_tap_text "1 offline" && emu_wait_text "owner-host"; then
        UI_HOME_FLEET=1
      fi
      HOME_TXT="$(emu_dump_texts)"
      if echo "$HOME_TXT" | grep -q 'text="Paired"'; then
        UI_HOME_FLEET=0
      fi
    fi
    T_A1_HOME=$(date +%s%3N)
    say "A1 timings: code_shown=$((T_A1_CODE - T_A1_START))ms enrolled=$((T_A1_ENROLLED - T_A1_TAPPED))ms ui_joined=$((T_A1_VERIFIED - T_A1_TAPPED))ms home=$((T_A1_HOME - T_A1_VERIFIED))ms"
    if [ "$A_RC" -eq 0 ] && [ "$UI_JOINED" -eq 1 ] && [ "$UI_HOME_FLEET" -eq 1 ] && [ "$T_INV" = "FLEET" ] && echo "$UI_TXT" | grep -q "It's one of your devices now"; then
      ok "A1: EmuOwn is FLEET on inviter, Android shows owned, and Home lists owner-host under Your devices"
    else
      bad "A1: expected EmuOwn=FLEET, owned UI, and Home owner-host (A_RC=$A_RC ui_joined=$UI_JOINED home_fleet=$UI_HOME_FLEET inv_EmuOwn=$T_INV dev_tier=$(device_tier "$DA" "device"))"
    fi
  fi

  say "A2: person -> Android emulator clean install (taps One of my devices, name=EmuPerson -> PAIRED)"
  emu_prepare_clean
  : > "$WORK/a2-add.log"
  env TUNLION_CONFIG_DIR="$DA" "$BIN" --server "$SERVER" add --for person --via code --json > "$WORK/a2-add.log" 2>&1 &
  ADD_PID=$!
  CODE_A2="$(wait_for_code "$WORK/a2-add.log" "$ADD_PID" || true)"
  if [ -z "$CODE_A2" ]; then
    bad "A2: add did not emit a code"
    kill "$ADD_PID" 2>/dev/null || true
  else
    if emu_drive_join "$CODE_A2" "EmuPerson"; then
      wait_pid_bounded "$ADD_PID" 35; A_RC=$?
    else
      kill "$ADD_PID" 2>/dev/null || true; A_RC=1
    fi
    UI_JOINED=0
    if emu_wait_text "This phone joined"; then
      UI_JOINED=1
    fi
    T_INV="$(device_tier "$DA" "EmuPerson")"
    UI_TXT="$(emu_dump_texts)"
    if [ "$A_RC" -eq 0 ] && [ "$UI_JOINED" -eq 1 ] && [ "$T_INV" = "EXTERNAL" ] && ! echo "$UI_TXT" | grep -q "It's one of your devices now"; then
      ok "A2: EmuPerson is EXTERNAL on owner (inviter decides) and Android does not claim owned"
    else
      bad "A2: expected EmuPerson=EXTERNAL and non-owned UI (A_RC=$A_RC ui_joined=$UI_JOINED inv_EmuPerson=$T_INV dev_tier=$(device_tier "$DA" "device"))"
    fi
  fi
fi

echo ""
echo "Matrix summary: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
