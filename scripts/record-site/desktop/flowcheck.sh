#!/usr/bin/env bash
# flowcheck: drive the tunlion Linux desktop app through its flows on an X11
# display, capture ONLY the app's own window after each state, and write a
# report. Nothing on the desktop is captured or typed into except the app.
#
#   DISPLAY=:1 ./flowcheck.sh path/to/tunlion-desktop.AppImage [options]
#
# Options:
#   --out DIR        where the screenshots and report.md go
#                    (default ./flowcheck-YYYYmmdd-HHMMSS)
#   --fake           answer the app from a fixture (fake/fixture.json), no
#                    daemon needed (how it is tested on build-1)
#   --only "A B"     run only these steps (names from --list)
#   --list           list the steps and exit
#   --hold           set up, launch, then wait (development: drive it by hand
#                    with lib/ helpers; touch RUN/stop to end)
#
# Safety (see README): every tunlion command the app runs goes through
# lib/cli_guard.py, which refuses anything that would change state except the
# diagnostics toggle, flowcheck's own STUN entry and a pairing code that is
# cancelled. Input is only sent while the app's window is the focused window.
# Captures refuse the root window and any window that is not the app's.
# Settings touched are put back as they were; the app is quit at the end.
set -uo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
STEP_TIMEOUT=${FLOWCHECK_STEP_TIMEOUT:-90}
TEST_STUN="stun:flowcheck.invalid:3478"

die() { echo "flowcheck: $*" >&2; exit 2; }

# --------------------------------------------------------------------------
# Arguments

APP="" OUT="" FAKE=0 ONLY="" HOLD=0 LIST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2;;
    --fake) FAKE=1; shift;;
    --only) ONLY=$2; shift 2;;
    --hold) HOLD=1; shift;;
    --list) LIST=1; shift;;
    -h|--help) sed -n '2,25p' "$0"; exit 0;;
    -*) die "unknown option $1";;
    *) APP=$1; shift;;
  esac
done

STEPS="launch tray sidebar focus groups rules letin networks settings requests theme size quit"
if [ "$LIST" = 1 ]; then echo "$STEPS" | tr ' ' '\n'; exit 0; fi
[ -n "$APP" ] || die "usage: DISPLAY=:1 $0 path/to/tunlion-desktop.AppImage [--out DIR] [--fake]"
[ -e "$APP" ] || die "no such file: $APP"
APP=$(readlink -f "$APP")
[ -n "${DISPLAY:-}" ] || die "DISPLAY is not set (DISPLAY=:1 on pop-os)"
for t in xdotool import xwininfo python3 dbus-daemon convert; do
  command -v "$t" >/dev/null || die "needs $t on PATH"
done
python3 -c 'import gi; gi.require_version("Atspi", "2.0"); from gi.repository import Atspi, Gio' 2>/dev/null \
  || die "needs python3-gi with Atspi 2.0 (gir1.2-atspi-2.0)"
REGISTRYD=${FLOWCHECK_REGISTRYD:-}
for r in /usr/libexec/at-spi2-registryd /usr/lib/at-spi2-core/at-spi2-registryd /usr/lib/at-spi2/at-spi2-registryd; do
  [ -n "$REGISTRYD" ] || { [ -x "$r" ] && REGISTRYD=$r; }
done
[ -n "$REGISTRYD" ] || die "needs at-spi2-registryd (at-spi2-core); or set FLOWCHECK_REGISTRYD"

OUT=${OUT:-$PWD/flowcheck-$(date +%Y%m%d-%H%M%S)}
mkdir -p "$OUT" || die "cannot make $OUT"
OUT=$(cd "$OUT" && pwd)
RUN=$(mktemp -d "${TMPDIR:-/tmp}/flowcheck.XXXXXX")
chmod 700 "$RUN"
mkdir -p "$RUN/state" "$RUN/steps" "$RUN/home"
LOG=$OUT/flowcheck.log
: > "$LOG"
log() { echo "$(date +%H:%M:%S) $*" >> "$LOG"; }

# --------------------------------------------------------------------------
# The app: extracted once (no FUSE needed), run from RUN so every process of
# this run has RUN in its path and nothing else is ever signalled.

if [ -d "$APP" ] && [ -x "$APP/AppRun" ]; then
  cp -a "$APP" "$RUN/app"
else
  (cd "$RUN" && "$APP" --appimage-extract >/dev/null 2>&1) || die "could not extract $APP"
  mv "$RUN/squashfs-root" "$RUN/app"
fi
BIN=$RUN/app/usr/bin
[ -x "$BIN/tunlion-popover" ] && [ -x "$BIN/tunlion-tray" ] || die "$APP has no tunlion-popover/tunlion-tray"
APP_VERSION=$("$BIN/tunlion" --version 2>/dev/null | head -1)

# The tunlion the guard forwards to (real mode): the running daemon's own.
REAL=""
if [ "$FAKE" = 1 ]; then
  FIXTURE=${FLOWCHECK_FIXTURE:-$HERE/fake/fixture.json}
  [ -f "$FIXTURE" ] || die "no fixture at $FIXTURE"
  printf '#!/bin/sh\nexec python3 -I %q fake %q %q "$@"\n' "$HERE/lib/cli_guard.py" "$FIXTURE" "$RUN" > "$RUN/tunlion"
else
  REAL=${FLOWCHECK_CLI:-$(command -v tunlion || true)}
  [ -n "$REAL" ] || { [ -x "$HOME/.local/bin/tunlion" ] && REAL=$HOME/.local/bin/tunlion; }
  [ -n "$REAL" ] || REAL=$BIN/tunlion
  st=$(timeout 15 "$REAL" status --json 2>/dev/null) || true
  python3 -c 'import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d.get("running", True) and d.get("daemon") else 1)' "$st" 2>/dev/null \
    || die "tunlion is not running here ($REAL status --json); start it first. flowcheck never starts or stops the daemon"
  printf '#!/bin/sh\nexec python3 -I %q real %q %q "$@"\n' "$HERE/lib/cli_guard.py" "$REAL" "$RUN" > "$RUN/tunlion"
fi
chmod 755 "$RUN/tunlion"

# What we change, read before: the two settings, and the autostart folder.
READCLI=${REAL:-$RUN/tunlion}
settings_snapshot() { "$READCLI" set --json 2>/dev/null | python3 -c '
import json, sys
rows = {r["key"]: r for r in json.load(sys.stdin)}
for k in ("telemetry", "stun"):
    r = rows.get(k, {})
    print(k, r.get("origin", ""), json.dumps(r.get("value")))'; }
settings_snapshot > "$RUN/settings.before" 2>/dev/null || true
ls -la "${XDG_CONFIG_HOME:-$HOME/.config}/autostart" 2>/dev/null | awk '{print $NF}' | sort > "$RUN/autostart.before"
: > "$RUN/calls.log"
: > "$RUN/refused.log"

# --------------------------------------------------------------------------
# A private session bus for the app: the portal (light/dark), the a11y bus
# and a tray watcher, all flowcheck's own (lib/bus.py). The desktop's own
# bus, panel and settings are never used or changed.

cat > "$RUN/bus.conf" <<EOF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path=$RUN/bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
</busconfig>
EOF
PIDS=()
trap 'for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$RUN"' EXIT
dbus-daemon --config-file="$RUN/bus.conf" --nofork >"$RUN/dbus.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 50); do [ -S "$RUN/bus" ] && break; sleep 0.1; done
[ -S "$RUN/bus" ] || die "the private bus did not start"
export DBUS_SESSION_BUS_ADDRESS=unix:path=$RUN/bus
unset AT_SPI_BUS_ADDRESS
python3 "$HERE/lib/bus.py" serve "$RUN/bus.ready" >"$RUN/buspy.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 50); do [ -f "$RUN/bus.ready" ] && break; sleep 0.1; done
[ -f "$RUN/bus.ready" ] || die "lib/bus.py did not start: $(cat "$RUN/buspy.log")"
# The AT-SPI registry, on the private bus, with no display (it never
# listens to or grabs the desktop's keyboard).
env -u DISPLAY "$REGISTRYD" >"$RUN/registryd.log" 2>&1 &
PIDS+=($!)
sleep 0.5

bus() { timeout 20 python3 "$HERE/lib/bus.py" "$@"; }

# --------------------------------------------------------------------------
# Results

N=0
CUR=""
res() { echo "$1|$2" >> "$RUN/steps/$CUR.res"; log "  $1: $2"; }
pass() { res PASS "$*"; }
fail() { res FAIL "$*"; }
look() { res LOOK "$*"; }   # a screenshot for a person to judge
note() { res NOTE "$*"; }

ROOT_ID=$(xwininfo -root 2>/dev/null | awk '/Window id:/ {print $4}')
ROOT_ID=$((ROOT_ID))

# The window of the app: a visible window of the tunlion-popover --window
# process this run started, found by class (or name) and checked by pid.
WIN="" WPID=""
find_window() {
  WPID=$(pgrep -f "^$BIN/tunlion-popover --window" | head -1)
  [ -n "$WPID" ] || return 1
  local w
  for w in $(xdotool search --onlyvisible --class 'tunlion' 2>/dev/null) $(xdotool search --onlyvisible --name '^tunlion$' 2>/dev/null); do
    if [ "$(xdotool getwindowpid "$w" 2>/dev/null)" = "$WPID" ]; then WIN=$w; return 0; fi
  done
  w=$(xdotool search --onlyvisible --pid "$WPID" 2>/dev/null | head -1)
  [ -n "$w" ] && WIN=$w && return 0
  return 1
}
wait_window() { # wait_window SECONDS
  local end=$(( $(date +%s) + ${1:-20} ))
  while [ "$(date +%s)" -lt "$end" ]; do find_window && return 0; sleep 0.3; done
  return 1
}

# Capture ONLY the app's window. Refuses the root window, a window that is
# not the app's, and anything when the window is unknown.
shot() { # shot STATE [WINDOW]
  local id=${2:-$WIN}
  local f="$OUT/$(printf %02d "$N")-$CUR-$1.png"
  if [ -z "$id" ] || [ "$((id))" = "$ROOT_ID" ] || [ "$((id))" = 0 ]; then
    fail "capture refused for $1: not the app's window ($id)"; return 1
  fi
  local p; p=$(xdotool getwindowpid "$id" 2>/dev/null)
  if [ -z "$p" ] || ! tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | grep -q "^$BIN/tunlion-popover"; then
    fail "capture refused for $1: window $id is not this run's tunlion window"; return 1
  fi
  if timeout 15 import -window "$id" "$f" 2>>"$LOG"; then
    log "  shot $(basename "$f")"
    echo "$(basename "$f")" >> "$RUN/steps/$CUR.shots"
  else
    fail "capture of $1 failed"
  fi
}

# Input goes to the app only: it is sent only while the app's window has the
# keyboard focus (after asking the window manager to activate it).
focused() {
  local a
  a=$(xdotool getactivewindow 2>/dev/null || xdotool getwindowfocus 2>/dev/null)
  [ -n "$a" ] && [ "$((a))" = "$((WIN))" ]
}
ensure_focus() {
  focused && return 0
  xdotool windowactivate --sync "$WIN" >/dev/null 2>&1 || xdotool windowfocus --sync "$WIN" >/dev/null 2>&1
  for _ in 1 2 3 4 5 6 7 8 9 10; do focused && return 0; sleep 0.1; done
  xdotool windowfocus --sync "$WIN" >/dev/null 2>&1
  sleep 0.2
  focused
}
keys() { # keys KEY...: one at a time, each only while focused
  local k
  for k in "$@"; do
    ensure_focus || { fail "the window lost the focus; '$k' not sent"; return 1; }
    xdotool key "$k"
    sleep 0.12
  done
}
typetext() {
  ensure_focus || { fail "the window lost the focus; text not sent"; return 1; }
  xdotool type --delay 40 -- "$1"
}
geom() { # sets WX WY WW WH: the window's position and size
  local X=0 Y=0 WIDTH=0 HEIGHT=0 WINDOW SCREEN
  eval "$(xdotool getwindowgeometry --shell "$WIN" 2>/dev/null | grep -E '^(X|Y|WIDTH|HEIGHT|WINDOW|SCREEN)=[0-9]+$')"
  WX=$X WY=$Y WW=$WIDTH WH=$HEIGHT
}
# Is X window $1 the app's window, or the window manager's frame around it
# (an ancestor of it below the root)?
own_window() {
  local w=$WIN p
  [ "$(($1))" = "$((WIN))" ] && return 0
  for _ in 1 2 3 4 5 6; do
    p=$(xwininfo -tree -id "$w" 2>/dev/null | awk '/Parent window id:/ {print $4}')
    [ -n "$p" ] || return 1
    [ "$((p))" = "$ROOT_ID" ] && return 1
    [ "$((p))" = "$(($1))" ] && return 0
    w=$p
  done
  return 1
}
click_rel() { # click_rel X Y: a click at a point of the window
  ensure_focus || { fail "the window lost the focus; click not sent"; return 1; }
  geom
  if [ "$1" -lt 0 ] || [ "$2" -lt 0 ] || [ "$1" -ge "$WW" ] || [ "$2" -ge "$WH" ]; then
    fail "click at $1,$2 is outside the window (${WW}x$WH); not sent"; return 1
  fi
  # The pointer first; the click only if the window under it is the app's
  # (nothing on top of it there).
  xdotool mousemove --window "$WIN" "$1" "$2"
  sleep 0.08
  local under; under=$(xdotool getmouselocation --shell 2>/dev/null | sed -n 's/^WINDOW=//p')
  if [ -z "$under" ] || ! own_window "$under"; then
    fail "another window ($under) is over the app at $1,$2; click not sent"; return 1
  fi
  xdotool click 1
  sleep 0.3
}
# Where an element is (accessibility tree), relative to the window.
where() { # where REGEX [ROLE] -> "x y" in the window, or fails
  [ -n "$WPID" ] || return 1
  local p; p=$(bus a11y-find "$WPID" "$1" ${2:+"$2"}) || return 1
  set -- $p
  echo "$1 $2"
}
click_el() { # click_el REGEX [ROLE]: click an element found by its name
  local xy; xy=$(where "$@") || { fail "no element named /$1/ to click"; return 1; }
  click_rel $xy
}
focus_name() { [ -n "$WPID" ] && bus a11y-focus "$WPID" 2>/dev/null; }
# Tab (or Shift+Tab) until the focused element's name matches; bounded,
# and only while the window has the focus (lib/bus.py a11y-tabto).
tab_to() { # tab_to REGEX [MAX] [KEY]
  [ -n "$WPID" ] || return 1
  ensure_focus || { fail "the window lost the focus; Tab not sent"; return 1; }
  local max=${2:-60}
  timeout $(( max + 20 )) python3 "$HERE/lib/bus.py" a11y-tabto "$WPID" "$WIN" "$1" "$max" "${3:-Tab}" >/dev/null 2>>"$LOG"
  local rc=$?
  [ $rc = 3 ] && fail "the window lost the focus while tabbing to /$1/"
  return $rc
}
press() { # press REGEX: reach it with Tab and press Space (a click if Tab cannot)
  if tab_to "$1" "${2:-60}"; then keys space; sleep 0.4; return 0; fi
  note "Tab did not reach /$1/; clicked it instead"
  click_el "$1"
}
tree() { [ -n "$WPID" ] || return 1; bus a11y-dump "$WPID" 900 > "$RUN/tree.txt" 2>&1; cat "$RUN/tree.txt"; }
has() { tree | grep -qE "$1"; }
wait_has() { # wait_has REGEX [SECONDS]
  local end=$(( $(date +%s) + ${2:-8} ))
  while [ "$(date +%s)" -lt "$end" ]; do has "$1" && return 0; sleep 0.4; done
  return 1
}
check() { # check REGEX WHAT: PASS when the window says it
  if wait_has "$1" "${3:-8}"; then pass "$2"; else fail "$2 (no /$1/ on screen)"; fi
}
check_not() {
  if has "$1"; then fail "$2 (/$1/ is on screen)"; else pass "$2"; fi
}
calls_since() { tail -n +"$(( ${1:-0} + 1 ))" "$RUN/calls.log" | cut -d' ' -f2-; }
ncalls() { wc -l < "$RUN/calls.log"; }
wait_call() { # wait_call REGEX SINCE [SECONDS]
  local end=$(( $(date +%s) + ${3:-10} ))
  while [ "$(date +%s)" -lt "$end" ]; do calls_since "$2" | grep -qE -- "$1" && return 0; sleep 0.3; done
  return 1
}
# The page shown: the first line of the page, after the sidebar's last tab.
page_title() { tree | sed -n '/\[page tab\] Settings$/,$p' | sed -n '2p' | sed 's/^ *\[[^]]*\] //'; }
page() { # page NAME: by its shortcut (Ctrl+1..4, Ctrl+,), else its sidebar tab
  local k="" want=""
  case "$1" in
    requests) k=ctrl+1 want="Requests";; activity) k=ctrl+2 want="Activity";;
    rules) k=ctrl+3 want="Rules";; groups) k=ctrl+4 want="Groups.*";; settings) k=ctrl+comma want="Settings";;
  esac
  if [ -n "$k" ]; then
    keys "$k"; sleep 0.8
    page_title | grep -qxE "$want" && return 0
    # Nothing has the keyboard focus (a sheet closed under it): the
    # shortcut goes nowhere. Tab gives the window the keyboard back.
    note "$k did nothing (no element had the keyboard focus); pressed Tab, then $k again"
    keys Tab; sleep 0.3; keys "$k"; sleep 0.8
    page_title | grep -qxE "$want" && return 0
    click_el "$(echo "$want" | sed 's/\.\*$//').*" "page tab"; sleep 0.8
    return 0
  fi
  click_el "$1" "page tab"; sleep 0.8
}
neutral() { # back to a quiet state: no sheet, no menu, This computer's page
  local i
  for i in 1 2 3; do
    if where "Cancel( code)?|No, keep off|Done" "push button" >/dev/null; then click_el "Cancel( code)?|No, keep off|Done" "push button" >/dev/null 2>&1; sleep 0.5; else break; fi
  done
  keys Escape 2>/dev/null
  click_el "This computer.*" "page tab" >/dev/null 2>&1 || true
  sleep 0.5
}

step_launch() {
  # The launcher starts the tray, and the tray opens the window.
  local env=(TUNLION_DESKTOP_CLI="$RUN/tunlion" TUNLION_DESKTOP_STATE="$RUN/state"
    TUNLION_DESKTOP_NO_AUTOSTART=1 TUNLION_DESKTOP_NO_UPDATE_CHECK=1 TUNLION_DESKTOP_NO_NOTICES=1)
  [ "$FAKE" = 1 ] && env+=(HOME="$RUN/home")
  # FLOWCHECK_APP_ENV: extra VAR=VALUE words for the app (a test box
  # without a desktop's fonts and libraries; never needed on a desktop).
  # shellcheck disable=SC2206
  [ -n "${FLOWCHECK_APP_ENV:-}" ] && env+=(${FLOWCHECK_APP_ENV})
  env -u WAYLAND_DISPLAY "${env[@]}" "$RUN/app/AppRun" >"$RUN/app.log" 2>&1 &
  echo $! > "$RUN/launcher.pid"
  if ! wait_window 30; then
    fail "no window within 30 s"; cat "$RUN/app.log" >> "$LOG"; return 1
  fi
  pass "the window opened (X id $WIN, pid $WPID)"
  echo "$WIN $WPID" > "$RUN/win"
  sleep 2
  local n; n=$(pgrep -f "^$BIN/tunlion-popover --window" | wc -l)
  [ "$n" = 1 ] && pass "one window process" || fail "$n window processes"
  local vis=0 p w
  for p in $(pgrep -f "^$BIN/tunlion-popover"); do
    for w in $(xdotool search --onlyvisible --pid "$p" 2>/dev/null); do vis=$((vis + 1)); done
  done
  [ "$vis" = 1 ] && pass "one visible window" || fail "$vis visible windows"
  pgrep -f "^$BIN/tunlion-tray" >/dev/null && pass "the tray is running" || fail "no tray process"
  ensure_focus && pass "the window takes the keyboard focus" || fail "the window could not be focused"
  # First run (a fresh state dir): the tray also opens its popover once,
  # under the icon, saying where tunlion lives. Show it, then Done.
  local fp="" fw=""
  for _ in $(seq 48); do
    fp=$(pgrep -f "^$BIN/tunlion-popover .*--first" | head -1)
    [ -n "$fp" ] && fw=$(xdotool search --onlyvisible --pid "$fp" 2>/dev/null | head -1)
    [ -n "$fw" ] && break
    sleep 0.25
  done
  if [ -n "$fw" ]; then
    sleep 1
    shot first-run-popover "$fw"
    bus a11y-dump "$fp" 40 > "$RUN/first.txt" 2>&1
    grep -q "It lives here" "$RUN/first.txt" && pass "first run: the popover says where tunlion lives" || look "first-run popover text not read"
    local sw=$WIN sp=$WPID; WIN=$fw WPID=$fp
    click_el "Done" "push button" || kill "$fp"
    WIN=$sw WPID=$sp
    for _ in $(seq 20); do kill -0 "$fp" 2>/dev/null || break; sleep 0.25; done
    kill -0 "$fp" 2>/dev/null && { kill "$fp"; fail "first-run popover: Done did not close it"; } || pass "first-run popover: Done closes it"
  else
    note "no first-run popover within 12 s"
  fi
  find_window; echo "$WIN $WPID" > "$RUN/win"
  geom; echo "$WX $WY $WW $WH" > "$RUN/geom.before"
  note "window ${WW}x$WH at $WX,$WY; app $APP_VERSION"
  check "Requests" "the sidebar is drawn (Requests)" 15
  shot window
}

step_tray() {
  local items; items=$(bus items)
  [ -n "$items" ] && pass "the tray icon registered ($items)" || { fail "no tray icon registered"; return 1; }
  bus tray-props > "$RUN/tray-props.txt" 2>&1
  grep -q "Title: tunlion" "$RUN/tray-props.txt" && pass "the icon is titled tunlion" || fail "icon title: $(grep Title "$RUN/tray-props.txt")"
  bus menu > "$RUN/tray-menu.txt" 2>&1
  { echo '```'; cat "$RUN/tray-menu.txt"; echo '```'; } > "$RUN/steps/tray.extra"
  grep -q "^tunlion on " "$RUN/tray-menu.txt" && pass "menu says which device ('$(head -1 "$RUN/tray-menu.txt")')" || fail "menu has no 'tunlion on' line"
  grep -q "^Open tunlion" "$RUN/tray-menu.txt" && pass "menu has Open tunlion" || fail "menu has no Open tunlion"
  grep -q "^Quit" "$RUN/tray-menu.txt" && pass "menu has Quit ('$(grep '^Quit' "$RUN/tray-menu.txt")')" || fail "menu has no Quit"
  # Open tunlion while the window is open: the same window comes forward.
  bus menu-click "Open tunlion" >/dev/null 2>&1
  sleep 2
  local n; n=$(pgrep -f "^$BIN/tunlion-popover --window" | wc -l)
  local now; now=$(pgrep -f "^$BIN/tunlion-popover --window" | head -1)
  if [ "$n" = 1 ] && [ "$now" = "$WPID" ]; then pass "Open tunlion with the window open brings the same window forward"
  elif [ "$n" = 1 ]; then fail "Open tunlion with the window open replaced the window process (pid $WPID ended, $now started) instead of bringing it forward"
  else fail "Open tunlion: $n window processes"; fi
  find_window; echo "$WIN $WPID" > "$RUN/win"
  # A left click on the icon: the popover.
  bus activate 1700 30 >/dev/null 2>&1
  local pw="" pp=""
  for _ in $(seq 40); do
    pp=$(pgrep -f "^$BIN/tunlion-popover" | grep -vx "$WPID" | head -1)
    [ -n "$pp" ] && pw=$(xdotool search --onlyvisible --pid "$pp" 2>/dev/null | head -1)
    [ -n "$pw" ] && break
    sleep 0.25
  done
  if [ -n "$pw" ]; then
    pass "a click on the icon opens the popover"
    sleep 1.5
    shot popover "$pw"
    bus a11y-dump "$pp" 200 > "$RUN/popover-tree.txt" 2>&1
    grep -qE "online" "$RUN/popover-tree.txt" && pass "the popover reads: $(grep -E "\] (on |[0-9]+ of [0-9]+ online|Waiting on you)" "$RUN/popover-tree.txt" | sed "s/^ *\[[^]]*\] //" | sort -u | paste -sd";" -)" || look "popover text not read; see the shot"
    # Escape closes it (only while it has the focus).
    xdotool windowactivate --sync "$pw" >/dev/null 2>&1 || xdotool windowfocus --sync "$pw" >/dev/null 2>&1
    local a; a=$(xdotool getactivewindow 2>/dev/null || xdotool getwindowfocus 2>/dev/null)
    if [ "$((a))" = "$((pw))" ]; then xdotool key Escape; fi
    for _ in $(seq 20); do kill -0 "$pp" 2>/dev/null || break; sleep 0.25; done
    if kill -0 "$pp" 2>/dev/null; then kill "$pp" 2>/dev/null; note "the popover was ended by flowcheck"; else pass "Escape closes the popover"; fi
  else
    fail "a click on the icon opened no popover"
  fi
  find_window
}

step_sidebar() {
  # Every page, top to bottom with the keyboard: Ctrl+1 is Requests (the
  # first), then Down moves the selection one row.
  page requests
  # A row above Requests (the newer window's Let someone in): Up reaches it.
  keys Up; sleep 0.7
  local top; top=$(page_title)
  if [ -n "$top" ] && [ "$top" != Requests ]; then
    shot "above-requests"
    pass "page above Requests: $top"
  fi
  page requests
  local seen="" i name
  for i in $(seq 1 40); do
    name=$(page_title)
    [ -n "$name" ] || name="(no title)"
    if echo "$seen" | grep -qxF -- "$name"; then break; fi
    seen="$seen
$name"
    local slug; slug=$(echo "$name" | cut -d, -f1 | tr 'A-Z ' 'a-z-' | tr -cd 'a-z0-9-' | cut -c1-24)
    shot "$slug"
    if grep -qiE "could not be read|went wrong|failed" "$RUN/tree.txt"; then look "$name: the page says something failed"; fi
    pass "page: $name"
    keys Down || break
    sleep 0.7
  done
  local n; n=$(echo "$seen" | grep -c .)
  [ "$n" -ge 8 ] && pass "$n pages reached with the keyboard (Ctrl+1, then Down)" || fail "only $n pages reached with Down"
  # The folded offline devices: open the fold, show the page under it.
  if where "Show [0-9]+ offline.*" >/dev/null; then
    click_el "Show [0-9]+ offline.*"; sleep 0.8
    shot offline-unfolded
    pass "the offline fold opens"
    keys Down; sleep 0.7
  fi
  neutral
}

step_focus() {
  # A click leaves no focus ring; Tab shows one.
  click_el "Activity" "page tab" || return 1
  sleep 0.8
  shot after-click
  local a b
  a="$OUT/$(printf %02d "$N")-$CUR-after-click.png"
  keys Tab
  sleep 0.6
  shot after-tab
  b="$OUT/$(printf %02d "$N")-$CUR-after-tab.png"
  local f; f=$(focus_name)
  [ -n "$f" ] && pass "Tab moves the keyboard focus to: $f" || fail "Tab: nothing has the focus"
  local d; d=$(compare -metric AE "$a" "$b" null: 2>&1 | cut -d' ' -f1)
  if [ "${d%.*}" -gt 20 ] 2>/dev/null; then pass "Tab draws something new ($d pixels change): the focus ring"; else fail "Tab changed $d pixels: no focus ring drawn"; fi
  look "after-click should have no focus ring; after-tab should show one"
  # A click again: the ring goes.
  click_el "Activity" "page tab"; sleep 0.6
  shot click-again
  local c="$OUT/$(printf %02d "$N")-$CUR-click-again.png"
  d=$(compare -metric AE "$a" "$c" null: 2>&1 | cut -d' ' -f1)
  [ "${d%.*}" -lt 50 ] 2>/dev/null && pass "a click after Tab hides the ring again ($d pixels from the first click)" || look "a click after Tab: $d pixels differ from the first click"
  neutral
}

step_groups() {
  page groups
  check "Create a group" "Groups page has Create a group"
  shot page
  press "Create a group" || return 1
  check "Group name" "the Create a group form opens"
  sleep 3
  check "Group name" "the form stays open after 3 s"
  shot form-open
  press "Cancel" || return 1
  sleep 0.6
  check_not "\[(entry|text)[^]]*\] Group name" "Cancel closes the form"
  shot cancelled
  neutral
}

step_rules() {
  page rules
  check "Add a rule" "Rules page has + Add a rule"
  shot page
  local c0; c0=$(ncalls)
  press "\+ Add a rule" 60 || return 1
  check "\] New rule" "the composer opens"
  shot composer
  # The sentence's words: Who, What, Where, Until. Each one's list opens
  # (by itself after the word before it, or by pressing the word), shows
  # its choices, and Down then Return picks one. What: every option shown.
  local slot k nch
  for slot in Who What Where Until; do
    # Pressing a word whose list is open would close it: press only when
    # its list is neither in the tree nor said to be shown.
    if ! has "\[list box[^]]*\] $slot$" && ! grep -qE "\] $slot: .* [|] choices shown" "$RUN/tree.txt"; then
      click_el "$slot:.*" "push button" >/dev/null 2>&1; sleep 0.7
    fi
    if ! has "\[list box[^]]*\] $slot$" && has "\] $slot: .* [|] choices shown"; then
      # On screen (see the shot) but not in the accessibility tree.
      shot "$(echo "$slot" | tr A-Z a-z)-choices"
      fail "$slot: its choices are drawn but missing from the accessibility tree (a screen reader cannot read them)"
      keys Down Return; sleep 0.8
      pass "$slot picked from the keyboard: $(tree | grep -E "\[push button[^]]*\] $slot: " | sed 's/^ *\[[^]]*\] //; s/ | .*//')"
      continue
    fi
    if has "\[list box[^]]*\] $slot$"; then
      sed -n "/\[list box[^]]*\] $slot$/,/\[panel\]/p" "$RUN/tree.txt" | grep '\[list item' | sed 's/^ *\[[^]]*\] //' > "$RUN/choices-$slot.txt"
      nch=$(grep -c . "$RUN/choices-$slot.txt")
      pass "$slot: $nch choices ($(head -12 "$RUN/choices-$slot.txt" | paste -sd ';' -))"
      shot "$(echo "$slot" | tr A-Z a-z)-choices"
      if [ "$slot" = What ]; then
        for k in $(seq 1 $(( nch > 1 ? nch - 1 : 0 ))); do keys Down; sleep 0.3; shot "what-option-$k"; done
        for k in $(seq 1 $(( nch > 2 ? nch - 2 : 0 ))); do keys Up; sleep 0.1; done
      else
        keys Down
      fi
      keys Return; sleep 0.8
      pass "$slot picked: $(tree | grep -E "\[push button[^]]*\] $slot: " | sed 's/^ *\[[^]]*\] //; s/ | .*//')"
    else
      fail "$slot: its list did not open"
    fi
  done
  # may / never: switch to never, look, switch back.
  if where "Rule: may.*" "push button" >/dev/null; then
    click_el "Rule: may.*" "push button"; sleep 0.6
    has "Rule: never" && pass "may switches to never" || fail "the may/never word did not switch"
    shot never
    click_el "Rule: never.*" "push button"; sleep 0.6
    has "Rule: may" && pass "and back to may" || fail "never did not switch back"
  fi
  wait_call "--preview" "$c0" 8 && pass "the effect is worked out with --preview ($(calls_since "$c0" | grep -- --preview | tail -1))" || look "no --preview ran (the sentence may be incomplete)"
  sleep 1
  shot sentence
  has "Confirm with" && pass "Confirm is offered (not pressed)"
  press "Cancel|No, keep off" 40 || click_el "Cancel|No, keep off" "push button"
  sleep 0.6
  check_not "\] New rule$" "Cancel closes the composer"
  shot cancelled
  neutral
}

# A code for a person: an access choice, a length, Show code, Cancel code.
person_code() {
  local c0 o
  for o in "Folders" "Open folders.*" "Send files.*"; do
    if where "$o" "radio button" >/dev/null || where "$o" "check box" >/dev/null; then
      click_el "$o" "$(where "$o" "radio button" >/dev/null && echo "radio button" || echo "check box")"; sleep 0.4
      pass "access picked: $o"; break
    fi
  done
  if where "Until|For how long.*|How long.*" "combo box" >/dev/null; then
    click_el "Until|For how long.*|How long.*" "combo box"; sleep 0.6
    shot person-length-choices
    keys Down Return; sleep 0.5
    pass "a length picked from its list (see person-length-choices, person-form)"
  else
    note "no length choice on the person form"
  fi
  shot person-form
  c0=$(ncalls)
  if where "Show code" "push button" >/dev/null; then
    press "Show code" 60
    # An older window: Show code leads to the Make a code sheet, for a
    # person, with its own Show code.
    if ! wait_call "^add .*--via code" "$c0" 3 && has "\] Make a code$"; then
      shot person-make-a-code
      pass "Show code leads to Make a code ($(tree | grep -E '\] A code from Let someone in' | sed 's/^ *\[[^]]*\] //'))"
      press "Show code" 60
    fi
    if wait_call "^add .*--via code" "$c0" 10; then pass "Show code runs: $(calls_since "$c0" | grep -- '--via code' | tail -1)"; else fail "Show code ran no code command"; fi
    calls_since "$c0" | grep -- '--via code' | grep -q -- '--name' && fail "the code was made with a name" || pass "no name given"
    sleep 2
    shot code-shown
    has "Cancel code" && pass "the code shows, with Cancel code" || look "no Cancel code on screen"
    press "Cancel code" 60 || click_el "Cancel code" "push button"
    sleep 1.5
    check "[Cc]ancelled|Show code" "Cancel code ends it"
    pgrep -f "$RUN/tunlion add" >/dev/null && fail "the code command still runs" || pass "the code command ended"
    shot code-cancelled
  else
    fail "no Show code button"
  fi
}

step_letin() {
  # The newer window: Let someone in, a page with four ways in.
  if where "Let someone in" "page tab" >/dev/null; then
    click_el "Let someone in" "page tab"; sleep 1
  fi
  if has "Who is joining"; then
    pass "Let someone in: the page of ways in"
    local t i
    for t in "My own new device, someone at it" "My own device, nobody at it" "Another person" "Someone asks later"; do
      i=$(echo "$t" | cut -d' ' -f1-3 | tr 'A-Z ' 'a-z-' | tr -cd 'a-z-')
      if where "$t.*" >/dev/null; then
        click_el "$t.*"; sleep 0.8
        shot "$i"
        pass "path: $t"
        case "$t" in
          "My own device, nobody at it")
            local w; w=$(tree | grep -iE "touch id|password|phone|owner key|cannot|can't" | sed 's/^ *\[[^]]*\] //' | head -3 | paste -sd' ' -)
            if echo "$w" | grep -qi "touch id" && ! echo "$w" | grep -qiE "no touch id|without touch id|not .*touch id"; then
              fail "join key on Linux promises Touch ID: $w"
            else
              pass "join key words on Linux: ${w:-(none about the proof)}"
            fi;;
          "Another person") person_code;;
        esac
      elif [ "$t" = "My own device, nobody at it" ]; then
        note "no join key path (shown only where the owner key is)"
      else
        fail "no path card '$t'"
      fi
    done
    neutral
    return
  fi
  # The older window: the intents under Connect a device or share access,
  # and the person sheet under Let someone in….
  note "this build has no Let someone in page; checking its intents and person sheet"
  neutral
  local it
  for it in "Add one of my devices" "Share with someone" "Make a join key" "I have a code or an invitation"; do
    click_el "Connect a device or share access.*" "push button" || return 1
    sleep 0.8
    # The owner-key intent shows once the fleet has been read.
    [ "$it" = "Make a join key" ] && wait_has "Make a join key" 5 >/dev/null
    [ "$it" = "Add one of my devices" ] && shot intents
    if where "$it.*" >/dev/null; then
      click_el "$it.*"; sleep 1
      shot "$(echo "$it" | cut -d' ' -f1-4 | tr 'A-Z ' 'a-z-' | tr -cd 'a-z-')"
      pass "intent: $it ($(page_sheet))"
      if [ "$it" = "Make a join key" ]; then
        local w; w=$(tree | grep -iE "touch id|password|phone|owner key" | sed 's/^ *\[[^]]*\] //' | head -3 | paste -sd' ' -)
        if echo "$w" | grep -qi "touch id" && ! echo "$w" | grep -qiE "no touch id|without touch id|not .*touch id"; then
          fail "join key on Linux promises Touch ID: $w"
        else
          pass "join key words on Linux: ${w:-(none about the proof)}"
        fi
      fi
    else
      note "no intent '$it' (not offered here)"
    fi
    neutral
  done
  click_el "Let someone in.*" "push button" || return 1
  sleep 1
  check "\] Let someone in$" "Let someone in… opens the person sheet"
  person_code
  neutral
}
page_sheet() { tree | grep -E '^\s*\[panel\]' | tail -1 | sed 's/^ *\[[^]]*\] //'; }

step_networks() {
  # A router: the first device whose page lists the networks it carries.
  # Its share sheets (subnet, exit node) open and are cancelled; nothing is
  # signed. Then this device: networks through others and the exit node.
  local dev found=""
  for dev in $(tree | grep -E '^\s*\[page tab\]' | sed 's/^ *\[[^]]*\] //' | cut -d, -f1 | tr ' ' '_'); do
    case "$dev" in Requests|Rules|Groups|Activity|Fleet|Settings|This_computer|Let_someone_in) continue;; esac
    dev=${dev//_/ }
    click_el "$dev,.*" "page tab" >/dev/null 2>&1 || continue
    sleep 0.9
    if has "Networks $dev carries"; then found=$dev; break; fi
  done
  if [ -n "$found" ]; then
    pass "router page: $found ($(grep -cE '\[list item\] .* can (reach|be an exit node)' "$RUN/tree.txt") networks)"
    shot "router-$found"
    if where "Share .*'s .* with.*" "push button" >/dev/null; then
      click_el "Share .*'s .* with.*" "push button"; sleep 1.2
      shot share-network
      check "\] New rule|Who:" "Share a network opens the rule composer, the network filled in"
      press "Cancel|No, keep off" 40 || click_el "Cancel|No, keep off" "push button"; sleep 0.6
    fi
    if where "Share .* as an exit node with.*" "push button" >/dev/null; then
      click_el "Share .* as an exit node with.*" "push button"; sleep 1.2
      shot share-exit-node
      has "Exit node|No, keep off" && pass "sharing an exit node asks again (No, keep off is the default)" || look "exit node share sheet"
      press "No, keep off|Cancel" 40 || click_el "No, keep off|Cancel" "push button"; sleep 0.6
    fi
    neutral
  else
    note "no device here carries a network (no router page to show)"
  fi
  # This device: the networks it could use, the exit node in use.
  neutral
  if has "Networks .* could use|Use .*'s network|Use .* as exit node"; then
    shot this-networks
    pass "this device lists networks it could use: $(grep -cE '\[list item\] Use ' "$RUN/tree.txt")"
    if where "Use .* as exit node" "push button" >/dev/null; then
      local c0; c0=$(ncalls)
      click_el "Use .* as exit node" "push button"; sleep 1.2
      shot use-exit-node
      pass "Use … as exit node opens: $(page_sheet)"
      press "Cancel" 40 || click_el "Cancel" "push button"; sleep 0.6
      calls_since "$c0" | grep -E '^(grant|set exit-node)' | grep -v -- --preview && fail "a grant or exit-node change was run" || pass "nothing was granted or changed"
    fi
  else
    note "no networks offered to this device"
  fi
  neutral
  if has "Turn off"; then
    pass "the exit node in use shows Turn off (not pressed)"; shot exit-turn-off
  else
    page settings
    if has "\[combo box\] Exit node"; then
      pass "Settings: exit node: $(grep -A0 -B1 '\[combo box\] Exit node' "$RUN/tree.txt" | head -1 | sed 's/^ *\[[^]]*\] //')"
      local xy; xy=$(where "Exit node" "combo box") && shot settings-exit-node
    fi
    has "Turn off" && pass "Turn off shown for the exit node (not pressed)" || note "no Turn off for an exit node in this build"
  fi
  neutral
}

toggle_state() { tree | grep -E "\[toggle button[^]]*\] $1$" | head -1 | grep -qE '\[toggle button [^]]*x' && echo on || echo off; }
step_settings() {
  page settings
  check "Send connection diagnostics" "Settings shows Send connection diagnostics"
  shot page
  local c0 was first second
  was=$(toggle_state "Send connection diagnostics")
  note "diagnostics were $was"
  first=on second=off; [ "$was" = on ] && { first=off; second=on; }
  for v in $first $second; do
    c0=$(ncalls)
    if tab_to "Send connection diagnostics" 90; then keys space; else click_el "Send connection diagnostics" "toggle button"; fi
    wait_call "^set telemetry -- $v" "$c0" 10 && pass "the toggle runs: set telemetry -- $v" || fail "no 'set telemetry -- $v' after the toggle"
    sleep 1.5
    [ "$(toggle_state "Send connection diagnostics")" = "$v" ] && pass "the toggle reads $v" || look "the toggle's state reads $(toggle_state "Send connection diagnostics"), want $v"
    shot "diagnostics-$v"
  done
  # STUN: add flowcheck's test entry, then remove it.
  c0=$(ncalls)
  if tab_to "A STUN server to add" 90 || { click_el "A STUN server to add" entry; true; }; then
    typetext "$TEST_STUN"; sleep 0.3; keys Return
  fi
  wait_call "^set stun -- \+$TEST_STUN" "$c0" 10 && pass "Add runs: set stun -- +$TEST_STUN" || fail "no 'set stun -- +$TEST_STUN'"
  check "Remove the STUN server $TEST_STUN" "the entry shows in the list" 10
  shot stun-added
  c0=$(ncalls)
  press "Remove the STUN server $TEST_STUN" 90
  wait_call "^set stun -- -$TEST_STUN" "$c0" 10 && pass "Remove runs: set stun -- -$TEST_STUN" || fail "no 'set stun -- -$TEST_STUN'"
  sleep 1.5
  check_not "Remove the STUN server $TEST_STUN" "the entry is gone"
  shot stun-removed
  neutral
}

step_requests() {
  page requests
  sleep 1
  shot page
  local n; n=$(tree | grep -cE '^\s*\[list item')
  pass "Requests page shows $n cards"
  look "requests are shown, none answered"
  neutral
}

bg_of() { convert "$1" -crop 1x1+$2+$3 -format '%[fx:int(255*r)],%[fx:int(255*g)],%[fx:int(255*b)]' info: 2>/dev/null; }
step_theme() {
  local f l d
  bus scheme light; sleep 1.5
  shot light
  l=$(bg_of "$OUT/$(printf %02d "$N")-$CUR-light.png" 4 300)
  bus scheme dark; sleep 1.5
  shot dark
  d=$(bg_of "$OUT/$(printf %02d "$N")-$CUR-dark.png" 4 300)
  note "background light=$l dark=$d"
  local lsum dsum
  lsum=$(echo "$l" | tr ',' '+' | bc 2>/dev/null || python3 -c "print(sum(map(int,'$l'.split(','))))")
  dsum=$(echo "$d" | tr ',' '+' | bc 2>/dev/null || python3 -c "print(sum(map(int,'$d'.split(','))))")
  [ "${lsum:-0}" -gt 600 ] && pass "light: a light background ($l)" || fail "light: background $l"
  [ "${dsum:-999}" -lt 150 ] && pass "dark: a dark background ($d)" || fail "dark: background $d"
  page settings; shot dark-settings
  page requests; shot dark-requests
  bus scheme light; sleep 1
  neutral
}

step_size() {
  geom; local ow=$WW oh=$WH
  xdotool windowsize --sync "$WIN" 720 480 2>/dev/null || xdotool windowsize "$WIN" 720 480
  sleep 1.2; geom
  [ "$WW" -le 760 ] && pass "small: ${WW}x$WH" || fail "small: asked 720x480, got ${WW}x$WH"
  shot small
  page settings; shot small-settings
  neutral
  xdotool windowsize --sync "$WIN" 1600 1000 2>/dev/null || xdotool windowsize "$WIN" 1600 1000
  sleep 1.2; geom
  [ "$WW" -ge 1400 ] && pass "large: ${WW}x$WH" || fail "large: asked 1600x1000, got ${WW}x$WH"
  shot large
  xdotool windowsize "$WIN" "$ow" "$oh"; sleep 0.8; geom
  pass "size put back: ${WW}x$WH"
}

step_quit() {
  local c0; c0=$(ncalls)
  local q; q=$(bus menu 2>/dev/null | grep '^Quit' | head -1 | sed 's/ (disabled)$//')
  if [ -n "$q" ]; then bus menu-click "$q" >/dev/null; else note "no Quit in the menu; asked the tray by its quit request file"; : > "$RUN/state/quit.request"; fi
  local i
  for i in $(seq 40); do pgrep -f "^$BIN/" >/dev/null || break; sleep 0.25; done
  if pgrep -f "^$BIN/" >/dev/null; then fail "the app still runs 10 s after Quit"; else pass "Quit ends the tray and the window"; fi
}

# --------------------------------------------------------------------------
# Teardown: always. The app's processes (only this run's, by path), the bus,
# settings put back, the pointer put back.

MOUSE0=$(xdotool getmouselocation --shell 2>/dev/null | sed -n 's/^\(X\|Y\)=//p' | paste -sd' ' -)
teardown() {
  set +e
  if pgrep -f "^$BIN/" >/dev/null; then
    : > "$RUN/state/quit.request"
    for _ in $(seq 20); do pgrep -f "^$BIN/" >/dev/null || break; sleep 0.25; done
    pkill -TERM -f "^$BIN/" 2>/dev/null; sleep 1; pkill -KILL -f "^$BIN/" 2>/dev/null
    log "teardown: ended the app's remaining processes"
  fi
  pkill -TERM -f "^$RUN/app/AppRun" 2>/dev/null
  # Settings back as they were (real mode; the fake keeps nothing).
  if [ "$FAKE" = 0 ] && [ -s "$RUN/settings.before" ]; then
    settings_snapshot > "$RUN/settings.after" 2>/dev/null
    if ! diff -q "$RUN/settings.before" "$RUN/settings.after" >/dev/null; then
      while read -r k origin val; do
        if [ "$origin" = default ]; then "$REAL" set "$k" --unset >>"$LOG" 2>&1
        elif [ "$k" = telemetry ]; then "$REAL" set telemetry -- "$(echo "$val" | tr -d '"')" >>"$LOG" 2>&1
        elif [ "$k" = stun ]; then "$REAL" set stun -- "-$TEST_STUN" >>"$LOG" 2>&1
        fi
      done < "$RUN/settings.before"
      settings_snapshot > "$RUN/settings.after" 2>/dev/null
    fi
    if diff -q "$RUN/settings.before" "$RUN/settings.after" >/dev/null; then
      echo "PASS|telemetry and stun are as they were" >> "$RUN/steps/restore.res"
    else
      echo "FAIL|settings differ after the run: $(diff "$RUN/settings.before" "$RUN/settings.after" | tr '\n' ' ')" >> "$RUN/steps/restore.res"
    fi
  fi
  ls -la "${XDG_CONFIG_HOME:-$HOME/.config}/autostart" 2>/dev/null | awk '{print $NF}' | sort > "$RUN/autostart.after"
  if diff -q "$RUN/autostart.before" "$RUN/autostart.after" >/dev/null; then
    echo "PASS|~/.config/autostart unchanged" >> "$RUN/steps/restore.res"
  else
    echo "FAIL|~/.config/autostart changed: $(diff "$RUN/autostart.before" "$RUN/autostart.after" | tr '\n' ' ')" >> "$RUN/steps/restore.res"
  fi
  if [ "$FAKE" = 0 ]; then
    "$REAL" status --json 2>/dev/null | grep -q '"daemon"' && echo "PASS|the daemon still runs" >> "$RUN/steps/restore.res" \
      || echo "FAIL|the daemon does not answer status after the run" >> "$RUN/steps/restore.res"
  fi
  [ -n "$MOUSE0" ] && xdotool mousemove $MOUSE0 2>/dev/null
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  write_report
  cp "$RUN/calls.log" "$OUT/calls.log" 2>/dev/null
  cp "$RUN/refused.log" "$OUT/refused.log" 2>/dev/null
  cp "$RUN/state/tray.log" "$OUT/tray.log" 2>/dev/null
  [ "${FLOWCHECK_KEEP_RUN:-0}" = 1 ] || rm -rf "$RUN"
}
trap teardown EXIT
trap 'exit 130' INT TERM

write_report() {
  local r=$OUT/report.md s f st msg np=0 nf=0 nl=0
  {
    echo "# tunlion desktop flowcheck"
    echo
    echo "- When: $(date '+%Y-%m-%d %H:%M %Z') on $(hostname)"
    echo "- App: $(basename "$APP") ($APP_VERSION)"
    echo "- Mode: $([ "$FAKE" = 1 ] && echo "fake CLI (fixture), no daemon" || echo "real tunlion: $REAL ($("$REAL" --version 2>/dev/null | head -1))")"
    echo "- Display: $DISPLAY, window-only captures (import -window ID)"
    echo
    echo "PASS: checked automatically. FAIL: a check did not hold. LOOK: see the screenshot. NOTE: what was seen."
    echo
  } > "$r"
  for s in $STEPS restore; do
    f=$RUN/steps/$s.res
    [ -f "$f" ] || continue
    local verdict=PASS
    grep -q '^FAIL|' "$f" && verdict=FAIL
    { echo "## $s: $verdict"; echo; } >> "$r"
    while IFS='|' read -r st msg; do
      echo "- $st: $msg" >> "$r"
      case $st in PASS) np=$((np+1));; FAIL) nf=$((nf+1));; LOOK) nl=$((nl+1));; esac
    done < "$f"
    [ -f "$RUN/steps/$s.extra" ] && { echo; cat "$RUN/steps/$s.extra"; } >> "$r"
    if [ -f "$RUN/steps/$s.shots" ]; then
      echo >> "$r"
      echo "Screenshots: $(sed 's/.*/`&`/' "$RUN/steps/$s.shots" | paste -sd' ' -)" >> "$r"
    fi
    echo >> "$r"
  done
  {
    echo "## Commands the app ran"
    echo
    echo "$(grep -vc REFUSED "$RUN/calls.log") calls (calls.log). Refused by the guard: $(grep -c . "$RUN/refused.log")."
    if [ -s "$RUN/refused.log" ]; then echo; echo '```'; cat "$RUN/refused.log"; echo '```'; fi
    echo
    echo "Writes that reached tunlion:"
    echo
    echo '```'
    grep -E ' (set (telemetry|stun) |add )' "$RUN/calls.log" | grep -v REFUSED || echo "(none)"
    echo '```'
  } >> "$r"
  sed -i "0,/^PASS: checked/s//Totals: $np PASS, $nf FAIL, $nl LOOK.\n\nPASS: checked/" "$r"
  echo "flowcheck: $np PASS, $nf FAIL, $nl LOOK; report: $r"
}

# --------------------------------------------------------------------------
# Run

run_step() { # run_step NAME: bounded by STEP_TIMEOUT
  CUR=$1; N=$((N + 1))
  log "step $N $CUR"
  : > "$RUN/steps/$CUR.res"
  ( "step_$CUR" ) &
  local p=$!
  ( sleep "$STEP_TIMEOUT"; kill -TERM "$p" 2>/dev/null; pkill -TERM -P "$p" 2>/dev/null ) 2>/dev/null &
  local w=$!
  wait "$p" 2>/dev/null; local rc=$?
  pkill -P "$w" 2>/dev/null; kill "$w" 2>/dev/null; wait "$w" 2>/dev/null
  [ "$rc" = 143 ] && echo "FAIL|timed out after ${STEP_TIMEOUT}s" >> "$RUN/steps/$CUR.res"
  # Learn the window again (launch finds it in a subshell).
  [ -f "$RUN/win" ] && read -r WIN WPID < "$RUN/win"
  find_window >/dev/null 2>&1 && echo "$WIN $WPID" > "$RUN/win"
  echo "$(printf %02d "$N") $CUR: $(grep -c '^PASS' "$RUN/steps/$CUR.res") pass, $(grep -c '^FAIL' "$RUN/steps/$CUR.res") fail"
}

echo "flowcheck: $APP_VERSION; screenshots and report in $OUT"
run_step launch
if [ -z "$WIN" ]; then
  echo "flowcheck: the window never opened; see $LOG"
  exit 1
fi
if [ "$HOLD" = 1 ]; then
  {
    echo "export DISPLAY=$DISPLAY DBUS_SESSION_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS"
    echo "WIN=$WIN WPID=$WPID RUN=$RUN BIN=$BIN OUT=$OUT"
  } > "$RUN/env.sh"
  echo "holding: source $RUN/env.sh; touch $RUN/stop to end"
  while [ ! -e "$RUN/stop" ]; do sleep 1; done
  exit 0
fi
for s in $STEPS; do
  [ "$s" = launch ] && continue
  if [ -n "$ONLY" ] && ! echo " $ONLY " | grep -q " $s "; then
    [ "$s" = quit ] || continue
  fi
  run_step "$s"
done
