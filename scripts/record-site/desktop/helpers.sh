log() { echo "$(date +%H:%M:%S) $*" >> "$LOG"; }
bus() { timeout 20 python3 "$HERE/lib/bus.py" "$@"; }

# --------------------------------------------------------------------------
# Results

: ${N:=0}
: ${CUR:=drive}
res() { echo "$1|$2" >> "$RUN/steps/$CUR.res"; log "  $1: $2"; }
pass() { res PASS "$*"; }
fail() { res FAIL "$*"; }
look() { res LOOK "$*"; }   # a screenshot for a person to judge
note() { res NOTE "$*"; }

ROOT_ID=$(xwininfo -root 2>/dev/null | awk '/Window id:/ {print $4}')
ROOT_ID=$((ROOT_ID))

# The window of the app: a visible window of the tunlion-popover --window
# process this run started, found by class (or name) and checked by pid.
: ${WIN:=} ${WPID:=}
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
snap() { # snap NAME: window-only capture into $SNAP/NAME.png
  local p; p=$(xdotool getwindowpid "$WIN" 2>/dev/null)
  tr '\0' ' ' < "/proc/$p/cmdline" | grep -q "^$BIN/tunlion-popover" || { echo "refused: not app window"; return 1; }
  mkdir -p "$(dirname "$SNAP/$1")"
  import -window "$WIN" "$SNAP/$1.png" && echo "snap $1"
}
park() { xdotool mousemove 5 5; sleep 0.4; }
