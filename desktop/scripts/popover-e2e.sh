#!/usr/bin/env bash
# Drive the real Slint popover on X11 (Xvfb in CI), beside a real tray that
# runs its answers, and check what reaches the CLI. The CLI is a fake
# `tunlion` (popover_bench.py's) that logs every call and drops an ask once
# it is answered, as the daemon does.
# - Accept runs `requests approve <id> --allow <cap> --for <length>` after a
#   fresh `requests --json`; Decline runs `requests deny <id>`; a length
#   picked from the keyboard (the chevron, then the list's arrows and
#   Return) or with the mouse is the one granted.
# - Rows A, B, C: Decline A, then a click on B while A's answer is out and
#   the list refreshes, then B again: B is granted, never C.
# - An ask gone at the press is not acted on (the stale-ask check).
# - Closing the popover mid-answer loses nothing: the tray finishes it and
#   reports it as a notification.
# - Only the popover the tray started can ask it to grant: a request file
#   dropped in the state dir is never acted on.
# - Details asks the tray for the window on that ask and closes;
#   Escape and focus loss close it.
#
#   desktop/scripts/popover-e2e.sh path/to/tunlion-popover path/to/tunlion-tray
#
# Needs an X display and xdotool. The clicks are at logical points of the
# 340 px wide popover laid out with the fixture's three asks (scale 1).
set -euo pipefail
pop=${1:?usage: popover-e2e.sh TUNLION_POPOVER TUNLION_TRAY}
tray=${2:?usage: popover-e2e.sh TUNLION_POPOVER TUNLION_TRAY}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
cli=$(python3 "$here/popover_bench.py" --write-fake-cli "$work/cli")
export TUNLION_DESKTOP_CLI=$cli TUNLION_DESKTOP_STATE=$work/state SLINT_SCALE_FACTOR=1
export TUNLION_DESKTOP_NO_AUTOSTART=1 TUNLION_DESKTOP_NO_UPDATE_CHECK=1 TUNLION_DESKTOP_NO_NOTICES=1
mkdir -p "$TUNLION_DESKTOP_STATE"
calls=$work/cli/calls.log
traylog=$TUNLION_DESKTOP_STATE/tray.log
fails=0
tray_pid=""
trap '[ -z "$tray_pid" ] || kill -CONT "$tray_pid" 2>/dev/null; [ -z "$tray_pid" ] || kill "$tray_pid" 2>/dev/null || true; pkill -f "$work" 2>/dev/null || true; rm -rf "$work"' EXIT

fixture() { python3 "$here/popover_bench.py" --write-fake-cli "$work/cli" >/dev/null; rm -f "$work/cli/slow"; }
stop_tray() {
  [ -n "$tray_pid" ] || return 0
  kill -CONT "$tray_pid" 2>/dev/null || true
  : > "$TUNLION_DESKTOP_STATE/quit.request"
  for _ in $(seq 50); do kill -0 "$tray_pid" 2>/dev/null || break; sleep 0.1; done
  kill "$tray_pid" 2>/dev/null || true
  wait "$tray_pid" 2>/dev/null || true
  tray_pid=""
}
start() { # start [stays]: the tray opens the popover on ask 3, under a top-bar icon
  stop_tray
  : > "$calls"
  if [ "${1:-}" = stays ]; then export TUNLION_DESKTOP_POPOVER_STAYS=1; else unset TUNLION_DESKTOP_POPOVER_STAYS; fi
  "$tray" --open popover --ask 3 --at 900,40 >"$work/tray.out" 2>&1 &
  tray_pid=$!
  pid=""
  for _ in $(seq 100); do pid=$(pgrep -P "$tray_pid" -f tunlion-popover | head -1) && [ -n "$pid" ] && break; sleep 0.1; done
  [ -n "$pid" ] || { echo "FAIL: the tray started no popover:"; cat "$traylog" 2>/dev/null; exit 1; }
  win=$(timeout 20 xdotool search --sync --onlyvisible --pid "$pid" | head -1) || true
  [ -n "$win" ] || { echo "FAIL: the popover showed no window"; exit 1; }
  for _ in $(seq 50); do grep -q '^requests --json' "$calls" && break; sleep 0.1; done
  sleep 0.7
  : > "$calls"
}
stop() { kill "$pid" 2>/dev/null || true; }
click() { xdotool mousemove --window "$win" "$1" "$2" click 1; }
# Keys go to the focused window; Xvfb runs no window manager to focus it.
keys() { xdotool windowfocus --sync "$win" || true; xdotool key "$@" || true; }
want() { # want PATTERN WHAT [FILE]: a line matching PATTERN shows up
  local f=${3:-$calls}
  for _ in $(seq 100); do grep -qE "$1" "$f" 2>/dev/null && { echo "ok: $2"; return; }; sleep 0.1; done
  echo "FAIL: $2 (no line matching '$1' in $(basename "$f")):"; cat "$f" 2>/dev/null; fails=$((fails + 1))
}
fresh() { # fresh ID [WHAT]: the last approve of ID came right after a requests --json
  grep -q '^requests --json$' <<<"$(grep -B1 "^requests approve $1 " "$calls" | tail -2 | head -1)" && echo "ok: a fresh read before the command${2:+ ($2)}" || { echo "FAIL: no fresh read before approve $1${2:+ ($2)}"; fails=$((fails + 1)); }
}
never() { # never PATTERN WHAT: no such call within 3 s
  sleep 3
  if grep -qE "$1" "$calls"; then echo "FAIL: $2:"; cat "$calls"; fails=$((fails + 1)); else echo "ok: $2"; fi
}
gone() { # gone WHAT: the popover process ends within 3 s
  # Exited: gone, or a zombie its parent (the tray) has not reaped yet.
  for _ in $(seq 30); do st=$(ps -o stat= -p "$pid" 2>/dev/null || true); case "$st" in ""|Z*) echo "ok: $1"; return;; esac; sleep 0.1; done
  echo "FAIL: $1 (still running)"; kill "$pid"; fails=$((fails + 1))
}
settle() { # settle: the answer reported and the rows refreshed
  sleep 1.5
}

# A request file dropped in the state dir (the channel an earlier build
# used), fresh and well formed: only the popover's own pipe can ask, so it
# is never acted on.
"$tray" >"$work/tray.out" 2>&1 &
tray_pid=$!
sleep 2
python3 - "$TUNLION_DESKTOP_STATE/popover-answer.request" <<'EOF'
import json, sys, time
json.dump({"nonce": "dropped", "at": int(time.time()), "id": 3, "peer": "jane", "capability": "shell", "wants": None,
           "accept": True, "pick": "1h", "me": "bench"}, open(sys.argv[1], "w"))
EOF
: > "$calls"
never '^requests approve' "a request that did not come from the tray's own popover is ignored"

# Where the controls are, in logical px from the window's corner: the
# centres measured from the headless render of the same three asks at 340 px
# (scale 2, halved; `popover-renders/light.png`). Row 1 is the clicked ask
# (marked, 8 px inset), rows 2 and 3 follow, 112 px apart (the until line is
# in every card). Answered rows keep their place and height. Row 3's lengths
# open below it, 28 px apart.
ROW1_ACCEPT="179 206"; ROW1_DECLINE="60 206"
ROW2_ACCEPT="166 318"; ROW2_DECLINE="52 318"; ROW2_DETAILS="303 249"
ROW3_ACCEPT="165 430"; ROW3_LENGTHS="248 430"; ROW3_SEVEN_DAYS="170 528"
start stays
echo "popover window: $(xdotool getwindowgeometry "$win" | sed -n 's/.*Geometry: //p')"
click $ROW1_ACCEPT   # row 1 (jane, shell, asked nothing): Accept
want '^requests approve 3 --allow shell --for 1h$' "Accept grants the default, 1 hour"
fresh 3
settle
click $ROW2_DECLINE   # row 2 (phone, files, asked 3 days): Decline
want '^requests deny 4$' "Decline runs requests deny"
never '^requests approve 4' "Decline grants nothing"
settle
# Row 3 (web, folders, asked no end), from the keyboard: the chevron opens
# the lengths; Escape closes them and leaves the keyboard on the chevron;
# Return opens them again, on the current length; Down, Down, Return picks
# 7 days.
click $ROW3_LENGTHS
sleep 0.3
keys Escape
sleep 0.3
keys Return
sleep 0.3
keys Down Down Return
sleep 0.3
click $ROW3_ACCEPT   # row 3: Accept
want '^requests approve 5 --allow mount --for 7d$' "the length picked from the keyboard (7 days) is granted"
fresh 5 keyboard
stop

# The same pick with the mouse: the chevron, then 7 days in the list.
fixture
start stays
click $ROW3_LENGTHS
sleep 0.3
click $ROW3_SEVEN_DAYS
sleep 0.3
click $ROW3_ACCEPT
want '^requests approve 5 --allow mount --for 7d$' "the length picked with the mouse (7 days) is granted"
fresh 5 mouse
stop

# Rows A, B, C. Decline A; while its answer is out (slowed to 2 s) and the
# list refreshes, click Accept on B; then Accept on B once it settled. B is
# granted, by its id; C never is.
fixture
echo 2 > "$work/cli/slow"
start stays
click $ROW1_DECLINE   # row 1 (A, jane): Decline
sleep 0.4
click $ROW2_ACCEPT   # row 2 (B, phone): Accept, while A is out
sleep 0.2
click $ROW2_ACCEPT
want '^requests deny 3$' "A is declined"
settle
sleep 0.6
click $ROW2_ACCEPT   # row 2 (B): Accept, after the refresh
want '^requests approve 4 --allow transfer --for 3d$' "B is granted after the refresh"
fresh 4 "after the refresh"
never '^requests approve 5' "C is never granted by a click meant for B"
[ "$(grep -c '^requests approve 4' "$calls")" = 1 ] && echo "ok: B is granted once" || { echo "FAIL: B granted $(grep -c '^requests approve 4' "$calls") times"; fails=$((fails + 1)); }
stop

# The stale-ask check: ask 3 is answered elsewhere after the popover read it.
fixture
start stays
python3 - "$work/cli/requests.json" <<'EOF'
import json, sys
p = sys.argv[1]; r = json.load(open(p)); r["asks"] = [a for a in r["asks"] if a["id"] != 3]; json.dump(r, open(p, "w"))
EOF
click $ROW1_ACCEPT
never '^requests approve 3' "an ask gone at the press is not acted on"
stop

# Closing mid-answer: the tray finishes it and says so in a notification.
fixture
echo 2 > "$work/cli/slow"
start stays
click $ROW1_ACCEPT   # row 1: Accept
sleep 0.3
keys Escape
gone "Escape closes the popover mid-answer"
want '^requests approve 3 --allow shell --for 1h$' "the answer still lands after the popover closed"
want 'popover answer 3: reported by notification' "and its outcome is shown as a notification" "$traylog"
fixture

# Details: the tray is asked for the window on that ask (its deep link,
# ask=ID), and the popover closes.
start
rm -f "$TUNLION_DESKTOP_STATE/open-view.request"
kill -STOP "$tray_pid"  # so the request file stays to be read here
sleep 0.2
click $ROW2_DETAILS   # row 2: Details
gone "Details closes the popover"
if [ "$(cat "$TUNLION_DESKTOP_STATE/open-view.request" 2>/dev/null)" = "window ask=4" ]; then echo "ok: Details asks the tray for the window on that ask"; else echo "FAIL: open-view.request is '$(cat "$TUNLION_DESKTOP_STATE/open-view.request" 2>/dev/null)'"; fails=$((fails + 1)); fi
rm -f "$TUNLION_DESKTOP_STATE/open-view.request"
kill -CONT "$tray_pid"

# Escape closes it (kept open on focus loss, so only Escape can close it).
start stays
keys Escape
gone "Escape closes the popover"

# Focus loss closes it: focus moves to another window (a second popover,
# framed, which stays).
start
xdotool windowfocus --sync "$win" || true
sleep 0.5
first=$pid
TUNLION_DESKTOP_POPOVER_STAYS=1 "$pop" --me other >/dev/null 2>&1 &
other=$!
owin=$(timeout 20 xdotool search --sync --onlyvisible --pid "$other" | head -1) || true
xdotool windowfocus --sync "$owin" || true
pid=$first
gone "focus loss closes the popover"
kill "$other" 2>/dev/null || true

stop_tray
[ "$fails" -eq 0 ] || { echo "popover-e2e: $fails failure(s)"; echo "--- tray log"; cat "$traylog" 2>/dev/null; exit 1; }
echo "popover-e2e: all passed"
