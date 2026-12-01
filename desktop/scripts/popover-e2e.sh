#!/usr/bin/env bash
# Drive the real Slint popover on X11 (Xvfb in CI) and check what it runs,
# through a fake `tunlion` that logs every call (popover_bench.py's):
# - Accept runs `requests approve <id> --allow <cap> --for <length>`, after
#   a fresh `requests --json`;
# - Decline runs `requests deny <id>`;
# - a length picked from the keyboard is the one granted;
# - an ask that is gone at the press is not acted on (the stale-ask check);
# - Details asks the tray for the dashboard's asks screen and closes;
# - Escape and focus loss close it.
#
#   desktop/scripts/popover-e2e.sh path/to/tunlion-popover
#
# Needs an X display and xdotool. The clicks are at logical points of the
# 340 px wide popover laid out with the fixture's three asks (scale 1).
set -euo pipefail
pop=${1:?usage: popover-e2e.sh TUNLION_POPOVER}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'pkill -f "$work" 2>/dev/null || true; rm -rf "$work"' EXIT
cli=$(python3 "$here/popover_bench.py" --write-fake-cli "$work/cli")
export TUNLION_DESKTOP_CLI=$cli TUNLION_DESKTOP_STATE=$work/state SLINT_SCALE_FACTOR=1
mkdir -p "$TUNLION_DESKTOP_STATE"
calls=$work/cli/calls.log
fails=0

start() { # start [stays]: the popover on ask 3, under a top-bar icon
  : > "$calls"
  if [ "${1:-}" = stays ]; then export TUNLION_DESKTOP_POPOVER_STAYS=1; else unset TUNLION_DESKTOP_POPOVER_STAYS; fi
  "$pop" --ask 3 --at 900,40 --me bench >"$work/pop.log" 2>&1 &
  pid=$!
  win=$(timeout 20 xdotool search --sync --onlyvisible --pid "$pid" | head -1) || true
  [ -n "$win" ] || { echo "FAIL: the popover showed no window:"; cat "$work/pop.log"; exit 1; }
  # Wait for the asks to load (the second `requests --json` would be a press).
  for _ in $(seq 50); do grep -q '^requests --json' "$calls" && break; sleep 0.1; done
  sleep 0.5
}
click() { xdotool mousemove --window "$win" "$1" "$2" click 1; }
# Keys go to the focused window; Xvfb runs no window manager to focus it.
keys() { xdotool windowfocus --sync "$win" || true; xdotool key "$@" || true; }
want() { # want PATTERN WHAT: the call log gets a line matching PATTERN
  for _ in $(seq 50); do grep -qE "$1" "$calls" && { echo "ok: $2"; return; }; sleep 0.1; done
  echo "FAIL: $2 (no call matching '$1'):"; cat "$calls"; fails=$((fails + 1))
}
never() { # never PATTERN WHAT: no such call within 3 s
  sleep 3
  if grep -qE "$1" "$calls"; then echo "FAIL: $2:"; cat "$calls"; fails=$((fails + 1)); else echo "ok: $2"; fi
}
gone() { # gone WHAT: the popover process ends within 3 s
  for _ in $(seq 30); do kill -0 "$pid" 2>/dev/null || { echo "ok: $1"; return; }; sleep 0.1; done
  echo "FAIL: $1 (still running)"; kill "$pid"; fails=$((fails + 1))
}

# Where the controls are, in logical px from the window's corner (the
# headless render at scale 2, halved). Row 1 is the clicked ask (marked,
# 8 px inset), rows 2 and 3 follow, 90 px apart.
start stays
geo=$(xdotool getwindowgeometry "$win" | sed -n 's/.*Geometry: //p')
echo "popover window: $geo"
click 242 145   # row 1 (jane, shell, asked nothing): Accept
want '^requests approve 3 --allow shell --for 1h$' "Accept grants the default, 1 hour"
grep -B1 '^requests approve 3' "$calls" | head -1 | grep -q '^requests --json$' && echo "ok: a fresh read before the press" || { echo "FAIL: no fresh read before approve"; fails=$((fails + 1)); }
sleep 1
click 152 235   # row 2 (phone, files, asked 3 days): Decline
want '^requests deny 4$' "Decline runs requests deny"
never '^requests approve 4' "Decline grants nothing"
click 62 325    # row 3 (web, folders, asked no end): the length field
keys Down Down Escape
sleep 0.3
click 234 325   # row 3: Accept
want '^requests approve 5 --allow mount --for 7d$' "the length picked from the keyboard (7 days) is granted"
kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true

# The stale-ask check: ask 3 is answered elsewhere after the popover read it.
start stays
python3 - "$work/cli/requests.json" <<'EOF'
import json, sys
p = sys.argv[1]; r = json.load(open(p)); r["asks"] = [a for a in r["asks"] if a["id"] != 3]; json.dump(r, open(p, "w"))
EOF
click 242 145
never '^requests approve 3' "an ask gone at the press is not acted on"
kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
python3 "$here/popover_bench.py" --write-fake-cli "$work/cli" >/dev/null

# Details: the tray is asked for the asks screen, and the popover closes.
start
rm -f "$TUNLION_DESKTOP_STATE/open-view.request"
click 303 189   # row 2: Details
gone "Details closes the popover"
if [ "$(cat "$TUNLION_DESKTOP_STATE/open-view.request" 2>/dev/null)" = "window asks" ]; then echo "ok: Details asks the tray for the asks screen"; else echo "FAIL: open-view.request is '$(cat "$TUNLION_DESKTOP_STATE/open-view.request" 2>/dev/null)'"; fails=$((fails + 1)); fi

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

[ "$fails" -eq 0 ] || { echo "popover-e2e: $fails failure(s)"; cat "$work/pop.log"; exit 1; }
echo "popover-e2e: all passed"
