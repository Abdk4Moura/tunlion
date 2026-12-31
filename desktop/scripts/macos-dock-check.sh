#!/usr/bin/env bash
# macOS: one Dock identity, and a login item that follows the app.
#
#   desktop/scripts/macos-dock-check.sh /path/to/tunlion.app
#
# LaunchServices' own list (`lsappinfo list`) says which apps run, of which
# bundle, and of which type: "Foreground" is an app with a Dock tile,
# "UIElement" one without. Run on a logged-in session (the GitHub macOS
# runner is one; macos-tray-check.sh relies on the same).
#
# Gated:
#   1. `open tunlion.app` (as a person opens it) with the tray not running:
#      the window opens, and exactly one Foreground app of the tunlion
#      bundles runs: the main app's (com.autumated.tunlion.desktop), from its
#      Contents/MacOS. The tray's helper (com.autumated.tunlion.tray) is never
#      Foreground.
#   2. The login item follows the app: a LaunchAgent left pointing at another
#      copy is rewritten, on that start, to run this copy's tray helper.
#   3. `open tunlion.app` again with the window open: still exactly one, and
#      the same window process (brought to the front, not started again).
#   4. After the window closes: no Foreground tunlion app, and the tray runs.
#   5. The instrument: the window run from the tray's helper (the layout
#      before this check existed) must show as a Foreground app of the
#      helper's bundle, the two Dock icons the owner saw. A check that cannot
#      see that defect proves nothing.
# Reported only: Quit sent to the window the way the Dock sends it
# (NSRunningApplication terminate); whether it closes the window and leaves
# the tray running.
set -uo pipefail
app=${1:?usage: macos-dock-check.sh TUNLION_APP}
app=$(cd "$app" && pwd -P)
helper="$app/Contents/Helpers/tunlion-tray.app"
tray="$helper/Contents/MacOS/tunlion-tray"
work=$(mktemp -d)
fail=0
bad() { echo "::error::$*"; fail=1; }
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
state="$HOME/Library/Application Support/tunlion-desktop"
agent="$HOME/Library/LaunchAgents/com.autumated.tunlion.desktop.plist"
main_id=com.autumated.tunlion.desktop
tray_id=com.autumated.tunlion.tray

# One line per running app of a tunlion bundle: TYPE<TAB>BUNDLE_ID<TAB>PID<TAB>NAME<TAB>EXECUTABLE
apps() {
  lsappinfo list | python3 -I -c '
import re, sys
recs, cur = [], None
for line in sys.stdin:
    m = re.match(r"\s*\d+\) \"(.*)\" ASN:", line)
    if m:
        cur = {"name": m.group(1)}
        recs.append(cur)
        continue
    if cur is None:
        continue
    for key, rx in (("bundle", r"bundleID=\"([^\"]*)\""), ("type", r"\btype=\"([^\"]*)\""),
                    ("pid", r"\bpid = (\d+)"), ("exe", r"executable path=\"([^\"]*)\"")):
        m = re.search(rx, line)
        if m and key not in cur:
            cur[key] = m.group(1)
for r in recs:
    if r.get("bundle", "").startswith("com.autumated.tunlion"):
        print("\t".join(r.get(k, "") for k in ("type", "bundle", "pid", "name", "exe")))
'
}
foreground() { apps | awk -F'\t' '$1 == "Foreground"'; }

stop_all() {
  mkdir -p "$state"; touch "$state/quit.request"
  for _ in $(seq 1 40); do pgrep -x tunlion-tray >/dev/null || break; sleep 0.25; done
  pkill -x tunlion-popover 2>/dev/null || true
  pkill -x tunlion-tray 2>/dev/null || true
  sleep 1
  pkill -9 -x tunlion-popover 2>/dev/null || true
  pkill -9 -x tunlion-tray 2>/dev/null || true
}

window_pid() { pgrep -f "$1/Contents/MacOS/tunlion-popover --window" | head -1; }
wait_window() {
  local pid=""
  for _ in $(seq 1 120); do pid=$(window_pid "$1"); [ -n "$pid" ] && break; sleep 0.25; done
  echo "$pid"
}

sw_vers
echo "### macOS Dock identity ($(sw_vers -productVersion))" >> "$summary"
stop_all
rm -rf "$state"
mkdir -p "$state" "$(dirname "$agent")"
# Past the first run (no first-run popover); Start at login set up once.
echo '{"autostart_initialized": true, "first_run_seen": true}' > "$state/prefs.json"
# A login item left by another copy, written the way auto-launch writes it.
other=/Users/someone/Applications/tunlion.app/Contents/Helpers/tunlion-tray.app/Contents/MacOS/tunlion-tray
cat > "$agent" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
  <key>Label</key>
  <string>com.autumated.tunlion.desktop</string>
  <key>ProgramArguments</key>
  <array><string>$other</string></array>
  <key>RunAtLoad</key>
  <true/>
  </dict>
</plist>
EOF

# 1. As a person opens it.
open "$app"
wpid=$(wait_window "$app")
sleep 4
echo "== 1. opened: window pid ${wpid:-none}"
apps | tee "$work/1.txt"
[ -n "$wpid" ] || bad "1: no window process from $app/Contents/MacOS"
seen_any=$(wc -l < "$work/1.txt" | tr -d ' ')
[ "$seen_any" -gt 0 ] || bad "1: lsappinfo listed no tunlion app at all: this check cannot see what it measures"
fg=$(awk -F'\t' '$1 == "Foreground"' "$work/1.txt")
n=$(printf '%s' "$fg" | grep -c . || true)
[ "$n" -eq 1 ] || bad "1: $n Foreground tunlion apps (Dock tiles), want exactly 1"
[ "$(printf '%s' "$fg" | cut -f2 | head -1)" = "$main_id" ] || bad "1: the Dock app is '$(printf '%s' "$fg" | cut -f2)', want $main_id"
[ "$(printf '%s' "$fg" | cut -f5 | head -1)" = "$app/Contents/MacOS/tunlion-popover" ] || bad "1: the Dock app runs '$(printf '%s' "$fg" | cut -f5)', want the window from the main bundle"
! awk -F'\t' -v t="$tray_id" '$1 == "Foreground" && $2 == t {f = 1} END {exit !f}' "$work/1.txt" || bad "1: the tray helper is a Dock app"
echo "| opened | Dock apps: $n | $(printf '%s' "$fg" | cut -f2,4 | tr '\t' ' ') |" >> "$summary"

# 2. The login item now runs this copy.
recorded=$(plutil -extract ProgramArguments.0 raw "$agent" 2>&1)
want=$(python3 -I -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$tray")
echo "== 2. login item runs: $recorded"
[ "$recorded" = "$want" ] || bad "2: the LaunchAgent runs '$recorded', want this copy's tray $want"
grep 'autostart:' "$state/tray.log" 2>/dev/null | tail -2
echo "| login item | $recorded |" >> "$summary"

# 3. Opened again while the window is open.
open "$app"
sleep 5
again=$(window_pid "$app")
echo "== 3. opened again: window pid $again (was $wpid)"
# The same window comes to the front: never closed and started again (it
# may hold a code in progress).
[ -z "$wpid" ] || [ "$again" = "$wpid" ] || bad "3: opening again replaced the window (pid $wpid -> ${again:-none})"
n=$(foreground | grep -c . || true)
foreground
[ "$n" -eq 1 ] || bad "3: $n Foreground tunlion apps after a second open, want exactly 1"

# Reported: Quit, as the Dock sends it.
cat > "$work/quit.js" <<EOF
ObjC.import("AppKit");
var a = \$.NSRunningApplication.runningApplicationsWithBundleIdentifier("$main_id");
var n = 0;
for (var i = 0; i < a.count; i++) { var x = a.objectAtIndex(i); if (x.activationPolicy == 0) { x.terminate; n++; } }
n;
EOF
osascript -l JavaScript "$work/quit.js" > "$work/quit.out" 2>&1 &
qp=$!
for _ in $(seq 1 60); do kill -0 "$qp" 2>/dev/null || break; sleep 0.25; done
kill "$qp" 2>/dev/null || true
quit_closed=no
for _ in $(seq 1 40); do [ -z "$(window_pid "$app")" ] && { quit_closed=yes; break; }; sleep 0.25; done
tray_after_quit=$(pgrep -x tunlion-tray >/dev/null && echo yes || echo no)
echo "== Quit (report): sent to $(cat "$work/quit.out" 2>/dev/null) app(s); window closed: $quit_closed; tray still running: $tray_after_quit"
echo "| Quit from the Dock (report) | window closed: $quit_closed, tray running: $tray_after_quit |" >> "$summary"

# 4. No window: no Dock tile, and the tray runs.
w=$(window_pid "$app"); [ -n "$w" ] && kill "$w"
sleep 3
n=$(foreground | grep -c . || true)
echo "== 4. window closed"; apps
[ "$n" -eq 0 ] || bad "4: $n Foreground tunlion apps with no window open, want 0"
pgrep -x tunlion-tray >/dev/null || bad "4: the tray is not running after the window closed"
stop_all
pkill -x tunlion 2>/dev/null || true
rm -f "$agent"

# 5. The instrument: the window from the tray's helper, as before.
old="$work/old/tunlion.app"
mkdir -p "$work/old"
cp -R "$app" "$old"
cp "$old/Contents/MacOS/tunlion-popover" "$old/Contents/Helpers/tunlion-tray.app/Contents/MacOS/tunlion-popover"
codesign --force --sign - "$old/Contents/Helpers/tunlion-tray.app" 2>&1 | tail -1
oh="$old/Contents/Helpers/tunlion-tray.app"
fake=$(python3 "$(dirname "$0")/popover_bench.py" --write-fake-cli "$work/fake")
env TUNLION_DESKTOP_STATE="$work/s5" TUNLION_CONFIG_DIR="$work/s5/config" TUNLION_DESKTOP_CLI="$fake" \
  "$oh/Contents/MacOS/tunlion-popover" --window >/dev/null 2>&1 &
op=$!
sleep 6
echo "== 5. the window from the helper (the old layout)"
apps | tee "$work/5.txt"
kill "$op" 2>/dev/null || true
awk -F'\t' -v t="$tray_id" '$1 == "Foreground" && $2 == t {f = 1} END {exit !f}' "$work/5.txt" \
  || bad "5: the window run from the tray helper did not show as a Foreground app of $tray_id: this check cannot see the two-icon defect"

rm -rf "$work"
exit "$fail"
