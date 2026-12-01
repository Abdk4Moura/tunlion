#!/usr/bin/env bash
# macOS: does the tray get its menu-bar item, created once, on this Mac?
#
#   desktop/scripts/macos-tray-check.sh /path/to/tunlion.app
#
# On macOS 26 a status item lives in a scene the menu bar (MenuBarAgent)
# hands out. When it refuses one, AppKit asks again about once a second,
# each time logging "Requesting scene", "Error creating <FBSScene ...>" and
# "No scene exists", and the icon never appears. (The scene identity is
# com.apple.appkit.status-items:<UUID> on some builds and
# com.apple.controlcenter:<UUID> on others, so it is not matched.) This
# script launches the tray, watches the unified log for its process over
# about 12 s, and counts:
# - status items the tray created (tray.log): exactly 1;
# - scene requests: at most 3 (2 on a healthy macOS 26.7 run; the refusal
#   loop is about 1 a second);
# - scene errors: 0.
#
# Gated (both are how the app starts the tray):
#   A. `open tunlion.app --args --tray`: LaunchServices starts the main app,
#      which starts the tray helper. Also checks the login item's migration
#      from the old LaunchAgent label.
#   B. the tray helper's executable run directly, as the LaunchAgent does.
# Reported only, to show what this macOS does with the old layout (a second
# binary in Contents/MacOS):
#   C1. that binary run directly;
#   C2. LaunchServices starting the main app, which execs into it (the old
#       launcher);
#   C3. a bare binary outside any bundle.
# A scene line must show up in at least one run: a log that shows nothing
# proves nothing.
set -uo pipefail
app=${1:?usage: macos-tray-check.sh TUNLION_APP}
app=$(cd "$app" && pwd)
helper="$app/Contents/Helpers/tunlion-tray.app"
tray="$helper/Contents/MacOS/tunlion-tray"
work=$(mktemp -d)
fail=0
bad() { echo "::error::$*"; fail=1; }
summary=${GITHUB_STEP_SUMMARY:-/dev/null}

sw_vers
echo "### macOS tray check ($(sw_vers -productVersion), $(sw_vers -buildVersion))" >> "$summary"

# --- The bundle --------------------------------------------------------------
[ -x "$tray" ] || bad "no tray helper at $tray"
[ ! -e "$app/Contents/MacOS/tunlion-tray" ] || bad "a tray binary is still in Contents/MacOS"
id=$(plutil -extract CFBundleIdentifier raw "$helper/Contents/Info.plist" 2>&1)
[ "$id" = com.autumated.tunlion.tray ] || bad "the helper's bundle id is '$id'"
exe=$(plutil -extract CFBundleExecutable raw "$helper/Contents/Info.plist" 2>&1)
[ "$exe" = tunlion-tray ] || bad "the helper's CFBundleExecutable is '$exe'"
uie=$(plutil -extract LSUIElement raw "$helper/Contents/Info.plist" 2>&1)
[ "$uie" = true ] || bad "the helper's LSUIElement is '$uie'"
codesign --verify --deep --strict --verbose=2 "$app" || bad "the app's signature does not verify"
codesign -dv "$helper" 2>&1 | grep -q '^Identifier=com.autumated.tunlion.tray$' || bad "the helper is not signed as com.autumated.tunlion.tray"

default_state="$HOME/Library/Application Support/tunlion-desktop"
agents="$HOME/Library/LaunchAgents"

stop_trays() {
  pkill -x tunlion-tray 2>/dev/null || true
  for _ in $(seq 1 40); do pgrep -x tunlion-tray >/dev/null || break; sleep 0.25; done
  pkill -9 -x tunlion-tray 2>/dev/null || true
}

# run NAME STATE_DIR GATED CMD...
# CMD starts the tray, directly or through LaunchServices.
run() {
  local name=$1 state=$2 gated=$3; shift 3
  local oslog="$work/$name.oslog"
  stop_trays
  rm -rf "$state"
  log stream --style compact --level debug --predicate 'process == "tunlion-tray"' > "$oslog" 2>&1 &
  local lp=$!
  sleep 3
  "$@" &
  local starter=$!
  local pid=""
  for _ in $(seq 1 80); do
    pid=$(pgrep -n -x tunlion-tray || true)
    [ -n "$pid" ] && break
    sleep 0.25
  done
  sleep 12
  local path=""
  [ -n "$pid" ] && path=$(ps -o command= -p "$pid" 2>/dev/null || true)
  mkdir -p "$state"
  touch "$state/quit.request"
  for _ in $(seq 1 120); do pgrep -x tunlion-tray >/dev/null || break; sleep 0.25; done
  stop_trays
  kill "$starter" 2>/dev/null || true
  sleep 1
  kill "$lp" 2>/dev/null || true
  wait "$lp" 2>/dev/null || true
  local req err none seen created failed at
  req=$(grep -c 'Requesting scene' "$oslog" || true)
  err=$(grep -c 'Error creating' "$oslog" || true)
  none=$(grep -c 'No scene exists' "$oslog" || true)
  seen=$(grep -cE 'Requesting scene|Error creating|No scene exists' "$oslog" || true)
  created=$(grep -c 'status item created' "$state/tray.log" 2>/dev/null || true)
  failed=$(grep -c 'status item NOT created' "$state/tray.log" 2>/dev/null || true)
  at=$(grep 'tray icon: status item at\|no position' "$state/tray.log" 2>/dev/null | tail -1 | cut -d' ' -f2- || true)
  echo "== $name: pid ${pid:-none} ($path)"
  echo "   created $created, build errors $failed, scene requests $req, scene errors $err, 'no scene' $none, scene lines $seen"
  echo "   $at"
  grep -E 'Requesting scene|Error creating|No scene' "$oslog" | head -6 | cut -c1-300
  echo "   tray.log:"; sed 's/^/     /' "$state/tray.log" 2>/dev/null | tail -8
  echo "| $name | ${gated} | ${created:-0} | ${req} | ${err} | ${at:-} |" >> "$summary"
  total_seen=$((total_seen + seen))
  if [ "$gated" = gated ]; then
    [ -n "$pid" ] || bad "$name: no tray process started"
    case "$path" in *Helpers/tunlion-tray.app/Contents/MacOS/tunlion-tray*) ;; *) bad "$name: the tray ran from '$path', not the helper app" ;; esac
    [ "${created:-0}" -eq 1 ] || bad "$name: the tray created $created status items (tray.log), want exactly 1"
    [ "${failed:-0}" -eq 0 ] || bad "$name: TrayIconBuilder::build failed (tray.log)"
    [ "$err" -eq 0 ] || bad "$name: the menu bar refused the status item's scene $err times"
    [ "$req" -le 3 ] || bad "$name: $req scene requests in 12 s; the status item is being re-requested"
  fi
}

total_seen=0
echo "| run | | items created | scene requests | scene errors | placed |" >> "$summary"
echo "|---|---|---|---|---|---|" >> "$summary"

# A. As a person (or the old login item) starts it. The old LaunchAgent is
# in place first, to check that it is replaced.
mkdir -p "$agents"
rm -f "$agents/com.autumated.tunlion.desktop.plist"
cat > "$agents/tunlion.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
  <dict>
  <key>Label</key>
  <string>tunlion</string>
  <key>ProgramArguments</key>
  <array><string>$app/Contents/MacOS/tunlion-desktop</string><string>--tray</string></array>
  <key>RunAtLoad</key>
  <true/>
  </dict>
</plist>
EOF
run A-open-app "$default_state" gated open "$app" --args --tray
[ ! -e "$agents/tunlion.plist" ] || bad "the old LaunchAgent (label tunlion) is still there"
new_agent="$agents/com.autumated.tunlion.desktop.plist"
if [ -f "$new_agent" ]; then
  plutil -p "$new_agent"
  [ "$(plutil -extract Label raw "$new_agent")" = com.autumated.tunlion.desktop ] || bad "the LaunchAgent's label is wrong"
  grep -q "<string>$tray</string>" "$new_agent" || bad "the LaunchAgent does not run the tray helper ($tray)"
else
  bad "no LaunchAgent at $new_agent"
fi
rm -f "$new_agent" "$agents/tunlion.plist"

# The rest run with their own state, and no login item.
isolated() {
  local s=$1; shift
  env TUNLION_DESKTOP_STATE="$s" TUNLION_CONFIG_DIR="$s/config" TUNLION_DESKTOP_NO_AUTOSTART=1 \
    TUNLION_DESKTOP_NO_UPDATE_CHECK=1 TUNLION_DESKTOP_NO_OPEN=1 "$@" >/dev/null 2>&1
}

# B. As the LaunchAgent starts it.
run B-helper-direct "$work/b" gated isolated "$work/b" "$tray"

# C1 and C2: the old layout, in a copy. The tray binary is signed the way the
# bundler signs a sidecar (identifier = file name).
old="$work/old/tunlion.app"
mkdir -p "$work/old"
cp -R "$app" "$old"
rm -rf "$old/Contents/Helpers"
cp "$tray" "$old/Contents/MacOS/tunlion-tray"
codesign --force --sign - --options runtime "$old/Contents/MacOS/tunlion-tray" 2>&1 | tail -1
run C1-old-second-binary "$work/c1" report isolated "$work/c1" "$old/Contents/MacOS/tunlion-tray"
# The old launcher: LaunchServices starts the main executable, which execs
# into the tray (here a two-line script stands in for it).
mv "$old/Contents/MacOS/tunlion-desktop" "$old/Contents/MacOS/tunlion-desktop.real"
printf '#!/bin/sh\nexec "$(dirname "$0")/tunlion-tray"\n' > "$old/Contents/MacOS/tunlion-desktop"
chmod +x "$old/Contents/MacOS/tunlion-desktop"
run C2-old-exec-via-launchservices "$default_state" report open "$old"
rm -f "$agents/com.autumated.tunlion.desktop.plist"
# C3: a bare binary.
mkdir -p "$work/bare"
cp "$tray" "$work/bare/tunlion-tray"
codesign --force --sign - "$work/bare/tunlion-tray" 2>&1 | tail -1
run C3-bare-binary "$work/c3" report isolated "$work/c3" "$work/bare/tunlion-tray"

pkill -x tunlion 2>/dev/null || true
[ "$total_seen" -gt 0 ] || bad "the unified log showed no scene lines in any run: this check cannot see what it measures"
echo "scene lines seen across runs: $total_seen"
rm -rf "$work"
exit "$fail"
