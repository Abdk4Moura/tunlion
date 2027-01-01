#!/usr/bin/env bash
# desktop.sh SHA OUTDIR: the Linux desktop app's window, on build-1.
#
# A throwaway mesh (laptop = the owner, studio, nas; own config dir and HOME
# each) on a local backend from SHA's source, a few rules made by the CLI,
# then the commit's AppImage on a private Xvfb display (3840x2160, scale 2)
# and session bus, driven through its accessibility tree by the flow check's
# helpers (desktop/). Only the app's own window is captured (import -window,
# refused for any other window). Light and dark through the private portal.
#
# Publishes OUTDIR/publish/desktop-linux-<state>-<light|dark>.webp, the Let
# someone in loop desktop-linux-flow-letin.webp, and manifest-desktop.json.
set -uo pipefail
SHA=$1 OUTDIR=$2
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
: "${RS_WORK:=/work/builder/agents/site-record}"
: "${XROOT:=/work/builder/agents/flowcheck/xroot}"
: "${RS_DISPLAY:=:96}"
C=$RS_WORK/cache/$SHA
DW=$OUTDIR/raw/desktop
PUB=$OUTDIR/publish
BIN=$C/cli/tunlion
PY=$RS_WORK/venv/bin/python
rm -rf "$DW"; mkdir -p "$DW/mesh" "$DW/snaps" "$DW/tmp" "$PUB"
log() { echo "desktop: $*" >&2; }

# ---- fonts: Inter (OFL) for the UI, as the earlier captures, in a private fontconfig
FONTS=$RS_WORK/fonts
if ! ls "$FONTS"/Inter-Regular.ttf >/dev/null 2>&1; then
  mkdir -p "$FONTS"
  if [ -d /work/builder/agents/sitemedia/app/fonts ]; then
    cp /work/builder/agents/sitemedia/app/fonts/Inter-*.ttf "$FONTS/"
  else
    curl -fsSL -o "$FONTS/inter.zip" https://github.com/rsms/inter/releases/download/v3.19/Inter-3.19.zip
    (cd "$FONTS" && unzip -q -j inter.zip 'Inter Desktop/Inter-Regular.otf' 'Inter Desktop/Inter-Medium.otf' \
      'Inter Desktop/Inter-SemiBold.otf' && rm inter.zip)
  fi
fi
mkdir -p "$DW/fc/cache"
cat > "$DW/fc/fonts.conf" <<EOF
<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <dir>$FONTS</dir>
  <dir>$XROOT/usr/share/fonts/truetype/dejavu</dir>
  <cachedir>$DW/fc/cache</cachedir>
  <config><rescan><int>0</int></rescan></config>
  <match target="font"><edit name="antialias" mode="assign"><bool>true</bool></edit><edit name="hinting" mode="assign"><bool>true</bool></edit><edit name="hintstyle" mode="assign"><const>hintslight</const></edit><edit name="rgba" mode="assign"><const>none</const></edit></match>
  <alias binding="strong"><family>sans-serif</family><prefer><family>Inter</family><family>DejaVu Sans</family></prefer></alias>
  <alias binding="strong"><family>system-ui</family><prefer><family>Inter</family></prefer></alias>
  <alias binding="strong"><family>serif</family><prefer><family>Inter</family></prefer></alias>
  <alias binding="strong"><family>monospace</family><prefer><family>DejaVu Sans Mono</family></prefer></alias>
  <match target="pattern"><test qual="all" name="family" compare="not_eq"><string>DejaVu Sans Mono</string></test><test qual="all" name="family" compare="not_eq"><string>monospace</string></test><edit name="family" mode="prepend_first"><string>Inter</string></edit></match>
</fontconfig>
EOF

# ---- the throwaway mesh
W=$DW/mesh
SERVER=$(bash "$HERE/backend.sh" start "$SHA" "$W/backend" | tail -1)
case "$SERVER" in http*) ;; *) log "no backend"; exit 1;; esac
export TUNLION_AUTO_PROXY=0 TUNLION_NONINTERACTIVE=1 NO_COLOR=1
denv() { echo "HOME=$W/home-$1 TUNLION_CONFIG_DIR=$W/$1 TUNLION_SERVER=$SERVER TUNLION_AUTO_PROXY=0 XDG_RUNTIME_DIR=$W/run-$1"; }
as() { local n=$1; shift; env $(denv "$n") "$BIN" "$@"; }
for n in laptop studio nas; do mkdir -p "$W/home-$n" "$W/$n-drop" "$W/run-$n"; chmod 700 "$W/run-$n"; done
cleanup() {
  [ -n "${RUNDIR:-}" ] && touch "$RUNDIR/stop"
  sleep 2
  [ -n "${XP:-}" ] && kill "${OP:-}" "$XP" 2>/dev/null
  for n in laptop studio nas; do as $n down --yes >/dev/null 2>&1; done
  pkill -u "$(id -u)" -f "$DW/" 2>/dev/null
  bash "$HERE/backend.sh" stop "$SHA" "$W/backend" >/dev/null 2>&1
  rm -rf "$DW/tmp" "$DW/fc/cache" "$W"/home-* "$W/laptop.phrase"
}
trap cleanup EXIT
env HOME=$W/home-laptop TUNLION_CONFIG_DIR=$W/laptop "$BIN" --server "$SERVER" setup --posture files --primary-device \
  --name laptop --phrase-out "$W/laptop.phrase" --yes > "$W/setup.log" 2>&1 || { log "setup failed"; tail "$W/setup.log"; exit 1; }
as laptop up --detach --dir "$W/laptop-drop" >/dev/null
WORK=$W SERVER=$SERVER BIN=$BIN
export WORK SERVER BIN
# shellcheck source=/dev/null
source "$C/src/cli/tests/lib/ceremony.sh"
for n in studio nas; do
  env HOME=$W/home-$n TUNLION_CONFIG_DIR=$W/$n "$BIN" set name "$n" >/dev/null 2>&1
  HOME=$W/home-$n own_device_by_code "$W/laptop" "$W/$n" "join-$n" || { log "join $n failed"; exit 1; }
  as $n up --detach --dir "$W/$n-drop" >/dev/null
done
# Rules the Rules page shows (the owner signs the ones on other devices with
# the phrase, as a person at a terminal would).
as laptop grant nas files --until 30d --json >/dev/null
for g in "laptop shell --on studio" "studio folders --on nas --until 30d"; do
  r=0; as laptop grant $g --json >/dev/null 2>&1 || r=$?
  [ $r = 0 ] || [ $r = 17 ] || log "grant $g: exit $r"
done
as laptop pending confirm --phrase-file - --yes < "$W/laptop.phrase" >/dev/null 2>&1 || true
for _ in $(seq 30); do
  as laptop devices --json 2>/dev/null | grep -c '"online": *true' | grep -q 2 && break; sleep 2
done

# ---- the display, the app (held), the capture sequence
export PATH=$XROOT/wrap:$PATH
ln -sfn "$XROOT/usr/bin" /tmp/fcx
Xvfb "$RS_DISPLAY" -screen 0 3840x2160x24 -xkbdir "$XROOT/usr/share/X11/xkb" -nolisten tcp > "$DW/xvfb.log" 2>&1 &
XP=$!
for _ in $(seq 50); do xdpyinfo -display "$RS_DISPLAY" >/dev/null 2>&1 && break; sleep 0.1; done
export DISPLAY=$RS_DISPLAY
openbox > "$DW/openbox.log" 2>&1 &
OP=$!
sleep 1
export FLOWCHECK_REGISTRYD=$XROOT/wrap/at-spi2-registryd
export FLOWCHECK_APP_ENV="LD_LIBRARY_PATH=$XROOT/usr/lib/x86_64-linux-gnu FONTCONFIG_FILE=$DW/fc/fonts.conf XKB_CONFIG_ROOT=$XROOT/usr/share/X11/xkb SLINT_SCALE_FACTOR=2 WINIT_X11_SCALE_FACTOR=2"
export FLOWCHECK_CLI=$BIN
eval "export $(denv laptop)"
AI=$(find "$C/desktop/linux" -name '*.AppImage' | head -1)
TMPDIR=$DW/tmp bash "$HERE/desktop/flowcheck.sh" "$C/app" --hold --out "$DW/flowcheck" > "$DW/hold.log" 2>&1 &
for _ in $(seq 90); do
  RUNDIR=$(ls -d "$DW"/tmp/flowcheck.* 2>/dev/null | head -1)
  [ -n "$RUNDIR" ] && [ -f "$RUNDIR/env.sh" ] && break
  sleep 1
done
[ -f "${RUNDIR:-/nonexistent}/env.sh" ] || { log "the window never opened"; cat "$DW/hold.log"; exit 1; }
(
  # shellcheck source=/dev/null
  source "$RUNDIR/env.sh"
  export RUN WIN WPID BIN OUT
  HERE=$HERE/desktop; LOG=$DW/drive.log SNAP=$DW/snaps CUR=drive N=0
  mkdir -p "$RUN/steps"
  # shellcheck source=/dev/null
  source "$HERE/helpers.sh"
  ROOT_ID=$(( $(xwininfo -root | awk '/Window id:/ {print $4}') ))
  # shellcheck source=/dev/null
  source "$HERE/seq.sh"
  # shellcheck source=/dev/null
  source "$HERE/tray.sh"
) > "$DW/seq.log" 2>&1 || log "the capture sequence ended early (see $DW/seq.log)"

# ---- publish
RS_PREFIX=desktop-linux "$PY" "$HERE/lib/publish_stills.py" desktop "$SHA" "$OUTDIR" "$DW/snaps" "$HERE/desktop/pages.json"
