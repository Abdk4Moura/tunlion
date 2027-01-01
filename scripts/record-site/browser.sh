#!/usr/bin/env bash
# browser.sh SHA OUTDIR: the browser app (nothing installed) on build-1.
#
# Two captures, each in light and dark:
#   receive  a CLI device ("studio") runs `tunlion send --code FILE`; the
#            browser picks "Receive a file", enters the code, the file
#            arrives and is saved
#   shell    the CLI makes a temporary-access code (`tunlion add --allow
#            shell --expires 15m`); the browser enters it, reviews, accepts
#            and gets a live terminal on that device; types `uname -sm`, `ls`
#
# Everything runs on 127.0.0.1 on build-1: the commit's backend (from its
# source tree) serving the commit's frontend, built same-origin, and the
# commit's CLI in a scratch HOME and TUNLION_CONFIG_DIR. No owner device,
# daemon or production server is touched. The backend is stopped at the end,
# so every code in the captures is dead.
#
# Writes OUTDIR/publish/browser-<what>-<theme>.{webp,webm} and
# OUTDIR/publish/manifest-browser.json; raw frames and logs under
# OUTDIR/raw/browser/.
#
# Tool caches kept under browser/ between runs: tools-venv (ffmpeg), npm-cache,
# chrome-env (libraries and fonts). The built app and the scratch are removed.
#
# Environment: RS_WORK (/work/builder/agents/site-record), RS_BROWSER_BIN (a
# CLI to use instead of cache/SHA/cli/tunlion), RS_PY (python with flask,
# flask-socketio and eventlet for the backend), RS_THEMES ("light dark"),
# RS_ONLY ("receive shell"), RS_CHROME (chromium executable).
set -euo pipefail
[ $# -eq 2 ] || { sed -n '2,25p' "$0"; exit 2; }
SHA=$1; OUTDIR=$2
SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
: "${RS_WORK:=/work/builder/agents/site-record}"
: "${RS_PY:=/work/builder/agents/b1-worker/venv/bin/python}"
: "${RS_THEMES:=light dark}"
: "${RS_ONLY:=receive shell}"
C=$RS_WORK/cache/$SHA
B=$RS_WORK/browser
W=$B/work-$$                       # scratch, removed at the end
RAW=$OUTDIR/raw/browser
PUB=$OUTDIR/publish
mkdir -p "$B" "$W" "$RAW" "$PUB"
say() { echo "browser: $*" >&2; }
die() { say "$*"; echo "$*"; exit 1; }

cleanup() {
  [ -f "$W/pids" ] && while read -r p; do kill "$p" 2>/dev/null || true; done <"$W/pids"
  pkill -u "$(id -u)" -f "$W/" 2>/dev/null || true
  rm -rf "$W"
}
trap cleanup EXIT

# ---- inputs of this commit
[ -d "$C/src/frontend" ] || die "no source for ${SHA:0:9} at $C/src (run fetch.sh first)"
BIN=${RS_BROWSER_BIN:-$C/cli/tunlion}
[ -x "$BIN" ] || BIN=$C/app/usr/bin/tunlion
[ -x "$BIN" ] || die "no CLI for ${SHA:0:9} (cache/SHA/cli/tunlion or app/usr/bin/tunlion)"
say "CLI: $("$BIN" --version 2>&1 | head -1)"
"$RS_PY" -c 'import flask, flask_socketio, eventlet' 2>/dev/null || die "RS_PY=$RS_PY lacks the backend deps"

# ---- tools: an ffmpeg with VP9 (imageio-ffmpeg's static build; build-1 has no
# system ffmpeg and Playwright's only encodes VP8) and Pillow for WebP (the
# shared site-record venv when it has it)
TV=$B/tools-venv
if ! "$TV/bin/python" -c 'import imageio_ffmpeg' 2>/dev/null; then
  python3 -m venv "$TV" && "$TV/bin/pip" -q install imageio-ffmpeg
fi
FFMPEG=$("$TV/bin/python" -c 'import imageio_ffmpeg; print(imageio_ffmpeg.get_ffmpeg_exe())')
IMGPY=$RS_WORK/venv/bin/python
if ! "$IMGPY" -c 'from PIL import features; assert features.check("webp")' 2>/dev/null; then
  "$TV/bin/python" -c 'import PIL' 2>/dev/null || "$TV/bin/pip" -q install pillow
  IMGPY=$TV/bin/python
fi

# ---- Chromium's shared libraries and fonts, unpacked from Ubuntu debs (no
# sudo on build-1, which has neither). The UI's sans stack resolves to Roboto
# (listed in the app's stack; the Android/ChromeOS face) and mono to JetBrains
# Mono (also listed), so every run renders the same glyphs.
CE=$B/chrome-env
if [ ! -f "$CE/ok" ]; then
  say "unpacking Chromium libraries and fonts"
  rm -rf "$CE"; mkdir -p "$CE/debs" "$CE/root" "$CE/fontcache"
  ( cd "$CE/debs" && apt-get download -q libnspr4 libnss3 libatk1.0-0t64 libatk-bridge2.0-0t64 libatspi2.0-0t64 \
      libx11-6 libxcomposite1 libxdamage1 libxext6 libxfixes3 libxrandr2 libgbm1 libxcb1 libasound2t64 libxau6 \
      libxdmcp6 libxrender1 libxi6 libwayland-server0 libdrm2 libxkbcommon0 libbsd0 libmd0 \
      fonts-roboto-unhinted fonts-jetbrains-mono fonts-dejavu-core fonts-noto-color-emoji >/dev/null 2>&1 ) \
    || die "apt-get download of the Chromium libraries failed"
  for d in "$CE"/debs/*.deb; do dpkg -x "$d" "$CE/root"; done
  rm -rf "$CE/debs"
  cat >"$CE/fonts.conf" <<XML
<?xml version="1.0"?><!DOCTYPE fontconfig SYSTEM "fonts.dtd"><fontconfig>
<dir>$CE/root/usr/share/fonts</dir><cachedir>$CE/fontcache</cachedir>
<alias><family>system-ui</family><prefer><family>Roboto</family></prefer></alias>
<alias><family>sans-serif</family><prefer><family>Roboto</family><family>DejaVu Sans</family></prefer></alias>
<alias><family>ui-monospace</family><prefer><family>JetBrains Mono</family></prefer></alias>
<alias><family>monospace</family><prefer><family>JetBrains Mono</family><family>DejaVu Sans Mono</family></prefer></alias>
<alias><family>emoji</family><prefer><family>Noto Color Emoji</family></prefer></alias>
<match target="font"><edit name="antialias" mode="assign"><bool>true</bool></edit><edit name="hintstyle" mode="assign"><const>hintslight</const></edit><edit name="rgba" mode="assign"><const>none</const></edit></match>
</fontconfig>
XML
  touch "$CE/ok"
fi
export LD_LIBRARY_PATH=$CE/root/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
export FONTCONFIG_FILE=$CE/fonts.conf

# ---- the commit's frontend, built same-origin (the backend serves it)
APP=$B/app-${SHA:0:12}
if [ ! -f "$APP/frontend/dist/index.html" ]; then
  say "building the frontend of ${SHA:0:9}"
  rm -rf "$APP"; mkdir -p "$APP"
  cp -a "$C/src/frontend" "$APP/frontend"
  rm -rf "$APP/frontend/node_modules" "$APP/frontend/dist"
  mkdir -p "$APP/scripts"   # postbuild copies ../scripts/install.sh when present
  ( cd "$APP/frontend" && export PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm_config_cache=$B/npm-cache \
      && nice -n 10 npm ci --no-audit --no-fund --loglevel=error >"$RAW/npm-ci.log" 2>&1 \
      && VITE_TUNLION_API= nice -n 10 npm run build >"$RAW/vite-build.log" 2>&1 ) \
    || { tail -20 "$RAW/npm-ci.log" "$RAW/vite-build.log" >&2; die "frontend build failed"; }
  # Only the served build and the runtime Playwright are needed later.
fi
# The page must not even preconnect to production: drop the resource hints.
sed -i '/rel="\(preconnect\|dns-prefetch\)"/d' "$APP/frontend/dist/index.html"
# The backend from this commit, next to the built app (it serves ../frontend/dist).
rm -rf "$APP/backend"; cp -a "$C/src/backend" "$APP/backend"
rm -rf "$APP/backend/__pycache__"
# It binds 0.0.0.0; this run keeps it on loopback.
sed -i 's/host="0.0.0.0"/host="127.0.0.1"/' "$APP/backend/app.py"
grep -q 'host="127.0.0.1"' "$APP/backend/app.py" || die "could not pin the backend to 127.0.0.1"

CHROME=${RS_CHROME:-}
if [ -z "$CHROME" ]; then
  for d in $(ls -d "$HOME"/.cache/ms-playwright/chromium_headless_shell-* 2>/dev/null | sort -t- -k2 -n -r); do
    [ -x "$d/chrome-headless-shell-linux64/chrome-headless-shell" ] && { CHROME=$d/chrome-headless-shell-linux64/chrome-headless-shell; break; }
  done
fi
[ -x "$CHROME" ] || die "no chromium headless shell under ~/.cache/ms-playwright"
if ldd "$CHROME" | grep -q 'not found'; then die "Chromium still lacks: $(ldd "$CHROME" | grep 'not found' | tr -s ' \n' ' ')"; fi

# ---- record
set +e
NODE_PATH=$APP/frontend/node_modules \
RS_APP=$APP RS_BIN=$BIN RS_PY=$RS_PY RS_W=$W RS_RAW=$RAW RS_PUB=$PUB RS_SHA=$SHA \
RS_FFMPEG=$FFMPEG RS_TOOLS_PY=$IMGPY RS_CHROME=$CHROME RS_SELF=$SELF \
RS_PTYDRIVE=$C/src/frontend/tests/ptydrive.py RS_THEMES=$RS_THEMES RS_ONLY=$RS_ONLY \
  nice -n 5 node "$SELF/browser-record.cjs" 2>&1 | tee "$RAW/record.log" >&2
rc=${PIPESTATUS[0]}
set -e
[ -f "$PUB/manifest-browser.json" ] || rc=1
[ "${RS_BROWSER_KEEP:-0}" = 1 ] || rm -rf "$APP"
if [ "$rc" != 0 ]; then
  tail -1 "$RAW/record.log"
  exit 1
fi
say "done: $(ls "$PUB" | grep -c '^browser-') files"
