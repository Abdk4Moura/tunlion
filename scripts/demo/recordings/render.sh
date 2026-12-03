#!/usr/bin/env bash
# Render an asciinema cast to GIF (agg), then MP4 and WebM (ffmpeg).
#
#   scripts/demo/recordings/render.sh IN.cast OUT_BASE [FONT_DIR]
#
# Writes OUT_BASE.gif, OUT_BASE.mp4 and OUT_BASE.webm, and fails if either
# video is 8 MB or more (the site's limit). Needs agg and ffmpeg; run it on a
# lease, not on a small VPS. FONT_DIR, when given, should hold DejaVu Sans
# Mono (the box drawing and dots) and Noto Color Emoji.
set -euo pipefail
IN=${1:?IN.cast}; OUT=${2:?OUT_BASE}; FONTS=${3:-}
args=(-q --font-family "DejaVu Sans Mono,Noto Color Emoji" --font-size 14 --line-height 1.3
  --theme monokai --fps-cap 15 --last-frame-duration 4)
[ -n "$FONTS" ] && args+=(--font-dir "$FONTS")
agg "${args[@]}" "$IN" "$OUT.gif"
# Even dimensions for yuv420p; the GIF's frame timing is kept as is.
even='scale=trunc(iw/2)*2:trunc(ih/2)*2'
# MP4 drops the GIF's last-frame hold, so pad it back (4 s, as agg holds it).
ffmpeg -loglevel error -y -i "$OUT.gif" -vf "$even,tpad=stop_mode=clone:stop_duration=4" -c:v libx264 -preset slow -crf 26 \
  -pix_fmt yuv420p -movflags +faststart "$OUT.mp4"
ffmpeg -loglevel error -y -i "$OUT.gif" -vf "$even" -c:v libvpx-vp9 -crf 38 -b:v 0 \
  -row-mt 1 -pix_fmt yuv420p "$OUT.webm"
for f in "$OUT.mp4" "$OUT.webm"; do
  size=$(stat -c %s "$f")
  [ "$size" -lt 8000000 ] || { echo "$f is $size bytes, over 8 MB" >&2; exit 1; }
done
ls -l "$OUT".gif "$OUT".mp4 "$OUT".webm
