#!/usr/bin/env bash
# android.sh SHA OUTDIR: the Android app's screens for the site, on build-1.
#
# An emulator of its own (AVD site-record, made and deleted here; console
# port RS_EMU_PORT, 5620), the commit's debug APK and CLI from
# $RS_WORK/cache/SHA (fetch.sh), and a throwaway mesh on a local backend.
# Writes OUTDIR/publish/android-*.{webp,avif,webm} and manifest-android.json,
# raw PNGs and logs under OUTDIR/raw/android/. See android.py for what is
# captured and which screens come from the debug build's demo mode.
#
# Paths (environment, build-1's defaults):
#   RS_WORK            /work/builder/agents/site-record
#   ANDROID_HOME       /work/builder/agents/android/tools/sdk
#   RS_EMU_LIBS        the emulator's X libraries (no desktop on the box)
#   TUNLION_TEST_VENV  a python with backend/requirements.txt
set -euo pipefail
[ $# -ge 2 ] || { sed -n '2,16p' "$0"; exit 2; }
SHA=$1 OUTDIR=$2; shift 2
SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
: "${RS_WORK:=/work/builder/agents/site-record}"
: "${ANDROID_HOME:=/work/builder/agents/android/tools/sdk}"
: "${RS_EMU_LIBS:=/work/builder/agents/android/tools/xlibs/root/usr/lib/x86_64-linux-gnu:/work/builder/agents/android/tools/xlibs/root/lib/x86_64-linux-gnu}"
: "${TUNLION_TEST_VENV:=/work/builder/agents/b1-worker/venv/bin/python}"
export RS_WORK ANDROID_HOME RS_EMU_LIBS TUNLION_TEST_VENV

[ -x "$ANDROID_HOME/emulator/emulator" ] || { echo "no Android emulator at $ANDROID_HOME"; exit 3; }
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "no access to /dev/kvm"; exit 3; }
[ -d "$ANDROID_HOME/system-images/android-34/google_apis/x86_64" ] || { echo "no android-34 google_apis x86_64 image"; exit 3; }

# The image tools: Pillow (WebP, AVIF) and a static ffmpeg (WebM), in a venv of our own.
V=$RS_WORK/android/venv
if ! "$V/bin/python" -c 'import PIL, imageio_ffmpeg' 2>/dev/null; then
  python3 -m venv "$V"
  "$V/bin/pip" -q install pillow imageio-ffmpeg
fi
RS_FFMPEG=$("$V/bin/python" -c 'import imageio_ffmpeg; print(imageio_ffmpeg.get_ffmpeg_exe())')
export RS_FFMPEG
mkdir -p "$OUTDIR/publish" "$OUTDIR/raw/android"
exec "$V/bin/python" -u "$SELF/android.py" "$SHA" "$OUTDIR" "$@"
