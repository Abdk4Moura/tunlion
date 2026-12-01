#!/usr/bin/env bash
# Place the pinned build tools for this OS (build-tools.sha256) in the Tauri
# tools cache, each verified by sha256, so `tauri build` downloads nothing.
#
#   desktop/scripts/build-tools.sh [CACHE_DIR]
#
# CACHE_DIR defaults to the bundler's: ~/.cache/tauri on Linux,
# %LOCALAPPDATA%\tauri on Windows (Git Bash), ~/Library/Caches/tauri on macOS.
#
# A file already in the cache (actions/cache restores them) is checked, not
# trusted: a wrong hash is replaced. A download that does not match its pin
# is retried, then fails the build; nothing unverified is ever left in the
# cache. A pinned zip is unpacked afresh from the verified zip every run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

case "$(uname -s)" in
  Linux) os=linux; default=${XDG_CACHE_HOME:-$HOME/.cache}/tauri ;;
  Darwin) os=macos; default=$HOME/Library/Caches/tauri ;;
  MINGW* | MSYS* | CYGWIN*) os=windows; default=$(cygpath -u "$LOCALAPPDATA")/tauri ;;
  *) echo "build-tools: unknown OS $(uname -s)" >&2; exit 1 ;;
esac
cache=${1:-$default}
mkdir -p "$cache"

if command -v sha256sum >/dev/null; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
else
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi
check() { [ -f "$1" ] && [ "$(sha "$1")" = "$2" ]; }

# On Windows python3 can be the Store stub; plain python is the real one.
if [ "$os" = windows ]; then py=python; else py=python3; fi

# Unpack a verified zip into a fresh directory. Paths are relative with the
# cache as cwd, so a native Windows python reads them too.
unzip_into() { # zip, destination dir, prefix to strip (or "")
  rm -rf "${cache:?}/$2"
  (cd "$cache" && "$py" -I -c '
import os, sys, zipfile
src, dest, strip = sys.argv[1:4]
with zipfile.ZipFile(src) as z:
    for m in z.infolist():
        name = m.filename
        if strip:
            if not name.startswith(strip):
                continue
            name = name[len(strip):]
        parts = [p for p in name.split("/") if p]
        if not parts or m.is_dir():
            continue
        if ".." in parts or name.startswith("/") or ":" in name or "\\" in name:
            sys.exit("unsafe path in %s: %s" % (src, m.filename))
        out = os.path.join(dest, *parts)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with z.open(m) as r, open(out, "wb") as w:
            w.write(r.read())
' "$1" "$2" "$3")
}

n=0
while read -r ros sum rel url into; do
  [ "$ros" = "$os" ] || continue
  n=$((n + 1))
  dest="$cache/$rel"
  if check "$dest" "$sum"; then
    echo "build-tools: ok (cached) $rel"
  else
    mkdir -p "$(dirname "$dest")"
    tmp=$(mktemp "$cache/.dl.XXXXXX")
    ok=""
    for attempt in 1 2 3; do
      if curl -fsSL --retry 2 -o "$tmp" "$url" && check "$tmp" "$sum"; then
        ok=1
        break
      fi
      echo "build-tools: attempt $attempt for $rel did not match its pin" >&2
      sleep $((attempt * 3))
    done
    if [ -z "$ok" ]; then
      rm -f "$tmp"
      echo "build-tools: $rel does not match its pinned sha256 $sum; refusing to build with it" >&2
      exit 1
    fi
    chmod +x "$tmp"
    mv "$tmp" "$dest"
    echo "build-tools: ok (downloaded, verified) $rel"
  fi
  if [ -n "${into:-}" ]; then
    dir=${into%%,*}
    strip=""
    case "$into" in *,strip:*) strip=${into#*,strip:} ;; esac
    unzip_into "$rel" "$dir" "$strip"
    echo "build-tools: unpacked $rel into $dir"
  fi
done < <(grep -v '^[[:space:]]*#' "$here/build-tools.sha256" | grep -v '^[[:space:]]*$')
echo "build-tools: $n pinned tools for $os in $cache"
