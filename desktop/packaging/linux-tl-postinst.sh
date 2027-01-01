#!/bin/sh
# tunlion desktop .deb/.rpm: link the `tl` shortcut to /usr/bin/tunlion (the
# tray's cmdline::NAMES, the same two names everywhere). Never replaces a tl
# something else installed: /usr/bin/tl or any other tl on PATH is left alone.
set -u
link=/usr/bin/tl
if [ -L "$link" ] && [ "$(readlink "$link")" = tunlion ]; then
  exit 0
fi
if [ -e "$link" ] || [ -L "$link" ] || command -v tl >/dev/null 2>&1; then
  echo "tunlion: not installing the 'tl' shortcut: another tl is there ($(command -v tl 2>/dev/null || echo "$link"))"
  exit 0
fi
ln -s tunlion "$link" || true
exit 0
