#!/bin/sh
# tunlion desktop .deb/.rpm: remove the `tl` shortcut on uninstall, only when
# it is ours (a symlink to tunlion). An upgrade keeps it: dpkg calls prerm
# with `upgrade`, rpm calls %preun with 1 or more.
set -u
case "${1:-}" in
  remove|purge|0) ;;
  *) exit 0 ;;
esac
link=/usr/bin/tl
if [ -L "$link" ] && [ "$(readlink "$link")" = tunlion ]; then
  rm -f "$link"
fi
exit 0
