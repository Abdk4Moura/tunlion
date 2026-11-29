#!/bin/sh
# tunlion .deb/.rpm post-install script.
#
# On an UPGRADE only: if a tunlion daemon is running, it is still the old
# binary (the kernel keeps its inode). Print how to restart it. This script
# never restarts or starts anything: a user-level systemd unit lives on that
# user's session bus, which a root package script cannot reach safely, and a
# daemon that was not running must stay stopped.
#
# dpkg calls this as `postinst configure <old-version>` (old version empty on
# a fresh install); rpm calls %post with the number of installed instances
# (1 = fresh install, 2 or more = upgrade).
set -u

upgrade=no
case "${1:-}" in
  configure) [ -n "${2:-}" ] && upgrade=yes ;;
  [0-9]*) [ "$1" -ge 2 ] 2>/dev/null && upgrade=yes ;;
esac
[ "$upgrade" = yes ] || exit 0

# Find `tunlion up` processes from /proc, so this works without procps.
pids=""
for d in /proc/[0-9]*; do
  [ -r "$d/cmdline" ] || continue
  set -f # the argv words must not glob (and /proc/[0-9]* above must)
  # shellcheck disable=SC2046 # splitting the NUL-separated argv is the point
  set -- $(tr '\000' ' ' < "$d/cmdline" 2>/dev/null)
  set +f
  while [ "$#" -gt 1 ]; do
    case "$1" in
      tunlion|*/tunlion)
        if [ "$2" = up ]; then
          pids="$pids ${d#/proc/}"
        fi
        break
        ;;
    esac
    shift
  done
done
[ -n "$pids" ] || exit 0

echo "tunlion: a running daemon (pid$pids) is still on the previous binary."
echo "tunlion: this package does not restart it. As the user who runs it, restart with ONE of:"
echo "    systemctl --user restart tunlion      (started by tunlion up --install, user unit)"
echo "    sudo systemctl restart tunlion        (system unit)"
echo "    tunlion down --yes && tunlion up --detach   (started by hand; add its original up flags)"
exit 0
