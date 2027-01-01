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

# The state check `tunlion update` asks before it swaps (update_cmd.rs
# new_build_refuses_state): a package swaps first and cannot refuse, so it
# asks now, before anyone restarts. For each running daemon, as its user and
# with its config location, `id` is run by the binary it still runs
# (/proc/PID/exe) and by the one just installed. When the old one reads the
# state and the new one answers "no identity it can read" (exit 9), the
# restart would leave that device without a daemon: say so, and keep it
# running. A daemon that cannot be asked (no runuser) is not judged.
unreadable=""
for pid in $pids; do
  command -v runuser >/dev/null 2>&1 || break
  user=$(stat -c %U "/proc/$pid" 2>/dev/null) || continue
  set -f
  # shellcheck disable=SC2046 # one NAME=value word per line of its environment
  set -- $(tr '\000' '\n' < "/proc/$pid/environ" 2>/dev/null | grep -E '^(HOME|XDG_CONFIG_HOME|TUNLION_CONFIG_DIR)=[^ ]*$')
  set +f
  runuser -u "$user" -- env -i PATH=/usr/bin:/bin TUNLION_NONINTERACTIVE=1 "$@" "/proc/$pid/exe" id >/dev/null 2>&1
  old=$?
  runuser -u "$user" -- env -i PATH=/usr/bin:/bin TUNLION_NONINTERACTIVE=1 "$@" /usr/bin/tunlion id >/dev/null 2>&1
  new=$?
  if [ "$old" -eq 0 ] && [ "$new" -eq 9 ]; then
    unreadable="$unreadable $pid"
  fi
done
if [ -n "$unreadable" ]; then
  echo "tunlion: the version just installed cannot read the state of the running daemon (pid$unreadable), which the previous binary reads."
  echo "tunlion: do not restart that daemon: it would not start again. It keeps running the previous binary."
  echo "tunlion: reinstall the previous version, or set the device up again first (tunlion down, tunlion reset, then tunlion setup or tunlion join <code>)."
  exit 0
fi

echo "tunlion: a running daemon (pid$pids) is still on the previous binary."
echo "tunlion: this package does not restart it. As the user who runs it, restart with ONE of:"
echo "    systemctl --user restart tunlion      (started by tunlion up --install, user unit)"
echo "    sudo systemctl restart tunlion        (system unit)"
echo "    tunlion down --yes && tunlion up --detach   (started by hand; add its original up flags)"
exit 0
