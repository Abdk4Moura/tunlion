#!/usr/bin/env bash
# Sourced-only helper: finding a gate's own daemons by the config dir they run
# with.
#
#   config_dir_pids BIN DIR...   the pid of every running process of the binary
#                                BIN whose environment holds
#                                TUNLION_CONFIG_DIR=DIR for one of the DIRs, one
#                                per line
#
# A process listed and then read can exit in between: that is normal (a daemon
# stopping, or every process of the gate getting the same TERM), and such a
# process is not running, so it is not ours to stop or count. The environments
# are read in one pass by grep, which opens each /proc/PID/environ itself, so a
# process that is gone is a file grep cannot open: it is skipped, with grep's
# own message discarded. A redirect written by the shell (`<"/proc/$p/environ"
# 2>/dev/null`) cannot do this: the shell opens the file before the command's
# `2>/dev/null` is in place, so the vanished pid's message reaches the gate's
# output. The binary is matched by /proc/PID/exe, not by the process name,
# because CI runs a copy of the binary under another name (tunlion-hooks-df),
# and children a daemon starts (ip, a served shell) inherit its environment but
# not its binary. Processes of other users cannot be read and are skipped the
# same way.
config_dir_pids() {
  local bin d p exe
  local -a pats=()
  bin=$(readlink -f "$1" 2>/dev/null) || return 0
  shift
  for d in "$@"; do pats+=(-e "TUNLION_CONFIG_DIR=$d"); done
  [ "${#pats[@]}" -gt 0 ] || return 0
  # grep exits 2 when any file could not be read; the matches it printed are
  # still the answer, so its status is not.
  for p in $(grep -lxzF "${pats[@]}" /proc/[0-9]*/environ 2>/dev/null | sed -n 's#^/proc/\([0-9][0-9]*\)/environ$#\1#p'); do
    exe=$(readlink "/proc/$p/exe" 2>/dev/null) || continue
    [ "$exe" = "$bin" ] && echo "$p"
  done
  return 0
}
