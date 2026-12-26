#!/usr/bin/env bash
# Match a command's output only after the command has finished.
#
# Never `cmd | grep -q PATTERN` in a script that sets pipefail: grep -q exits
# at the first match, a cmd still writing then gets SIGPIPE (status 141), and
# pipefail makes 141 the status of the whole pipeline, so a line that WAS
# there reads as missing.  iproute2 writes `ip addr show` in several writes
# (one per line group), so the overlay chaos gate read an intact foreign
# address as removed by the daemon.
#
# output_has GREP_FLAGS PATTERN CMD [ARG...]: run CMD to completion (stderr
# dropped, its exit status ignored), then grep its stdout.  GREP_FLAGS is one
# word, e.g. -qF or -Eq.  Works with the stock macOS bash 3.2.
output_has() {
  local flags="$1" pattern="$2" out
  shift 2
  out=$("$@" 2>/dev/null) || true
  # shellcheck disable=SC2086
  grep $flags -- "$pattern" <<<"$out" >/dev/null
}
