#!/usr/bin/env bash
# Event waits shared by the root and macOS overlay gates.
#
# wait_log FILE FROM REGEX SECS: block until a line at or after FROM matches
# REGEX, using a private FIFO and bash read -t.  No sleep, no poll, no process
# substitution, so it works with the stock macOS bash 3.2.
wait_log() {
  local file="$1" from="$2" re="$3" secs="$4"
  local fifo tailpid line end rc=1
  fifo=$(mktemp "${TMPDIR:-/tmp}/tl-wait-log.XXXXXX") || return 2
  rm -f "$fifo"
  mkfifo "$fifo" || return 2
  : >> "$file" 2>/dev/null || true
  tail -n +"$from" -f "$file" 2>/dev/null >"$fifo" &
  tailpid=$!
  exec 8<"$fifo"
  rm -f "$fifo"
  end=$((SECONDS + secs))
  while [ "$SECONDS" -lt "$end" ]; do
    if IFS= read -r -t $((end - SECONDS)) line <&8; then
      if [[ "$line" =~ $re ]]; then rc=0; break; fi
    else
      break
    fi
  done
  kill "$tailpid" 2>/dev/null
  exec 8>&-
  wait "$tailpid" 2>/dev/null
  return "$rc"
}

# Milliseconds from a monotonic clock (not the wall clock).
monotonic_ms() {
  local py="${TUNLION_TEST_VENV:-python3}"
  "$py" -c 'import time; print(int(time.monotonic() * 1000))'
}
