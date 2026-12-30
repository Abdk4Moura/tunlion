#!/usr/bin/env bash
# Sourced by lib/fixture.sh and lib/access.sh.
# --- The pair ceremony, the way two people do it ---
# The owner (a person at a terminal) runs `add --for device --via code`; the
# device runs `join <code>`; each answers its own prompt. Both are run on a
# pseudo terminal, so the owner's "Add it?" is the person's yes and signs the
# Enrol, and the device's own question is answered no. The one way a gate makes
# a device of the owner's: no `enrol` verb, no second fixture.
#   own_device_by_code OWNER_CONFIG_DIR JOINER_CONFIG_DIR TAG
# Logs are $WORK/TAG.owner.log and $WORK/TAG.join.log; returns 0 when the owner
# said the device is one of its own. Needs $BIN, $SERVER and $WORK.
_ceremony_wait() {  # $1 file, $2 regex, $3 seconds, [$4 pid: give up when it exits]
  # Returns when the text is in the file, a prompt's last line included. The
  # bytes are read one at a time as `tail` hands them over, so a prompt that
  # ends without a newline matches the moment it is printed. (A line reader
  # matched it only when the timeout closed the pipe: every gate answered
  # "Add it?" at the full 60 s, exactly the pairing budget.) The read blocks
  # until a byte or the deadline; nothing polls. With a pid, the read also
  # ends when that process exits (tail --pid): text it never printed will not
  # come, so the wait does not run to its deadline.
  local end=$((SECONDS + $3)) text="" c left rc=1 tfd tpid
  exec {tfd}< <(exec tail -c +1 -F ${4:+--pid="$4"} "$1" 2>/dev/null)
  tpid=$!
  while left=$((end - SECONDS)); [ "$left" -gt 0 ]; do
    IFS= read -r -N1 -t "$left" -u "$tfd" c || break
    text+=$c
    if [[ $text =~ $2 ]]; then rc=0; break; fi
  done
  kill "$tpid" 2>/dev/null
  exec {tfd}<&-
  return $rc
}
own_device_by_code() {
  local od=$1 jd=$2 tag=$3 ofd jfd code="" ocmd jcmd p; local -a cpids=()
  rm -f "$WORK/$tag.oin" "$WORK/$tag.jin"
  mkfifo "$WORK/$tag.oin" "$WORK/$tag.jin"
  exec {ofd}<>"$WORK/$tag.oin" {jfd}<>"$WORK/$tag.jin"
  : >"$WORK/$tag.owner.log"; : >"$WORK/$tag.join.log"
  ocmd=$(printf '%q ' env -u TUNLION_NONINTERACTIVE TUNLION_CONFIG_DIR="$od" NO_COLOR=1 "$BIN" --server "$SERVER" add --for device --via code)
  script -qec "$ocmd" /dev/null <&"$ofd" >"$WORK/$tag.owner.log" 2>&1 &
  cpids+=($!)
  if _ceremony_wait "$WORK/$tag.owner.log" "press Enter for a generated pair" 30; then
    printf '\r' >&"$ofd"
    # The character after the code is matched too: a match on bytes as they
    # arrive could otherwise end inside a code still being written.
    _ceremony_wait "$WORK/$tag.owner.log" "tunlion.net/j#[a-z0-9-]+[^a-z0-9-]" 30 \
      && code=$(grep -oE "tunlion.net/j#[a-z0-9-]+" "$WORK/$tag.owner.log" | head -1 | sed 's/.*#//')
  fi
  local rc=1
  if [ -n "$code" ]; then
    OWN_CODE=$code
    jcmd=$(printf '%q ' env -u TUNLION_NONINTERACTIVE TUNLION_CONFIG_DIR="$jd" NO_COLOR=1 "$BIN" --server "$SERVER" join "$code")
    script -qec "$jcmd" /dev/null <&"$jfd" >"$WORK/$tag.join.log" 2>&1 &
    cpids+=($!)
    _ceremony_wait "$WORK/$tag.owner.log" "Add it\\? \\[y/N\\]" 60 && printf 'y\r' >&"$ofd"
    _ceremony_wait "$WORK/$tag.join.log" "reachable when this window is closed" 60 && printf 'n' >&"$jfd"
    _ceremony_wait "$WORK/$tag.owner.log" "is one of your devices" 60 && rc=0
    # The owner is asked the same question when no daemon serves its config
    # dir, and is answered the same way. With a daemon it is not asked and
    # exits, which ends the wait. Unanswered, the owner sat at the question
    # until the reaping below killed it, 10 s of every ceremony.
    [ "$rc" = 0 ] && _ceremony_wait "$WORK/$tag.owner.log" "reachable when this window is closed" 10 "${cpids[0]}" \
      && printf 'n' >&"$ofd"
  fi
  # A gate never installs a background service (a CI runner, or a shared build
  # host, must not get one): the device answered "n", Not now.
  if grep -q "installed as a user service\|installed as a system service" "$WORK/$tag.join.log" 2>/dev/null; then
    echo "ceremony: the device installed a background service; a gate must answer Not now" >&2
    rc=1
  fi
  exec {ofd}>&- {jfd}>&-
  for p in "${cpids[@]}"; do timeout 10 tail --pid="$p" -f /dev/null 2>/dev/null; kill "$p" 2>/dev/null; done
  return $rc
}
