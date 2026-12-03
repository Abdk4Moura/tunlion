#!/usr/bin/env bash
# Shared by the recording scripts in this directory: a tmux rig whose panes are
# real shells on leased machines, typed into like a person would, recorded by
# asciinema from outside. Sourced, never run.
#
# The recording host needs tmux and asciinema, and a tunlion that can
# `tunlion shell` into each lease. That outer shell is only the camera's way
# in: every command on screen runs the binary under test ($BIN) with its own
# HOME and config dir under /tmp/tl-demo/<pane>, so no host daemon is touched.

SESSION=${SESSION:-tldemo}
COLS=${COLS:-180}
ROWS=${ROWS:-44}

# rig_start PANE_TITLE... : one pane per title, side by side, no status bar.
rig_start() {
  tmux kill-session -t "$SESSION" 2>/dev/null || true
  tmux kill-session -t "$SESSION-rec" 2>/dev/null || true
  tmux new-session -d -s "$SESSION" -x "$COLS" -y "$ROWS"
  tmux set -t "$SESSION" status off
  tmux set -t "$SESSION" pane-border-status top
  tmux set -t "$SESSION" pane-border-format ' #{pane_title} '
  tmux select-pane -t "$SESSION:0.0" -T "$1"
  shift
  local i=1
  for t in "$@"; do
    tmux split-window -h -t "$SESSION"
    tmux select-pane -t "$SESSION:0.$i" -T "$t"
    i=$((i + 1))
  done
  tmux select-layout -t "$SESSION" even-horizontal
}

# A PANE is its index in window 0, or WINDOW.INDEX for a pane in another window.
pt() { case $1 in *.*) echo "$SESSION:$1" ;; *) echo "$SESSION:0.$1" ;; esac; }

# shown PANE: the pane's text, blank lines dropped.
shown() { tmux capture-pane -p -J -t "$(pt "$1")" | grep -v '^$' || true; }

# wait_for PANE REGEX [SECONDS]: until the pane shows REGEX, or fail.
wait_for() {
  local p=$1 re=$2 t=${3:-60} i=0
  until grep -qE -- "$re" <<<"$(shown "$p")"; do
    i=$((i + 1))
    if [ "$i" -gt $((t * 2)) ]; then
      echo "timed out waiting for /$re/ in pane $p; it shows:" >&2
      shown "$p" | tail -15 >&2
      return 1
    fi
    sleep 0.5
  done
}

# wait_prompt PANE: until the pane's last line is a shell prompt.
wait_prompt() {
  local p=$1 t=${2:-60} i=0
  until grep -qE '\$ ?$' <<<"$(shown "$p" | tail -1)"; do
    i=$((i + 1))
    [ "$i" -gt $((t * 2)) ] && { echo "no prompt in pane $p" >&2; shown "$p" | tail -15 >&2; return 1; }
    sleep 0.5
  done
}

# say PANE TEXT: type TEXT at a person's pace, then Enter.
say() {
  local p=$1 s=$2 i
  for ((i = 0; i < ${#s}; i++)); do
    # A lone ";" is tmux's command separator; "\;" is the character.
    if [ "${s:i:1}" = ";" ]; then
      tmux send-keys -t "$(pt "$p")" -l -- '\;'
    else
      tmux send-keys -t "$(pt "$p")" -l -- "${s:i:1}"
    fi
    sleep 0.035
  done
  sleep 0.3
  tmux send-keys -t "$(pt "$p")" Enter
}

# quiet PANE TEXT: send TEXT at once (off camera only).
quiet() { tmux send-keys -t "$(pt "$1")" -l -- "$2"; tmux send-keys -t "$(pt "$1")" Enter; }

# quiet_wait PANE TEXT [SECONDS]: quiet, then wait until TEXT has finished
# (a marker it prints last; the typed line itself never shows the marker).
quiet_wait() {
  quiet "$1" "$2; echo rig-\$((40 + 2))"
  wait_for "$1" '^rig-42$' "${3:-120}"
}

# enter_lease PANE HOST LABEL: a shell on HOST, pointed at $BIN with its own
# HOME and config dir (wiped first, unless KEEP=1: a second pane on the same
# device), prompt "LABEL user@host $".
enter_lease() {
  local p=$1 h=$2 label=$3 d=/tmp/tl-demo/$3
  quiet "$p" "tunlion shell $h"
  wait_prompt "$p" 90
  local wipe="rm -rf $d && "
  [ "${KEEP:-0}" = 1 ] && wipe=""
  quiet "$p" "export HISTFILE=/dev/null; ${wipe}mkdir -p $d/home $d/cfg && export HOME=$d/home TUNLION_CONFIG_DIR=$d/cfg PATH=$(dirname "$BIN"):\$PATH && cd && PS1='\\[\\e[1;33m\\]$label\\[\\e[0m\\] \\u@\\h \\$ '"
  sleep 1
  wait_prompt "$p"
}

# clear_all: clear every pane, so the recording starts on empty screens.
clear_all() {
  local n
  n=$(tmux list-panes -t "$SESSION" | wc -l)
  for ((i = 0; i < n; i++)); do quiet "$i" clear; done
  sleep 1
}

# rec_start CAST: record the session from a second, same-sized tmux client.
# Gaps with no output longer than IDLE seconds are cut to IDLE.
rec_start() {
  tmux new-session -d -s "$SESSION-rec" -x "$COLS" -y "$ROWS" \
    "env -u TMUX asciinema rec -q --overwrite -i ${IDLE:-2} --cols $COLS --rows $ROWS -c 'tmux attach -t $SESSION' '$1'"
  sleep 2
}

# rec_stop CAST: wait 2 s with the screen still, detach the recording client,
# wait for asciinema to write the cast, then drop tmux's exit from its end (the
# screen it clears and its "[detached ...]" line): the burst of events in the
# last second, which the 2 s of stillness separates from the recording. The
# idle limit is kept in the cast header, so players and agg apply it.
rec_stop() {
  sleep 2
  tmux detach-client -s "$SESSION" 2>/dev/null || true
  local i=0
  while tmux has-session -t "$SESSION-rec" 2>/dev/null && [ "$i" -lt 20 ]; do sleep 0.5; i=$((i + 1)); done
  python3 - "$1" <<'PY'
import json, sys
path = sys.argv[1]
head, *lines = open(path).read().splitlines()
end = json.loads(lines[-1])[0]
keep = [l for l in lines if json.loads(l)[0] < end - 1.0]
open(path, "w").write("\n".join([head] + keep) + "\n")
PY
}

# on HOST CMD: run CMD on HOST through the recording host's tunlion (setup and
# teardown only, never on camera).
on() { local h=$1; shift; tunlion exec "$h" -- bash -c "$*" 2>/dev/null | tr -d '\r'; }

# teardown HOST LABEL...: stop the demo daemons and delete their state.
teardown() {
  local h=$1; shift
  for l in "$@"; do
    on "$h" "d=/tmp/tl-demo/$l; [ -d \$d/cfg ] && HOME=\$d/home TUNLION_CONFIG_DIR=\$d/cfg $BIN down --yes >/dev/null 2>&1; for f in \$d/*.pid; do [ -f \$f ] && kill \$(cat \$f); done; rm -rf \$d; echo cleaned $l" >/dev/null || true
  done
}
