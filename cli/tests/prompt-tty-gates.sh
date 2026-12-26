#!/usr/bin/env bash
# Line prompts on a real terminal, driven in a tmux pane. Standalone and
# hermetic: no backend, no daemon, an owner store set up offline.
#
#   TUNLION_BIN=/path/to/tunlion ./prompt-tty-gates.sh
#
# Every prompt starts on the TOP row of a cleared pane, where an erase-below
# clears the whole screen and tmux pushes it into the scrollback. The counts
# below read the pane AND its history.
#   P0  control: this tmux does push a cleared screen into history, so P1-P4
#       can see a prompt redrawn into the scrollback
#   P1  `T=$(tunlion join-key create ...)`: one recovery-phrase prompt, nothing
#       typed shown, and stdout (T) is the token and nothing else
#   P2  the same prompt with stdout on the terminal: one prompt, nothing typed
#       shown, the token printed once
#   P3  a visible line prompt ("[Y/n]", owner key) with stdout
#       captured: one prompt line, the typed answer shown once, T the token
#   P4  Esc cancels the hidden prompt: non-zero exit, nothing on stdout, one
#       prompt line
#   P5  a 30-column pane: the [Y/n] prompt wraps, the answer grows over more
#       rows and is backspaced back: one prompt line, no leftover rows
#
# Each arm checks its own precondition: the prompt is on the pane's TOP row
# when it appears. If anything moves it down (a header line), the arm reports
# NOT-EXERCISED, never PASS. PROMPT_TTY_SHIFT=1 prints such a line before
# every arm's command, to show exactly that.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLI_DIR="$(dirname "$HERE")"
BIN="${TUNLION_BIN:-$CLI_DIR/target/release/tunlion}"
[ -x "$BIN" ] || { echo "TUNLION_BIN is not an executable: $BIN"; exit 2; }
command -v tmux >/dev/null || { echo "tmux is required"; exit 2; }
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wt-prompt-tty.XXXXXX")"
SOCK="prompt-tty-$$"
PASS=0; FAIL=0; NEX=0
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }
nex() { echo "NOT-EXERCISED: $1"; NEX=$((NEX+1)); }
cleanup() { tmux -L "$SOCK" kill-server 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

"$BIN" --version
tmux -V
mkdir -p "$WORK/bin" "$WORK/home"
ln -s "$BIN" "$WORK/bin/tunlion"

# Two owner stores: H signs with the phrase only, V also holds an owner key
# on the device, so join-key create asks "[Y/n]" first.
store() { # store NAME [setup flags...]
  # One setup makes the identity and the store; --primary-device (V) also
  # keeps the owner key on the device, without it (H) the phrase signs.
  local d="$WORK/$1"
  env HOME="$WORK/home" TUNLION_CONFIG_DIR="$d" "$BIN" setup --posture files --name "pt-$1" --phrase-out "$WORK/$1.phrase" --yes --json "${@:2}" \
    >"$WORK/$1-setup.log" 2>&1 || { echo "setup: owner setup $1 failed"; cat "$WORK/$1-setup.log"; exit 2; }
}
store H
store V --primary-device
PHRASE=$(tr -s ' \n' ' ' <"$WORK/H.phrase" | sed 's/^ *//; s/ *$//')
[ "$(echo "$PHRASE" | wc -w)" -eq 12 ] || { echo "setup: no 12-word phrase"; exit 2; }
W1=$(echo "$PHRASE" | cut -d' ' -f1-3)

# A fresh pane per scenario: a bare shell with the store's config dir.
# Each pane gets a server on its own socket. `kill-server` returns before the
# old server has exited, so a new session on the SAME socket could join the
# dying server and go with it: the arm then saw "no server running" and was
# NOT-EXERCISED at random, the more often the busier the box.
PANES=0
pane_start() { # pane_start STORE [COLUMNS]
  tmux -L "$SOCK" kill-server 2>/dev/null
  PANES=$((PANES + 1)); SOCK="prompt-tty-$$-$PANES"
  tmux -L "$SOCK" new-session -d -s t -x "${2:-120}" -y 30 \
    "env -i HOME=$WORK/home TERM=xterm-256color TUNLION_CONFIG_DIR=$WORK/$1 PATH=$WORK/bin:/usr/bin:/bin bash --norc --noprofile"
  sleep 0.5
}
# The pane and its whole history, the phrase redacted.
cap() {
  tmux -L "$SOCK" capture-pane -p -J -t t -S - -E - | python3 -c 'import sys
w=sys.argv[1].split(); t=sys.stdin.read()
import re
for x in w: t=re.sub(r"\b%s\b" % re.escape(x), "<w>", t)
sys.stdout.write(t)' "$PHRASE"
}
raw() { tmux -L "$SOCK" capture-pane -p -J -t t -S - -E -; }
# The arm's precondition: the visible screen's first row starts the prompt.
on_top() { # on_top TEXT
  if grep -qF -- "${1:0:20}" <<<"$(tmux -L "$SOCK" capture-pane -p -t t | head -1)"; then TOP=1
  else TOP=0; echo "## the prompt is not on the top row:"; tmux -L "$SOCK" capture-pane -p -t t | head -3; fi
}
type_line() { tmux -L "$SOCK" send-keys -t t -l "$1"; }
key() { tmux -L "$SOCK" send-keys -t t "$@"; }
# Run CMD on a cleared pane. `clear` first, then the history is emptied, so
# the command's first line is the top row and the history is the command's.
run() { # run CMD
  local shift=""
  [ "${PROMPT_TTY_SHIFT:-0}" = 1 ] && [ "${IN_ARM:-1}" = 1 ] && shift="echo a-header-line; "
  type_line "clear; $shift$1"; key Enter
  sleep 0.3; tmux -L "$SOCK" clear-history -t t
}
wait_for() { # wait_for REGEX SECONDS
  for _ in $(seq 1 $((${2:-30} * 4))); do grep -qE "$1" <<<"$(raw)" && return 0; sleep 0.25; done
  return 1
}
# Checks read the raw capture; only what is printed is redacted (a phrase
# word can be part of the prompt's own text, "own" in "owner key").
count() { raw | grep -cF -- "$1"; }
KC="tunlion join-key create --group ci --reusable --expires 1d"
PROMPT="Enter 12-word recovery phrase:"

echo "== P0: control, a cleared top row goes to the history here"
pane_start H
# The sleep lets run() empty the history first, as a prompt waits for keys.
IN_ARM=0 run "sleep 1; printf 'P0-MARK\\r\\033[JP0-AFTER\\n'; echo rc=\$?"
wait_for "^rc=" 10
if [ "$(count P0-MARK)" -ge 1 ] && [ "$(count P0-AFTER)" -eq 1 ]; then
  ok "gateP0: an erase-below on the top row leaves the old row in the history (tmux $(tmux -V))"
  EXERCISED=1
else
  cap
  nex "gateP0: this tmux does not keep a cleared top row; P1-P4 cannot see a redrawn prompt"
  EXERCISED=0
fi
TOP=1
verdict() { # verdict COND NAME FAILTEXT
  if [ "$TOP" != 1 ]; then nex "$2 (the prompt was not on the top row)"
  elif eval "$1"; then ok "$2"
  elif [ "$EXERCISED" = 1 ]; then bad "$2: $3"
  else nex "$2"; fi
}

echo "== P1: hidden prompt, stdout captured"
pane_start H
run "T=\$($KC); printf 'rc=%s\\n' \$?; printf '%s' \"\$T\" > $WORK/p1.out"
wait_for "$PROMPT" 30; on_top "  Enter 12-word"
type_line "$PHRASE"; sleep 0.5
P1_TYPED=$(raw)
key Enter; wait_for "^rc=" 30
raw > "$WORK/p1.cap"; cap
verdict '[ "$(count "$PROMPT")" -eq 1 ]' "gateP1a: one recovery-phrase prompt" "$(count "$PROMPT") prompt lines in the pane and history"
verdict '! grep -qF "$W1" <<<"$P1_TYPED" && ! raw | grep -qF "$W1"' "gateP1b: nothing typed is shown" "the phrase is on the terminal"
verdict 'grep -q "^rc=0" "$WORK/p1.cap" && grep -qxE "tlk_[A-Za-z0-9_-]+" "$WORK/p1.out" && [ "$(wc -l <"$WORK/p1.out")" -eq 0 ] && ! raw | grep -qF "$(cat "$WORK/p1.out")"' \
  "gateP1c: stdout is the token and nothing else, and the token is not on the terminal" "stdout was: $(head -c 120 "$WORK/p1.out" | tr -c 'A-Za-z0-9_ -' '.')"

echo "== P2: hidden prompt, stdout on the terminal"
pane_start H
run "$KC; echo rc=\$?"
wait_for "$PROMPT" 30; on_top "  Enter 12-word"
type_line "$PHRASE"; sleep 0.5
P2_TYPED=$(raw)
key Enter; wait_for "^rc=" 30
raw > "$WORK/p2.cap"; cap
verdict '[ "$(count "$PROMPT")" -eq 1 ]' "gateP2a: one recovery-phrase prompt" "$(count "$PROMPT") prompt lines in the pane and history"
verdict '! grep -qF "$W1" <<<"$P2_TYPED" && ! raw | grep -qF "$W1"' "gateP2b: nothing typed is shown" "the phrase is on the terminal"
verdict 'grep -q "^rc=0" "$WORK/p2.cap" && [ "$(grep -cE "^tlk_[A-Za-z0-9_-]+$" "$WORK/p2.cap")" -eq 1 ]' \
  "gateP2c: the token is printed once" "$(grep -cE '^tlk_' "$WORK/p2.cap") token lines"

echo "== P3: a visible line prompt, stdout captured"
pane_start V
YN="Sign with this device's owner key? [Y/n]:"
run "T=\$($KC); printf 'rc=%s\\n' \$?; printf '%s' \"\$T\" > $WORK/p3.out"
wait_for "owner key\\?" 30; on_top "  Sign with this"
type_line "yes"; sleep 0.5
key Enter; wait_for "^rc=" 30
raw > "$WORK/p3.cap"; cap
verdict '[ "$(count "$YN")" -eq 1 ]' "gateP3a: one [Y/n] prompt line" "$(count "$YN") prompt lines in the pane and history"
verdict '[ "$(grep -cF "$YN yes" "$WORK/p3.cap")" -eq 1 ]' "gateP3b: the typed answer is shown once, on the prompt line" "the answer line is missing or repeated"
verdict 'grep -q "^rc=0" "$WORK/p3.cap" && grep -qxE "tlk_[A-Za-z0-9_-]+" "$WORK/p3.out" && [ "$(wc -l <"$WORK/p3.out")" -eq 0 ]' \
  "gateP3c: stdout is the token and nothing else" "stdout was: $(head -c 120 "$WORK/p3.out" | tr -c 'A-Za-z0-9_ -' '.')"

echo "== P4: Esc cancels the hidden prompt"
pane_start H
run "T=\$($KC); printf 'rc=%s len=%s\\n' \$? \${#T}"
wait_for "$PROMPT" 30; on_top "  Enter 12-word"
type_line "abc"; sleep 0.3
key Escape; wait_for "^rc=" 30
raw > "$WORK/p4.cap"; cap
verdict 'grep -qE "^rc=[1-9][0-9]* len=0$" "$WORK/p4.cap" && [ "$(count "$PROMPT")" -eq 1 ]' \
  "gateP4: Esc cancels (non-zero, nothing on stdout) with one prompt line" "$(grep '^rc=' "$WORK/p4.cap"), $(count "$PROMPT") prompt lines"

echo "== P5: a wrapped answer on a 30-column pane"
pane_start V 30
run "T=\$($KC); printf 'rc=%s\\n' \$?; printf '%s' \"\$T\" > $WORK/p5.out"
wait_for "Sign with this" 30; sleep 0.3; on_top "  Sign with this"
type_line "yes$(printf 'q%.0s' $(seq 1 40))"; sleep 0.3
for _ in $(seq 1 40); do key BSpace; done; sleep 0.3
key Enter; wait_for "^rc=" 30
raw > "$WORK/p5.cap"; cap
verdict '[ "$(count "$YN")" -eq 1 ]' "gateP5a: one wrapped [Y/n] prompt" "$(count "$YN") prompt lines in the pane and history"
verdict '[ "$(grep -cF "$YN yes" "$WORK/p5.cap")" -eq 1 ] && ! grep -q qqq "$WORK/p5.cap"' "gateP5b: the answer shown once, nothing left of the longer one" "the answer is repeated or rows of the longer answer stayed"
verdict 'grep -q "^rc=0" "$WORK/p5.cap" && grep -qxE "tlk_[A-Za-z0-9_-]+" "$WORK/p5.out" && [ "$(wc -l <"$WORK/p5.out")" -eq 0 ]' \
  "gateP5c: stdout is the token and nothing else" "stdout was: $(head -c 120 "$WORK/p5.out" | tr -c 'A-Za-z0-9_ -' '.')"

echo
echo "prompt-tty gates: PASS=$PASS FAIL=$FAIL NOT-EXERCISED=$NEX"
[ "$FAIL" -eq 0 ] && [ "$NEX" -eq 0 ]
