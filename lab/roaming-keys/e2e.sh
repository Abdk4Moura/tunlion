#!/usr/bin/env bash
# End-to-end on the lease, in a real tmux terminal: a software security key on
# UHID, the tunlion-fido helper beside a tunlion built from this bundle, and an
# isolated throwaway store. Captures every state named in the plan.
set -uo pipefail
J=$PWD; out=$J/res; mkdir -p $out
stage() { echo "== $1 $(date -u +%H:%M:%S)" | tee -a $out/stages.log; }
BASE=$TUNLION_WORKER_ROOT/jobs/rk-base
source $BASE/env.sh
{ echo "job $J"; git -C $J rev-parse HEAD 2>/dev/null || echo "archive (see the job name for the commit)"; } > $out/provenance.txt

stage build
# The CLI pins the helper it runs (build.rs): build it against this one.
export TUNLION_FIDO_HELPER=$BASE/target-helper/release/tunlion-fido
cargo build -p tunlion > $out/build.log 2>&1; echo "exit $?" >> $out/build.log
BIN=$(python3 - <<'P'
import json,subprocess
d=json.loads(subprocess.check_output(["cargo","metadata","--format-version","1","--no-deps"]))
print(d["target_directory"]+"/debug")
P
)
mkdir -p $J/bin && cp $BIN/tunlion $J/bin/ && cp $BASE/target-helper/release/tunlion-fido $J/bin/
sha256sum $J/bin/* >> $out/provenance.txt
[ -x $J/bin/tunlion ] || { stage done; exit 0; }

stage pin-tool
if [ ! -x $BASE/lwa/target/release/examples/change_pin_hid ]; then
  (cd $BASE && { [ -d lwa ] || git clone -q https://github.com/Abdk4Moura/libwebauthn.git lwa; } && cd lwa && git checkout -q bc6b797a69d7b16dddc522f05b60defbbe68d5df && CARGO_TARGET_DIR=$PWD/target cargo build --release -p libwebauthn --example change_pin_hid) > $out/pin-tool.log 2>&1
fi
PINTOOL=$BASE/lwa/target/release/examples/change_pin_hid

VK=$BASE/target-vk/release/virt-key; VKD=$J/vk
start_key() {
  # Exactly one software key: a leftover one (another run's, with its own PIN)
  # would answer instead.
  sudo -n pkill -f 'target-vk/release/virt-key' 2>/dev/null; sleep 1
  mkdir -p $VKD; sudo -n $VK $VKD >> $out/vk.log 2>&1 &
  sleep 2
  n=0
  for h in /sys/class/hidraw/hidraw*; do
    grep -q "tunlion virtual security key" $h/device/uevent 2>/dev/null && { sudo -n chmod 0666 /dev/$(basename $h); n=$((n+1)); }
  done
  echo "software keys present: $n" >> $out/stages.log
  [ "$n" = 1 ] || { echo "expected exactly one software key" >> $out/stages.log; exit 1; }
}
touch_key() { touch $VKD/touch; }

export HOME=$J/home TUNLION_CONFIG_DIR=$J/cfg; mkdir -p $HOME
T="tmux -L rk"
pane() { $T capture-pane -p -t rk; }
waitfor() { for i in $(seq 1 ${2:-60}); do grep -qF -- "$1" <<<"$(pane)" && return 0; sleep 1; done; echo "TIMEOUT waiting for: $1" >> $out/stages.log; return 1; }
cap() { pane > $out/cap-$1.txt; }
# Each step starts at a fresh shell prompt, whatever the last one left.
run() { rm -f $VKD/touch; $T send-keys -t rk C-c; sleep 0.5; $T send-keys -t rk "clear" Enter; sleep 0.3; $T send-keys -t rk "$1" Enter; }

stage setup
$J/bin/tunlion setup --yes --posture files --phrase-out $J/phrase.txt > $out/setup.log 2>&1 < /dev/null; echo "exit $?" >> $out/setup.log
PHRASE=$(grep -oE '([a-z]+ ){11}[a-z]+' $J/phrase.txt | head -1)
[ -n "$PHRASE" ] || { echo "no phrase" >> $out/stages.log; stage done; exit 0; }

$T new-session -d -s rk -x 110 -y 40 "env HOME=$HOME TUNLION_CONFIG_DIR=$TUNLION_CONFIG_DIR PATH=$J/bin:/usr/bin:/bin bash --norc"
sleep 1
start_key

stage e1-no-pin
run "tunlion owner add --passkey"
# A key without a PIN is refused before any touch (credProtect 3 needs one).
waitfor "Nothing was added" 30; sleep 0.5; cap e1-result

stage set-pin
echo 123456 | timeout 30 $PINTOOL > $out/pin-tool-run.log 2>&1 & pinpid=$!
wait $pinpid

stage e2-enrol
run "tunlion owner add --passkey"
waitfor "PIN for your security key" 30 && { cap e2-pin; $T send-keys -t rk "123456" Enter; }
waitfor "Touch your security key" 30 && { cap e2-touch; touch_key; }
waitfor "Enter 12-word recovery phrase" 30 && { cap e2-phrase; sleep 0.5; $T send-keys -t rk "$PHRASE" Enter; }
waitfor "Added security key" 30; sleep 0.5; cap e2-result

stage e3-list
run "tunlion owner list"; sleep 3; cap e3-list

stage e4-sign-no-local-key
run "tunlion owner add --label laptop"
waitfor "PIN for your security key" 30 && { cap e4-pin; $T send-keys -t rk "123456" Enter; }
waitfor "Touch your security key to approve" 30 && { cap e4-touch; touch_key; }
sleep 6; cap e4-result

stage e5-esc
# An owner action that the file key may also sign: a join key.
run "tunlion join-key create --group ci"
waitfor "PIN for your security key" 30 && { $T send-keys -t rk "123456" Enter; }
waitfor "Touch your security key to approve" 30 && { cap e5-touch; $T send-keys -t rk Escape; }
waitfor "Skipped the security key" 15; sleep 1; cap e5-after-esc
$T send-keys -t rk Enter; sleep 2; cap e5-default-no
$T send-keys -t rk C-c; sleep 1; cap e5-end

stage e6-timeout
# After Esc the key still waits out its own touch window (30 seconds here):
# let it end, so this arm shows a fresh ceremony timing out.
sleep 35
run "tunlion join-key create --group ci"
waitfor "PIN for your security key" 30 && { $T send-keys -t rk "123456" Enter; }
waitfor "Touch your security key to approve" 30
waitfor "not touched in time" 90; sleep 1; cap e6-timeout
$T send-keys -t rk C-c; sleep 1

stage e7-piped
$J/bin/tunlion owner add --passkey < /dev/null > $out/e7-piped.txt 2>&1; echo "exit $?" >> $out/e7-piped.txt

stage cleanup
$T kill-server 2>/dev/null; sudo -n pkill -f target-vk/release/virt-key; sleep 1
rm -rf $J/cfg $J/home $J/phrase.txt $VKD
stage done
