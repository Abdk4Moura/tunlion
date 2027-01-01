# shellcheck shell=bash
# The exit arm of scripts/macos-utun-helper-acceptance.sh (sourced there, with
# the daemon up on the helper's utun): this Mac uses the Linux owner as its
# exit node (a real one: it forwards and NATs the overlay, see
# macos-utun-helper-linux-peer.sh), on and off repeatedly, through a killed
# daemon and a killed helper. After every step, from the system itself:
#   - the split routes (0/1 and 128.0/1 on the utun) stand exactly while the
#     setting names the exit, and `status` says inUse exactly while they do;
#   - the public address is the exit's while on and this Mac's while off;
#   - the overlay keeps working (the link to the exit is never captured);
#   - nothing is left behind: no split route, and the same public address,
#     after off, after the daemon is SIGKILLed and after the helper is.
EXIT_IP=$(cat "$INV/peer-public-ip.txt" 2>/dev/null)
MAC_IP=$(curl -fsS --max-time 15 https://ifconfig.me 2>/dev/null)
log "exit arm: this Mac $MAC_IP, the exit $PEER_NAME $EXIT_IP"
halves() { netstat -rn -f inet | grep -cE '^(0/1|128\.0/1) +.* utun[0-9]+' ; }
in_use() { T status --json 2>/dev/null | json '((d.get("l3") or {}).get("exits") or {}).get("inUse") or ""'; }
public() { curl -fsS --max-time 10 https://ifconfig.me 2>/dev/null; }
overlay_ok() { curl -fsS --max-time 10 -g "http://[$PEER_V6]:8766/token.txt" 2>/dev/null | grep -q tunlion-macos-utun; }
# Wait until the routes and status agree with `want` (on|off), up to $2 s.
settle() {
  local want=$1 n=$2 h u
  for _ in $(seq 1 "$n"); do
    h=$(halves); u=$(in_use)
    if [ "$want" = on ] && [ "$h" = 2 ] && [ "$u" = "$PEER_NAME" ]; then return 0; fi
    if [ "$want" = off ] && [ "$h" = 0 ] && [ -z "$u" ]; then return 0; fi
    sleep 1
  done
  return 1
}
# Status never claims what the table does not hold, and the reverse.
agree() { local h u; h=$(halves); u=$(in_use); { [ "$h" = 2 ] && [ -n "$u" ]; } || { [ "$h" = 0 ] && [ -z "$u" ]; }; }
snap() { { echo "== $1"; netstat -rn -f inet | head -40; T status --json 2>/dev/null | json 'json.dumps((d.get("l3") or {}).get("exits"))'; } >> "$EV/exit-steps.txt" 2>&1; }

if [ -z "$EXIT_IP" ] || [ -z "$MAC_IP" ] || [ "$EXIT_IP" = "$MAC_IP" ]; then
  rec exit-setup FAIL "public addresses unknown or equal: mac '$MAC_IP' exit '$EXIT_IP'"
else
  grant=$(curl -fsS --max-time 180 -H "X-Chaos-Secret: $CHAOS_SECRET" -g "http://[$PEER_V6]:8766/exit/grant/$MAC_KEY" 2>&1)
  [ "$grant" = ok ] && rec exit-grant PASS "the owner signed this Mac an exit route through $PEER_NAME" || rec exit-grant FAIL "$grant"
  for _ in $(seq 1 60); do
    T status --json 2>/dev/null | json '(((d.get("l3") or {}).get("exits") or {}).get("allowed") or [])' | grep -q "$PEER_NAME" && break
    sleep 2
  done
  for round in 1 2 3; do
    T set exit-node "$PEER_NAME" >>"$EV/mac.log" 2>&1
    if settle on 60; then
      ip=$(public); snap "on $round"
      [ "$ip" = "$EXIT_IP" ] && rec "exit-on-$round" PASS "split routes, inUse $PEER_NAME, public address $ip (the exit's)" || rec "exit-on-$round" FAIL "public address '$ip', want $EXIT_IP"
      check "exit-overlay-$round" "the overlay works through the exit's own link" overlay_ok
    else
      snap "on $round (unsettled)"; rec "exit-on-$round" FAIL "halves $(halves) inUse '$(in_use)': $(grep -aE 'exit' "$CFG/daemon.log" | tail -4)"
    fi
    T set exit-node none >>"$EV/mac.log" 2>&1
    if settle off 30; then
      ip=$(public); snap "off $round"
      [ "$ip" = "$MAC_IP" ] && rec "exit-off-$round" PASS "no split route, inUse none, public address $ip (this Mac's)" || rec "exit-off-$round" FAIL "public address '$ip', want $MAC_IP"
    else
      snap "off $round (unsettled)"; rec "exit-off-$round" FAIL "halves $(halves) inUse '$(in_use)' after exit-node none"
    fi
  done

  # The daemon SIGKILLed with the exit on: the helper takes the routes down
  # with the session; the next daemon puts them back.
  T set exit-node "$PEER_NAME" >>"$EV/mac.log" 2>&1
  settle on 60 || rec exit-kill-daemon-pre FAIL "did not come on: halves $(halves)"
  kill -9 "$(daemon_pid)" 2>/dev/null
  for _ in $(seq 1 15); do [ "$(halves)" = 0 ] && break; sleep 1; done
  ip=$(public); snap "daemon killed"
  [ "$(halves)" = 0 ] && [ "$ip" = "$MAC_IP" ] && rec exit-kill-daemon PASS "SIGKILLed daemon: no split route left, public address $ip" \
    || rec exit-kill-daemon FAIL "halves $(halves), public '$ip'"
  start
  wait_l3 kernel >/dev/null
  settle on 90 && [ "$(public)" = "$EXIT_IP" ] && rec exit-restart-daemon PASS "the next daemon uses the exit again" \
    || rec exit-restart-daemon FAIL "halves $(halves) inUse '$(in_use)'"

  # The helper SIGKILLed with the exit on: its routes go with the utun when
  # the daemon reopens, its recorded pins at the next open, and the exit
  # comes back, never leaving this Mac without internet.
  HPID=$(sudo launchctl print "system/$LABEL" 2>/dev/null | awk '/^\tpid = /{print $3}')
  sudo kill -9 "$HPID" 2>/dev/null
  sleep 3
  if settle on 90; then
    ip=$(public); snap "helper killed"
    [ "$ip" = "$EXIT_IP" ] && rec exit-kill-helper PASS "SIGKILLed helper: the exit came back, public address $ip" || rec exit-kill-helper FAIL "public '$ip'"
  else
    snap "helper killed (unsettled)"
    agree && [ -n "$(public)" ] && rec exit-kill-helper FAIL "the exit did not come back (status agrees with the table, internet works)" \
      || rec exit-kill-helper FAIL "halves $(halves) inUse '$(in_use)', internet '$(public)'"
  fi
  HPID=$(sudo launchctl print "system/$LABEL" 2>/dev/null | awk '/^\tpid = /{print $3}')

  T set exit-node none >>"$EV/mac.log" 2>&1
  settle off 30 && [ "$(public)" = "$MAC_IP" ] && rec exit-final-off PASS "exit off: no split route, this Mac's address" || rec exit-final-off FAIL "halves $(halves) inUse '$(in_use)'"
  check exit-status-agrees "status and the routing table agree at the end" agree
fi
T set exit-node none >/dev/null 2>&1 || true
