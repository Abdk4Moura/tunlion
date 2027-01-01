# Probe 10: scoped default; rebuild, reinstall the helper, exit on and off twice.
cargo build --locked -p tunlion --bin tunlion 2>&1 | tail -1
T down --yes; sleep 2
sudo "$BIN" utun-helper install --owner-uid "$(id -u)" --allow-exit 2>&1 | tail -1
T up --detach; sleep 20
for round in 1 2; do
  T set exit-node "$PEER_NAME"
  for i in $(seq 1 45); do sleep 2; h=$(netstat -rn -f inet | grep -cE '^(0/1|128\.0/1) '); [ "$h" = 2 ] && break; done
  sleep 8
  echo "round $round on (after ${i}x2s+8s): halves=$(netstat -rn -f inet | grep -cE '^(0/1|128\.0/1) ') exits=$(T status --json | json '(d.get("l3") or {}).get("exits")') ip=$(curl -sS --max-time 8 https://ifconfig.me) (exit $EXIT_IP)"
  netstat -rn -f inet | grep -E "^default" 
  curl -sS --max-time 8 -g "http://[$PEER_V6]:8766/token.txt" | head -c 40; echo " (overlay)"
  T set exit-node none
  for i in $(seq 1 30); do sleep 2; h=$(netstat -rn -f inet | grep -cE '^(0/1|128\.0/1) '); [ "$h" = 0 ] && break; done
  echo "round $round off: halves=$h exits=$(T status --json | json '(d.get("l3") or {}).get("exits")') ip=$(curl -sS --max-time 8 https://ifconfig.me)"
done
grep -aE "exit route|transport dead|exit: [0-9]+ of|Network is unreachable|not using" "$CFG/daemon.log" | tail -14 | cut -c1-200
