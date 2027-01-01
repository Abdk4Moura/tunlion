# Probe 7: the state-watch fix; exit on and off from the CLI, twice.
cargo build --locked -p tunlion --bin tunlion 2>&1 | tail -1
T down --yes; sleep 2; T up --detach; sleep 15
for round in 1 2; do
  T set exit-node "$PEER_NAME"
  for i in $(seq 1 12); do sleep 5; h=$(netstat -rn -f inet | grep -cE '^(0/1|128\.0/1) '); [ "$h" = 2 ] && break; done
  echo "round $round on: halves=$h exits=$(T status --json | json '(d.get("l3") or {}).get("exits")') ip=$(curl -sS --max-time 8 https://ifconfig.me) (exit $EXIT_IP)"
  T set exit-node none
  for i in $(seq 1 12); do sleep 5; h=$(netstat -rn -f inet | grep -cE '^(0/1|128\.0/1) '); [ "$h" = 0 ] && break; done
  echo "round $round off: halves=$h exits=$(T status --json | json '(d.get("l3") or {}).get("exits")') ip=$(curl -sS --max-time 8 https://ifconfig.me)"
done
grep -aE "exit pass: (chosen|bypass)|exit route|not using|underlay socket|transport dead" "$CFG/daemon.log" | grep -v "chosen None, 0" | tail -25 | cut -c1-220
