# Probe 6: rebuild with exit pass debug lines, restart, exit on.
cargo build --locked -p tunlion --bin tunlion 2>&1 | tail -3
T down --yes; sleep 2; T up --detach; sleep 15
T set exit-node "$PEER_NAME"; sleep 30
T status --json | json '(d.get("l3") or {}).get("exits")'
grep -aE "exit pass|exit route|not using|underlay socket|link verdict.*ci-linux" "$CFG/daemon.log" | tail -30 | cut -c1-250
curl -sS --max-time 8 https://ifconfig.me; echo " (exit $EXIT_IP)"
T set exit-node none; sleep 5
