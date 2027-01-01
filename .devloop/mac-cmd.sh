# First probe: exit on, read the socket registry line and the routes.
T set exit-node "$PEER_NAME"; sleep 20
netstat -rn -f inet | head -20
T status --json | json '(d.get("l3") or {}).get("exits")'
curl -sS --max-time 8 https://ifconfig.me; echo " (exit $EXIT_IP)"
grep -aE "exit|underlay|transport dead|bridged" "$CFG/daemon.log" | tail -30
T set exit-node none; sleep 5
