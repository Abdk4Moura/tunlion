# Probe 2: exit on, watch for 90 s.
ls -la "$CFG"/*.log 2>/dev/null
T set exit-node "$PEER_NAME"
for i in $(seq 1 18); do
  sleep 5
  echo "t=$((i*5)) halves=$(netstat -rn -f inet | grep -cE '^(0/1|128\.0/1) ') exits=$(T status --json | json '(d.get("l3") or {}).get("exits")')"
done
curl -sS --max-time 8 https://ifconfig.me; echo " (exit $EXIT_IP)"
L=$(ls -t "$CFG"/*.log | head -1)
grep -aE "exit|underlay|not using|transport dead|link verdict.*ci-linux" "$L" | grep -v "TURN over" | tail -40
T set exit-node none; sleep 5
