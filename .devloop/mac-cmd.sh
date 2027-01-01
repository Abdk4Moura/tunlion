# Probe 5: stacks naming exit/helper/underlay code, and the helper log.
P=$(cat "$CFG/up.pid")
sample "$P" 2 -file /tmp/tl-s5.txt >/dev/null 2>&1
grep -oE "(exit_route|split_pass|policy_pass|sync_exit_route|HelperSplit|utun_helper|helper[0-9A-Za-z_]*|underlay|set_physical|physical_interface|request_blocking|query_blocking|recv_with|exit_status)[0-9A-Za-z_]*" /tmp/tl-s5.txt | sort | uniq -c | sort -rn | head -30
echo ---helper log
sudo tail -30 /var/log/autumated.tunlion.utun-helper.log
echo ---daemon exit lines
grep -anE "exit|helper" "$CFG/daemon.log" | grep -v "TURN over\|pair-proof\|transport-offer" | tail -20 | cut -c1-200
