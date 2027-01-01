# Probe 4: where is the daemon stuck.
date -u
tail -3 "$CFG/daemon.log" | cut -c1-160
P=$(cat "$CFG/up.pid")
sample "$P" 3 -file /tmp/tl-sample.txt >/dev/null 2>&1
grep -E "filament|tunlion|exit_route|underlay|split_pass|Mutex|lock|wait" /tmp/tl-sample.txt | grep -vE "^\s*$" | sort | uniq -c | sort -rn | head -60
