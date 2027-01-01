# Probe 3: is the daemon alive and logging, and what did it last say.
date -u
T status 2>&1 | head -12
ps aux | grep -v grep | grep "tunlion" | cut -c1-200
L="$CFG/daemon.log"; ls -la "$L"; tail -40 "$L" | cut -c1-220
ls -la "$CFG"
