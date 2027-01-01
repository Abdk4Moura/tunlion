# Probe 9: what the daemon logged in the second the exit came on.
grep -anE "17:19:3[4-7]" "$CFG/daemon.log" | grep -viE "\[STALL\]|fleet pid" | cut -c1-260 | head -120
