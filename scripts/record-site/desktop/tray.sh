bus activate 3700 30 >/dev/null 2>&1
for i in $(seq 40); do pp=$(pgrep -f "^$BIN/tunlion-popover" | grep -vx $WPID | head -1); [ -n "$pp" ] && pw=$(xdotool search --onlyvisible --pid $pp 2>/dev/null | head -1); [ -n "$pw" ] && break; sleep 0.25; done
sleep 2; park; WIN=$pw
bus scheme light; sleep 1.2; snap tray-popover-light; bus scheme dark; sleep 1.5; snap tray-popover-dark; bus scheme light
xdotool windowactivate --sync $pw >/dev/null 2>&1; xdotool key Escape; sleep 1; kill $pp 2>/dev/null
