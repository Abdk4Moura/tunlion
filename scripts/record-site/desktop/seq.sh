# sourced by drive.sh: the full capture sequence into $SNAP
settle() { park; sleep ${1:-1}; }
both() { # both NAME: light then dark capture of the current state
  bus scheme light; settle 1.2; snap "$1-light"; bus scheme dark; settle 1.5; snap "$1-dark"; bus scheme light; settle 1
}
xdotool windowsize --sync $WIN 1840 1400; sleep 1.5
neutral; settle 1.5
both home
click_el "studio,.*" "page tab"; settle 1.5
both device-studio
page rules; settle 1.5
both rules
# Let someone in flow (frames) + stills
F=flow-letin/
click_el "Let someone in" "page tab"; settle 1.2; snap ${F}01
click_el "Another person.*" "radio button"; settle 1; snap ${F}02
click_el "Open a shell" "check box"; settle 0.8; snap ${F}03
click_el "For how long" "combo box"; settle 0.8; snap ${F}04
click_el "8 hours" "list item"; settle 0.8; snap ${F}05
both letin-person
where "Show code" "push button" >/dev/null && { xdotool mousemove --window $WIN $(where "Show code" "push button"); sleep 0.5; snap ${F}06; }
click_el "Show code" "push button"; settle 4; snap ${F}07
both letin-code
click_el "Show a QR code.*" "push button"; settle 1.5; snap ${F}08
both letin-qr
click_el "Cancel code" "push button"; settle 2
page settings; settle 1.5
both settings
click_el "Advanced settings.*" "push button"; settle 1.2
xdotool mousemove --window $WIN 1100 900; sleep 0.2
for i in $(seq 30); do xdotool click 5; sleep 0.04; done
settle 1.2
both settings-advanced
neutral; settle 1
# The hero: the same window at 16:10 (1280x800 logical, 2560x1600 px).
xdotool windowsize --sync $WIN 2560 1600; sleep 1.5
neutral; settle 1.5
both home-wide
click_el "studio,.*" "page tab"; settle 1.5
both device-studio-wide
neutral; settle 1
xdotool windowsize --sync $WIN 1840 1400; sleep 1
