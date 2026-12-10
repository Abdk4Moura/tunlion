# Accessibility walk: VoiceOver and keyboard, 10 minutes

For the owner, on a Mac with the app open on its window (tray icon, Open tunlion).
Narrator (Windows) and Orca (Linux) use the same steps; the keys in step 1 use Ctrl
there instead of Cmd.

Start VoiceOver with Cmd+F5. Quit it the same way. Write down every place where a
step says "expect" and you hear or see something else, with the view name.

## 1. Keyboard only, no mouse (4 minutes)

Keys the window answers (from window.slint): Cmd+1 Requests, Cmd+2 Activity,
Cmd+, Settings, Cmd+F or Cmd+K or / to find, Up and Down to move through the
sidebar, Esc to close a sheet, a menu or the filter.

1. Press Tab until something is focused. Expect: a visible ring on it, every time.
2. Cmd+1, Cmd+2, Cmd+,. Expect: the page title changes each time.
3. Press / and type part of a device name. Expect: the list narrows; Esc clears it.
4. Down arrow to a device. Tab through its page. Expect: Open a shell, Send files,
   Open folders, the Check connection button, then the "..." menu, in that order,
   and no dead stops.
5. On Requests with a waiting request: Tab to Decline, to Accept, to the length
   arrow. Press Enter on the arrow. Expect: the lengths open as a list you can
   move through with arrows; Esc closes it and focus returns to the arrow.
6. In Settings: Tab to a toggle and press Space. Open "Advanced settings", then
   Tab into a row and open its editor. Expect: Esc closes the editor, focus stays
   on the row.
7. Fleet has no shortcut: Down arrow to the bottom of the sidebar, press Enter.

## 2. VoiceOver (5 minutes)

8. VO+Right through the sidebar. Expect: each device says its name, its state in
   words (for example "direct", "not running"), never just a colour.
9. A request card: VO+Right through it. Expect: one reading of who asks for what on
   which device and for how long, then Decline, then Accept for the length, then
   the length menu. A warning line is read, not skipped.
10. Settings toggles: Expect "name, switch, on or off" and the change is spoken.
11. A banner ("tunlion isn't running", "Couldn't read devices"): Expect it is read
    when it appears, and its button is reachable with one Tab from the page top.
12. Open Connect a device. Expect: the code is readable by VoiceOver, and the
    dialog traps focus until closed (Esc).
13. Needs a phone paired as an owner key and a request waiting for owner proof. On
    the request, choose the phone, then "Use Touch ID instead". Expect: the window
    goes on to a Touch ID prompt that names the action (for example "approve shell
    access for jane on dvps"), not a vague one, and the run does not end. VoiceOver
    reads the prompt's text. The phone may flash a card that reads withdrawn.
14. Quit and reopen the window. Expect: focus lands on the page title or the first
    control, not on nothing.

## 3. Report

One line per problem: view, step number, what was heard or seen. Send to the desktop
lane.
