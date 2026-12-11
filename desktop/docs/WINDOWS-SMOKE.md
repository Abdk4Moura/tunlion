# Windows smoke: installer, tray, cancel mid-transfer

For the owner, on a Windows 11 machine with a second device on the same account
(Linux or Mac is fine). About 20 minutes. Use the `-setup.exe` from the release
build. Write down each place where "expect" does not hold, with the step number.

## 1. Installer (5 minutes)

1. Run `tunlion_<version>_x64-setup.exe`. Expect: SmartScreen says "Windows
   protected your PC" (the build is unsigned). Choose More info, then Run anyway.
2. Expect: no admin prompt (per-user install), and an option "Add tunlion to the
   command line". Tick it and finish.
3. Open a new terminal and run `tunlion --version`. Expect: a version, no error.
4. Expect: the tray icon in the notification area (it may sit under the ^ arrow),
   and an entry in Settings > Apps > Startup.
5. Right-click any file in Explorer. Expect: "Send with tunlion" is in the menu
   (under "Show more options" on Windows 11).

## 2. Tray (5 minutes)

6. Left click the icon. Expect: the flyout opens by the icon, inside the work
   area, not under the taskbar. Esc closes it; so does a click elsewhere.
7. Right click the icon. Expect: the menu with Open tunlion and Quit.
8. Open tunlion from the menu. Expect: the window opens; closing it leaves the tray
   icon.
9. If `tunlion up` was already running in a terminal before the app started,
   right click again. Expect: the menu says "Quit app (tunlion keeps running)".
   Choose it; the terminal daemon must still be running (`tunlion status`).
10. Start the app with no daemon running. Quit it. Expect: the daemon it started is
    gone (`tunlion status` says not running).

## 3. Cancel mid-transfer (10 minutes)

Make a file big enough to take a while: in PowerShell,
`fsutil file createnew C:\temp\big.bin 2000000000` (2 GB).

11. Send it from the other device to this one with the other device's own
    `tunlion send` (or the app's Send window there). Accept on Windows.
12. While it moves (a few seconds in), cancel on the Windows side: in a terminal
    receive, press Ctrl+C; in the app, use Cancel on the transfer.
    Expect: it stops within a few seconds, not minutes; the terminal returns to a
    prompt, the tray icon stays, and `tunlion status` still answers.
13. Look in the drop folder. Expect: no file that looks complete; at most a
    partial file that is clearly partial (a .part name).
14. Send the same file again and let it finish. Expect: it completes, the size
    matches `fsutil` and the hash matches (`Get-FileHash` on both sides).
15. Repeat 11 and 12, but cancel from the sending device instead. Expect: the
    receiving window says the sender stopped, in words, and nothing hangs.
16. Task Manager during 12 and 15. Expect: no `tunlion` process stays behind
    after the cancel, other than the tray and the daemon.

## 4. Report

One line per problem: step number, what happened. Send it to the desktop lane.
