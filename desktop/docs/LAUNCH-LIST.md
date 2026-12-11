# Desktop launch list

Release Friday 11 December 2026, Show HN Tuesday 15 December. This is the working
inventory for the desktop app. Items are ranked launch-blocking, launch-week, later.
Status is as of main 18fa7f26 (updated 11 December, later). Each item gets its own branch and PR.

Source notes: the window has Requests, Activity, Devices, Fleet and Settings
(desktop/popover/ui/window.slint). The curated Settings rows are name, drop-dir,
auto-extract and relay; the rest of the `set` registry (24 global keys in
cli/src/settings.rs today) sits under Advanced. The briefs outside the repo
(requests-ux-spec, requests-lane, ask-my-phone-spec) were not readable from build-1
at the time of writing, so items drawn from them are marked "to confirm".

## Launch-blocking

1. Requests cards and the waiting line (#1076). DONE, merged 23595e99.
2. DONE, merged 8c79db9c (#1163: the choice goes on the run's stdin; an outside withdraw
   still ends it). Owner check on a Mac: the Touch ID prompt names the action
   (step 13 of the walk script). Phone ask on the desktop (after #1127): show the phone ask and its number. "Use
   Touch ID instead" ends the run today; build the in-process path so that choosing
   Touch ID goes on to a Touch ID prompt that names the action. Security surface:
   waits for app-1b's review.
3. Join key wording (#1079 merged): DONE. The desktop already runs `join-key create` and
   `join-keys`, and a scan of desktop/ finds no "auth key" or em dash.
4. Join as: "One of my devices" or "Temporary" chosen at join, and owner approval of
   a key join (#1155, #1170 merged). The CLI half is merged (#1172, join asks in
   `requests --json`). The window card is merged (#1174, 99f8e631, with its dark-mode
   fix); #1178 cleans names in prompts (merged 55d7431d). The tray notification is
   #1198, open. The joiner side has no desktop flow to change yet. Security surface.
5. Pending owner changes as sentences with device names, never hex keys or Unix
   timestamps (#1153 rules, merged c54c329f). Applies to Fleet and Devices. The
   desktop draws a whole key short wherever a CLI sentence carries one (#1207,
   #1208, merged); `pending --json` gains a `sentence` field that Fleet prefers
   (#1222, open).
6. Settings parity: every `set` key reachable, everyday first, network and routing
   under Advanced, per-device overrides for every per_device key. No "open the web
   dashboard" escape hatch anywhere. Audit the registry against Advanced and list
   what is missing.
7. Empty, error and offline states for each view (Requests, Activity, Devices, Fleet,
   Settings, popover) and first run. DONE: the audit found every view worded; fixes
   merged are the gone-device page (#1168, c2750c81) and the Fleet page left when this
   device is not the primary (#1192, merged 25fc3de7); read-failure render states
   for Fleet, Settings and Activity merged (#1187, d171e0e9).
8. Keyboard path for every view with a visible focus ring; screen reader labels and
   reading order (see Accessibility). DONE: the page shortcuts have a test (#1191,
   merged 58793a5e); the walk script (#1161) covers the rest by hand.
9. Weight gates: limits raised in #1127, then in #1176 (installed 53.5 Linux, 53.7
   Windows, 40.2 macOS; ae64fc3c).
   Keep them green per OS (weight-budget.json). Raise caps to fit a launch
   feature and note the delta in the PR (owner rule: trim after launch).

## Launch-week

10. Accessibility walk script for the owner (10 minutes: VoiceOver and keyboard),
    plus Narrator and Orca notes. Slint exposes accessible-* on 165 places today;
    review order and names per view.
11. Windows: exact steps for the cancel-mid-transfer smoke, tray behaviour
    (left click, right click, quit with a daemon attached), the installer.
12. Light and dark headless captures for every view. `desktop/scripts/render-all.sh`
    renders every window state in both themes and checks them (#1194, 56da4a5f); CI
    already does the same on every desktop change. check-renders also fails a dark
    render with near-black text (#1206, open) and a source scan fails any Text with
    no colour (#1204, e54adccd).
13. Raw key and timestamp scan: a test that fails when a 64-hex string or a Unix
    time reaches a drawn string. Source scan merged (#1177, 407c4614); the drawn-word
    scan over every render state is merged (#1197, 05072a78).
14. Em dash and jargon scan over desktop strings (extend the scan in #1076). The em
    dash scan is in #1177 and #1197 (both merged); no jargon scan exists beyond
    the review of each PR.

## Later

15. Move views onto crates/tunlion-client (owned by root-51; coordinate, never move
    a view it owns).
16. Trim installed and installer size after launch.
17. Replace the `--json` bridge's polling with the client's event stream.

## Not touched without the owner or app-1b

Consent, approvals, owner proof and Touch ID surfaces keep their guards. No new CLI
verbs or flags without the owner's OK.
