# tunlion desktop

A tray icon and one window for tunlion. It runs on Linux, Windows and macOS.

What it claims, and no more:
- **Idle:** the tray costs a few MB. It is a native icon and menu with no
  webview at all: 2 MB private on Windows, 3 MB PSS on Linux.
- **Opening the dashboard:** by default it opens in your own browser, so the
  app adds only its small local page server.
- **The dashboard in the app's own window** (one checkbox away) is a system
  webview. With that window open, the app is in Electron's league on private
  memory, not below it. The measured numbers are under "Weight" below.

## How it is put together

There are small processes that run only while needed, plus the `tunlion`
CLI that ships inside the app.

| Process | What it is | When it runs |
|---|---|---|
| `tunlion-tray` | The tray icon, the native menu, daemon start and stop, polling | Always, from login. It links no webview, and on Linux no GUI toolkit either: ksni speaks StatusNotifierItem over D-Bus |
| `tunlion-popover` | The popover, and with `--window` the app window, drawn natively with Slint (software renderer, no webview), next to the tray in every package | Only while the popover or the window is open. It exits when it closes |
| `tunlion-desktop` | Tauri v2: one webview at a time | Only while a window is open (dashboard, Send, Make a code). It exits when the window closes |
| `tunlion` | The CLI, bundled as a sidecar and built from the same commit | `tunlion up` is the daemon. `tunlion dashboard --json` is the local page, started when a window opens and killed when it closes |

Why two processes:
- Tauri's own tray lives in the Tauri process. On Linux that process
  initialises GTK and links WebKitGTK even with no window open.
- Measured on the lease, the Tauri process with one window open is 134 MB RSS
  before its WebKit helpers.
- The split tray is 4.9 MB RSS (3.0 MB PSS) idle, and links neither, so
  "idle" really means no webview anywhere.
- To the person it is still one app, with one installer, one login item and
  one menu.

The app talks to tunlion only through the CLI and its local API:
- it runs `status --json`, `requests --json`, `devices --json`, `id --json`,
  `set --json`, `up`, `down`, `send --json` and `dashboard --json`, and the
  native window's changes (`requests approve|deny`, `set`);
- it speaks HTTP to the dashboard page on 127.0.0.1.

It links no tunlion crate. The one shared source file is
`cli/src/api_types.rs`, the API's wire types, which `desktop/common` includes
by `#[path]`. `scripts/check-deps.py` enforces that boundary in CI.

### The daemon

- If `tunlion status --json` says a daemon is running and responding, the app
  attaches to it, and leaves it running on Quit. The menu then says
  "Quit app (tunlion keeps running)".
- Otherwise the app starts the bundled `tunlion up` as you, with your normal
  HOME, never elevated.
- On Quit it runs `tunlion down --yes` only if `status --json`, asked at
  that moment, names the pid it started. If its own `up` turns out to be a
  mere follower of another daemon, only that child is stopped.
- The pid and the process's start time are kept in `owned-daemon.json`. A
  tray restarted after an update adopts the daemon only if both still match,
  so a reused pid is never mistaken for its own.
- Two daemons never run. If another daemon wins a start race, our `up` only
  follows that daemon's log; the app stops it and attaches to the winner.
- If an attached daemon reports an older `api_version`, or `stale_binary`,
  the menu says so in one line and offers to restart it on the app's
  tunlion.
- An attached daemon may be a newer build than the app's own `tunlion`
  (another install on PATH, updated separately). Then the app runs its
  commands (`requests`, `devices`, Accept, Decline, the dashboard) through
  the daemon's own binary, so it never shows an older view than the daemon
  has (#899). That binary is used only when the OS names it for the pid
  `status --json` reports, the process runs as you, the file and its
  directory are owned by you or root and not world-writable, and its
  `--version` is newer than the app's. Otherwise the app's own runs
  everything, and if that is older than the daemon the menu says "This
  app's tunlion is older than the running one". `tunlion up` always runs the
  app's own. Linux and macOS; on Windows the app's own always runs.
  (common/src/which_cli.rs)
- A `supervised` daemon (systemd, launchd, a Windows logon entry) belongs to
  its supervisor. The app never stops it, never installs a second service
  beside it and never changes its flags. The menu says in one line what to
  change: restart the service, or update the tunlion it runs.

### The window and its secret

`tunlion dashboard --json` prints one line with a one-time secret in the URL
fragment. The app reads that line only from the child's stdout pipe. The
secret never appears in argv, env, a log, a window title or an error message.

| Window | How it uses the secret | IPC |
|---|---|---|
| Send, Make a code (and the webview popover fallback) | Bundled pages. The app trades the secret for the session cookie and keeps it in Rust. Page API calls come over Tauri IPC through an injected transport (`window.__TUNLION_TRANSPORT__`) and go to the dashboard child with the listener's own Host and Origin, so the dashboard's Host/Origin gate is unchanged | Granted, and only to these windows' labels (`capabilities/local.json`) |
| Dashboard window | Loads `http://127.0.0.1:<port>/#k=<secret>` itself and trades the secret once, as a browser would | None. Navigation is pinned to that origin |

Every window gets a fresh dashboard child, started on the main thread, and
the child ends with the window:
- A window closes the polite way. Quit and updates ask it to exit (they
  never kill it first), so Drop cancels a pending code and stops the child.
- A child also dies with its owner:
  - PR_SET_PDEATHSIG on Linux;
  - a kill-on-close Job Object on Windows;
  - its stdin is a pipe the owner holds, so `dashboard --json` exiting on
    stdin EOF (the coming CLI change) covers every OS.
- Only one webview exists at a time.

### The popover

A click on the tray icon (Windows, Linux) or on a notification's body opens
the popover: `tunlion-popover`, a small native process drawn with Slint. It
holds no secret and speaks no HTTP: it reads `tunlion requests --json`, and
hands each answer to the tray, which runs the CLI as the menu and the
notifications do.

- **What it shows:** this device and how many are online, then the asks,
  with the one a notification was clicked for marked in the accent and
  scrolled into view.
- **Each ask:** a length select, Decline, then Accept, so the first button
  grants nothing, and Details, which opens the dashboard's Asks screen.
  - The length starts at the shared rule (`length::accept_window` in
    desktop/common, the same function the menu and the notifications use):
    what was asked when it is a plain length of at most 30 days, else 1
    hour. An ask for more than 30 days starts at 1 hour and offers its own
    length as "45 days (asked)". The choices are then 1 hour, Today, 7 days
    and 30 days. No end is only ever set in Details.
  - A press names its ask by id, never by its place in the list. It is
    handed to the tray (`common/src/answer.rs`), which outlives the popover,
    as one line on the popover's stdout: a pipe only the tray that started
    it holds, so no file or other program can ask the tray to grant. The
    tray reads the asks again and acts only on the same ask, still pending,
    and only with a length the popover offers for it; otherwise nothing
    changes and the popover says so. The result comes back on the
    popover's stdin.
  - Accept runs `requests approve <id> --allow <cap> --for <length>`
    (Today: the minutes from the press to the real local midnight),
    Decline runs `requests deny <id>`.
  - While an answer is out, every row waits, dimmed. An answered ask keeps
    its place, marked Accepted or Declined, so nothing moves under the
    pointer or the keyboard focus; presses are ignored for half a second
    after a row changed.
  - The confirmation is the CLI's result line (also "already has it until
    ...; nothing changed"), without its warnings. A command that timed out or failed says
    "Couldn't confirm ...; check tunlion", never "Nothing changed". A read
    the service did not answer says so.
  - Closing the popover mid-answer loses nothing: the tray finishes the
    answer and shows its outcome as a notification, and at the top of its
    menu for a few minutes (where no notification service is, too).
  - The app's state dir is owner-only (0700, its files 0600).
- **The footer:** Send a file…, Make a code… and Open tunlion. The popover
  asks the tray to open them (a request file holding only a screen name),
  so the tray's rules apply: browser mode, one webview at a time.
- **Closing:** Escape, a click elsewhere (focus loss), or opening a window.
  A popover the OS never focused stops floating on top after 3 seconds and
  closes after a minute unless it was used. One that cannot be shown exits
  non-zero, and the tray opens the webview popover instead.
- **Look:** light or dark with the OS, tunlion's tokens and components from
  `desktop/ui-slint` (shared with the native window). On macOS
  AppKit cuts the corners and draws the shadow; Windows 11 rounds it; Linux
  is square.
- **Where it opens:** under the menu bar icon, or above a bottom taskbar,
  inside the monitor's work area (on Windows without the taskbar), placed
  again as it grows. Under Wayland, or with no icon position, it is a
  normal framed window.
- **Screen readers:** the asks are list items ("jane asks for shell on
  dvps, asked 1m ago, from the notification"), the length is a combobox
  with its value, and the buttons say whose ask they answer ("Decline
  jane's ask for shell", "Accept jane for 1 hour").
- **The webview popover, for one release:** `TUNLION_POPOVER=webview` in the
  tray's environment opens the old webview popover instead. The tray also
  falls back to it when `tunlion-popover` is missing. It is removed in the
  release after this one.
- **No tray icon** (GNOME without the AppIndicator extension): the
  launcher's tray view is the app's main window there, so it stays the
  webview one.

### The window (native)

`tunlion-popover --window` is the app's window, drawn natively with Slint.
Where it can run it takes the place of the web dashboard (the owner's
decision, 2026-12-04): "Open tunlion", notification clicks and the
popover's Details open it, on the screen they name. The browser stays for
headless machines and for the screens the window does not have, which open
there (codes, Rename, Lost or stolen, Fleet's Manage). The design is
desktop-window-design.md with the owner's settled answers.

- **One binary.** A mode of `tunlion-popover`, so the app ships one copy of
  Slint, one entry in every package and one signature.
- **Data.** Only the CLI's `--json`, through the binary the tray chose
  (#899): `set name`, `devices`, `devices NAME` (#964's view, where the CLI
  has it), `requests` (with #964's signed requests), `status`, `set`,
  `owner list`, `pending list`, `keys`, `reach`. No daemon API, no second
  reader of tunlion's files, no signing of its own.
- **Device-first.** The sidebar is the device list: Requests and Activity,
  then this device pinned first, your devices, people, then Fleet (only on
  a device that holds a live owner key) and Settings. Alphabetical; rows
  never reorder on a poll. Status is words beside a dot ("online · via
  relay", "offline · seen 3d ago"), never a button.
- **A device's page** leads with its verbs: Open a shell (the system
  terminal running `tl shell NAME`; the window never hosts a shell; the
  browser's web shell when no terminal starts), Send files, Open folders
  (`tl mount`, then the folder in Finder or Explorer). Then the plain lines
  ("studio can use this Mac for: files, folders"; the other direction only
  where `devices NAME --json` says it), a reachability sentence with Check
  now (`reach --json`), recent activity, and Details folded away. A `⋯`
  menu copies the CLI command for each verb.
- **Requests** use the popover's ask card: a sentence ("studio asks to
  open folders"), Decline, then Accept, whose button names the length.
  Picking a length writes nothing; Return never presses Accept. "No end"
  is two steps in place (the window only). An ask for another device names
  the owner proof (Touch ID), which the window cannot give yet, so it says
  so. Ending soon names only what ends, with Let it end and Extend.
- **Settings** are seven curated rows (name, where received files go,
  accept files without asking, unpack archives, start at login, open in the
  browser or this window, connection), then Advanced: every key of
  `tunlion set`, in the generic editor. "Accept files without asking"
  (`auto-accept`) arrives with send-as-request; until then its row says so.
- **Weight.** Pages are built only when shown. Polling is every 5 s while
  focused, every 30 s when not, and stops while minimized; the one
  animation (the waiting pulse) stops when unfocused. A read thread that
  dies is reported and polling goes on.
- **First run and first close** (Q6): the tray opens the popover once,
  under its icon, with where tunlion lives; the window opens instead where
  there is no tray. The first time the window closes, one note says tunlion
  keeps running in the menu bar.
- **Renders:** `tunlion-popover --window --png out.png --theme dark --state
  A/relay` draws one of the design mockup's states from
  `popover/fixtures/window.json`; `--window --states` lists them. States
  whose command has not landed (send-as-request, Touch ID, codes made in
  the window) need `--preview`, and their files say so.
  Renders are the `renders` cargo feature (the headless renderer, the
  fixtures, `--png` and `--states`); release builds leave it out, and
  the tests and CI build with it.

### Open tunlion in the browser

With this setting on, "Open tunlion" (and every screen link) opens the
127.0.0.1 page in the default browser instead of a webview:
- **How the one-time link reaches the browser** mirrors the CLI's
  `tunlion dashboard`. The tray reads the link only from the dashboard
  child's stdout, and never logs it. Then, per OS (pinned by a unit test):
  - **macOS and Windows:** the link goes into a small redirect page. The page
    is owner-only: 0600 in a 0700 dir under `~/Library/Caches` on macOS, and
    under `%LOCALAPPDATA%` with an ACL for the user alone on Windows. Only
    the FILE PATH is handed to the opener (`open`, or ShellExecute), so the
    link is never in an argv. The file is deleted once the browser has read
    it, after 30 s at most, and on Quit.
  - **Linux:** the 127.0.0.1 URL goes straight to `xdg-open`.
    - The link is in that short-lived argv, but the dashboard listener
      refuses connections from any other uid, so no other user can redeem
      it.
    - This also works for Snap and Flatpak browsers (Ubuntu's default
      Firefox), which cannot read a file in the runtime or cache dir.
    - If the peer-uid check cannot work on this system (`/proc/net/tcp`
      unreadable), the app does not hand the link out at all. It shows the
      dashboard in its own window instead.
  - The browser trades the secret once, as the window would.
- **What it covers:** the dashboard window only. Send and Make a code stay
  small webviews, because they are short-lived parts of the app rather than
  pages. The popover is native (see above).
- **When the child ends:** the app cannot see the tab close, so the child
  ends on the next open, on Quit, or after 30 minutes.
- **Default:** OFF: the native window is the default where it runs. The
  browser is one setting away (Settings, "Open tunlion in").
  - Browser mode adds the tray plus the dashboard child.
  - The same dashboard in a system webview window costs a lot more (see
    "Weight").
  - The browser's own tab is not counted, because most people already run
    one.

### The menu

The menu is native, polled every 5 s while the app runs:

- `tunlion on <name> · N of M online`;
- "Waiting on you", with Accept for a day, Decline and Details for each ask;
- Devices and Ending soon submenus;
- Send a file… and Make a code to share…, which open small windows;
- Open tunlion, Start at login (on from the first launch, one opt-out),
  Open tunlion in the browser, Check for updates (not on .deb or
  .rpm), and Add tunlion to the command line;
- Quit.

Send runs `tunlion send PATH --to DEVICE --json`. It shows NDJSON progress
events while the CLI prints them, and takes the last line as the result.

The tray icon has three states:
- plain;
- pulse while waiting on someone else (a code shown, a send in flight);
- knock (a dot, and a tap when a new ask arrives) while something waits on
  you.

Neither animation runs under reduced motion (GNOME `enable-animations`, macOS
Reduce Motion, Windows animations off).

### Ask notifications

Every new ask gets a notification, with or without a tray icon, once per ask.
Several at once give one: "3 devices ask for access". One ask says who, what
and how long ("studio asks for shell", "For 1 hour on this Mac"), and has two
buttons, Decline first and Accept second, so the first button grants nothing.
Clicking the body opens the tray popover under the icon, on that ask: Decline,
Accept and a length (1 hour, today, 7 days, 30 days; it starts at what was
asked, else 1 hour). "No end" is only ever confirmed in the dashboard.
Notifications are banners by default. To keep the buttons on screen until
answered, pick Alerts in System Settings > Notifications > tunlion.

- **What Accept grants:** exactly what the menu's Accept grants (the
  `requests approve` it runs, with `accept_window`). An ask for no end, or one
  that named no time, gets 1 hour, and the button says "Accept for 1 hour".
- **Only a pending ask:** the asks are read again at the press. If that ask
  is gone or changed, nothing happens, and the notification says so.
- **Afterwards:** a short line replaces it ("studio has shell until 15:30")
  and goes away by itself.
- **Answered elsewhere:** an ask answered from the menu, the dashboard or
  the CLI takes its notification down.
- **No secrets:** no notification holds the dashboard link or its key. The
  body passes only the ask's id to the popover.

Per platform (`tray/src/notifier/`):
- **macOS:** UNUserNotificationCenter, from the tray helper app. Permission
  is asked at the first ask, not at launch; if it is refused, the menu-bar
  icon's knock remains and the menu says "Notifications are off for
  tunlion", with "Turn them on in System Settings…" under it. The same
  happens when the permission is denied, or is still undetermined after
  the tray asked: an ad hoc signature changes with every build, so an
  update can drop the permission without a new prompt (#903). While they
  are off the tray asks the OS again every 30 s, and the lines go once they
  are on. Accept requires authentication, so it cannot be
  pressed on a locked Mac. Decline needs no unlock.
- **Linux:** org.freedesktop.Notifications over D-Bus (zbus, already linked
  through ksni). Accept and Decline are notification actions when the server
  lists the "actions" capability; otherwise the notification is plain. Only
  signals from the notification server itself are acted on.
- **Windows:** a toast under the installer's AppUserModelID. Clicking it
  opens Asks. It has no buttons yet: a button that works from the Action
  Center needs a COM activator registered by the installer, and keeping a
  toast's buttons off the lock screen is not verified yet.

The notifier is made at the first ask, so an idle tray with no asks loads
none of it.

The first time the dashboard window closes while tunlion keeps running, a
desktop notification (not a dialog) says: "tunlion is still running. Find it
in the menu bar / notification area / top bar. Quit from there." Only where
no notification service exists does the same text appear in a dialog.
Without a tray host, the window shows a one-line hint about the AppIndicator
extension inside the window.

### Updates

- **When it checks:** the tray runs the updater a minute after start, then
  once a day, and on "Check for updates".
- **How it installs:** the update is downloaded and its minisign signature
  checked. Then the tray steps aside: it closes the window, stops the daemon
  it started, and exits, so no file of the app is running when the installer
  replaces them (Windows cannot replace running files). Then the update is
  installed and the app starts again.
- **Tested:** CI tests the Windows path end to end (`update-windows` in
  desktop-weight.yml).
- **Packaged installs:** a .deb or .rpm is left to its package manager.

Requests this device has sent to others have no store yet in tunlion. The
"Asked X, waiting" line from the design and a pulse for an outgoing ask need
one before the app can show them.

### Per platform

- **Windows**: notification-area icon. A left click opens the flyout and a
  right click opens the menu. "Send with tunlion" is on every file's
  right-click menu (the installer registers it), because Windows does not let
  files drop on tray icons.
- **macOS**: menu-bar item with no Dock icon. The icon is a template image.
  A click (left or right) opens the menu, as with other menu-bar items;
  "Open tunlion" in it opens the window. Drop-on-icon is not built yet (see
  Known gaps).
  - **The tray is its own helper app:**
    `tunlion.app/Contents/Helpers/tunlion-tray.app`, with its own bundle id
    (`com.autumated.tunlion.tray`) and `LSUIElement`. As a second binary in
    the main app's `Contents/MacOS`, started by an exec from the main app,
    it got no menu-bar item on macOS 26: the menu bar refused its
    status-item scene and AppKit asked again every second. It shows as
    "tunlion" in System Settings > Menu Bar.
  - **Start at login** is the LaunchAgent
    `~/Library/LaunchAgents/com.autumated.tunlion.desktop.plist`, which runs
    the tray helper. The agent from earlier versions (label `tunlion`) is
    replaced on the first start after an upgrade.
  - CI checks the item on the runner's real menu bar
    (`scripts/macos-tray-check.sh`): created once, and no scene errors.
- **Linux**: an indicator menu with text items and submenus only. Send and
  Make a code open a small window.
  - **No tray host:** where no StatusNotifierWatcher is on the session bus
    (vanilla GNOME without the AppIndicator extension), the app opens its
    window at launch and shows a one-line hint about the extension once. It
    keeps working through notifications and the window.
  - **Wayland:** a window cannot place itself under Wayland, so the popover is
    a small normal window there.

### Made with Slint

The popover and the native window are built with [Slint](https://slint.dev), used under the Slint
Royalty-free Desktop, Mobile, and Web Applications License 2.0. tunlion's
own source stays MIT. Its attribution is the badge in "Install" below, which
is also on every release's download page. See `THIRD_PARTY.md`.

## Install

| Platform | File | Notes |
|---|---|---|
| Linux | `.AppImage` | Updates itself. "Add tunlion to the command line" writes a small shim in `~/.local/bin` |
| Linux | `.deb`, `.rpm` (package `tunlion-desktop`) | Puts `/usr/bin/tunlion` in place: provides `tunlion-cli` and conflicts with (deb: replaces) the `tunlion` CLI package, so the two swap cleanly. Your package manager updates it; the app never rewrites its files |
| Linux | AUR `tunlion-desktop-bin` | Tier 2, generated from each release's .deb |
| Windows | `tunlion_<ver>_x64-setup.exe` | Per user. The installer offers "Add tunlion to the command line" (`/PATH` when silent). Unsigned for now: SmartScreen shows "Windows protected your PC". Choose More info, then Run anyway |
| macOS | `.dmg` | Ad-hoc signed, not notarized. The first time, open it, then go to System Settings > Privacy & Security and click **Open Anyway**. On older macOS, right-click the app and choose Open. "Add tunlion to the command line" symlinks `~/.local/bin/tunlion` |

- **One tunlion on PATH:** if a `tunlion` from install.sh (or anything else)
  is already on PATH, the menu names it, and the app never writes over it.
  Every desktop install writes an install receipt, `install.json` with
  `"source":"desktop"` (#853's format), next to its tunlion.
- **Why no Flatpak or Snap:** tunlion needs the host itself:
  - a real shell and PTY on the host for `tunlion shell`;
  - the host's sshd and its CA for `tunlion ssh`;
  - a TUN device for L3;
  - free access to the filesystem for sends, receives, sync and mounts.

  A sandbox would break those or need every hole punched open.

[![Made with Slint](https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png)](https://slint.dev)

The popover and the native window are made with [Slint](https://slint.dev) (Royalty-free 2.0
licence); the rest of the app is MIT. Details in `desktop/THIRD_PARTY.md`.

## Build

Heavy builds never run on the production VPS. Use a lease or CI.

```sh
cargo build --release --locked -p tunlion                     # repo root: the bundled CLI
(cd frontend && npm ci && npx vite build -c vite.tray.config.js)
bash desktop/scripts/stage.sh target/release/tunlion          # pages + sidecars
bash desktop/scripts/build-tools.sh                           # pinned bundler tools for this OS, sha256 checked
(cd desktop/src-tauri && bash ../scripts/tauri-build.sh npx @tauri-apps/cli@2.13.0 build)  # fails if it downloads
python3 desktop/scripts/check-deps.py
```

`stage.sh` builds the tray and the popover with `--locked`: every crate,
Slint included, is pinned by `desktop/Cargo.lock` (Slint itself at an exact
`=1.19.1`), and CI builds them offline after `cargo fetch --locked`. On
Linux the popover needs the fontconfig headers (`libfontconfig1-dev`) to
build, and `libxkbcommon-x11` to run (the .deb and .rpm depend on it; every
X11 desktop has it). If the popover cannot start, the tray opens the webview
popover instead.

The popover on its own, for development:

```sh
cd desktop
cargo run -p tunlion-popover -- --ask 3 --at 900,40              # a live popover on this machine's asks
cargo run -p tunlion-popover --features renders -- --png out.png --theme dark   # a headless render of fixture asks
cargo run -p tunlion-popover -- --window                         # the app window, on this machine's tunlion
cargo run -p tunlion-popover --features renders -- --window --png out.png --state B/notif   # a headless render
python3 scripts/popover_bench.py --direct target/release/tunlion-popover --idle-tray target/release/tunlion-tray --label dev
```

For development, `TUNLION_DESKTOP_CLI=/path/to/tunlion` points the app at
another CLI, and `TUNLION_DESKTOP_STATE=dir` moves its state.
`TUNLION_POPOVER_DEBUG=file` makes the popover log its window events and why
it closed.

The CI workflows:
- `desktop-weight.yml` builds all three OSes on each PR. It measures:
  - installer size and installed size;
  - memory idle, with the webview popover and the window open, after
    close, and in browser mode;
  - the Slint popover open (`open_popover`), with
    `scripts/popover_bench.py` beside an idle tray over 20 opens. It fails
    over `open_popover_private_mb`, or when the idle tray goes over the
    default-state gate or grows across the opens.

  It also checks the popover itself:
  - unit tests for the length rule, the stale-ask check and placement;
  - headless renders in light and dark (`scripts/check-renders.py`,
    uploaded as `popover-renders`);
  - on Linux, the installed popover driven with the mouse and keys under
    Xvfb (`scripts/popover-e2e.sh`): the CLI commands it runs, a picked
    length, a gone ask, Details, Escape and focus loss;
  - on Windows, its UI Automation tree, what NVDA and Narrator read
    (`scripts/uia-dump.ps1`);
  - that the popover is in every package (deb, rpm, AppImage, NSIS, MSIX,
    and the macOS tray helper, signed).

  It fails when a number goes over `weight-budget.json`.
  - **What is judged:** PRIVATE memory: PSS on Linux, USS on Windows,
    physical footprint on macOS. RSS is reported but not gated, because it
    counts every shared page once per process.
  - **Hard gate:** the default states (idle, closed, and browser mode) must
    stay under 15 MB on every OS.
  - **Ratchet:** the opt-in webview states (popover open and window open)
    must not grow more than 10% over the values recorded per OS. Run-to-run
    noise has stayed under 3%. When a change makes a number smaller, lower
    its ratchet.
  - **Electron:** measured beside it, as a hello-world and loading the same
    dashboard page. The window-open number is reported against the
    same-page Electron.
- `desktop-release.yml` runs on `desktop-v*` tags: it builds, signs the update
  artifacts, publishes the release, and refreshes `latest.json` on the
  `desktop-updater` release.

See `OWNER-SETUP.md` for the one-time secrets and `SIGNING.md` for code
signing.

## Known gaps

- **macOS drop-on-icon:** dropping a file on the menu-bar icon is not built.
  tray-icon exposes no drag destination, so it needs a small Objective-C
  shim. The Finder service "Send with tunlion…" is not built either.
- **"Extend 7 days" and "Let it end":** the Ending soon submenu opens the
  device's screen, because the CLI has no extend verb the tray can call.
- **Requests this device sent** have no store, as noted above.

## Weight

Measured in CI at 055ffb2da on GitHub runners (ubuntu-22.04, windows-latest,
macos-latest arm64), in MB.
- **Private memory**, which the gates judge: PSS on Linux, USS on Windows,
  and the physical footprint from `vmmap` on macOS.
- **RSS** is shown too, but it counts every shared page once per process.
- Each row is the app plus its webview plus the dashboard child. The daemon
  is reported apart.

| | Linux RSS | Linux PSS | Windows RSS | Windows USS | macOS RSS | macOS footprint |
|---|---|---|---|---|---|---|
| Idle (tray only) | 3.9 | 2.1 | 11.1 | 2.2 | 65.5 | 10.3 |
| Popover open | 356 | 195 | 325 | 131 | 276 | 65.3 |
| Dashboard window open | 375 | 201 | 387 | 141 | 296 | 79.3 |
| Browser mode open | 15.9 | 8.2 | 26.1 | 4.2 | 73.7 | 13.8 |
| Electron, same dashboard page | 541 | 241 | 308 | 90 | 359 | 116 |
| Electron, hello-world | 496 | 215 | 263 | 80 | 318 | 90 |
| Daemon (apart) | 22.1 | 19.8 | 23.8 | 12.4 | 20.7 | 5.8 |

What the table says:
- **Idle and browser mode,** the defaults, are a few MB of private memory on
  every OS.
- **With the app's own window open:**
  - On Linux and macOS the app is below Electron showing the same page.
  - On Windows it is above it: WebView2 runs seven processes to Electron's
    four.
  - Hence the default: the dashboard opens in your browser.
- **Notes on the measurement:**
  - Linux ran under Xvfb with no GPU.
  - macOS RSS counts the shared AppKit and dyld cache in every process,
    which is why its idle RSS is 65 MB while its footprint is 10 MB.

**WebView2 arguments (measured, none kept).** Can extra WebView2 browser
arguments bring the Windows window close to Electron's same-page 90 MB?
Measured in CI on windows-latest (run 46593526335, PR #868) on the
dashboard window and the popover:

| Arguments (after Tauri's defaults) | Window USS | Window RSS | Popover USS | Popover RSS | WebView2 processes |
|---|---|---|---|---|---|
| none (Tauri defaults) | 135.5 | 340.3 | 121.3 | 310.0 | 6 |
| `--renderer-process-limit=1 --disable-gpu` | 136.8 | 344.7 | 121.3 | 309.8 | 6 |
| `--in-process-gpu` | 133.8 | 318.2 | 119.5 | 288.1 | 5 |
| `--renderer-process-limit=1 --in-process-gpu` | 134.5 | 330.4 | 121.2 | 291.1 | 5 |

- **Rendering:** every variant rendered the dashboard correctly, judged from CI
  screenshots.
- **Best result:** `--in-process-gpu` saves about 1.7 MB and one process.
  That still leaves it about 44 MB above same-page Electron.
- **Verdict: keep none.**
  - The Windows ratchet stays where it is.
  - The Windows default stays browser mode, which adds about 4 MB.

**The Slint popover** (private memory, MB; the popover process alone, with
three asks; the tray beside it idles unchanged):

| | Linux | Windows | macOS |
|---|---|---|---|
| Popover open | 12.1 to 12.3 (lease, Xvfb); 13.5 to 13.7 (studio, GNOME X11) | 5.8 to 6.5 (CI, trial) | 25.4 to 28.3 (M-series Mac, trial) |
| Webview popover open, for comparison | 195 | 131 | 65.3 |
| Idle tray before / after 1 / after 20 opens | 2.24 / 2.25 / 2.25 (lease) | 2.1 / 2.1 / 2.1 (trial) | unchanged (trial) |
| First frame, cold / warm median | 30 / 30 ms (lease) | 112 / 60 ms (trial) | 146 to 790 / 143 to 177 ms (trial) |
| Binary | 11.8 MB | 7.5 MB | 7.0 MB |

CI measures it on every PR (`open_popover`, in the job summary).

**Sizes:**
- Installers: deb and rpm 14.8 MB, AppImage 88 MB, Windows NSIS 9.9 MB,
  macOS dmg 12.2 MB.
- Installed: 32.7 MB on Linux, 36.7 MB on Windows, 25.7 MB on macOS.
