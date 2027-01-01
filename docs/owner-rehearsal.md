# The owner's rehearsal

`scripts/owner-rehearsal.sh <commit>` runs the owner's real flows, end to
end, on build-1, before the owner is asked to test anything. It is the
pre-owner release gate: a release candidate goes to the owner only after a
full PASS of this run at that exact commit.

```sh
ssh build-1
cd /work/builder/agents/owner-rehearsal/src   # any checkout of the repo
scripts/owner-rehearsal.sh 422f4b7c1 -v
```

Exit 0: every step passed. 1: a step failed; its `FAIL <step>: ...` line says
what did not hold. 3: refused (a precondition is unmet, nothing was
measured) or incomplete (no step failed, but one could not run on this box
and is `SKIP` with the reason). Only exit 0 clears a release for the owner. The last line names the evidence folder.

## What it does

| Step | What runs | What must hold |
|---|---|---|
| `artifacts` | The commit's CLI (built here, release), the desktop AppImage (the `desktop-weight` artifact `tunlion-desktop-Linux-<sha>`) and the Android debug APK (the Android workflow's `tunlion-android-debug`) | The CLI, the AppImage's bundled `tunlion` and the APK (`build_sha`, `versionName`) all report this commit |
| `backend` | The repo's signaling backend from this commit, on a free local port | `/api/health` answers |
| `owner-setup` | The AppImage's `tunlion setup --posture files --primary-device` (a file owner key: Linux has no Touch ID) | setup succeeds |
| `desktop-launch` | The AppImage on a private X display and D-Bus session bus; the tray starts its own daemon, as on the owner's machine | one window, the sidebar drawn, the daemon answers `status` |
| `phone-install` | A freshly wiped emulator (its own AVD and port), the APK installed, its state folder pointed at the local backend (`10.0.2.2`) | the app opens at "I have a code or an invitation" |
| `pair-phone` | The desktop's Let someone in > My own new device, someone at it > Show pairing code (clicked through the window's accessibility tree); the code typed into the phone app | the phone says "This phone joined"; the desktop lists it as its own device (its page and `devices --json`); the phone lists the desktop; the phone stored its device certificate |
| `pair-cli` | Let someone in > My own device, nobody at it. On Linux the window cannot make a join key without the owner's phone, and says to use a terminal; the run then does what the window says (`join-key create --phrase-file -` on the desktop's own `tunlion`). A second Linux device runs `TUNLION_JOIN_KEY=... tunlion up` | the desktop lists it (tier `KEY`, folded under the key's sidebar row) and it lists the desktop |
| `send` | 3 MB each way between the desktop and the second device | byte-identical on arrival |
| `exec` | The owner grants the desktop `shell` on the key's group (queued, then `pending confirm` with the phrase), then `exec` desktop to device, warm and right after the device's daemon restarts | the command's output comes back |
| `grant` | A 2 hour `shell` grant to the device on the desktop; Extend 1 hour and End now pressed on the desktop's Rules page | exec from the device works under the grant, `grants` changes on Extend, the rule leaves the page on End now and exec stops |
| `rename` | More for the phone > Rename… on the desktop | the new name on the desktop, in the second device's `devices --json` and on the phone |
| `group` | Groups > Create a group with the phone as first device, then Delete group | `groups --json` lists it, then not |
| `exit-node` | Needs a Linux router with the kernel TUN (root): not run on build-1 yet, reported `SKIP` with the reason | |
| `remove` | Remove… on the phone's page on the desktop | gone from the desktop, the second device and the phone |

A step that needs a failed one is reported `SKIP`. Each step has a hard time
limit (see `limits` in `rehearsal.py`); a step over its limit fails with a
line that says so.

## Evidence

`$REHEARSAL_WORK/runs/<time>-<sha>/`:

- `report.txt`: the PASS / FAIL / SKIP lines.
- `rehearsal.log`: every command run, with its output.
- `shots/`: the desktop app's window only (`import -window`), and the
  emulator's screen.
- `logs/`: `versions.txt`, `backend.log` and `tel.log` (the server's TEL
  lines), `desktop-calls.log` (every `tunlion` command the app ran),
  `desktop-daemon.log`, `desktop-app.log`, `phone-logcat.txt`,
  `phone-engine.log`, `desk-devices.json`, `phone-state-files.txt`.

## Isolation

Each device has its own `TUNLION_CONFIG_DIR`, `HOME` and `XDG_*` folders
under the run folder, and talks only to the local backend. The box's own
`tunlion` service, the operator's HOME and the owner's live mesh are never
read or changed. The app runs on its own Xvfb display and session bus (the
flow check's `lib/bus.py`, now `scripts/owner-rehearsal/lib/bus.py`). The
emulator is the rehearsal's own AVD (`owner-rehearsal`) on its own port
(5610), wiped at every boot and stopped at the end.

## Preconditions (build-1)

Defaults are build-1's paths; each can be overridden in the environment.

- `ANDROID_HOME`: the Android SDK with the emulator, platform-tools and
  build-tools (`/work/builder/agents/android/tools/sdk`), and an AVD named
  `owner-rehearsal` (android-34 google_apis x86_64). `/dev/kvm` access.
- `XROOT`: X tools unpacked without root (`/work/builder/agents/flowcheck/xroot`,
  made by the flow check's `buildone/setup-xroot.sh`): Xvfb, openbox,
  xdotool, ImageMagick, AT-SPI and python3-gi.
- `TUNLION_TEST_VENV`: a python with `backend/requirements.txt` installed.
- `gh` logged in (the CI artifacts), `cargo`, 20 GB free.

When the commit has no AppImage artifact yet, the run refuses and says so:
run `desktop-weight` on a branch at that commit
(`gh workflow run desktop-weight.yml --ref BRANCH`), or pass `--appimage`.
`--cli`, `--appimage` and `--apk` take local files instead of building or
downloading.

## Why it is not a CI job

build-1 is a self-hosted runner, but its runners are containers with no
`/dev/kvm`, no Android SDK and no X tools, so a job there cannot boot the
emulator. The rehearsal is therefore the coordinator's pre-owner gate, run on
build-1 by hand (or by the agent preparing a release) at the release
candidate's commit. It becomes a dispatch workflow once a runner with the
emulator exists (a host runner on build-1 as `builder`, in the `kvm` group).

`--no-phone` skips the emulator and its steps (development only: a run
with it is never a pass).

## First runs (2027-01-01, 422f4b7c1)

About 2.5 minutes with the artifacts cached (the first run also builds the
CLI, about 16 minutes on a loaded build-1, and downloads the AppImage and
APK). What it found:

- `pair-phone` FAIL: the phone joins with the desktop's "My own new device"
  code, but the desktop files it as `EXTERNAL` ("paired with this device,
  but it belongs to another owner"); `add --json` ends `outcome: external`.
  The desktop runs `add --for device --via code --json` with
  `TUNLION_NONINTERACTIVE=1`, so `enrol_offer_decision` has `can_ask` false
  and no `key_expected`, and declines the enrol offer. The same happens
  CLI to CLI with `--json` and no terminal.
- `grant` FAIL: End now pressed on the row Extend 1 hour has just updated
  revokes the superseded grant, not the live extended one, so the device
  keeps its shell.
- `desktop-first-read` FAIL (some runs): on the app's first start, before
  its daemon answers, the window can stay on "This computer, this device"
  with no Fleet and never read again.
- `exit-node` is not run on build-1: an exit router needs the kernel TUN;
  an unprivileged router logs "a route grant names this device the router,
  but it cannot forward", and the other device is offered no exit node.
