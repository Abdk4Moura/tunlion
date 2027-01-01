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
| `ssh` | The owner's own `ssh` (through `tunlion ssh`, key in the desktop's isolated HOME) to a private `sshd` on a spare port on the second device's side (`TUNLION_SSH_PORT`; its host key is pinned beside the box's `/etc/ssh` keys that tunlion pins, which are root-only): warm, and right after its daemon restarts | the command's output comes back |
| `grant` | A 2 hour `shell` grant to the device on the desktop; Extend 1 hour and End now (answered Yes at its question) pressed on the desktop's Rules page; then Revoke on the owner's group rule from `exec` | exec from the device works under the grant, `grants` changes on Extend (the window says the CLI's "Extended: ..."), the rule leaves the page on End now and exec stops; the owner's Revoke, with no OS prompt on this Linux primary, is offered as "Approve in a terminal" (never "Waiting for your primary device"), and once confirmed it leaves the rules |
| `rename` | More for the phone > Rename… on the desktop | the new name on the desktop, in the second device's `devices --json` and on the phone |
| `group` | Groups > Create a group with the phone as first device, then Delete group | `groups --json` lists it, then not |
| `exit-node` | A router in its own network namespace (the root helper below), joined by the join key, kernel TUN, `route-snat` on. The owner grants the desktop (and the phone, when paired) `route:0.0.0.0/0` on it, confirmed with the phrase (rank 3: an exit route needs rank 2, and a file owner key is rank 1). With the phone, the Android VPN gate's probe APK fetches a page from 198.51.100.99, which only the router reaches | the desktop's `status` lists it in `l3.exits.allowed`, its Settings picker (opened) offers it, `set exit-node` puts it in use and `none` takes it out (in use only on a kernel-TUN desktop: on the userspace overlay the AppImage's own daemon runs here, the NOTE `exit-node-desktop-userspace` says it cannot be); the phone's probe reaches the exit-only address while it is on and not after it is off |
| `remove` | Remove… on the phone's page on the desktop | gone from the desktop, the second device and the phone |

Besides the steps, some lines report one finding inside a step:
`desktop-first-read` (the window names this computer on its first start,
with no restart; a FAIL restarts the app so the later steps can run),
`grant-by-name` (the CLI takes the name `devices` shows) and the NOTE
`join-key-needs-phone` (on Linux the window makes no join key without the
owner's phone).

A step that needs a failed one is reported `SKIP`. Each step has a hard time
limit (see `limits` in `rehearsal.py`); a step over its limit fails with a
line that says so.

## The root helper (exit node only)

An exit router on Linux needs the kernel TUN (CAP_NET_ADMIN), and build-1
forbids unprivileged user namespaces, so the rehearsal cannot make the
router's namespace itself. `scripts/owner-rehearsal/exit-router.sh` does,
as root: `up ID` makes `orh-ID-r` (the router, a veth to the host at
10.231.N.1/30) and `orh-ID-t` (198.51.100.99, reachable only through the
router), `run ID router|target -- ARGV` runs ARGV there as the run user with
CAP_NET_ADMIN and CAP_NET_RAW only, `down ID` kills it all and removes
every namespace, veth and firewall rule, and `sweep` removes leftovers. The
CLI has no setting for its adapter name; the router's `tunlion0` is in its
own namespace, so the host's `tunlion0` and its service are never touched.

The rehearsal calls it through `REHEARSAL_ROOT_HELPER` (a command prefix).
Without it the step is `SKIP`, and the run is not a pass. Installing it
gives the run user a root-run helper, so it waits for the owner's approval:

```sh
# on build-1, as root (once): install the helper and let one key run only it
bash scripts/owner-rehearsal/exit-router.sh install /path/to/helper_key.pub builder
# then, for the rehearsal (as builder)
export REHEARSAL_ROOT_HELPER="ssh -i /path/to/helper_key -o IdentitiesOnly=yes root@127.0.0.1"
```

`install` adds one `authorized_keys` line for root with a forced command
(this helper only), `from="127.0.0.1,::1"` and no pty or forwarding; it
refuses to run over ssh and refuses root as the run user.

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
- `desktop-first-read` FAIL (3 of 5 runs): the window stays on "This
  computer, this device" with no Fleet, although every `set name --json` it
  runs answers `rehearsal-desk` within milliseconds (`desktop-calls.log`
  times each call). The tray opens the window with `--me` only once it
  knows the name, and the window's one read of it (`Want { me: true }`) is
  dropped whole when a newer load has begun (`apply` returns early when the
  read is not `fresh`). A restart of the app usually recovers.
- `grant-by-name` FAIL: `grant rehearsal-cli shell` is refused ("no device
  or group 'rehearsal-cli' here") while `devices` lists that name and `exec`
  takes it; the key name works.
- NOTE `join-key-needs-phone`: on Linux the window makes no join key
  without the owner's phone.
- `exit-node`: an unprivileged router logs "a route grant names this device
  the router, but it cannot forward", and the other device's Settings says
  "No exit node is granted to this device" although a grant exists. The
  step runs once the root helper is installed.
