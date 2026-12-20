# Launch readiness audit: 627905f1

Read-only audit of `origin/work/fresh-mesh` at `627905f12ce211d033db221cc4728066e4133de9`
(2026-12-20). Nothing was published, tagged, released, or changed except this report.

CI at 627905f1: 22 workflow runs, 21 green. The one red is `Test` run
[50531499225](https://github.com/Abdk4Moura/tunlion/actions/runs/50531499225):
the three `mesh-matrix / journeys` shards and `mesh-matrix / gate` failed; all
other jobs in that run were green. This is the known `fleet_upgrade` journey.
Key green runs at this sha: `Gate Suite` 50531499268, `Gates Core` 50531499164,
`Capability CI` 50531499151, `Android` 50531499084, `desktop-weight`
50531499609, `pkg-repos` 50531499204, `macOS network helper` 50531499087.

## 1. Release pipeline

### What a tag produces

**`cli-v0.9.5`** (`cli/Cargo.toml` version 0.9.5; no tag `cli-v0.9.5` exists, only
`cli-v0.9.5-beta.1`):
- `.github/workflows/cli-release.yml` triggers on `cli-v*` and builds the exact
  four archives: `tunlion-x86_64-unknown-linux-musl.tar.gz`,
  `tunlion-aarch64-apple-darwin.tar.gz`, `tunlion-x86_64-apple-darwin.tar.gz`,
  `tunlion-x86_64-pc-windows-msvc.zip`, with `tunlion-fido` on Linux,
  `tunlion-fido` + `tunlion-touchid` on macOS, and `wintun.dll` + `tl.cmd` in
  the Windows zip. The release job computes `SHA256SUMS`, checks the asset set
  with `scripts/check-release-assets.sh`, attests provenance, and creates the
  GitHub release. Last tag run: [48506829590](https://github.com/Abdk4Moura/tunlion/actions/runs/48506829590)
  (`cli-v0.9.5-beta.1`) green.
- `.github/workflows/publish-registries.yml` publishes npm `tunlion` by OIDC
  Trusted Publishing on `cli-v*`; the crates.io job is paused (`if: false`,
  lines 58-67). npm latest is 0.9.4, beta is 0.9.5-beta.1. Last tag run green.
- `.github/workflows/winget-publish.yml` runs after `cli-release` completes,
  checks the pinned winget schema against upstream (1.28.0 pinned vs 1.28.0
  latest today), then runs `packaging/release-followup.sh --pr` with
  `WINGET_TOKEN`. That script renders and pushes `Formula/tunlion.rb` (in-repo
  and `Abdk4Moura/homebrew-tap`) and opens the winget-pkgs PR. Stable only;
  formula and tap are at 0.9.4 today and point at existing 0.9.4 assets.
- `.github/workflows/pkg-publish.yml` runs after `cli-release` completes for
  stable tags, fetches the linux-musl asset, verifies sha256 + attestation,
  builds the `.deb` and `.rpm`, signs with the GPG key, uploads to R2, and
  verifies. All six required secrets are set (`PKG_GPG_PRIVATE_KEY`,
  `PKG_GPG_PASSPHRASE`, `R2_PKG_ACCESS_KEY_ID`, `R2_PKG_SECRET_ACCESS_KEY`,
  `R2_PKG_ENDPOINT`, `R2_PKG_BUCKET`). Edge publishing works (run
  [49077934323](https://github.com/Abdk4Moura/tunlion/actions/runs/49077934323),
  log shows `SUITE: edge`, `publish: edge published`). The stable suite has
  never been published: no `cli-v*` workflow_run in the pkg-publish history,
  and the README URLs are 404 today (see section 4).

**`desktop-v0.1.0`** (`desktop/Cargo.toml` version 0.1.0; no `desktop-v*` tag or
release exists):
- `.github/workflows/desktop-release.yml` triggers on `desktop-v*` plus
  dispatch. The four build jobs produce Linux `deb`, `rpm`, `AppImage` plus
  updater `.sig`; Windows NSIS `*-setup.exe` plus `.sig`; macOS arm64 and x64
  `.dmg` and updater `*.app.tar.gz` plus `.sig`. The publish job makes
  `SHA256SUMS`, generates the AUR `PKGBUILD`, creates the GitHub release, and
  updates `latest.json` on the fixed `desktop-updater` release.
- Required updater material is present: `TAURI_SIGNING_PRIVATE_KEY` and
  `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` secrets exist, `TAURI_UPDATER_PUBKEY`
  repo variable exists (the committed `tauri.conf.json` pubkey is empty).
- Preflight and all four builds passed in dry run
  [48733018864](https://github.com/Abdk4Moura/tunlion/actions/runs/48733018864)
  on main `0ff4db49f` (2026-12-11), but `publish` was skipped because
  `dry_run=true`. The publish job has never executed for real. That dry run is
  also the last time the macOS x64 release build ran; at 627905f1
  `desktop-weight` builds only macOS arm64.

**Android:** no tag workflow produces an APK or AAB. `.github/workflows/android.yml`
triggers on pull_request, push to main, workflow_dispatch only. `app-build`
builds a debug APK and androidTest APK (`:app:testDebugUnitTest :app:assembleDebug
:app:assembleDebugAndroidTest`, lines 689-707) with `preview.keystore` and
uploads `tunlion-android-debug` as a CI artifact. There is no release signing
config (`android/app/build.gradle.kts`) and no release APK/AAB anywhere in the
releases list.

**Windows Inno installer (`TunlionSetup.exe`):** `.github/workflows/windows-installer.yml`
is dispatch / `ci/win-installer` only, not tag wired, and its last four runs
(2026-10-23) all failed. Nothing else references `TunlionSetup.exe`; release
users use the Tauri NSIS `-setup.exe`, `install.ps1`, or winget.

### Jobs not green recently and secrets

- `Test` at 627905f1: small known red only (`fleet_upgrade` journey).
- `desktop-release` publish job: never run; real tag release is untested. The
  dry-run build succeeded 2026-12-11.
- `windows-installer`: all runs failing, last 2026-10-23; stale, not in any
  release path.
- `macos-utun-helper` scheduled runs on main `83e01a0ad` failed Dec 19-20
  ([50665746483](https://github.com/Abdk4Moura/tunlion/actions/runs/50665746483):
  `FAIL: expose 8766` and macOS `Wait for the invitation`). The PR run at
  627905f1 was green (50531499087).
- `pkg-publish`: edge green; stable never run.
- Secrets present: `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`,
  `WINGET_TOKEN`, the six `PKG_*`/`R2_PKG_*`, `TUNLION_CI_AUTH_KEY`. Variables
  present include `TAURI_UPDATER_PUBKEY`, `PKG_BASE_URL`, `HEAVY_LINUX_RUNS_ON`.
  No required secret was found missing.

## 2. Desktop app (Tauri, `desktop/`)

At 627905f1 desktop-weight run 50531499609 is green on all jobs: `boundary`,
`update-windows`, and weight on Linux, Windows, and macOS arm64.
- It builds the bundled CLI from the same checkout and commit
  (`cargo build --release --locked -p tunlion --target ...`, workflow lines
  118-125; same in `desktop-release.yml` lines 118-125) and stages it as the
  sidecar.
- The installed app starts and spawns its daemon: `desktop/scripts/weight.py`
  runs `tunlion setup`, starts `tunlion-tray`, checks the app and daemon
  processes, and fails unless Quit stops the daemon it started. CI log shows
  installed/started states and `weight: within budget`. The Windows
  `update-windows` job installs NSIS `tunlion_0.1.0_x64-setup.exe`, starts the
  tray, runs `tunlion status --json`, updates to the signed 9.9.9 build with a
  throwaway key, and checks the app comes back. Attach to an existing daemon is
  implemented in `desktop/tray/src/app.rs` lines 227-349 (attached is left
  running on Quit); CI exercises spawn/quit and the attached menu label, not a
  live attach E2E.
- Weight budget passes: `desktop-weight` run 50531499609 all three platforms
  green; `weight.py` exits nonzero on any over-budget check. The budgets were
  raised to measured product growth on 2026-12-19 by commit 5c8af4c68 (from
  `bd3de8793`); Linux installed 57.9 MB, Windows 59.1 MB, macOS 42.2 MB. Trim
  remains post-launch.
- Signing state: macOS is ad-hoc signed (`signingIdentity: "-"`), not notarized;
  users must use System Settings > Privacy & Security > Open Anyway (Apple's
  current path; right-click > Open is the older path and unverified for newer
  macOS, per `desktop/SIGNING.md`). Windows ships unsigned; SmartScreen shows
  "More info > Run anyway". SignPath Foundation has not been applied for (needs
  a public `desktop-v*` release first; reputation risk). The free Microsoft
  Store route has no account/submission; an unsigned MSIX prototype is packed
  in `desktop-weight` but never installed or submitted. Tauri updater minisign
  keys are set and the Windows updater path is tested green.
- Open gaps/TODOs: `desktop/README.md` Known gaps lists macOS drop-on-icon and
  Finder service not built; "Extend 7 days"/"Let it end" only open the device
  screen; sent-request store missing; **Lost or stolen (freeze) and Remove
  hidden from the window** pending Touch ID #1037, marked a launch item;
  Make-a-code cancel leaves the server nameplate until timeout; Change groups
  and Fleet Manage/Review absent. `window.slint` has TODO(W6) for Settings
  lockdown/shell and TODO(#1037) hiding freeze/remove. Windows toasts have no
  buttons yet. None blocks install, first run, local shell, or file send, but
  the hidden freeze/remove is a documented launch item.

## 3. Android (`android/`)

Build/tests at 627905f1: `Android` run 50531499084 is green on every job,
including `build` (`:app:testDebugUnitTest :app:assembleDebug
:app:assembleDebugAndroidTest`), `Native Compose client acceptance`, `android
Core FFI acceptance`, and `android emulator acceptance`. Only a debug APK and
androidTest APK are produced; no signed release APK/AAB and no release tag job.

What a fresh phone can do at 627905f1:
- Set up a phrase-backed identity (`NativeTunlionCore.kt` prepareIdentity /
  confirmIdentity) and join with a desktop's pairing code (`joinCode` calls
  `CoreSession.redeemJoinCode`, lines 185-218; the CLI/emulator acceptance job
  exercises `tunlion setup`, `add`, `join`, send/receive on Android), or join by
  invitation file (preview then join, lines 222-269) or join key
  (`joinWithKey`, lines 333-351).
- Receive with a code and publish verified bytes to `Download/Tunlion`: driven
  end to end in CI by a real desktop sender (`NativeAdapterAcceptanceTest`,
  `native_app.sh`) and the core FFI smoke package. Send files by code or to a
  stored device. UI tests exercise join-field and invitation/key screens with a
  fake core; there is no real app-to-desktop pairing-code E2E test in CI.
- Show core device list and local policy actions (revoke, forget, cut off,
  restore), owner chip key enrolment/owner asks, and make codes for a person or
  unattended device via `makeJoinCode`. It does not make `tlk_` join keys
  (screen points at `tunlion join-key create`), has no terminal/shell client
  ("A terminal client is not connected in this build", `TunlionApp.kt:746`),
  and has no L3/VPNService path.

PR #1362 (one-interface 3c, head 01ba2f73a) is open and not in fresh-mesh. Its
branch adds `owner_join_begin/status/wait_owner_join/answer` and the "Yes, it's
mine" question for a device claiming to be one of yours, with an owner-signed
Enrol; without it the phone's "Add one of your devices" still calls the old
`makeJoinCode(OWN_DEVICE)` path (`NativeTunlionCore.kt:285-290`) and the invite
screen ignores `JoinedDevice.owner_proof`. It has no owner question/answer or
core-hosted owner-signed own-device enrolment. The PR cannot merge as-is:
`NativeTunlionCore.kt:315` computes expiry as
`System.currentTimeMillis() / 1000 + 600`, which `android_source_guard` refuses
(`currentTimeMillis` allowed only in Connect.kt, DevicePage.kt, AskMyPhone.kt,
Feedback.kt). Fix is to return the expiry from the core.

## 4. Install paths a first user would hit

- `scripts/install.sh` (served as `https://tunlion.autumated.com/install`):
  curl returns 200 and serves the current installer; it selects the highest
  stable `cli-v*` release (0.9.4 today), downloads the existing archive and
  `SHA256SUMS`, verifies sha256, installs `tunlion`, `tl`, `tunlion-touchid`
  and `tunlion-fido` when present. No broken artifact.
- `scripts/install.ps1` (`/install.ps1`): curl returns 200; points at existing
  `tunlion-x86_64-pc-windows-msvc.zip` + `SHA256SUMS` on the stable release.
  Winget points at the existing 0.9.4 manifest. No broken artifact.
- Website: the homepage HTML has no desktop or Android download links at all;
  only the browser app and GitHub links. The only download endpoints are
  `/install` and `/install.ps1`, both 200.
- `tunlion setup`: the 627905f1 release binary at `/usr/local/bin/tunlion`
  succeeds on a temp config with `setup --json --yes --posture files
  --primary-device` (exit 0, owner_device true, ok true). `tunlion add --help`
  and `tunlion join --help` expose the code paths, and the Gate Suite / gates
  at 627905f1 are green. No missing artifact.
- **Broken:** README's signed apt/rpm install instructions point at the stable
  repository. Command results: `apt/dists/edge/InRelease` 200 and
  `rpm/edge/repodata/repomd.xml` 200, but `apt/dists/stable/InRelease` 404 and
  `rpm/stable/repodata/repomd.xml` 404; `rpm/tunlion.repo` enables stable by
  default and comments edge out. The stable suite has never been published.
- Npm latest 0.9.4 / beta 0.9.5-beta.1; Homebrew in-repo formula and tap are
  0.9.4 and point at existing assets.

## 5. Blocker list

**Must-fix before launch**
- Publish and verify the stable apt/rpm suite (currently 404 at both README
  stable URLs; only edge exists), or retarget/remove the stable README commands
  before launch.
- Desktop has no published `desktop-v*` release and its `publish` job has never
  run; do the first real tag and verify release assets, checksums, AUR PKGBUILD
  and `latest.json` (and build macOS x64 at the launch sha).
- Android has no release signing config, release APK/AAB, or tag pipeline; add
  release signing and a tagged APK/AAB artifact plus a download link.
- If "Add one of your devices" on the phone is in launch scope: land #1362 with
  the expiry returned by the core (not `System.currentTimeMillis()/1000+600`),
  which fails `android_source_guard`; until then the phone has only the old
  own-device invitation path and no owner question/owner-signed Enrol.
- Per `desktop/README.md`, Lost or stolen (freeze) and Remove are marked a
  launch item and hidden pending Touch ID #1037; either land them or confirm CLI
  is the accepted first-release path.

**Fine to ship**
- CLI release pipeline and install paths: `setup`, `add`/`join` by code,
  `install.sh`, `install.ps1`, website `/install`/`/install.ps1`, npm, Homebrew,
  winget schema match, updater keys all present and previously green.
- Desktop 627905f1 CI: builds all 3 OSes with the same-commit sidecar, starts
  and stops its daemon, Windows update E2E green, weight budget green on all 3.
- macOS ad-hoc signed (Open Anyway documented) and Windows unsigned
  (SmartScreen More info > Run anyway) with no paid signing; free SignPath and
  Store routes are not applied for yet, as documented.
- Android builds, unit tests, core FFI and real-desktop receive/publish tests
  green at 627905f1; fresh phone pairing/join paths wired through the shared
  core (add one manual fresh-phone pairing smoke if desired).
- Known `fleet_upgrade` journey red in `Test` at 627905f1; no other 627905f1
  CI red.
- Website does not link desktop/Android downloads; no link points at a missing
  artifact once apt/rpm stable is resolved.

**Later**
- Delete or fix the dead `windows-installer.yml` Inno workflow (red since Oct,
  not tag wired, no references).
- Triage `macos-utun-helper` scheduled run failure on main (`FAIL: expose
  8766`); PR at 627905f1 green.
- Trim desktop weight budgets (repeatedly raised through 2026-12-19) and close
  Known gaps: macOS drop-on-icon/Finder, outgoing request store, Windows toast
  buttons, Change groups/Manage/Review, Settings lockdown TODO(W6).
