# Signing tunlion-desktop

Nothing is signed yet. This file lists the free routes and what each one
requires. It uses only vendor pages, read on 2026-11-29. No paid option is
planned.

## macOS: unsigned, ad-hoc signed

We have no Apple Developer ID, so the app is not notarized.

- Build with `"signingIdentity": "-"` (ad-hoc). On Apple Silicon, any app
  downloaded from the internet must carry at least an ad-hoc signature, or it
  is reported as broken. Source: https://v2.tauri.app/distribute/sign/macos/
- An ad-hoc signature does not get past Gatekeeper. The user has to allow the
  app once:
  1. Open tunlion. macOS refuses to run it.
  2. Go to System Settings > Privacy & Security, scroll down and click
     **Open Anyway**.
  3. Confirm with **Open**. From then on it opens normally.

  Source: https://support.apple.com/en-us/102445
- Older macOS versions also accepted right-click > Open on the app in Finder.
  Apple's current page documents only Open Anyway, so the release notes should
  give Open Anyway as the main path and right-click > Open as the older one.
  Apple's own pages do not say that macOS 15 removed the right-click path, so
  we have not verified that.
- A free Apple account cannot notarize. Notarization needs the paid program.

## Windows route 1: SignPath Foundation (free for OSS)

Terms: https://signpath.org/terms. Apply at https://signpath.org/apply.

- **What you get:** a certificate issued to *SignPath Foundation*, which then
  appears as the publisher. The key stays on SignPath's HSM. It is free for OSS.
- **Conditions, and where tunlion stands:**

  | Condition | tunlion |
  |---|---|
  | OSI license, with no commercial dual licensing | MIT: ok |
  | No proprietary components (GPLv3 "System Libraries" are allowed) | Check: Tauri bundles Microsoft's WebView2 bootstrapper by default |
  | Actively maintained | ok |
  | Already released in the form to be signed | Needs a public `desktop-v*` release first |
  | Built from source in a verifiable way, with origin verification per release | GitHub Actions: ok |
  | Every signing request is approved by hand | Add the approver step to desktop-release.yml |
  | MFA for everyone on the team, on SignPath and on GitHub | Set up |
  | "A certain verifiable reputation" for executables | **Main risk.** The repo has 1 star, and SignPath decides at its discretion with no appeal |
  | Product name and version set on every signed binary | Tauri sets both |

- **Obligations:**
  - A "Code signing policy" section on the home page and the release page,
    containing "Free code signing provided by SignPath.io, certificate by
    SignPath Foundation".
  - The team roles (authors, reviewers, approvers) and who holds each one.
  - A privacy statement.
  - Help with any complaint investigation.
  - The terms are silent on whether one maintainer may hold all three roles.
- **Turnaround:** not stated anywhere.
- **SmartScreen:** no certificate type (OV or EV) skips SmartScreen any more.
  A new signature still builds reputation over time.
  Source: https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/distribution-feature-status

## Windows route 2: Microsoft Store, free individual account

Source: https://learn.microsoft.com/en-us/windows/apps/publish/partner-center/open-a-developer-account

- **Registration:** free through the new onboarding flow, which starts at
  https://storedeveloper.microsoft.com. Other entry points show the old flow,
  which charges a fee.
- **Identity check:** a government ID and a selfie, taken on a phone, plus a
  personal Microsoft account.
- **Account type:** an Individual account is for distribution "not in relation
  to their business, trade, or profession". It cannot be converted to a Company
  account later.
- **Who signs:** the Store re-signs **MSIX** packages with a Microsoft
  certificate, so we need no certificate. It does **not** re-sign MSI or EXE
  installers; those must already be Authenticode-signed when submitted.
  Source: https://learn.microsoft.com/en-us/windows/apps/publish/get-started
- **Sideloading:** the Store signature covers only the copy the Store delivers.
  A sideloaded MSIX or a direct download still needs our own signature.
- **Catch for Tauri:** Tauri builds only MSI (WiX) and NSIS EXE, not MSIX
  (https://v2.tauri.app/distribute/microsoft-store/). So the free Store route
  needs one of two things:
  - an MSIX packaged separately from Tauri's output, or
  - submitting Tauri's MSI/EXE, which then needs route 1's signature.
- **MSIX prototype (in this repo):**
  - `packaging/msix/build-msix.ps1` packs the built app into an **unsigned**
    MSIX with the Windows SDK's `makeappx`, using
    `packaging/msix/AppxManifest.xml.in`. desktop-weight.yml runs it on the
    Windows runner and uploads `tunlion-unsigned.msix` as an artifact. That
    proves the layout packs. It has not been installed or submitted.
  - The manifest is a full-trust desktop app (`runFullTrust`) with:
    - a `StartupTask` for the tray, because an MSIX cannot use the Run key;
    - an `appExecutionAlias` for the bundled `tunlion.exe`, which is the MSIX
      form of "Add tunlion to the command line".
  - `Identity` and `Publisher` are placeholders until the owner reserves the
    app name in Partner Center.
  - Still open for the MSIX route:
    - The Tauri updater must be off in the Store build, because the Store
      updates the app itself.
    - The "Send with tunlion" right-click entry needs a
      `desktop4:FileExplorerContextMenus` extension instead of the
      installer's registry key.
    - The daemon's L3 TUN device and its writes outside the package need
      testing under MSIX's file and registry virtualization.
- **Rules for an MSI/EXE submission:**
  - The installer is offline (`webviewInstallMode: offlineInstaller`).
  - It installs silently (NSIS `/S`).
  - The file behind the submitted URL never changes.
  - The publisher name differs from the product name.
  - Certification takes up to 3 business days.

## Updater signatures (Tauri minisign, free)

The updater signs the app and its bundled `tunlion` together. This is a
separate key from any OS code-signing certificate.

- **Generate the key once, off the repo:**
  `npx @tauri-apps/cli signer generate -w <path outside the repo>`.
- **Store the private key in two repo secrets:** the key in
  `TAURI_SIGNING_PRIVATE_KEY`, and its password in
  `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`. desktop-release.yml reads both. The key
  is never committed and never written into `desktop/`.
- **Commit only the public key,** in `tauri.conf.json` under
  `plugins.updater.pubkey`.
- **Manifest URL:** this repo's GitHub "latest" release is a `cli-v*` release,
  so `releases/latest/download/latest.json` would point at the CLI. Instead,
  the manifest lives on one fixed release, `desktop-updater`, which
  desktop-release.yml updates after each `desktop-v*` release:
  `https://github.com/Abdk4Moura/tunlion/releases/download/desktop-updater/latest.json`.
  There is one channel.
- **If the private key is lost,** installed apps cannot verify any further
  update. Keep an offline backup of the key and its password.

## Build provenance: no unpinned downloads

A release is only as trustworthy as the tools that built it. The Tauri
bundler downloads helper binaries at build time:
- **Linux:** the AppImage runtime (AppRun), linuxdeploy, the linuxdeploy
  AppImage plugin, and a GStreamer "asset" plugin. The bundler puts the
  GStreamer plugin into the .deb and .rpm as well, whether or not the app
  plays media. `bundleMediaFramework` is false here, which keeps it out of
  the AppImage only. One more fetch happens out of the bundler's sight:
  the appimagetool inside the AppImage plugin downloads the AppImage type2
  runtime from upstream's moving "continuous" release on every build. It is
  pinned to the tagged release 20251108 and handed over with
  `LDAI_RUNTIME_FILE` (set by `scripts/tauri-build.sh`).
- **Windows:** the NSIS toolchain (nsis-3.13.zip) and the nsis_tauri_utils
  0.6.1 plugin. The bundles are NSIS only, so WiX is never fetched, and
  WebView2 is fetched by the installer at install time
  (`downloadBootstrapper`), not by the build.
- **macOS:** nothing. The .app is assembled locally and the .dmg script is
  compiled into the bundler.

How each is pinned:
- **The Tauri CLI is pinned to one exact version** (`TAURI_CLI_VERSION` in
  desktop-weight.yml and desktop-release.yml). The bundler inside it fixes
  the tools' URLs and checks some of their hashes, so a floating CLI would
  float them all.
- **Every tool is pinned by sha256** in `scripts/build-tools.sha256`, per
  OS. `scripts/build-tools.sh` places verified copies in the bundler's tools
  cache before the build, so the bundler finds them and downloads nothing.
  A download that does not match its pin is retried three times, then
  fails the build. The one tool that upstream ships only as a moving
  "continuous" release, the linuxdeploy AppImage plugin, is taken from a
  tagged release instead.
- **The Windows pins agree with the bundler's own.** The bundler checks
  nsis-3.13.zip by sha1 and the plugin zip by sha256; both pinned files
  match those, and the unpacked trees pass the bundler's cache checks
  (NSIS.exe's sha1, the plugin DLLs' sha256), so it uses them as they are.
  The zips are unpacked afresh from the verified files on every build.
- **Every build proves it.** `scripts/tauri-build.sh` wraps each
  `tauri build` in desktop-weight.yml and desktop-release.yml, logs
  "downloads during the build: N" on every OS, and fails the job if N is
  not 0. A missing or stale pin cannot pass silently. It counts the
  bundler's fetches and appimagetool's. The Linux builds pass `--verbose`
  because the Tauri CLI otherwise hides linuxdeploy's output, which holds
  appimagetool's lines and the real cause when "failed to run linuxdeploy"
  is all the CLI reports.
- **The tools cache** (`~/.cache/tauri`, and `%LOCALAPPDATA%\tauri` on
  Windows) is kept with actions/cache. The key is the CLI version plus the
  pins file's hash, so a changed pin never reuses an old cache.
- **Why:** a desktop-weight run (#862, run 46556614336) once failed with
  "failed to download libgsttauriasset-x86_64.so: hash mismatch". The same
  file, downloaded again, matches the bundler's pin
  (7e94585b...cdb0d2f8), so it was a bad download. With the pinned cache
  the build no longer depends on that download working. A Windows run
  (#868, job 142472138241) failed the same way on nsis_tauri_utils v0.6.1;
  one fetch of that URL served an HTML error page from the CDN instead of
  the zip.
- **Bumping the Tauri CLI:** check the paths and hashes in
  `build-tools.sha256` against the new bundler's
  `linux/appimage/linuxdeploy.rs`, `linux/gst_plugin.rs` and
  `windows/nsis/mod.rs` first. If you miss one, the download check fails
  the first build and names the URL.


1. Ship the first `desktop-v*` release unsigned on Windows, and document the
   SmartScreen "More info > Run anyway" step. Ship macOS ad-hoc signed.
2. Apply to SignPath once that release exists. Add the code signing policy
   section and the approver step first.
3. In parallel, take the MSIX prototype to a real Store submission (an owner
   step). That route works even if SignPath declines.

## Status (2026-11-29)

| Route | Status |
|---|---|
| macOS ad-hoc | Configured (`signingIdentity: "-"`); Open Anyway documented |
| Windows unsigned | First release ships unsigned |
| SignPath Foundation | Not applied. Waiting on a public `desktop-v*` release; reputation is the risk |
| Microsoft Store MSIX | An unsigned MSIX prototype is packed in CI. No account and no submission. Nothing is ever submitted in the owner's name |
