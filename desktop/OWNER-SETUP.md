# tunlion desktop: owner setup

These are one-time steps that only the repo owner can do. Nothing here is
done by CI or by an agent on the owner's behalf.

## 1. Updater signing key (Tauri minisign, free)

The updater checks each update against this key. It is not an OS
code-signing certificate.

1. **Generate the key** on your own machine, outside the repo. It asks for a
   password; keep the password too.

   ```sh
   npx --yes @tauri-apps/cli@2 signer generate -w ~/.tauri/tunlion-desktop.key
   ```

2. **Store the private key and its password as repo secrets.** They are the
   only copies CI ever sees.

   ```sh
   gh secret set TAURI_SIGNING_PRIVATE_KEY -R Abdk4Moura/tunlion < ~/.tauri/tunlion-desktop.key
   gh secret set TAURI_SIGNING_PRIVATE_KEY_PASSWORD -R Abdk4Moura/tunlion   # paste the password
   ```

3. **Publish the public key.** It is not a secret. Either:
   - commit it as `plugins.updater.pubkey` in `desktop/src-tauri/tauri.conf.json`, or
   - set it as a repo variable, which desktop-release.yml passes in:

   ```sh
   gh variable set TAURI_UPDATER_PUBKEY -R Abdk4Moura/tunlion < ~/.tauri/tunlion-desktop.key.pub
   ```

4. **Back up the private key and password offline.** If they are lost,
   installed apps cannot verify any later update, and every user has to
   reinstall by hand.

## 2. First release

```sh
# desktop/Cargo.toml [workspace.package] version = "0.1.0"
git tag desktop-v0.1.0 && git push origin desktop-v0.1.0
```

- `desktop-release.yml` builds Linux, Windows, macOS arm64 and macOS x64,
  uploads the release, and writes `latest.json` to the fixed `desktop-updater`
  release. It creates that release the first time.
- `cli-v*` workflows do not fire.

## 3. Windows signing (free routes, see SIGNING.md)

- [ ] SignPath Foundation: apply at https://signpath.org/apply once the first
      release is public. Before applying, add these:
      - the "Code signing policy" section to the README;
      - MFA for everyone with commit access;
      - an approver for signing requests.
- [ ] Microsoft Store: open the free individual account at
      https://storedeveloper.microsoft.com (ID and selfie check). Submit only
      if the MSIX route works out (SIGNING.md). Never submit from CI.

## 4. Package repositories (provided by #853)

<!-- #853 (work/pkg-repos-cli) owns these steps. Fill them in from
     docs/packaging-repos.md when it lands. -->

- [ ] Package-repo GPG key: ______________________ (#853)
- [ ] R2 bucket and credentials for the apt and rpm repositories: ______________________ (#853)
- [ ] Add `tunlion-desktop` to the repo publisher next to `tunlion`. The two
      already declare the relationship: desktop Provides `tunlion-cli` and
      Conflicts with/Replaces `tunlion`.

## 5. AUR (tier 2)

- [ ] Create the AUR account and add its SSH key.
- [ ] Register `tunlion-desktop-bin`. Each release ships a generated
      `PKGBUILD`; push it to the AUR repo with a `.SRCINFO`
      (`makepkg --printsrcinfo > .SRCINFO`). ______________________
