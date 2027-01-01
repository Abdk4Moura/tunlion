# tunlion: owner setup checklist

These are one-time steps only the repo owner can do. Nothing here is done by
CI or by an agent in the owner's name.

The checklist covers the desktop app (its updater key, first release and
signing) and the CLI package repositories (#853, `docs/operations/packaging-repos.md` on
`work/pkg-repos-cli`).

Before you start, replace `<domain>`, `<ACCOUNT_ID>`, `<ZONE_ID>` and
`<you@example.com>`. Use the bucket name `tunlion-pkg` everywhere.

## A. Desktop updater key (Tauri minisign, free)

The updater checks each update against this key. It is not an OS
code-signing certificate. A release build FAILS without both halves (the
private key and the public key), so the release workflow can never ship an
empty pubkey.

- [ ] **1. Generate the key** on your own machine, outside the repo. It
      asks for a password; keep the password too.

  ```sh
  npx --yes @tauri-apps/cli@2 signer generate -w ~/.tauri/tunlion-desktop.key
  ```

- [ ] **2. Set the private half as repo secrets.** These are the only copies
      CI ever sees.

  ```sh
  gh secret set TAURI_SIGNING_PRIVATE_KEY -R Abdk4Moura/tunlion < ~/.tauri/tunlion-desktop.key
  gh secret set TAURI_SIGNING_PRIVATE_KEY_PASSWORD -R Abdk4Moura/tunlion   # prompts; paste the password
  ```

- [ ] **2b. Prove the guard before the first real tag.** Do this after #857
      is on main (workflow_dispatch only sees workflows on the default
      branch), with the private key set and the public key NOT yet set (no
      `TAURI_UPDATER_PUBKEY` variable, nothing committed). Run a dry run,
      which builds nothing and publishes nothing:

  ```sh
  gh variable delete TAURI_UPDATER_PUBKEY -R Abdk4Moura/tunlion 2>/dev/null || true
  gh workflow run desktop-release.yml -R Abdk4Moura/tunlion --ref main -f dry_run=true
  gh run list -R Abdk4Moura/tunlion -w desktop-release -L 1
  ```

  It **MUST fail** in `preflight` with "The updater public key is empty". If
  it passes, stop: the release could ship an updater that verifies nothing.

  Failing dry run: ______________________ (record the run link here)

- [ ] **3. Publish the public half.** It is not a secret. Either set it as a
      repo variable (desktop-release.yml reads it):

  ```sh
  gh variable set TAURI_UPDATER_PUBKEY -R Abdk4Moura/tunlion < ~/.tauri/tunlion-desktop.key.pub
  ```

  or commit it as `plugins.updater.pubkey` in
  `desktop/src-tauri/tauri.conf.json`.

  Then repeat the dry run. This time `preflight` passes and the four builds
  run; `publish` is skipped:

  ```sh
  gh workflow run desktop-release.yml -R Abdk4Moura/tunlion --ref main -f dry_run=true
  ```

  Passing dry run: ______________________ (record the run link here)

- [ ] **4. Back up the private key and its password offline.** If they are
      lost, installed apps cannot verify any later update, and every user
      has to reinstall by hand.

## B. First desktop release

Build provenance (nothing to set up, just to know):
- The release builds use one pinned Tauri CLI version.
- The bundler's build tools (Linux AppImage tools, Windows NSIS) are
  sha256-pinned and cached (SIGNING.md, "Build provenance"). macOS needs
  none. Every build logs "downloads during the build: 0" and fails on any
  other count, so a release never fetches an unpinned binary.
- If a desktop build fails with "does not match its pinned sha256", an
  upstream file changed. Check it before updating a pin; never update a pin
  without checking.


```sh
# desktop/Cargo.toml [workspace.package] version = "0.1.0"
git tag desktop-v0.1.0 && git push origin desktop-v0.1.0
```

- desktop-release.yml builds Linux, Windows, macOS arm64 and macOS x64.
- It uploads the release with checksums and a generated AUR PKGBUILD.
- It writes `latest.json` to the fixed `desktop-updater` release, creating
  that release the first time.
- `cli-v*` workflows do not fire.

## C. CLI package repositories (#853)

### 1. Signing key (RSA, because older rpm cannot verify EdDSA)

- [ ] On a trusted machine:

  ```sh
  export GNUPGHOME="$(mktemp -d)"            # a clean keyring just for this key
  gpg --quick-gen-key "Tunlion Packages <you@example.com>" rsa4096 sign 5y   # choose the uid email
  FPR="$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr:/ { print $10; exit }')"
  echo "$FPR"                                 # record the fingerprint
  gpg --armor --export-secret-keys "$FPR" > tunlion-pkg-private.asc
  gpg --armor --export "$FPR" > tunlion-archive-key.asc
  ```

  The passphrase you choose becomes `PKG_GPG_PASSPHRASE`. Keep an offline
  backup of `tunlion-pkg-private.asc` and of `$GNUPGHOME`.

### 2. R2 bucket

- [ ] Create the bucket (run `npx wrangler login` first):

  ```sh
  npx wrangler r2 bucket create tunlion-pkg
  ```

### 3. API token scoped to that bucket

- [ ] In the dashboard: R2 object storage > Manage API tokens > Create API
      token, with:
      - Permissions: **Object Read & Write**;
      - Specify bucket(s): Apply to specific buckets only > `tunlion-pkg`;
      - a TTL of your choice.
- [ ] Copy the Access Key ID, the Secret Access Key and the S3 endpoint,
      `https://<ACCOUNT_ID>.r2.cloudflarestorage.com` (with no bucket name on
      the end).

An object-level token cannot change lock rules, so a leaked publish token
cannot lift the lock.

### 4. Bucket lock: 90 days on the package prefixes only

- [ ] Add exactly these three rules:

  ```sh
  npx wrangler r2 bucket lock add tunlion-pkg apt-pool apt/pool/ --retention-days 90
  npx wrangler r2 bucket lock add tunlion-pkg rpm-stable-packages rpm/stable/Packages/ --retention-days 90
  npx wrangler r2 bucket lock add tunlion-pkg rpm-edge-packages rpm/edge/Packages/ --retention-days 90
  npx wrangler r2 bucket lock list tunlion-pkg
  ```

**Never add a rule without a prefix.** It would lock the metadata too, and
publishing must be able to rewrite `InRelease` and `repodata/`.

### 5. Public custom domain

- [ ] Add the domain:

  ```sh
  npx wrangler r2 bucket domain add tunlion-pkg --domain pkg.<domain> --zone-id <ZONE_ID>
  ```

Do not use the `r2.dev` URL.

### 6. GitHub secrets (six) and the optional base URL

- [ ] Set them:

  ```sh
  gh secret set PKG_GPG_PRIVATE_KEY -R Abdk4Moura/tunlion < tunlion-pkg-private.asc
  gh secret set PKG_GPG_PASSPHRASE -R Abdk4Moura/tunlion            # prompts; paste the passphrase
  gh secret set R2_PKG_ACCESS_KEY_ID -R Abdk4Moura/tunlion          # prompts
  gh secret set R2_PKG_SECRET_ACCESS_KEY -R Abdk4Moura/tunlion      # prompts
  gh secret set R2_PKG_ENDPOINT -R Abdk4Moura/tunlion --body "https://<ACCOUNT_ID>.r2.cloudflarestorage.com"
  gh secret set R2_PKG_BUCKET -R Abdk4Moura/tunlion --body "tunlion-pkg"
  gh variable set PKG_BASE_URL -R Abdk4Moura/tunlion --body "https://pkg.<domain>"   # optional: also writes rpm/tunlion.repo
  shred -u tunlion-pkg-private.asc
  ```

### 7. Commit the public key

- [ ] Open a PR with the key:

  ```sh
  cp tunlion-archive-key.asc packaging/repo/tunlion-archive-key.asc
  git checkout -b pkg-key && git add packaging/repo/tunlion-archive-key.asc
  git commit -m "Add the apt/rpm repository signing key ($FPR)"
  gh pr create --fill
  ```

- [ ] After it merges, put the fingerprint and `pkg.<domain>` in the README
      install section.

### 8. First publish

- [ ] Publish stable:

  ```sh
  gh workflow run pkg-publish.yml -R Abdk4Moura/tunlion -f suite=stable -f source=cli-v0.9.4
  ```

- [ ] Publish edge from the latest successful edge run:

  ```sh
  gh run list -R Abdk4Moura/tunlion -w publish-edge -s success -L 1 --json databaseId --jq '.[0].databaseId'
  gh workflow run pkg-publish.yml -R Abdk4Moura/tunlion -f suite=edge -f source=<that run id>
  ```

### 9. Verify the lock

- [ ] Deleting a package with the publish credentials must fail with **HTTP
      409** `ObjectLockedByBucketPolicy`:

  ```sh
  AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_DEFAULT_REGION=auto \
    aws --endpoint-url "https://<ACCOUNT_ID>.r2.cloudflarestorage.com" s3api delete-object \
    --bucket tunlion-pkg --key "$(aws --endpoint-url https://<ACCOUNT_ID>.r2.cloudflarestorage.com \
    s3api list-objects-v2 --bucket tunlion-pkg --prefix apt/pool/ --query 'Contents[0].Key' --output text)"
  ```

### 10. Desktop packages in the same repositories

- [ ] Add `tunlion-desktop` to the publisher next to `tunlion`. The two
      already declare their relationship, checked with `dpkg-deb -f` and
      `rpm -qp`:

| | deb | rpm |
|---|---|---|
| Package | `tunlion-desktop` | `tunlion-desktop` |
| Provides | `tunlion-cli` | `tunlion-cli` |
| Conflicts | `tunlion` | `tunlion` |
| Replaces | `tunlion` | (none) |

## D. AUR (Linux tier 2)

- [ ] AUR account: ______________________
- [ ] SSH key added to that account: ______________________
- [ ] Register `tunlion-desktop-bin`. Each desktop release ships a generated
      `PKGBUILD`. Push it to the AUR repository together with a `.SRCINFO`:

  ```sh
  makepkg --printsrcinfo > .SRCINFO
  ```

## E. Windows signing (free routes, see SIGNING.md)

- [ ] SignPath Foundation: apply at https://signpath.org/apply once the first
      desktop release is public. Before applying, add:
      - the "Code signing policy" section;
      - MFA for everyone with commit access;
      - an approver for signing requests.
- [ ] Microsoft Store: open the free individual account at
      https://storedeveloper.microsoft.com (ID and selfie check). Submit only
      if the MSIX route works out. Never submit from CI.
