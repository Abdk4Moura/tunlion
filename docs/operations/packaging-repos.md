# apt and rpm repositories for the tunlion CLI

Signed apt and rpm repositories for the `tunlion` CLI, hosted on Cloudflare R2.
Everything is in the repo and tested in CI (`pkg-repos` workflow). Publishing
stays off until the owner does the one-time setup below. Until then every
publish run ends green with a notice saying it is not enabled.

- [How it works](#how-it-works)
- [Owner setup](#owner-setup) (one time, copy-paste)
- [Package relationships](#package-relationships) (the rule for a future `tunlion-desktop`)
- [Operating it](#operating-it): pruning, verification, re-publishing
- [R2 facts this design relies on](#r2-facts-this-design-relies-on), with sources
- [Future upgrade: a nightly offline mirror](#future-upgrade-a-nightly-offline-mirror)

User-facing install commands are in the README's Install section.

## How it works

| Suite | Fed by | Package version |
|---|---|---|
| `stable` | every `cli-vX.Y.Z` release (`cli-release.yml`), from the release's own `tunlion-x86_64-unknown-linux-musl.tar.gz` (checksum and provenance attestation verified) | `X.Y.Z` |
| `edge` | every main build (`publish-edge.yml`), from its `tunlion-edge` artifact | `X.Y.Z+edge.<commit time UTC>.g<sha7>` |

Prerelease tags (`cli-v1.2.3-beta.1`) are not published to `stable`.

`pkg-publish.yml` runs after either workflow succeeds (`workflow_run`). It
builds a `.deb` and an `.rpm` from the existing static binary with
[nfpm](https://nfpm.goreleaser.com) (`packaging/linux/nfpm.yaml`, one config
for both formats). It compiles nothing. The only Linux binary the release
matrix produces is x86_64 musl, so only `amd64` packages are published. The
scripts already accept `arm64` for when an aarch64 musl target is added.

Each package installs:

| Path | |
|---|---|
| `/usr/bin/tunlion` | the static binary |
| `/usr/share/tunlion/install.json` | install receipt, `{"source":"apt"\|"rpm","channel":"stable"\|"edge","pkg":"tunlion"}` |
| `/usr/share/man/man1/tunlion.1.gz` | from `tunlion man` |
| bash, zsh and fish completions | from `tunlion completions` |

The packages do not install `tl`. A system path cannot do the "only if the
name is free" check that install.sh and install.ps1 do, and dpkg or rpm would
refuse to install over another package's `/usr/bin/tl`.

### The install receipt and `tunlion update`

`tunlion update` used to classify the binary by its path alone, so a
package-owned `/usr/bin/tunlion` looked self-installed and `update` would
have overwritten a file dpkg or rpm owns. Now it decides first, in this order
(`cli/src/platform/install_source.rs`):

1. a receipt relative to the canonical executable (`<dir>/install.json`, then
   `<dir>/../share/tunlion/install.json`);
2. a receipt in the per-user data dir, only if its `bin` field names this
   executable;
3. package ownership: `dpkg-query -S`, `rpm -qf`, `pacman -Qo`, each only if
   installed and each with a 3 s timeout;
4. the old path patterns (Homebrew, WinGet, Scoop, `~/.cargo/bin`);
5. otherwise self-installed.

| Source | `tunlion update` |
|---|---|
| apt, rpm, aur, brew, winget, scoop, cargo | never writes the file; prints the command (`sudo apt update && sudo apt install --only-upgrade tunlion`, `sudo dnf upgrade tunlion`, `yay -S tunlion-bin`, ...) and exits 0 |
| desktop | says the desktop app updates it |
| install-sh, self-installed | self-updates in place, as before |

`update --check` shows the source and channel, and so does `tunlion --json
update --check`. An edge receipt is never offered a stable release. `--beta`
on a package install explains how to switch the repository suite and
changes nothing. install.sh writes
`~/.local/share/tunlion/install.json` (with `bin`) and install.ps1 writes
`install.json` beside `tunlion.exe`, both with `"source":"install-sh"`. The
AUR PKGBUILD should ship `/usr/share/tunlion/install.json` with
`"source":"aur"`.

After a package upgrade, a running daemon is still the old binary. The
package script only prints how to restart it: `systemctl --user restart
tunlion`, `sudo systemctl restart tunlion` or `tunlion down --yes && tunlion
up --detach`. From the new binary, `tunlion restart --yes` does the same in
one step (the service manager for an installed service, or down then
`up --detach` with the daemon's flags). The package script never restarts or
starts anything. A user unit lives on that user's session bus, which a root
package script cannot reach safely.

### Bucket layout

```
apt/pool/<suite>/t/tunlion/tunlion_<ver>-1_<arch>.deb    package files   (locked, add-only)
apt/dists/<suite>/InRelease, Release, Release.gpg         metadata        (rewritable)
apt/dists/<suite>/main/binary-<arch>/Packages, .gz        metadata        (rewritable)
rpm/<suite>/Packages/tunlion-<ver>-1.<arch>.rpm          package files   (locked, add-only)
rpm/<suite>/repodata/*  (repomd.xml, repomd.xml.asc, ...) metadata        (rewritable)
rpm/tunlion.repo                                          metadata        (rewritable)
```

File names spell a `+` in the version as `.`, because some S3-style stores
read `+` in a URL path as a space. The version inside the package keeps its
`+`.

### The add-only rule

Every write goes through `packaging/repo/r2guard.py`:

- A package path that already exists is never written again. If it was
  uploaded from the same binary (the `x-amz-meta-tunlion-src` digest
  matches), a re-run skips it. Otherwise the publish fails before uploading
  anything. New package objects are written with `If-None-Match: *`, so a
  concurrent writer cannot overwrite one either. A bad package is superseded
  by a new version, never replaced.
- Metadata may be rewritten, and only the exact shapes above count as
  metadata.
- Nothing is ever deleted. The publish path has no delete call, and CI greps
  for one.
- The R2 bucket lock (90 days on the three package prefixes) enforces the
  same rule server side, whatever the client does.

Metadata is regenerated from the pool on every publish (`build-metadata.sh`:
`apt-ftparchive` for apt, `createrepo_c` for rpm), so the pool is the only
source of truth. This uses apt-ftparchive rather than aptly or reprepro
because those keep their own database, which would have to be stored in the
bucket and kept in step with the pool. Regenerating from the pool is
stateless and gives byte-identical apt indexes for the same pool, and that is
what the verification job diffs. Every version stays installable (`apt
install tunlion=0.9.4-1`, `dnf install tunlion-0.9.4`).

Signing: `InRelease` and `Release.gpg` for apt, each `.rpm` (`rpmsign`), and
`repomd.xml.asc` for rpm. Clients verify all of them: apt via `Signed-By:`,
dnf via `gpgcheck=1` and `repo_gpgcheck=1`. The .repo file sets
`metadata_expire=1h`, so `dnf upgrade` sees a new release within an hour
instead of dnf's 48-hour default; `dnf upgrade --refresh` sees it at once.

## Owner setup

Do these once, in order. Replace `<domain>`, `<ACCOUNT_ID>` and `<ZONE_ID>`.
The bucket name `tunlion-pkg` is a suggestion; use it consistently.

### 1. Signing key

On a trusted machine:

```sh
export GNUPGHOME="$(mktemp -d)"            # a clean keyring just for this key
gpg --quick-gen-key "Tunlion Packages <packages@tunlion.autumated.com>" rsa4096 sign 5y
FPR="$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr:/ { print $10; exit }')"
echo "$FPR"                                 # record the fingerprint
gpg --armor --export-secret-keys "$FPR" > tunlion-pkg-private.asc
gpg --armor --export "$FPR" > tunlion-archive-key.asc
```

`--quick-gen-key` asks for a passphrase. Use a strong one; it becomes
`PKG_GPG_PASSPHRASE`. RSA is used rather than the ed25519 default because
older rpm versions cannot verify EdDSA signatures. Keep an offline backup of
`tunlion-pkg-private.asc` and of `$GNUPGHOME`.

### 2. R2 bucket

With wrangler (`npx wrangler login` first):

```sh
npx wrangler r2 bucket create tunlion-pkg
```

Or in the dashboard: **R2 object storage** > **Create bucket** > name
`tunlion-pkg` > **Create bucket**.

### 3. API token scoped to that bucket

Dashboard: **R2 object storage** > **Manage API tokens** > **Create API token**:

- **Permissions**: Object Read & Write
- **Specify bucket(s)**: Apply to specific buckets only > `tunlion-pkg`
- **TTL**: your choice (a rotation reminder is wise)

Create it and copy the **Access Key ID**, the **Secret Access Key** and the
**S3 endpoint**, `https://<ACCOUNT_ID>.r2.cloudflarestorage.com`. Use the
account endpoint, without the bucket name on the end. The secret is shown
once.

An Object Read & Write token cannot change the bucket's lock rules: per
Cloudflare's docs, object-level tokens only work with the S3 API, not the
REST API that manages bucket configuration. So a leaked publish token cannot
lift the lock.

### 4. Bucket lock: 90 days on the package prefixes only

```sh
npx wrangler r2 bucket lock add tunlion-pkg apt-pool apt/pool/ --retention-days 90
npx wrangler r2 bucket lock add tunlion-pkg rpm-stable-packages rpm/stable/Packages/ --retention-days 90
npx wrangler r2 bucket lock add tunlion-pkg rpm-edge-packages rpm/edge/Packages/ --retention-days 90
npx wrangler r2 bucket lock list tunlion-pkg
```

Or in the dashboard: bucket > **Settings** > **Bucket lock rules** > **Add
rule**. Add three rules, each with a name, the prefix and a 90-day
retention, then **Save changes**.

Do not add a rule without a prefix. It would lock the metadata too, and the
publish job must be able to rewrite `InRelease` and `repodata/`.

### 5. Public custom domain

```sh
npx wrangler r2 bucket domain add tunlion-pkg --domain pkg.<domain> --zone-id <ZONE_ID>
```

Or in the dashboard: bucket > **Settings** > **Custom Domains** > **Add**,
enter `pkg.<domain>`. The zone must be on the same Cloudflare account. Do
not use the `r2.dev` URL; it is rate-limited and not meant for production.
Package objects carry `Cache-Control: public, max-age=31536000, immutable`
and metadata objects `max-age=60`.

### 6. GitHub secrets and the base URL variable

From a checkout of the repo:

```sh
gh secret set PKG_GPG_PRIVATE_KEY -R Abdk4Moura/tunlion < tunlion-pkg-private.asc
gh secret set PKG_GPG_PASSPHRASE -R Abdk4Moura/tunlion            # prompts; paste the passphrase
gh secret set R2_PKG_ACCESS_KEY_ID -R Abdk4Moura/tunlion          # prompts
gh secret set R2_PKG_SECRET_ACCESS_KEY -R Abdk4Moura/tunlion      # prompts
gh secret set R2_PKG_ENDPOINT -R Abdk4Moura/tunlion --body "https://<ACCOUNT_ID>.r2.cloudflarestorage.com"
gh secret set R2_PKG_BUCKET -R Abdk4Moura/tunlion --body "tunlion-pkg"
gh variable set PKG_BASE_URL -R Abdk4Moura/tunlion --body "https://pkg.<domain>"
shred -u tunlion-pkg-private.asc
```

`PKG_BASE_URL` is optional. When it is set, the publish also writes
`rpm/tunlion.repo`.

### 7. Publish the public key in the repo

```sh
cp tunlion-archive-key.asc packaging/repo/tunlion-archive-key.asc
git checkout -b pkg-key && git add packaging/repo/tunlion-archive-key.asc
git commit -m "Add the apt/rpm repository signing key ($FPR)"
gh pr create --fill
```

Users download the key from GitHub, not from the bucket, so the key and the
packages come from two places. Once it is merged, the publish and verify jobs
check every signature against this committed key. Put the fingerprint in the
README install section next to the commands. Then replace `pkg.<domain>` in
the README install block and remove the "available once the owner enables
publishing" note.

### 8. First publish

```sh
gh workflow run pkg-publish.yml -R Abdk4Moura/tunlion -f suite=stable -f source=cli-v0.9.4
gh run list -R Abdk4Moura/tunlion -w publish-edge -s success -L 1 --json databaseId --jq '.[0].databaseId'
gh workflow run pkg-publish.yml -R Abdk4Moura/tunlion -f suite=edge -f source=<that run id>
```

After that, every release and every main build publishes on its own.

### 9. Check the lock works

Once something is published, try to delete a package with the publish
credentials. It must fail with HTTP 409 `ObjectLockedByBucketPolicy`:

```sh
AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_DEFAULT_REGION=auto \
  aws --endpoint-url "https://<ACCOUNT_ID>.r2.cloudflarestorage.com" s3api delete-object \
  --bucket tunlion-pkg --key "$(aws --endpoint-url https://<ACCOUNT_ID>.r2.cloudflarestorage.com \
  s3api list-objects-v2 --bucket tunlion-pkg --prefix apt/pool/ --query 'Contents[0].Key' --output text)"
```

## Package relationships

The rule, so a future `tunlion-desktop` can bundle the CLI without breaking
anything:

- `tunlion` (this package) owns `/usr/bin/tunlion` and
  `/usr/share/tunlion/install.json`. It declares `Provides: tunlion-cli` and
  no conflicts.
- Anything that needs the CLI depends on `tunlion-cli`, never on `tunlion`.
- `tunlion-desktop`, if it ships its own `/usr/bin/tunlion`, declares:
  - deb: `Provides: tunlion-cli`, `Conflicts: tunlion`, `Replaces: tunlion`
  - rpm: `Provides: tunlion-cli`, `Conflicts: tunlion`

  It ships `/usr/share/tunlion/install.json` with `"source":"desktop"`, so
  `tunlion update` defers to the app's updater.
- Installing either package removes the other (apt does this itself; dnf
  needs `--allowerasing`). They are never installed together, so the two
  never fight over the binary.
- A desktop package that does NOT bundle the CLI instead just declares
  `Depends: tunlion-cli` (deb) or `Requires: tunlion-cli` (rpm).

The CI e2e builds a stand-in `tunlion-desktop` with exactly these fields and
checks that it replaces `tunlion` on both apt and dnf, and that `tunlion
update` then defers to the desktop app.

## Operating it

- **Pruning** old versions is owner-run only: Actions > `pkg-prune` > Run
  workflow (suite, how many versions to keep, apply). It is a dry run unless
  "apply" is ticked. Files younger than 90 days are refused by the lock and
  kept. Afterwards it rebuilds the suite's metadata from what is left.
- **Verification**: `pkg-repo-verify` runs daily. It pulls the published pool
  and metadata, regenerates the metadata from the pool and diffs (apt
  `Packages` byte for byte, rpm package lists), checking every signature
  against the committed key.
- **Re-publishing** a release or an edge build: `gh workflow run
  pkg-publish.yml -f suite=... -f source=...`. Re-running the same build is
  a no-op for package files.
- **A bad package**: publish a new version. The old file stays (locked)
  until it is pruned.
- **Rotating the signing key**: generate a new key, publish both public keys
  in the repo for one release cycle (users with either key keep working),
  switch the secrets, then drop the old key.

What a leaked publish token can and cannot do: it can add new package
files, and rewrite metadata. Clients refuse metadata that is not signed by
the repository key, so the worst case is a stalled update, not a malicious
install. It cannot replace or delete a package younger than 90 days (the
lock), and it cannot change the lock rules. Packages older than 90 days are
protected only by the client-side guard. That is the gap the offline mirror
below closes.

## R2 facts this design relies on

Checked against Cloudflare's docs on 2026-11-29:

- **Bucket locks exist, are per prefix, and block both delete and
  overwrite.** "Bucket locks prevent the deletion and overwriting of objects
  in an R2 bucket for a specified period, or indefinitely." "Each rule
  specifies which objects it covers (via prefix) and how long those objects
  must remain locked." "Rules without prefix apply to all objects in the
  bucket." Locked changes "include overwrites, deletes, completing uploads
  that started earlier, and removal by lifecycle rules". A blocked request
  fails with HTTP 409 `ObjectLockedByBucketPolicy`. Locks "do not prevent new
  object creation". Up to 1,000 rules; age (for example 90 days), date or
  indefinite retention. A bucket with lock rules cannot be emptied.
  <https://developers.cloudflare.com/r2/buckets/bucket-locks/>
- **wrangler syntax**: `wrangler r2 bucket lock add <BUCKET> [NAME] [PREFIX]
  --retention-days N`, plus `lock list`, `lock remove --name`, `lock set
  --file`; `wrangler r2 bucket create <NAME>`; `wrangler r2 bucket domain add
  <BUCKET> --domain <DOMAIN> --zone-id <ZONE-ID>`.
  <https://developers.cloudflare.com/workers/wrangler/commands/r2/>
- **API token scope**: "Object Read & Write: Allows the ability to read,
  write, and list objects in specific buckets", and it can be scoped to
  chosen buckets. The page does not list delete separately. This design
  assumes the S3 `DeleteObject` call counts as a write and that such a token
  CAN delete. That is why the lock and the guard exist, rather than relying
  on the token. Object-level permissions "are only supported by the
  S3-compatible API, not the Cloudflare REST API", so this token cannot edit
  lock rules. <https://developers.cloudflare.com/r2/api/tokens/>
- **Conditional writes**: `PutObject` supports `If-None-Match`, evaluated
  atomically ("at most one write succeeds" for concurrent `If-None-Match: *`
  writes to one key). The lock check runs first, so a locked key answers
  `ObjectLockedByBucketPolicy` rather than 412.
  <https://developers.cloudflare.com/r2/api/s3/api/>

## Future upgrade: a nightly offline mirror

The lock protects packages for 90 days and the guard protects them after
that only as long as the token is not abused. The next step is a nightly job
that copies the whole bucket (pool and signed metadata) to storage the
publish token cannot reach: a second bucket in another account or provider,
or a dated archive attached to a GitHub release. Because the metadata is
signed, the mirror is a complete, verifiable repository. Users or the owner
can point `URIs:` / `baseurl=` at it if R2 is ever lost, and
`check-published.py` can diff the two.
