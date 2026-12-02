# Contributing to Tunlion

Thanks for contributing. Tunlion uses a split contributor model that matches its split license:

1. **All contributions** need Developer Certificate of Origin (DCO) sign-off (`git commit -s`).
2. **Contributions touching the AGPLv3 server directories** (`backend/`, `deploy/`, `edge/`, and any future `hub/` directory) additionally need a one-time Contributor License Agreement ([CLA.md](CLA.md)).

## 1. DCO sign-off (required for every PR)

Every commit must include a `Signed-off-by` line confirming you have the right to submit the work under the repository's licenses (MIT for clients, CLI, crates, browser UI, and desktop app; AGPLv3 for server components), as defined at https://developercertificate.org/.

Add it automatically with `git commit -s`:

```sh
git commit -s -m "your commit message"
```

Use your real name and email address.

## 2. Server CLA (required only for AGPLv3 directories)

If your pull request touches `backend/`, `deploy/`, `edge/`, or `hub/`, you will be asked to accept [CLA.md](CLA.md) once.

In plain terms:
- **You keep your copyright.** There is no copyright assignment.
- **You grant a license** to the project owner (`Abdk4Moura`) to use, modify, and relicense your server contribution, including under commercial terms.
- **Public promise:** every version of the Tunlion server components is released under AGPLv3, and the AGPLv3 version will remain available. The CLA exists so a commercial license can be offered alongside AGPLv3, never instead of it.

Contributions that only touch MIT-licensed directories (`cli/`, `crates/`, `pake/`, `frontend/`, `desktop/`, `android/`, docs, and scripts) do not need the CLA.
