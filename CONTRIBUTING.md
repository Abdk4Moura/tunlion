# Contributing to Tunlion

Thanks for contributing. Start with [docs/CODE-MAP.md](docs/CODE-MAP.md) to find the crate or directory for your change.

## Quick start

```sh
# 1. Fork and clone the repository
git clone https://github.com/Abdk4Moura/tunlion.git
cd tunlion

# 2. Build the CLI (uses the fast-test profile for quick incremental builds)
cargo build --profile fast-test -p tunlion-cli

# 3. Optional: run the browser app locally
cd frontend && npm ci && npm run dev
```

To run the signaling backend locally (for full end-to-end browser or CLI pairing tests):

```sh
cd backend && pip install -r requirements.txt && python app.py
```

For a full Docker Compose self-hosted deployment with TLS and TURN, see [docs/SELF-HOSTING.md](docs/SELF-HOSTING.md).

## Running only the tests for what you changed

You do not need to run the full CI suite locally. Run the tests for the part you touched:

### Rust crates (`cli/` and `crates/*`)

Run tests for a single crate using `fast-test` (unoptimized workspace, optimized third-party deps):

```sh
cargo test --profile fast-test --locked -p tunlion-core
cargo test --profile fast-test --locked -p filament-peerloop
cargo test --profile fast-test --locked -p tunlion-cli
```

### CLI integration gates (`cli/tests/*-gates.sh`)

Build the binary once and pass `TUNLION_BIN` to the specific gate script you are working on:

```sh
cargo build --profile fast-test --locked -p tunlion-cli
TUNLION_BIN="$PWD/target/fast-test/tunlion" bash cli/tests/shell-gates.sh
```

Note: some gate scripts require Linux network namespaces, WireGuard tools, FUSE, or Python `flask` / `flask-socketio` / `eventlet`. Keep any new or edited `*-gates.sh` file executable (`chmod +x`) and registered in `.github/executable-artifacts.json` (checked by `python3 scripts/check_artifact_registry.py`).

### Browser UI and networking (`frontend/`)

```sh
cd frontend
npm ci --no-audit --no-fund
npm run build
node --test test/*.test.mjs src/lib/__tests__/*.test.mjs
```

If you change anything in `frontend/src/ui/` or routing, verify the built app with Playwright at both desktop (`1280x800`) and mobile (`390x844`) widths across fresh visit, returning reload, and deep links.

### Signaling backend (`backend/`) and model proofs (`proofs/`)

```sh
# Backend tests
python3 -m pytest backend/tests

# Model proofs (run the model script for the area you changed)
python3 proofs/establishment_model.py
python3 proofs/access_model.py
```

### CI path policy check

If you edit `.github/workflows/` or `scripts/ci_*.py`, run both:

```sh
python3 scripts/check_ci_paths.py
python3 scripts/check_ci_paths.py --self-test
python3 scripts/check_artifact_registry.py
```

## Legal terms: DCO and split CLA

Tunlion uses a split contributor model that matches its split license:

1. **All contributions** need Developer Certificate of Origin (DCO) sign-off (`git commit -s`).
2. **Contributions touching the AGPLv3 server directories** (`backend/`, `deploy/`, `edge/`, and any future `hub/` directory) additionally need a one-time Contributor License Agreement ([CLA.md](CLA.md)).

### 1. DCO sign-off (required for every PR)

Every commit must include a `Signed-off-by` line confirming you have the right to submit the work under the repository's licenses (MIT for clients, CLI, crates, browser UI, and desktop app; AGPLv3 for server components), as defined at https://developercertificate.org/.

Add it automatically with `git commit -s` using your real name and email address:

```sh
git commit -s -m "your commit message"
```

### 2. Server CLA (required only for AGPLv3 directories)

If your pull request touches `backend/`, `deploy/`, `edge/`, or `hub/`, you will be asked to accept [CLA.md](CLA.md) once.

In plain terms:
- **You keep your copyright.** There is no copyright assignment.
- **You grant a license** to the project owner (`Abdk4Moura`) to use, modify, and relicense your server contribution, including under commercial terms.
- **Public promise:** every version of the Tunlion server components is released under AGPLv3, and the AGPLv3 version will remain available. The CLA exists so a commercial license can be offered alongside AGPLv3, never instead of it.

Contributions that only touch MIT-licensed directories (`cli/`, `crates/`, `pake/`, `frontend/`, `desktop/`, `android/`, `docs/`, `proofs/`, and `scripts/`) do not need the CLA.

## Where to ask questions

- **GitHub Discussions:** https://github.com/Abdk4Moura/tunlion/discussions (design questions, contributor help, feature ideas)
- **Matrix room:** coming soon (placeholder; link will be added here once the room is open)
