# Developing in a dev container or Codespace

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/Abdk4Moura/tunlion?quickstart=1)

The repo ships a dev container (`.devcontainer/`) with everything needed to
build the CLI, run the Rust tests, work on the frontend and run the proofs.
Open it in either of two ways:

- **GitHub Codespaces:** click the badge above. Pick the 4-core machine or
  larger (the config asks for 4 cores and 16 GB).
- **VS Code locally:** install the Dev Containers extension and Docker, open
  the repo, and run "Dev Containers: Reopen in Container".

## What is inside

| Tool | Version | Why |
|---|---|---|
| Rust | 1.100.1 (pinned in `.devcontainer/Dockerfile`), rustfmt, clippy | The workspace. CI uses current stable; bump the pin when stable moves. |
| clang + mold | Ubuntu 24.04 packages | The linker CI uses. `RUSTFLAGS` is set to link with mold, as in `.github/actions/gate-suite`. |
| Node | 22 | `frontend/` (Vite/React) and its unit tests. |
| Python 3 + `cryptography` | 3.12, cryptography >= 42 | `proofs/`, same as `proof.yml`. |

`CARGO_TARGET_DIR` is `~/cargo-target`, a named Docker volume, so build output
survives "Rebuild Container". rust-analyzer builds into its own subdirectory of
it, so its checks never invalidate your build.

When the container is created, `postCreateCommand` runs
`cargo build --profile fuzz -p tunlion` and `npm ci` in `frontend/`. The editor
is usable while that runs; watch the creation log. After it finishes, an edit to
the CLI rebuilds in seconds.

## The inner loop

Use `--profile fuzz`. It builds third-party crates once at full optimisation
and keeps workspace crates incremental with no LTO, so a one-line change
relinks in seconds instead of redoing the release build's fat LTO. It is not
release evidence: measure performance with `--release`.

```bash
cargo build --profile fuzz -p tunlion          # the CLI: $CARGO_TARGET_DIR/fuzz/tunlion
cargo test  --profile fuzz -p tunlion-access   # tests for the crate you changed
cargo test  --profile fuzz -p tunlion          # the CLI's own tests (much larger)

# frontend
cd frontend && npm run dev                     # Vite on :5173 (forwarded)
for f in $(find src test -name '*.test.mjs'); do node "$f"; done

# proofs
python3 proofs/establishment_model.py 2
python3 proofs/access_model.py                 # the access spec; takes minutes
```

The same commands are VS Code tasks (`.vscode/tasks.json`): "Run Build Task"
builds the CLI, "Run Test Task" asks which crate to test.

## Browser gates (Playwright)

Chromium's system libraries are not in the default image: they add about
0.5 GB (2.74 GB to 3.26 GB) and only the browser gates need them. To include
them, set the build arg in `.devcontainer/devcontainer.json` and rebuild:

```jsonc
"build": { "dockerfile": "Dockerfile", "args": { "INSTALL_PLAYWRIGHT_DEPS": "true" } }
```

then `cd frontend && npx playwright install chromium`.

## What does not work in the container

- FUSE mounts (`tunlion mount`, the mount gates) need `/dev/fuse` and extra
  privileges the container does not have.
- The two-machine and network-namespace gates under `cli/tests/` need real
  hosts or root networking. Run them in CI, or ask a maintainer.

## Measured

Verified on 2026-12-04 on a 4-core, 15 GB Linux runner with Docker 29.4.2,
through the real `@devcontainers/cli up` path (UID remap, volume mount,
postCreate), at commit c54334b07 plus this change. The runner was a shared CI
lease, so timings are indicative.

| Step | Time |
|---|---|
| Image build, cold (no layer cache) | 92 s, image 2.74 GB |
| `devcontainer up` including postCreate (first CLI build, `npm ci` in parallel) | 645 s; cargo reported 9m43s |
| Container memory peak during that build | 5.1 GB |
| No-op rebuild | 1 s |
| Rebuild after a one-line change in `cli/src/main.rs` | 6.5 s |
| `cargo test --profile fuzz -p tunlion-access` (compile and run, 9 tests) | 8 s |
| Rebuild after deleting and recreating the container (target volume kept) | 3.3 s |
| Image build with `INSTALL_PLAYWRIGHT_DEPS=true` | 102 s, 3.26 GB |

A 2-core, 8 GB Codespace should also work but was not measured; expect the
first build to take roughly twice as long.
