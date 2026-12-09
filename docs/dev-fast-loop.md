# The fast local dev loop

This doc is about getting from an edit to a result in seconds, on a
developer machine or an agent's box. It covers five things: a faster build
for the edit-to-run loop, errors before a build, a cache that is warm before
you need it, a REPL for prototyping, and Miri for pure logic.

Everything here is opt-in and local. The `release` profile, the CI profiles
and CI itself are untouched. Nothing here is release evidence: the evidence
boundary in `docs/feedback-loop.md` applies to `fast-dev` as it does to
`measure`.

Related: `docs/fast-test-loop.md` covers CI, the lease fast lane and the
first Linux Cranelift and mold measurements. `docs/remote-build.md` covers
remote builds.

## Quick start

    scripts/dev.sh test access filter::      # one crate's unit tests, fast-dev
    scripts/dev.sh test peerloop refusal::
    scripts/dev.sh run -- --version          # build and run the CLI
    scripts/dev.sh --cranelift test peerloop # workspace crates on Cranelift (nightly)
    scripts/dev.sh check peerloop            # cargo check, short messages
    python3 scripts/ra_diag.py cli/src/main.rs   # rust-analyzer errors, no build
    bacon                                    # re-check on every save
    scripts/dev_bench.sh                     # re-measure the edit-to-run times

With [just](https://just.systems) installed, `just` lists the same commands.

One-time setup:

- `scripts/dev.sh setup --nightly` installs the pinned nightly. It is only
  needed for `--cranelift` and Miri.
- Optional tools: `cargo install --locked bacon just evcxr_repl sccache`.

## Where the numbers come from

- **Mac**: the owner's MacBook Pro (M1 Pro, 8 cores, 16 GB), macOS, Rust
  1.100.1. The machine is shared with other builds, so every figure is a
  median of runs taken while the 1-minute load average was below 6, and the
  variants were interleaved run by run so they saw the same load.
- **Linux**: build-1 (x86_64, 14 cores / 20 threads, 64 GB, NVMe), Ubuntu
  24.04, the same Rust. Other lanes and a background build at the lowest CPU
  weight shared the box; the load average is given with each figure.
- An "edit" appends one private function with a fresh constant to
  `crates/tunlion-access/src/filter.rs`, `crates/filament-peerloop/src/refusal.rs`
  or `cli/src/main.rs`. The timed command then runs the result:
  `tunlion-access` unit tests (`filter::`), `tunlion-peerloop` unit tests
  (`refusal::`), or `tunlion --version` through `cargo run`. These are warm
  numbers: each timed run starts from a fully built, incremental target dir
  and pays only for its own edit. Cold builds (an empty target dir) appear
  only where a table says so (section 2). `scripts/dev_bench.sh` reproduces
  the warm numbers.
- Section 1 has a table per machine; sections 2 and 4 name the machine on
  every row. The load average is the 1-minute figure when the run started.

## 1. The inner loop: edit to run

### What `scripts/dev.sh` does

- **Profile `fast-dev`** (root `Cargo.toml`): `fast-test` (incremental,
  256 codegen units, unoptimized workspace, third-party crates at `-O2` built
  once) plus line tables, so panics and debuggers still show file:line, and
  unpacked split debuginfo, so the linker does not copy debug sections. It
  is a new opt-in profile; no existing profile changed.
- **Linker**: mold through clang on Linux when both are installed. On macOS,
  Apple's linker: it beat the toolchain's `ld64.lld` (below), so lld is
  opt-in there (`DEV_LINKER=lld`).
- **`--cranelift`**: the pinned nightly with the workspace crates on the
  Cranelift backend, third-party crates on LLVM (`ring` and
  `curve25519-dalek` abort under Cranelift on x86_64), the CLI crate on LLVM,
  `-Zthreads=<cores>`, and a separate target dir.
- Nothing global: the flags go on the command line, so `cargo build
  --release` in the same checkout is unaffected. There is no repository
  `.cargo/config.toml` and no `rust-toolchain.toml`.

### Results

Median seconds from the edit to the result, warm (compile time in brackets).

Linux, build-1, 4 timed edits per cell:

| | `tunlion-access` tests | `tunlion-peerloop` tests | CLI `--version` | load |
|---|---:|---:|---:|---:|
| `cargo`, dev profile, default linker | 0.65 (0.33) | 7.52 (7.47) | 5.32 (5.25) | 14 to 17 |
| `dev.sh`: fast-dev + mold | 0.35 (0.20) | 3.80 (3.75) | 2.19 (2.14) | 8 to 13 |
| `dev.sh --cranelift` (+ mold) | 0.37 (0.20) | **3.30** (3.25) | **2.01** (1.96) | 4 to 8 |
| `--cranelift`, CLI crate on Cranelift too | 0.40 (0.22) | 4.19 (4.11) | 2.02 (1.96) | 4 to 9 |

Mac, 6 timed edits per cell (2 for the lld row), load average below 6:

| | `tunlion-access` tests | `tunlion-peerloop` tests | CLI `--version` |
|---|---:|---:|---:|
| `cargo`, dev profile | 1.27 (0.59) | 9.19 (7.68) | see note |
| fast-dev, Apple ld | 0.86 (0.33) | 7.35 (6.37) | 6.0 to 6.3 (4.4 to 4.7) |
| fast-dev, `ld64.lld` | 1.13 (0.39) | 8.74 (7.33) | |
| `--cranelift`, Apple ld | 1.01 (0.34) | **7.08** (5.80) | 5.4 to 5.6 (3.7 to 3.8) |
| `--cranelift`, CLI crate on Cranelift too | | | 5.5 (3.6) |

Note on the Mac CLI column: the first matrix let a peerloop or access edit
leave that crate's plain rlib stale (`cargo test --lib` does not rebuild it),
so its CLI figures also paid for recompiling peerloop. The figures above are
from a separate run with only `main.rs` edits, under `nice -n 15`, 2 runs
each at a load average of about 5. With the machine quiet, a plain
`cargo build` of the CLI after a `main.rs` edit compiled in 2.4 s.

What this says:

- **fast-dev is the main win.** On Linux it halves peerloop (7.5 s to 3.8 s)
  and the CLI (5.3 s to 2.2 s). The dev-profile row ran at a higher load
  (14 to 17 against 8 to 13), so part of that gap is load; the earlier
  measurements in `docs/fast-test-loop.md` (mold against GNU ld: 22 percent)
  agree on the direction. On the Mac, where the linker does not change, it
  takes about 0.4 s off access and 1.8 s off peerloop.
- **Cranelift adds 10 to 15 percent** on top for the big crate (peerloop),
  and nothing for the small ones. It costs a nightly toolchain and a second
  target dir, so it is a flag, not the default.
- **The CLI on Cranelift is no faster** than on LLVM on either OS, so it
  stays on LLVM. It does run on Cranelift now on both: aarch64 macOS passed
  `--help`, every subcommand's help and `help --json`, and 1146 of 1148 CLI
  unit tests; the 2 failures read the README, which the Mac's copy of the
  tree did not have. x86_64 Linux ran `--version`.
- **Where peerloop's 3 to 7 s goes**: it is one crate of about 140,000 lines
  with its unit tests inside, so every edit recompiles the crate as a test
  harness. Splitting it into smaller crates is the structural lever; no
  compiler flag removes it.

### Linking, dylibs and `prefer-dynamic`

With `-Ztime-passes` on the CLI crate after a `main.rs` edit (Mac,
Cranelift dependencies), linking took 0.39 to 0.45 s with Apple's ld, and
0.72 to 0.74 s with `ld64.lld`, out of about 2.3 s of compile. On Linux,
mold links the peerloop and CLI test binaries in about 0.3 s
(`docs/fast-test-loop.md`). Linking workspace crates as dylibs, or `-C
prefer-dynamic`, can therefore save at most 0.3 to 0.4 s per edit. It also
needs `crate-type` changes that would apply to release builds. Not done.

### Hot patching (Dioxus subsecond): not ready

Tried with `dx` 0.7.10 and `subsecond`/`dioxus-devtools` 0.7.10 on build-1:
a scratch binary that depends on `tunlion-access` by path, calls
`dioxus_devtools::connect_subsecond()`, and runs its loop body through
`subsecond::call`. `dx serve --hotpatch` rebuilt and linked a patch in 72 to
121 ms after every save:

    INFO Hot-patching: src/main.rs took 91ms
    DEBUG Patching .../app/hp -> .../app/libhp-patch-1796854477987.so

The running process never picked a patch up, in three attempts (edits to a
called function and to the hot closure itself). dx logged, after the app was
running:

    DEBUG Queueing file change - client is not ready to receive hotreloads.

The app had `DIOXUS_DEVSERVER_IP` and `DIOXUS_DEVSERVER_PORT` set, so
`connect_subsecond` had an endpoint, but its handshake never completed.
`dx` 0.7.11 needs Homebrew's OpenSSL on macOS and the 0.7.11 crates are not
on crates.io, so the Mac was not tried.

Even when it works, the trace shows the limit that matters here:
`Workspace hotpatch rlibs: []`. Only the binary crate is patched. The
daemon's logic lives in `tunlion-peerloop` and the other library crates, so
an edit there still needs a rebuild and a restart. Using subsecond would
also add two dependencies and an `unsafe` patch entry point to the CLI. Not
adopted. Revisit when dx patches workspace library crates; the experiment is
about 40 lines and quick to rerun.

### Slint UI: the live viewer

`slint-viewer` 1.19.1 (the same version as `desktop/popover`, prebuilt from
the Slint release) loads the popover's `.slint` files directly, with no
Rust build:

    slint-viewer -L tunlion=desktop/ui-slint/index.slint --auto-reload desktop/popover/ui/app.slint
    slint-viewer -L tunlion=desktop/ui-slint/index.slint --check desktop/popover/ui/app.slint
    slint-viewer -L tunlion=desktop/ui-slint/index.slint --component Popover \
        --screenshot /tmp/popover.png desktop/popover/ui/app.slint

On the Mac, `--check` takes 0.18 to 0.26 s, and a headless `--screenshot`
of `AppWindow` or `Popover` takes 4.8 to 5.1 s. With `--auto-reload`, a
saved `.slint` file is redrawn in the open window. The viewer shows layout
and styling with default property values; callbacks do nothing unless given
`--on`, and data comes from `--load-data <json>`. For live reload inside the
real app, Slint's `live-preview` crate feature with `SLINT_LIVE_PREVIEW=1`
works, but it adds the Slint interpreter to `desktop/Cargo.lock`. That is an
owner decision, so it is not wired here.

## 4. Errors before a build

Time from saving a one-line type error to the first error on screen, Mac,
load 3 to 15, warm:

| | `tunlion-access` | `tunlion-peerloop` | CLI |
|---|---:|---:|---:|
| `cargo check -p <pkg> --tests` (first error line) | 0.18 to 0.20 s | 1.1 to 1.5 s | 2.1 to 2.4 s |
| `bacon --headless` already watching (`.bacon-locations` updated) | 0.5 to 1.1 s | 2.6 to 3.3 s | 2.1 to 2.4 s |
| `scripts/ra_diag.py <file>`, server warm | 0.05 to 0.08 s | 0.06 to 0.22 s | 0.06 to 0.28 s |
| `rust-analyzer diagnostics .` (one-shot, whole workspace) | 90.7 s | | |

- **`scripts/ra_diag.py`** keeps one rust-analyzer running in the
  background per checkout, behind a socket in `target/ra-diag/`, and asks it
  about the files you name. The first call starts it and loads the workspace:
  8.5 s, or about 50 s when the build scripts have not run yet. After that,
  an answer takes milliseconds. It uses rust-analyzer's pull diagnostics, so
  an unchanged file answers too. It prints
  `path:line:col: severity: message [code]` (or `--json`), shows errors and
  warnings (`--all` adds hints), and exits 1 on an error. `checkOnSave` is
  off, so the server never starts a cargo build. It reports what
  rust-analyzer knows: name resolution, types, arity, missing fields or
  arms. It does not run the borrow checker or rustc lints, so `cargo check`
  stays the authority. Stop it with `--stop`.
- **bacon** (`bacon.toml`): `bacon` re-checks the workspace on every save.
  `bacon clippy`, `bacon access` and `bacon peerloop` run the other jobs.
  `bacon --headless` keeps the same loop without a terminal UI and rewrites
  `.bacon-locations` (one `error path:line:col message` per line), which an
  agent can read instead of starting a build. The first check of the whole
  workspace took 44 s.
- **For agents**: run `ra_diag.py` on the files you just edited (milliseconds),
  then `scripts/dev.sh check <pkg>` (seconds) before any test run.

## Re-measuring

`scripts/dev_bench.sh [--cranelift] [reps]` prints the edit-to-run CSV for
the three targets with `scripts/dev.sh`; `DEV_BENCH_PLAIN=1` measures plain
`cargo` on the dev profile. Keep a separate `CARGO_TARGET_DIR` per variant,
run it while the machine is otherwise quiet, and keep the load column.
