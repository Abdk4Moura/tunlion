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
    python3 scripts/dev_prefetch.py --run    # warm what this branch needs
    scripts/dev.sh repl access               # evcxr with tunlion-access loaded
    scripts/dev.sh miri access               # tunlion-access tests under Miri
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

## 2. A warm cache before you need it

### sccache

sccache caches compiled third-party crates. It does not cache incremental
workspace crates, binaries, proc-macros or test harnesses, the same limit CI
hits (`docs/fast-test-loop.md`, section 5.1). sccache 0.20 also refuses to
run under incremental compilation unless told to: set
`SCCACHE_ALLOW_INCREMENTAL=1` and it caches the dependencies and passes the
workspace crates through. `scripts/dev.sh` sets it when `RUSTC_WRAPPER` is
sccache.

A fast-dev build of the CLI, `tunlion-access` and `tunlion-peerloop` (lib
and tests) from an empty target dir. On build-1 it uses the box's shared
local sccache; build-1 holds no R2 keys. No cache and the warm cache were
alternated so they saw the same load:

| build-1 | no cache | local sccache, warm | load |
|---|---:|---:|---:|
| run 1 | 185 s | 109 s | 17 to 20 |
| run 2 | 91 s | 58 s | 11 to 17 |

The warm runs hit 364 of 365 cacheable compiles (99.7 percent). What is
left is the 119 calls sccache cannot cache: the workspace crates
(incremental), the test harnesses, the CLI binary, proc-macros and build
scripts. Run 1 shows the cache matters most when the box is busy.

**Several checkouts on one machine** (lanes, worktrees): sccache keys for
workspace crates include the checkout's absolute path, so a second clone
in another directory misses them. sccache 0.21 strips a base directory
from the key: `SCCACHE_BASEDIRS`, read per compile, so a rustc wrapper
can set it to the checkout's git root. On build-1 that wrapper is now the
default (`/work/builder/.local/bin/sccache-basedirs`).

| build-1, `tunlion-peerloop` with `CARGO_INCREMENTAL=0`, second clone in another directory | hits |
|---|---:|
| target dirs outside the clones, no wrapper | 87.5% |
| target dirs outside the clones, wrapper | 96.1% |
| `target/` inside each clone, wrapper | 100% |

On the Mac, against the R2 bucket under a `tunlion/dev/` prefix, the same
build took 152 s without a cache, 174 s while filling it, and 166 s on the
next run from an empty target dir, at a load average of 10 to 19. The hit
count of that run was lost to a script error, so this is not a verdict. It
does show the cost of a remote cache from a home connection: sccache
averaged 0.87 s per cache write to R2. For one developer, a laptop's own
target dir (kept across branches) beats R2. R2 pays off for a fresh clone
or worktree, or a dependency bump, when another machine with the same
toolchain and target already built those crates. Re-measure with the hit
count before relying on it.

### Prefetch: `scripts/dev_prefetch.py`

It maps changed paths (against a base, by default the merge base with
`origin/main`) to the workspace packages that own them. It adds the
packages downstream of each in the workspace graph, and any workspace
package that reaches a third-party crate whose version moved in
`Cargo.lock`. Then, in the background at low priority, it runs
`cargo check --tests` and `scripts/dev.sh build` for that set. With
`--install-hooks` it runs after every checkout and merge (it never replaces
an existing hook).

    $ python3 scripts/dev_prefetch.py      # an edit in tunlion-access
      tunlion-access: changed; dependents tunlion, tunlion-peerloop
    tunlion tunlion-access tunlion-core tunlion-peerloop

Measured as a pull of 20 commits on `main` (229 files and `Cargo.lock`
changed; 11 packages planned), from a target dir built for the old commit
until `scripts/dev.sh test peerloop refusal::` returned:

| | no prefetch | prefetch | the warm (background) | load |
|---|---:|---:|---:|---:|
| Mac | 90.7 s | **11.1 s** | 135.6 s | 22 to 26 |
| build-1 (local sccache) | 97.9 s | **9.4 s** | 206.8 s | 19 to 22 |

"prefetch" is the same command, run once the background warm had finished.
The warm takes longer than the cold command because it checks and builds
everything the change can reach (here 11 packages and their tests), not
only peerloop.

The prefetch does not make the build faster; it moves the build before the
moment you ask. It pays off when the time between `git pull` and the first
run is longer than the warm, which is usually true for a human reading the
diff. An agent that tests right after a checkout gains nothing from it.

## 3. Learned compiler decisions (MLGO)

LLVM's MLGO replaces two heuristics with trained models: the inliner when
optimizing for size (`-enable-ml-inliner=release`) and the register
allocator's eviction advisor (`-regalloc-enable-advisor=release`). This was
an experiment on release binaries only. Nothing was switched, and switching
is an owner decision.

**Stock rustc cannot do it.** On 1.100.1 (LLVM 23.1.5),
`-Cllvm-args=-enable-ml-inliner=release` fails with `error: Could not
setup Inlining Advisor for the requested mode and/or options`, and
`-regalloc-enable-advisor=release` is accepted but changes nothing: the
output is byte-identical, because no model is compiled in.

**The custom toolchain** (built on build-1 in the background, under
`/work/builder/agents/fastdev/llvm/`):

- rust-lang/rust at tag 1.100.1 with its own LLVM, built with the released
  models compiled in: `inlining-Oz-v1.2` and `regalloc-evict-v1.1` from
  google/ml-compiler-opt.
- `bootstrap.toml` `[llvm] build-config`:
  `TENSORFLOW_AOT_PATH`, `LLVM_INLINER_MODEL_PATH`,
  `LLVM_RAEVICT_MODEL_PATH`, `LLVM_BUILD_LLVM_DYLIB = "ON"`.
- `[llvm] link-shared = true` and `[rust] compress-debuginfo = "off"`.

Four obstacles, each with a fix:

1. LLVM's cmake has no download URL for the models, so `download` fails.
   Fetch the release zips and pass the saved-model directories.
2. TensorFlow 2.22 generates XLA "thunk runtime" code that LLVM's
   `tf_xla_runtime` cannot link (undefined `absl::...` symbols in
   `libLTO.so`). Pin `tensorflow-cpu==2.16.2`.
3. `rustc_llvm` links only the components `llvm-config` lists, and that
   list leaves out `tf_xla_runtime` (undefined
   `tensorflow::XlaCompiledCpuFunction::Run`). Linking LLVM as a shared
   library carries it.
4. That LLVM has no zlib (no headers on the box), so its `rust-lld`
   rejects `--compress-debug-sections`. Turn compression off.

All attempts together took about 2 hours of wall time at the lowest CPU
weight, with LLVM about 15 to 20 minutes per full build. The build tree is
12 GB. With it, both flags change the output.

**Results**: tunlion CLI, `cargo build --release` (fat LTO, one codegen
unit, the per-crate `z` levels), x86_64-unknown-linux-gnu, build-1, load
4 to 7.

| toolchain and flags | release build | binary (stripped) | `.text` | dev rebuild after a `main.rs` edit |
|---|---:|---:|---:|---:|
| stock 1.100.1 | 273 s | 28,175,584 B | 21,934,265 B | 2.8 s |
| MLGO toolchain, no flags | 328 s | 28,178,144 B | 21,935,326 B | 3.3 s |
| `-enable-ml-inliner=release` | 734 s | **26,231,760 B (-6.9%)** | 19,982,750 B (-8.9%) | 3.8 s |
| `-regalloc-enable-advisor=release` | 342 s | 28,178,144 B (same size, different code) | 21,935,326 B | 3.2 s |
| both | 759 s | 26,231,752 B (-6.9%) | 19,982,750 B | 3.3 s |

Notes:

- Compare the flag rows with "no flags", not with stock. The custom rustc
  is built without the PGO and BOLT that the official one gets, which
  alone makes the release build 20 percent slower (273 s to 328 s).
- The flags went through `RUSTFLAGS`, so they also applied to the dev
  rebuild; in use they would be set for release builds only.
- **Size**: the ML inliner takes 1.95 MB (6.9 percent) off the stripped
  CLI. `desktop/weight-budget.json` caps the installed desktop app at
  50.7 MB on Linux, and the CLI daemon is part of it. The desktop popover
  binary was not measured.
- **Compile time**: it more than doubles the fat-LTO release build (328 s
  to 734 s), which is where CI's slowest required checks already spend
  their time (`docs/fast-test-loop.md`, section 5.3).
- **Speed**: no difference measurable here. Peerloop's deterministic
  simulation (1000 seeded runs, release) took a median of 21.8 to 26.0 s
  wall per variant, interleaved across six rounds, but the spread within
  one variant (19.4 to 29.1 s at load 10 to 24) was larger than any gap
  between variants. A throughput claim needs the two-machine rig at a
  quiet time.

**Recommendation**: do not adopt now. The size win is real, but it costs
a custom toolchain to rebuild and patch for every Rust release (the four
fixes above), and 2.2 times the release link time. Cheaper size levers
come first, for example more crates at `opt-level = "z"` (measured the
same way). Revisit if a size budget becomes binding. The other trigger is
the Rust project shipping MLGO models in its dist LLVM; re-running the
stock-rustc probe above takes a second.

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

## 5. Prototyping: a REPL and Miri

### evcxr

`scripts/dev.sh repl access objects` starts
[evcxr](https://github.com/evcxr/evcxr) with those workspace crates declared
as path dependencies. Its config dir is `target/evcxr`, so a personal
`~/.config/evcxr` is left alone. `:cache` is on, so a crate's compile is
kept across sessions.

    >> use tunlion_access::Prefix;
    >> let p = Prefix::new("100.64.0.0".parse().unwrap(), 10).unwrap();
    >> p.contains("100.100.1.2".parse().unwrap())
    true

On the Mac, a session that loads `tunlion-access` and evaluates two
expressions took 12.3 to 12.6 s from start to exit, and an empty session
9.2 s. On build-1, `scripts/dev.sh repl access` with one expression took
7.5 s (load 18). evcxr compiles every line as a small crate, so expect about a second
per line after startup. Notebooks: `evcxr_jupyter --install`, then put the
same `:dep` lines in the first cell. Crates that need a runtime (tokio) or
files work too, but each `:dep` of a large crate (peerloop, the CLI) is a
full dependency build, and slow, the first time. The prebuilt Linux evcxr
0.23 needs glibc 2.43 (Ubuntu 24.04 has 2.39); there,
`cargo install --locked evcxr_repl` builds it.

### Miri

`scripts/dev.sh miri <target>` runs a crate's tests under
[Miri](https://github.com/rust-lang/miri) on the pinned nightly, in
`target/miri`. Miri interprets the code and checks for undefined behaviour.
It is a checker, not a speed-up. Mac results (on build-1 the same 8 unit
tests take 2.4 s under Miri, 28 s with the first build):

| | under Miri | natively |
|---|---:|---:|
| `tunlion-access` unit tests without `conntrack_is_bounded` (8) | 2.9 s | |
| `filter::tests::conntrack_is_bounded` alone (65,546 inserts) | over 13 min, stopped | |
| `tunlion-access` integration tests | `keydecl` 10 of 11 pass in 177 s | 0.22 s for all |
| `tunlion-objects` unit tests (4) | 4.7 s | |
| `tunlion-owner-proof` | no unit tests | |

- Skip the loop-heavy test: `scripts/dev.sh miri access -- --skip conntrack_is_bounded`.
- `keydecl::a_clique_of_declaring_keys_decides_in_bounded_time` asserts a
  wall-clock bound, so it fails under Miri by design. Add `--no-fail-fast`
  to run the other integration test binaries after it.
- `tunlion-access` has no dependencies and is the best Miri target. Crates
  that call into C or assembly cannot run those paths under Miri. `ring`
  is one, so any test of `tunlion-objects` or `tunlion-owner-proof` that
  signs or verifies stops at the first `ring` call.

## Re-measuring

`scripts/dev_bench.sh [--cranelift] [reps]` prints the edit-to-run CSV for
the three targets with `scripts/dev.sh`; `DEV_BENCH_PLAIN=1` measures plain
`cargo` on the dev profile. Keep a separate `CARGO_TARGET_DIR` per variant,
run it while the machine is otherwise quiet, and keep the load column.
