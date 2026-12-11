# Test Loop Optimization: Measurement and Architecture (Project 1)

## 1. Empirical Bottleneck Analysis (`main` at `e6b5648e2`)

### 1.1 CI Breakdown (PR #770 `Test/cargo test (linux)`: `1,769s` / `29m 29s`)
Even at **99.57% `sccache` hit rate**, **`96.4%` (`~28m 25s`) of CI wall time was compilation and single-threaded fat-LTO linking**, while actual test execution across ~2,000 unit tests was ~`18s`:

| Step in `test.yml` | Total Time | Test Run Time | Root Bottleneck |
|---|---:|---:|---|
| `Test` (`cli` unit + 21 integration bins) | `7m 48s` | `8.96s` units + `0.76s` (18 int bins) + `10.38s` (`timeout_tests`) + `25.37s` (`pty_flows`) | `--release` (`lto="fat", codegen-units=1`) linked 22 separate binaries with GNU `ld` |
| `Test the local crates` (13 crates loop) | `12m 05s` | `< 9s` total (`8.33s` in `tunlion-peerloop`) | Sequential per-crate `--release` fat-LTO links (`4m 08s` for `tunlion-peerloop` alone) |
| `L3 overlay library` (`tunlion-peerloop --features l3`) | `4m 28s` | `8.34s` | Whole-crate `--release` rebuild/fat-LTO link under `--features l3` |
| `L3 CLI state` (`cargo test --release -p tunlion --test l3_state_cli`) | `4m 51s` | **`0.01s`** | Working-directory / feature-hash mismatch triggered a full `cli` release rebuild+link for 2 tests |

### 1.2 Toolchain & Linker Benchmarks (4-core `ubuntu-latest`, `tunlion-peerloop --lib`)

| Configuration | Cold Build | 1-Line `conn.rs` Edit (`--no-run`) | Test Run (`964` tests) | Notes |
|---|---:|---:|---:|---|
| Baseline stable debug (`GNU ld`, `debug=2`, O0 deps) | `95.00s` | `6.42s` | `16.32s` (`cargo test`) / `13.50s` (`nextest`) | Total 1-line edit+run: `19.92s` (`nextest`) |
| Stable + `mold 2.40.4` + `debug=0` + deps `opt-level=2` | `170.13s` | `4.98s` | `15.04s` (`nextest`) | `-22%` rebuild+link vs GNU `ld` |
| Nightly LLVM (`-Zthreads=4`, `mold`, `debug=0`, deps `opt-level=2`) | `25.14s` (ws) | `4.35s` | `n/a` | Near-parity with Cranelift on incremental single-CGU edits |
| Nightly **Hybrid Cranelift** (`workspace=cranelift`, `deps=llvm -O2`, `-Zthreads=4`, `mold`, `debug=0`) | `166.24s` | **`4.21s`** | **`10.60s`** (`nextest`) | Total **`~14.8s`** warm inner loop for `tunlion-peerloop` |
| `cli --bin tunlion` (nightly LLVM, `mold`, `debug=0`, deps `-O2`) | `29.73s` (vs `422s` release LTO) | `1.97s` | `9.36s` (`979` unit tests) | Linking all `21` `cli/tests/*.rs` binaries added `14.55s` even with `mold` + `debug=0` |

### 1.3 Key Toolchain Caveats Discovered Empirically
1. **Global Cranelift hits crypto AVX-512 abort:** Compiling third-party crypto crates (`curve25519-dalek` / `ring`) with Cranelift aborted at runtime (`llvm.x86.avx512.vpmadd52l.uq.256`, `rustc_codegen_cranelift#171`). Using Cargo `-Z codegen-backend` to keep dependencies on **LLVM (`opt-level=2`)** while compiling workspace crates with **Cranelift** resolved the crash (`963/964` passed on the initial run, `1` unrelated failure under investigation).
2. **`cli` under Cranelift hits Clap stack overflow:** `tunlion --bin tunlion` hit `fatal runtime error: stack overflow` under Cranelift on Clap's deep command tree. `scripts/fast-test.sh` automatically keeps `cli` on LLVM (`fast-test` + `mold`) while enabling hybrid Cranelift for `tunlion-peerloop` and library crates.

## 2. Changes Implemented in PR 1

1. **`[profile.ci-test]` and `[profile.fast-test]` in `Cargo.toml`:**
   - Keeps `[profile.release]` (`lto = "fat"`, `codegen-units = 1`, `strip = true`) untouched for all shipping `cross-build` / release artifacts.
   - `ci-test`: inherits `release` (`debug_assertions = false`, deps at `opt-level = 2`), disables LTO (`lto = false`), sets `opt-level = 1` + `codegen-units = 256` + `debug = "line-tables-only"` for fast CI test compilation without changing release runtime semantics.
   - `fast-test`: inherits `dev` (`opt-level = 0`, `debug = 0`, `codegen-units = 256`, `incremental = true`) with third-party deps optimized at `opt-level = 2`.
2. **`cli/tests/cli_integration.rs`:** Consolidates 18 standalone CLI integration test binaries into one integration test binary (leaving `capability_harness.rs`, `pty_flows.rs`, and `windows_menu_smoke.rs` separate). Eliminates 17 redundant link passes of `tokio + webrtc + quinn + ring + smoltcp + clap`.
3. **`.github/workflows/test.yml`:**
   - Installs `mold` + `clang` on Linux `cargo test (linux)`.
   - Switches `cargo test (linux)`, `cargo test (windows)`, and `pty-flows` from `--release` fat-LTO to `--profile ci-test --locked`.
   - Changes `L3 CLI state` to reuse the already-compiled `cli_integration` binary (`--test cli_integration l3_state_cli::`) and asserts `test result: ok. 2 passed`.
4. **`scripts/fast-test.sh`:** Local / Colab Pro fast inner-loop runner (`--setup`, `--cranelift`, `mold`, `cargo-nextest`, `--profile fast-test`).

## 3. PR 2 & PR 3 Measured CI Impact

Across PR #770 (baseline `--release` fat-LTO), PR #774 (`ci-test` + `mold` + single-binary `cli_integration`), PR #783 (3-way `gate-suite`, 2-way `revoke-gates`, uniform Linux `sccache` C/Rust env, `target/ci-test` caching, `daemon_identity_tests` `ETXTBSY` fix), and PR #3 (4-way `gate-suite` + 3-way `revoke-gates`):

| Workflow / Job | PR #770 Baseline | PR #774 | PR #783 Measured | PR #3 Target |
|---|---:|---:|---:|---:|
| `Test/cargo test (linux)` | `29m 29s` | `23m 50s` (cold) | **`12m 10s`** | `~10-12m` |
| `Test/cargo test (windows)` | `~22m+` | `22m 33s` (cold) | **`6m 12s`** | `~6m` |
| `Gate Suite/gate suite` (longest shard) | `~50m+` | `50m 13s` | `23m 52s` (`net`; `core-web` `10m 19s`, `daemon` `10m 47s`) | **`~10-12m`** (splits `lan-discovery` & `lan-pairing`) |
| `Revoke Gates/revoke gates` (longest shard) | `~23m+` | `22m 49s` | `15m 04s` (`core`; `fleet` `8m 11s`) | **`~8-10m`** (splits `core-a` & `core-b`) |
| `Capability CI/smoke (ubuntu)` | `~14m` | `12m 57s` | `14m 03s` (`--release` retained) | `14m 03s` |

### Empirical Constraints Preserved
1. **`capability_harness` keeps `--release`:** `cli/tests/capability_harness.rs` requires `profile == "release"` for `direct_blocked_falls_back_to_webrtc_promptly`, and Windows `LOOP-BUDGET-EXCEEDED` (1,000 ms event-loop budget) exceeded 1 s at `1,026 ms` under `ci-test` `opt-level = 1`. Both `capability-ci.yml` jobs remain on `--release`.
2. **`daemon_identity_tests` Unix `ETXTBSY` race fixed:** Consolidating 18 CLI integration tests into one binary increased concurrent `fork()` calls during test execution; copying `real_bin()` via a short-lived Unix `cp` child process plus bounded `ExecutableFileBusy` retry eliminated the flake.

## 4. Reaching the ~12s Inner Loop: Local / Colab Pro Workflow and Delegable Phase 3 Roadmap

### 4.1 Colab Pro / High-Core Inner Loop Setup
Run `scripts/fast-test.sh` on a Colab Pro or multi-core Linux VM to get ~14-15s edit+test loops on `tunlion-peerloop` (`964` tests) and sub-12s runs on targeted filters:

```bash
# One-time setup (mold + clang + cargo-nextest + nightly hybrid Cranelift + optional wild linker)
scripts/fast-test.sh --setup --nightly --wild

# Warm inner loop (Hybrid Cranelift workspace + O2 LLVM deps, mold, nextest, /dev/shm tmpfs when >= 8 GiB free)
scripts/fast-test.sh --cranelift --ramdisk peerloop

# CLI binary + cli_integration (keeps LLVM automatically to avoid Clap Cranelift stack overflow)
scripts/fast-test.sh --ramdisk cli

# Experimental wild linker
scripts/fast-test.sh --cranelift --linker wild peerloop
```

### 4.2 Remaining Delegable Optimization Levers (Project 1 Phase 3)
1. **Replace real wall-clock sleeps in unit & CLI integration tests (`virtual time`):**
   - CLI side: done. `cli/tests/cli_integration/timeout_tests.rs` took `~10.5s` because its two `shell` tests ran in parallel with the same pairing secret against the production signaling server, found each other, and sat in the 10 s `pty-open-ack` wait. Each test now has its own secret and its own local black-hole signaling server, so it hits the `TUNLION_CONNECT_SECS` timeout it claims to test (now asserted: exit 6, the budget in the message, elapsed at the budget). The suite went from `10.5s` to `1.0s`, and the whole `cli_integration` binary from `10.7s` to `1.2s`. The `daemon_identity_tests.rs` 20 s sleep is in a detached thread and never cost wall time (the test takes `0.17s`).
   - `crates/filament-peerloop/src/l2/{mux,warm_send,warm_exec}.rs` and `sync.rs` contain multi-second `tokio::time::interval` / `timeout` constants; converting internal protocol timer tests to `tokio::time::pause()` + `advance()` (coordinated after structural splits land) removes ~10-20s of idle wall-clock sleeping per test run.
2. **Adopt `cargo-nextest` in `.github/workflows/test.yml`:** Runs unit + `cli_integration` suites across all vCPUs cleanly and isolates per-process failures without `ETXTBSY`/shared-process contention.
3. **Crate-graph impact filtering in `scripts/ci_changes.py`:** Upgrade binary `rust=true|false` classification to fail-open per-crate outputs (while keeping required status check names green) so leaf-crate changes skip unrelated heavy suites.
4. **Prelinked dynamic dependency crate (`dylib` monolith) for `--profile fast-test`:** Extract heavy third-party dependencies (`tokio`, `webrtc`, `quinn`, `rustls`, `reqwest`, `serde_json`, `clap`) into an opt-in workspace `dylib` dev-only wrapper so 1-line workspace edits only relink thin test binaries instead of re-linking 100+ static `.rlib` archives.

## 5. Phase 3: what the rebuilds were, and what changed

### 5.1 Root cause of the 2-minute rebuilds (main run 46186176069)
`cargo test (linux)` took 686 s. Three steps compiled for more than 2 minutes each with a 98.5% sccache hit rate and a primary-key hit on the target cache. The sccache stats of that run say why: 282 compile requests, 202 hits, 3 misses, and 72 requests it refused to cache (`crate-type 32`, `crate-type (bin) 17`, `crate-type (proc-macro) 11`, build scripts). sccache caches rlibs only. A test harness (`--test`), a binary and a proc-macro link, so rustc always runs them from scratch. The minutes were those units:

| Step | Compile | Uncacheable units |
|---|---:|---|
| Test (cli) | 2m49s | `tunlion` bin, its test harness, `cli_integration`, `pty_flows` |
| crate loop, filament-peerloop | 2m22s | peerloop lib test harness, default features |
| L3 overlay library | 2m37s | peerloop lib test harness, `default + l3` |

Measured on a 4-core lease (same runner class), ci-test profile, after touching the crate: peerloop rlib alone 70 s (cacheable), peerloop lib test harness alone 110 s (never cacheable), CLI bin 65 s and CLI bin test harness 54 s (both never cacheable).

The target-dir cache cannot fill the gap. Its key is `hashFiles('Cargo.lock')`, so after the first save every run is a primary-key hit and nothing new is saved, and the repo's Actions cache is at its 10 GB limit, so per-commit caching of linked test binaries is not available.

Nothing was rebuilt because of differing RUSTFLAGS, features or profiles between steps: each distinct (package, features, target kind) unit was compiled once. The per-crate `--manifest-path` loop does resolve dependency features per crate, which re-reads about 200 rlibs from sccache (0.28 s each), but that is cache reads, not compiles.

### 5.2 What changed
- **Sharding (#811).** The Linux suite runs as four jobs on separate runners (CLI, peerloop, other crates, l3) and Windows as two (CLI, crates). The required checks `cargo test (linux)` / `cargo test (windows)` are small jobs that pass only when every shard passed. The uncacheable compiles now overlap instead of queueing behind each other.
- **cargo-nextest (#812).** Every test.yml suite runs under nextest, followed by `cargo test --doc` with the same arguments. Test execution (not compile) of the CLI suite went from 40 s to 33 s on Linux and 23 s to 18 s on Windows. Each test also runs in its own process.
- **Impact filtering (#817).** `scripts/ci_impact.py` lets a crate shard skip when the change provably cannot reach its crates (see that file's docstring for the four conditions). A CLI-only change runs only the two CLI shards.
- **Prelinked dependency dylib: not done.** With mold, linking the peerloop test binary takes 0.31 s and the CLI test binary 0.33 s of a 5.2 s / 7.5 s incremental rebuild under `--profile fast-test` after a real edit. A dylib could save at most that, so it is not a clear win.

### 5.3 What is left toward seconds
- **The uncacheable floor.** A CI shard cannot be faster than its slowest linked unit: about 110 s for the peerloop test harness and 65 s for the CLI binary on a 4-core runner. Getting below that needs either fewer, smaller test harnesses (split peerloop's in-crate tests into modules compiled as separate, smaller crates) or a persistent build machine with a warm incremental target dir (the lease approach) instead of hosted runners.
- **Virtual time (next, not started).** The multi-second real sleeps in `crates/filament-peerloop/src/l2/{mux,warm_send,warm_exec}.rs` and `sync.rs` tests can move to `tokio::time::pause()` + `advance()`. Deferred while other work is active in `crates/filament-peerloop`. The CLI side is done (see 4.2): `timeout_tests` 10.5 s to 1.0 s. The remaining multi-second real sleeps in `cli/tests/` are in `capability_harness.rs` (release-only, real daemons and network), not in `cli_integration`.
- **`build (aarch64-apple-darwin)` is the slowest required check (about 12.5 min)**, then `build (x86_64-pc-windows-msvc)` (about 9 to 12 min). Both build `--release` with fat LTO and one codegen unit. Making them faster means a different profile for the per-PR compile check, which changes what that check proves, so it needs an owner decision.
- **Runner queueing.** Under load, jobs waited 10 to 25 minutes to start, more than any job ran. More shards mean more jobs; impact filtering offsets that for narrow changes.
- **Local loop.** On a 4-core lease, `--profile fast-test` rebuilds peerloop's test binary in 5.2 s after a real edit and runs its lib tests in 8.7 s, about 14 s together.

## Two lanes: the fast lane and the final boss

CI is split by what a check needs to be true, not by how long it takes.

| Lane | Gates | Runs | Where |
|---|---|---|---|
| **Fast lane** (`fast-lane` commit status) | every push | incremental `--profile fast-test` build of the crates the change can reach, then `cargo nextest` on their unit tests, the crates' own in-process `tests/`, the CLI binary's unit tests, and the deterministic simulation (`tunlion-peerloop --features sim`: `dst_sim` plus the `sim::` unit tests) | the warm pool: leased runners that stay up and keep their target dirs |
| **Final boss** | merge | everything that needs a real kernel, a real network or a real platform: `Test` (full `cargo test --profile ci-test`, doctests, the l3 netns step), Gate Suite, Revoke Gates, browser gates, chaos, Windows and macOS builds and suites, Capability CI | GitHub-hosted runners, unchanged |

The fast lane never replaces a final-boss check and never skips one: it is an extra, earlier verdict. Nothing in the final boss reads the fast lane's plan.

### What the fast lane selects (scripts/fast_lane_plan.py)

Per-crate impact on the workspace graph (`cargo metadata --no-deps`), failing open:

- a changed path inside a workspace member selects that member and every member that depends on it (normal, dev or build dependency, transitively);
- a browser-only or docs path (`ci_changes.is_browser_only`) selects nothing; a docs-only push gets a green verdict without a build;
- an *open* crate is selected by every Rust change. A crate is open when its code can read outside its own directory (`../` paths, `CARGO_MANIFEST_DIR`, `current_dir`, `ancestors()`, a non-literal `include!`). Today that is `tunlion` (CLI tests scan other crates' sources), `tunlion-peerloop` (it `include_str!`s `cli/src/cli_def.rs`), `filament-pair`, `tunlion-transfer` and `tunlion-lan`;
- any other path (`Cargo.lock`, the root `Cargo.toml`, `scripts/`, `.github/`, `backend/`, an unknown tree), an empty diff, or an unreadable graph selects every crate.

The diff is taken from the merge base with `main` (for a push to `main`, from the commit's first parent). The CLI's `cli/tests/*.rs` suites spawn real daemons on real sockets with wall-clock timeouts, so they stay in the final boss; the fast lane runs the CLI binary's unit tests.

When the commit under test has `scripts/ci_impact.py` (Project 1, #817), the crate rules above are decided by it: a crate is tested when `ci_impact.shard_needed([its dir], changed)` says so (its path dependencies, every `../` input it names, its reviewed open constructs). The scan in `fast_lane_plan.py` is the fallback for older commits. Warmth comes only from the persistent incremental target dirs on the runner: sccache cannot cache linked units (test harnesses, bins, proc-macros) and the Actions cache is full, so neither is used.

## The warm pool (scripts/warm-pool/)

```
 owner box (dvps): pool.py  -- coordinator only, never runs cargo
   |  git ls-remote every 1.5 s      -> new branch heads become jobs
   |  gh workflow run ci-dogfood.yml -> leases (worker mode, TUNLION_CI_AUTH_KEY)
   |  tunlion exec                   -> runner.sh on a lease
   |  gh api statuses                -> `fast-lane` on the commit
   v
 lease 1..N (GitHub-hosted ubuntu, up to 330 min each, joined as ephemeral devices)
   warm-pool/src      ONE git checkout, moved with `git checkout` (only changed files get new mtimes)
   warm-pool/target   default-feature test sets      \
   warm-pool/target-cli  the CLI binary's unit tests   } separate dirs so the three builds run in parallel
   warm-pool/target-sim  peerloop with --features sim /
```

- **Pool.** `pool.py` keeps `--size` (default 3) leases serving. A lease is admitted only after its warm-up: the full fast lane on `main`'s tip. Lease lengths are staggered (330, 285, 240 ... minutes) so replacements never fall due together. A serving worker is identified from the run-scoped `lease-identity-<label>` artifact, matched to the unique device redeemed under a live `WARM_POOL_CI_GROUP` join key (default `ci`); a join-key holder chooses its own device name, so names are never trusted for identity. Release cancels the lease workflow run and relies on its teardown to end the ephemeral device membership; the pool does not forget devices by name.
- **Handover.** 35 minutes before a lease's deadline it turns *retiring*: it keeps serving, a replacement is requested, and the old lease is released once the replacement serves (or 8 minutes before its deadline). The replacement warms itself by building, which takes about 8 minutes on a 4-core runner while the old lease is still serving, so the pool never serves a cold job. See "Handover options" below for why a rebuild beats copying the target dir.
- **Dispatch.** One job per runner, a FIFO queue when all are busy, and no shared target dirs. A job goes to the free runner that last built the same branch (commit affinity), else the least recently used. A newer push to a branch supersedes its queued job (the old commit gets an `error` status that says so). A commit already judged is not judged again (a branch cut from `main`'s tip, a fast-forward).
- **Prewarm.** When `main` moves, every idle `ready` runner whose target dirs were not yet built at `main`'s new tip runs `runner.sh prewarm`: it checks out the tip and builds every test set with the job's own planner (`--all`), commands and `fast-test` profile (`fast_lane_exec.py --build-only`), runs no tests and posts no status. Runners prewarm in parallel, one prewarm per runner, once per tip of `main` (a second try only when a `main` job cut the first one short). A real job **preempts** a prewarm instead of waiting for it: the job's entry point SIGTERMs the prewarm's process group, takes the job lock as soon as those processes have exited (SIGKILL after 10 s), clears any git lock file a killed checkout left, and starts. Cargo keeps every unit it finished, so a preempted prewarm still leaves the target dir warmer. Dispatch prefers a runner already built at `main`'s tip and not prewarming (after branch affinity). The prewarm reads `main` from the branch poll and adds no network calls; only when that poll has not succeeded for 60 s does it run its own `git ls-remote` of `main`, at most once per 60 s. A prewarm never requests a lease and never counts toward the provisioning failures or the breaker; a runner that dies during one is found by the health probe like any idle runner. Events: `prewarm_started`, `prewarm_done` (with per-set build seconds), `prewarm_preempted`, `prewarm_busy`, `prewarm_failed`, `prewarm_reattach`. `WARM_POOL_PREWARM=0` turns it off.
- **Runner side.** `runner.sh job` fetches the commit, checks it out in the stable dir, plans with `fast_lane_plan.py` and runs `fast_lane_exec.py`: each test set builds with `cargo nextest list` and runs with `cargo nextest run --binaries-metadata`, so a set's tests run while the next set builds. The job runs detached (setsid) and prints `FASTLANE_RESULT {json}`; if the exec link drops, the pool reattaches with `runner.sh wait`.
- **Failures.** A lost job is retried once on another runner, then reported as `error`. An idle runner that misses three health probes in a row, or whose workflow run has ended, is released. Provisioning failures back off 1, 2, 4 ... 60 minutes; four in a row open a breaker that stops leasing until `pool.py undrain`. This is the defence against the 2026-11-26 owner retry storm: the pool never re-requests in a tight loop.
- **Hard caps.** At most `--max-leases` (default 5) leases alive at once in any state, including ones being requested or released; at most 2 being provisioned at once; at most `--max-leases-per-day` (default 20) requests per 24 h. Each lease joins with the reusable `TUNLION_CI_AUTH_KEY` join key into the group `ci`.

### Operating it

```sh
scripts/warm-pool/install.sh                 # copy code to /root/warm-pool/app, install the unit
systemctl enable --now tunlion-warm-pool     # start (and on boot)
python3 /root/warm-pool/app/scripts/warm-pool/pool.py status    # leases, queue, recent verdicts
journalctl -u tunlion-warm-pool -f           # live log; /root/warm-pool/events.jsonl has every event
python3 /root/warm-pool/app/scripts/warm-pool/pool.py drain     # stop leasing, release runners as they idle
python3 /root/warm-pool/app/scripts/warm-pool/pool.py hold      # stop leasing, keep the runners that are up serving until their deadlines
python3 /root/warm-pool/app/scripts/warm-pool/pool.py down      # release every lease now
python3 /root/warm-pool/app/scripts/warm-pool/pool.py undrain   # resume (also resets the breaker)
systemctl stop tunlion-warm-pool             # stop the manager; leases are KEPT and re-adopted on start
```

`/root/warm-pool/pool.env` must set `WARM_POOL_HOST_NAME`, the primary device name the leases send back to (they join as `ci-worker-<host>-N`; `run` refuses to start without it). For the current dovm deployment the non-secret values are `WARM_POOL_HOST_NAME=dovm` and `WARM_POOL_LEASE_REF=ci/lease-on-build-1`. Tunables go there too (`WARM_POOL_SIZE`, `WARM_POOL_MAX_LEASES`, `WARM_POOL_MAX_PER_DAY`, `WARM_POOL_LEASE_REF`, `WARM_POOL_CI_GROUP`). At startup the pool records the SHA-256 of its own `pool.py` in state and emits `pool_started`; `pool.py status` prints whether that running copy matches `main` or reports `unknown` when either hash is unavailable. Job logs are in `/root/warm-pool/logs/<job>.log`, verdict timings in `/root/warm-pool/jobs.jsonl`. The unit caps the manager at 20% of a CPU and 400 MB.

#### Upgrading a running pool to the host-named leases

`run` exits at startup unless `WARM_POOL_HOST_NAME` is set, and every new lease is labelled `ci-worker-<host>-<n>`. Exact steps on the owner box:

1. Read the live label prefix. `python3 /root/warm-pool/app/scripts/warm-pool/pool.py status` lists labels as `ci-worker-<host>-<n>`; `<host>` is the value to set. If the pool is empty, use the primary device name the leases join as.
2. Put it in the environment file, appending only when absent:
   `grep -Eq '^WARM_POOL_HOST_NAME=.+' /root/warm-pool/pool.env || echo 'WARM_POOL_HOST_NAME=<host>' >> /root/warm-pool/pool.env`
   (a bare or empty assignment does not count: `run` refuses an empty value, so test for a non-empty one)
3. For dovm, also append the lease workflow ref when absent:
   `grep -Eq '^WARM_POOL_LEASE_REF=.+' /root/warm-pool/pool.env || echo 'WARM_POOL_LEASE_REF=ci/lease-on-build-1' >> /root/warm-pool/pool.env`
4. Install the new manager code: `scripts/warm-pool/install.sh`
5. Restart the manager: `systemctl restart tunlion-warm-pool`
6. Verify: `systemctl is-active tunlion-warm-pool` says `active`,
   `journalctl -u tunlion-warm-pool -n 20 --no-pager` has no
   `run needs the primary device name`, and `pool.py status` reports the
   running copy matching `main` after the installed code is on `main`. The
   next lease requested is labelled `ci-worker-<host>-<n>`.

Changing the host value changes only new lease labels. Existing leases keep the full device key already recorded for them, and release does not use device names.

`scripts/warm-pool/bench.py KIND RUNS` measures push-to-verdict from outside: it commits one line through the GitHub contents API on a throwaway `bench/` branch (`[skip ci]`, so no final-boss runs start), polls the commit's `fast-lane` status and deletes the branch.

### Measured (2026-11-28, pool of 3 four-core leases, `main` at 1fa7b5fe7)

Push-to-verdict from outside (`bench.py`): a one-line code change committed on a fresh branch, until the commit's `fast-lane` status is final.

| change | runs | median | min | max |
|---|---:|---:|---:|---:|
| one line in `cli/src/main.rs` | 7 | 17.7 s | 16.4 s | 18.3 s |
| one line in `crates/filament-peerloop/src/lib.rs` | 7 | 29.5 s | 24.5 s | 31.0 s |
| one line in `docs/fast-test-loop.md` | 7 | 4.8 s | 3.5 s | 5.7 s |

Re-measured with the final planner (impact from `ci_impact.py`) on `main` at 2a555a96b, 5 runs each, started right after `main` had moved: cli median 21.7 s (15.2 to 45.9), peerloop 28.2 s (26.4 to 78.5), docs 4.7 s (4.0 to 4.8). The slow runs are each runner's first job after the move, which rebuilds what changed on `main` since its last checkout; later runs match the table above.

- cli: 2.5 s outside the runner (commit, poll interval, status round trip), 1 s fetch + checkout + plan, 4.4 s build, 8.5 s for the CLI's 978 unit tests.
- peerloop: the three builds run in parallel in 10 to 16 s (they share 4 cores), then the CLI unit tests (about 10 s) are the tail. Sequential builds and test runs measured 48 s; overlapping them brought it to about 26 s on the runner.
- A new lease: 1.7 to 5.8 min to a serving device, 6.6 to 14.5 min to warm three target dirs from nothing, 15 to 16 min from request to admission. A replacement is requested 35 minutes before a deadline, so this never reaches a job. In the measured window (38 jobs) no job ran on a cold target dir; the slowest builds (36 to 110 s) were commits far from the runner's last checkout (a different base, or a branch that touched peerloop right after one that did not).

### Handover options

| option | cost | verdict |
|---|---|---|
| rebuild on the new lease before admission (used) | 6.6 to 14.5 min of lease time, zero job latency, no shared storage | robust, free |
| Actions cache of the target dir | restore measured at 16 s for 3 GB, but the repo's Actions cache is at its 10 GB limit (11.7 GB in use), a 4 to 6 GB entry would evict the final boss's caches, it saves only when a lease ends at its deadline, and a fresh checkout's mtimes make cargo rebuild every workspace crate unless the checkout is pinned to the cached commit first | rejected |
| copy the target dir old lease -> new lease | leases cannot reach each other without a vouch, and relaying GBs through dvps is the heavy work dvps must not do | rejected |
| R2 sccache (rbuild) | helps only third-party crates; its credentials are rbuild's, not this repo's | not used |

### The remaining gap to ~12 s

The floor on a 4-core lease is build plus the slowest test binary: 4.4 s + 8.5 s for a CLI change, and for peerloop three parallel builds that share four cores. What would close it:

1. **An always-on box with more cores** (16+). The three builds stop contending and the CLI unit tests' 22.6 s of total test time spreads across more threads (the longest single test is 4.1 s). Expected: cli about 9 s, peerloop about 12 s, plus 2.5 s of round trips. This also removes leases, invite uses and the 15-minute warm-up.
2. **A push hook instead of polling** (a webhook to dvps): saves the 0.75 s average poll delay.
3. **Virtual time in the slow unit tests** (section 4.2): `transfer_history::tests::concurrent_process_append_preserves_both_outcomes` (4.1 s) and the `l2::h1_tests` sessions (2.0 s, 0.8 s) bound the CLI set; peerloop's `warm_identity_tests` (5.1 s, 3.0 s) bound its set.
4. **Cranelift for the workspace crates** (section 1.2: 4.2 s rebuilds) once the CLI's clap stack overflow and the crypto AVX-512 abort are handled.
