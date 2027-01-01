# The engine driver, and what is still linked out

> Status: the receive **dispatch body** is library-owned and `Core::start`
> composes a real reduced host around it. Identity/store/enrollment/roster/
> depart are library implementations; absent server/daemon endpoints are
> explicit refusals, not successes.

## What moved

`filament_peerloop::driver` now owns the engine *runtime* around a receive or
daemon dispatch, not just a cancellation latch:

- `Cancellation` — the latched, per-call stop request (unchanged).
- `Readiness` / `ReadyWatch` — a publish-once readiness edge with an awaitable
  half. The dispatch raises it after required setup; a supervisor can wait with
  a bound. A dispatch that returns without publishing reports `NotPublished`,
  never "ready".
- `Engine<T>` — spawns exactly one dispatch task, owns its `JoinHandle`, and
  exposes `ready`, `request_stop`, `stop`, `stop_within` and `wait`. `stop` /
  `wait` consume the engine and join the dispatch's own epilogue. `stop_within`
  borrows instead: on a bound expiry it returns `TimedOut` and **retains** the
  task (the `JoinHandle` is not dropped), so a caller can retry or observe it
  and must not report it stopped. `Drop` requests stop and detaches; it never
  joins.

Everything is instance-owned. There are no process globals, no signals, no
`std::process::exit`, and no child process. The runtime itself belongs to the
caller: the CLI's process runtime, or the runtime `tunlion-core` creates per
`Core` when the caller has none.

## Who uses it

- **CLI `recv` / `up`.** `cli/src/recv_cmd.rs::recv_cmd` starts the one engine
  task through `Engine::start` and awaits `Engine::wait`. The task runs the
  unchanged production dispatch `recv_run`. The CLI still owns process policy:
  signal installation (`recv_lifecycle::Signals`), the 130/143 exit codes, the
  JSON interrupt envelope, the pid/ready markers and the cleanup resources in
  `RecvCleanup`. `up_cmd` reaches the same driver; it does not have a second
  acceptor.
- **`tunlion-core`.** `Core::start` validates identity/config, takes the
  same-root `up.lock` election (the CLI daemon uses the same lock), starts
  `recv::dispatch::drive` through the same `Engine` and waits the real
  readiness edge before publishing `Running`. `Core::stop` / `stop_within`
  request stop and join its own epilogue. `Core::receive_code` reuses that same
  host/ports/identity/store and lease for one `code: Some, daemon: false,
  keep_open: false` dispatch, waits for the dispatch result (not readiness) and
  returns a per-file `ReceiveSummary`. `Core::create_code` starts the one-shot
  sender engine, waits for a real signaling `pair-create` allocation, and returns
  the claimable code while the engine keeps the socket/room and root lease
  alive; `wait_send`, `send_by_code` and `send_to_device` collect the per-file
  `SendResult`. A code registration expires on its TTL, and `stop` cancels it.
  `start_with_dispatch` remains for a Rust embedder that needs a different
  dispatch. UniFFI exposes synchronous `CoreSession::start` / `stop` /
  `receive_code` / `create_code` / `wait_send` / `send_by_code` /
  `send_to_device`; receive and send block for the transfer, so a UI caller must
  invoke them off its main thread, and no Tokio runtime crosses the boundary.

  The send side shares its actual byte engine with the CLI: `stream_one`,
  the source digest/read-failure rules, the SPAKE2 ceremony and the liveness
  sentences moved to `filament_peerloop::send`. The CLI keeps its interactive,
  fleet and argument policy; Core runs a reduced one-shot loop over the same
  `Conn`, `Session`, `Ceremony`, `filament-proto` controls and stream engine.
  Core's sender accepts regular files only in this slice (no directories,
  stdin, fleet rendezvous or resume after link loss).

  `Core` owns exactly one engine per instance, behind one mutex, with an
  explicit slot state machine:

  | slot | start allowed | `status().engine` | what it means |
  |---|---|---|---|
  | `None` | yes | `NotLinked` | nothing was ever started |
  | `Claimed` | no | `Starting` | `Core::start` claimed the Core before config/host/runtime work |
  | `Starting(engine)` | no | `Starting` | `Core::start` spawned the dispatch and is waiting for readiness |
  | `Running(engine)` | no | `Running`, or `FinishedUnjoined` once finished | the one engine; a finished task is still unjoined |
  | `Stopping` | no | `Stopping` | a stop claimed the slot and is joining |
  | `Unstopped(engine)` | no | `TimedOut` while live, `FinishedUnjoined` once finished | a stop bound expired; the task is retained and not joined |
  | `Ended(Ok)` | yes | `Stopped` | the task was joined and returned cleanly |
  | `Ended(Err)` | yes | `Failed` | the task was joined and returned an error (or panicked) |

  A start replaces only `None` / `Ended` — states where the prior task was
  actually **joined** and its outcome retrieved. While a stop is claimed
  (`Stopping`) a concurrent start and a concurrent stop both fail with
  `EngineStopping`; a bound expiry (`TimedOut`) refuses a start with
  `EngineNotStopped` until the retained task is joined. A task that finished on
  its own is `FinishedUnjoined` and refuses a start with `EngineNotJoined`: its
  `JoinHandle` still owns the `Ok`, `Err` or panic, so replacing the slot would
  discard it. `stop` / `stop_within` is what joins that handle and records
  `Stopped` or `Failed`. A stop future dropped mid-join returns the task to the
  slot as `Unstopped` via `StopClaim::drop`, so the task is never detached on
  the floor. `Stopped` is therefore only recorded after a confirmed join.

  `Core::drop` is a fallback, not a joined stop: it requests cancellation by
  dropping the engine slot, releases `up.lock`, then calls
  `shutdown_background` on the instance-owned runtime. That is non-blocking and
  safe inside another Tokio async context (dropping a `Runtime` there would
  panic); any task that has not observed cancellation is abandoned with the
  runtime. Reopening the same config directory immediately after `drop` can
  therefore race that abandoned work. Callers that need the dispatch epilogue
  use `stop` first.

## What is still linked out

`recv_run` moved to `crates/filament-peerloop/src/recv/dispatch.rs` with the
transfer/consent/file arms, the reconnect loop, cleanup and the file/event
helpers. The CLI's `recv_cmd` builds a `RecvPorts` and calls
`recv::dispatch::drive`; `up_cmd` reaches the same path.

The loop no longer names a CLI function. The remaining machine-bound sectors
arrive through grouped capability traits in `recv::ports` (their method count is
the host-effect surface, not a split target):

- `RecvIdentity` — proof/expose, cert renewal, join-key enrolment, provisional
  identity, device naming/revocation and the fleet host answers. Proof/expose,
  renewal, provisional identity, naming/revocation and the local certificate
  now live in `recv::identity::IdentityService` and `recv::store`, with an
  explicit store root, overlay-key path and log sink. Join-key enrolment lives
  in `recv::enrollment` with its own `EnrollmentState` (nonces, live burns,
  rate-limit windows) and the durable `used-invitations`/`armed` reads on the
  same explicit store. Roster verification/storage and the depart signature
  binding moved to `recv::roster` and `recv::membership`; the fleet rendezvous
  facts moved to `recv::fleet_rv::FleetService` with an explicit announce path
  and route list. The CLI forwards all of them.
- `RecvStore` — the mutating half of the devices/capability store. Its
  host-neutral implementation now lives in `recv::store`: a `DeviceStore`
  opened on an explicit root implements the whole port (device records, the
  capability store's owner-signed ops, provisional/local identity sidecars).
  The CLI constructs one on its process config directory and forwards, so there
  is one implementation rather than a callback-only wrapper.
- `RecvServers` — the process effects of the optional inbound servers. The
  forward admission protocol moved to `recv::servers::open_forward`; the CLI
  still supplies PTY/exec/sync/mount/ssh primitives through this boundary.
- `RecvDaemon` — warm links, mounts, bootstraps, reach liveness, revocation
  snapshots and the userspace proxy. The CLI implementation forwards to
  `daemon_ctl`, `revocation_live`, `wg`, `subnet_forward`, `sshd` and
  `proxy_state`.
- `RecvPrompt` — the code prompt/confirmation and raw-mode guard.

`RecvEnv` is the process snapshot the CLI resolves (name, uid, terminal
interactivity, quiet window, L2/direct posture, consent token).

`Core::start` now claims the slot before config/host/runtime work, validates
identity/config, takes the same-root `up.lock` lease, starts the real
`recv::dispatch::drive` on the Core runtime and waits its publish-once readiness
edge. The lease and `Running` are published in one engine-lock critical
section; a dispatch that publishes readiness and immediately finishes is
joined and reported as an error, never `Ok`. The reduced `tunlion-core` host composes
`DeviceStore`, `IdentityService`, `EnrollmentService`, roster/depart and a
logical `CoreHost`; PTY/exec/ssh/sync/mount/forward/warm/proxy/wireguard/sshd
endpoints are explicit named refusals. It composes the default shadow transfer
gate (legacy consent, revocation, delegated ceiling); it refuses to pretend the
authoritative capability policy is composed. Fleet is available only with the
`tunlion-core/fleet` feature; the shipped Android profile leaves it off. The
Core prompt is deliberately absent: the reduced engine is daemon-shaped, so it
never waits for a terminal; non-interactive receive still works, and a caller
that reaches a prompt gets an explicit error rather than a block or a fake
answer. `scripts/check_core_tooling_graph.py` now proves that the shipped
`tunlion-core` graph selects `filament-peerloop/dispatch` and excludes `mesh`,
`fleet`, `mount-server`, `forward-server`, the overlay and the fleet crate, on
the host and both Android targets. The sshd shell-bootstrap arm sits behind
`ssh-bootstrap`; the reduced Core refuses that open.

Next linkage work, in order:

1. Implement the real PTY/exec/ssh/sync/mount/warm/proxy/wireguard/sshd
   handlers behind the reduced profile's explicit refusals.
2. Compose the authoritative capability policy site for Core (the default
   shadow transfer gate is composed; shell/forward remain denied by name).
3. The optional `tunlion-core/fleet` feature composes
   `recv::fleet_rv::FleetService`; its owner key is the keystore user key with
   the local certificate issuer as fallback, so owner-signed fleet paths are
   not inert. Keep the feature off in the Android reduced graph.

## Verification

CI-only (no local Rust builds, tests or binding generation). The moved code has
in-memory `#[tokio::test]` coverage for latched/repeated cancellation, publish
once, readiness observed across tasks, `NotPublished` on early return, bounded
`TimedOut` that retains the task and can still join it, independent instances,
`stop` joining the dispatch epilogue, `Drop` requesting stop without joining,
and a blocked `announce` that keeps `is_ready` / `wait` unready until the
announcement returns. `tunlion-core` tests cover, deterministically
(channel-gated dispatches, no sleeps): start/stop one owned dispatch both inside
and outside an ambient runtime; dropping `Core` inside another runtime's
`block_on` after it created its own runtime (non-blocking `shutdown_background`,
no panic); refusing a start while a stop is in flight (`EngineStopping`);
refusing a concurrent stop while one is in flight; a stop bound expiry retaining
the task and refusing restart (`TimedOut` / `EngineNotStopped`) until it is
joined; a dropped stop future retaining the task via `StopClaim::drop`; a
natural `Err` and a natural panic remaining `FinishedUnjoined` and refusing
restart (`EngineNotJoined`) until `stop` joins and reports `Failed`; a dispatch
error recorded as `Failed`; the no-engine stop no-op; `Starting` until a gated
signaling stub publishes readiness, then `Running`; a second Core on the same
root refused by the `up.lock` lease and released after a joined stop; and a real
`Core::start` -> dispatch -> `stop_blocking` integration over a local signaling
stub. `Core::receive_code` coverage adds: the one-shot posture (`daemon: false`,
`keep_open: false`, no stdout sink), claim-code normalization and malformed-code
refusal before any engine/lease work, refusal while an engine is running, a real
one-shot dispatch against a local signaling stub that proves the numeric
nameplate was claimed (and the words were not sent) plus the typed
`Unreachable` deadline and lease release, `stop` cancelling a receive into
`Cancelled`, and summary construction that keeps stored and refused files.
The cross-engine gates add real bytes both ways: a CLI `send --code` into
`Core::receive_code` (`core-receive-e2e-gates.sh`), and `Core::create_code` /
`wait_send` into a normal CLI `receive <code>` (`core-send-e2e-gates.sh`), with
the inbox compared byte for byte, the summary's stored/bytes/sha256 asserted,
the sender exit checked, and the receiver/sender logs checked for the code.
The invitation gate adds a real invite-file path: a CLI owner mints an
invitation and a blank Core joins it through `Core::join_invitation`
(`core-invitation-join-gates.sh`), asserting the preview, the stored
transfer-only ceiling, the local certificate/name and the owner's record.
Android keeps the reduced `filament-peerloop` profile: no
`mount-server`, `forward-server`, `mesh` or `fleet` sectors compile into the
core library, and the graph gate fails if they do. The shipped Android CLI is
built with the explicit reduced profile (`--no-default-features --features
mesh,mount-server`); its job asserts the resolved feature graph excludes the
opt-in server backends (`forward-server`, `pty-server`, `exec-server`), so a
`pty-open` there is answered with a named "not available in this build" close.

## Instance-owned peer-loop hosts

`filament-peerloop` no longer installs or looks up a process host. Each `Conn`
already owns an `Arc<dyn HostServices>`; its L2 muxes now receive clones of that
same host. Independent connections can therefore retain independent hosts in
one process, without first-install-wins sharing.

### Constructor migration

- `Mux::new(transport)` becomes `Mux::new(transport, host)`.
- `Mux::with_host(transport, host)` remains an equivalent explicit constructor.
- `host::install_process_host` and `host::process_host` are removed.
- For intentionally inert behavior, pass `Arc::new(host::NoHost)` explicitly.
  There is no missing-host fallback. The one-argument constructor is covered by
  a compile-fail doctest.

Receiver and daemon-control mux construction uses `conn.host.clone()`. Standalone
CLI commands inject the existing `host_impl::cli_host()` adapter at their command
composition boundary. Nothing in the library imports CLI or platform services.
An Android/in-process embedder supplies its own host, not a spawned CLI.

Regression tests exercise simultaneous muxes with distinct dial refusals and
live-session cut reasons, plus an explicit inert mux that cannot inherit either
host. Existing routing, stream-cap, collision, teardown and inert-dial tests keep
their behavior, with explicit inert hosts.

### Remaining globals and next seam

This removes host ownership globals in `filament-peerloop`, not every global in
the dependency graph. `filament-transport::hooks` still has process-wide logging,
network/interface, settings, membership and config-path callbacks; transport
address caches and CLI-owned config/capability state also remain unchanged.
Those are separate isolation seams, not substitutes for a mux's host. Full
transport/config isolation needs a subsequent bounded slice; this change does
not claim all transport behavior is instance-isolated.

Validation is CI-only: no local Rust builds, tests or binding generation.

## Receive invocation cancellation (first lifecycle seam)

> Follow-up: the cancellation latch and the readiness edge are now the
> library-owned `filament_peerloop::driver` runtime (`Engine` / `Readiness` /
> `ReadyWatch`), and the CLI `recv_cmd` runs its dispatch through it. See
> `docs/design/engine-driver.md`. The history below is kept because the cleanup limits
> it records are still current.

This slice uses the existing `main -> dispatch -> up_logs::up_cmd -> recv_cmd`
driver (also used by one-shot receive). It does not link a second driver. The
later Core composition runs the same `recv::dispatch::drive` behind
`Core::start`; this document records the cancellation seam.

### Boundary implemented

- `filament_peerloop::driver::Cancellation` is a cloneable, latched **per-call**
  input. Repeated requests are harmless; dropping a handle does not request stop.
  There is no process-global cancellation state. A biased outer race stops the
  inline future even when its transport await or event receiver is pending.
- `recv_cmd` is the process adapter. It installs invocation-owned signal listeners
  before network startup and retains the existing signal-specific 130/143 exit,
  JSON interrupt envelope, and emergency watchdog policy. Patient connect no
  longer installs its own Ctrl-C/exit path. Send/pair policy is unchanged.
- `recv_driver` accepts that explicit cancellation input. Its `recv_run` body
  retains the protocol handlers and existing command arguments. Cancellation,
  ordinary return and error all reach `RecvCleanup::finish` before returning a
  `DriverOutcome`. Compatibility `Ev::Interrupted` also requests the same latch;
  OS signals do not depend on draining the event queue.
- State, Conn, the current signaling client (including after reconnect), the
  control-listener task, and the daemon stall observer are retained outside the
  cancellable future. Cleanup aborts **and joins** the control listener, makes a
  best-effort bounded stop of the stall observer before the potentially slow
  flush, flushes admitted receive entries using the existing best-effort partial
  parking, closes links, yields for close frames, and bounds signaling disconnect
  to one second. The driver's local TTY guard restores the terminal when the
  future is dropped. CLI signal exit removes daemon pid/ready markers; ordinary
  daemon return retains up_cmd's cleanup.

Return proves completion of **this epilogue**, not a fully stopped engine. The
caller must await the driver; arbitrarily dropping its supervisor is not an
async cleanup API. Panics and an outer drop of `recv_driver` do not run
`RecvCleanup::finish`; the watchdog still disconnect-wakes itself, but nothing
joins it and the sink stays alive until the observer returns.

### The stall observer has an explicit owner

`cli/src/recv_lifecycle.rs::LoopWatchdog` replaces the process-global
`loop_watchdog` module in `cli/src/recv_cmd.rs`. The heartbeat, `Once` latch and
forever thread are gone. This PR owns **one watchdog OS thread and its stop
handle**, not a receive-driver task: `RecvCleanup` owns the observer, `recv_run`
starts it on the first daemon tick, and the cleanup epilogue attempts to stop it
**before** `flush_inflight`. That ordering matters: the loop intentionally stops
turning while cleanup runs, so the old forever thread could report a false
"event loop stalled" during a slow flush and retained the first invocation's
`LogSink` for the process lifetime.

Stopping drops a wake channel (a sleeping observer wakes immediately) and makes
one `spawn_blocking` join attempt with a one-second bound. The outcome is
explicit:

- `NotStarted`: no thread or waiter existed.
- `Joined`: the observer thread was joined; its sink reference is released.
- `Detached`: the bound expired (or the waiter could not run). The observer and
  the `spawn_blocking` waiter are left to finish on their own. The observer keeps
  the sink `Arc` alive and the waiter stays registered until the observer exits.
  Repeated `stop` returns `Detached` and registers no second waiter.

`Drop` disconnects the wake channel and drops both handles without joining. A
panic, or an outer drop that bypasses `RecvCleanup::finish`, therefore does not
stop or join the observer synchronously.

### Readiness is deliberately NOT migrated

The only readiness change is that the existing Unix control-listener wait now
distinguishes success, sender drop, and timeout; neither failure announces up.
This is **control-listener readiness only**, not engine/dispatch readiness.

The existing daemon console banner still precedes Conn/sector initialization;
sdnotify and `up.ready` still precede awaited mount restoration. No new engine
ready channel or claim is made. The next small migration must choose one
dispatch-ready edge after required setup, move all three CLI advertisements to
consume it, and move optional restoration after dispatch (or explicitly bound
it). Only then should a readiness input/result be exposed for the driver.

### Remaining process ownership / limits

- stdin is a CLI-owned OS thread: `RecvCleanup::finish` stops and joins it.
  Windows reports `Joined` or a named `Detached`; a join timeout retains the
  reader thread and handle, and console-mode restoration happens when that
  retained reader exits. Interactive prompts and TTY restoration perform
  synchronous process I/O; the outer async race cannot preempt a synchronous
  blocking call.
- The CLI force-exit watchdog remains a detached Tokio task and can bypass a
  stuck cleanup after its grace. It does not prove an OS-thread deadline during
  scheduler starvation. The receive adapter no longer uses LAST_SIGNAL; other
  commands keep their existing process-global signal policy.
- `cli/src/recv_cmd.rs::recv_run`'s daemon-only
  `#[cfg(l3)]` auto-proxy `tokio::spawn(l2::proxy_serve(...))` (inside the
  userspace-L3 branch) is still detached. It owns the bound SOCKS listener and
  the `proxy_state` record; `l2::proxy_serve` in `cli/src/l2.rs` then spawns
  per-connection handlers and an optional HTTP listener that are not owned by
  the invocation. Cancellation currently leaves all of them to process exit.
- The short-lived spawns inside the loop (identity-hold timers, deferred
  re-injection, the route-label observer) are still fire-and-forget; they hold
  `Arc`s for up to `PROVEN_CHALLENGE_DEADLINE`, not OS resources.
- Config hooks, consent tokens, pid/ready markers, systemd notifications and
  presentation are still CLI/process concerns. This driver is **not embeddable**
  merely with NoHost.
- Control connection children, signaling mapping/read pumps (including during
  cancelled connect), session pumps, retry/transport reader tasks, mux/sector
  resources and asynchronous peer-close work are not comprehensively collected
  or joined. Joining the listener proves its future/listener is dropped, not
  that every already accepted control connection has terminated.
- Existing blocking writes are not first awaited by `flush_inflight`. Parking
  partials is not a durability barrier or proof that all writers stopped.
  Cleanup itself is not cancellable and flush has no new deadline. There is no
  shutdown-timeout/no-thread guarantee or safe restart promise at this seam.

Next ownership step: collect these producers/resources and admitted writes into
an explicit invocation task/resource owner, settle pending requests, then join
them before claiming Stopped or releasing a future engine lease. Audit remaining
instance-sensitive transport globals before claiming concurrent engine isolation.
Runtime ownership, Core linkage, stop/FFI state and Android composition remain
later work; Android must not launch the CLI as its engine.

### Verification scope

Focused in-memory tests cover latched/repeated cancellation, pre-poll precedence,
two independently cancelled/returning invocations, cancellation while awaiting
work, ordinary errors, task-destructor completion before return, and control
readiness success/drop/timeout. The watchdog tests cover a normal bounded
stop/join, repeated stop without a second waiter, a late tick after stop not
restarting the observer, the never-started case, `Drop` waking a blocked
observer without joining it, and a deterministic timeout/detach where the sink
is retained until release. Cleanup tests assert the production order
(`watchdog` before task destructors and `flush`) and that the cancellation
return path then joins a started watchdog and releases its sink. CLI tests call
the real receive return seam for pre-cancellation and validation failure without
filesystem/network setup or process exit. These are not integration proof of
all-resource shutdown.

Existing Test CI collects the CLI and filament-peerloop tests and retains daemon
stop, command/receive, cross-platform and Core gates. No local Rust build, test,
or binding generation was used for this change. This slice is independent of
the host-ownership PR #501: it changes neither HostServices, muxes nor Conn
constructors/public callers.
