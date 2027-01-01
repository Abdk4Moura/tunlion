# Sans-IO core and deterministic tests

## Goal

Run the same decisions that production uses without sockets, daemons, disk,
an async executor, or a wall clock. Keep existing end-to-end gates and the
peerloop deterministic system tests for checking the adapters and wire paths.

## Starting points and ownership

Paths are relative to the repository. `peerloop` refers to
`crates/filament-peerloop/src`.

| Area | Where the decisions live now | What must stay outside the decision |
| --- | --- | --- |
| Link state | `peerloop/conn.rs`, `peerloop/link_manager.rs`, and `peerloop/conn/{direct,builds,stall}.rs`. The liveness lane has a pure per-generation policy in `crates/filament-proto/src/link_liveness.rs` on #1240. | The transport supplies readiness, closure, authenticated identity, and carrier-stamped ACK arrival. The driver owns the timer, cryptographic entropy, I/O, and current generation selection. |
| Access | `crates/tunlion-access/src/engine.rs` is already pure over its input objects and time. `peerloop/access_gate.rs` prepares engine inputs and still calls the shared cache and file lock. | The A lane owns the published decision snapshot. Load, verify, and publish revisions off-loop. A store becoming busy is not a new authorization input and must not stop other event processing. |
| Readiness | `peerloop/driver.rs` (`Readiness`, `ReadyWatch`), `peerloop/recv/dispatch.rs`, `peerloop/recv/dispatch/phases/ctl.rs`, and `cli/src/{status_cmd,up_logs,exec_warm}.rs`. | The B lane owns the actual control-response and identity-proof edges. Binding a socket, waiting for a marker, and writing a proof record are I/O, not proof that the daemon answered or that verification occurred. |
| Role election | `crates/filament-transport/src/net.rs` (`polite_role` and the legacy branch), `crates/filament-transport/src/direct.rs` (`answerer_for`), and SID allocation in `peerloop/l2/mux.rs`. | Handshakes and negotiated role are inputs. Do not select SID halves from roster ordering or timing. Delete legacy role branches during extraction; all deployed endpoints use the same build. |
| Pairing and join | `pake/`, `peerloop/{recv,send}/ceremony.rs`, `cli/src/{pair_cmd,lan_pair}.rs`, and invitation and auth-key handlers in `peerloop/recv/dispatch/handlers/`. | Delivery, randomness, durable writes, and user approval are effects. Keep crypto calculations and wire encoding shared; pass entropy into the ceremony through a narrow port. Timeouts and I/O loss are typed events, not peer refusals. |
| Warm-hold and redial | `peerloop/warm.rs`, `peerloop/link_manager.rs` (`warm_decide`), `peerloop/conn.rs`, and `peerloop/conn/{digest,stall}.rs`. | The liveness lane owns redial. The driver checks a generation-scoped intent at dispatch and at fallback. Presence must not resurrect an old attempt or substitute a new target for an old generation. Separate eligible intent from transport creation. |
| Presence | `peerloop/session.rs`, `peerloop/conn/digest.rs`, `peerloop/recv/dispatch/handlers/signaling.rs`, `peerloop/daemon_ctl.rs`, CLI and embedded device views. | Roster observations are hints, not successful sightings. The selected generation supplies reachability; the store and clock supply independent history. A surface renders the published result instead of running a new probe or timer. |

## State and driver seam

Use explicit events and monotonic ticks: `(state, event, now) -> (state,
actions)`. An implementation may mutate a private state through `&mut self`;
its transition cannot read time, environment, filesystem, network, or global
randomness. Use monotonic time only for intervals and a separate explicit
trusted wall-time input when access validity requires it. Drivers translate
carrier, timer, and store completions into events and execute actions after
the transition returns. Completions carry the request, process incarnation,
or link generation that created them; never infer that context from the
current roster. Clock or generation fields do not go on the wire merely for
the simulator's convenience.

The pure liveness module is the first consumer-facing seam. Allocate one
instance per generation; feed carrier arrival time to `record_ack`, then
call `advance` once per dispatch batch. Nonce delivery and expiry are separate
from identity, and a redial action may not terminate the incumbent on silence
alone. Reuse that module as-is, not a simulator copy. Reuse pure access
decisions and wait for the access owner's production snapshot seam; a fake
snapshot provider may exercise the harness but does not prove that the real
event loop stopped acquiring the lock.

## Simulator

Create a small workspace test crate that links the pure production contracts,
not the async peerloop driver. Use a single deterministic event queue ordered
by `(virtual tick, scheduling phase, insertion ordinal)`. Keep carrier
arrival and dispatch time distinct. A scenario supplies the seed, device
identities and initial configuration, and external events. The seeded
network supplies delay, loss and reordering; explicit scenario events can
partition links, crash or restart a device, and hold store publication.
Generations prevent late deliveries from changing a restarted endpoint.
No ports, work directories, environment variables, or global seeded RNG.
Bound the queue by scenario horizon and report failure with its seed and
ordered event trace. Use separate random streams for nonce and network draws
so an unrelated nonce draw cannot change which frame a scenario loses.

The existing `peerloop/sim` runs the real async engine over simulated I/O
and already provides seeded transport faults and a persisted corpus. Keep it
for integration and differential checks. The new crate is the decision-only
tier below it, not another transport emulator. Share semantic scenario
inputs where practical, not Tokio tasks or network backend types.

### First witnesses

1. **N1 control:** two intentional B restarts inside the early-death window;
   no path-drop fault. Require no strikes or cooldown and a current direct
   path at the end. Model shutdown releasing election after teardown and
   before process exit; model the observed premature replacement while the
   old incarnation still owns election. A separate seed exercises stale-SID
   redial after successful restart. Neither case explains the unreproduced
   CI `w`; keep actual process-exit lock order and control socket behavior
   covered in the real-process gate.
2. **Access lock hold:** pre-publish a grant and a cut on separate devices;
   keep the store busy for 40 virtual seconds. The owner can still execute
   the granted request, the cut device is refused, and unrelated work keeps
   moving. Replay the historical blocking-read mutant using the same inputs
   and assert its event-delivery or admission failure. Publish the next
   snapshot only after the store completes; do not model an unpublished cut
   as visible early.
3. **L3 recovery:** lose the selected primary while it carries L3 traffic,
   connect a new Up generation of the same device, then deliver late
   teardown for the old generation. The route follows the selected Up
   generation; if none is selected, recovery emits the same generation-aware
   redial intent used for other traffic, not a dial of a dead SID.

Each witness should run in under one second. A simulator-only mutant must
be named as such in reports; it is not evidence that a specific old daemon
binary follows the same schedule.

## Extraction and shared vectors

1. Establish the crate boundary and reuse #1240's liveness module. Check
   ordered challenge, ACK, identity and deadline traces from a versioned JSON
   fixture consumed by `proofs/link_manager_model.py` and Rust. Compare
   normalized states and actions at each event, not just final success.
2. Plug in generation-aware warm-hold and flap decisions through the link
   owner. Add N1 and the named stale-SID mutant. Reuse the access engine and
   access lane's snapshot contract for the second witness. Extend
   `proofs/link_manager_vectors.json` or add a new schema if its existing
   vectors cannot represent time and generation without ambiguity.
3. Extract common role input and typed ceremony outcomes (E, D), then
   readiness waiters (B) and presence projection with the lane owners.
   Carry forward existing gates until the adapters have their own coverage.
4. Keep one fixture schema owner per model. The checked-in fixtures are
   deterministic inputs with expected traces; changing the model or Rust
   side should fail conformance until both agree with the reviewed contract.

## Allowances in parallel

The audit records each allowance and its root fix, distinguishing product
budgets, intentional fault timing, and external-mirror retries from waits
that mask a root defect. The guard checks additions against merge base and
validates extant issue markers against current issue state. A marker must be
in the affected test, workflow step, or its adjacent comment; a marker in
an unrelated file does not exempt new behavior. Start with fixture tests for
detected additions, known legitimate idioms, and stale issue markers. Do not
edit the baseline to make errors disappear. A root-fix PR removes the linked
allowance and runs the original strict assertion in the same change.

## Follow-up for the device view model

Route and admission are separate facts. The selected, verified link
generation publishes its observed route as LAN, direct, relay, or unknown.
Admission through LAN discovery or the LAN listener is not proof of an
on-link path. The CLI, desktop, Android, and web render this value, rather
than a module tag or remembered address. Add a failing-first contract case:
a WAN peer admitted through the LAN listener must render as direct, not
"on the LAN". Include a truly on-link peer and a relay as controls. The
fixture must not depend on the owner's live network or devices.
