# Tunlion establishment proof

An exhaustive, re-runnable correctness check for the peer-to-peer
connection-establishment protocol. Run it:

```
python3 establishment_model.py        # N=2 and N=3, both tiers
python3 establishment_model.py 2      # only the 2-peer runs
```

It explores the **entire** reachable state space of a faithful model and
verifies, for N peers:

| Tier | Assumptions | What is proven |
|---|---|---|
| **0 GoodNet** | reliable bounded delivery, no spurious disconnect, connectivity exists (ICE finds a path), fair scheduling | no invalid state; no deadlock; CONNECTED always reachable; clean-FAIL **never** reached |
| **1 DegradedNet** | GoodNet **minus** reliability: up to K network faults (lost signals, unclean disconnect, black-holed link, peer supersede) | invariants still hold in every state; **no deadlock at any point** (a timer always rescues a wait); every trajectory reaches a terminal in bounded steps; and once faults stop the system **self-heals to CONNECTED** instead of stalling at FAIL |

Exhaustive over a bounded model is a *definitive* result for that bound: the
checker finds **every** stuck/invalid state, not just one we tripped over. This
is the same class of technique as TLA+/TLC or Spin, written as a self-contained
explicit-state checker so it has no external dependencies and is fully auditable.

## Latest result

```
GoodNet  N=2  -> PROVEN (4 states)        GoodNet  N=3  -> PROVEN (64 states)
Degraded N=2  -> PROVEN (K=1,2,3)         Degraded N=3  -> PROVEN (K=1: 4544, K=2: 66976 states)
```
0 invariant violations, 0 deadlocks, 0 unreachable-terminal states, 0 post-fault
states that can't self-heal — in all runs.

## Companion: the transport-lifecycle proof

`establishment_model.py` proves the **signaling** protocol (offer → answer → ICE
→ CONNECTED). Its sibling, `transport_lifecycle_model.py`, proves the **data
plane** that begins once a pair is CONNECTED: carrying a file over a transport,
confirming whole-file delivery, tearing the transport down, and reusing it for a
second transfer. Run it:

```
python3 transport_lifecycle_model.py
```

Every bug in the multi-stream throughput push (a dead-link **corpse** that blocks
its own re-dial; a **lost delivery-ack** from a premature QUIC close; a
**both-answerer role** that dials nothing) lived in the gap *between* the
establishment model and the liveness classifier — each assumed the other owned a
transport-less-but-established link. This model closes that gap. It encodes the
three fixes as independent booleans and checks all 2³ combinations, proving:

- **GoodNet** (perfect DO↔DO link): correct **⟺ `role ∧ (teardown ∨ guard)`** —
  verified on all 8 combos. Each conjunct is necessary; together sufficient.
- **Degraded** (real mid-transfer drops): the liveness-aware re-dial (`guard`)
  becomes *independently* necessary; all fixes on → self-heals in bounded steps.

The design write-up is [`docs/transport-lifecycle-state-machine.md`](../docs/transport-lifecycle-state-machine.md).

## Companion: the transport-upgrade proof

`transport_upgrade_model.py` covers the layer the other two structurally cannot
see. Both of them model a **single** transport slot, so the upgrade — two paths,
one destroyed in order to try the other — is not representable in either. They
stayed green through every defect below, and a clean run from an instrument that
cannot represent the fault is not evidence.

After the PAKE ceremony the code dropped the authenticated WebRTC link and raced a
direct-QUIC dial ("Option A"). Main now runs the model's `PATHSET` design instead
(make-before-break: the WebRTC link keeps serving and hands over to QUIC at a frame
boundary, CONTRACT.md "Post-PAKE promotion"), and the model's gate pins that: it
fails if a promotion teardown grows back in `start_direct_inner`. Six separate fixes over three days were each a way
of making the resulting gap smaller: reordering `establish()`, carrying
`expected_secret` across the rebuild, `DirectIntent::Promote`, the
`direct_pending` removal that precedes a `bind_endpoint` failure, sync-digest
roster reconciliation, and the macOS regression. They are one defect. This model
makes it a state predicate:

> **I-GAP** — no live path, and no armed successor.

It checks three designs (`EAGER` = main, `LATE` = the promote-intent branches,
`PATHSET` = build-alongside-then-promote) across 2⁴ environments, and refuses to
report anything until it first reproduces the four outcomes CI actually produced
on 2026-08-03. Results:

- **T3/T4** `PATHSET` dominates **only** when the post-PAKE link can attach a data
  plane on its own. While it cannot, destroying the link is the *only* route to a
  live transport, so `PATHSET` is clean in 0/8 against `EAGER`'s 4/8. The obvious
  first-principles redesign would be **strictly worse than main** if adopted
  first. Data-plane attachment must be fixed *before* the redesign.
- **T5** `LATE` (1/8) is strictly worse than `EAGER` (4/8) under the same
  condition, which is the regression PRs #78/#79 shipped, derived rather than
  guessed from a red check.
- **T6** roster reconciliation is **load-bearing**: all four environments where
  `EAGER` breaks have it off. It must not be removed. Given the `D_BURNT`
  correction it is also the only thing standing between a failed fallback attempt
  and I-GAP, so it is *more* load-bearing than the first version of this model
  said, not less.

Two corrections from `claude-advisor` are folded in, and both made `main` look
worse rather than better. `D_FAILED` buys exactly **one fallible, unretried**
recovery attempt (`main.rs:7608` logs the `establish()` failure and moves on),
not an armed successor, so a `D_BURNT` state was added; and a pending can be
**cancelled** rather than expired by the `link_dead` branch, which reaches the
same gap by a second route. Together they cost `EAGER` an environment (5/8 → 4/8)
and `LATE` one (2/8 → 1/8).

`ctrl_carries` — *can a transfer **complete** over the post-PAKE link without that
link first being destroyed and rebuilt?* — is a free parameter rather than an
assumption. Gate 0 derives it: `False` is the only value reproducing all four
observed outcomes (2/4 with it `True`). Four points against one free bit is a fit
as much as a derivation, so the falsification test carried the weight, and it has
now **run**: the green `main` macOS artifact (run 30825113095, job 91724637129)
shows the drop at `main.rs:10871`, ICE closing, a second gather on a new host
port, and sha256 delivery success only *after* the rebuild. The green path rides
a rebuilt link. Confirmed by artifact, not by fit.

The definition is deliberately **observational**. Two readings still fit and this
model does not distinguish them: (A) the retained link genuinely cannot carry
data, or (B) the link is fine and the sender never progresses because it waits on
a transition only a rebuild emits. They imply different fixes, so nothing here
should be read as asserting A. The discriminator is whether the sender ever
*attempted* to send file data on the retained link.

All of these proofs are required CI gates (`.github/workflows/proof.yml`).

## Companion: the stall-ladder model

`stall_ladder_model.py` models the five-rung correction ladder with transience,
failure type, and discarded recovery state as explicit inputs. Gate 0 first
reproduces the observed #31, #50, and #38 outcomes: five attempts, 75 seconds,
and no ladder recovery. The observations alone cannot distinguish a persistent
condition from a transient condition whose required state the teardown
discarded. It then shows the boundary: a transient condition can recover on a
later rung only when the state that rung needs was retained. #50 directly shows
state destruction, but whether its ICE condition was transient remains
unmeasured; #38's later roster recovery is external and is not credited to the
ladder.

The model sweeps transient windows of 0.5, 1, 2, 3, and 5+ rungs against both
 fail-fast and preserve-state candidates, with retention boundedness explicit.
It reports their divergence band and requires the separating measurement to
instrument the ICE condition and conntrack state directly, never file arrival.

The retention precondition is a code question before it is a network question:

| State a preserve-state rung would hold | Bound status | Cost / open question |
|---|---|---|
| WebRTC peer and ICE/DTLS sockets | BOUNDABLE | Holding a peer/socket for one rung costs roughly 15 seconds of resources; a lifetime policy does not exist today |
| NAT mapping and conntrack state | NOT OURS TO BOUND | Host defaults are `nf_conntrack_udp_timeout=30s` and `nf_conntrack_udp_timeout_stream=120s`; the five-rung ladder is 75s. The #50 dumps showed `[UNREPLIED]` entries, which use the shorter timeout, so the kernel can expire the state before the ladder finishes. The app can send traffic but cannot set the entry's lifetime. |
| QUIC transport file descriptor and UDP port | BOUNDABLE | One descriptor/port per retained transport for at most one rung; count is bounded per link and configured worker count, but the lifetime policy does not exist today |
| `direct_pending` expiry | BOUNDED TODAY | Pending state already has an expiry path |
| `buffered_offers` / `deferred_left` entries | BOUNDABLE | Per-peer entries are small, but a global retention ceiling would need to be designed |
| Active link slot | BOUNDABLE | Count one per peer; lifetime still follows the retained transport |

The host check also showed live UDP entries in both states: `[UNREPLIED]` and
`[ASSURED]`. That matters because only the latter has the longer stream timeout;
the relevant #50 entries were `[UNREPLIED]`. This is evidence that conntrack is
not ours to bound for the ICE case, not evidence that every NAT flow expires in
30 seconds. The exact arithmetic from this host's operator-configurable kernel
defaults is decisive for the observed case:

```
nf_conntrack_udp_timeout          30s   (UNREPLIED)
nf_conntrack_udp_timeout_stream  120s   (ASSURED)
ladder                            5 x 15s = 75s
#50's observed entries            [UNREPLIED]
```

An `UNREPLIED` entry expires at 30 seconds, so it is gone before rung 3 of a
75-second ladder. An entry only earns the 120-second `ASSURED` timeout by
receiving a reply; #50's defining failure was that no reply arrived. The entry
therefore cannot be promoted and expires mid-ladder by construction. The
failure that prevents the reply is also what prevents the state surviving long
enough for the retries to use it.

This closes the ICE/conntrack half of #63: bounded preserve-state cannot retain
that kernel-owned state, so fail-fast or a fundamentally different approach is
what remains and the expensive condition measurement is unnecessary there. It
does not close the QUIC fd/port case, where state is ours and a bound is
constructible, nor #31's transport-level data-freeze case, which is not
conntrack. The sysctl values are from this host and an operator can change them;
the arithmetic must be recalculated for a deployment with different defaults.

If retention cannot be bounded, naive preserve-state without an explicit
lifetime bound is unsafe and fail-fast wins for that design. A bounded
preserve-state variant remains live: the sweep says the candidates diverge
across the full 0.5-5 rung range, so condition instrumentation remains worth
taking. This is an inventory only; it does not implement state preservation.

Gate 0 also reads `MAX_ATTEMPTS` from anywhere under `cli/src` (shared_defs.rs
since the 2026-09-12 decomposition) and `WATCHDOG_SECS` from
`crates/filament-transport/src/net.rs` (moved out of `cli/src` on 2026-08-27);
a source change fails the model until its calibration is
explicitly redone.

Run it with:

```
python3 stall_ladder_model.py
```

## The properties

- **I1 glare-freedom** (safety, structural): of any pair the lexically-lesser
  uid is the sole OFFERER. `polite_role` is a strict total order, so exactly one
  side offers — glare can't deadlock. (net.rs:1002; webrtc.js:314; CONTRACT.md:66)
- **I2 no half-open** (safety): never one endpoint READY while the other has
  given up (FAIL) or never started (IDLE).
- **No deadlock** (safety): every non-terminal state has an enabled transition —
  a watchdog/grace/stall timer always exists to break a wait. This is *the*
  "never stuck at any point in time" guarantee.
- **Liveness AG-EF**: from every reachable state a terminal is reachable (no
  stuck SCC). GoodNet's terminal is always CONNECTED; Degraded's is CONNECTED or
  an honest clean FAIL, and post-fault states can always still reach CONNECTED.
- **Bounded recovery**: the BFS depth (`depth<=`) is a finite upper bound on
  steps-to-settle — recovery per fault is bounded, never open-ended.

## State <-> code mapping (faithfulness)

The model is extracted from the deployed code; this is the weak link of any such
proof, so it is spelled out. Both clients implement the same protocol
(cross-impl parity is test-pinned), so one canonical FSM models both.

| Model element | Rust (`cli/src/`) | Web (`frontend/src/`) |
|---|---|---|
| role = polite_role total order | `net.rs:1002` | `lib/webrtc.js:314` |
| OFFERER creates offer; ANSWERER waits | `net.rs:1118-1145` | `webrtc.js:451-462,517` |
| glare: impolite ignores / polite rebuilds-or-rolls-back | `net.rs:1233-1252`, `main.rs:4043-4058` | `webrtc.js:540-553` |
| deliver offer -> answer | `net.rs:1254-1281` | `webrtc.js:547-553` |
| deliver answer -> connected (ICE succeeds, A4) | `net.rs:1247-1264` | `webrtc.js:468-471,653` |
| establishment watchdog (15s) -> retry/FAIL | `net.rs:48`, `main.rs:3101` (MAX_ATTEMPTS=3) | `webrtc.js:524`, `useTunlion.js:471` (cap 2) |
| disconnect grace (6s) -> retry/FAIL | `main.rs:3870` GraceExpired | `webrtc.js:499-505` |
| stall ladder: repair -> relay (once) -> clean FAIL | `main.rs:3284` correct_stall (STALL_MAX_REPAIRS=5) | `stall.js`, `recovery.js:22-27` |
| supersede on reconnect (same uid, new sid) | `main.rs:2534-2563` | `useTunlion.js:292-308` |
| self-heal from FAIL (known-peer / re-pair) | C12 channels, `subscribe` | `lib/devices.js`, digest reconcile |
| fault: lost signal | (network) | (network) |
| fault: black-holed link (the zombie) | the verify-before-accept fix, beta.23 | n/a |

## Honest boundary

This proves the **signaling + establishment logic** as abstracted here. It does
**not** prove WebRTC's own ICE/DTLS stack or the OS network — those are
assumption A4 ("a path exists" = what "good internet" means). It checks bounded
N and a bounded fault budget. The model is hand-extracted, not mechanically
generated from the code, so the mapping table above is the thing to keep honest
as the code changes.

The payoff is the clean separation the whack-a-mole was missing: **every failure
mode we have chased (zombie links, ghost presence, the 15s stall) is a violation
of a Tier-1 assumption — a real network fault — and Tier-1 proves each one
recovers in bounded time. There is no GoodNet failure.** New protocol changes
should update the model + mapping first, re-run this, and stay green.

## Companion: the fleet auto-mesh proof

`fleet_automesh_model.py` model-checks auto-mesh on the access objects
(`docs/design-access.md` sections 2, 5, 6 and 14): every device enrolled with
owner proof links with every other one. Membership is `Enrol`, `Remove` and
`Freeze` objects signed by owner credentials (a rank-2 passkey and a rank-1
key held on the mac), spread by gossip between linked devices, with removal
"keep" re-signing at rank 2. Whether a device counts as enrolled is asked of
`access_model.py`'s reference engine (`Engine.owner_enrolled`) over the
objects each device holds; this model adds lagging per-device views, gossip,
a sweep that runs as its own step after an insert, links that open only when
both ends' engines enrol the other, and churn. Run it:

```
python3 fleet_automesh_model.py         # PR tiers plus the mutation controls
python3 fleet_automesh_model.py 2       # only the thief and spite tiers
python3 fleet_automesh_model.py 3       # only Thief N=3 (atomic sweep, about 840 MB)
python3 fleet_automesh_model.py m       # only the mutation controls
python3 fleet_automesh_model.py --full  # nightly tier (proof.yml fleet-automesh-full)
```

| Tier | Assumptions | What is proven |
|---|---|---|
| **0 GoodNet** | every device online, nothing frozen or removed | N=4: convergence to a full mesh under every join / discover / gossip / sweep interleaving (N=2 and N=3 are smoke runs) |
| **1 Degraded** | Freeze and Remove by the owner, gossip lag, removal keep, offline/online churn | S1-S4 below, and no trap: every honest device that was not frozen or removed ends enrolled and meshed, so a keep takes effect |
| **2 Thief** | the mac's key enrols the thief's device directly or through a rank-1 key it adds, signs a spite Freeze or Remove, a forged Enrol is injected; the owner freezes the mac | admission needs a credential-signed Enrol (S1); once a device holds the mac's Freeze, nothing enrolled through the mac's key keeps a link (S4); spite cuts lapse and the fleet reconverges |
| **2 Spite** | the same thief without its own device, against a third honest device (N=3) | a device that learns of its own spite Freeze or Remove is back once the owner freezes the mac |
| **3 Thief N=3** | the thief's own device and a third honest device, the sweep inside the insert (atomic) | x1 and pop both enrolled through okmac: pop is kept, x1 is not |

Safety: S1 admission needs a credential-signed Enrol; S3 a device with no
store admits no one; S4 a held rank-2 Freeze or Remove closes the link,
including the cascade; S2 a link is kept only while the holder's engine
enrols the peer. S2 and S4 hold once a device's sweep has run. Liveness is
backward reachability: **no** reachable state is a trap.

### Latest result

```
GoodNet  N=2 -> 2 (smoke)   N=3 -> 50 (smoke)   N=4 -> 3778
Degraded N=3 cuts=1 churn -> 5752   N=3 cuts=2 churn -> 35592
Thief    N=2 cuts=1 churn -> 10664  N=2 cuts=2 churn -> 27032
Spite    N=3 cuts=1 churn -> 22088  N=3 cuts=2 -> 14010
Thief    N=3 cuts=1 atomic -> 75313  N=3 cuts=2 atomic -> 164842
```

0 safety violations, 0 trap states. Tiers 0 to 2 and the mutants: about 8 s
and 130 MB. Tier 3: about 12 s and 840 MB (run by CI, too large for dvps).

`--full` (nightly job `fleet-automesh-full`), measured on a 16 GB lease:

```
Degraded N=4 cuts=1 -> 525684 (35 s with the rest, 3.1 GB peak)
Spite    N=3 cuts=2 churn -> 56040
mutant sweep-named-only at N=4 -> caught (S4)
```

Degraded N=4 with churn, and Thief N=3 with the separate sweep step, each pass
2,500,000 states (over 11 GB) and are not run anywhere.

### Negative controls (why a green run means something)

The mutation controls run in CI with the model, and each must FAIL:

| mutant | what it changes | caught by |
|---|---|---|
| `any-signer` | an Enrol counts whoever signed it | S4, thief tier |
| `no-cascade` | an Enrol by a frozen device's key still counts | S4, thief tier |
| `no-sweep` | objects are stored, links are kept | S4 |
| `sweep-named-only` | the sweep drops only devices a Freeze or Remove names | S4 (the cascade) |
| `one-sided` | a link opens when only one end admits | S4 |
| `open-no-store` | a device with no store admits anyone | S3 |
| `hello-objects` | admission also reads the objects the peer presents | S1, thief tier |
| `join-enrol-only` | the joiner gets its own Enrol, not the store | no convergence |
| `keep-rank1` | removal keep re-signs with the mac's rank-1 key | a trap |
| `self-lapsed-refuses` | a device its own objects no longer enrol links with no one | a trap (Degraded, and on the spite path) |

`sweep-named-only` is what `access_store::all_cut_devices` does today: it
lists only devices a Freeze or Remove names, so a device enrolled only by a
key held on a frozen device keeps its link. The step 4 sweep must drop every
peer the engine no longer counts as enrolled.

`fleet_automesh_v1_model.py` is the previous model of the roster v1 and
DeviceCert v1 admission that still ships (`fleet::verify_hello`,
`DeviceStore::sibling_admissible`), kept unchanged as a gate until step 4
deletes that code.

## Companion: signed-object delivery after a code ceremony

`identity_expose_model.py` checks the hand-over of the signed object a code
ceremony exists for: the `Enrol` (with the sealed store) that `tl join <code>`
receives, and the `Pair` each side of `tl pair` hands the other. Sender A,
receiver B; the relay loses up to F frames and reorders the rest; A sends at
most R copies before its deadline; and one frame may be injected: a stale
acknowledgement, or a candidate object written as `access_model.py` objects
(an Enrol signed by no credential, an Enrol by a rank-1 key whose device is
frozen, an Enrol of another device, a bundle from another mesh, an expired
Enrol, an ended mesh, a key join without an enrolment, a Pair signed by
another key, a Pair naming another device). The receiver's check asks the
engine: a bundle is kept when its genesis is the one the code named and
`Engine(bundle).owner_enrolled(self)`; a Pair when `intro_until(peer, self)` is
live. Proven for each kind, F in 0..R and every injection: no side reports
success unless B holds the genuine object (P1); no deadlock (P2); GoodNet ends
with both OK (P3); with F < R the object always lands and A fails only when a
copy was lost while B lingered (P4); B never keeps or acknowledges an injected
object, and an injection never changes an outcome (P5); total loss is
reachable and fails both sides (P6).

Mutants that must be caught: send-once, ok-without-ack, no-wait, ack-once,
no-linger, no-promise, ack-unbound, no-signer-check (today's presence-only
`store_has_enrol`), no-subject-check, no-genesis-check, ignore-until,
member-until. 49,674 states, about 7 s and 20 MB.

| model | code |
|---|---|
| enrol delivery | `add --for device` / `join` in cli/src/pair_cmd.rs (`seal_mesh_enrol_grant`, `enrol-grant`, `enrol-ack`, `replace_from_join_bundle`); the former `owner accept-join` flow is deleted |
| re-send, linger, acknowledgement | today: `ExposeExchange` in crates/filament-peerloop/src/expose.rs, `linger_answering_expose`, for the v1 certificate that step 4 deletes |

Today's accept-join sends the bundle once, waits 5 s for an acknowledgement
that names no object and is counted from any sender, reports success either
way, and the joiner leaves at once and checks only that an Enrol naming it is
present: mutants `send-once`, `ok-without-ack`, `ack-unbound`, `no-linger`
and `no-signer-check`. Step 4 brings it to the model.

`identity_expose_v1_model.py` is the previous model of the v1 certificate's
`identity-expose` exchange, including the version mix and the
non-acknowledging path the browser takes today (mutant `ack-to-old`), kept
unchanged as a gate until step 4 deletes that code.

Boundary: the deadline is a copy count, not a clock; the linger's quiet timer is
modelled as firing only after a copy was lost during it.

## Companion: the bootstrap card reference codec

`card_vectors.py` is not a model checker; it is the other kind of evidence.
The bootstrap card (`fc1`, specified in [`CONTRACT.md`](../CONTRACT.md)) is a
signed structure, so its correctness lives in BYTES: "deterministic CBOR,
sorted keys, shortest ints" is the wire, not a style note, and a spec precise
enough to read is not automatically precise enough to implement twice. This
file implements the card a second time in pure Python (a minimal deterministic
CBOR encoder, the `fdf1` overlay derivation, and the contract's six-step verify
order) and emits `card_vectors.json` so the Rust implementation has fixtures to
agree with rather than a paragraph to interpret. Run it:

```
python3 card_vectors.py           # self-check, then write card_vectors.json
python3 card_vectors.py --check   # self-check and fail on drift (the CI gate)
```

The vectors are two accepted cards (public and private) and one per refusal in
the contract: tampered field, expired, wrong derivation, unknown version, psk
in a public card, oversized endpoint list. Each refusal vector asserts the
SPECIFIC reason, which is what makes them worth having: a refusal that starts
happening for a different reason than the contract gives has drifted even
though the test still says "refused". Ed25519 comes from `cryptography` when it
is installed; without it the script falls back to a loudly marked placeholder
backend and stamps `signature_backend` in the JSON, so structure vectors stay
usable and nobody mistakes a placeholder for a crypto fixture. Runtime is under
a tenth of a second.

## Companion: the access objects reference codec

`object_vectors.py` does for the signed access objects (design-access.md
sections 6, 14 and 18) what `card_vectors.py` does for the card: a second,
pure-Python encoder for the object envelope and every body, the store's verify
path, the history hash chain and the gossip set fingerprint. It writes
`object_vectors.json`: one signed object per kind (35 in all), 20 refusals each
with its specific reason (malformed, noncanonical, version, signature,
unknown-signer, signer-not-allowed, unknown-authkey, redeem-proof,
batch-credential), the history heads, and the set and bucket fingerprints.
`crates/tunlion-objects/tests/vectors.rs` replays them byte for byte and builds
a sample of the objects from typed Rust values to the same bytes. It needs
`cryptography` (real Ed25519 only; there is no placeholder backend).

```
python3 object_vectors.py           # self-check, then write object_vectors.json
python3 object_vectors.py --check   # self-check and fail on drift (the CI gate)
```

## Companion: the access model (design, not yet implemented)

`access_model.py` is the reference for the access rules in
`docs/design-access.md` (CONTRACT.md "Access model"). `Engine.decide` is the
reference decision (with a reason); the checks are invariants stated from the
rules and ground truth: per-decision invariants over seeded random scenarios,
an adversarial enumeration of everything a thief on a stolen primary device can
sign (with the rank-2 passkey in the Mac security chip, or a rank-1 key), and
exhaustive checks of the owner-shell allowance, stolen-key enrolments, auth-key
redemptions, batches, requests,
history chains and the stateful per-peer inbound filter. Every mutant must fail.
`Engine.grant_until` (when an allow by grant or exception ends, for a
time-bound credential such as an ssh certificate) and
`Engine.route_prefix_rank` (the owner rank behind a route another device
advertised, 0 for none) are checked against `decide`: GRANTUNTIL (an end is
named exactly when decide allows by grant or exception, the allow holds up to
it and not at it) and ROUTEPREFIX (a prefix has a rank only when every routable
address in it is allowed). `Engine.route_prefixes_on` (what a router serves)
counts grants by the same rule, `live_route_rank`: SERVE (a router serves a
prefix only while its owner grant, the introduction it was made under and the
mesh are all live, and serves every prefix a subject may install through it).
`access_vectors.json` samples every decision reason, with its end, and
route-prefix ranks and served prefixes for the Rust replay.

```
python3 access_model.py                      # all checks, vector drift check
python3 access_model.py --self-test          # also: every mutant must fail (nightly)
python3 access_model.py --fast --self-test   # the pull-request tier (seconds)
python3 access_model.py --vectors > access_vectors.json
python3 access_model.py --request-route-vectors > request_route_vectors.json
```

`request_route_vectors.json` is the one request model's routing table (the
REQ-* section), generated by the model; it is never edited by hand. It is in the
tree (13,440 rows: the device verbs, and the route and exit asks): regenerate it with the flag above and commit it whenever the
model changes, because both tiers stop at its drift check ("stale or missing").
The engine's replay is `crates/tunlion-access/tests/request_route.rs`: every row,
in the pull-request tier.

Two tiers, like the establishment model's GoodNet and Degraded. The fast tier
(every pull request) runs 40 random scenarios instead of 300, every exhaustive
and adversarial check, decides every vector row again, regenerates the filter
cases exactly, and requires every mutant to fail except the few listed in
`NIGHTLY_ONLY`, which only the full sample catches. The full tier runs nightly
and on demand (`access-model-full` in `.github/workflows/proof.yml`) and
regenerates the whole vectors file byte for byte. The Rust replay of
`access_vectors.json` is `crates/tunlion-access/tests/vectors.rs`; the request
model's routing table is replayed by
`crates/tunlion-access/tests/request_route.rs`.

Ranks are the credential's kind, never what an object states and never where
the key is held: the recovery phrase is rank 3 (always the genesis, never
removed), passkeys rank 2 (the passkey in the Mac security chip is one like any other,
so a passkey on the phone ranks 2 too), owner keys rank 1. Holding
decides liveness only: a key held on a device (an owner key, or a
passkey made in that device's hardware) counts for nothing while the device is
cut, so a rank-1 freeze of the primary suspends its rank-2 key, and the
primary key's rank-2 counter-freeze of the freezing key's device ends it. Only
rank 3 removes a rank-2 key; a rank-2 freeze or removal lapses when a rank-3
cut ends its key; only rank 3 lifts a rank-2 freeze, and nothing lifts a
freeze signed with the phrase. A key stays live while any chain of the keys
that added it survives. The rank of each kind is checked against a table the
checker writes out on its own (KIND).

A key's rank and holder come from its declarations (its genesis or cred_add
objects), by tier: the phrase's, then the key's own, then any other key's. The
deciding tier must agree, or the key is poisoned and counts for nothing; no
hash or arrival order decides. So a key re-declared by itself (a thief with the
Mac re-declaring the Mac's key as held elsewhere) cannot escape the phrase's
freeze of the Mac, another key cannot re-declare a key the phrase declared,
and a cut key's declarations neither raise a rank nor make a device an owner
device (KEYDECL). A key that only other keys declared does not count until it
declares itself, and its own declaration decides only where it agrees with a
declaration by a live key that added it: it never moves itself off the device
its admitter named. Liveness is computed as a least fixpoint per cut, so a
clique of mutually declaring keys costs no more than a chain.

An allowance (the Exception object) opens what it names to one member of the
mesh enrolled with owner proof, has an optional end, and ends on revoke, on a
freeze of its subject, or when its signer stops counting. A thief holding the
Mac and its password can make one until the owner freezes the Mac.

## Companion: the join matching code

`join_sas_model.py` checks the short matching code compared on a join, against
an adversary on both links that holds the join code. The owner commits to its
nonce, the joiner sends its proof, and only then does the owner reveal the
nonce; both sides compute the code over the root, both nonces and the device
key. Exhaustive over every adversary schedule (symbolic values, hashes as a
random oracle): with an honest relay the two codes are equal, and in every run
where the owner accepts another key, the adversary never chose a value while
knowing every other input of both codes, so it cannot grind a match. Mutants:
no commitment, a code over the join code only, a code without the owner's
nonce, and the two nonces swapped on one side. Assumptions it does not model:
a high-entropy owner nonce, a signature binding the joiner's nonce to its key,
and one session per join code.

```
python3 join_sas_model.py --self-test   # milliseconds
```

## Companion: the pairing key schedule model

`pairing_key_schedule_model.py` explores the pairing key schedule (SPAKE2
combined with ML-KEM-768, `crates/filament-pair`) exhaustively: a passive
attacker with a discrete-log oracle used on a recording, and every classical
active strategy over the five messages. Properties P1 to P4 and the four
mutants are in its docstring.

What it does not cover, stated plainly:
- The KEM roles are fixed (the decapsulating side always sends the
  encapsulation key). An attacker steering the roles through element order,
  an encapsulating side absorbing a ciphertext, and a decapsulating side
  confirming before it verifies are not explored (issue #1011).
- An ACTIVE attacker with a discrete-log oracle during a live pairing. SPAKE2
  gives no protection against that, so neither does this schedule. One
  consequence: such an attacker who took part in a pairing that therefore
  failed, and gets the oracle later, can test guesses at that run's code
  offline. No session key or stored secret is lost.
- The crypto is symbolic: ML-KEM, SPAKE2, HKDF and the MAC are ideal
  functions, so this says nothing about their implementations.

