# Formal membership proof: model, mapping and assumptions

Tool: **Ivy** (ms-ivy 1.8, Z3). Ivy checks that each invariant holds initially and
is preserved by every action, for every state, with no bound on devices,
credentials, objects, times or steps. The model stays in the decidable EPR
fragment (no function from `time` to `device` or `cred`, no function from
`device` to `device`; time has no arithmetic), so each check ends in a proof
or a concrete counterexample to induction. TLA+ with TLAPS was not chosen: it
needs hand-written proofs, and TLC alone is bounded.

| File | What |
|---|---|
| `membership.ivy` | the FIXED design ("claims are local, authority is signed"), with every property and the supporting invariants. Proved, unbounded. |
| `membership_current.ivy` | the design at `d109ccafc`: same model, the actions marked `CURRENT` follow that code. Bounded model checking (`method=bmc[10]`) finds a trace violating each property. |
| `check.sh` | runs all three stages; exits non-zero if the proof fails, if any mutant survives, or if the current design shows no counterexample. |

Run: `pip install ms-ivy==1.8.26 z3-solver==5.5.0.0` (Python 3.10; ms-ivy has no wheel for 3.12+), then
`proofs/formal/check.sh [out-dir]`. CI: `.github/workflows/formal-membership.yml`.

## Proven versus bounded

- **Proven (unbounded, inductive):** every `invariant` in `membership.ivy`:
  NO-SELF-EVICT, SINGLE-MEMBER-CANNOT-EVICT, LIVE-LINK-NOT-LAPSED,
  REFUSAL-IS-NOT-SILENCE (signing and counting), SLEEP-SAFE,
  OWNER-ONLY-DESTRUCTION (third-party views and the device's own identity),
  NO-ROLLBACK (no future-dated or backdated Left counts), NO-TIME-WARP, and
  the supporting invariants.
- **Bounded:** only the counterexamples against the current design, which are
  existence claims: BMC depth 10. A found trace is a real trace; no bound
  weakens it.
- **Mutants:** seven single-guard reversions of the fixed design
  (`self-left-counts`, `no-own-evidence`, `future-left`, `backdated-left`,
  `watch-start-once`, `refusal-is-silence`, `floor-from-any-signer`); each
  must make `ivy_check` fail, so every guard the proof relies on is load-bearing.
- **Not covered here (abstracted):** the rank engine (which credentials and
  enrolments are live: rank 3, 2, 1 cuts, freeze/unfreeze, CredAdd chains) is
  an arbitrary, adversary-chosen outcome per view (`set_owner_enr`,
  `set_cred_live`). The theorem therefore holds for EVERY outcome of the rank
  engine; the rank rules themselves stay checked, bounded, by
  `proofs/access_model.py`. Restoration (Unfreeze, a re-redeem) is not
  modelled: it cannot violate a destruction property. Liveness (that a live
  lease IS eventually heard) is not claimed.

## Properties (statements as in `membership.ivy`)

| Property | Meaning |
|---|---|
| `no_self_evict` | No peer's departure record ever ends an honest device's membership in its own view. |
| `single_member_cannot_evict` | In an honest view V, a peer departure about D counts only if V is not D and V's OWN evidence says D has been unheard for the whole window, whatever any set of non-credential signers (honest or adversarial, colluding) signed. |
| `live_link_not_lapsed` | A device V heard at V's current clock is not evicted in V's view. |
| `refusal_not_silence_sign` / `_count` | A refused attempt is contact: an honest member never signs, and a view never counts, a departure within the window after observing the device, live or refused. |
| `sleep_safe` | An honest member signs no departure until a whole window after it woke. |
| `owner_only_destruction` | An honest device's membership ends in an honest view only by a credential-signed object (counted under a credential that view holds live), its own expiry, its own `tunlion down`, or (third-party views only) that view's own liveness evidence. |
| `identity_owner_only` | In its own view (where KEY-tier identity is derived from membership): only credential, own expiry, own `down`. |
| `no_future_or_backdated_left` | A counted Left is dated no later than the viewer's clock and strictly after the viewer's last contact. |
| `no_time_warp` | An honest view's clock stays within real time plus the skew bound, unless it accepted a time from a compromised credential. |

## Assumptions (each is explicit in the model)

- **A1 Signature unforgeability.** An object signed by a key exists only if
  that key's holder created it: `left_obj(S,..)` is created only by S's own
  action (`honest_left`, `go_down` for honest S; `adv_left` for adversary S),
  and `cut_obj`/`time_obj` only by `cred_cut`/`cred_time`. Redemptions are
  verified against the key record (`engine.rs:669`).
- **A2 Clocks.** Each honest device's effective clock never goes back and is
  never ahead of real time by more than a fixed skew bound S
  (`tick_clock`, `wake`); it may be arbitrarily slow. The window W > 0 and S
  are arbitrary: they appear only as the relations `win` and `skew_ok` with
  monotonicity axioms, so the proof holds for every W and S.
- **A3 Owner keys.** The adversary may hold any set of credentials
  (`compromised`). Destruction properties hold anyway: a destructive object
  signed by a compromised credential is, by the trust model, owner-signed
  within rank and is listed as cause (1). Only NO-TIME-WARP depends on A3:
  with no compromised credential, `cred_warp` never holds.
- **A4 Adversary.** It holds the keys of every non-`honest` device (an
  arbitrary subset, possibly owner-enrolled members), signs any Left about
  anyone at any claimed time, and controls the network: links up, down or
  refused at will, and any signed object delivered to anyone, any number of
  times, in any order, after any delay, or never. Devices sleep and wake at
  arbitrary times.
- **A5 Honest viewer.** Properties are stated for honest views. An
  adversary's own view is whatever it likes.

## Action to code (`d109ccafc`; the fix PRs move these lines)

| Model action | Code | Notes |
|---|---|---|
| `tick_clock`, `wake` | `access_store.rs:275-286` `effective_now` | FIX: `wake` restarts the watch (`dispatch.rs:1492` sets it once) |
| `set_link` | `filament-transport/src/net.rs`; refusal `filament-signal/src/hybrid_kx.rs:83-90` | network and version refusal |
| `observe` | `upkeep.rs:439-446` (live proved links feed `ephemeral_last_seen`), `access_store.rs:2916` `record_seen` | FIX: refused attempts (`is_kx_refusal`, proof failure, backoff) also feed it |
| `honest_left` | `authkey_access.rs:1039-1073` `due_ephemeral_departures`; signed at `upkeep.rs:485-512` | guard: unheard for the window since max(last seen, watch start) |
| `go_down` | `cli/src/dispatch.rs:1201-1228`, `phases/ctl.rs:234-283`, `handlers/control_links.rs:542-600`; own record `cli/src/auth_keys.rs:316-321` | `Local.left`, engine.rs:773 |
| `adv_left` | any device key: `Object::Left` `objects.rs:174-177`; gossip admission `access_store.rs:2161` | no bound on `at` |
| `cred_cut` | `Remove`/`Freeze` `engine.rs:473-575`, `KeyRevoke` `engine.rs:692-702`, `Mesh { until }` `engine.rs:199-207`, `CredRm` | all credential-signed |
| `cred_time`, `time_floor` | `access_store.rs:215-246` `collect_trusted_floor_time` | FIX: credential-signed objects only |
| `member_floor` (current only) | `access_store.rs:236-246` | Left/Redeem/History `at` of any owner-enrolled device |
| `set_owner_enr`, `set_cred_live` | `engine.rs:575` `cred_ok`, `engine.rs:638` `owner_enrolled_until` | rank engine, abstracted |
| `admit` | `engine.rs:658-690` `key_admissions`, Enrol | FIX (A9): admission settled at first sight by the judge |
| `deliver_left` | gossip ingest `access_store.rs:2140-2193` | |
| `evict` | `engine.rs:746-776` (filter 756-760) | FIX: `v != d`, `at <= now`, `seen < at`, and the viewer's own `now - seen >= window` |
| `self_depart` | `engine.rs:773-775` (`Local.left`) and the subject's own signed Left | a device is believed about itself |
| `deliver_cut`, `recorder_cut` | `engine.rs:473-575`, recorder end `engine.rs:676-688, 743` | collateral of an owner cut, by design |
| `expire` | `engine.rs:638` enrolment until, key `expires` `engine.rs:669` | |
| evicted / identity | `authkey_access.rs:1144-1156` `self_membership`, `cli/src/dispatch.rs:1050-1060` `no_identity`, `store_done.rs:1442` `evict_lapsed_devices` | KEY-tier identity is membership in the own view |

## Requirements on the code fix (what the proof assumes the code does)

1. `engine.rs:756-760`: a Left never counts in the subject's own view; counts
   only with `at <= now`, `seen[d] < at`, and `now - seen[d] >= window` from the
   judge's OWN evidence.
2. Refused handshakes, proof failures and backoffs from a device key count as
   contact for `seen` and for `due_ephemeral_departures`.
3. The watch start restarts on wake, on signaling reconnect and on regaining
   member links.
4. The trusted time floor reads only live credential-signed times.
5. Use counts settled at first sight by the judge (no later redemption
   displaces an admitted device).

## The incident, as found by the tool

`check.sh` stage 3, property `no_self_evict_by_honest_member` on
`membership_current.ivy`, BMC depth 5 (output `current-no_self_evict_by_honest_member.log`):

1. `set_owner_enr(v=1, s=0, true)`: the lease (device 1) holds member 0 as owner-enrolled.
2. `tick_clock(0, t)`: member 0's clock reaches t, a whole window after its watch start.
3. `honest_left(m=0, d=1)`: member 0 is HONEST; it never had a live link to the
   lease (asleep, refused or partitioned), so its evidence is "unheard"; it signs `Left{1, at t}`.
4. `deliver_left(v=1, s=0, d=1, t)`: gossip carries the record to the lease.
5. `evict(v=1, s=0, d=1, t)`: the lease has no `seen` entry for itself
   (`heard(1,1)` never advances), so `seen <= at` holds and the record ends its
   own membership: `evicted_by(1,1,0,t)`, i.e. `no_identity` and "access expired".

The same run finds traces against every other property on the current design
(refused link read as silence, sleep, future-dated Left, time floor), and none
on the fixed design at the same depth.
