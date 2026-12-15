# Formal membership proof: model, mapping and assumptions

Tool: **Ivy** (ms-ivy 1.8.26, Z3). Ivy checks that each invariant holds
initially and is preserved by every action, for every state, with no bound on
devices, credentials, objects, times or steps. The model stays in the
decidable EPR fragment (no function from `time` to `device` or `cred`, no
function from `device` to `device`; time has no arithmetic), so each check
ends in a proof or a concrete counterexample to induction. TLA+ with TLAPS was
not chosen: it needs hand-written proofs, and TLC alone is bounded.

| File | What |
|---|---|
| `membership.ivy` | the FIXED design ("claims are local, authority is signed"), with every property and the supporting invariants. Proved, unbounded. |
| `membership_current.ivy` | the design at `d109ccafc`: same model, the actions marked `CURRENT` follow that code. Bounded model checking (`method=bmc[10]`) must find a trace violating each property. |
| `check.sh` | runs every stage; exits non-zero if the proof fails, if the fixed design shows a trace, if any mutant survives, or if the current design shows no counterexample for some property. |

Run: `pip install ms-ivy==1.8.26 z3-solver==5.5.0.0` (Python 3.10; ms-ivy has
no wheel for 3.12+), then `bash proofs/formal/check.sh [out-dir]`. CI:
`.github/workflows/formal-membership.yml`.

## What "owner" means here (read this before quoting the result)

- **"Owner-signed" means signed by any credential the rank engine accepts as
  live in that view**: the phrase (rank 3), a passkey (rank 2), or an
  owner-device key (rank 1). A stolen device that holds an owner-device key
  or a passkey COUNTS AS THE OWNER until a higher rank cuts it. The proof
  says nothing stronger: it proves that no signer OTHER than a live
  credential can end an honest device's membership.
- **Which credentials are live is decided by the rank engine, and the rank
  engine's correctness is only checked BOUNDED**, by
  `proofs/access_model.py` (random and fixed cases, mutants). Here it is an
  arbitrary outcome per view (`set_owner_enr`, `set_cred_live`), so the
  theorems hold for every outcome the rank engine could produce, correct or
  not; they do not prove that the rank rules pick the right credentials.

## Proven versus bounded

- **Proven (unbounded, inductive):** every `invariant` in `membership.ivy`:
  NO-SELF-EVICT, NO-EVICTION-WITHOUT-OWN-SILENCE, LIVE-LINK-NOT-LAPSED,
  REFUSAL-IS-NOT-SILENCE (signing and counting), SLEEP-SAFE,
  OWNER-ONLY-DESTRUCTION (third-party views and the device's own identity),
  NO-DISPLACEMENT (use counts), NO-ROLLBACK (no future-dated or backdated
  Left counts), NO-TIME-WARP, NO-COLLATERAL (a departure record ends only the
  device it names), ONLY-SIGNS-WHAT-IT-SHOWED (an honest chip key signs a cut
  only after showing it and its acceptance), and the supporting invariants.
- **Bounded (BMC depth 10):** existence claims only. (a) Against the current
  design, a trace for each of the 12 headline properties, so none is vacuous
  and the model catches the real incident. (b) Each mutant's trace. (c) The
  control: the fixed design shows no trace for any property at depth 10
  (implied by the proof; it checks that BMC is not trivially failing).
- **Mutants:** fourteen single-rule reversions of the fixed design
  (`self-left-counts`, `no-own-evidence`, `future-left`, `backdated-left`,
  `watch-start-once`, `refusal-is-silence`, `floor-from-any-signer`,
  `settle-by-recorder-at`, `left-ends-key`, `evicted-alone`, `sign-unshown`, `show-unasked`, `cut-by-held-key`, `accept-unnumbered`); each must break
  the unbounded proof AND give a reachable trace violating its headline
  property. `no_collateral` and `no_collateral_membership` hold on the current
  design too (the incident was not collateral), so their traces are checked
  against the fixed design's statement. `evicted-alone` drops the record's
  date from an eviction: the membership (`evicted`) is tied to a held record
  naming the device (`evicted_has_date`, `evicted_at_held`), so a step that
  sets `evicted` alone cannot prove.
- **Owned keys (OWNEDKEY, WITNESS).** A key signed as an owned key admits one
  device as an owner device under the name its signer wrote. That rule, the
  name and the single use are in `proofs/access_model.py` (`ownedkey_check`,
  five mutants) and `crates/tunlion-access/tests/keyjoin.rs`, not in Ivy: here
  an owned admission is one more way a device becomes `owner_enr`, which
  `set_owner_enr` already ranges over (any outcome), and a recorder of any
  redemption must be `owner_enr` at the judge (`admit`, `record_more`); the
  witness rule (a recorder is directly enrolled, never itself key-admitted)
  only narrows that. So no transition was added, and `check.sh` is re-run
  unchanged to show the proof still stands.
- **Not covered here:** the rank rules themselves (above). Restoration
  (Unfreeze, a re-redeem) is not modelled: it cannot violate a destruction
  property. Liveness (that a live lease IS eventually heard, or admitted) is
  not claimed. The use count itself is abstracted: at first sight the judge
  may find the key full or not (any outcome); what is proven is that the
  decision is never revisited.

## Properties (statements as in `membership.ivy`)

| Property | Meaning |
|---|---|
| `no_self_evict` | No peer's departure record ever ends an honest device's membership in its own view. **A device's OWN membership and identity can never be ended by any peer**, honest or not, alone or colluding. |
| `no_eviction_without_own_silence` | The precise form of "a single member cannot evict". In an honest view V, a peer departure about D counts only if V is not D and V's OWN evidence says D has been unheard (live or refused) for the whole window, whatever any set of non-credential signers signed. A viewer that never links to D directly has legitimately not heard it, and counting D stale there is BY DESIGN ("claims are local"): it affects only that viewer's view and is undone the moment it hears D. |
| `live_link_not_lapsed` | A device V heard at V's current clock is not evicted in V's view. |
| `refusal_not_silence_sign` / `_count` | A refused attempt is contact: an honest member never signs, and a view never counts, a departure within the window after observing the device, live or refused. |
| `sleep_safe` | An honest member signs no departure until a whole window after it woke. |
| `held_signs_only_shown`, `ask_signs_only_accepted` | An honest chip key held in a phone signs a destructive object only for a cut that some device asked for and whose card its phone showed and the person accepted (`held_signs_only_shown`, through the per-object ghosts `asked_cut`, `shown_cut`, `accepted_cut`); and each ask signature is on exactly the object of an existing ask, from a device the phone's own view holds as the owner's, shown and accepted (`ask_signs_only_accepted`). No existential, so the proof stays in the decidable fragment. Mutants `sign-unshown`, `show-unasked`, `cut-by-held-key` (an honest chip key signs a cut directly). |
| `honest_screen_own_ask` | A person who accepts while reading an honest device's screen accepts that device's own ask: another device's ask cannot pass for it (number matching; mutant `accept-unnumbered`). A phished approval therefore needs the person to be reading a device the adversary holds. |
| `owner_only_destruction` | An honest device's membership ends in an honest view only by a credential-signed object (counted under a credential that view holds live), its own expiry, its own `tunlion down`, or (third-party views only) that view's own liveness evidence. |
| `identity_owner_only` | In its own view (where KEY-tier identity is derived from membership): only a credential, its own expiry, or its own `down`. |
| `no_displacement` | An admitted device is never made a surplus use (`KEY_USED_UP`) by a later or backdated redemption of another device, in any honest view, its own included. |
| `no_future_or_backdated_left` | A counted Left is dated no later than the viewer's clock and strictly after the viewer's last contact. |
| `no_time_warp` | An honest view's clock stays within real time plus the skew bound, unless it accepted a time from a compromised credential. |
| `no_collateral`, `no_collateral_membership` | A peer departure record ends, in an honest view, only the membership of the device it names: one device's departure (another runner of the same key included) never ends another device's membership. Ivy models memberships, not grants: that nothing resting on another device's membership (its grants and decisions) changes is checked by `proofs/access_model.py` (NO-COLLATERAL) and the Rust tests named in requirement 6, not by Ivy. |

## Assumptions (each is explicit in the model; quote these with the result)

- **A0 The device's own key is not stolen.** Every property is about an
  `honest` device: one whose device key only it holds. A thief holding a
  device's own key IS that device to everyone (it can sign that device's own
  `tunlion down`, for instance); the owner's recourse is Freeze or Remove.
- **A1 Signatures cannot be forged.** An object signed by a key exists only
  if that key's holder created it: `left_obj(S,..)` and `redeem_obj(.,R,.)`
  are created only by S's or R's own action (`honest_left`, `go_down`,
  `honest_record` for honest keys; `adv_left`, `adv_record` for keys the
  adversary holds), and `cut_obj`/`time_obj` only by `cred_cut`/`cred_time`.
- **A2 Clocks stay within skew.** Each honest device's effective clock never
  goes back and is never ahead of real time by more than a fixed skew bound S
  (`tick_clock`, `wake`); it may be arbitrarily slow. The clock is the RTC or
  NTP. **Where there is no RTC and time comes from NTP, a network adversary
  that can spoof NTP can break A2**, and then expiry-based guarantees
  (`expire`, NO-TIME-WARP) do not hold on that device; NO-SELF-EVICT does not
  depend on the clock at all. The window W > 0 and S are arbitrary: they
  appear only as the relations `win` and `skew_ok` with monotonicity axioms,
  so the proof holds for every W and S.
- **A3 Owner keys.** "Owner" is any credential the rank engine accepts,
  including an owner-device key; a stolen owner device counts as the owner
  (see above). The adversary may hold any set of credentials (`compromised`):
  the destruction properties hold anyway, because a destructive object signed
  by an accepted credential is by definition owner-signed within rank and is
  listed as cause (1). Only NO-TIME-WARP depends on no credential being
  compromised: with none, `cred_warp` never holds.
- **A4 Adversary.** It holds the keys of every non-`honest` device (an
  arbitrary subset, possibly owner-enrolled members and recorders) and any
  auth-key tokens; signs any Left or Redeem about anyone at any claimed time;
  and controls the network: links up, down or refused at will, and any signed
  object delivered to anyone, any number of times, in any order, after any
  delay, or never. Devices sleep and wake at arbitrary times.
- **A5 Honest viewer.** Properties are stated for honest views. An
  adversary's own view is whatever it likes.
- **A6 The person reads the card ("Ask my phone").** When the owner's phone
  shows a card for an asked object and the person picks the asker's number
  and touches the sensor, the person meant it. This is outside the proof: a
  phished approval is still the owner's signature, so `owner_only_destruction`
  is unchanged. It is mitigated, not removed, by number matching (the person
  must be looking at the asking device), by the line "Only accept what you
  just started on {asker}." and by the asker's verified name and short key on
  the card. What the proof does show is `held_signs_only_shown`: an honest
  chip key (`held`, not `compromised`) signs a cut only after its phone showed
  that cut for an existing ask from one of the owner's devices in its own view,
  and the person accepted it (`ask`, `ask_show`, `ask_accept`, `ask_sign`);
  `cred_cut` is never an honest chip key's action. `honest_screen_own_ask`
  states number matching: the person accepts only the number the screen they
  are reading shows, and an honest device shows only its own asks.
  The number itself is derived from the ask's hash (outside the model), so
  a device the adversary holds can choose an ask whose number collides; the
  card's asker name and short key remain the gate there.

## Action to code (at `d109ccafc`; the fix PRs move these lines)

Paths: `access/` is `crates/tunlion-access/src/`, `peerloop/` is
`crates/filament-peerloop/src/`.

| Model action | Code | Notes |
|---|---|---|
| `tick_clock`, `wake` | `peerloop/access_store.rs:275-286` `effective_now` | FIX: `wake` restarts the watch; at d109ccafc it is set once, `crates/filament-peerloop/src/recv/dispatch.rs:1492` |
| `set_link` | `crates/filament-transport/src/net.rs`; refusal `crates/filament-signal/src/hybrid_kx.rs:83-90` | network and version refusal |
| `observe` | `peerloop/recv/dispatch/phases/upkeep.rs:439-446` (live proved links feed `ephemeral_last_seen`), `peerloop/access_store.rs:2916` `record_seen` | FIX: refused attempts (`is_kx_refusal`, proof failure, backoff) also feed it |
| `honest_left` | `peerloop/authkey_access.rs:1039-1073` `due_ephemeral_departures`; signed at `peerloop/recv/dispatch/phases/upkeep.rs:485-512` | guard: unheard for the window since max(last seen, watch start) |
| `go_down` | `cli/src/dispatch.rs:1201-1228`, `peerloop/recv/dispatch/phases/ctl.rs:234-283`, `peerloop/recv/dispatch/handlers/control_links.rs:542-600`; own record `cli/src/auth_keys.rs:316-321` | `Local.left`, `access/engine.rs:773` |
| `adv_left` | any device key: `Object::Left` `access/objects.rs:174-177`; gossip admission `peerloop/access_store.rs:2161` | no bound on `at` |
| `honest_record`, `adv_record`, `deliver_redeem` | `Object::Redeem`, recorded by an owner-enrolled member (`docs/design-access.md` section 9); verified `access/engine.rs:669` | a recorder key the adversary holds may choose any `at` |
| `admit`, `record_more` | `access/engine.rs:658-690` `key_admissions` | FIX (A9): settled at first sight by the judge |
| `resettle` (current; mutant `settle-by-recorder-at`) | `access/engine.rs:675-683` (`firsts ... t < mine`), recomputed on every evaluation; effect `peerloop/authkey_access.rs:1138-1156` `self_membership` | a backdated Redeem of another device makes an admitted device surplus |
| `enrol` | `Enrol` with owner proof, `access/engine.rs:626-645` (`enrolments`, `owner_enrolled_until`) | |
| `ask_show`, `ask_accept`, `ask_sign` | "Ask my phone": the phone's card and BiometricPrompt from one core function over the decoded `OwnerAsk` payload (`docs/requests-contract.md` section 7), the number match, then the chip key's signature over `signing_bytes_for(object, chip key)` (`tunlion-core` `owner_key.rs`) | the card is built from the object and the phone's own store only (`proofs/access_model.py` ASK-SHOWN) |
| `cred_cut` | `Remove`/`Freeze` `access/engine.rs:473-575`, `KeyRevoke` `access/engine.rs:692-702`, `Mesh { until }` `access/engine.rs:199-207`, `CredRm` | all credential-signed |
| `cred_time`, `time_floor` | `peerloop/access_store.rs:215-246` `collect_trusted_floor_time` | FIX: credential-signed objects only |
| `member_floor` (current only) | `peerloop/access_store.rs:236-246` | Left/Redeem/History `at` of any owner-enrolled device |
| `set_owner_enr`, `set_cred_live` | `access/engine.rs:575` `cred_ok`, `access/engine.rs:638` `owner_enrolled_until` | rank engine, abstracted (bounded in `proofs/access_model.py`) |
| `deliver_left` | gossip ingest `peerloop/access_store.rs:2140-2193` | |
| `evict` | `access/engine.rs:746-776` (filter 756-760) | FIX: `v != d`, `at <= now`, `seen < at`, and the viewer's own `now - seen >= window` |
| `self_depart` | `access/engine.rs:773-775` (`Local.left`) and the subject's own signed Left | a device is believed about itself |
| `deliver_cut`, `recorder_cut` | `access/engine.rs:473-575`, recorder end `access/engine.rs:676-688, 743` | collateral of an owner cut, by design |
| `expire` | `access/engine.rs:638` enrolment until, key `expires` `access/engine.rs:669` | |
| evicted / identity | `peerloop/authkey_access.rs:1144-1156` `self_membership`, `cli/src/dispatch.rs:1050-1060` `no_identity`, `peerloop/recv/dispatch/phases/store_done.rs:1442` `evict_lapsed_devices` | KEY-tier identity is membership in the own view |

## Requirements on the code fix (what the proof assumes the code does)

1. `access/engine.rs:756-760`: a Left never counts in the subject's own view;
   counts only with `at <= now`, `seen[d] < at`, and `now - seen[d] >= window`
   from the judge's OWN evidence.
2. Refused handshakes, proof failures and backoffs from a device key count as
   contact for `seen` and for `due_ephemeral_departures`.
3. The watch start restarts on wake, on signaling reconnect and on regaining
   member links.
4. The trusted time floor reads only live credential-signed times.
5. Use counts are settled at first sight by each judge and persisted: once a
   device is admitted, no later-arriving redemption (whatever its `at`)
   makes it surplus.
6. A departure record is judged only for the device it names
   (`access/engine.rs` `departure_end`, the `device == d` filter): it ends no
   other device's membership, and no decision about another device changes
   with it. Checked by `proofs/access_model.py` (NO-COLLATERAL, mutant
   `left-ends-key`) and the tests
   `a_departure_record_about_one_device_changes_nothing_about_another`
   (engine) and `another_runner_s_departure_changes_nothing_here` (real
   ingest).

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

The same run finds a trace against every other headline property on the
current design (refused link read as silence, sleep, future-dated Left, time
floor, use-count displacement by a backdated Redeem), and none on the fixed
design at the same depth.
