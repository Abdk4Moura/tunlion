# Requests: the M2 to M5b contract

The one request model (CONTRACT.md "Requests: one model", `proofs/access_model.py`
REQ-*) is built in four parallel pieces: M2 (engine and bridge), M3 (CLI), M5
(window, tray, popover) and then M5b (the freeze card). This page fixes what
they build against, so none waits for another. The model is the spec; where this
page and the model differ, the model wins and this page is fixed.

Card text and layout are the design lane's (the requests UX spec). The JSON below
uses that spec's field names and words (section 1 of the spec): who
(`asker_name`, `asker_device`, `asker_kind`), what (`capability`), which device
(`target`), how long (`wants`, `accept`, and the lengths from
`api_types::card_lengths`), until (`granted_until`, or the end the picked length
gives), the route (`route`, `holder_*`), the proofs at hand (`proofs`) and the
status (`status`).

No new verbs, flags, settings or object fields. If a piece seems to need one, it
stops and asks the orchestrator.

## 1. Objects, and the withdraw

A request is the signed `Request { grant, at, note }` (Device-signed by the
asker). Its grant carries one verb, or a route through the target (section 8),
so an ask for two verbs (files and a shell) is two `Request` objects with the
same asker, target and signed `at`: one ask.
Each request's `note` carries the ask's full verb set in a fixed machine
prefix, `ask:<verb>[,<verb>...]`, optionally followed on the same line by
` for:<token>` (the asked `--for` word), then a newline and any human note
(`ask:files,shell for:today\nfor movie night`). The ask's TTL is the shortest
of the noted verbs (`ask_ttl`: 1 h for files and a shell), so any single held
request gives it, with no grouping by arrival. A note with no such prefix, a
malformed one, or one that does not name the request's own verb gives that
request's own verb's TTL. The `for:` token is the asked length the card shows,
so `today` is not rebuilt as a number of hours from `until - at`; `None` when
it is absent or not a `--for` word of at most a year. M3 writes the note; the
card shows the text after the newline. One card answers both requests (one touch signs one
`Answer` each). Carrying both verbs in one object would need a new field
(section 6). An answer is the signed `Answer { request, scope }`
(Either-signed): `scope` is the grant it makes, `None` declines.

**Withdraw is the asker's own `Answer { request, scope: None }`, signed by the
asker's device key.** It is told apart from a decline by its signer: only the
target's device key and its owner's credentials answer (REQ-OWNER), and the
asker's device key is neither. Why this and not a `Revoke` naming the request:

- REQ-WITHDRAW ("a withdrawn request is never answered"): the withdraw names
  the request's hash, so it closes exactly that request, and the store already
  holds an `Answer` only once its request is held (an `Answer` refers to it).
- REQ-ONCE ("one answer counts at most once"): the asker's answer is never a
  counted answer (the model's `req_answer` drops an answer from the asker), so
  using it as the withdraw cannot use up or replace a real answer.
- The existing paths already carry it: gossip accepts an `Answer` from the
  asking peer itself, and today's bridge turns an `Answer` with no scope into
  nothing, so a withdraw sent before M2 lands is harmless.
- A `Revoke` names a grant or an allowance; its signer rule (the target or owner
  proof) and every reader of it (the bridge, `grant`, `freeze`, the
  owner-proof summary) assume that. Naming a request would add a second meaning
  with a different signer rule.
- `tunlion requests deny <id>` on the asker's own request is the withdraw, so
  the desktop asker side needs no new command either.

## 2. The state, from the set of signed objects

An `Answer` carries no time, and gossip delivers in any order. So the state of a
request is a function of the SET of signed objects held and the time now, never
of the order they arrived in (`requests::state`). The asker, the target and the
owner's primary compute the same state from the same objects; while gossip is
still carrying them, the target's view is the one that decides access.

Answers from anyone but the target or its owner, the asker's answers with a
scope, and accepts that do not fit the card count for nothing. Then the first
rule that applies decides:

1. a withdraw (the asker's answer with scope `None`): `withdrawn`, and any
   grant made on that request counts for nothing (it is the asker's own
   access; a withdraw never takes anything from anyone else);
2. a decline from the target or its owner: `declined` (two declines: the
   smaller id), and any grant made on that request counts for nothing. A
   withdraw or a decline beats an accept however the two were held
   (REQ-PRECEDENCE, below);
3. accepts from the target or its owner that fit the card: `accepted` by the
   one with the earliest end, then the smaller id; `granted_until` is that
   end. An accept on a request the asker later re-asked keeps its grant (the
   model carries grants forward; only an answer arriving after the newer ask
   is refused). A late answer grants nothing its signer could not grant
   directly, since only the target or its owner answers;
4. a newer request to the same target by the same asker, of any verb (a later
   signed `at`, or the same `at` and a greater id; the requests of one
   multi-verb ask are not newer asks of each other): `superseded` for a
   request nobody answered;
5. `now >= expires_at + SKEW` (signed `at` + the ask's TTL + the clock
   slack): `expired`;
6. otherwise `pending`.

**Expiry never removes a grant.** Time only closes a request nobody answered,
and only once the clock slack `SKEW` has passed; an accepted request stays
accepted however old the store or late the sync, and its grant ends at its own
signed end. The TTL bounds when an answer may still be made, and three things
hold it, all from signed times with `SKEW` (15 minutes) of slack: no client
shows or signs an answer to a request past `expires_at + SKEW`; the engine
counts an accept only when its end is one of the lengths the card offers (1 h,
today, 7 d, 30 d, or the asked length when it is a plain `--for` length of at
most a year) measured from a press between `at - SKEW` and
`expires_at + SKEW`, and no later than `card_max_end` (`expires_at` + the
card's longest length + `SKEW`). "Today" ends at the next
local midnight, which the engine cannot see, so any end within a day of a
press counts for it; an end no offered length can give from any allowed press
is not the card. A late answer gives nothing its signer could not grant
directly, since only the target or its owner answers. The exact card (the length picked, today to local
midnight) is held by the client test in M3.

The withdraw/decline precedence is stricter than the model's first-wins
sequences, so it is stated there as `REQ-PRECEDENCE` with a mutant for each
side (`accept-beats-withdraw`, `accept-beats-decline`). The model's
`REQ-STALE` is kept as far as signed values carry it: an answer on a request
the asker has since re-asked does not count for it, while a grant accepted
before the re-ask stays (an `Answer` carries no time, and the model keeps
grants across a newer ask). The expiry bound is kept, not widened.

**What each side shows.** The asker shows `accepted` only as "accepted, waiting
for {target}" until the target lets the action through (the retried action is
the proof that the target holds the answer); then the action resumes. It shows
`withdrawn` at once, since a withdraw beats every answer on every side, and it
never uses a grant on a withdrawn request. `declined`, `expired` and
`superseded` end the waiting line.

REQ-TEMP is the grant's introduction (an answer's scope carries `intro`, and a
grant ends with it); `state` does not repeat it. Lockdown does not change the
state: an answer made meanwhile is recorded and counts when lockdown ends; the
decision refuses (W6).

## 3. Rust

`crates/tunlion-access/src/requests.rs` (new; engine.rs is not edited):

| item | what | filled in |
|---|---|---|
| `route(&RouteQuery) -> Route` | the model's `route`, row for row | M2 |
| `one_touch_order(&RouteQuery) -> Vec<AtHand>` | REQ-SIGN: primary key first, then passkeys; a failed or cancelled one is dropped and the ask routed again | M2 |
| `lockdown(&Local) -> bool` | the target's own `Local.lockdown` (`tunlion set lockdown`) | here |
| `target_ui(&str) -> TargetUi` | always `Unknown` (routes as headless) until a liveness signal exists (section 6) | here |
| `ttl`, `expires_at`, `SKEW`, `card_max_end`, `HeldRequest::{asked, plain_asked, same_thing, same_ask, siblings}` | the TTLs, the plain asked length, and the card bound | here and M2 |
| `ask_ttl`, `ask_verbs`, `asked_token`, `note_text` | the ask's TTL from the note's `ask:<verb>[,...]` prefix; the asked `for:` token; the person's text; a malformed prefix is no prefix | M2 |
| `scope_fits(&HeldRequest, &[HeldRequest], &Scope) -> bool` | REQ-CARD, engine side (section 2); a route's prefix is the asked one exactly | M2 |
| `Asked { Use(Verb), Route(Prefix) }`, `may_approve(&HeldRequest, &HeldAnswer) -> bool`, `HeldAnswer::rank` | what one request asks (section 8); who may approve it: a device verb the target or its owner, a route the owner only, an exit at rank 2 or more | route asks |
| `answer_from(&Engine, &HeldRequest, &Signer) -> AnswerFrom` | REQ-OWNER: `Target` (the target's device key, not cut), `TargetOwner` (a live owner credential, and the target is owner-enrolled here), `Asker`, `Other` | M2 |
| `state(&HeldRequest, &[HeldRequest], &[HeldAnswer], now) -> RequestState` | section 2 | M2 |
| `Route::word`, `RequestState::word`, `AskerKind::word` | the spec's words, mapped from the model's in this one place (`refused_lockdown`, `pending`, `superseded`) | here |

`Route` has the model's four results: `OneTouch(asker)`, `TargetPerson(target)`,
`Primary(owner's primary)`, `Refused(Refusal::Lockdown)` (files are never
refused). `RouteQuery` is the model's inputs: `at_hand` (`CredKind::Primary`, at
hand only on that person's primary, or `CredKind::Passkey`, anywhere; the phrase
is never at hand), `asker`, `target`, `target_owner`, `owner_primary` (`None`
when the owner has none or none is known), `target_ui`, `lockdown`, `verb`.

`crates/filament-peerloop/src/access_store.rs` (the bridge), new items only, M2
fills them in: `owner_primary(...)` (the device holding the live primary-device
key) and `request_rows(...) -> Vec<RequestRow>`. A `RequestRow` carries every
input the CLI needs, computed in M2's files: the signed request (`held`),
`state`, `expires_at`, `asker_kind`, `owner_primary`, `route` (with nothing at
hand), `holder`, `holder_is_mine`, `target_is_here`, `owner_key_here`, `mine`,
`holds_until` and `answered_on`. M3 only reads rows and adds names; M3's own
route call is the asker's at ask time, with its credentials at hand
(`request_flow::at_hand_here`) and the row's other inputs.

## 4. JSON: `requests --json` and the desktop's answer path

`cli/src/api_types.rs` (the file both the CLI and the desktop compile):
`RequestsReport.access_requests: Vec<AccessRequest>` (absent when empty). The
fields are the UX spec's section 1 table, by name and meaning, plus `accept`
(the one-click length, `accept_window(wants)`) and `mine` (this device asked
it). Where each comes from:

| field | from |
|---|---|
| `request_id` | `RequestRow.hash`, 64 hex digits |
| `asker_device`, `target`, `holder_device`, `answered_on` | names of the row's devices (names, below) |
| `asker_name` | the person's name for a person or guest (the linked mesh's petname, when there is one), else the device name |
| `asker_kind`, `holder_is_mine`, `holds_until`, `mine` | the row |
| `target_is_here` | `RequestRow.target_is_here` |
| `capability`, `asked_at`, `note` | the signed request (`capability` is `files`, `folders`, `shell`, or `route` / `exit` for the use of the target's network); `note` is the person's text (after the machine prefix and its newline, or the whole note when there is no valid prefix) |
| `network` | a `route` or `exit` ask's prefix (`192.168.1.0/24`, `0.0.0.0/0`); absent for a device verb |
| `wants` | the signed `for:` token when the request carries one (so `today` stays today), else the asked length as a `--for` word from `until - at` (`never` for no end); `RequestRow.wants` |
| `expires_at` | `RequestRow.expires_at` |
| `status`, `granted_until` | `RequestState::word`; the accepted end |
| `route` | `Route::word` of the row's route |
| `target_headless` | `requests::target_ui`: null while unknown |
| `target_lockdown` | `requests::lockdown` |
| `holder_owner_name` | the holder's owner's name when someone else's and known, else null |
| `holder_online` | null until a liveness signal exists |
| `proofs`, `proof_unavailable` | the credentials at hand here for the target's owner, in `one_touch_order`: the CLI knows `owner_key_file` (a live owner key held here); `owner_key_touchid`, `owner_key_windows_hello` and `passkey` are filled in by the desktop (M5) where it can use them |
| `as_root` | always false: no signed object carries it (section 6) |

**Names.** A device or person with no name here is `a device` (a person:
`someone`), never a key, a fingerprint or a hash.

**Text.** Every free-text field (`asker_name`, `note`, `target`,
`holder_device`, `holder_owner_name`, `answered_on`) is sanitized before it is
written: control characters (so no newline, tab or terminal escape),
bidirectional controls and zero-width characters are dropped, and the length is
capped. A producer that does not is non-conforming; the desktop filters the
same characters again before drawing, because a store can have another writer.

Listed: every request whose target is this device, or one of this mesh's
owner-enrolled devices (its owner answers from anywhere), while `pending`; and
every request this device asked (`mine`) until `expires_at + SKEW`, in any
status, and for as long as it is `accepted`.
Every field reads as its default when absent, so a line from an older CLI still
reads. The golden is `api_types_tests::access_request`.

**Ids.** `request_id` is the full 64-hex hash, and the desktop always passes it
whole. `requests approve|deny <id>`: an argument of 1 to 20 decimal digits is
the consent store's numeric id; anything else is a signed request id, a hex
prefix of at least 8 digits that matches one held request. The CLI prints 12
hex digits, more when those 12 are all decimal digits, until a letter appears
or there are 21.

The card's lengths are one function, `api_types::card_lengths(wants)` (the
desktop's `length::lengths` is that function): the usual four (1 hour, today, 7
days, 30 days), the one-click or asked length first, never no end. Its rows are
the model's `REQ_CARD_LENGTHS` (`api_types_tests::card_lengths_are_the_models`).

The desktop's answer path extends `desktop/common/src/answer.rs`, M5:
`AnswerRequest` gains `#[serde(default)] request: Option<String>`, the signed
request's id (then `id` is 0). `plan` acts on it only when a fresh
`requests --json` lists an `access_requests` entry with that `request_id`,
`asker_device == peer`, `capability == capability`, the same `wants`, and
`status == "pending"`; else `Gone`. It runs `requests approve <id> --for <len> -y`
or `requests deny <id> -y` (on the asker's own request, `deny` is the withdraw).
The length rules are the existing ones (`pick_ok` over `card_lengths`; `today`
as minutes to local midnight; no end never offered for a signed request).

## 5. Who owns what

Three implementers in parallel (M2, M3, M5); M5b starts after M5 merges. No file
is edited by two of them.

| piece | owns (edits) | fills in | done when |
|---|---|---|---|
| M2 | `crates/tunlion-access/src/requests.rs`; `crates/tunlion-access/tests/request_route.rs`, `request_life.rs`; `crates/filament-peerloop/src/access_store.rs`; `proofs/README.md` (the line saying the Rust replay exists); `proofs/access_model.py` for `REQ-PRECEDENCE` and its mutants | `route`, `one_touch_order`, `scope_fits`, `answer_from`, `state`; `owner_primary`, `request_rows` and every `RequestRow` field (including `wants`); an `Answer` becomes a grant (in `convert_object` and the `grant_rows` names) only while `state` is `Accepted` by it; a decline or withdraw is visible to the outsider whose request it names (`object_visible_to_outsider`) | `cargo test -p tunlion-access --test request_route --test request_life` passes with every `#[ignore = "enabled by M2"]` removed (all 13,440 vector rows, the extra rows, the life rows, `an_old_store_keeps_every_grant`, `a_newer_request_keeps_an_earlier_accept`, `expired_only_after_the_skew`, `a_two_verb_ask_carries_its_ttl_in_the_note`, `the_note_splits_into_the_ask_and_the_person_text`, `a_card_end_is_one_of_the_offered_lengths`, `the_asked_token_survives_the_today_round_trip`, `a_re_ask_for_another_verb_supersedes` among them); new bridge tests in access_store.rs: `an_answer_grants_only_when_its_request_is_accepted`, `a_withdraw_is_the_askers_own_decline`, `a_decline_reaches_the_asker`, `an_old_store_keeps_every_grant_in_the_engine` (a store of requests answered 30 days ago, loaded now: `decide` still allows each live grant), `request_rows_carry_the_route_inputs`, `a_two_verb_ask_carries_its_ttl_in_the_note` (both arrival orders and a lone sibling), `a_withdraw_crosses_gossip_to_the_target`, `a_card_end_must_be_an_offered_length`, `the_today_ask_keeps_its_token_in_the_row`, `a_newer_ask_keeps_an_accepted_grant`, `an_old_local_json_loads_without_new_fields`; the model's fast and full tiers green with `accept-beats-withdraw` and `accept-beats-decline` caught; a revert arm per rule (the bridge gate is the named one: put back today's ungated `Answer` to grant conversion and see `a_withdraw_is_the_askers_own_decline` fail) |
| M3 | `cli/src/access_ask.rs`, `refusal.rs`, `requests_report.rs`, `fleet_ui/requests.rs`, `ask_window.rs`, `status_cmd.rs` (the `requests` arm), `cli_def.rs`, `main.rs` (one `mod` line), `tests.rs` (the hint checker), `owner_proof.rs` (if signing needs it), `api_types.rs` and `api_types_tests.rs`; new `cli/src/request_flow.rs` | `request_flow`: `at_hand_here() -> Vec<AtHand>` (a live owner key held here; a passkey only where the CLI can use one without a typed secret), `card_answer(row, pick, now, today_end) -> Object` (the exact `Answer` a card signs), the offer at each refusal site of #1051 (one touch: the card, then primary key, else passkey, else the phrase prompt; else the `Request`s of the ask and one waiting line; Esc signs the withdraw; on `accepted`, "waiting for {target}" until the retried action passes); `requests_report::access_requests(...)` building section 4 from `request_rows` with the names rule; `requests approve|deny <id>` with the ids rule (`cli_def` `id: u64` becomes `String`) | `request_flow::tests::the_signed_answer_equals_the_card` (every length `card_lengths` offers, `today` included: the signed scope is the card's capability, target and end); `requests_report::tests::signed_requests_carry_the_spec_fields` (`wants` from `until - at`, `accept`, `expires_at` 1 h for an ask with a shell, the listing rule, `a device` for an unnamed device and never a hex key); `cli_def` ids test (`12345` is a consent id, `0123abcd` and a full hash are signed ids); the hint checker (`tests::hint_problems`) over every new line; `api_types_tests` green; a real tmux run on a lease of the three routes plus Esc |
| M5 | `desktop/common/src/answer.rs`, `length.rs`; `desktop/popover/src/window_model.rs`, `window.rs`, `lib.rs`, `model.rs`; `desktop/ui-slint/asks.slint` (and `components.slint` if needed); `desktop/tray/src/app.rs`, `model.rs`, `notice.rs`; `desktop/popover/fixtures/window.json`; `desktop/popover/tests/*`; `desktop/scripts/uia-dump.ps1` | `window_model::signed_requests` reads `AccessRequest`; `signed_answer_args` for `target_is_here`, a non-empty `proofs`, and the asker's withdraw; kind 2 live where `proofs` is not empty, not preview only; `proofs` and `proof_unavailable` for Touch ID, Windows Hello and the passkey; the asker's waiting line (`mine`); `AnswerRequest.request` and `plan` (section 4) | `answer::tests::a_signed_request_is_answered_only_while_pending`; `window_model::tests::signed_requests_read_the_contract_shape` (the fixture in the new shape); popover_states and window_asks states for kind 2 and the waiting line, light and dark; the desktop tests, the popover e2e and the Windows UIA step green |
| M5b | after M5 merges: `desktop/popover/src/window.rs` (the "Lost or stolen" action only); new `desktop/popover/src/freeze_card.rs`; `cli/src/freeze_cmd.rs` if the CLI needs a change | the freeze card (who, which device, until: now) and its one touch, through the existing `tunlion freeze <device> -y` | `freeze_card::tests::the_freeze_signed_is_the_card_shown`; a popover_states render of the card, light and dark |

Shared hooks:
- `cli/src/api_types.rs` belongs to M3 after this change. M5 reads it and
  changes nothing in it; a shape change goes through M3 with a golden.
- `access_store.rs` belongs to M2. M3 calls `request_rows` and `owner_primary`
  and reads `RequestRow`, nothing else.
- `desktop/common/src/length.rs` belongs to M5; its `lengths` is a re-export of
  `api_types::card_lengths`, so the CLI's rows change only in M3's file.

## 6. Open, for the orchestrator

- **Liveness.** No existing signal says a target has a live acceptance UI, so
  `target_ui` is `Unknown`, which the model routes as headless: the card goes
  to the owner's primary whenever the owner has one. The target's own person
  can still answer. A real signal is a decision for the owner.
- **One object for a two-verb ask** would need a second verb in `Request`'s
  grant (a format change). This contract keeps the model's one TTL by carrying
  the ask's verb set in each request's `note` (`ask:<verb>[,...]`), so no
  grouping and no new field are needed. M3 may still append the ask's requests
  in one store write.
- **`as_root`** (in the UX spec) is carried by no signed object; it stays false.
- **The order cases** in section 2 are the model's `REQ-PRECEDENCE` now
  (`accept-beats-withdraw` and `accept-beats-decline` are mutants), so the
  engine and the model state the same rule.
- **A signed `at` on `Answer`** would make the late-answer case exact (the
  model refuses an answer that arrived after a newer ask; a set of signed
  objects cannot tell an early answer from a late one). It is a signed-object
  change and needs the owner's approval; deferred post-launch. Until then the
  engine keeps a grant accepted before the re-ask and refuses nothing it
  cannot see was late.
- **An earlier, unmerged request branch** (`posture-groups`) has its own
  `tunlion_access::requests` and a `tunlion ask` verb. This contract does not
  build on it; whichever lands second merges into this module.

## 7. Owner asks ("Ask my phone")

One of the owner's devices that needs owner proof asks the owner's phone to
sign. The ask is its own signed object, `OwnerAsk { at, nonce, ask }`
(kind `owner_ask`, device-signed by the asker), because a `Request` carries
only a grant to the asker and cannot hold an enrolment or turning lockdown
off.

- `ask` is exactly one of: the owner-proof object the asker will publish
  (`object: [kind, body]`, a kind an owner credential signs; never an ask, a
  genesis or a device-signed kind), or `lockdown_off: {challenge, device}`,
  from which the phone builds the lockdown-off message itself. The ask
  carries no display text: the phone's card is built from the object and the
  phone's own store.
- `nonce` (16 bytes) makes every ask a new object; `at` is the asker's clock.
- A decline is the receiver's `Answer { request: <ask hash>, scope: None }`,
  signed by its device key. An approval is the signed object itself, sent only
  to the asker over a direct link; the asker verifies it and publishes it only
  while its ask is open. The phone never publishes it.
- The number the person matches is `tunlion_access::owner_ask::number` of the
  ask's hash (10 to 99); the phone offers `choices` (three distinct numbers,
  that one among them). A wrong pick declines.
- An ask lives `ASK_TTL` (10 minutes) from each side's own receipt. It grants
  nothing and counts for nothing in any decision.
- Carrier: asks, withdraws and replies ride only direct links between proven
  same-owner siblings (`filament-peerloop` `owner_ask::link`), pushed while
  open. They never enter the shared object store or its gossip, which refuses
  and hides an ask. Each side keeps a bounded local book
  (`access/owner-asks.json`).
- Who asks and who receives, in each device's own view: an owner-enrolled,
  uncut device asks; every device holding a live rank-2 key held on itself,
  declared by the recovery phrase as a phone's security chip, receives (but
  the asker). A frame counts only when signed by the link's proven device key.
- A receiver keeps one open ask per asker (a newer one replaces it), shows at
  most 5 per asker in 10 minutes and holds at most 20 open, and answers each
  ask once. Its reason for a decline travels with the signed decline, as its
  own word about itself: display only.
- The asker holds an approval only after the fleet verifier (user
  verification required) accepts it as a live phone chip key's signature, in
  its own view, on exactly the asked object; it publishes it only by first
  claiming the still-open ask (`owner_ask::published`).
- A lockdown-off challenge taken for a phone ask lives as long as the ask,
  still single-use.

The model is `proofs/access_model.py` ASK-BIND, ASK-SHOWN, ASK-RANK,
ASK-ROUTE, ASK-CLOSE, ASK-SILENCE, ASK-ONCE and ASK-FLOOD, each with a mutant
its check must catch, and `proofs/formal/membership.ivy`
`held_signs_only_shown` (mutant `sign-unshown`).

## 8. Route asks: the use of another device's network

A device that wants another device's network (a subnet the router reaches) or
wants it as its exit node asks with the one request model, no new object or
verb. The model is `proofs/access_model.py`: `REQ_VERBS` adds `route` and
`exit`, the setup `("device_b", "device_c", None, REQ_ROUTE_ASKS)` runs every
life, and REQ-ROUTER and REQ-EXIT each have a mutant its check must catch
(`router-key-grants`, `exit-rank1-grants`, `exit-one-touch-primary`). The route
vectors cover the two words too (13,440 rows).

- **The request.** `Request { grant, at, note }` whose grant is the route grant
  from the asker on the router with exactly the asked prefix:
  `Grant { from: Device(asker), verb: Route(prefix), target: Device(router), until }`.
  Its note's machine line is `ask:route` or `ask:exit`, with the asked
  `for:<token>`; a route ask is never part of a multi-verb ask. It lives 24
  hours (`Asked::ttl`), and a newer ask by the same asker to the same router
  supersedes it, as any re-ask does. Lockdown refuses it with no card.
- **Who approves.** Only the router's owner, with owner proof, from any device
  (`AnswerFrom::TargetOwner`). The router's own device key never approves the
  use of its network: what a router says it reaches is unprovable from its key,
  so its signature over that claim proves nothing to the device that installs
  the route (`Engine::route_prefix_rank` counts owner credentials only). It may
  decline. An exit (`0.0.0.0/0`, `::/0`) is approved only at rank 2 or more
  (a passkey, Touch ID, the phrase): an accept signed with the owner key held
  in a file (rank 1) counts for nothing, the request stays pending, and that
  key is never an exit ask's one touch (`requests::route` and
  `one_touch_order` skip `CredKind::Primary` for an exit). The same rule as
  `owner_plan::needs_rank2_signer`, which counts an `Answer` approving an exit
  as the exit grant, so the ceremony asks for rank 2 and defaults to no.
- **The grant.** The bridge gates a route `Answer` exactly like a device-verb
  one: it becomes the router's route grant only while `state` is `Accepted` by
  it (`request_model_verb` in access_store.rs). Before this, any held route
  `Answer` naming a held request was a grant, so the router's own key could
  answer its own network into a grant.
- **CLI** (`cli/src/signed_requests.rs`). `tunlion requests` lists the signed
  requests under the consent asks ("phone asks to use studio's network
  192.168.1.0/24", "phone asks to use studio as exit node" with what approving
  it does); `requests approve <id> [--for <len>]` signs the owner's `Answer`
  through the owner-proof ceremony (the router's key never), and `requests
  deny <id>` declines (the router's key, or owner proof) or, on the asker's
  own request, withdraws. Ids are the request's hash, a hex prefix of at least
  8 digits; 1 to 20 decimal digits stay the consent store's. `requests --json`
  fills `access_requests`, with `capability` `route` or `exit` and `network`.
  `signed_requests::file_route_ask(router, prefix, wants)` files an ask (the
  asker's device key signs the `Request`).
- **Desktop.** The card reads the row as the CLI does (`ux::signed_title`), is
  always kind 2 (owner proof) for a route, and shows on the router only with
  owner proof at hand; an exit carries the one warning.
- **Open.** The asker's entry point (a refused `tunlion grant <me>
  route:<cidr> --on <router>` on a device without owner proof, and `set
  exit-node <router>` with no grant) lives in files owned by another lane and
  calls `file_route_ask`; the desktop's "Ask owner" runs the same command. The
  Android app has no request card yet (`TunlionCore.ownerRequests` is an
  unimplemented stub), so a route card there needs that surface first.

## 9. Run asks: one script, one account, one device, once

An agent asks to run an exact script as a named account (root included) on a
named device; the owner approves; the target runs those bytes once. The model
is `proofs/access_model.py` (RUN-*, each invariant with a mutant).

- **The request.** `Request { grant, at, note }` with
  `Grant { from: Device(asker), verb: Run { account, script }, target: Device(t), until: at + 1h }`,
  note `ask:run`. `Run` is never a standing grant: the object decoder refuses it
  in a `Grant` or a batch, and the bridge never turns its `Answer` into one.
  The script is printable ASCII, tabs and newlines, at most 16 KiB
  (`run_script_ok`), so what is read is what runs.
- **The engine.** `Asked::Run { digest, root }`, the digest over account and
  script (`run_digest`). It lives 1 hour. Only the target's owner approves it,
  at rank 2 or more for root (`run_rank`); the target's own key and the asker's
  key never do, and it is never one-touched. The answer is exactly the asked
  grant: same script, account, devices and end. A decline or withdraw beats an
  approval.
- **The target** (`approved_run::admit`). The exec open carries only
  `run: <request id>`; script and account are read from the target's own store.
  It starts only for the asker, while the approval has not ended (no clock
  slack), with the asker not frozen, removed or under a never, as an account
  the daemon lends, at the rank the account's uid needs (uid 0 is root by any
  name). It claims the run on disk before spawning (`approved_run::claim`), so
  a restart or a second open never runs it again; a failed claim starts
  nothing. The device's history records `run <sha12> as <account>`. Output goes
  to the asker and is not stored. Windows targets refuse.
- **Who sees it.** A run's `Request` and `Answer` carry the script. They go to
  the owner's devices, and to a key-joined device only when it is the asker or
  the target (`key_record_visible`).
- **CLI.** `tunlion exec <account>@<device> --request < script.sh` files the
  ask, waits and runs; the same command resumes the same ask. `tunlion
  requests` shows the whole script and its SHA-256; `approve` takes no `--for`;
  `deny` also stops an approved run that has not started. `requests --json`
  rows have `capability: "run"`, `account`, `script`, `script_sha256` and
  `as_root`.
- **Phone.** The asking device, when it is one of the owner's, sends the
  approving `Answer` to the owner's phone as an owner ask (section 7), with no
  person at its terminal. The card shows the device, the account, the digest
  and every line of the script. A phone is asked only about the asking
  device's own run. A decline there withdraws the request.
- **Desktop.** Run asks are not offered as cards (`AccessRequest::fits_a_card`)
  until the desktop shows the script.
