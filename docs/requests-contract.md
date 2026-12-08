# Requests: the M2 to M5b contract

The one request model (CONTRACT.md "Requests: one model", `proofs/access_model.py`
REQ-*) is built in four parallel pieces: M2 (engine and bridge), M3 (CLI), M5
(window, tray, popover) and then M5b (the freeze card). This page fixes what
they build against, so none waits for another. The model is the spec; where this
page and the model differ, the model wins and this page is fixed.

Card text and layout are the design lane's (the requests UX spec, written in
parallel). The shapes below carry every field a card needs: who (`asker`), what
(`verb`), which device (`target`), how long (`wants`, `accept`, and the lengths
from `api_types::card_lengths`), until (the end the picked length gives), the
route (`route`) and the state (`state`).

No new verbs, flags, settings or object fields. If a piece seems to need one, it
stops and asks the orchestrator.

## 1. Objects, and the withdraw

A request is the signed `Request { grant, at, note }` (Device-signed by the
asker), one grant verb each: an ask for two verbs is two requests. An answer is
the signed `Answer { request, scope }` (Either-signed): `scope` is the grant it
makes, `None` declines.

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

## 2. Order: first held on this device

An `Answer` carries no time, and gossip delivers in any order. The engine reads
"before" as "first held before, on this device": the bridge keeps, in the
device's own state (`LocalState`, not an object, not a setting), the time it first
held each `Request` and `Answer`, and passes it as `held_at`. In that order the
model's rules apply step for step (`requests::state`):

1. the first of: a withdraw, a newer request for the same thing (same asker,
   target and verb; a later `at`, or the same `at` and a greater id), a
   decline, or an accept that fits the card, decides the request; nothing after
   it changes the state;
2. events held at the same moment are taken in that order (withdraw first);
3. answers from anyone but the target or its owner, accepts that do not fit
   the card, and anything held at or after the request's expiry count for
   nothing;
4. with nothing decided: `expired` from `made + TTL` (24 h, 1 h for shell), where
   `made` is the signed `at` but never later than first held, else `open`.

So an accept held before a withdraw stands (the model keeps its grant), and one
held after does not. Two devices that held objects in a different order can
disagree in a race; the target decides for itself, and it has one order.

REQ-CARD on the engine side is a bound (`scope_fits`): the same asker, target and
verb, an end after the answer was held and no later than the card's longest
length (30 days, or the asked length up to a year). The exact card (the length
picked, `today` to local midnight) is held by the client test in M3.

REQ-TEMP is the grant's introduction (an answer's scope carries `intro`, and a
grant ends with it); `state` does not repeat it. Lockdown does not change
`state`: an answer made meanwhile is recorded and counts when lockdown ends; the
decision refuses (W6).

## 3. Rust

`crates/tunlion-access/src/requests.rs` (new; engine.rs is not edited):

| item | what | filled in |
|---|---|---|
| `route(&RouteQuery) -> Route` | the model's `route`, row for row | M2 |
| `one_touch_order(&RouteQuery) -> Vec<AtHand>` | REQ-SIGN: primary key first, then passkeys; a failed or cancelled one is dropped and the ask routed again | M2 |
| `lockdown(&Local) -> bool` | always false until W6; W6 changes only its body | here |
| `target_ui(&str) -> TargetUi` | always `Unknown` (routes as headless) until a liveness signal exists (section 6) | here |
| `ttl(Verb)`, `TTL`, `SHELL_TTL`, `HeldRequest::{made, expires, asked, same_thing}`, `card_max_end` | the TTLs and the card bound | here |
| `scope_fits(&HeldRequest, &Scope, held_at) -> bool` | REQ-CARD, engine side | M2 |
| `answer_from(&Engine, &HeldRequest, &Signer) -> AnswerFrom` | REQ-OWNER: `Target` (the target's device key, not cut), `TargetOwner` (a live owner credential, and the target is owner-enrolled here), `Asker`, `Other` | M2 |
| `state(&HeldRequest, &[HeldRequest], &[HeldAnswer], now) -> RequestState` | section 2 | M2 |
| `Route::word`, `Route::device`, `RequestState::word` | the wire words | here |

`Route` has the model's four results: `OneTouch(asker)`, `TargetPerson(target)`,
`Primary(owner's primary)`, `Refused(Refusal::Lockdown)` (files are never
refused). `RouteQuery` is the model's inputs: `at_hand` (the asker's credentials
that sign at once: `CredKind::Primary`, at hand only on that person's primary, or
`CredKind::Passkey`, anywhere; the phrase is never at hand), `asker`, `target`,
`target_owner`, `owner_primary` (`None` when the owner has none or none is known),
`target_ui`, `lockdown`, `verb`.

`crates/filament-peerloop/src/access_store.rs` (the bridge), new items only:
`RequestRow { hash, asker, target, note, held, state }` and
`request_rows(store, local_device, local_state, clock_now) -> Vec<RequestRow>`
(M2 fills it in). M3 reads requests only through it.

## 4. JSON: `requests --json` and the desktop's answer path

`cli/src/api_types.rs` (the file both the CLI and the desktop compile):
`RequestsReport.access_requests: Vec<AccessRequest>` (absent when empty), each:

| field | meaning |
|---|---|
| `id` | the request's hash, hex; what `requests approve` and `deny` take |
| `asker` | who: the asking device's name here |
| `verb` | what: `files`, `folders` or `shell` (the wire word; the card words it) |
| `target` | which device, by name |
| `until` | the asked end, Unix seconds; null for no end |
| `wants` | the asked length as a `--for` word (`3d`, `never`), from `until - at` |
| `accept` | the one-click length, `accept_window(wants)`; null when the person picks |
| `made`, `expires` | made (signed `at`, never later than first held), and made + TTL |
| `note` | the asker's note, or null |
| `answer_here` | this device is the target (answers with its device key) |
| `owner_here` | a live owner key of the target's owner is held here (answers as the owner, one touch) |
| `mine` | this device asked it (the asker side: the waiting line) |
| `route` | `{to, device}`: `to` is `Route::word`, `device` the name that has the card (null when refused); computed with nothing at hand |
| `state` | `RequestState::word` |

Listed: every request whose target is this device, or one of this mesh's
owner-enrolled devices (its owner answers from anywhere, with a passkey when no
owner key is held here), while `open`; and every request this device asked
(`mine`) until `expires`, in any state. Every field reads as
its default when absent, so a line from an older CLI still reads. The golden is
`api_types_tests::access_request`.

The card's lengths are one function, `api_types::card_lengths(wants)` (the
desktop's `length::lengths` is now that function): the usual four (1 hour,
today, 7 days, 30 days), the one-click or asked length first, never no end. Its
rows are the model's `REQ_CARD_LENGTHS` (`api_types_tests::card_lengths_are_the_models`).

The desktop's answer path extends `desktop/common/src/answer.rs`, M5:
`AnswerRequest` gains `#[serde(default)] request: Option<String>`, the signed
request's id (then `id` is 0). `plan` acts on it only when a fresh
`requests --json` lists an `access_requests` entry with that `id`, `asker ==
peer`, `verb == capability`, the same `wants`, and `state == "open"`; else
`Gone`. It runs `requests approve <id> --for <len> -y` or `requests deny <id> -y`
(on the asker's own request, `deny` is the withdraw). The length rules are the
existing ones (`pick_ok` over `card_lengths`; `today` as minutes to local
midnight; no end never offered for a signed request).

## 5. Who owns what

Three implementers in parallel (M2, M3, M5); M5b starts after M5 merges. No file
is edited by two of them.

| piece | owns (edits) | fills in | done when |
|---|---|---|---|
| M2 | `crates/tunlion-access/src/requests.rs`; `crates/tunlion-access/tests/request_route.rs`, `request_life.rs`; `crates/filament-peerloop/src/access_store.rs`; `proofs/README.md` (the line saying the Rust replay exists) | `route`, `one_touch_order`, `scope_fits`, `answer_from`, `state`; `request_rows`; first-held times in `LocalState`; an `Answer` becomes a grant (in `convert_object` and the `grant_rows` names) only when `state` is `Accepted` by it; a decline or withdraw is visible to the outsider whose request it names (`object_visible_to_outsider`) | `cargo test -p tunlion-access --test request_route --test request_life` passes with every `#[ignore = "enabled by M2"]` removed (all 8,064 vector rows, the extra rows, the life rows); new bridge tests in access_store.rs: `an_answer_grants_only_when_its_request_is_accepted`, `a_withdraw_is_the_askers_own_decline`, `a_decline_reaches_the_asker`; a revert arm: put back today's ungated `Answer` to grant conversion and see `a_withdraw_is_the_askers_own_decline` fail |
| M3 | `cli/src/access_ask.rs`, `refusal.rs`, `requests_report.rs`, `fleet_ui/requests.rs`, `ask_window.rs`, `status_cmd.rs` (the `requests` arm), `cli_def.rs`, `main.rs` (one `mod` line), `tests.rs` (the hint checker), `owner_proof.rs` (if signing needs it), `api_types.rs` and `api_types_tests.rs`; new `cli/src/request_flow.rs` | `request_flow`: `at_hand_here() -> Vec<AtHand>` (a live owner-device key held here; a passkey only where the CLI can use one without a typed secret), `card_answer(row, pick, now, today_end) -> Object` (the exact `Answer` a card signs), the offer at each refusal site of #1051 (one touch: the card, then primary key, else passkey, else the phrase prompt; else the `Request` and one waiting line; Esc signs the withdraw; resume on `accepted`); `requests_report::access_requests(...)` building section 4 from `request_rows`; `requests approve|deny <id>` for a hex id (`cli_def` `id: u64` becomes `String`: decimal is the consent store's, 8 or more hex digits a signed request's prefix) | `request_flow::tests::the_signed_answer_equals_the_card` (every length `card_lengths` offers, `today` included: the signed scope is the card's verb, target and end); `requests_report::tests::signed_requests_carry_route_state_and_lengths` (`wants` from `until - at`, `accept`, `expires` 1 h for shell, the listing rule); the hint checker (`tests::hint_problems`) run over every new line, no command and no key in any; `api_types_tests` green; a real tmux run on a lease of the three routes plus Esc |
| M5 | `desktop/common/src/answer.rs`, `length.rs`; `desktop/popover/src/window_model.rs`, `window.rs`, `lib.rs`, `model.rs`; `desktop/ui-slint/asks.slint` (and `components.slint` if needed); `desktop/tray/src/app.rs`, `notice.rs`; `desktop/popover/fixtures/window.json`; `desktop/popover/tests/*`; `desktop/scripts/uia-dump.ps1` | `window_model::signed_requests` reads `AccessRequest` (the wire word through `ask_verb`); `signed_answer_args` for `answer_here`, `owner_here`, and the asker's withdraw; kind 2 live, not preview only; the asker's waiting line (`mine` and `open`) naming `route.device`; `AnswerRequest.request` and `plan` (section 4) | `answer::tests::a_signed_request_is_answered_only_while_open`; `window_model::tests::signed_requests_read_the_contract_shape` (the fixture in the new shape, `verb` a wire word); popover_states and window_asks states for kind 2 and the waiting line, light and dark; the desktop tests, the popover e2e and the Windows UIA step green |
| M5b | after M5 merges: `desktop/popover/src/window.rs` (the "Lost or stolen" action only); new `desktop/popover/src/freeze_card.rs`; `cli/src/freeze_cmd.rs` if the CLI needs a change | the freeze card (who, which device, until: now) and its one touch, through the existing `tunlion freeze <device> -y` | `freeze_card::tests::the_freeze_signed_is_the_card_shown`; a popover_states render of the card, light and dark |

Shared hooks:
- `cli/src/api_types.rs` belongs to M3 after this change. M5 reads it and
  changes nothing in it; a shape change goes through M3 with a golden.
- `access_store.rs` belongs to M2. M3 calls `request_rows` and reads
  `RequestRow`, nothing else.
- `desktop/common/src/length.rs` belongs to M5; its `lengths` is a re-export of
  `api_types::card_lengths`, so the CLI's rows change only in M3's file.

## 6. Open, for the orchestrator

- **Liveness.** No existing signal says a target has a live acceptance UI, so
  `target_ui` is `Unknown`, which the model routes as headless: the card goes
  to the owner's primary whenever the owner has one. The target's own person
  can still answer (`requests`, the window), since both answer. A real signal
  (a fleet liveness fact, a registered tray) is a decision for the owner.
- **First-held times** are new local bookkeeping (section 2). They are not an
  object field or a setting.
- **An earlier, unmerged request branch** (`posture-groups`) has its own
  `tunlion_access::requests` and a `tunlion ask` verb. This contract does not
  build on it; whichever lands second merges into this module.
