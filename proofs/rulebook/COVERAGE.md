# What the rule book checks, and what it does not

Written from the CLI's own command list (`tunlion --help`) and from what
`oracle.compare` reads (`model.expect` keys against the observation `real.observe`
builds). A fact a person is shown that appears in no row marked CHECKED is a
hole: a defect there cannot turn a run red. Update this file when a row changes
state; a row is CHECKED only when `model.expect` has a claim for it AND a consumer
observes it per viewer.

## What the fuzzer explores today (and what it does not)

* Random, seeded sequences (`fuzz.py --seed`), each at most `--steps` actions
  long, over 3 devices (a, b, c). The actions are the 19 in `model.RULES`:
  setup, code_join, group_join, owned_join, legacy_join, upgrade, owner_add,
  rename, remove, grant, revoke, restart, offline, online, partition, heal,
  reset_device, exec, send, ping_ip, ping_name (legacy_join and upgrade need the
  previous build). Which action runs next is chosen at random among those the
  model allows, biased towards edges not yet covered.
* One CI run is about 10 sequences of 8 steps. At the last run: 59 of 5891
  (state-key, action) edges covered. That is a sample, not exploration.
* The exhaustive part is `python3 -m proofs.rulebook graph --devices N`: it
  enumerates every (state-key, action) edge of the MODEL. The state key is the
  sorted (history, online) pairs, a partition bit and an any-grant bit, so it
  does not see names, credentials, rename counts, which devices a grant joins
  or what any device shows. It checks that the model's rules are total and
  loop-free, not that the product agrees.
* One exhaustive walk runs on the product's own store and engine:
  `access_store::tests::a_live_credential_is_always_held_on_a_device_in_good_standing`
  (crates/filament-peerloop) applies every order of 12 owner ledger actions
  (enrol, credential add, remove, freeze, unfreeze and credential remove, each
  for two devices) to depth 5: 271453 orders, 1586 distinct stores judged
  (a store already walked with as many steps left is not walked again), about
  1 s. It runs in the peerloop shard of `test.yml` under a 60 s nextest budget
  (`.config/nextest.toml`). It checks one claim: a credential the engine counts
  live is held on a device in good standing.
* One cross-end guard runs on the real gossip code:
  `access_store::tests::what_a_device_shows_a_peer_the_peer_accepts_for_every_pair_of_roles`.
  Five devices (two owner devices, a group member, an owned-key member, a
  paired device), stores grown by seeded random gossip pushes; after every
  push, for every ordered pair, what `visible_set_at` shows is what the peer's
  gossip filter takes. Same budget. It found the grant hang's class: a key
  member's own history, a paired device's request, and objects an owned-key
  member signed were shown and refused, so two fingerprints never agreed.
* Nothing else runs every action order against the product. The mesh actions
  (joins, partitions, grants, renames) are reached only by the random sequences.

## The audit: every fact a person is shown

Status: CHECKED = the model claims it and a consumer compares it per viewer.
PARTLY = checked for some viewers, states or fields. HOLE = shown, never
compared. (`dec` is the MAPPING decision the divergence is stamped with.)

| output (command) | facts a person reads | status | where |
|---|---|---|---|
| devices rows (`devices`, tier FLEET/KEY) | who is listed, per viewer | CHECKED | `members`, `listing` (dec membership) |
| devices names | the name each viewer shows for each device, signed rename, reset ghost suffix | CHECKED | `names` (dec device_ref) |
| devices online column | online or not | PARTLY | `views` agree with `reach` and `exec` for one link; the column itself is not given a model value |
| devices caps, grantedCaps, accessUntil, capEnds, certExpires, channel, ephemeral | what a device may do and until when | HOLE | only the grant set drives the `exec` outcome |
| devices tier of a delegated or legacy record | tier word | PARTLY | `owner_actions` offered for a legacy record |
| `id` (certified devices, role, holdsOwnerSigningKey) | who is certified; role | HOLE | read only to find the device key |
| `status` standing (removed, frozen) | a device's own standing | PARTLY | checked once, after a `remove` of a device that was online (`do_remove`); not for a reset, a freeze, or later |
| `status` daemon, connections | daemon up, pid | HOLE | read to restart, not compared |
| `owner list` credentials | which credentials exist, rank, kind, live or cut, the device each is held on, `credentials: N/M live` | HOLE (this audit closes it, see below) | the model has no credential state |
| `owner add`, `owner remove` | a device gets its own credential; a credential is retired | PARTLY | `owner_add` action; `owner remove` is not an action |
| `reset` output | what was wiped; the line that the credential stays listed | PARTLY | the empty config dir is checked (`reset_empty`); the line is not |
| `remove` screen and result | items kept; who is told | PARTLY | keep? answered by default; `standing` after (see above) |
| `grants` list | each grant, by name, its end | HOLE | grants only change `exec` outcomes |
| `grant`, `revoke`, `never` results | allowed, refused, why | PARTLY | `exec` outcome per pair (`ok`, `not-granted`, ...); `never` is not an action |
| `freeze`, `unfreeze` | a frozen device is cut everywhere | HOLE | no action |
| `requests` (access others asked for) | pending asks and their answers | HOLE | |
| `pending` (queued owner changes) | what is queued | HOLE | only the "queued" path of an owner action is never taken |
| `join-key create`, `join-keys` | keys, uses, devices joined | PARTLY | `group_join`, `owned_join` actions; the list is not read |
| `history` | who used a device | HOLE | |
| `reach` (direct/relay, rtt) | link up and the route word | PARTLY | `links` up/down; the route (direct, relay) is not claimed |
| `send`, `exec` outcomes | ok / not-granted / not-member / offline / revoked | CHECKED | `send`, `exec` (dec exec_send_outcome) |
| L3 ping by IP and by name | reach, name resolution | CHECKED | `l3`, `dns` |
| daemon verdicts (notice, ignored) | "device of another owner", ignored announce | CHECKED | `notice`, `ignored` |
| `addr` | the overlay address | PARTLY | read to identify devices, not compared across devices |
| `doctor` | link diagnosis | HOLE | |
| `receive`, `mount`, `forward`, `expose`, `shell` | transfers, mounts | HOLE | `exec`/`send` outcomes only |
| `update`, `demo`, `skill`, `logs` | | HOLE (out of the mesh rule scope) | |
| any action's exit status and words | the ceremony exits 0; a refusal carries its words | CHECKED since 5d88a372 | `_check_ceremony` (rename, remove); `run()` results for the other verbs are compared by the claims above |

## Holes that hid a real defect

* Owner credentials. The model had no credential state, so "a removed device's
  credential stays listed" could be neither confirmed nor refuted. A real run
  (scratch homes on one host) showed: `remove` already cuts the credential held on
  the device (`owner list`: `cut [on <device>]`, `credentials: 2/3 live`); the
  credential is listed live only from the device's `reset` until it is removed.
  The reset says so on its own screen. This audit makes that a claim.
* The ceremony driver ignored exit status and output (fuzz seq 8, bf64641c): a
  `rename` that was refused ended after the yes and passed as "signed".

## Plan, in order

1. `owner list` per owner-device viewer: the live and total credential counts
   (the model counts the phrase, each owner-key device, each reset owner device
   not yet removed, and each removed one as cut); the reset line. Red first.
2. `freeze`/`unfreeze`, `never`, `grants` list, standing after a reset,
   routes.
3. The ledger walk checks one claim; the engine's other ledger facts
   (standing after a freeze, a reset) are not yet claims of the walk.
