# Rule-book fuzzing in the simulator

`crates/filament-peerloop/tests/dst_rulebook.rs` runs the rule book
(`proofs/rulebook`) against the deterministic simulator. The driver holds no
model. It talks to `python3 -m proofs.rulebook serve` (`enabled`, `step`,
`check`, `coverage`), so the actions, their preconditions, the expected state
and the oracle all come from the one rule book.

## What it does

1. Walks the rule book: each step is picked from `enabled` by a seeded
   generator, biased toward transitions the rule book has not seen.
2. After every step it builds the simulated mesh the model's state describes
   and runs it: who is enrolled in the access stores, who was removed, who is
   running, who is cut off, who ever held a certificate the owner signed. The
   same state runs on direct links and with every link forced onto the relay.
   Identical worlds run once.
3. It reads what each daemon decided (the overlay control plane: which peers
   hold an admitted route, `SimOutcome::l3_routes`) and sends it to `check`.
4. A divergence is shrunk through the same bridge and printed as a replayable
   list of actions.

`tests/dst_l3.rs` holds the two hand-written journeys of the overlay decision
(direct and relay). `rulebook_journeys` runs every journey in
`proofs/rulebook/journeys.py` first.

## Run

    RULEBOOK_SEQS=10000 RUSTFLAGS="--cfg tokio_unstable" \
      cargo test -p tunlion-peerloop --features sim --test dst_rulebook -- --nocapture

`RULEBOOK_SEQS` (default 200), `RULEBOOK_LEN` (steps, default 12),
`RULEBOOK_SEED` (default 1), `RULEBOOK_DEVICES` (default `a,b,c`). The last
line reports "N of M transitions covered" and the device history paths.

## What the simulator can and cannot observe

Observed: `l3` (the admission decision, no packets). Not observed, so not
compared: `dns`, `names`, `exec`, `send`, `links`, `members`,
`reset_empty`. The simulator has no data plane and no exec server.

## Known failing case (a daemon bug, the model is right)

A removed device must hold no overlay routes. Its own daemon keeps the ones
it admitted over relay links after the owner removes it. `rulebook_fuzz`
(seed 1, 10,000 sequences) finds it and shrinks it to
`setup b`, `owned_join c`, `remove c` (`l3 c>b`: model false, real true).
`a_removed_device_holds_no_overlay_routes` pins it and stays red until the
daemon drops its routes when it learns it is revoked.

## Known bug it catches

On `aebf1777` (the announce waits on the fleet certificate) the relay
variant fails: `setup a`, `group_join c` shrinks to those two steps, and the
journey `code_join_then_owner_add` fails at step 1. On `14dca12b` the
routing decisions pass; only the failing case above remains.

## Optional observations

`RULEBOOK_OBSERVE` lists what the driver observes (default `l3`).
`RULEBOOK_OBSERVE=l3,send` adds `send`: one small file from every running,
uncut device to every other device, through the sim's warm sender
(`send:acked` is `ok`; `send:gaveup:...no warm path` is a refusal). A refusal
only says no live link was found; the reason the rule book names for it
(`revoked`, `not-member`, `offline`) is read from the enrolled and removed
sets the world was built from, so reachability is observed and its reason is
not. A device cut off from signaling has no control socket in this world, so
it has no send to observe.

Open with `send` on: `setup b`, `code_join a` gives model `send b>a` = ok and
real = no live link, while `a>b` is acked. In this world a code-joined device
holds no certificate and no pair record, so the primary's daemon has no name
to address it by. Whether production resolves such a device by name (a code
join always stores a pair record) or the world lacks the record is not
settled, so `send` stays opt-in until it is. The unreached outcome is never
mapped to the model's answer.

`exec` is not observed: the sim has no exec server.

`RULEBOOK_REPLAY=<json>` with `rulebook_replay` prints what was observed at
every step of one sequence, on direct links and on the relay.
