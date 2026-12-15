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

## Open divergence

A removed device's own daemon keeps admitting overlay routes to members over
relay links (the members do not admit it). The rule book says a revoked
device has none. The driver leaves that device's own view out until the rule
book or the daemon changes.

## Known bug it catches

On `aebf1777` (the announce waits on the fleet certificate) the relay
variant fails: `setup a`, `group_join c` shrinks to those two steps, and the
journey `code_join_then_owner_add` fails at step 1. On `14dca12b` and later
10,000 sequences pass.
