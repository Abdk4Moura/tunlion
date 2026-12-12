# Model-to-code mapping checks: substring inventory

The Python proof models calibrate against the Rust tree. Some did so by
substring-matching source text, which breaks on formatting-only edits while
the property holds (the S5 held-expression failure on the class-A branch)
and passes on a real change that keeps the one matched line. This inventory
lists every source-matching check in `proofs/*.py`, its state, and what
guards the property semantically now or later.

## Converted in this change (semantic guard, substring deleted)

| Model check | Property | Semantic replacement |
| --- | --- | --- |
| `link_manager_model.py` S1 (`source_stale_ms`) | `WARM_RELAY_STALE_MS` value | Calibrated literal in the model; `link_manager::tests::model_constants_match_the_python_model` asserts the production value |
| `link_manager_model.py` S4 (`source_const`) | Flap parameters (early/proven/strikes/window/base/cap) | Calibrated literals; Rust `model_vectors` replay runs production `FlapParams::DEFAULT` over the generated vectors, plus the value assertions above |
| `link_manager_model.py` S5 held expression | Warm-hold held = verified + daemon + carrying | `warm_hold_skips_only_a_held_daemon_link` and the `model_vectors` warm replay in Rust |
| `stall_ladder_model.py` coherence guard | `MAX_ATTEMPTS`, `WATCHDOG_SECS` values | Calibrated literals in the model; `limits::tests::ladder_bounds_match_the_python_model` asserts both production values |

## Retained (substring checks with no vector coverage yet)

Kept deliberately: deleting them before a behavioural equivalent exists
would lose the property, which is worse than a brittle check. Each needs a
trace-vector or behavioural test before it can go.

| Model check | Property guarded | Candidate semantic replacement |
| --- | --- | --- |
| `link_manager_model.py` S2 | `warm_link_for` resolves only through `warm_link_for_in`/`place`; no second resolver in `daemon_ctl.rs`; no caller-local stale window | Behavioural Conn test over `warm_link_for` with a stale relay link |
| `link_manager_model.py` S3 | `serves_requests` = eligible + peer_daemon; `place` filters on it; resolver observes `peer_daemon` | `place`/`serves_requests` unit tests over link shapes (partly in `model_vectors` warm replay) |
| `link_manager_model.py` S5 (remainder) | `unlink` records direct-link ends; cooldown consulted before relay commitment in `start_direct_inner`; prober checks cooldown before firing; `sid_retired` checked before `maybe_adopt` | Existing `warm_identity_tests` behaviour tests per item; verify each, then delete |
| `link_manager_model.py` S6 | Fleet arm block reads transport liveness (`is_dead`) | `a_fleet_arm_is_blocked_only_by_a_held_pair_link` (warm_identity_tests) — verify equivalence, then delete |
| `link_manager_model.py` S7 | Cooldown refusals owe their fleet arm; upkeep fires owed arms | Fleet-link behaviour tests for owed arms |
| `transport_upgrade_model.py` GATE 0 | Calibration anchored in tree state (`rearm_channel_ready` presence) | Behavioural trace over the promotion path in the simulator |
| `transport_upgrade_model.py` transition guard | Deleted transition stays deleted (`direct_pending.remove` absent from `start_direct_inner`) | Simulator scenario for supersede-without-cancel |
| `transport_upgrade_model.py` main-design checks | No promotion teardown in `start_direct_inner`; exactly one `drop_link`, of an already-dead link | Simulator promotion scenario asserting make-before-break |

## Not source checks

`access_model.py`, `names_model.py`, `card_vectors.py`, `object_vectors.py`,
`browser_key_vectors.py`, `channel_kex_vectors.py`,
`temporary_access_vectors.py`, `history_vectors.json` consumers, and the
other vector generators compare generated vector files against expectations
(their own outputs), not against Rust source text. They are trace/output
checks already and need no conversion.
