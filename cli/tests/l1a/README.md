# L1-a PAKE first-pairing gates

Standalone validation for the SPAKE2 first-pairing change (spec
`docs/L1-pake-protocol.md` §10). These run on **port 8093** (a private fixture
backend), independent of the main `gates.sh` suite (which pins 8077).

## Prerequisites

```sh
# build the CLI
( cd ../.. && cargo build --release )
( cd ../../../pake && cargo build --release --bins )
# regenerate + commit the browser WASM if pake/src changed
( cd ../../../pake && ./build-wasm.sh )
# start the fixture backend on 8093 (eventlet, claim-limit pinned)
( cd ../../../backend && PORT=8093 FIL_ASYNC_MODE=eventlet FIL_SELF_MONKEYPATCH=1 \
    FIL_CLAIM_LIMIT=1000000 python app.py & )
```

Every script is parameterized by env with sane defaults (resolved relative to
the script), so no edit is needed for a fresh checkout:

```sh
# defaults: BIN=../../target/release/tunlion, SERVER=http://127.0.0.1:8093
BIN=path/to/tunlion SERVER=http://127.0.0.1:8093 bash gate1_mutual_key.sh
# gate6 also takes PY (the backend venv python) and BACKEND_DIR
PY=/path/to/venv/bin/python bash gate6_downgrade.sh
# the mjs gates resolve frontend/pake artifacts relative to the repo root
```

Codes are the current 2-word `adj-animal-NNNN` shape (a `send --word` mints its
OWN numeric nameplate, so a claimer uses the FULL minted code, not the phrase).

## The seven gates

| # | script | property |
|---|--------|----------|
| 1 mutual-key        | `gate1_mutual_key.sh`    | two real `tunlion pair` procs, same code → identical pinned secret; confirmation passes |
| 3 wrongpw-burns     | `gate3_wrongpw_burn.sh`  | wrong password REFUSED, nothing stored, nameplate BURNED, no silent retry |
| 5 caps deny-default | `cargo test capability_deny_by_default` (in `cli/`) | empty caps refuse a gated action; "transfer" is the L0 baseline; not escalatable |
| 6 downgrade-refused | `gate6_downgrade.sh`     | a v:2-stripping server (FIL_FORCE_V1) is refused; no v2 path stores a server-readable secret |
| 7 no-regression     | `gate7_noregression.sh`  | vanilla send/recv still transfers; remembered v2 devices reconnect unchanged |
| 9 transfer-pake     | `gate9_transfer_pake.sh` | `send --code` / `recv <code>` run the SHARED ephemeral SPAKE2 ceremony, transfer byte-exact, and persist NO secret (discarded after auth). Parameterized by `BIN`/`SERVER`. |

Backend crypto + the relay-blind NEGATIVE assertion (words never reach the
server): `python -m unittest backend.tests.test_pair_codes`.
Shared SPAKE2 crate unit tests (incl. reflection-rejected): `cargo test` in `pake/`.

Gates 6 and 7 restart the 8093 backend; gate 6 needs `FIL_FORCE_V1`.


Gates 2 and 4 are now the pairing model (proofs/pairing_key_schedule_model.py)
and the known-answer vectors (crates/filament-pair/vectors/pair_session_v1.json,
checked natively and by frontend/src/net/app/__tests__/pakeVectors.test.mjs).
