# tunlion-core

tunlion as a library any process can call. Android is what forced the surface
into existence. It is one caller. A desktop embedding or another language
binding uses the same types.

Contract: `docs/design/core-library.md`.

Slice 1 opens an explicit config directory and mints a recoverable identity.
`Core::start` now composes the reduced library host, takes the same-root engine
lease and runs the real `recv::dispatch::drive`, waiting for readiness.
`Core::stop` / `stop_blocking` join it; `start_with_dispatch` remains for Rust
embedders that supply their own dispatch. It never spawns the `tunlion` binary.
The remaining real server/daemon handlers are listed in
`docs/design/engine-driver.md`.

`stop` / `stop_within` join the dispatch and reap its outcome. `Drop` is only a
fallback: it requests cancellation, releases the root lease and shuts the
instance runtime down non-blocking (`shutdown_background`), so it is safe inside
an async context but does not prove the epilogue returned. Reopening the same
directory immediately can race abandoned work. A task that finished on its own
stays `FinishedUnjoined` (never `Stopped`) until `stop` joins it.

## Joining as one of an owner's devices

`join_invitation` on a signed own-device invitation returns `joining_line`:
one line saying whose devices this one joined (the owner's name and the start
of its key). Show it as information. There is no question: claiming the
invitation was this device's consent and the owner said yes when it signed, so
the one yes in the ceremony is the owner's. The join records the inviter.
