# MASQUE CONNECT-IP prototype (lane work, not product code)

Design: docs/design/masque-connect-ip.md. Paths are the lane's (/var/tmp/masque).

- `src/`: server and bench in one binary. The bench decides nothing about access: `fixture.rs` keeps a
  signed object store (the owner's phrase signs each control command as an object) and the product's
  `Gate` reads it; `echo.rs` answers a packet the gate passed and counts; `bench.rs` is the Phase 3 client
  and sink. The RFC 9484 codec is the product's (`l3/connect_ip/capsule.rs`). `src/main.rs` includes
  `crates/filament-signal/src/hybrid_kx.rs` by path. The crate is its own workspace, so it repeats the
  root's `[patch.crates-io]` and starts from the root's `Cargo.lock`.
- `goclient/`: a standard client (quic-go connect-ip-go) running the Phase 2 scenario.
- `run-loopback.sh <hybrid-only|hybrid-first|classical>`: Phase 2 on loopback, no root.
- `root/run-netns.sh`: Phase 3 in two network namespaces; reviewed and run by the owner's root.
