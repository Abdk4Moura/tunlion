# MASQUE CONNECT-IP prototype (lane work, not product code)

Design: docs/design/masque-connect-ip.md. Paths are the lane's (/var/tmp/masque).

- `src/`: server and bench in one binary. `capsule.rs` is the RFC 9484 codec (no tunlion types),
  `gate.rs` calls `tunlion_access::filter::check`, `bench.rs` is the Phase 3 client and sink.
  `src/main.rs` includes `crates/filament-signal/src/hybrid_kx.rs` by path.
- `goclient/`: a standard client (quic-go connect-ip-go) running the Phase 2 scenario.
- `run-loopback.sh <hybrid-only|hybrid-first|classical>`: Phase 2 on loopback, no root.
- `root/run-netns.sh`: Phase 3 in two network namespaces; reviewed and run by the owner's root.
