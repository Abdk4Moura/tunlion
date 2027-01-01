# Tunlion documentation

Start with the [README](../README.md) for installation and first use, and the
[CLI guide](../cli/README.md) for every command. This directory holds the rest,
sorted by who reads it.

## Where things live

| Folder | What it holds |
|---|---|
| `user/` | references for people running tunlion |
| `protocol/` | normative wire specifications other implementations follow |
| `design/` | how and why the system is built; each file states its status |
| `security/` | security boundaries and review records |
| `contributing/` | building, testing and the house rules for code |
| `operations/` | running the hosted services and publishing releases |

Authority, highest first: [`CONTRACT.md`](../CONTRACT.md) is the normative
cross-component protocol and UI contract; `protocol/` specs are normative for
their area; design documents are not implementation claims unless their status
line says built. If a design and the tree disagree, the tree wins: fix the
document. [`CHANGELOG.md`](../CHANGELOG.md) is the release history.

## User

- [Fleet: connect your own devices](user/fleet.md)
- [Environment variables](user/env-vars.md)
- [Temporary access](../cli/docs/temporary-access.md) and
  [routing](../cli/docs/tunlion-routing.md) (also `tunlion man routing`)
- [Self-hosting](../deploy/README.md), [desktop app](../desktop/README.md),
  [Android app](../android/README.md)

## Protocol

- [Local discovery, version 1](protocol/local-discovery.md)
- [PAKE pairing](protocol/pake-pairing.md)
- [Requests](protocol/requests.md)

## Design

Identity and access:
[access](design/access.md),
[access agreements](design/access-agreements.md),
[fleet auto-mesh](design/fleet-automesh.md),
[device removal](design/removal-service.md).

Transport and links:
[direct transport](design/direct-transport.md),
[adaptive transport](design/adaptive-transport.md),
[transport lifecycle](design/transport-lifecycle.md),
[link liveness](design/link-liveness.md),
[transfer state machine](design/transfer-state-machine.md),
[durable peer session](design/durable-peer-session.md),
[convergent session](design/convergent-session.md),
[hole punching](design/holepunch.md),
[direct-to-relay fallback](design/direct-to-relay-fallback.md),
[L2 per-stream QUIC](design/l2-perstream-quic.md),
[UDP-hostile networks](design/udp-hostile.md),
[local transport performance](design/local-transport-performance.md).

Overlay and routes:
[ADR-0001 WireGuard L3](design/adr-0001-wireguard-l3.md),
[L3 over relay](design/l3-over-relay.md),
[overlay durability](design/overlay-durability.md),
[overlay kernel mode by default](design/overlay-kernel-default.md),
[Windows overlay service](design/windows-overlay-service.md),
[subnet routes](design/subnet-routes.md),
[overlay port capture](design/overlay-capture.md),
[built-in ssh server](design/ssh-server.md).

Discovery and signaling:
[local discovery](design/local-discovery.md),
[decentralized rendezvous](design/decentralized-rendezvous.md),
[edge signaling](design/edge-signaling.md).

Reliability ledgers:
[browser](design/resilience-browser.md),
[CLI](design/resilience-cli.md),
[transport resilience](design/transport-resilience.md),
[observability](design/observability.md).

Structure:
[platform boundaries](design/platform-boundaries.md),
[cross-platform capabilities](design/cross-platform.md),
[sans-IO core](design/sans-io-core.md),
[engine driver](design/engine-driver.md),
[core library](design/core-library.md),
[libtunlion](design/libtunlion.md),
[view model](design/view-model.md),
[product interface](design/product-interface.md),
[tile interaction](design/tile-interaction-v2.md),
[startup and footprint](design/footprint.md).

## Security

- [Security policy](../SECURITY.md) and [privacy statement](../PRIVACY.md)
- [Mount containment](security/mount-containment.md)
- [`--shell-user` permission boundary](security/shell-user-permissions.md)
- [Web shell review](security/web-shell-review.md)
- [Reviewing signed structures](security/signed-struct-review.md)
- [Proofs](../proofs/README.md): the model checks CI runs

## Contributing

- [CONTRIBUTING](../CONTRIBUTING.md), [code map](contributing/code-map.md),
  [dev container](contributing/devcontainer.md)
- [The fast dev loop](contributing/dev-loop.md) and
  [the CI fast lane](contributing/ci-fast-lane.md)
- [Output rules](contributing/output-rules.md): what the CLI may print
- Testing: [user flows](contributing/testing/user-flows.md),
  [coverage ledger](contributing/testing/coverage-ledger.md),
  [topology coverage](contributing/testing/topology-coverage.md),
  [per-OS CI](contributing/testing/per-os-ci.md),
  [durability soak](contributing/testing/durability-soak.md),
  [rule-book fuzzing](contributing/testing/dst-rulebook-fuzz.md),
  [artifact registry](contributing/testing/artifact-registry.md),
  [test allowances](contributing/testing/test-allowances.md),
  [tunlion in CI](contributing/testing/ci-dogfood.md)
- [The lab](../lab/README.md) and [chaos fuzzing](../fuzz/chaos/README.md)

## Operations

- [Cloudflare signaling duplicate](operations/cf-signaling.md)
- [apt and rpm repositories](operations/packaging-repos.md)
- [Android release signing](operations/android-release-signing.md)
- [Desktop owner setup](../desktop/OWNER-SETUP.md) and [signing](../desktop/SIGNING.md)
- [Status page](../deploy/status/README.md), [showcase](operations/showcase.md)

## Status lines

Every design document states its status near the title: built, partly built,
proposed, or historical. A proposal is not a claim about the shipped tree.
Session notes, handoffs and dated plans do not belong in the repository.
