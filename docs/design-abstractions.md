# Abstractions survey: computed twice, inferred instead of owned

Short survey (no code changes). Each entry names the evidence, the single
owner proposed, and a rough size. Items already fixed on a branch are marked
with their PR; the rest are proposals for later slices.

## Already owned (done while auditing)

| Area | Was | Owner now |
| --- | --- | --- |
| Release channel | Five workflow copies of the prefix-strip/hyphen prerelease test; the desktop copy differed and marked every release a prerelease (#1239) | `scripts/release-channel.sh` (#1248) |
| Device display names | Label/short-key/key-name logic repeated at three row sites | `DeviceRef::resolve` in `cli/src/dispatch/devices_view.rs` (#1250) |
| Published route word | `lan` meant "admitted by the LAN module", including over the internet | `daemon_ctl::route_label` from the observed remote address (#1249) |
| Ceremony refusal | Any error read as a refusal by elimination | Typed `CeremonyFailureKind` at the ceremony boundary (#1247) |

## Role election computed three ways (E, open)

`polite_role` (uid tuple, then sid) in `crates/filament-transport/src/net.rs:1357`
is antisymmetric by construction and tested over all tuples. Beside it,
`polite_role_legacy` (net.rs:1378, "knowingly non-antisymmetric") is still
called from `cli/src/l2.rs:924`, `conn/builds.rs:695`, and
`conn/direct.rs:2484` whenever the peer uid is not yet in the roster, and
`direct::answerer_for` (direct.rs:1659) re-derives the same comparison for
QUIC workers, with a fourth copy in the browser (`webrtc.js`, checked by
`polite_role_matches_browser`). The skew case is one end knowing the peer
uid while the other does not: they run different comparisons and can both
take the same role.

Owner: one role function over inputs both ends provably hold (both uids once
presence has delivered them; defer the build until then, or the negotiated
transport role), with the legacy branch and `answerer_for` deleted. Touches
lane-adjacent build code, so it waits for coordination with the cutover.
Size: M.

## Platform service management beyond macOS (open)

`cli/src/platform/service.rs` owns the adapters (systemd user unit, launchd
plist, Windows guidance) behind `ServiceHost`, but the surroundings are
computed per platform at each call site: host detection (`has_systemd`,
`/run/systemd/system`), frozen service names asserted by test
(`frozen_service_names`), UAC/privilege wording, and the install/restore
flows in `up_logs`. The macOS install defects are owned by the other lane;
Windows and Linux still infer state (is it installed, is it stale) from
timer-and-probe patterns rather than one recorded service state.

Owner: one `ServiceState` per platform behind the existing adapter
(installed unit identity, argv hash, owning host), read by install, status,
and update paths. Size: M.

## Android build variants and signing (open)

`android/app/build.gradle.kts:10` wires a single debug signing config to a
checked-in preview keystore path, while release signing, per-ABI variants,
and the version source live in separate Gradle files and CI matrix entries
(android.yml reads the version in several jobs). Variant and signing facts
are inferred in each place instead of owned once.

Owner: one Gradle convention (version from the single release source,
signing config selected by variant name, keystore path from one property).
Size: S.

## Fixed ports and sleep-readiness in gates (H, partially done)

Gate scripts still name fixed fixture ports in or near the ephemeral range
(`direct-flap-gates.sh` PORT=8192 was collision-free only by luck on one
box; a build-1 run showed the class directly when 38226 hit an ephemeral
allocation), and readiness is a sleep or a poll loop in dozens of scripts.
The proxy PAC test now binds port 0 and reads the banner (#1253).

Owner: fixtures bind port 0 and report the bound port (banner or stdout
line); readiness is an event the fixture emits. The simulator removes
timing from decision-level gates entirely. Size: M in pieces.

## Test-count and budget floors (H, open)

Gate-count tables became floors (#1195) and CI timeout/size caps were
raised to fit oversubscribed runners (#1215, #1216, #1228). A floor accepts
a dropped gate plus an unrelated addition; a raised cap hides growth.

Owner: gates declare stable names and the ratchet checks the set; budgets
are set from recorded p95 durations on reserved CPU, with an alarm on
growth. The allowance guard (#1244) stops new exceptions from landing
without a tracked root issue. Size: M.

## Presence derived by consumers (open, cutover-owned)

Until the link-liveness cutover, "online" was recomputed by warm-hold,
`list-warm`, upkeep lastSeen refreshes, CLI device rows, the embedded core
snapshot, and the web client, each with its own activity rule. The cutover
publishes one verdict per generation; the view-model design
(`docs/design-view-model.md`) makes every surface render that one verdict.
Size: covered by the cutover plus the view-model migration.
