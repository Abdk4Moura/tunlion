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

## Role election computed three ways (E, done)

`polite_role` (uid tuple, then sid) in `crates/filament-transport/src/net.rs`
is antisymmetric by construction and tested over all tuples. Beside it,
`polite_role_legacy` ("knowingly non-antisymmetric") was still called from
`cli/src/l2.rs`, `conn/builds.rs`, and `conn/direct.rs` whenever the peer uid
was not yet in the roster, and `direct::answerer_for` re-derived the same
comparison for QUIC workers, with a fourth copy in the browser
(`webrtc.js`). The skew case is one end knowing the peer uid while the other
does not: they run different comparisons and can both take the same role.

Owner now: `polite_role` alone. The legacy branches are deleted (Rust and
JS); without a peer uid the build, workers, CLI dialer, and browser link all
defer election until presence delivers the uid. `answerer_for` remains as a
thin wrapper computing the same tuple for QUIC worker roles. Size was M;
landed this session.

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

## Model-to-code mapping by substring (partially converted)

The Python proof models calibrated against Rust by regex-matching source
text (constants, function bodies, ordering). A formatting-only edit broke
`link_manager_model.py` S5 while the property held, and a semantic change
keeping the matched line passed silently. Inventory:
`docs/audits/model-source-checks.md`. Converted: S1/S4 constants and the
stall-ladder bounds (calibrated literals, Rust value assertions and the
`model_vectors` replay guard them), S5 held expression (behavioural Rust
tests). Retained pending trace coverage: link_manager S2/S3/S5-remainder/
S6/S7 and the transport_upgrade GATE 0 / transition / main-design guards.
Size: M remaining, per retained check as simulator scenarios land.

## Route word from admission, not observation (fixed)

`route_label` published `lan` for any LAN-admitted link, including a peer
that reached the host over the internet, so devices showed a carrier
phone as on the LAN. The internal admission label is still useful for
dedup, but the published word now derives from the observed remote
address: `lan` only when that address is on-link. Owner:
`daemon_ctl::route_label` over `RouteFacts.remote` (#1249). Size: S, done.

## Refusal inferred by elimination (fixed for LAN pairing)

Any ceremony error was reported to the person as "the code was rejected",
with a clock read undoing it only for spent budgets. Outcomes are now
typed at the ceremony boundary (`PeerRefused` only from the peer's explicit
frame, `ConfirmFailed` from MAC verification, delivery confirmed by
transport ack before close). Owner: `CeremonyFailureKind` in
`cli/src/lan_pair.rs` (#1247). The browser/server claim path still returns
untyped abort strings; that surface belongs to the browser lane. Size: S
per remaining ceremony surface.

## Readiness inferred from socket files and sleeps (open)

Several gates and commands treat a bound socket file, a pidfile, or a
slept interval as "ready", while the loop may take seconds more to answer
(direct-flap sampler's first sample timed out 5 s after the banner;
up-twice retry, #1229). The daemon's ready edge (loop answered a control
request) is class B, owned with the link-liveness lane; until it lands,
gates wait for an actual control answer instead of file existence.
Size: S per gate, M for the production edge.

## Human output stream inferred by scrapers (open)

Human `ui::say` lines go to stderr by design; data goes to stdout via
`out_line`/JSON. Harnesses that scrape stdout for human lines read nothing
(the durability soak grants check) and diagnose the wrong layer. Owner:
typed `--json` outputs for anything a script reads (the soak now parses
`grants --json`); human lines stay free-form on stderr. Size: S per site.

## Role election (done above, moved here for the record)

The legacy sid-only branch is deleted; deferral without a peer uid replaces
it in builds, workers, and the CLI L2 dialer, and the browser defers with
retained pending state. Owner: `polite_role` alone (`net.rs`, `webrtc.js`).
