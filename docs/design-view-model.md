# One view model for every surface

## Problem

Each surface derives its own answers today. The CLI merges warm links,
records, and timestamps into device rows; the desktop projects CLI JSON and
shortens raw keys with its own regexes; Android snapshots device state
separately; the web client derives readiness from channel events. The same
device can therefore be "online" in one surface and absent in another, be
shown by a raw key on one surface and a name on another, and carry a route
label that describes which module admitted it rather than the path it
actually arrived on (the "on the LAN" phone on a carrier network).

## Target: the daemon publishes one typed snapshot

The daemon already owns every input. `list-warm` is the seed of the model:
one reply, produced by the daemon, that every surface can render. The
versioned schema (additive fields only) is:

```json
{
  "v": 1,
  "devices": [{
    "ref":    {"label": "Pixel", "shortKey": "key 55f0 0019",
               "key": "<64 hex>", "keyName": "<addressing name>"},
    "state":  "up | suspect | down | proving | absent",
    "route":  "lan | direct | relay | direct over eth0 | unknown",
    "rttMs":  42,
    "lastSeen": "<unix seconds, history only>",
    "membership": {"by": "owner"},
    "lockdown": true
  }],
  "asks": {"pending": 2}
}
```

Ownership of each field, one owner each:

- **ref**: `DeviceRef` resolution in the CLI (`dispatch::devices_view`):
  the verified label, the short key form, the full key, and the addressing
  key name. No surface formats a key. The full key appears only in `key`.
- **state**: the one link-liveness verdict per selected generation. A
  device is online only in state `up`. `lastSeen` is history and never
  promotes a device to online.
- **route**: `daemon_ctl::route_label`, derived from the selected link:
  `lan` only when the observed remote address is on-link
  (`net::is_on_link_addr`); a LAN-admitted link whose remote is public is
  `direct`. Relay and WebRTC paths come from the selected ICE pair, and an
  unreadable pair is `unknown`, never guessed.
- **rttMs**: present only in state `up`, from the same ACK that earned it.
- **asks**: pending owner asks, counted by the daemon that holds them.

## Outcome wording

Ceremony and request results are typed enums at their source
(`CeremonyFailureKind`/`CandidateFailure` for LAN pairing; the same pattern
for other ceremonies). One table maps each typed outcome to the sentence a
person reads, owned beside the CLI UI. Surfaces render the sentence for the
outcome they received; they never re-derive a refusal from an error string,
a clock reading, or the absence of a reply. `Refused` exists only where a
mechanism stated it (an explicit peer frame, or a failed confirmation
check).

## Contract tests

Extend the recorded-fixture contract tests begun in #1225/#1226: fixtures
are recorded daemon replies, and every surface test renders from them.
Invariants checked over the fixtures:

1. No string field except `ref.key` matches 16 or more hex digits.
2. `state: up` is the only state any surface renders as online, and
   `rttMs` appears only there.
3. `route: lan` appears only with an on-link remote address in the fixture
   (the WAN-through-the-LAN-listener regression is a required fixture).
4. Every device row's label equals its `ref.label`; key names appear only
   as addressing names, never as labels.

## Migration order

1. Daemon: additive `v`, `state`, and `rttMs` fields on `list-warm`
   (route already published; semantics per above). No new CLI verbs.
2. CLI `devices`/`status`: render rows from the snapshot fields, deleting
   local presence, route, and label derivation.
3. Desktop: render from the same fixture shape; delete its key regexes
   once the contract test proves no field needs them.
4. Android embedded core snapshot: same schema fields.
5. Web: project the browser link's observations into the same verdict
   vocabulary; the daemon is not the browser's clock.

## Non-goals

No new control operations. Reachability probes stay explicit diagnostics,
never a second status oracle. Authorization decisions are not part of the
view model and never read display state.
