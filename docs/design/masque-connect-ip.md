# MASQUE CONNECT-IP: standard clients join a tunlion device's overlay

Status: DESIGN for owner approval, with the Phase 2 and 3 results of the masque lane in section 14. No product code.
Written 2026-12-30 on `work/masque-connect-ip`, cut from `work/fresh-mesh` at
`9f1165788`. Owner decision of 2026-12-19: tunlion's QUIC link supports MASQUE
CONNECT-IP (RFC 9484, over HTTP Datagrams, RFC 9297), so standard clients can
join a device's overlay. quinn changes go upstream; a fork is kept meanwhile.

Companions (branches, not on `work/fresh-mesh`):
`docs/design/quic-link-extraction.md` (section 5.1 to 5.3 sketch the framing,
the mode split and the MTU work; this document is the detailed design of that
mode), `docs/design/quic-over-turn.md`, `docs/design/wireguard-link.md`,
`docs/design/wireguard-edge.md` (the other non-tunlion peer design; this one
follows its object model).

Sections 1 to 13 are the design as first written (2026-12-30). Section 14 holds
what the prototype and the measurements then showed, and where they change
the design. Where the two disagree, section 14 wins.

## 0. Summary

| Question | Proposal | Decided by |
|---|---|---|
| Who serves | A tunlion device with the L3 overlay on, on its own UDP endpoint (section 2), ALPN `h3` | P2 |
| ALPN split | `filament-direct/3` (frozen) and `filament-pair/1` unchanged; `h3` added as a third ALPN, dispatched after the handshake on the negotiated protocol | P2 |
| Server proof | TLS certificate, self-signed, SPKI hash given at enrolment | P2 |
| Client proof | TLS client certificate (Ed25519), bound to the session by TLS itself; RFC 9729 later | P2: does the standard client send one |
| Client identity | A new leaf object, never a credential, never a device that can sign device-layer objects | owner |
| Scope | The existing grants (`Connect`, `Route`) with the client as `Grantee::Device`; nothing new in the engine | filter test |
| ADDRESS_ASSIGN | One /128 from the overlay prefix, derived from the client key; an optional v4 from `198.18.0.0/15` only when the v4 plane is on | P2 |
| ROUTE_ADVERTISEMENT | Exactly the prefixes the engine says the client may reach, re-sent when the rules change | P2 |
| MTU | Inner packet at most 1280 at start (the TUN MTU), raised with the link; ICMP Packet Too Big from the link's real limit | P3 |
| Crates | `h3` 0.0.9 plus `h3-datagram` 0.0.3 for the HTTP/3 side; no CONNECT-IP crate exists, we write one (about 400 lines) | P2 |
| Upstream | A quinn datagram hook only if the prototype shows we need one; the CONNECT-IP codec upstream to `h3` as a proposal after it works | P2/P3 |
| Enforcement | The existing L3 gate, one `Engine::decide`, no second filter; a differential test against it | section 8 |

## 1. What exists today (read from the tree)

- The direct link: quinn 0.11.9, TLS 1.3 with X25519MLKEM768 only, ALPN
  `filament-direct/3` (`crates/filament-transport/src/direct.rs:313`), frozen:
  "Both ends offer and accept this ALPN alone" so an older build fails the
  handshake instead of silently losing a lane. The local pairing carrier uses
  `filament-pair/1` on the same listener (`direct.rs:317`). Peer auth is a MAC
  over the TLS exporter with the pair secret, not a certificate.
- The L3 engine (`crates/filament-peerloop/src/l3`): one TUN per node, a route
  table from overlay IP to link, one pump per link, every inbound packet through
  `gate.rs` (the imperative shell around `tunlion_access::filter`), outbound
  recorded for conntrack. `too_big.rs` answers oversize packets as a router
  would.
- Datagrams today are bare IP packets in QUIC DATAGRAM frames; IP and heartbeat
  are told apart by the first nibble (`transport/direct/datagrams.rs`). The
  extraction doc moves this to CONNECT-IP framing on every link.
- The object store (`crates/tunlion-objects`): signed objects; kinds are
  `Owner`, `Device`, `Either` signed (`object.rs`, the `kinds!` table).
  Credentials have ranks (`CredKind::rank`: phrase 3, passkey 2, owner-device
  key 1) and `Store::check_signer` refuses a `CredAdd` whose kind outranks the
  signer (`store.rs:113-126`). A device key is Ed25519 only
  (`SignedBy::Device` refuses any other algorithm).
- Grants: `Grant { from, verb: Use(files|folders|shell) | Connect | Route(prefix),
  target, until, ... }`, plus `Never`. The engine decides by
  `Engine::decide`.
- Overlay addressing: `addr_from_pubkey` is `PREFIX(48) || SHA256(domain ||
  pubkey)[..10]` (`crates/filament-overlay/src/lib.rs`), plus an opt-in v4 plane
  in `198.18.0.0/15`.

Discrepancy to correct: the extraction doc names the native ALPN `tunlion/1`.
The real, frozen one is `filament-direct/3`. This design keeps it and does not
rename it.

## 2. The serving device

A device serves CONNECT-IP when all hold: the L3 overlay is on, the owner has
enabled serving (a setting, see section 12, not a verb), and at least one client
is enrolled. Otherwise the `h3` ALPN is not offered and a client's handshake
fails at ALPN, which leaks nothing.

Dispatch (decision, coordinator, 2026-12-31: a separate UDP endpoint; this replaces the
same-listener design the first draft of this section described):

1. CONNECT-IP has its own socket, port and rustls config
   (`l3/connect_ip/tls.rs`): ALPN `h3` only, TLS 1.3 only with the hybrid
   post-quantum group as the only key exchange (section 15, item 3), and a
   client certificate that is asked for and proved but not trusted. It is
   started only while the `connect-ip` setting is on, by the daemon's upkeep
   (`L3::set_connect_ip`), and closed when the setting goes off.
2. The direct listener is not touched. `server_config_with_alpn`, the ALPNs
   `filament-direct/3` and `filament-pair/1`, and their handshakes are
   byte-identical; no client certificate is requested on them.
3. The default port is **4437/UDP** (`listener::DEFAULT_PORT`), not a
   registered one. It is a constant, not a flag; if it must be configurable
   it becomes a value of the `connect-ip` setting, which the owner has to
   approve first.
4. The listener's key is made once and kept in the config directory
   (`connect-ip-tls.pk8`, owner-only), so the pin a client holds (the SHA-256
   of the server key's public half, written into the client's credential
   file) survives a restart. The key signs this listener's handshake and is no
   one's identity.

What this costs: one more UDP port to open, and for TURN and punching to know
about when a client is behind them. What the first draft's options (a) and (b)
would have cost: a client certificate request seen by every direct dialer, or a
change to the shared server config of the frozen paths.

A serving device does not become a relay. A client is a leaf: it reaches this
device and what the rules let it reach through it (section 6), nothing else.

## 3. Authenticating a non-tunlion client, and mapping it to access objects

### 3.1 What the client proves

A standard client (quic-go `connect-ip-go`, a browser stack, a MASQUE proxy
client) knows TLS and HTTP. So:

- Server: a self-signed certificate, Ed25519, generated by the device, stable.
  The enrolment output carries its SPKI SHA-256 for the client to pin. The TLS
  handshake still requires the X25519MLKEM768 group; a client that cannot do it
  is refused, as a tunlion peer is. (Whether mainstream clients offer it today
  is a P2 question; if the standard client cannot, the owner decides between
  a classical group on `h3` only and no standard client. See section 12.)
- Client: a TLS client certificate whose public key is the identity. TLS binds
  it to the session (CertificateVerify signs the transcript), so a relay that
  terminates TLS cannot replay it. This is what the standard Go and Rust stacks
  do with no extra code. RFC 9729 (concealed authentication) is the later
  option for clients that cannot do mutual TLS; it binds through the exporter
  as our own MAC does. A bearer token is refused: it is not bound.

Key algorithm: Ed25519, to match `DeviceKey` (32 bytes). An ECDSA P-256 client
key has no `DeviceKey`. Either the client is told to use Ed25519 (the tools can
make one: `openssl genpkey -algorithm ed25519`, Go's `ed25519`), or the leaf
object (3.2) carries a hash of any key. Proposal: Ed25519 only in v1, because
the overlay address is derived from a 32-byte key.

### 3.2 The object that makes it a client, and why it is not a device

Today the only way to be a principal in a rule is to be an enrolled device
(`Enrol { device, ... }`), and an enrolled Ed25519 device key can sign every
`SignedBy::Device` kind (`Pair`, `Publish`, `Redeem`, `Left`, `Request`,
`History`, `OwnerAsk`). A CONNECT-IP client must not get that. Reusing `Enrol`
for it would hand a laptop's TLS key the ability to publish services and ask
the owner's phone to sign things.

Proposal (wire-format change, owner decision, section 12): one new kind,
`ClientEnrol { key: [u8;32], name, until, scope_groups }`, signed `Owner`, with
these properties, enforced in `Store::check_signer` and by a guard test:

1. A key that is only a client key is not in the device set, so no
   `SignedBy::Device` object it signs verifies. (Rank 0 in the sense of
   section 9.)
2. It is a valid `Grantee::Device` and `Target::Device` for `Connect` and
   `Route` only, as wireguard-edge section 0 row 3 does for a `WgPeer`. `Use(files|folders|shell)`
   is refused when the rule is made, and the engine ignores one if it appears.
3. It has an `until`, defaulting to a bounded time, like a guest.
4. Revocation is `Remove`, `Freeze` or expiry at the serving device with no
   cooperation by the client: the next decision refuses, and the server closes
   the CONNECT stream.

If the owner prefers no new kind: the fallback is `Enrol` with a device flag
`leaf`, with the same four rules. Nothing about the engine differs.

### 3.3 The mapping at connect time

After the handshake the server has the client's certificate public key. One
function, `client_identity(cert) -> Option<ClientKey>`, looks it up in the
verified store. Unknown or expired: the CONNECT request is answered 403 and the
connection closed, counted in `l3.access`. Known: the identity (the key, never
a name) is carried by the leaf link, and every decision for packets of this link
names that key as the subject. The overlay address is derived from the key
(section 4), so the address-equals-key rule that the gate relies on for source
checking holds for clients too.

## 4. ADDRESS_ASSIGN from the overlay address plan

- The server sends one `ADDRESS_ASSIGN` capsule (RFC 9484 section 4.7) with
  the client's overlay address as a /128 (`addr_from_pubkey` of the client key,
  same function as a device, a new domain tag is not needed because the key
  space is the same and collisions need a 2^80 preimage).
- If the v4 overlay plane is on, a second entry assigns the key-derived v4 from
  `198.18.0.0/15` (the same derivation as devices). v4 is sent only if the
  client sent `ADDRESS_REQUEST` for it; a client that asks for nothing gets the
  v6 address.
- The client may send `ADDRESS_REQUEST` with a preferred address. The server
  honours it only if it equals the derived one; any other request is answered
  with the derived address. (There is no pool: address = key is the invariant.)
- Source check: every inbound packet must have source equal to the assigned
  address. A packet with another source is dropped and counted before the gate
  decides (cryptokey routing equivalent).
- Address change: only on re-enrolment with a new key. No renumbering mid-link.

## 5. ROUTE_ADVERTISEMENT, limited by access rules

- The server sends `ROUTE_ADVERTISEMENT` (RFC 9484 section 4.8) as ranges of
  addresses with IP protocol 0 (any), and it contains the prefixes the engine
  says this client may reach: the overlay addresses of the devices that `Connect`
  grants allow it to reach, and the prefixes of `Route` grants. Never the whole
  `/48` unless a rule says so.
- Computed by one function from the same engine that gates packets, so the
  advertisement and the filter cannot disagree. On any store change (grant,
  revoke, `Never`, expiry) the server recomputes and sends a fresh capsule; the
  client replaces its set (the RFC says the latest set wins).
- The advertisement is a hint, not enforcement. A client that routes outside it
  is still filtered per packet (section 8). The tests below check both.
- A client with no grant gets an address and an empty advertisement, and every
  packet is dropped and counted.
- Exits: a `Route(0.0.0.0/0)` or `Route(::/0)` rule for a client turns this
  device into an exit for it. That is the highest-risk rule and needs rank 2
  to make (section 9).

## 6. MTU

- CONNECT-IP datagram payload is a quarter stream ID varint (1 byte for the
  first request stream), context ID 0 (1 byte), then the packet. Overhead is
  2 bytes more than a bare datagram, 38 bytes in all with the QUIC short header,
  connection ID, packet number and tag (extraction doc 5.3).
- The serving device advertises no inner MTU in a capsule (there is none in RFC
  9484); the client learns it from datagram size limits and ICMP. So the server
  must answer for it: `too_big.rs` runs on the client's link exactly as for a
  peer, from the link's current `max_datagram_size`: ICMPv6 Packet Too Big, or
  ICMP fragmentation needed for v4 with DF.
- Start: `initial_mtu` is `L3_MTU + DATAGRAM_OVERHEAD` as the extraction doc
  sets; the `h3` listener must apply the same transport config, or a standard
  client would start at 1200 and black-hole full-size packets. Guard: the same
  transport test as the direct link (a full-size datagram at handshake
  completion), run on the `h3` path.
- A standard client sends packets up to its own interface MTU. Without a
  signalled value it may send 1500-byte packets that never fit. The PTB reply
  is the mechanism; whether the reference clients obey it is measured in P2
  (a DF ping of 1400 bytes must get an answer or an ICMP error, never silence).

## 7. The ALPN split beside the frozen protocol

| ALPN | Who | Handshake | State |
|---|---|---|---|
| `filament-direct/3` | tunlion device to tunlion device | exporter MAC, pair secret | frozen, byte-identical |
| `filament-pair/1` | local pairing | SPAKE2 over the exporter | unchanged |
| `h3` | standard CONNECT-IP client | TLS with server certificate and client certificate | new |

Rules: no tunlion peer ever negotiates `h3` and no standard client
`filament-direct/3`; a tunlion peer that offers only the direct ALPN is never
mistaken for a client (the same argument `PAIR_ALPN` makes). The `h3` path never
runs the direct handshake's code, so a defect there cannot weaken peer
authentication, and a defect in the peer path cannot admit a client. Both
paths end in the same L3 engine, with different subjects.

The extraction doc's "native mode over `tunlion/1`" uses CONNECT-IP framing
between tunlion devices. That is a separate, later step and is not required
for this one: a standard client interoperates through `h3` alone.

## 8. Packet-filter enforcement and the differential test plan

One filter. `l3/gate.rs` calls `tunlion_access::filter` for each packet with the
link's proven subject. The leaf link supplies the client's key as subject. There
is no CONNECT-IP-specific decision and no kernel filter (no nftables rule is
written for it): this is the same rule as wireguard-edge row 4.

Inbound (client to overlay): source must equal the assigned address, then the
gate decides subject = client key, object = destination. Outbound (overlay to
client): decided at the serving device by the same gate with the client as the
target, since a leaf cannot decide for itself. Replies to allowed flows pass by
conntrack, as for peers.

Differential tests (each runs the same packet list against two implementations
and asserts the decisions are equal):

1. **Engine vs gate.** For a table of (client rules, packet) cases, the verdict
   from `Engine::decide` equals the verdict from the leaf link's gate path. The
   table is generated from the rulebook (`tests/dst_rulebook.rs` already
   enumerates rule shapes) plus: `Connect` to one device, `Route` to a prefix,
   `Never`, expired `until`, revoked grant, frozen device, a client with no rule.
2. **Advertisement vs filter.** For the same table, a destination is in the
   server's `ROUTE_ADVERTISEMENT` if and only if some packet to it passes the
   filter (for ICMP echo, TCP SYN and UDP to each tested port). Any
   advertised-but-filtered or filtered-but-unadvertised destination is a failure
   unless the rule is port-scoped and the advertisement says "any protocol",
   which is listed explicitly as the one allowed difference.
3. **CONNECT-IP vs native.** The same flow list through a CONNECT-IP leaf link
   and through a native peer link with the same grants gives the same verdicts;
   only the subject differs.
4. **Rule change mid-flow.** Revoke a grant, advance the clock past `until`,
   `Freeze` the target: the next packet after the store update is dropped, and
   the advertisement shrinks, within one decision (no timer).
5. **Spoofing.** Wrong source address, a packet with a context ID the server
   did not register, a malformed capsule, a datagram before the CONNECT is
   accepted, a datagram for another stream ID: all dropped and counted, none
   reaches the gate's allow path.
6. **Fuzz.** The capsule parser and the datagram framer under the existing
   `dst_link_fuzz` harness style.

Phase 2 covers the live equivalents in namespaces: allowed ping works, a deny
rule blocks it, and revoking mid-flow stops it, with the real standard client.

## 9. Consistency with the owner-key rank model

The model: rank 3 = recovery phrase, rank 2 = passkey or Touch ID key (a
Secure Enclave key), rank 1 = the device's owner key held in a file, the
primary device's included (corrected 2026-12-31 to follow `requests.rs`; the
`Genesis` comment in `tunlion-access` said otherwise and is fixed on this
branch). A credential is added only
by a signer of at least its rank; the phrase only as the genesis; removal and
exceptions take rank 2 (`store.rs:113`). No key may create a credential above
its own rank.

How this design stays inside it:

1. **A client key is not a credential.** It is never a `CredAdd`, has rank 0,
   and can sign nothing (3.2, rule 1). So it can never add or remove a
   credential, directly or by a chain. As built (17), the store accepts a device-signed object from any
   Ed25519 key, a client's included, and the engine gives it no effect: a client's own signature never
   passes `signer_may`. The guard is the model's CLIENT-SIGN property (a client-signed route or connect
   grant counts for nothing) and its mutant, not a store refusal.
2. **Enrolling a client does not exceed the enroller.** `ClientEnrol` is
   `SignedBy::Owner`, so any held credential may sign it, as `Enrol` can today.
   The scope a client gets is a separate step, and is bounded by rank so that
   a client is never more powerful than the key that made it:
   - rank 1 (device file key): a client with `Connect` grants to named
     devices, bounded by `until`.
   - rank 2 (passkey, Touch ID): the above plus `Route` of a prefix, and
     no expiry.
   - `Route(0.0.0.0/0)` or `Route(::/0)` (exit): rank 2 only.
   - rank 3 (phrase): nothing more; the phrase is for recovery, not routine use.
   This follows the existing precedent that an allowance (`Exception`) takes rank
   2. It is a proposal: today a `Grant` is `Either`-signed with no rank test, so
   the rank bound needs one check in `check_signer` for a grant whose grantee is
   a client key. Decision for the owner (section 12).
3. **No upward path through the client.** A client's authority is capped by the
   grants that name it, and those can be revoked by any rank-2 key. A rank-1
   device that made a client cannot raise it above what rank 1 may make, and
   cannot prevent its removal.
4. **Setup ceremony.** Enrolling the first client from a device that only holds
   a rank-1 key asks the owner's phone (`OwnerAsk`) for anything above the
   rank-1 scope, the same flow as other owner actions.

## 10. Crates, upstream and fork

Checked on crates.io 2026-12-30 (read as at that date):

| Crate | Version (updated) | Use |
|---|---|---|
| `h3` | 0.0.9 (2026-12-10) | HTTP/3 server: extended CONNECT, SETTINGS, QPACK. Used as is. |
| `h3-quinn` | 0.0.12 (2026-12-10) | `h3` over quinn. Used as is. |
| `h3-datagram` | 0.0.3 (2026-12-10) | RFC 9297 datagrams for `h3`: quarter stream ID and context. Used as is. |
| `quiche` | 0.30.2 (2026-12-18) | Other QUIC stack with HTTP/3 and datagrams; not used (we are on quinn). |
| `connect-ip` | none on crates.io | Standard clients: `quic-go/connect-ip-go` (Go, MIT, pushed 2026-12-28). It is the reference client for P2. |
| `masque` | 0.0.0 (2025-02-13) | Empty placeholder. Not usable. |

So there is no Rust CONNECT-IP crate. We write one: a small module with the
capsule codec (ADDRESS_ASSIGN, ADDRESS_REQUEST, ROUTE_ADVERTISEMENT, with the
RFC 9484 ordering and overlap rules), the datagram framer and the request
parse. It is its own crate, `connect-ip` working name, with no tunlion type in
its API, so it can be offered upstream (to the `h3` project) or published, as
the owner chooses.

quinn: the plan is to need nothing. QUIC DATAGRAM, `max_datagram_size` and
`Connection::send_datagram` exist. Candidates for upstream, to be confirmed by
the prototype and measurement, not assumed:

1. A time-bounded datagram send queue (extraction doc 5.4): today the 1 MiB
   buffer drops the oldest on overflow and is a standing queue under load.
   Measured by P3 at 20 ms.
2. Datagram priority or a way to bypass the congestion controller for tunneled
   traffic. Measured, and only if the first does not close the gap.
3. A `max_datagram_size` change notification, so the MTU is pushed rather than
   polled.

Each goes upstream as a small PR with the benchmark that justifies it; the fork
(pinned git dependency) carries the same patch until it lands. Anything specific
to tunlion (the gate, rank rules, the object kind) stays in tunlion and is never
upstreamed.

## 11. Phase 2 and 3 plan

Phase 2 (prototype), built in its own directory outside the product crates
(`/var/tmp/masque/proto`):

- A test binary: quinn + `h3` + `h3-datagram` + our codec, a CONNECT-IP server
  that assigns one address, advertises one route, and forwards packets to a TUN
  in a network namespace; the gate is the real `tunlion_access` filter on a
  small rule table.
- The standard client is `connect-ip-go`'s example. **Go is not installed on
  this machine** (`go` not found). Installing it means downloading the official
  toolchain tarball into the lane's own directory with no root; no other change.
  If that is refused, the fallback client is a Rust one built from `h3` that I
  write, and the interop claim is then weaker and will be reported as such.
- Namespaces without root: `unshare -Urn` (user and net namespace). TUN
  creation and veth between two namespaces inside a user namespace need checking
  on this kernel (6.8); if the kernel setting blocks it the lane stops and asks.
- Pass criteria, each a test with its output saved: the client connects; it
  receives ADDRESS_ASSIGN; it pings an overlay address; with a deny rule the
  same ping fails and the server counts a drop; revoking the rule mid-flow
  stops traffic.

Phase 3: throughput and latency against bare quinn at 0 ms and 20 ms with the
PR #1361 method (veth pair, `tc netem`, one TCP stream), same host, same
build, one number per row, median of the runs the method specifies. Expect a
CONNECT-IP leaf link to sit near the L3 overlay's numbers, not bare quinn's, so
the comparison includes the L3 overlay at 0 and 20 ms as the third row.

## 12. Decisions for the owner

1. **A new object kind for clients** (`ClientEnrol`, or `Enrol` with a leaf
   flag). It changes the signed-object wire format, so it needs approval. The
   rank rules in section 9 depend on it. Recommendation: the new kind. **Owner: yes (2026-12-31).**
2. **Rank bound on client scope** (section 9 rule 2), including exit routes at
   rank 2 only. Recommendation: yes. **Owner: yes (2026-12-31); see section 15 for how it lines up with the route rule now on `work/fresh-mesh`.**
3. **Post-quantum on the `h3` path.** If the standard clients cannot offer
   X25519MLKEM768 today, either `h3` allows a classical group (weaker than every
   other tunlion link, stated on the enrolment screen) or standard clients wait.
   P2 will say whether this arises; I will not choose it myself.
4. **Surfaces, no new verbs proposed by default.** Reuse `add <name> --for
   connect-ip` (the same shape as wireguard-edge's `--for wireguard`), `grant`,
   `grants`, `revoke`, `remove`, `devices`. A setting for "this device serves
   CONNECT-IP" follows the `wireguard` setting precedent. `--for connect-ip`
   is a new flag value, so it is proposed here, not built.
5. **Installing Go without root** for the reference client (section 11).

Nothing in Phase 2 needs a decision above; it needs only item 5.

## 13. What this document did not verify (as first written)

- That `h3` 0.0.9 serves extended CONNECT with datagrams to the extent
  CONNECT-IP needs, and that quic-go's client accepts our server. Both are P2.
  Answered in section 14.
- That the listener can carry three ALPNs with the direct handshake unchanged
  (section 2). Partly answered in section 14.
- That a user namespace on this host can host TUN and veth (section 11).
  Answered: it cannot, section 14.1.
- Any throughput or latency figure. Answered in section 14.4.

## 14. Results of the prototype and the measurements (2026-12-30)

Code: `experiments/masque-connect-ip/` on this branch (server and bench in one
binary, a Go client scenario, the two scripts, the four result files).
Everything runs the real `tunlion_access::filter::check`, not a copy.

### 14.1 What could not be done, and why

- Rootless network namespaces do not work on build-1: `unshare -Urn` fails with
  "write failed /proc/self/uid_map: Operation not permitted", because
  `kernel.apparmor_restrict_unprivileged_userns` is 1. No agent has root here.
  Phase 2 was therefore proved on loopback in userspace (no TUN, packets built
  and sent by the client library), and Phase 3 ran in namespaces under a root
  script (`root/run-netns.sh`) that the owner's session reviewed, pinned by
  sha256 and ran.
- A TUN needs capabilities the script does not give the benchmark. So there is
  no TCP through a CONNECT-IP tunnel, no kernel `ping`, and no number that is
  comparable to the 96 Mbit/s overlay figure of #1361. What is measured is
  datagram goodput through the real filter.

### 14.2 Phase 2: the standard client works

Client: quic-go `connect-ip-go` (8a364108, Go 1.27.5, sha256 of the toolchain
checked). Server: quinn 0.11.9, h3 0.0.9, h3-datagram 0.0.3, h3-quinn 0.0.12 and
a 130-line capsule codec of ours (`src/capsule.rs`, no tunlion types). All 17
checks pass with the server offering the hybrid group only, the hybrid group
first with classical groups behind it, and classical only:

an unenrolled key is refused 403; a client with no certificate fails the
handshake; a wrong server pin is refused by the client; an enrolled client
connects; ADDRESS_ASSIGN is the key-derived /128; ROUTE_ADVERTISEMENT is the
serving device's address only; a ping of the overlay address is answered, with
valid ICMPv6 checksums; a deny blocks the ping at the filter; a granted route
is advertised to the live client and the ping is answered; a revoke is
advertised and the next ping is dropped; a TCP port is dropped until
`Connect` is granted; an ADDRESS_REQUEST for another address gets the derived
one; removing the client ends its session.

Changes to the design that this forced:

1. **Post-quantum (decision 3 in section 12): answered.** quic-go negotiated
   X25519MLKEM768 against a server that offers nothing else. The `h3` path can
   keep the same hybrid-only rule as the peer path. No classical fallback is
   needed for this client. Other standard clients are untested.
2. **The standard client enforces the advertisement itself.** It will not send
   to an address that is not advertised ("destination address / protocol not
   allowed"). So with a standard client the filter is the second line, and the
   differential test in section 8 (advertisement against filter) needs a sender
   that ignores the advertisement. The prototype has a test-only hook that
   advertises an ungranted range for exactly this. It is not product code.
3. **One listener, two ALPNs, dispatched on the negotiated protocol, works.**
   The prototype's listener serves `h3` and a benchmark ALPN. The client
   certificate is mandatory on both there. The variant in section 2 option (a),
   an optional certificate with the direct handshake unchanged, was not tested.
   The frozen `filament-direct/3` path was not touched.
4. **Not tested:** IPv4 assignment, path-MTU growth, ICMP Packet Too Big
   towards a client, a TUN, any client other than connect-ip-go.

### 14.3 Method of Phase 3

Two namespaces, one veth, `tc netem` with half the delay on each end (0 and 20
ms RTT, `limit 200000`), run as builder. Transport settings are those of
`direct_transport_config` (CUBIC, 16 MiB stream window, 32 MiB connection
window, 1 MiB datagram buffers, hybrid-only handshake). Each figure is the
median of 3 runs of 10 s; every run, in every phase and mode, has its own
connection, endpoint and socket. Packets are 1000 bytes of IP. quinn stream is
one stream written in 64 KiB chunks. quinn datagrams are bare 1000-byte QUIC
datagrams. CONNECT-IP datagrams are 1000-byte IPv6/UDP packets through the
h3 framing, the real filter and a counter. Loss is 1 - unique received / sent;
a run's sender waits until every datagram is with the socket before the
receiver is asked.

Three defects in the instrument were found and fixed before these numbers:
loss was counted without a run identity or duplicate check (negative values);
the first runs shared one connection across phases, so later runs started
with a window cut by earlier loss (the 4.4 times gap between modes at 20 ms
was that, and the stream's 473 Mbit/s was a post-loss state: a fresh
connection ran 2022 Mbit/s once); and the sender's idle loop spins (below).
Superseded files are not kept as results.

### 14.4 Numbers

Two measured sets exist. **The first set (a bench whose CONNECT-IP sender did
more work per packet than its quinn sender) is superseded for the comparison
of the two modes** and is kept in `results/first-set-superseded/` for the record. The second set
below is the one to read: one sender function for both modes (one allocation
and one copy per packet, `send_datagram_wait`, the same 2 header bytes on the
wire), one run per invocation, counters read around every run.

Medians of 3 runs, Mbit/s (follow-up run, `results/followup/`):

| | quinn stream | quinn datagrams | CONNECT-IP datagrams |
|---|---|---|---|
| 0 ms | 4885 | 2604 | 2694 |
| 20 ms | 539 | 541 | 733 |

Per run: 0 ms stream 4580, 4885, 4961; quinn datagrams 2562, 2604, 2619;
CONNECT-IP 2817, 2684, 2694. 20 ms stream 380, 539, 570; quinn datagrams 388,
541, 1127; CONNECT-IP 631, 733, 1288. Idle ping, median / p99 in ms: 0 ms:
quinn 0.054 / 0.115, CONNECT-IP 0.034 / 0.164; 20 ms: quinn 20.32 / 20.43,
CONNECT-IP 20.29 / 20.44.

**Read these with two cautions.**

- The host is shared. The same configuration gave 7857 Mbit/s for the quinn
  stream at 0 ms in the first set and 4885 in this one, and 368 against 539 at
  20 ms. Absolute figures change between sessions by a factor of up to 1.5;
  only comparisons inside one run are meaningful, and 20 ms figures are a
  range (about 300 to 700 Mbit/s for every mode here), not a point.
- At 20 ms the later runs of a series are faster in all three series (631,
  733, 1288; 388, 541, 1127; 380, 539, 570), although each run has its own
  connection, endpoint and socket. I have not found why. Three runs cannot
  separate this from host load, so no 20 ms ratio between modes is claimed
  beyond "the same order".

### 14.5 What binds at 20 ms

The loss-based congestion controller, reacting to datagram loss of 0.1 to 0.8
% on a 20 ms path. Every run shows 5 to 25 congestion events. I earlier
matched the throughput to the window at the end of the run (cwnd_end / RTT);
that does not hold up: the 1288 Mbit/s run ended with a 0.92 MB window, which
at 20 ms could carry only 370 Mbit/s. The end-of-run window is a point on a
sawtooth, not the average. The statement that survives is the weaker one: the
rate is set by how often and how deep the controller backs off, not by CPU
(next paragraph) and not by the socket buffer alone (14.6).

CPU: the client's CPU time is 3.8 to 9.7 s per 10 s run at 20 ms and rises with
throughput (1.7 to 2.4 s for the stream at 380 to 570 Mbit/s), and the server
uses 1.4 to 6.1 s. Neither side is saturated at the rates reached here. The
earlier reading that the client was CPU-bound came from the bench's idle spin,
which is gone from the timed part.

### 14.6 Where the 20 ms loss goes

**Corrected in 16.4: the reading below, that the receive buffer is 10 to 17 % of the loss and the rest is unlocated, was a unit error. The kernel counter counts send batches, not datagrams. The receive buffer accounts for nearly all of the loss.**

What each run lets me say:

| 20 ms | lost (quinn's count) | server UDP RcvbufErrors | share |
|---|---|---|---|
| CONNECT-IP, 3 runs | 1749, 1839, 6070 | 257, 305, 939 | 15 %, 17 %, 15 % |
| quinn datagrams | 468, 5155, 4013 | 162, 833, 462 | 35 %, 16 %, 12 % |
| quinn stream | 256, 5313, 3482 | 27, 535, 353 | 11 %, 10 %, 10 % |

- **The receive buffer (`rmem_max` 212992) accounts for 10 to 17 % of the loss**
  (one run 35 %, on 468 packets). The server's receive counts equal its receive
  calls in every run, so there is no GRO and one kernel drop is one QUIC
  packet; the sender's GSO is 6 to 7 datagrams per call.
- **The netem queue dropped nothing**: `dropped 0` in every `tc -s qdisc`
  snapshot, before and after every run, both ends.
- **The kernel input backlog dropped nothing**: `softnet_dropped` and
  `softnet_squeezed` are 0 in every run.
- **The loss happens after netem's egress and before the server's receive
  count.** In the CONNECT-IP 20 ms run 3, netem passed 1,620,123 packets
  (sent counter 7,279,906 - 5,659,783) against 1,620,071 datagrams sent, and the
  server received 1,614,017; the 6,106 missing match quinn's count of 6,070.
  Every declared loss was a real loss: sent minus unique received equals
  quinn's lost count in every quinn run and in CONNECT-IP runs 1 and 2 at 20 ms
  and run 1 at 0 ms. The CONNECT-IP runs where it falls short are in 14.7.
- **So about 85 % of the loss is at a point no counter I read covers**: between
  the veth and the socket queue. I read `RcvbufErrors` only. The bench read UDP
  `InErrors` but did not record it, which is my omission, and it did not read
  the veth's `rx_dropped` or the IP layer's discards. Those three are the next
  counters, and none needs more than the bench's own netns file access.

What this means for the owner's proposal: raising `rmem_max`, or using
`SO_RCVBUFFORCE` in the daemon (#1361 cause 4), would remove at most 10 to 17 %
of the loss at 20 ms on this rig. It is not shown to be the main lever. It is
still a proposal; nothing was changed.

### 14.7 The 0 ms gap: gone, it was the bench

With one sender for both modes, CONNECT-IP datagrams are at 2694 Mbit/s against
2604 for bare datagrams (+3 %, runs 2684 to 2817 against 2562 to 2619). The
earlier -21 % was the first bench's CONNECT-IP sender making two allocations
and copies per packet against one. CONNECT-IP is not slower here.

Server CPU per delivered packet agrees: 2.91, 3.09, 2.93 µs for CONNECT-IP and
2.94, 2.95, 2.93 µs for quinn datagrams. The microbenchmark gives parse plus
`filter::check` 49 ns, the counter 17 ns and the framing 2 ns per packet, about
2 % of that 3 µs. *Correction (17.3):* that was the prototype's own filter call. The product's
`Gate::inbound`, which the bench now calls, costs 618 ns per packet (release, one thread, one
granted UDP flow), about a fifth of that 3 µs. The runs above were made with the 49 ns call; the
throughput figures do not include the product gate's cost until the netns and TUN runs are repeated.

The server profiles of the two 0 ms run-2 runs (`perf record` on the server
process only, flat, about 9 thousand samples each, one run each) show where
the prototype's own cost is. Both are led by AES-GCM decryption (9.4 % and
9.9 %). The CONNECT-IP profile adds, from our code: the packet handler
(`handle`, with the filter inlined) 1.9 %, the session's datagram poll 0.8 %,
and the per-packet counter and its notification (`State::bump` 1.5 %, tokio
`notify_waiters` 4.0 % and 2.0 %, `watch::send_replace` 0.7 %), 8.2 % in all.
The quinn profile has the equivalent loop at 1.2 %. So the framing and the
filter are about 2.7 % of the server's cycles, and the largest piece of
CONNECT-IP-specific cost is a bug of the prototype: it wakes a `watch` on every
packet to serve the control `wait` command. Removing it is a one-line change
and is not worth a rerun; it is not in the product design.

One real CONNECT-IP cost showed up: at 0 ms runs 2 and 3, sent minus unique
exceeds quinn's lost count by 4.6 and 4.5 thousand packets (about 0.14 %),
which is datagrams that arrived and were then dropped by quinn's 1 MiB
datagram receive queue because the single reader loop fell behind. Bare
datagrams show no such excess. This is the receive loop of the prototype, and
it argues for the bounded-by-time queue of the extraction document (5.4)
rather than a bigger one.

CONNECT-IP also lost more than bare datagrams at 0 ms in runs 2 and 3: 2.2 and
2.5 % against 0.2 to 0.3 %, with 270 to 336 congestion events against 38 to
53. Run 1 was 0.14 %. The throughput did not suffer, and I have no cause for
it.

### 14.8 What the owner is asked, changed by this

1. Items 1, 2 and 4 of section 12 stand as written (the object kind, the rank
   bound, the flag value and setting).
2. Item 3 (post-quantum on the `h3` path) can be closed in favour of the same
   hybrid-only rule, for quic-go.
3. Item 5 (Go) is done and verified.
4. New: whether to raise the receive buffer (`rmem_max`, or
   `SO_RCVBUFFORCE` in the daemon). Answered by 16.4: the receive buffer is
   where nearly all the datagram loss happens on this rig, so it is the main
   lever; there is no other 85 %. Not yet tested with a larger buffer.
5. New: the measurements above are datagram goodput, not TCP through a tunnel.
   If the owner wants the TCP figure, it needs a TUN, so root or a host that
   allows user namespaces.

### 14.9 rustls version

The prototype now pins rustls `=0.23.46`, the version in the workspace lock.
Before this it resolved 0.23.49, and with that version the tunlion test
`hybrid_kx::tests::the_server_provider_falls_back_to_x25519_without_a_retry`
failed (3 groups offered where it expects 2). CI on `work/fresh-mesh` passes
the same test with 0.23.46. So the newer rustls offers one more key-exchange
group than the product's server provider assumes, and the test is doing its
job as a guard; moving the workspace to a newer rustls will need that test
and the hybrid-only rule looked at together. The measurements in 14.4 to 14.7
and the 17 checks of 14.1 ran on a build with 0.23.49. After the pin, all 22
unit tests pass and the loopback checks pass 17 of 17 in the three key
exchange modes; the namespace measurements were not rerun, and the
`ring` AES-GCM path they exercise is the same.

## 15. Owner decisions (2026-12-31) and alignment with `work/fresh-mesh`

Relayed by the peer from the coordinator. Section 12: item 1 yes (the new
`ClientEnrol` kind), item 2 yes (rank bound on client scope, an exit at rank 2
only), item 3 closed as hybrid-only on `h3`, item 4 yes (`add <name> --for
connect-ip` and a serve setting after the `wireguard` setting precedent, no new
verbs), item 5 done. Section 14.8: the receive buffer waits until the other
loss is found; a TCP-through-tunnel figure is wanted (script in section 16).

This branch is rebased on `origin/work/fresh-mesh` at `2996811a6`. It changes
only `docs/design/` and `experiments/`, so nothing conflicted. What fresh-mesh
now has, read from the tree, and what it changes here:

1. **Routes are decided by grant, and a route grant counts only when an owner
   credential signed it.** `Engine::route_prefix_rank(t, s, prefix)` returns the
   highest live rank of the owner credentials that signed a `Route` grant from
   `s` on router `t` covering `prefix`, and 0 when there is none; the router's
   own device signature counts for its own filter but gives rank 0
   (`tests/route_rank.rs`). The ROUTE_ADVERTISEMENT of section 5 must therefore
   be built from this function (and `route_prefixes_on` for what a router may
   serve), not from a second rule. Then the advertisement, the gate and the
   device-to-device route decision cannot disagree.
2. **An exit is a route of length 0 and needs rank 2.** `Asked::is_exit` is
   `Route` with prefix length 0; `may_approve` accepts an exit answer only from
   the target's owner at rank 2 or more. The same applies to a client: a
   `Route(0.0.0.0/0)` or `Route(::/0)` grant naming a client key must be
   signed by a credential of rank 2 or more, which is what
   `route_prefix_rank(t, client, 0/0) >= 2` tests. This agrees with section 9
   rule 2 and replaces its sentence that the bound needs a new check in
   `check_signer`: for routes the engine already has the check, and the client
   only has to be a principal it applies to.
3. **A client has to be a principal `route_prefix_rank` accepts.** It requires
   `device_ok` for both ends and a shared mesh. So `ClientEnrol` must make its
   key pass `device_ok` for route and connect decisions and must not make it
   a signer of any device object. That is the single engine change this needs
   beyond the new kind; it is not yet written. Whether the engine reads the
   client as `Grantee::Device(key id)` or through a new `Grantee` is open and
   should follow how `WgPeer` is done if that has landed.
4. **Request handling.** A client can ask for a route like a device does: a
   request of kind `Asked::Route(prefix)` is approved by the owner only, never
   by the router's own key, and an exit only at rank 2. A client key cannot
   sign a request (it signs no device object), so for a client the owner
   enrols it and grants the route directly; a client-initiated request is not
   part of this design.
5. **One discrepancy inside the tree (resolved 2026-12-31 by the owner's
   session: `requests.rs` is right).** The engine's
   comment on `Genesis` calls the primary-device key a passkey (rank 2), while
   `requests.rs` calls it "the rank-1 owner key" and keeps it from an exit's
   one touch. Section 9 follows the first. For an exit the second governs, so
   section 9 and the section 3 setup ceremony should say that the primary-device
   key does not approve an exit for a client.

## 16. TCP through the tunnel

The owner asked for the TCP figure. `experiments/masque-connect-ip/root/run-tun.sh`
(sha256 `7610bb7bd8f685767374881cc05a05ffa3a9aeb3446c4bda49c8e0fe0bf9dfb4`) did it; the owner's session ran a root-owned pinned copy. Results: `results/tcp-tunnel-run1/`.

- **Method.** Two namespaces joined by a veth pair, 0 ms and 20 ms RTT. Per RTT,
  3 runs each of `iperf3` TCP over the bare veth (the ceiling) and over IPv6
  through one TUN per side and a fresh CONNECT-IP session per run. 13 s with
  the first 3 s omitted, one direction. Output: `iperf-<direct|tunnel>-<rtt>-<n>.json`
  and `net-*.txt` (qdisc and interface counters before and after).
- **What root does.** Namespaces, veth, netem, and two persistent TUN devices
  per tunnel run owned by builder (so builder opens them unprivileged); the
  addresses and routes on them. Everything that carries traffic runs as
  builder. Files in the output directory are written by builder. Pinned inputs:
  the script checks the sha256 of `masque-tun` (`2a68da01d3935fbf2f9134e6d2d3cc5f7e81d17cc508402c51c8c148a7748e28`) and of
  `/usr/bin/iperf3` first and refuses on a mismatch. Teardown runs on any exit.
- **ufw.** I was asked to add and remove an accept rule. I did not: the
  traffic stays inside the two namespaces, so the host's INPUT chain does not
  see it, and the earlier namespace run needed no rule. If ufw does drop it,
  the first connect fails and the script stops with a message; the owner can
  say whether to add a rule then.
- **The bridge (as first written).** `masque-tun serve-tun` and `tun-client` are the
  prototype's session code with a TUN instead of the echo, about 150 lines
  (`src/tun.rs`, and `bench.rs`/`main.rs`). I could only check that they
  compile, that all 22 unit tests and the 17 loopback checks still pass, and
  that `serve-tun` reaches the TUNSETIFF call (it fails with EPERM for a device
  that does not exist). Whether a packet crosses the TUN is not known until
  the script runs. Expect that the first run may need a fix.
- **Also changed.** `State::bump` no longer notifies a `watch` when nothing is
  waiting (the profile's 8 % in 14.7). The earlier measurements ran without
  that change.
- **Not measured.** TCP over bare quinn datagrams, for lack of a bridge for the
  bare mode; the ceiling here is the veth, not quinn. Packets are carried one
  per datagram at MTU 1280.

### 16.1 Results of the first run (2026-12-31), 3 runs per cell

Receiver Mbit/s, sender retransmits:

| | direct (veth) | through the tunnel |
|---|---|---|
| 0 ms | 28506, 20942, 26718 (retr 0, 8, 2) | 871, 1077, 588 (retr 842, 1138, 310) |
| 20 ms | 1408, 1608, 1588 (retr 0) | 249, 193, 116 (retr 17, 32, 109) |

The bridge carried packets on its first run. The tunnel gives 2 to 4 % of the
direct figure at 0 ms and 7 to 17 % at 20 ms. **The direct column is not a
ceiling for the tunnel.** The veth takes 64 KB segments from TCP segmentation
offload (28 Gbit/s on one host), while a TUN here has no offload: one packet per
TUN read, MSS 1208 on MTU 1280. The fair reference is the datagram goodput of
14.4, at 1000 bytes per packet: about 2600 Mbit/s, or 330 thousand packets per
second. The tunnel run carried 1.0 to 1.8 million packets in 13 s, about 80 to
140 thousand per second, so a third or less of that packet rate, with
retransmissions.

Where the packets go, from the interface counters before and after each run
(`net-tunnel-*`). TUN "TX" is what the host stack sent into the device, "RX"
what the bridge wrote into it.

| run | client TUN TX | server TUN RX | difference | share | server TUN TX = client TUN RX |
|---|---|---|---|---|---|
| 0 ms 1 | 1,377,533 | 1,376,528 | 1,005 | 0.073 % | equal |
| 0 ms 2 | 1,777,855 | 1,776,341 | 1,514 | 0.085 % | equal |
| 0 ms 3 | 1,041,502 | 1,041,006 | 496 | 0.048 % | equal |
| 20 ms 1 | 413,586 | 413,366 | 220 | 0.053 % | equal |
| 20 ms 2 | 313,565 | 313,217 | 348 | 0.11 % | equal |
| 20 ms 3 | 255,066 | 254,876 | 190 | 0.074 % | equal |

- **What the counters show.** The packets that go missing are the data
  packets from the client to the server, 0.05 to 0.11 % of them, between the
  client TUN and the server TUN. The acknowledgement direction lost none in
  any run. The veth ends, and the netem queue at 20 ms, recorded no errors and
  no drops in every run. So the loss is inside the bridge, quinn and bridge
  path, and not on the wire.
- **One more place.** In 20 ms run 3 the client TUN device itself dropped 820
  packets (its 500-packet queue overflowed because the bridge reader was
  behind). No other run shows a TUN drop. Those packets are not in the TX count
  above.
- **What this run cannot say.** Which of the stages lost the packets. The
  script recorded interface counters only. It did not record the server's UDP
  receive-buffer errors, its quinn datagram queue, the bridge's own counters
  (`tun_queue_full`, `tun_write_drop`) or any CPU profile, so I cannot say
  whether the tunnel is limited by packet loss, by per-packet cost in the
  single reader and writer, or both. A loss of 0.05 to 0.1 % is enough to cut a
  loss-based TCP's window repeatedly, but I have not shown that it is what
  holds the rate at 600 to 1000 Mbit/s. At 20 ms the retransmits (17, 32, 109)
  are far fewer than the missing packets (220, 348, 190), which I do not explain;
  packets in flight when iperf3 stops would account for part.
- **Cautions.** One host, three runs per cell, the same shared machine as
  before; the 0 ms runs vary by a factor of two between runs of one cell
  (588 to 1077).

### 16.2 The instrumented rerun, prepared

`experiments/masque-connect-ip/root/run-tun2.sh` (sha256 `9af81a2916a14e7efb846dd1ebaaef587ec38fb1ab4e67658eeb6ff6e83f130b`, pinned
binary `masque-tun2` sha256 `a79cac5e4847d1ee0194f4779d545de848e837a2ad8bbc860df1daaedb697205`) adds what 16.1 lacks. It is not run.

- each bridge writes `stats-*.json` when told to stop: TUN reads, datagrams
  too large, datagrams written to the TUN and dropped doing so, the server's
  `tun_queue_full`, `tun_write_drop` and filter drops, the connection's lost
  packets, congestion events and datagram frame counts, and the UDP, IP and
  interface counters of its namespace (InErrors, RcvbufErrors, InDiscards,
  and the rest named in 14.6);
- `/proc/net/softnet_stat` in every `net-*` file;
- a `perf record` of both bridge processes in the 0 ms run 2, report by
  command, library and symbol, so the cost per packet in each bridge is seen.

The same rules as the other scripts: pinned inputs, builder writes every
output file, no sysctl, teardown on any exit.

### 16.3 Results of the instrumented rerun (2026-12-31)

Run with `run-tun2.sh` (pinned copy, sha256 `9af81a29...`), 3 runs per cell,
files in `results/tcp-tunnel-run2/`. Receiver Mbit/s with sender retransmits:
tunnel 0 ms 1381 (1328), 968 (1050), 615 (382); tunnel 20 ms 139 (36), 135 (23),
196 (87). The direct cells are in the same directory. The first run's
tunnel figures were 871, 1077, 588 and 249, 193, 116. Run-to-run spread is
wide (a factor of 2 at 0 ms) and the two runs do not rank the runs alike, so
read these as a range: **600 to 1400 Mbit/s at 0 ms, 120 to 250 at 20 ms**.

**Which stage drops the packets.** The two bridges' own counters, per run:

| 0 ms run | client datagrams sent | server datagrams received | difference | client quinn "lost" | server RcvbufErrors |
|---|---|---|---|---|---|
| 1 | 2,294,542 | 2,292,865 | 1,677 | 1,677 | 179 |
| 2 | 1,656,066 | 1,654,671 | 1,395 | 1,396 | 174 |
| 3 | 991,402 | 990,878 | 524 | 524 | 103 |

(20 ms: 84, 116 and 639 lost, against 12, 20 and 73 RcvbufErrors.)

- The datagrams the client wrote are the TUN packets it read (`tun_read_sent`
  equals `frame_tx_datagram` in every run), and what the server's TUN received
  is what the server's QUIC received minus 3 filtered at the start. So the
  bridges, the filter and the TUN writes lose nothing: no datagram too large,
  none unframed, no TUN write dropped, no queue full, and none dropped by the
  filter. In the data direction the **whole** loss is between the client's
  UDP send and the server's QUIC receive, and it equals quinn's own lost count
  to within 1 in every run.
- Inside that gap the counters I have name 11 to 20 % of it: the server's UDP
  receive buffer (`RcvbufErrors` = `InErrors`: 179 of 1,677, 174 of 1,396, 103
  of 524, and 11 to 17 % at 20 ms for 12 of 84, 20 of 116, 73 of 639). The same
  share as in the datagram floods of 14.6.
- The remaining 80 to 89 % is not on the veth (the sending and receiving
  ends' packet counts are equal and have no drops or errors in every run), not
  in the netem queue, and not in the kernel's input backlog (`softnet_stat`
  dropped is 0 in all six runs, squeezed 0 to 3). I have not found it. So the
  answer to "where" is: **between the sender's UDP socket and the receiver's
  UDP socket, 80 to 90 % of it at a point none of the counters I can read
  covers**, the same finding as for the datagram floods. I have no further
  counter to name; a kernel trace (`drop_monitor` or `perf trace` on
  `kfree_skb`) would show it and needs root.
- One more drop elsewhere: the client's TUN queue overflowed 154 and 48 times
  in 0 ms runs 1 and 2 (`if_tx_dropped`; those packets were never sent).

**Loss-bound or per-packet-cost-bound.**

- At 20 ms the rate is loss-bound. At 0.04 to 0.2 % loss a loss-based TCP
  window cannot grow to the 20 ms bandwidth-delay product: the standard
  estimate for 1 Gbit/s at this MSS and RTT needs a loss rate near 3e-7 per
  packet, and the tunnel has 1000 times that (3.8e-4 to 2e-3). That is an
  order-of-magnitude argument, not a measurement of the window; I did not read
  TCP's own congestion window. The tunnel's 120 to 250 Mbit/s here and the
  300 to 700 of the datagram floods at 20 ms are the same order.
- At 0 ms I cannot say. The profile of the 0 ms run 2 (both bridge processes,
  19 thousand samples, 52 billion cycles) is flat: the largest single entry
  is a libc address with no symbol (17 %), the AES-GCM routines are only 3 %
  (against 9 to 10 % for decryption alone in the datagram profile), and the
  application's own code is 13 % of the 45 % that the report's 70 lines list.
  I sorted by command name and both processes are called `tokio-rt-worker`,
  so the report cannot say which bridge a sample came from; and the event is
  the efficiency-core one, which I did not check against the performance
  cores. The loss is about 0.05 to 0.08 % at 0 ms, but the fastest run had the
  most loss, so loss does not order the 0 ms runs. The three runs' rates fall
  as the connection's RTT rises (1381, 968, 615 Mbit/s at 0.06, 0.18, 0.39
  ms), which fits queueing in the bridge or CPU contention and not a window
  limit, but three points carry no proof. **Open: a per-process CPU
  measurement (client and server `cpu_ms` over the run, which the datagram
  bench already records) and a profile sorted by pid.**
- The tunnel's packet rate peaked at about 176 thousand packets per second
  (run 1), about half the 330 thousand the datagram flood sustains, while
  also carrying the acknowledgements back (899 thousand datagrams to the
  client).

Process note from the review: the script's final `wait` had no time cap; every
wait in a future script gets one.

## 17. ClientEnrol: what is built and what is not (2026-12-31)

**Built on this branch (model first, then the engine).**

- *Wire format.* `Object::ClientEnrol { key, until, name }` in `tunlion-objects`
  (kind `client_enrol`, owner proof, key named `key`, refers to its key as
  `Ref::Device` so `Remove` and `Freeze` reach it). In the independent Python
  encoder and its golden vectors: two accepted objects, one refusal.
- *Model* (`proofs/access_model.py`): `client_until`, `subject_until`, the one
  `shares_mesh` decision extended to a client, a `decide` guard (a client is
  asked connect and route only), and `route_prefix_rank`. `client_check` states
  seven properties (CLIENT-IN, -EXIT, -ALL, -VERB, -SIGN, -TARGET, -END) and
  six mutants, each caught: client in all/group, client signs a device
  object, an exit to a client below rank 2, files for a client, a client as the
  router, a grant outliving the enrolment. The vectors file has 13 new
  decision rows, 5 selector rows and 15 route-rank rows; the old rows are
  byte-identical. The fast tier of the model passes.
- *Engine* (`tunlion-access`): `Object::ClientEnrol`, `Engine::client_until`
  (the only reader of the object, pinned by a guard test), `subject_until`,
  the `shares_mesh` clause, the `decide` guard (reason `NoGrant`, no new
  reason), and the "ended" test. The engine replays all the new rows. A guard
  test fails if a selector learns about clients.
- *Bridge* (`filament-peerloop::access_store::convert_object`): a stored
  `ClientEnrol` reaches the engine as `AccessObject::ClientEnrol`; a unit test
  pins it.

A client is thereby: a subject for a connect or route grant that names it, at
the rank of the owner credential that signed the grant (an exit's rank is the
signer's and the receiver demands 2); in no all, group, default, pattern or
mesh selector; never a router; refused files, folders and shell even under a
grant that names it; ended by expiry, `Remove` or `Freeze`; and its own
signature proves nothing.

**Decision map** (one function per decision):

| decision | the one function | guarded by |
|---|---|---|
| who counts as inside the mesh | `Engine::shares_mesh` / `Engine.shares_mesh` (model) | `CLIENT-IN`, `CLIENT-TARGET`, vector rows |
| when a client's enrolment ends | `Engine::client_until` | `CLIENT-END`, `only_client_until_reads_the_client_enrolment` |
| how long a grant to a client lasts | `Engine::subject_until` via `grant_end` | `CLIENT-END` (mutant `client-expiry-ignored`) |
| what a client may be asked | the guard in `Engine::decide` | `CLIENT-VERB` (mutant `client-uses-files`) |
| clients are in no selector | `Membership::members` (unchanged) | `CLIENT-ALL`, `no_selector_reads_a_client`, selector rows |
| exit route rank | `Engine::route_prefix_rank` (unchanged rule) | `CLIENT-EXIT` rows (mutant `client-exit-below-rank2`) |
| a client's signature counts for nothing | `signer_may` (unchanged) | `CLIENT-SIGN` (mutant `client-signs-device-object`) |
| wire object to engine object | `convert_object` | `a_client_enrolment_is_the_engines_client_object_and_not_a_device_enrol` |

**Not built, and where it would sit (for the coordinator, code standards rule 5).**

1. *The production CONNECT-IP server.* The prototype in `experiments/` is a
   separate binary with its own rule store; the product needs the same thing
   in the daemon. Proposal: a module in `crates/filament-peerloop/src/l3/`
   (next to `gate.rs`, which already wraps `tunlion_access::filter`), whose
   inputs are the engine's `route_prefix_rank`, `route_prefixes_on` and
   `decide`, and the existing L3 TUN pump; the HTTP/3 and CONNECT-IP framing
   in a new small crate or module, since `h3` and `h3-quinn` are new
   dependencies of the daemon. A boundary test: this module calls the engine for
   every decision and has no rule store of its own. It cannot be an extension of
   an existing path: the daemon has no HTTP/3 server and no ALPN `h3`.
2. *`add <name> --for connect-ip`.* Fits the existing `--for` resolver
   (`resolve_for_kind`), `--out` for the credential file, and no new flag: it
   generates the client's Ed25519 key and a self-signed certificate, writes
   them to `--out` (as `add --for runner --out` writes a key file), and signs a
   `ClientEnrol` with owner proof through the existing owner-proof flow. The
   `until` is a bounded default.
3. *The serve setting* (`connect-ip`, Bool, off, `GlobalOnly`, `daemon: true`,
   after `wireguard` in `cli/src/settings.rs`). A setting nothing reads is dead
   code, so it lands together with 1.
4. *The prototype's own copy of "what may this client reach"* was deleted once 1 existed: the bench
   now asks the product's gate (17.3).

Items 1 to 3 touch the daemon, the owner-proof flow and the settings table:
that is a larger step than the engine change and I did not start it.

### 17.1 The server, the listener, the setting and `add --for connect-ip` (2026-12-31)

Built on this branch behind the cargo feature `connect-ip` (off by default in
both `tunlion-peerloop` and the CLI):

- `l3/connect_ip/server.rs`: one CONNECT-IP session over h3. It refuses (400,
  403, 409) anything but a CONNECT-IP request from a key the engine knows as an
  enrolled client, sends ADDRESS_ASSIGN and ROUTE_ADVERTISEMENT, answers
  ADDRESS_REQUEST, re-advertises when the engine's answer changes and ends when
  the client is no longer enrolled. The session is attached to the L3 plane
  as a datagram-only `Transport` (`ClientLink`) with the client's key as the
  peer's device key, so every client packet goes through `Gate::inbound` and
  the existing TUN pump. There is no filter and no pump of its own.
- `l3/connect_ip/{host,listener,tls,credential,view,capsule}.rs`: the daemon
  side (decides nothing), the socket, the TLS config and key, the client
  credential, the engine-backed route list and the capsule codec.
- `L3::attach_client`: the same gate, pump and host route as a peer, but no
  name in MagicDNS and no remembered name, and the link is listed under
  `clients` in `datagram_report`, by the name the owner enrolled it under,
  never among `links` (the devices).
- The `connect-ip` setting (Bool, off, global, daemon), present only in a build
  with the feature. The daemon's upkeep reconciles the listener to it every 10 s.
- `tunlion add <name> --for connect-ip [--expires <len>] [--out <file>]`: makes
  the client's key and certificate, writes them to the file (owner-only, never
  over an existing file, default `<name>.connect-ip`, with the port and the
  server pin), and signs one `ClientEnrol` through the owner ceremony
  (default 30 days). No new verb or flag.

Decision map (the one function per decision):

| decision | the one function | guarded by |
|---|---|---|
| is this key an enrolled client, what may it reach | `Gate::client_reach` over `view::reachable` | `a_client_reaches_its_granted_prefixes_and_an_unenrolled_key_none`, `this_module_holds_no_rule_store`, `what_a_client_may_reach_is_asked_in_one_place` |
| is a client packet admitted | `Gate::inbound` (unchanged) | the existing gate tests; the session attaches as a peer |
| when a session ends | `session`'s follow of `Gate::changes` | `a_client_whose_enrolment_ends_is_detached` |
| which list a link is in | `PumpLinks::report` | `a_connect_ip_client_is_listed_as_a_client_and_never_as_a_device` |
| is the listener up | `L3::set_connect_ip`, driven by the setting | `the_listener_owns_its_port_until_dropped_and_its_key_is_stable` |
| what a client file holds | `add_client::credential_file` | `the_credential_file_is_private_and_never_overwrites` |
| the client key the listener reads | `server::client_key` | `the_enrolled_key_is_the_key_the_listener_reads_from_the_certificate` |

Not done, stated plainly:

- A route grant names the client by its id (`tunlion grant <id> route <cidr> --on
  <router>`, the id `add` prints), not by its name: the name resolvers do not
  know clients, and teaching them would have put clients in the device lists.
  Naming clients in `grant` needs its own list and is not built.
- The `clients` section exists in `datagram_report` (so in the daemon's status
  JSON); the human `status` and `devices` text do not print it yet.
- The listener applies quinn's default transport config, not the direct link's
  (datagram buffers, congestion control): the h3 path has not been tuned.
- A failing listener (the port taken) is logged on every 10-second check.
- The exit-route rank rule for a client (rank 2 only) is the engine's, covered by the model and
  its vectors; no test drives an exit through a running CONNECT-IP session.
- The repo copies of the five root scripts in `experiments/masque-connect-ip/root/` were edited after
  they ran, on the lines that piped a command into `grep -q` under `pipefail` (the source guard
  `pipefail_grep_guard` refuses that form): `grep -q PAT <<<"$(cmd)"` instead. Nothing else changed.
  The copies that ran are the root-owned pinned ones, with the shas recorded in sections 14 and 16;
  the repo copies now have different shas.

### 17.2 Binary size of the CLI with the feature (2026-12-31)

`cargo build --release -p tunlion` (fat LTO, one codegen unit, stripped), same host and flags, feature
`connect-ip` off then on, Linux x86_64:

| build | bytes |
|---|---|
| feature off | 34,039,672 |
| feature on | 34,495,288 |
| delta | +455,616 (+1.34 %) |

One build each, no repeat. The desktop bundles the CLI and has a size budget in `desktop-weight`; the
budget is not changed here, and whether the default desktop build turns the feature on is the owner's
call (it is off by default in the CLI and in `tunlion-peerloop`).

### 17.3 The bench calls the engine (coordinator decision, 2026-12-31): done

The prototype's `gate.rs` held a second copy of "what may this client reach": `Rules`/`ClientRules`
(routes, ports, test-only lies), `advertised`, `inbound` and `Verdict`. It is gone. The bench asks the
product's `Gate`, over a real signed store.

- `experiments/.../src/fixture.rs` builds a `tunlion_objects::Store` the way the gate tests do: a phrase
  owner (`Genesis`, `Mesh`), this device's `Enrol`, and one signed object per control command:
  `client add` is a `ClientEnrol`, `client del` a `Remove`, `grant <key> route <cidr>` a route `Grant`
  signed by the phrase (a route grant the device signed itself never counts for a client), `grant <key>
  port <n>` a `Publish` by this device and a `Connect` `Grant` on that service, `revoke` the `Revoke` of
  the grant the command made. After each one the fixture hands the store to `Gate::refresh`.
- A session is `Gate::peer_up` with the client key and its assigned address, every datagram is
  `Gate::inbound`, and the advertisement is `Gate::client_reach` through `view::ranges`.
- Only `lie` is not a store fact: a range advertised with no grant, added after the engine's answer,
  to prove the gate does not trust the advertisement. `an_advertised_range_with_no_grant_is_still_refused`.
- Deleted: `Rules`, `ClientRules`, `advertised`, `prefix_range`, `inbound`, `Verdict`, the `Conntrack` and
  `Own` the bench kept, and the lane's `#[path]` copy of `capsule.rs` (the bench uses the product's module).
  Kept: `echo_reply` and the counters (`echo.rs`), which decide nothing. The `drop_<reason>` counters the
  Go client waits on now come from `Gate::report()`, so the names are the gate's (`drop_unrelated-icmp`
  replaces `drop_unrelated`; nothing reads it).
- The lane crate is its own workspace, so it repeats the root's `[patch.crates-io]` (the product crates need
  the patched `webrtc`) and starts from the root's `Cargo.lock`; it depends on `tunlion-peerloop` with
  `default-features = false, features = ["connect-ip"]`.

Same decision, same result: the loopback check passes 17 of 17 for `hybrid-only`, `hybrid-first` and
`classical` (`run-loopback.sh`, which also reads the server's ready line with a time bound now), and the
fixture tests pass (route and port open and close with grant and revoke, a lie is advertised and refused,
a removed client has no advertisement). The netns and TUN runs need root and were not repeated.

Per packet, the product's gate is 618 ns (`per_packet_cost`, release, one thread, a UDP flow to a granted
port: 2,000,000 packets in 1.25 s), against 49 ns for the bare `filter::check` the earlier runs
measured. Most of the difference is what the product adds around the check (a lock, the per-peer view and
answer cache, strings built per packet for the cache key and the flow owner, the admitted-flow table),
which every device link pays too. It was not profiled here.

Three findings from the change, about the product and the earlier numbers, not the bench:

0. *The earlier "about 2 % of server CPU" for the filter is wrong for the product.* See the correction in
   14.7. The gate is about a fifth of the 3 µs per packet. Whether it matters for throughput is for
   the repeated netns and TUN runs to say.

1. *A removed client still pings this device until its link is detached.* `filter::check` lets any attached
   peer ping this device's own address with no grant. The old bench dropped a removed client at once
   ("not_enrolled") because it checked its own table per packet. The product's session ends on the next
   `Gate::changes` tick and `detach`es, so the window is that tick; nothing else is reachable in it
   (`the_gate_decides_what_an_enrolled_client_reaches`). It is the same for a removed device while its
   link lasts. Closing it would mean asking the engine per packet for a client's enrolment, which the owner
   has not asked for; this is recorded, not changed.
2. *`route_install_guard` fails on `attach_client`.* Only `derive` may install a host route
   (`tests/route_install_guard.rs`: at most one `route_host` call in `l3/mod.rs`, the test fixture
   `add_peer`). A CONNECT-IP client's route is installed when its session is accepted, by `attach_client`,
   because its address is assigned and not derived from a device link `derive` can see. That is a second
   way to install a host route; the guard says so. I did not change the guard or restructure the call to
   pass the count. Decision needed (17.4).

### 17.4 Open decision: how a client's host route is installed

`route_install_guard` fails on this branch: `L3::attach_client` calls `route_host`, and the guard allows
one caller in `l3/mod.rs` (the test fixture). Everything else on the branch passes the guards.

- **A. Let `derive` plan clients.** `derive` plans moves from the connections and bound links it can see.
  A session would have to appear there with its assigned address: a new input to `plan`, a new kind of
  entry in `Conn`/`bound`, and tests for the move rules. The most faithful to "only derive routes", and
  the largest change in a path the owner froze for direct links.
- **B. Name the one exception in the guard.** `attach_client` is the second installer, for the reason
  above, and the guard says so by name (`route_host` callers: `derive`, `attach_client`, the test
  fixture). A small change to a guard, which is the owner's boundary, so it is a decision, not mine.
- **C. No host route for a client.** Not possible as built: packets for the client's address must reach
  its link from the TUN.

Recommendation: B. The address is assigned by the server, not derived from a key the way a device's is,
so `derive` has nothing to plan from, and the exception is one named function with its own test
(`a_connect_ip_client_is_listed_as_a_client_and_never_as_a_device`). Decided: B (coordinator, 2026-12-31). `route_install_guard` names `attach_client` by exact function with the
reason in the guard; a caller anywhere else in `l3/mod.rs`, or a second call in either named function, still
fails (`a_third_caller_in_l3_fails_the_guard`).

### 17.5 After launch

- Whether a removed client (or device) should be detached synchronously on the store change rather than on
  the next `Gate::changes` tick (finding 1 in 17.3: until detach its ping to this device's own address
  passes). No change now.
- The quiet-host reruns (0 ms, netns, TUN) with this binary, since the product gate costs 618 ns per packet.

### 17.6 Review fixes (security review of a89b8894d, 2026-12-31)

- **F1, an exit to a client.** One rule for a client subject, `Engine::client_covers`: a live route grant
  signed by an owner credential holds the prefix, and an exit (a whole address family) needs rank 2 or
  more. `decide` applies it to every `Ask::Route` for a client (on top of the grant path, which still
  gives the reasons) and `Engine::client_routes` applies it to each advertised prefix, so the
  advertisement and the per-packet answer cannot disagree. The model has the same two functions; the
  property CLIENT-EXIT now checks the per-packet answer and the advertisement for a rank-1 key, the
  router's own signature, rank 2 and the phrase. Mutants `client-exit-below-rank2` (the rank test is
  dropped) and `client-route-by-grant` (per packet falls back to any grant) are both killed;
  `client-signs-device-object` moved to a connect grant the client signs itself, since a route that the
  client signs is now refused by the one rule whatever `signer_may` says. Vectors regenerated (752 decision
  rows, 11 route-rank rows, each with the advertised list). Tests with a REAL signed store through
  `Gate` (`gate.rs`, `client_chain`): rank-1, router-signed and phrase exits, a rank-1 ordinary route and a
  routed packet. Each fails when its fix is reverted (checked).
- **F2, an expired client.** `Engine::client_live` (`client_until > now`) is the one liveness test; the
  gate calls it. A test with a real store and an expired `ClientEnrol` asserts `None`.
- **F3, before a key is judged.** The key and `host.reach` are decided once, right after the handshake; a
  key that is no client gets a closed connection (code 0x100) before any HTTP/3 state; a first request
  that is not CONNECT-IP closes it; header sections are bounded (16 KiB); the listener has its own
  transport config (256 KiB datagram buffer, 8 streams, 30 s idle) and refuses past 128 connections.
- **F4, an enrolled client's memory.** A capsule over 64 KiB ends the session; the reply queue is bounded
  (16) and a client that does not read its replies ends the session.
- **F5, IPv4.** Only IPv6 prefixes are advertised (`view::reachable`): the client holds one IPv6 address and
  the gate admits no other source. A granted IPv4 route is not carried until a client is assigned an IPv4
  address too; that is not built. A routed IPv6 packet through a real gate is tested.
- **F6, two sessions of a key.** A new session replaces the old (the old connection is closed, code 1); the
  peer id is per session, so the old session's detach removes only its own. Tested.
- **F7.** `changes()` is subscribed before `reach` is asked.
- **F8, the pin.** `add --for connect-ip` no longer creates or reads a listener key on the device that
  runs it, and the credential file holds no pin. The serving device shows the pin and port in `status
  --json` (`datagrams.connect_ip`), and the file says where to read it. Not built: the CLI does not fetch
  a router's pin over the overlay; the owner copies it.
- **F9, F10 and notes.** A client's name may not hold a slash or be `.` or `..`. A classical-only client
  cannot complete the handshake (test). CONTRACT.md has an entry for the wire surface. Doc 9 rule 1 now says
  what is built. The `wg-reconcile` doc comment is back above its function. Two clients of one name are two
  entries in the clients list.
- **Not done.** Passing the verified key out of the TLS verifier instead of parsing the certificate a
  second time (F10, optional). The Windows file ACL of the credential file (F9). The windows between a
  removal and the next tick are unchanged (17.5).
- **Tests added after the review.** The 128-connection cap (`admit`, one function) and the 16 KiB header
  section each have a test. `route_install_guard` now counts `L3::route_host(` and `Self::route_host(` as
  well as `.route_host(`, and names the `MeshTunnel` impl as the third allowed function; a synthetic test
  shows a caller written that way fails.
