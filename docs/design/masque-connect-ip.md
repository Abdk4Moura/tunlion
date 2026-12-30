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
| Who serves | A tunlion device with the L3 overlay on, on its existing QUIC listener, ALPN `h3` | P2 |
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

Dispatch (decision: same listener, branch on the negotiated protocol):

1. The listener's rustls config offers `filament-direct/3`, `filament-pair/1`
   and `h3`. quinn exposes the choice as `HandshakeData::protocol` after the
   handshake.
2. `filament-direct/3` and `filament-pair/1` follow the existing code path
   untouched. Their handshake bytes do not change; the frozen-literal guard
   (`direct.rs:318`) and its test stay as they are, and a new guard asserts the
   offered list is exactly these three.
3. `h3` goes to a new accept function that builds an `h3` server over the
   connection (`h3-quinn`), accepts one extended CONNECT with `:protocol =
   connect-ip`, and hands the stream and the connection's datagrams to the L3
   engine as a leaf link.

Risk to settle in P2: one rustls config serves three ALPNs, but the direct
handshake needs no client certificate and the `h3` path wants one. Options: (a)
request a client certificate optionally and ignore it on the direct ALPN; (b)
a second `ServerConfig` chosen by the ClientHello's ALPN through quinn's
`Endpoint::accept` plus `Incoming` inspection; (c) a second UDP port. (c) is
the fallback and costs one more firewall hole, which the TURN and punch work
would then have to know about. Decide by the prototype: take (a) if the direct
handshake and its tests are byte-identical, else (b), else (c).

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

The model: rank 3 = recovery phrase, rank 2 = passkey or Touch ID key (the
primary device's included), rank 1 = device file key. A credential is added only
by a signer of at least its rank; the phrase only as the genesis; removal and
exceptions take rank 2 (`store.rs:113`). No key may create a credential above
its own rank.

How this design stays inside it:

1. **A client key is not a credential.** It is never a `CredAdd`, has rank 0,
   and can sign nothing (3.2, rule 1). So it can never add or remove a
   credential, directly or by a chain. The guard is a store test: a verified
   `ClientEnrol` key as signer of every kind gives `SignerNotAllowed`.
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
   rank rules in section 9 depend on it. Recommendation: the new kind.
2. **Rank bound on client scope** (section 9 rule 2), including exit routes at
   rank 2 only. Recommendation: yes.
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

| Mbit/s (median of 3) | quinn stream | quinn datagrams | CONNECT-IP datagrams |
|---|---|---|---|
| 0 ms | 7857 | 2643 | 2082 |
| 20 ms | 368 | 302 | 287 |

Idle ping, median / p99 in ms: 0 ms: quinn 0.055 / 0.097, CONNECT-IP 0.038 /
0.104. 20 ms: quinn 20.36 / 22.58, CONNECT-IP 20.38 / 23.26. At idle the
CONNECT-IP path adds no measurable latency.

Per run (Mbit/s): quinn stream 8189, 7857, 6612 at 0 ms and 401, 326, 368 at
20 ms; quinn datagrams 3245, 2643, 2576 and 741, 220, 302; CONNECT-IP
datagrams 2110, 2056, 2082 and 293, 287, 224. Raw files with every counter:
`experiments/masque-connect-ip/results/`.

### 14.5 What binds at 20 ms

**The congestion window, after loss; not CPU, not the socket buffer alone.**

CONNECT-IP at 20 ms, per run: window at the end 0.84, 0.65, 0.65 MB; rate
cwnd / RTT = 336, 260, 260 Mbit/s against 293, 287, 224 measured. Congestion
events 16, 17, 7. quinn datagrams and the stream have the same shape (windows
0.5 to 0.8 MB, 8 to 23 events). The two modes agree at 20 ms (287 against 302)
because both are limited by the same thing: a loss-based controller on a
20 ms path with 0.2 to 0.6 % datagram loss.

Client CPU is not the limit. The client's CPU time is 10.5 to 11 s per 10 s
run in every datagram run, including the quinn run at 220 Mbit/s, while the
quinn stream at the same 370 Mbit/s uses 1.6 to 1.95 s. The difference is the
bench sender's idle loop (`yield_now` while the send buffer is full), which
spins a core. That figure says nothing about the cost of the protocol, and the
0 ms comparison below carries the same caveat.

### 14.6 What the rmem_max cap accounts for

`net.core.rmem_max` is 212992, so the server's UDP receive buffer is about
416 KiB however much quinn asks for. Server `RcvbufErrors` per run against the
packets the sender's controller declared lost (the per-run delta):

| 20 ms | RcvbufErrors | lost | cap's share |
|---|---|---|---|
| CONNECT-IP, 3 runs | 261, 275, 357 | 1536, 2302, 697 | 17 %, 12 %, 51 % (20 % together) |
| quinn datagrams | 506, 244, 147 | 3651, 1776, 719 | 14 %, 14 %, 20 % |
| quinn stream | 39, 33, 285 | 346, 251, 2819 | 11 %, 13 %, 10 % |

Two facts make this accounting exact and not a bound:

- **Every declared loss was a real loss.** For CONNECT-IP at 20 ms,
  sent - unique received equals the lost count in all three runs (1536, 2302,
  697). So there is no spurious loss detection, and the counters can be
  compared one to one.
- **No GRO on the receive side.** The server's UDP datagrams equal its receive
  calls (367316 against 367317) in every run, so one kernel drop is one QUIC
  packet; there is no multiplication. The sender does use GSO: 6 to 7 datagrams
  per send call (368853 over 59534 at 20 ms). My earlier guess that GRO makes
  each drop several packets is refuted.

So the cap accounts for about a fifth of the loss at 20 ms and about a tenth of
the stream's. The rest, 80 to 90 %, is lost somewhere the UDP counters do not
see. The leading, unproven candidate is the kernel's per-CPU input backlog
(`net.core.netdev_max_backlog`, 1000 by default), which a veth feeds with
GSO-sized bursts that netem then releases together; its drops appear in
`/proc/net/softnet_stat`, not in the UDP counters. The second candidate is the
netem queue (`tc -s`). Neither was read. Next step, cheap: read both in the
bench, per run.

What this means for the proposal: raising `rmem_max` (or `SO_RCVBUFFORCE` in
the daemon, which has CAP_NET_ADMIN, as #1361 cause 4 did) would remove at
most 10 to 20 % of the loss seen here, and so is not the main lever at 20 ms
on this rig. It remains a proposal for the owner. It was not changed.

### 14.7 What the 21 % at 0 ms is

CONNECT-IP datagrams reach 2082 Mbit/s against 2643 for bare datagrams (-21 %).
The cause is not shown. What was measured:

- The filter and the framing are cheap. In a release microbenchmark
  (`gate.rs`, `cost`): parse plus `filter::check` 49 ns per packet, the counter
  bump 17 ns, the two varints of the framing 2 ns. About 70 ns together, plus
  four uncontended mutexes. Server CPU per delivered packet is 3.1 µs for
  CONNECT-IP (8.2 s over 2.6 M packets) against 2.6 µs for quinn datagrams
  (9.3 s over 3.5 M), a gap of about 0.5 µs. The filter and the framing are
  therefore a small part (at most a fifth, a few percent of the whole
  packet) of that gap. The capsule codec is not in the data path at all after
  setup.
- The rest of the gap is not attributed. Candidates in the prototype, none
  tested: the h3-datagram reader (decode and payload hand-over), a counter
  with a heap allocation per packet and a `watch` notification per packet, two
  clock reads per packet in the flood accounting, and, on the sender side,
  two allocations and copies per packet in the bench's CONNECT-IP sender
  against one in the quinn sender. The sender sent 2.7 M packets against 3.3 to
  4.1 M, so the sender is a confound and the 21 % is not all protocol.
- CONNECT-IP lost more at 0 ms: 2.3 to 2.5 % against 0.06 to 0.97 %, with
  RcvbufErrors 6.4 to 6.8 thousand against 0.3 to 3.3 thousand. Again most of
  the loss (about 10 %) is not at the UDP buffer. A slower receiver loop would
  make both worse.

So "the capsule and h3 framing or the filter" is answered: they are not what
costs 21 %. What does is unknown; a profile (`perf`) of the server on one run
would split it, and the benchmark needs the same sender code in both modes
before the two numbers can be compared fairly.

### 14.8 What the owner is asked, changed by this

1. Items 1, 2 and 4 of section 12 stand as written (the object kind, the rank
   bound, the flag value and setting).
2. Item 3 (post-quantum on the `h3` path) can be closed in favour of the same
   hybrid-only rule, for quic-go.
3. Item 5 (Go) is done and verified.
4. New: whether to raise the receive buffer (`rmem_max`, or
   `SO_RCVBUFFORCE` in the daemon). This work does not support it as the main
   fix at 20 ms (14.6).
5. New: the measurements above are datagram goodput, not TCP through a tunnel.
   If the owner wants the TCP figure, it needs a TUN, so root or a host that
   allows user namespaces.
