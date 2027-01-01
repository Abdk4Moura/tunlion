# Direct CLI↔CLI transport — bypass WebRTC/ICE when neither end is a browser

Status: built (`crates/filament-transport/src/direct.rs`). Realizes the long-stubbed `Transport` trait second impl
(`net.rs`: "DataChannelTransport is implementation #1; a QUIC transport for
CLI↔CLI bulk speed slots in later without touching the transfer logic").
Motivated by — but NOT causally pinned to — a live failure: two CLIs, one of
them dvps (public IP, no firewall), failed to pair, forced through
WebRTC/ICE. The exact root cause was never reproduced cross-machine (test B
below proves only dvps's half can allocate on coturn; whether the *remote*
box could is the unconfirmed unknown). The honest framing: **this transport
sidesteps the whole NAT-traversal class regardless of that incident's root
cause.** It stands on its own merits — 1-RTT, no relay tax (the
state-machine diagram showed transfers paying it), and the plain fact that
two full network stacks should not need browser NAT-traversal machinery.

## The thesis

WebRTC/ICE/STUN/TURN exist because **browsers cannot open raw sockets**. Two
CLIs are full network stacks. When either end is directly reachable — a
public IP (servers, dvps, VPS), a shared LAN, a Tailscale/WireGuard overlay
— a plain dial connects with none of ICE's fragility and none of the TURN
relay tax (the state-machine diagram showed even dvps↔phone paying it). ICE
should be the **fallback** for the hard case (both behind symmetric NAT,
neither reachable), not the default for every pair.

## When it engages

Only when BOTH peers are CLIs. The browser is the constraint; if either peer
is a browser, WebRTC stays. Detection: the signaling `uid` already prefixes
CLI processes (`cli-s/r/p-`), but uid is not authenticated for capability, so
peers also exchange an explicit `transport-offer` control message at connect
time. No `transport-offer` from the other side within the budget ⇒ it's a
browser (or an old CLI) ⇒ use WebRTC. Fully backward compatible.

## The handshake (over the existing signaling channel)

```
both CLIs, in the same room / known-peer channel:
  1. each binds a TCP listener on an ephemeral port
  2. each gathers its OWN candidate addrs (cheap, no STUN round-trip):
       - every non-loopback local interface ip:port
       - the public ip:port IF known (configured, or learned via a
         one-line /api/whoami echo of the socket's remote addr)
  3. exchange via signaling:  { type:"transport-offer", v:1,
       addrs:[ "ip:port", ... ], nonce }   (relayed, opaque to server)
  4. SIMULTANEOUS connect: each dials every addr the peer advertised,
     in parallel, racing its own listener accept. First socket to finish
     the auth handshake (below) WINS; all others close.
  5. on a winning socket -> wrap as TcpTransport (impl Transport) and the
     transfer logic proceeds UNCHANGED (same control JSON + sid-framed
     binary it already speaks over the DataChannel).
  6. budget ~5s: no authed socket ⇒ tear down, fall back to WebRTC.
```

Simultaneous-open + dial-all-candidates is the same idea ICE uses, minus the
STUN/TURN apparatus and minus the SDP — because at least one CLI is usually
directly reachable, the common case resolves in one RTT.

## Security — NON-NEGOTIABLE: must match DTLS, not regress from it

WebRTC gave authenticated encryption for free (DTLS + the C20 fingerprint
proof). A raw TCP transport must provide the SAME: confidentiality,
integrity, and peer authentication. Plaintext or unauthenticated TCP is a
hard NO — it would be a catastrophic regression for a file-transfer tool.

### Threat model (the address channel is untrusted)
The `transport-offer{addrs}` rides the **untrusted signaling server**. A
malicious or compromised server can substitute addresses → you dial an
attacker's box → the Noise handshake **fails** (the attacker has no PSK) →
you fall back to WebRTC. So the server can **DoS** (point you at dead/wrong
addresses, force a fallback) but **cannot MITM**. *All* security rests on
the PSK handshake; the address channel needs no integrity protection. This
is the load-bearing statement — everything else follows from it.

### The handshake
A **Noise_NNpsk0** handshake (via the `snow` crate — do NOT hand-roll the
state machine) over the raw TCP socket. NNpsk0 fits the constraints: no
pre-existing static keys (rules out KKpsk2), mutual auth derived from the
PSK, and the ephemeral `ee` gives forward secrecy even if the secret later
leaks. Rely on Noise's own ephemerals for replay + FS — **no homemade nonce
scheme** bolted on top (redundant at best, weakening at worst).

### Key derivation — the PSK is NOT the raw secret
The pair secret already keys TWO things: the C20 HMAC proof, and the public
channel id `sha256("filament-pair:"+secret)`. Feeding the *same* raw secret
into a third primitive is cross-context key reuse — the classic footgun.
Derive an independent transport key:
```
psk = HKDF-SHA256(ikm=secret, info="filament-direct-transport-v1")[:32]
```
Now the transport key is cryptographically independent of the proof key and
the (published) channel hash.

### Scope + downgrade safety
- **Phase 1: KNOWN DEVICES only** (`--to`, `up`, daemon) — the case with a
  real high-entropy PSK. The `nonce` in transport-offer is dropped (Noise
  owns replay).
- **One-time code** (`pair <code>`): the code is low-entropy (~22 bits), not
  a safe PSK against an active guesser. Code pairing KEEPS WebRTC until a
  PAKE (C15) makes it safe — tracked separately.
- **Downgrade safety:** the WebRTC fallback STILL requires the C20
  fingerprint proof. Forcing a fallback (the server's DoS power) therefore
  never drops authentication — both transports authenticate, neither is a
  soft path.

### New attack surface (raw listener)
- bind the TCP listener ONLY for the connection window; close it after the
  handshake resolves (success or fallback). No idle open port.
- rate-limit handshake attempts per source (a scanner that finds the port
  fails the PSK, but must not be able to grind).

## What it fixes / improves (all measurable)

- the live cli↔cli failure: dvps is directly dialable ⇒ connects in 1 RTT,
  no ICE, no watchdog, no orphan
- the relay tax: known-device transfers that currently go `route: relayed`
  (observed dvps↔phone, though phone is browser so stays WebRTC — but
  cli↔cli daemon transfers stop relaying)
- throughput: a direct TCP/QUIC stream beats SCTP-over-DTLS for bulk
- the gate-L philosophy extends: a new chaos cell drops the direct path and
  asserts the WebRTC fallback still completes — neither transport is
  load-bearing alone

## Build plan (phase 1, known-devices)

1. `net.rs`: `TcpTransport` impl `Transport` (the trait is already the seam;
   send_control = length-prefixed JSON, send_frame = the existing sid+payload
   framing, both over the Noise-encrypted socket).
2. `net.rs`: Noise_KKpsk2 (or NNpsk0) handshake helper keyed by the pair
   secret; a `snow`-crate session wrapping the TcpStream.
3. address gather (`local_addrs()` + optional `/api/whoami`), `transport-offer`
   control message, the simultaneous-open dialer with a 5s budget.
4. wire into the known-device connect paths (`--to`, `up`): try direct first,
   fall back to the existing WebRTC establish on timeout.
5. gates — THREE, and the negative one is the security claim:
   - **positive**: two secret-holders connect direct (`route: direct-tcp`,
     hash match).
   - **NEGATIVE (the actual security test)**: a dialer with a WRONG/ABSENT
     PSK must be REJECTED — handshake fails, zero bytes flow. An auth gate
     that only tests authorized access verifies nothing; per the ledger
     rule, VERIFIED here *means this test exists*.
   - **chaos fallback**: block the direct port → WebRTC fallback completes
     AND still performs the C20 proof (downgrade never drops auth).
6. ledger + CONTRACT entries; `route` taxonomy grows a `direct-tcp` value.

Phase 1 deliberately leaves browsers, code-pairing, and QUIC for later —
smallest change that kills the failure class the monitor just caught.

## History: L2 and ssh ride the direct-QUIC ladder

> Status: historical implementation record. Verify the current L2 transport path and gates before extending it.

### Problem (diagnosed live, do not re-derive)
Seamless `tunlion ssh` is unreliable cross-machine because the L2 link rides WebRTC,
which gets `connection stuck while connecting → dropping peer` cross-machine **even over
`--relay`** (verified dvps↔studio). Meanwhile a plain file transfer over direct-QUIC to
dvps's PUBLIC IP is rock-solid (`route: direct-quic`, byte-exact).

Root cause, pinned: the L2 initiator path `bring_up_to_known()` (`cli/src/l2.rs:399`) only
ever calls `Peer::connect(...)` (WebRTC) on `Ev::KnownPeer`. It **never starts a direct
attempt**. The `up` acceptor DOES (`start_direct` in `main.rs` sends a `transport-offer`
with its candidates — we saw `DIRECT-OFFER sent to studio`), but with no dialer on the
initiator side, only the hard leg (acceptor → NAT'd initiator) is tried, which fails
(`no authenticated QUIC in budget`). The initiator (studio) dialing dvps's PUBLIC IP is
the leg that works, and nothing performs it.

### The hard rule (must not break)
`up` is BOTH the file-transfer acceptor and the L2/ssh acceptor. Do NOT change the
file-transfer default transport. `TUNLION_DIRECT` stays opt-in for file transfer. Scope
direct-for-L2 to the L2 use-case only.

### Reusable primitives (already public in `direct.rs` — no extraction needed)
- `direct::bind_endpoint() -> (Endpoint, u16)`
- `direct::gather_candidates(server, port) -> Vec<String>`
- `direct::race_connect_labeled(...)` (direct.rs:588) — the core race that, given the
  endpoint + the peer's candidates + the pair secret + dialer role, returns an
  authenticated QUIC `Transport` (or None within budget). This is exactly what
  `start_direct`'s machinery drives in the main loop; here we call it directly.

### The change (two scoped edits)

#### 1. Acceptor enablement — make `TUNLION_L2` imply direct (small, safe)
In `direct::direct_enabled()` (direct.rs:43): return true if `TUNLION_DIRECT==1` **OR
`TUNLION_L2==1`**. Rationale: the L2 acceptor (`TUNLION_L2=1 tunlion up`) wants reliable
CLI↔CLI; a plain `tunlion up`/`send` WITHOUT TUNLION_L2 keeps the WebRTC default
untouched (hard rule preserved). The acceptor already sends offers + races once enabled.

#### 2. Initiator — give `bring_up_to_known` a direct dial that races WebRTC
In `bring_up_to_known` (l2.rs:399), the standalone `while let Some(ev) = rx.recv()` loop:
- On `Ev::KnownPeer` (after `Peer::connect`): also `bind_endpoint()` + `gather_candidates()`
  and `emit("signal", {to: pid, data: {type:"transport-offer", v:1, addrs:<cands>}})` —
  mirror `start_direct`'s offer. Keep the endpoint in scope.
- Intercept incoming `transport-offer` signals: in the `Ev::Signal` arm, if
  `data["type"]=="transport-offer"`, do NOT pass it to the WebRTC `Peer`; instead spawn the
  race: `race_connect_labeled(endpoint, peer_addrs, secret, is_dialer=true, ...)` as a
  tokio task that sends its result back via a oneshot/Ev. (Both sides race; the
  initiator→acceptor-public-IP leg is the one that lands.)
- First transport to arrive wins:
  - direct race returns a `Transport` → send the `pair-proof` over it (same as the
    ChannelReady arm — the acceptor's cap gate keys on the proven petname) and
    `return Ok((t, rx, guard))` with `route = direct-quic`.
  - else `Ev::ChannelReady` (WebRTC) fires first → existing behavior.
- Budget: reuse `direct::DIRECT_BUDGET`; on expiry, WebRTC continues as today (no regression).

NOTE the pair-proof: the direct path's MAC auth already proves the secret, but the L2
acceptor's trust/cap gate currently keys on the post-WebRTC `pair-proof` + `verified_name`.
Ensure the direct link ALSO drives `verified_name` to `trusted` on the acceptor (the
existing DirectReady path in `up` marks direct links pre-trusted — confirm the L2 acceptor
honors that, or send the pair-proof over the direct transport too, which the ChannelReady
arm already does and should be replicated).

### Validation
- **netns** (`/root/wt-stress/cli/tests/transport-lab/`): one publicly-reachable ns +
  one NAT'd; assert an L2/ssh link comes up `route: direct-quic` where the acceptor is
  reachable, and falls back to WebRTC where neither side is.
- **Gates, no regression:** `cli/tests/ssh-gates.sh` (4), `l2-gates.sh` (5),
  `transport-gates.sh` rung-1 (4), and `gates.sh` send/recv (file transfer untouched).
- **Live (human runs — agent can't reach studio):**
  - dvps: `TUNLION_L2=1 tunlion up`   (no TUNLION_DIRECT needed now)
  - dvps: `tunlion grant studio shell`  (already granted)
  - studio: `tunlion ssh root@dvps 'hostname'`  → returns dvps's hostname, route
    direct-quic, no keys, no prompts.

### Durability / safety
Commit this doc first (done). Then commit edit 1, then edit 2, incrementally. NO
Co-Authored-By. Do not weaken the seamless-ssh security gate (shell cap + trusted +
single authorized_keys writer). netns confinement; build to target/release; do not install.
