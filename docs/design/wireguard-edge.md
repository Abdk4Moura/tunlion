# WireGuard edge: NAS boxes, routers and stock WireGuard apps

Status: DESIGN for owner approval. No product code until it is approved.
Written 2026-12-18 against origin/work/fresh-mesh at 28268bf23.
Builds on: the access rules design (owner brief; `<subject> can <verb> <object>`,
allow-only, `mesh` as an object), the trust
model (trust signatures and authority, a device is believed only about
itself), and docs/design/quic-over-turn.md (tunlion-to-tunlion relayed links).

Settled, not reopened here: links between tunlion devices stay QUIC.
WireGuard is not a second transport between tunlion devices. It is an EDGE:
a tunlion device acts as a WireGuard gateway for peers that cannot run
tunlion but speak WireGuard.

---

## 0. The decisions this document asks for, at a glance

| # | Recommendation | Why, in one line |
|---|---|---|
| 1 | A WireGuard peer is one owner-signed object, `WgPeer`, named by its WireGuard public key, with exactly one gateway device. Rules name it like a device. | One more object, granted by signed rules like everything else. |
| 2 | WireGuard peers are never in `mesh`. They reach and are reached only through rules that name them or a group they were given. | Same as key-joined devices; a NAS or a guest phone never gets free reach by default. |
| 3 | Only `connect` and `route` apply to a WireGuard peer, as subject or object. `files`, `folders`, `shell` are refused when the rule is made. | A stock WireGuard app speaks IP, not the tunlion protocol. |
| 4 | Every packet is decided by `Engine::decide` at the target's enforcer: a tunlion target decides for itself; the gateway decides for a WireGuard target. No second filter (no nftables, no `AllowedIPs` used as policy). | One decision, one function. |
| 5 | The gateway runs WireGuard in userspace (boringtun's sans-IO `Tunn`), inside the existing L3 pump, on every platform. No kernel WireGuard at the edge in v1. | Every packet must pass the gate; forwarded traffic crosses the QUIC overlay anyway, so the kernel wins nothing there. |
| 6 | A WireGuard peer's overlay address is derived from its WireGuard key under a new domain tag (`filament/wg-peer-addr/v1`, `filament/wg-peer-v4-addr/v1`), inside the existing overlay prefixes. | Same shape as device addresses; cryptokey routing at the gateway binds source address to key. |
| 7 | Revocation and expiry act at the gateway with no reliance on the peer: the gateway's WireGuard peer set is computed from the live `WgPeer` objects, so a revoked or expired peer's handshakes fail and its sessions are dropped. A rule ending refuses new flows at the next decision. | The peer is never asked to forget anything. |
| 8 | WireGuard peers need a reachable UDP endpoint: a gateway with a public UDP port (dovm), or a gateway on the same LAN (the best case for a NAS). They cannot use our TURN, and there is no hole punching for a stock WireGuard app. | Stated plainly, section 5. |
| 9 | Surfaces reuse existing verbs: `tunlion add <name> --for wireguard` makes the config or QR; `grant`, `grants`, `revoke`, `remove`, `devices` work on WireGuard peers. The `wireguard` setting is repurposed to "this device is a WireGuard gateway". No new verb. | Owner rule: no new verbs. |
| 10 | The existing opt-in kernel WireGuard carrier between tunlion devices (cli/src/wg.rs, the `wireguard` setting) is deleted in stage 0 and ADR-0001 is marked superseded. | It is the second transport the settled decision rules out. |

---

## 1. Use cases, ranked

Ranked by how many of the owner's real devices each serves, times how badly
it is missed today.

### 1.1 A NAS or router as a reachable member (rank 1)

Examples: a TrueNAS box with the WireGuard kernel module, an OpenWrt router,
a MikroTik (RouterOS 7), a UniFi gateway, a Fritz!Box (FRITZ!OS 7.50 or
later), Home Assistant with a WireGuard client add-on, a Synology (DSM has no
built-in WireGuard as of writing; it needs a third-party package or a
container, so it is the weakest of the list).

What the person does:

1. On a device of theirs: `tunlion add nas --for wireguard`. At a terminal
   it asks two questions with defaults: which gateway (the one gateway is
   preselected; a gateway on the same LAN as the NAS is offered first), and
   whether the NAS made its own key (most router admin pages show a public
   key: paste it; otherwise tunlion makes one).
2. Approves with Touch ID (the `WgPeer` object and the default rule
   `mesh can connect to nas`, one batch).
3. Copies the shown settings into the NAS or router admin page (section 6.1
   lists the fields), or imports the written `nas.conf` where the admin page
   takes a file (Fritz!Box, UniFi, OpenWrt LuCI).

What they see afterwards: `nas` in `tunlion devices` under a WireGuard
heading with its gateway and last handshake; `ssh nas`, `smb://nas.<mesh>`
or `http://nas` work from every device of theirs; the NAS reaches nothing
until a rule says so.

What it needs: the `WgPeer` object and the engine change (stage 1), the
gateway data plane (stage 2), names (stage 3).

### 1.2 Temporary access for a stock WireGuard app, by QR or file (rank 2)

Example: a friend's iPhone needs the Jellyfin box for an evening; the
owner's Apple TV, which cannot run tunlion, needs the media server.

What the person does:

1. `tunlion add ana-phone --for wireguard --expires 4h`.
2. The picker asks what ana-phone may reach (default: nothing; pick
   `jellyfin-box`). That queues `ana-phone can connect to jellyfin-box until
   +4h` beside the `WgPeer`. Touch ID once.
3. A QR code fills the terminal (cli/src/ui.rs:1661 already renders QR).
   The friend scans it in the WireGuard app ("Add tunnel", "Create from QR
   code") and switches it on.

What they see: the friend's phone opens `http://jellyfin-box.<mesh>:8096`
and nothing else; at the end time it stops working with no action by
anyone; `tunlion devices` shows `ana-phone  WireGuard via dovm  ends in 3h
12m`. On the Apple TV, which has no camera, the config goes in by file
(verify on hardware: section 9, R6).

What it needs: as 1.1, plus the QR output and DNS forwarding for the phone
(section 3.7).

### 1.3 Site-to-site into an existing WireGuard network (rank 3)

Example: an office or a parent's house already runs an OpenWrt or MikroTik
router with a WireGuard network `10.20.0.0/16` behind it.

What the person does: `tunlion add office --for wireguard`, paste the
router's public key, and at the "what is behind it" step enter
`10.20.0.0/16` (the `routes` field of the `WgPeer`). Rules:
`mesh can route 10.20.0.0/16 through office` (devices of yours reach the
office network) and, if wanted, `office can connect to nas`. On the router,
add one peer: the gateway, with `AllowedIPs` set to the overlay prefixes.

What they see: `10.20.0.7` answers from every device of theirs that a route
rule covers; `tunlion devices` shows `office  WireGuard via dovm  routes
10.20.0.0/16`.

What it needs: the `routes` field, route installation on tunlion devices
from the object (stage 4).

### 1.4 An exit through a commercial WireGuard VPN (rank 4)

Example: route the owner's traffic out through Mullvad or Proton from a
chosen gateway, so every device of his gets the provider's exit without
installing the provider's app.

What the person does: on the gateway device, imports the provider's config
(`tunlion add mullvad-se --for wireguard` with the provider's `.conf` as the
input instead of a key). That makes a `WgPeer` with `routes 0.0.0.0/0, ::/0`
whose private key lives on the gateway (the provider issued the address).
Rule: `mesh can route 0.0.0.0/0 through mullvad-se`. Devices then pick it as
their exit the same way they pick an exit node today
(crates/filament-peerloop/src/l3/exit_route.rs).

What they see: a public IP of the provider from every device that chose that
exit; if the provider tunnel is down, exit traffic stops (it never falls
back to the gateway's own uplink).

What it needs: an upstream mode on the gateway (the gateway is the WireGuard
client here, not the server), source NAT to the provider-assigned address,
and a leak gate (stage 5).

### 1.5 Import from existing WireGuard, Tailscale or Headscale (rank 5)

- Existing wg-quick server (`/etc/wireguard/wg0.conf` with N peers): the
  tunlion gateway takes over that server's private key and listen port, and
  each `[Peer]` becomes a `WgPeer` with its old addresses carried as
  `routes` (for example `10.0.0.5/32`). The peers keep working with no change
  on them; to reach devices of the mesh, each peer adds the two overlay
  prefixes to its `AllowedIPs`. Gateway-held key, so it is the upstream key
  class of 1.4 (section 4.1).
- Tailscale and Headscale: a Tailscale client accepts peers only from its
  control server, so a tailnet device cannot be pointed at our gateway. The
  honest import is a migration report: read the tailnet's device list and
  ACL (from `tailscale status --json`, or Headscale's API), and print which
  devices can run tunlion (install it), which cannot (give them a WireGuard
  config from 1.1), and the rules that match the ACL. No live interop.

What it needs: a config parser and the report (stage 7). Lowest value.

---

## 2. Today's code that this touches

| What | Where | Relevance |
|---|---|---|
| Overlay address = prefix `fdf1:1af7:c30d::/48` plus 80 bits of `SHA256("filament/overlay-addr/v1\0" \|\| key)` | crates/filament-overlay/src/lib.rs:33-39, 86 | WireGuard peer addresses use the same prefix under a new domain tag |
| Opt-in v4 plane, `198.18.0.0/15`, 17 host bits, not self-certifying | crates/filament-overlay/src/lib.rs:109, 134 | v4 for stock apps; collisions are birthday-bounded |
| Signed announce with signed `routes` | crates/filament-overlay/src/lib.rs:608 | a gateway does NOT announce its WireGuard peers' addresses as its own claim; the owner-signed object is the authority |
| L3 pump, route table (`hosts`, `subnets`) | crates/filament-peerloop/src/l3/mod.rs:1659-1735 | WireGuard peers become route entries whose transport is a WireGuard session |
| The inbound gate | crates/filament-peerloop/src/l3/gate.rs:339 (`inbound`), 214-221 (`View::decide`: subject is always the link's device key) | becomes `subject_of(link, src)` |
| The packet filter | crates/tunlion-access/src/filter.rs:165 (`from_peer`), 194 (a packet to another overlay address is `Drop::Overlay`) | gains one branch: a destination this device fronts |
| The engine | crates/tunlion-access/src/engine.rs:1327 (`decide`), 970 (`shares_mesh`), 999 (`grantee_matches`), 1027 (`to_matches`), 1456 (`route_prefix_allowed`) | WireGuard peers are subjects and objects of the same evaluator |
| The object model | crates/tunlion-objects/src/object.rs:126 (`Grantee`), 137 (`Target`), 187 (`Grant`), 224 (`Object`), 260 (`Revoke`) | new object `WgPeer`, new `Grantee::Wg` and `Target::Wg` |
| Overlay admission by enrolment kind | crates/filament-peerloop/src/access_gate.rs:844-874 | replaced by `Engine::reaches` in the access rules design (1.5 there); WireGuard routes follow the same function |
| Subnet routes and exit nodes | cli/src/subnet_forward.rs, crates/filament-peerloop/src/l3/exit_route.rs, settings `advertise-routes` and `accept-routes` (cli/src/settings.rs:178, 220) | site-to-site and the commercial exit reuse the exit and route paths |
| Names | crates/filament-peerloop/src/dns.rs:1-40, `RESPONDER_V6` at :39 | WireGuard peers get names from their signed object |
| Kernel WireGuard carrier between tunlion devices | cli/src/wg.rs (`WG_DEV` :32, `usable` :38, `adopt_peer` :246), crates/filament-peerloop/src/wg_exchange.rs, crates/filament-transport/src/direct/wg_psk.rs, setting `wireguard` (cli/src/settings.rs:204), docs/adr-0001-wireguard-as-l3-data-plane.md | deleted in stage 0: it is a second transport between tunlion devices |
| QR rendering | cli/src/ui.rs:1661 | the phone flow |
| netns rigs | lab/labkit/netns.py, cli/tests/*-gates.sh, scripts/dns-resolver-netns.sh | the test fleet |

---

## 3. Architecture

### 3.1 Topology

```
                         the tunlion mesh (QUIC links, direct or relayed)
   +-----------+        +-----------+         +-----------+
   |  mac      |========|  dovm     |=========|  pop-os   |
   | (tunlion) |  QUIC  | (tunlion) |  QUIC   | (tunlion) |
   +-----------+        |  GATEWAY  |         |  GATEWAY  |
                        | udp 51820 |         | udp 51820 |
                        +-----+-----+         +-----+-----+
                              |  public UDP         |  LAN UDP (no NAT in between)
              WireGuard       |                     |      WireGuard
        +---------------------+------+              +---------------+
        |                            |                              |
  +-----+------+             +-------+-------+              +-------+------+
  | ana-phone  |             | office router |              |   nas        |
  | stock app  |             | OpenWrt       |              | TrueNAS      |
  | (roaming,  |             | 10.20.0.0/16  |              | (home LAN)   |
  |  behind    |             |  behind it    |              |              |
  |  carrier   |             +---------------+              +--------------+
  |  NAT)      |
  +------------+

  Each WireGuard peer has ONE gateway (named in its owner-signed WgPeer).
  The peer only ever talks WireGuard to that gateway. Everything past the
  gateway is the ordinary QUIC mesh.
```

### 3.2 The object

One new owner-signed object kind:

```
Object::WgPeer {
    key:     [u8; 32],          // the peer's WireGuard (X25519) public key
    name:    String,            // the one name every device shows for it
    gateway: DeviceKey,         // the tunlion device that fronts it
    routes:  Vec<Prefix>,       // what is behind it (site-to-site, legacy addresses, an exit's 0/0)
    groups:  Vec<String>,       // sorted, no duplicates; never "mesh"
    upstream: bool,             // true: the gateway holds the private key (1.4, 1.5); false: an edge peer
    until:   Option<Time>,
}
```

- Signed by an owner credential (`SignedBy::Owner`), like `Enrol`. A device
  cannot make itself a gateway for anyone: the gateway is the owner's word.
- Named in the engine as the id `wg:<hex key>`; this namespace can never
  equal a device id (`access_store::device_id`, crates/filament-peerloop/src/access_store.rs:128,
  is bare hex).
- Revoked with the existing `Revoke { grant: hash }` (object.rs:260),
  whose referent widens to a `WgPeer` (the access rules design already widens
  it to `Tag`). `tunlion remove nas` signs it. Changing anything (gateway,
  groups, routes) is a replace: revoke the old, sign the new, one batch.
- The gateway's own WireGuard static key and endpoint are a device-signed
  object, `WgGateway { key, endpoint: Option<String>, port }`, signed by the
  gateway device itself. A device is believed about itself, so this needs no
  owner proof; it is useless without a `WgPeer` that names the device.

Rules name a WireGuard peer by its name, or `wg:<name>` where a device has
the same name:

```
  mesh          can connect to       nas
  ana-phone     can connect to       jellyfin-box   until Thu 18 Dec 23:00
  mesh          can route 10.20.0.0/16 through office
  office        can connect to       nas
```

On the wire this is `Grantee::Wg(key)` and `Target::Wg(key)`: two new
variants of object.rs:126 and :137. A guard in the one grant constructor
refuses a `Use(_)` verb with either side `Wg` ("ana-phone uses the
WireGuard app, which can only connect; files, folders and shell need
tunlion on it").

### 3.3 The engine, for a WireGuard id

`Engine::decide` (engine.rs:1327) is unchanged in order. What changes is what
its helpers answer for an id `wg:<k>`:

| Helper | For `wg:<k>` |
|---|---|
| `member_until` (engine.rs:916) | the live `WgPeer`'s `until`, capped by `mesh_until`; 0 when revoked or absent |
| `device_ok` (engine.rs:615) | false when the `WgPeer` is revoked, or its gateway is frozen or removed (the peer is only reachable through it) |
| `shares_mesh` (engine.rs:970) | `Own` when both ends are members, as for a key-joined device |
| `everyone` | false: never in `mesh` |
| `groups` | the object's `groups` |
| `grantee_matches` / `to_matches` (engine.rs:999, 1027) | `Wg(k)` matches `wg:<k>`; a group matches through `groups` |
| `world.listening` | `Ports::Any`: the gateway cannot know what the NAS listens on, so a connect rule to a WireGuard peer covers every port, as a device-level connect rule does after the access rules change |
| `route_prefix_allowed` (engine.rs:1456) | `t` may be `wg:<k>`; the prefix must be inside the object's `routes` as well as the rule's |

The Python model (proofs/access_model.py) gets the same: one more kind of
member, and mutants for each line of the table (section 8.1).

### 3.4 Where packets enter and how they are decided

The gateway runs a userspace WireGuard endpoint inside the L3 pump. A
WireGuard peer is a route-table entry (l3/mod.rs:1659) whose transport is a
WireGuard session instead of a QUIC link. Four paths, and who decides each:

```
  (a) WireGuard peer W  ->  tunlion device X   (W = nas, X = mac)

   nas --WG/UDP--> dovm: decapsulate (boringtun Tunn)
                         cryptokey check: src in addrs(W) + routes(W), else drop
                         dst is X's address -> forward on X's QUIC link, no decision here
                   mac:  gate.inbound(link=dovm, pkt)
                         subject_of(dovm, src) = wg:<W>     (WgPeer W names dovm)
                         Engine::decide(t=mac, s=wg:<W>, Connect(port))   <-- the one decision
                         -> TUN

  (b) tunlion device X  ->  WireGuard peer W

   mac:  TUN read, dst in addrs(W) -> route table: host route via dovm's link
   dovm: gate.inbound(link=mac, pkt)
         dst is fronted by dovm (WgPeer W names dovm)
         Engine::decide(t=wg:<W>, s=mac, Connect(port))    <-- dovm decides FOR W
         -> encapsulate -> WG/UDP -> nas

  (c) WireGuard peer W -> the gateway itself

   dovm: decapsulate, cryptokey check
         Engine::decide(t=dovm, s=wg:<W>, Connect(port))   <-- dovm is the target
         -> TUN

  (d) WireGuard peer W1 -> WireGuard peer W2, both fronted by dovm

   dovm: decapsulate W1, cryptokey check
         Engine::decide(t=wg:<W2>, s=wg:<W1>, ...)          <-- dovm decides FOR W2
         -> encapsulate to W2
```

The rule behind it: a target enforces its own inbound; a WireGuard peer
cannot run the engine, so the owner names an enforcer for it (the
`gateway` field), and that enforcer runs the same `decide` with
`t = wg:<k>`. There is never a decision at a hop that is not the target's
enforcer, so path (a) is decided once, on mac, not twice.

Code changes, each in one place:

1. `subject_of(link, src) -> Option<Subject>` in l3/gate.rs: `src` in the
   link device's own addresses is that device; `src` in `addrs(W) + routes(W)`
   of a live `WgPeer` whose `gateway` is the link's device is `wg:<W>`;
   anything else is `Drop::Source`. It replaces the single `peer_key` in
   `View::decide` (gate.rs:214-221) and the `peer_addrs` argument of
   `filter::check` (filter.rs:165). Conntrack is keyed by the subject, not the
   link (gate.rs:106 `flow_owner` already keys by device; it keys by subject).
2. One branch in `filter::check` before `Drop::Overlay` (filter.rs:194): a
   destination that this device fronts is decided with that peer as `t`.
   There is no general transit: a packet to a tunlion device that is not
   this one is still `Drop::Overlay`.
3. On the gateway, packets decapsulated from W enter the same `inbound`
   with link id `wg:<W>`; for them `subject_of` is the cryptokey check
   (boringtun tells us which peer decrypted it; `src` must be in that peer's
   addresses or routes).

Guard: a source-scan test that no module other than gate.rs maps an address
to a subject, and that `filter::check` has no caller outside the gate.

### 3.5 Addressing

```
v6:  fdf1:1af7:c30d  ||  SHA256("filament/wg-peer-addr/v1\0"    || wg_pub)[..10]
v4:  198.18.0.0/15   |   SHA256("filament/wg-peer-v4-addr/v1\0" || wg_pub) & 0x1FFFF
```

- Same prefixes as devices (filament-overlay lib.rs:33, :109), so every
  device already routes them to its TUN with the routes it has. A distinct
  domain tag, so a WireGuard key and an Ed25519 key with equal bytes (they
  never are, but the types differ) cannot land on the same address.
- Self-certifying at the gateway: the gateway's cryptokey table maps the
  address to the key, and boringtun drops (we drop) a decrypted packet whose
  source is not that peer's. A device further on trusts the address because
  the owner-signed object names the gateway, and the packet came on that
  gateway's authenticated link (3.4, item 1).
- v4 has 17 host bits. `tunlion add --for wireguard` checks the new v4
  address against every device and WireGuard peer it knows and refuses a
  collision: when tunlion made the key it makes another; when the device
  supplied it, it asks for another key. v4 is written into the config
  because some admin pages and some stock-app routes handle only v4 well.
- Legacy and site addresses are not overlay addresses: they are `routes` of
  the object (1.3, 1.5) and are decided as routes.
- MTU 1280 in every config: the QUIC overlay carries 1280-byte packets
  (ADR-0001's measurement section), and a WireGuard peer that sends 1420 would
  have its large packets dropped one hop later.

### 3.6 Which gateway serves which peer, and failover

- One gateway per peer, named in the object. The config carries that
  gateway's key and endpoint; a stock WireGuard client has one `[Peer]` for
  a given set of `AllowedIPs`, so it cannot fail over between two gateways
  with different keys.
- Choosing: a gateway on the same LAN as the peer (a NAS at home: pop-os's
  LAN address, no port mapping, LAN speed, and no hairpin through dovm), else
  a gateway with public UDP (dovm), for roaming phones and remote sites.
- Failover in v1 is a move, not automatic: the owner re-issues the peer on
  another gateway (`tunlion add nas --for wireguard` again, one batch revokes
  the old object). For a NAS or router whose key it made itself, that is a
  paste of a new endpoint and gateway key.
- Automatic failover, considered and not recommended for v1: two gateways
  sharing one WireGuard static key behind one DNS name. It works for peers
  with a public address (WireGuard roams to the source of the latest
  authenticated packet), fails for peers behind NAT (the NAT mapping points
  at the old gateway), and copies a private key between machines. Q5.

### 3.7 Names

- `nas` and `nas.<mesh>` resolve on tunlion devices from the `WgPeer`'s
  signed name, through the existing responder (dns.rs; names come only from
  proofs and petnames, and the object is a proof). The same "names never win
  by order" rules apply.
- For WireGuard peers themselves: the responder address (`RESPONDER_V6`,
  dns.rs:39) is inside the overlay prefix, which is in the peer's
  `AllowedIPs`; the gateway answers queries that arrive from a peer exactly
  as it answers its own TUN's.
- The catch: a stock phone app's `DNS =` line makes that server the
  resolver for everything, and the responder refuses names outside the mesh
  ("never recurses and never forwards", dns.rs:15). So for a peer whose
  config sets `DNS`, the gateway forwards non-mesh queries to its own system
  resolver, for WireGuard peers only, rate-limited. Router and NAS configs
  omit `DNS` (the box keeps its own). Q6.
- A v4 responder address does not exist today; a v4-only peer needs one
  (`198.18.0.53`, reserved the same way). Stage 3.

### 3.8 Routes behind a peer, and the commercial exit

- Site-to-site (1.3): `routes` on the `WgPeer` are the owner's statement of
  what is behind it. A tunlion device installs `prefix -> gateway's link`
  when `route_prefix_allowed(t = wg:<office>, s = me, prefix)` is true (the
  same function that gates subnet routes today). This replaces, for
  WireGuard sites, the `advertise-routes` claim plus `accept-routes`
  opt-in: the prefix is not a claim by a device, it is signed by the owner.
- Return traffic from the site: the router sends with `src` in
  `10.20.0.0/16`, which is in `routes(office)`, so `subject_of` names
  `office` for the whole site. Rules about the site are rules about
  `office`.
- The commercial exit (1.4): the gateway is the WireGuard CLIENT. Mesh
  devices send exit traffic to the gateway (the existing exit route); the
  gateway decides `Route(dst)` with `t = wg:<mullvad-se>` and hands the
  packet to the upstream session after source NAT to the provider-assigned
  address. Inbound from the provider is only ever the return of a tracked
  flow: nothing on the provider side is a subject of any rule, and an
  unsolicited packet is dropped as `Drop::Source`. If the upstream session is
  down, the packet is dropped, never sent out the gateway's own uplink.

---

## 4. Keys and trust

### 4.1 Who generates the peer's key

| | Made by the peer (router, NAS, some apps) | Made by tunlion on the device where you run `add` | Held by the gateway (upstream, import) |
|---|---|---|---|
| Private key travels | never | once: into the QR or file, then forgotten (never written to the store or to disk without `--out`) | lives on the gateway |
| Steps for the person | paste a public key out of the admin page | none; scan or import | import the provider's or old server's config |
| Works with | OpenWrt, MikroTik, UniFi, TrueNAS, the phone apps (all can make keys) | every stock app (scan QR); admin pages that import a file | the gateway's own sessions |
| Exposure if the issuing device is compromised | none for this key | the key, if the attacker watched that moment; same exposure as the owner device itself | the gateway compromise exposes it |

Recommendation: default to the peer making its key when a key is pasted
(`--expect-key` takes a WireGuard key with `--for wireguard`), otherwise
tunlion makes it on the issuing device. The gateway never needs an edge
peer's private key; only the upstream class keeps one there.

### 4.2 The preshared key, and Rosenpass

- PSK on by default for edge peers. It is the only post-quantum protection
  a stock WireGuard client can have (a recorded handshake broken later by a
  quantum attacker still needs the PSK).
- Derived on the gateway, never stored and never gossiped:
  `psk = HKDF(gateway_wg_secret, "tunlion/wg-edge-psk/v1" || peer_pub)`. The
  issuing device asks the gateway for it over their authenticated link (the
  links negotiate X25519MLKEM768: crates/filament-transport/src/direct/wg_psk.rs:12),
  after the `WgPeer` is signed, and shows it once in the config. The gateway
  answers only for a live `WgPeer` naming it, and only to an owner device.
- A peer that made its own key also gets the PSK from the issuing screen
  (it is one more field on every admin page that supports WireGuard).
- Rosenpass: not used. It needs a Rosenpass daemon on both ends; no stock
  WireGuard app, router or NAS runs one, so it protects none of the peers
  this edge exists for. The PSK covers the same threat for them.

### 4.3 Revocation and expiry, cut at the gateway

```
  owner (Touch ID)                 gossip                    gateway (dovm)
  ----------------                 ------                    --------------
  WgPeer{nas, gw=dovm}  ----signed object---->  store  ---> live WgPeers fronted by me
  rule "mesh connect nas" --signed object-->    store       = boringtun peer set
                                                             (reconciled from ONE function)
  later:
  Revoke{hash(WgPeer)}  ----signed object---->  store  ---> nas not live
          or the until passes (gateway clock, no message at all)
                                                             -> peer removed from boringtun
                                                             -> sessions and keys dropped
                                                             -> handshakes from nas fail
                                                             -> routes to nas withdrawn
                                                                on every device
  rule revoked / its until passes  ---------------------->  every packet decided again:
                                                             new flows refused at once
```

- No reliance on the peer: the peer keeps its config and keeps trying;
  every handshake it sends is answered by nothing.
- One function decides liveness (`Engine::member_until(wg:<k>) > now`); the
  gateway's WireGuard peer set is reconciled from it with an assertion after
  each reconcile that the set equals the live `WgPeer`s naming this gateway
  (guard). The gateway arms a timer at the nearest `until`, so expiry acts
  at that second, not at the next periodic refresh.
- A rule that ends, while the peer stays live: today an already-admitted flow
  continues, because the replies put it into conntrack and a tracked flow
  passes before `decide` is asked (filter.rs `check`, the first lines; gate.rs
  `State.admitted` comment at :89). Only lockdown re-checks admitted flows
  (gate.rs:364). For the edge, every admitted flow is re-decided when the view
  is rebuilt (the lockdown mechanism, generalised to any change of view).
  This applies to tunlion devices too and is stage 1 work.

### 4.4 What a compromised party can reach

| Compromised | Can | Cannot |
|---|---|---|
| A WireGuard peer (its private key stolen, or the NAS owned) | send what its rules allow, from its own address or its routes; be any host of its own site | use another peer's address (the cryptokey check), reach anything its rules do not name, reach the gateway's loopback, use files/folders/shell |
| Its gateway | read and forge that peer's traffic (it terminates the tunnel), act as that peer within that peer's rules, drop it | act as a WireGuard peer fronted by another gateway (devices check `gateway`), act as any tunlion device (QUIC device keys), make itself a gateway for anyone (the owner signs `WgPeer`) |
| The issuing device | everything an owner device can; plus it saw a tunlion-made private key once | nothing more than any owner device compromise |

The gateway column is the real cost of the design and is stated, not
hidden: a gateway is trusted with the peers it fronts, exactly as a
WireGuard server is today. Choose gateways you would trust as servers.

---

## 5. NAT and relaying for WireGuard peers

Stated plainly:

- A stock WireGuard peer needs a UDP endpoint it can reach. It initiates;
  the gateway must be reachable at that address and port.
- It cannot use our TURN: TURN needs an allocation made by the client, and
  a stock WireGuard app has no TURN client. It cannot hole-punch: it has no
  signaling and no candidate exchange.
- So the gateway must be one of:
  1. a device with public UDP (dovm: open UDP 51820 in its firewall);
  2. a device on the same LAN as the peer (a NAS at home with pop-os:
     endpoint `192.168.1.20:51820`, no NAT in between);
  3. a device behind NAT with a port mapping the owner set up on the router
     (tunlion has no UPnP, NAT-PMP or PCP client today; grep finds none in
     production code).
- A peer behind NAT is fine (phones on carrier NAT): `PersistentKeepalive =
  25` in its config keeps the mapping open so traffic toward it gets through.
- Considered and not recommended for v1: a UDP forwarder on the hosted
  relay that carries a peer's encrypted WireGuard packets to a home gateway
  over QUIC. It would let a home-only gateway serve roaming phones, but it
  makes our hosted server a data path for WireGuard and costs its bandwidth;
  dovm as gateway gives the same result for the owner's fleet. Q10.

---

## 6. UX

All output follows docs/ui/OUTPUT.md and the `tunlion doctor` style.

### 6.1 Adding a NAS or router

```
$ tunlion add nas --for wireguard
  Gateway        pop-os (same network as most home devices; endpoint 192.168.1.20:51820)
  Key            paste the NAS's public key, or press Return to make one here
  > Fsd8...b2Y=
  Reached by     mesh                      (change: pick)
  Reaches        nothing                   (change: pick)
  Touch ID to sign: nas as a WireGuard peer via pop-os; mesh can connect to nas

  On the NAS's WireGuard page, add this peer:
    Address           198.18.77.140/32, fdf1:1af7:c30d:6e1d:9a0c:41b2:8f07:3c55/128
    Peer public key   pop-os's key: 1hH3...k0=
    Preshared key     8Zp...Q=
    Endpoint          192.168.1.20:51820
    Allowed IPs       198.18.0.0/15, fdf1:1af7:c30d::/48
    Keepalive         25
    MTU               1280
  Written to nas.conf as well (for pages that import a file).
```

Per platform, what the fields are called is a table in the user doc
(OpenWrt LuCI: Interfaces, Add new interface, WireGuard VPN; MikroTik:
`/interface wireguard peers add`; Fritz!Box: Internet, Permit Access, VPN
(WireGuard), import file; UniFi: VPN, VPN Client, WireGuard, upload file).
That table is written and checked on real admin pages in stage 3, not
asserted here.

### 6.2 A phone, by QR

```
$ tunlion add ana-phone --for wireguard --expires 4h
  Gateway        dovm (public, endpoint dovm.example:51820)
  Reaches        jellyfin-box              (picked)
  Touch ID to sign: ana-phone as a WireGuard peer via dovm until 23:00;
                    ana-phone can connect to jellyfin-box until 23:00

  [QR code]
  Scan in the WireGuard app: Add tunnel, Create from QR code.
  The key in this code is not kept; to give it again, run this command again.
  Ends at 23:00. To end it now:  tunlion remove ana-phone
```

In a pipe (no terminal): `--out ana.conf` is required, and the rule is made
with `tunlion grant ana-phone connect jellyfin-box --until 4h`; both are
queued and signed together by `tunlion pending confirm`.

### 6.3 `devices`, the tray, and the rest

```
$ tunlion devices
  ...your devices as today...

  WireGuard
  nas           via pop-os   handshake 40s ago    in 1.2 GB   out 80 MB
  office        via dovm     handshake 1m ago     routes 10.20.0.0/16
  ana-phone     via dovm     never connected      ends in 3h 12m
```

- The facts are the gateway's (last handshake, bytes); a device that is not
  the gateway asks it, and prints "via dovm, not reachable now" when it
  cannot ask rather than a stale number (OUTPUT.md, "only assert what is
  established").
- Tray and desktop window: a WireGuard section with the same rows; actions
  are Remove and, for a peer whose key tunlion made, Issue again (a new key,
  one batch). No "show config": the private key was not kept.
- `tunlion grants`, `grant`, `revoke`: unchanged verbs; WireGuard peers
  appear as subjects and objects by name.
- `tunlion remove nas`, `tunlion devices rename nas storage`: existing verbs.
- `tunlion doctor` on a gateway: one row
  `wireguard   on    udp 51820, 3 peers, last handshake 40s ago`; on a
  device that is no gateway, no row.
- The gateway role: `tunlion set wireguard on` (port 51820, endpoint from the
  address the mesh sees) or `tunlion set wireguard dovm.example:51820`
  (explicit public name). Off by default. This repurposes the existing
  setting key (cli/src/settings.rs:204); its old meaning is deleted in
  stage 0.

Surface changes needing owner OK: a new VALUE of `--for`
(`wireguard`), `--expect-key` accepting a WireGuard key with it, and the
repurposed `wireguard` setting. No new verb and no new flag.

---

## 7. Platform matrix: where the gateway runs

Every gateway runs the same userspace WireGuard inside the L3 pump, so the
code path is one; the costs differ.

| Platform | Gateway | Costs and limits |
|---|---|---|
| Linux server (dovm, build-1) | yes, stage 2 | open the UDP port in the host firewall; dovm's 8 GB and its bandwidth carry every peer that hairpins through it |
| Linux desktop (pop-os) | yes, stage 2 | the best NAS gateway (same LAN); sleeps if the desktop does |
| macOS (Mac) | yes, stage 6 | the application firewall asks once to accept incoming UDP; a laptop sleeps, so it is a poor gateway for anything that must stay up |
| Windows | yes, stage 6 | a Windows Firewall rule for the UDP port needs admin once |
| Android | no (not planned) | the VpnService process is killed by Doze; a listening UDP port on mobile data is rarely reachable |
| iOS / iPadOS / tvOS | no | no tunlion app; NetworkExtension memory limit and no background listening |

Kernel WireGuard versus userspace, for the edge:

| | Kernel WireGuard | Userspace in the pump (boringtun) |
|---|---|---|
| Every packet passes `Engine::decide` | no: the kernel delivers locally and forwards between peers before userspace sees it; policy would have to be compiled into nftables, a second enforcement point | yes: decapsulated packets enter `gate.inbound` |
| Throughput for traffic forwarded into the mesh | no gain: the next hop is the userspace QUIC overlay (about 0.5 Gbps in the ADR-0001 rig) | not the bottleneck |
| Throughput for traffic to the gateway itself | multi-Gbps | lower; to be measured (gate G6) |
| Privilege | CAP_NET_ADMIN, the module, wireguard-tools | none beyond what the daemon has |
| Platforms | Linux only | all of section 7 |

Recommendation: userspace only in v1. Revisit kernel WireGuard only if G6
shows gateway-local traffic (NAS backups to the gateway itself) needs it,
and then only with the engine compiling the nftables set, which is a
separate design.

boringtun versus wireguard-go:

| | boringtun (Rust, Cloudflare) | wireguard-go (Go, the reference userspace) |
|---|---|---|
| Fit | sans-IO `noise::Tunn` (encapsulate, decapsulate, timers): our pump owns the socket and the packets, exactly the shape needed | owns its own TUN and socket; to decide per packet we would implement its `tun.Device` and cross the FFI per packet |
| Build | a crate in the workspace | cgo c-archive: a second runtime and GC in the daemon, several MB, cross-compiling Go for every target |
| Performance | single session is single-threaded; adequate for the edge | GSO/GRO on Linux, multi-Gbps |
| Maintenance | releases are slow (0.6.0 in 2023); Mullvad announced a maintained fork (GotaTun) in 2025, to be evaluated at stage 2 | actively maintained |
| Audit | used in production by Cloudflare WARP | used by every official WireGuard app |

Recommendation: boringtun's `Tunn` (or the maintained fork if it keeps the
same sans-IO API), pinned, behind one small module so it can be swapped.

---

## 8. Testing

All on build-1 under /var/tmp, never on dovm.

### 8.1 Model and unit

- proofs/access_model.py: `wg` members with the table of 3.3; mutants:
  `wg-in-mesh` (a WireGuard peer counted in `mesh`), `wg-use-verb` (a shell
  rule to a WireGuard peer counts), `wg-other-gateway` (a packet from gateway
  B with the source of a peer fronted by A is believed), `wg-expired-live`
  (the gateway keeps an expired peer), `wg-admitted-survives` (a flow
  admitted under a rule outlives the rule). Each must be killed.
- Engine unit tests for each helper row; `subject_of` table tests; the
  source-scan guards of 3.4 and 4.3.

### 8.2 The netns fleet

```
   ns x (tunlion, "mac")  ===QUIC===  ns gw (tunlion gateway)  ===QUIC===  ns y (tunlion)
                                          |  udp 51820
                         +----------------+----------------+
                         |                                 |
                   ns nat (MASQUERADE)               ns wgg (wireguard-go peer, userspace)
                         |
                   ns wgk (wireguard-tools, kernel peer) --- ns site (10.20.0.0/24 behind wgk)
```

Built on lab/labkit/netns.py; the kernel peer uses `ip link add wg0 type
wireguard` and `wg set`, the userspace peer runs `wireguard-go` against a TUN
in its namespace. OpenWrt: the official x86-64 image under qemu on build-1
(or its rootfs as a container if qemu is not usable there), configured by
`uci`, as a second site router in stage 4.

### 8.3 Gates

| Gate | Pass |
|---|---|
| G1 reach | with rules: TCP and ping wgk to x, x to wgk, wgg to gw itself; both peer kinds |
| G2 refuse | without a rule: each of those is dropped, counted in `status --json` drops under the right reason, nothing reaches the target's socket |
| G3 revoke | revoke the rule: a new flow is refused within 1 s and an admitted flow dies within 1 s; revoke the `WgPeer`: no handshake completes after it, the session is gone within 1 s |
| G4 expiry | `until` 60 s ahead with no network change: same results as G3 at that second (gateway clock) |
| G5 spoof | wgk sends with wgg's address: dropped at gw; y's link sends with the source of a peer fronted by gw: dropped at x as `Source` |
| G6 throughput | iperf3 wgk to gw (gateway-local) and wgk to x (through the overlay); record both; the floor for each is set from the first green run and kept |
| G7 MTU | a 64 KB TCP transfer and a 1400-byte ping with DF across wgk to x: TCP completes; the ping gets a "too big" back, never silence |
| G8 names | `nas.<mesh>` resolves on x; a mesh name and a public name resolve on wgg through gw |
| G9 restart | restart gw: peers reconnect with no change to their configs (gateway key persisted) |
| G10 site | site host to x and back via `routes`; with the route rule removed, x has no route and gw drops |
| G11 exit | stage 5: a fake provider (a WireGuard server in its own namespace with NAT); x's exit traffic leaves from the provider address; with the provider down, nothing leaves from gw's uplink (leak check by capture) |

Stock apps by hand once per stage that changes the config: the Android
WireGuard app on the Pixel (scan the QR, open a page through it) per the
standing install rules; iOS and Apple TV when the owner has them at hand.

---

## 9. Risks

| # | Risk | Bound |
|---|---|---|
| R1 | A gateway is trusted with its peers (4.4) | one gateway per peer; the owner picks it; the compromise is bounded to those peers' rules |
| R2 | dovm carries every roaming peer's traffic (low RAM, its bandwidth) | prefer a same-LAN gateway for home devices; doctor shows per-gateway peer counts; G6 numbers before promising speed |
| R3 | v4 address collisions (17 bits) | refused at add time against known addresses; a later device collision is handled the way device collisions are |
| R4 | Phones with `DNS =` lose all DNS if the gateway does not forward | the forwarder of 3.7 for WireGuard peers only, rate-limited; Q6 |
| R5 | boringtun maintenance | one wrapper module; evaluate the maintained fork at stage 2 |
| R6 | Apple TV import path not verified (no camera) | verified on hardware before it is claimed in docs |
| R7 | Admitted flows surviving a rule (4.3) | stage 1 fixes it for every subject, gate G3 |
| R8 | A stock peer cannot fail over | stated; move is one command (3.6) |

---

## 10. Open questions for the owner

| # | Question | Recommendation |
|---|---|---|
| Q1 | Delete the existing kernel WireGuard carrier between tunlion devices (cli/src/wg.rs, wg_exchange.rs, wg_psk.rs, the old `wireguard` setting) and mark ADR-0001 superseded? | Yes, stage 0. It is the second transport the settled decision rules out. |
| Q2 | Userspace WireGuard only at the edge in v1 (no kernel)? | Yes (section 7). |
| Q3 | Keys: the peer makes its own when it can (paste), else tunlion makes it on the issuing device and forgets it; the gateway never holds an edge peer's key? | Yes. |
| Q4 | PSK on by default, derived on the gateway; no Rosenpass? | Yes. |
| Q5 | One gateway per peer, failover is a move, no shared gateway keys? | Yes for v1. |
| Q6 | For a phone config with `DNS =`, the gateway forwards non-mesh names to its own resolver (WireGuard peers only)? | Yes; router and NAS configs omit `DNS`. |
| Q7 | Surface: `--for wireguard`, `--expect-key` taking a WireGuard key, and the `wireguard` setting repurposed to "be a gateway" (`on`, `off`, or `host:port`)? | Yes; no new verb or flag. |
| Q8 | WireGuard peers never in `mesh`, only `connect` and `route`, groups fixed at creation (a change is a replace)? | Yes. |
| Q9 | The commercial exit (1.4) in scope, Linux gateways only, stage 5? | Yes, after site-to-site. |
| Q10 | A UDP forwarder on the hosted relay for home-only gateways? | No for v1; dovm as gateway covers the fleet. |
| Q11 | Tailscale and Headscale: a migration report only, no live interop? | Yes, last stage. |

---

## 11. Staged plan

Each stage ships on its own and has a gate. Stage 1 depends on the access
rules design's engine changes (`ThisMesh`, `reaches`, `Revoke` naming more
than grants) being merged first.

| Stage | Ships | Gate |
|---|---|---|
| 0 | Delete the tunlion-to-tunlion kernel WireGuard carrier and the old setting meaning; ADR-0001 superseded | existing L3 and mesh-matrix gates green; no `wg` process or interface created by `up` (checked in the netns rig) |
| 1 | `WgPeer`, `WgGateway`, `Grantee::Wg`, `Target::Wg`; engine helpers (3.3); `subject_of`; the fronted-destination branch; admitted flows re-decided on view change (4.3). No data plane yet | model checker with the new mutants killed; engine and gate unit tests; fuzz corpus absorbed |
| 2 | Gateway data plane on Linux (boringtun in the pump), `tunlion set wireguard`, `tunlion add --for wireguard --out file`, `remove`, PSK, route install on devices | netns G1 to G7 and G9, with wireguard-tools and wireguard-go peers |
| 3 | QR, temporary phone flow, `devices` and tray rows, doctor row, names and the DNS forwarder, the v4 responder; admin-page table written against real pages | G8; Android WireGuard app on the Pixel opens a page through dovm, and stops at `until` |
| 4 | Site-to-site (`routes`), import of a wg-quick server config | G10 with the netns site and the OpenWrt VM |
| 5 | Commercial exit (upstream peer, source NAT, no fallback) on Linux | G11 including the leak capture |
| 6 | macOS and Windows gateways | G1 to G4 with the Mac and a Windows lease as gateway |
| 7 | Tailscale and Headscale migration report | report matches a Headscale test tailnet's devices and ACL |
