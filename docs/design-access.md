# Access: identity, grants and fleets

Status: **agreed design, not yet built.** Settled with the owner on 2026-12-02,
including the review decisions that followed. It replaces the earlier
"multiple primaries" design and the mechanisms listed in section 17. The rules
are pinned in `CONTRACT.md` ("Access model (design for, not yet implemented)")
and in a Python reference model, `proofs/access_model.py`. The Rust engine
must reproduce that model's decisions (`proofs/access_vectors.json`).

## 1. Principles

1. **Two layers.**
   - **Device layer.** Whoever has access to a device may grant access to that
     device from it, shell included, with no passkey. Securing the device itself
     (login, disk encryption, screen lock) is the OS's job.
   - **Fleet layer.** Anything fleet-wide needs **owner proof**.
2. **Realistic threat model.** Someone holding an unlocked device can do
   whatever that device can do. tunlion limits and ends the damage to the rest
   of the fleet.
3. **No security theatre.** Every mechanism must stop a real threat for its
   cost.
4. **Invisible in normal use.** Every question has a safe default you can press
   Enter through.
5. **Distributed.** No central server. Nothing reports on itself: detection and
   history come from receivers.
6. **Zero setup for one-shot use.** Pairing and sending never need owner keys.
   Fleet concepts (owner keys, groups, rules) appear on first use, not before.
7. **Not anti-enterprise.** Nothing requires a central server; optional is fine.

## 2. Primitives

- **Targets:** a device, a group, a mesh, a service.
  - A **mesh** is a group whose members the owner certified. Its ID is the
    owner key's fingerprint; its name is your petname for it.
  - A **service** is a named port on a device, published deliberately.
  - Internally everything is a service (`studio/shell`, `studio/files`,
    `home-nas/jellyfin`) with one verb, "use". The UI shows devices and
    services with familiar verbs. Groups are typed (devices or services); a
    mismatched rule is refused when it is made, with a plain sentence.
- **Introductions** (who we know). An introduction grants nothing by itself.
  There are exactly two ways to make one:
  1. **A code**: a PAKE between the two devices. A short code is for live
     use (spoken or typed). For a delayed or remote guest, a device without
     owner proof makes a **long code** (the same mechanism, more words, a
     longer life and one use). It pairs the guest with that device only.
  2. **A join key** (section 9): pasted, one-use or reusable, created with
     owner proof. It **enrols** whoever presents it into the key's groups.

  Pairing a person or guest is device layer (the device signs it). Enrolling
  into the mesh needs owner proof. Adding one of your own devices
  (`tunlion add --for device`) asks for that proof once, when it joins: one
  touch signs its `Enrol`. With no owner credential at hand, the `Enrol` waits
  in the pending queue for `tunlion pending confirm`, once. Only a device
  positively recorded as joined as yours is queued, or one you confirm is
  yours at the prompt. The fleet certificate the join writes is not an
  enrolment. On the joining device, nothing takes the owner's mesh unless its
  person agrees at a prompt to join as one of that owner's devices; the
  invitation's kind (yours, a person's, a runner) is signed. Linking another mesh (verified by
  fingerprint) needs owner proof. **Vouching** is a pair with an
  `introduced_by` field: B introduces A to C, C accepts, and the result is an
  ordinary direct A-C pair that names B and survives B. It is the only chaining.
- **Grant:** **from** (device, group or mesh) **may** (send files, open folders,
  open a shell, route a prefix, connect) **on** (target) **until** (lifetime).
  A route grant carries its CIDR prefix (`192.168.1.0/24`, or `0.0.0.0/0` for
  an exit node).
- **Revoke:** names a grant by its hash; signed by the grant's signer, by the
  target device, or with owner proof.
- **Lifetimes are first-class.** Every introduction, grant, mesh, service and
  key has one: a duration, an absolute date and time (stored absolutely, shown
  in local time), or "until revoked". When something ends, what rests on it
  ends. A grant ends with the introduction or enrolment it rests on. A grant
  belongs to the introduction it was made under: a new introduction starts
  with nothing and never revives an older grant. Anything
  signed with owner proof ends with the mesh. A mesh ending does not end a
  device's own pairs and grants (device layer).

```
from  laptops        may  open a shell  on  servers   until  revoked
from  Parents (mesh) may  connect       on  jellyfin  until  31 Dec 23:59
from  phone          may  route 192.168.1.0/24  via  studio  until  revoked
```

## 3. Rules

1. One direction per grant; two-way is two grants.
2. You grant only on your own side; anything on someone else's side needs
   their consent.
3. No automatic chaining; vouching is the only path.
4. Anything outside your mesh ends by default; "Keep" is chosen at
   introduction.
5. Rules only allow. The only "no" is a device's **never** switch, and it wins
   over every rule. Owner proof may switch a remote never **on** (that only
   narrows). Only the device itself switches it off, or a passkey grants a
   temporary exception (section 10).
   - A primary device opens a shell by grant like any device, or by an
     allowance (granting one prints a one-line warning); with neither its
     refusal says it is a primary device.
   - **Yes if any rule allows it, unless that device switched it off.**
6. Outside parties reach only granted, named, published services (or granted
   verbs), see nothing else, and **route nothing**. Inside
   your mesh it works like a home LAN: anything listening on `tunlion0` is
   reachable by a device you **enrolled with owner proof**. That covers
   listeners on the device's overlay address or on all interfaces, **never
   localhost**: a service bound only to `127.0.0.1` or `::1` is reached only
   when it is explicitly shared (a published service and a grant naming it),
   and that includes a `forward` to a loopback target. A port the device
   relays from its overlay address to such a service (`tl expose`) is the same
   question: `expose <port> --peer a,b` publishes the port and grants exactly
   the devices it names (`mine` is every live member of the owner's mesh,
   owner-enrolled or key-joined, decided when a packet arrives, so a device
   that joins later reaches it; with no
   `--peer` it asks at a terminal and refuses elsewhere, and a port saved
   before that rule is `mine`), and `unexpose`
   revokes those grants. The one exception: a
   device that may open a shell there (a shell grant, or a passkey exception
   for shell, with the same end) may also connect to its localhost ports,
   since a shell already reaches every one of them; a frozen device, or one
   the never switch shuts out of shell, gets nothing. A key-joined device
   (section 9) is an explicit-only peer: it reaches only what grants name. Each
   device can switch to "only what I explicitly expose", and **primary devices
   default to it** (so even ssh to a primary device over the mesh needs
   `tl share 22`).
   - **Enforcement point: the per-peer inbound filter**, part of the access
     engine, stateful. For a packet arriving from peer P:
     - a source that is not P's overlay address (v4 or v6) passes only as the
       return of a flow we opened through P (connection tracking), or as a
       related ICMP/ICMPv6 error (fragmentation needed, packet too big,
       unreachable) whose embedded header is such a flow, so path-MTU discovery
       works through exit nodes;
     - a packet to any of our own interface addresses (enumerated live, both
       families: overlay, loopback, Docker bridges, LAN, public) is decided by
       the engine for that port;
     - a packet to another overlay address is dropped;
     - a packet to anything else passes only if P is one of our devices and
       holds a route grant on us whose prefix contains it. Nothing is ever
       routed to our own addresses, the overlay (IPv4 and IPv6), loopback,
       link-local, multicast, broadcast or a subnet broadcast, so routing
       cannot bypass port rules.

     IPv4 and IPv6 are parsed strictly (malformed packets are dropped), and
     drops are counted per peer and reason.
7. **Fail closed for outsiders, open for your own devices.** A device that
   belongs to a mesh accepts outside parties only if it has **heard from the
   mesh** within the window (default 24 hours, set per mesh).
   - "Heard from the mesh" means received, and verified against the owner key,
     an object or a gossip exchange from a current member that was **enrolled
     with owner proof**. Key-joined devices do not count.
   - Devices in no mesh and one-shot users are exempt.
   - A device with no real-time clock uses a time floor: the latest time
     signed by a live credential. No device's signed time (its own included)
     moves it.
   - The device view shows "Outsiders paused since 14:02 (not heard from your
     devices)".

## 4. Owner proof

Any one of these is enough for routine work, and the phrase for the rest:

1. **The primary-device key.** The device you run your fleet from (the Mac)
   holds a key in its secure hardware, unlocked by Touch ID or the OS
   password. It signs every routine owner action on that device: no phrase.
2. **Passkeys or security keys**, as many as you like (iPhone, iPad,
   YubiKey). Each use needs a touch (user presence); a PIN or biometric (user
   verification) is accepted but not required, because physical access to the
   key is the boundary and anything more is theatre (a self-hoster may opt in
   to requiring it). An iCloud-synced passkey counts as one key, and the UI
   says so.
3. **Primary devices**: other chosen devices may hold an owner key,
   protected by their login.
4. **Recovery phrase**, on paper, made at setup and kept forever. It is only
   for recovery, for handing the owner role to a new primary device, and for
   owner actions from a device that is not the primary. A routine phrase
   prompt is a bug. Never typed on a server such as dvps. If it is stolen, the
   clean exit is a new identity.

**Ranks.** A credential's rank is its kind's, never what an object states and
never where the key is held: the phrase is rank 3; passkeys rank 2 (the
primary-device key is a passkey like any other, so a passkey on the phone or a
second Mac ranks 2 too; "primary" names the device you work from, not a rule);
owner keys rank 1.

- **No attestation.** `owner add --passkey HEX` accepts any P-256 public key. The
  rank-2 claim assumes you register hardware keys that need your presence (a
  secure enclave behind Touch ID, a phone passkey, a security key), not a
  software key from a file.
- **Holding decides liveness.** A key held on a device (an owner key,
  or a passkey made in that device's hardware) counts for nothing while the
  device is cut, at any rank. So a rank-1 freeze of the primary (a stolen
  laptop's owner key, say) suspends the primary key; the primary key's
  rank-2 freeze of that laptop then ends the rank-1 freeze, and the primary key
  counts again.
- **Declarations decide rank and holder.** Each `Credential` add of a key is a
  declaration of its kind (so its rank) and of the device holding it. The
  live declarations decide, by tier: the phrase's, then the key's own (signed
  by that key), then any other key's. Declarations that differ within the
  deciding tier poison the key: it counts for nothing. No hash or arrival
  order decides. A key that only other keys declared counts once it declares
  itself. So an enrolment either has the new key sign its own declaration
  (`owner add` on the device that holds it) or is approved with the
  phrase (a key the phrase declares needs none); adding a key that is not on
  this device (`owner add --passkey <HEX>`, `owner add --public-key`)
  therefore asks for the phrase, and refuses any other signer. A key's own
  declaration decides only where it agrees with a live key that added it, so
  it never moves itself off the device its adder named. An owner key
  added before keys declared themselves declares itself the next time its
  device runs `tunlion up`. So a thief cannot re-declare the stolen
  Mac's key as held elsewhere to escape a freeze of the Mac, cannot
  re-declare the owner's other keys, and a cut key's declarations make no
  device a primary device.
- **Holding a key makes a primary device.** A device that a live declaration
  names as holding an owner key of any kind (an owner key, or a
  hardware passkey made on it) is a primary device: explicit-only by default,
  and a shell there rests on a grant or an allowance, as on any device.

- **Genesis.** Always the phrase. It is never removed and never added again.
- **Adding and removing.** A credential is added only by a signer of at least
  its rank, so the primary-device key (any passkey) adds passkeys and owner
  keys, and an owner key adds owner keys only. One rule decides this
  (`tunlion_access::may_add`): the engine admits declarations by it, every
  device's store takes `Credential` adds by it, and the CLI refuses a signer by
  it. A passkey a passkey added is that passkey's: a freeze or removal it
  signs holds through a passkey's freeze of its adder's device, as any two
  rank-2 keys' freezes do, until the phrase cuts the adder (section 5).
  **Only the phrase removes a rank-2 key** (a lost phone's passkey, or the
  primary key of a stolen Mac: that is recovery); rank 2 or 3 removes a rank-1
  key; a rank-1 key may add rank-1 keys but never remove one.
- **What a removal keeps.** A removal names the keys, among those the removed
  key added, that keep counting. `tunlion owner remove` lists the keys it added
  that this device knows and, at a terminal, keeps each unless you drop it;
  with `--yes`, `--json` or no terminal it keeps none. It shows what lifts
  with the keys it does not keep, before you sign. Nothing else the removed key declared
  counts, whenever it was signed: a key it adds later never counts. When a key
  is removed more than once, a key counts only if every removal keeps it. A
  passkey's removal of an owner key stands until the phrase removes
  that passkey.
- **Evaluation.** Ranks are evaluated one at a time (rank 3, then 2, then 1),
  so nothing is circular.
- **Liveness follows cuts.** A key is cut when its device is cut, or when every
  key that added it is cut, all the way back to the genesis. A cut key's
  signatures count for nothing, including its freezes and removals; see
  section 5 for the exception between keys of the same rank. A key stays live
  while any chain of the keys that added it survives; the owner re-signs what
  it keeps.
- **Freezes and removals signed with the phrase never lapse.** A rank-2 key's
  lapse when a rank-3 cut removes the key (its removal, or a freeze or removal
  of the device holding it). A rank-1 key's lapse when the key is cut or
  removed. The removal screen lists them, pre-ticked, and re-signs the ones
  you keep at a higher rank.
- **Never batched.** Credential additions and removals are each confirmed on
  their own.

Why the phrase is above the primary key: the primary key also opens with the
OS password, so a thief with the Mac and its password could otherwise add a
key of their own and remove the phrase, and so take the fleet. With the phrase
at rank 3, all such a thief signs lapses when the owner freezes the Mac with
the phrase, and the phrase and the other passkeys cannot be touched.

**The primary-device key on macOS.** The Mac's key is a P-256 key in the
Secure Enclave, created and used by a small helper installed beside the CLI. It
is a passkey like any other: rank 2, held on that Mac, no protocol change.
`tunlion owner add --passkey` with no key on macOS creates it (approved by a
passkey you hold, or the phrase when you hold none, because adding a
credential is a credential add; never by the owner key in a file) and records
the key's own declaration with one touch. After that, every routine owner action on that Mac
asks "Confirm with Touch ID? [Y/n]" before the owner key and the phrase.

`tunlion setup` at a terminal on such a Mac makes it in the same ceremony,
while the new phrase is in hand: the phrase declares it (rank 2, held on the
Mac) and the key declares itself with the one touch, so no phrase is typed
again. Setup makes no owner key file beside it, with or without
`--primary-device`: a file is what malware or a backup copies. Where no
Touch ID key can be made (not a Mac; a build without a pinned helper; the
helper missing beside tunlion or not the one the build pins, each said as
that cause by `touchid::readiness`, never as a missing chip) or nobody is at
the terminal to touch it, setup says that no Touch ID key was made and why, and
`--primary-device` there adds a rank-1 owner key in a file. A cancelled touch
finishes setup without the key, never with a weaker one instead
(`owner add --passkey` adds it later).

`pending confirm` with `--json` and no `--yes` (the desktop window) takes the
same owner unlock as `freeze` and `remove`: the phone, then the Touch ID key.
It signs only with a rank-2 key; an owner key in a file never confirms there.

The assertion is WebAuthn-shaped, so every device verifies it with the same
verifier as a real passkey. Three honest notes:

- `clientDataJSON` names `https://tunlion.autumated.com` although no browser
  ran. The origin check stops phishing of browser credentials; this key is
  usable only by code on this Mac holding the sealed file, so the bytes are a
  convention, not an attestation.
- The user-presence and user-verification flags in `authenticatorData` are set
  by our code, not by an authenticator. The guarantee is the Secure Enclave
  access policy fixed at creation: Touch ID, with the login password as the
  system's fallback.
- The key is device-bound and never synced, so it is not a recovery method:
  losing the Mac loses it. The phrase stays. A key whose credential is not
  live, a missing helper, a refused prompt or a signature that does not verify
  all fall through to the existing prompts; nothing weaker is accepted.
- The CLI pins the helper's digest when it is built: it runs only the helper
  its own release shipped, and a helper that changed or is not the pinned
  shape is refused, falling through like a missing one.

**The phrase is the ultimate authority; the primary-device key and passkeys
do the routine work.** They can make any routine decision on behalf of any of
your devices. Changes collect in a **pending queue** that one confirmation
signs as a batch:

- The confirming screen is the phone by default (a separate screen; QR to hand
  over).
- It renders the batch from the exact bytes it will sign and computes the
  challenge itself.
- Each item shows the device that queued it. When any item came from another
  device, the default button is Review.
- A security key signs directly over CTAP (libfido2). If the native app is
  installed, it performs the passkey ceremony itself through platform APIs.
- The browser path depends on the `tunlion.autumated.com` origin page (or a
  self-hoster's domain); native apps and security keys do not. Open for the
  owner: whether that origin moves to tunlion.com, the site (section 20). That
  page is not built yet; when it is, it asks with `userVerification:
  "required"`, because every device refuses a passkey signature that carries
  a touch without user verification (a PIN, fingerprint or face).
- A security key or a phone is a roaming key: a passkey held on no device,
  added once with the phrase and usable from any device. A security key is
  created with credProtect level 3 and its PIN; one that reports neither is
  refused when it is added.
- A stored, integrity-valid restriction always stands. Objects a device
  already holds that a newer rule refuses (a passkey signature with a touch
  but no user verification, from before that was required) do not stop its
  store from opening: those that only take authority away (revocations,
  removals, freezes, nevers, key revocations, departures) still count on
  their signature, together with the key declarations their signer rests on;
  those that grant are ignored. A credential removal that keeps keys counts
  as a grant here. New ones arriving by gossip
  are refused, whatever they do.
- A device marked "only accept decisions made on this device" (opt-in, for
  shared or family machines) refuses remote grants, exceptions and remote
  nevers, but still honours freeze and removal.

```
How do you want to prove you're the owner?
 ● Use my phone as a passkey (recommended)
 ○ Use this device (needs your recovery phrase on paper)
 ○ Security key (YubiKey)
```
```
Owner keys
  Mac (Touch ID)  added 2 Dec · used today
  iPhone          added 2 Dec · used 3 days ago
  YubiKey         added 2 Dec · used last month
  [ Add an owner key ]   (removing one needs another owner key)
```
```
Pending changes (3)
  • Freeze old-laptop                          from mac
  • studio: allow shell from laptops           from studio
  • Share jellyfin with Parents until 31 Dec   from mac
        [ Review ]  [ Confirm on phone ]
```

| Action | Layer | Needs |
|---|---|---|
| Let someone shell into or use *this* device; pair a guest with it | Device | access to it |
| Answer a request for *this* device | Device | access to it (or passkey) |
| Add or remove devices, join keys, fleet-wide rules, link meshes | Fleet | owner proof |
| Freeze a lost device | Fleet | owner proof (Face ID on your phone) |
| Add an owner key | Fleet | owner proof of at least its rank (never batched) |
| Remove a passkey or the primary key; hand the owner role to a new primary | Fleet | the recovery phrase |

Any device without owner proof can **report a device lost**. That only prompts
where owner proof is available, is rate-limited, and changes nothing by itself.

## 5. Freeze and removal

- **Freeze is instant and monotone.** No timestamp decides it.
  - A freeze signed by a live credential freezes its target. The frozen
    device's sessions close everywhere, and nothing its keys sign counts,
    including owner keys held on it and keys they added.
  - The phrase's freezes apply first, then rank 2's, then rank 1's. A rank-2
    key's freezes and removals count unless a rank-3 cut removed the key; a
    rank-1 key's count unless the key was cut at rank 2 or 3. Two keys of the
    same rank freezing each other's devices both hold until a higher rank
    settles it (the phrase, for two rank-2 keys).
  - **An unfreeze names the freeze object's hash** and exists only to undo a
    thief's spite freeze. A rank-1 freeze is lifted by owner proof of rank 1
    or more not held on the frozen device; a rank-2 freeze only by the phrase.
    A freeze signed with the phrase is final, even for the phrase: a mistake
    there is undone only by adding the device back as a new key.
- **The freeze screen says so:**

```
Freeze work-macbook-pro?
  Its sessions close everywhere now, and everything it added stops counting
  until you decide (keep or remove each one when you remove it).
  Only your recovery phrase can lift this; to use this Mac again otherwise,
  you add it back as a new device.
  It created 1 join key (ci, reusable). ☑ Revoke it too
                                     [ Cancel ]  [ Freeze with Face ID ]
```

- **Freeze cuts provisionally.** What the frozen device added or granted stops
  counting at once. **Removal** then offers, for each item it added, **keep**
  (re-signed with one confirmation) or **remove**:

```
Remove work-macbook-pro
  It added:  x1 (2 Dec 10:06)        ○ keep  ● remove
             ci-runner-3 (1 Dec)     ● keep  ○ remove
             rule: laptops → shell   ● keep  ○ remove
                                  [ Confirm with passkey ]
```

- **What is pre-ticked.** The enrolment and the name the removed device's
  owner key signed for each other device, and its freezes and removals of
  devices that hold no live owner credential. So removing the device the
  mesh was set up on, once another device holds an owner key, leaves every
  device it added in the mesh; after a theft, the person unticks what the
  thief added. Everything else is offered unticked
  (`owner_plan::default_keep`, the one rule every client renders). A
  removal with no person at the prompt (`--yes`, no terminal) takes the
  same defaults, plus what `--keep` names; a device kept by default that
  should go is removed with its own `remove`.
- Removal is permanent, by key, never forgotten. A recovered stolen device
  comes back only through "this is still work-macbook-pro, replace it" (a new
  key); unfreeze is not the way back.
- **Device-view toggles.**
  - ⏻ on a verb or service line, on that device, switches its never on or off
    for that service.
  - ⏻ on a line for one grantee signs a Revoke of those grants.
  - `tl block studio shell` on studio sets its own never; anywhere else it
    queues a remote never (owner proof).
  - `tl unblock studio shell` works only on studio, or with owner proof for a
    remote never.
  - `tl revoke <grant>` signs a Revoke.

## 6. History and gossip

- **History** is recorded on the target device: metadata only, never contents.
  Gossiped among devices enrolled with owner proof (never to key-joined
  devices, never across bridges); each side keeps its own records; 90 days by
  default, with a size cap.
- **Tamper evidence.** Each device's history is a hash chain; its head (length
  and hash) is gossiped with every exchange. A peer whose stored head is no
  longer a prefix of the device's chain has caught a rewrite or truncation.
  Only the contiguous prefix is judged: a restart re-gossips a history, and a
  newer entry can arrive before its predecessor, so a gap above the held head
  is an incomplete view, not a rewrite. A gap at or below the held head, a
  fork (two entries at one sequence number) or a hash mismatch at the held head
  is still caught. A gossiped head is a snapshot from when its message was
  built, and the entries appended since can arrive first through a third
  device, so a reported head shorter than the held one is a lagging view, not
  a truncation; only a reported hash that differs from the one held here at
  that length is evidence (`reported_head_contradicts`). A chain truly cut
  back shows when the device appends again (the new entry forks the held one),
  and the cut entries stay on every peer that held them. Every device that can confirm owner actions then shows
  "studio's history was changed after 14:02", and the device view flags it.
  Alerts are evidence and display-only: nothing is frozen automatically, and
  an alert is withdrawn when the alerted sequence later verifies contiguously
  under a held head. Two limits are accepted: a gap that never fills stays
  silent (the held head never advances, so withheld entries are never
  credited), and a rewrite that is reverted before the next exchange, or a
  fork branch deleted after the fact, cannot be told apart from a transient
  gap and leaves no alert. The owner decides.
- **Durability.** A served command never waits on the disk for its own
  history entry. The entry is appended to the object log at once and made
  durable by a batch writer at most 250 ms later (`HISTORY_SYNC_BATCH`), one
  fsync for the batch, without the store's lock; the command's reply waits
  for neither. An entry, and the chain head that counts it, leaves the device
  only once it is durable: a device flushes any batched entry before it sends
  objects or its own head. The accepted window: if the box
  loses power (or the kernel dies) within 250 ms of a command, that command's
  entry can be lost, and the chain resumes from the last durable entry (a
  shorter chain, never a fork, so no peer raises a rewrite alert). A crash of
  the daemon alone loses nothing: the kernel holds the write. Every object
  that can change a decision (grants, revokes, freezes, enrolments) is still
  durable before it is accepted. This follows the realism rule: an attacker
  who can cut the power of the device being audited has it in hand already.
- **Gossip.** Each device keeps a fingerprint of what it holds and compares it
  with one or two neighbours in rotation, exchanging only the differences:
  O(n) per round. Every device passes on every object it accepts (enrolments,
  join keys, redemptions, grants, revokes, freezes), so an object shown to one
  device reaches all, and detection never depends on the sender.

## 7. Posture, groups and the device view

Shell is off by default and fully allowed when chosen. Onboarding asks, the same
in the CLI and the app:

```
What should your devices be able to do with each other?
 ● Send files (recommended)
 ○ Files and shared folders
 ○ Everything, including shell (homelabs)
```

**Groups** ("groups" in the UI, `tag` in the CLI) are created on demand, never
built in, suggested once when useful (at the 4th device: [Make a group] [Not
now]; "Not now" is final). A device can be in several groups. "Everyone"
(the `all` grantee on rules) means every live member of the mesh: devices
enrolled with owner proof and devices joined with a join key. Key-joined
devices belong only to the key's groups and stay explicit-only for network
reach (section 9).

```
Who can do what
  Everyone       may send files
  laptops        may open a shell on  servers
  Parents (mesh) may connect to       jellyfin   until revoked
  [ Add a rule ]
```
```
tl tag studio servers
tl allow laptops shell servers
tl block studio shell      ·   tl unblock studio shell
```

Device view, app:

```
┌────────────────────────────────────────────────────────┐
│ studio                                   ● online   ⋯  │
│ Linux · groups: servers, home                          │
├────────────────────────────────────────────────────────┤
│ ON THIS DEVICE, OTHERS CAN                              │
│ Send files      everyone                               │
│ Open folders    work-macbook-pro                [ ⏻ ]  │
│ Open a shell    laptops                         [ ⏻ ]  │
│ jellyfin        Parents (mesh) · until revoked  [ ⏻ ]  │
├────────────────────────────────────────────────────────┤
│ RECENT                                                 │
│ 03:12  work-macbook-pro opened a shell                 │
│ 02:58  dvps sent report.pdf               See all  →   │
└────────────────────────────────────────────────────────┘
```

A switched-off line reads "Open a shell: off on this device". The `⋯` menu holds
Freeze, Rename, Change groups and Remove, destructive actions last.

Device view, CLI:

```
$ tl devices studio
studio  ● online  · groups: servers, home
On this device, others can
  Send files     everyone
  Open folders   work-macbook-pro
  Open a shell   laptops
Recent
  03:12  work-macbook-pro opened a shell
Change: tl block studio shell · tl unblock studio shell · tl freeze studio
```

A primary device's lines:

```
Open a shell   nobody · a primary device opens a shell only by grant
Ports          only what you share (primary devices default to explicit)
```

People (paired persons, guests, linked meshes) are shown apart from your
devices.

## 8. Introductions, guests, services, names

The scope is chosen at introduction, in one step:

```
Connect with Ana's laptop
  What can Ana do?          ☑ Send files  ☐ Folders  ☐ Shell  ☐ Use a service…
  On which of your devices? ● This one  ○ A group  ○ All
  Until                     [ Today ▾ ]  (or a date and time)
  ☐ Also let me reach Ana's laptop
                          [ Show code ]  [ Long code to send later ]
```

- **Temporary meshes** (a LAN party): the owner key has an end date, every
  enrolled device expires with it, and the key is discarded afterwards.
- **Services.** `tl share 8096` suggests a name (process, well-known port, page
  title, Docker name); Enter accepts. Discovery lists "found 3 things you could
  share" but never shares on its own. Clashes become `jellyfin.home-nas`;
  grants follow renames.
  - **Built (0.9.10+).** The share is a `Publish` signed by the device; a
    rename or a stop is a `Revoke` of that publish by the same device (or
    owner proof), so what a device serves is its live publishes
    (`Engine::services`): the newest on a port or of a name holds. A rename
    re-signs each grant on the new name. Share and rename are `tunlion
    expose <port> [<name>]`; stop is `--off`.
  - **Port implied: the front door.** A service name resolves to its
    device's overlay address. That device serves overlay ports 80 and 443
    itself, through the overlay capture in front of anything the host has on
    them; the door reads the HTTP `Host` or the TLS server name, and forwards
    to the service's local target when the peer may use its shared port (the
    same question a connection to that port is asked: its grant, or a
    shell). Otherwise it answers one sentence (HTTP) or closes (TLS); it
    never holds a connection open without an answer, and a revoke, stop or
    lockdown ends a live one. Non-HTTP services keep their port
    (`postgres.home-nas:5432`). On the sharing device itself a name resolves
    but the port is not implied: the door holds no socket on the host's own
    addresses, so a web server of the host's can always bind 80/443. The
    browser app does not reach services.
  - **Names by trust.** A bare service name is served only for the owner's
    own devices' services. Any other device's service answers only under
    this device's own name for that device (`jellyfin.alice`), and a
    service never makes a device name ambiguous. A device that is not the
    owner's gets one neutral answer from the door for anything it may not
    use. A connection ends when the grant it rests on ends.
- **Names.** `http://jellyfin` resolves through a local resolver and forwarder,
  port implied. Outsiders see their own petname for you: `jellyfin.alice`.
  - **Device names.** A device answers to its bare name (`ssh dvps`) and to
    the local name `<device>.<mesh label>` (`ssh dvps.aerukz4jvp`). The mesh
    label is the first 50 bits of the mesh root (the genesis credential's
    fingerprint) in base32, derived as section 20 derives its label. It is
    for local resolution only: it is not the public tunlion.net name, which
    is only what the publish service confirms (longer on a collision).
    Every member's store is built on that root, so every device of the mesh
    computes the same label with nothing to set up, and it changes only with
    a new genesis. Before `tunlion setup` (or a join) there is no root, no
    label and no OS registration on any system: bare names then work only in
    tunlion's own commands, and `status` and `doctor` say that device names
    start after `tunlion setup`. The owner may add a local mesh name (`tunlion
    set mesh-name lion`, an owner-signed `MeshName`, section 14, gossiped in
    the mesh and never published): `dvps.lion` then resolves alongside
    `dvps.aerukz4jvp`, never instead of it. It is not the public friendly
    alias of section 20, which is a separate claim at the service. The
    daemon answers these names from a DNS stub. The OS sends it only the
    label and local-name domains (split DNS, routing only) and searches
    `b.<mesh label>`: a bare `printer` reaches the stub as
    `printer.b.<mesh label>`. No device may be named `b`.
    Nothing is written to `/etc/hosts` or `resolv.conf`, on any system.
    - **Linux** registers through systemd-resolved, per link, and only from
      a daemon running as root: resolved takes link DNS settings from root
      alone. A non-root daemon registers nothing; its names work through
      tunlion's own commands, and `tunlion status` says so in its names line.
    - **Linux without systemd-resolved** registers nothing. Names work through
      tunlion's own commands (the proxy, `tunlion shell`), and `tunlion doctor`
      says why and how to get them system-wide.
    - **macOS** uses one volatile dynamic-store key, through the network
      helper when not root. The helper takes at most two domains (the label
      and the local mesh name), each checked as the helper checks any domain.
    - **Windows** adds one NRPT rule per domain (the label and the local mesh name, to the stub) and sets
      `b.<mesh label>` as the adapter's connection-specific suffix. This needs
      administrator rights (the service). Stop and `tunlion uninstall` remove
      the rule, and a start removes one a crashed run left.
    - **Android** gives the VPN builder the stub as its DNS server and
      `b.<mesh label>` as a search domain. Android has no split DNS for a VPN,
      so there the stub forwards names outside the mesh to the underlying
      network's resolvers, over a socket the VPN does not capture.
  - **Choosing a local mesh name online.** A local mesh name is refused when the upstream
    DNS says it exists. Some home routers drop queries for unknown top-level
    domains while answering real ones. When the host's resolver gives no
    answer for the candidate but does answer a control query, the public
    resolvers 1.1.1.1 and 9.9.9.9 are asked instead. Both must say NXDOMAIN;
    any positive answer refuses. When neither answers, the name is refused,
    and `--unchecked` accepts it. A name a resolver says exists is never
    accepted.
  - **Where names come from:** proofs, the owner's petnames, or the device's
    key (an unproved member is named by 20 hex characters of its key). Never a
    name a peer chose for itself.
  - **Device names never win by order.** A device name two devices share
    resolves to nothing. This is the device rule; services clash differently
    (above: `jellyfin.home-nas`).
  - **The mesh name** is one DNS label that is neither a public top-level
    domain (`com`, `dev`, ...) nor a special-use name (`local`, `localhost`,
    `arpa`, `onion`, `test`, `invalid`, `example`, `home`, `alt`,
    `internal`), nor a domain this host already resolves (a search or
    routing domain of its own, or the last label of one, such as a LAN's
    `lan`). It is refused when set otherwise, and every device skips a
    stored name that breaks these rules or is dated more than ten minutes
    ahead.
  - **Shadowing.** `<device>.<mesh name>` is ours to answer and is always
    served (unless two devices share the name). A **bare** device name
    (asked bare, or as `<name>.b.<mesh name>`) is served only while it
    resolves nowhere else on the host: not `localhost` or another loopback
    name, not in the hosts file, and no answer from the host's own resolver
    for the name or for the name under one of the host's own search domains.
    Then only the host's answer is positive, so the host's name wins without
    depending on the order the OS asks its resolvers in (systemd-resolved
    does not order them). The last settled answer is kept across restarts
    and reused while offline; a bare name never yet checked is not served
    until it can be, and its full form still resolves.
  - **Offline.** A device keeps resolving with no server. Every verified
    link's device and name are remembered on disk, and a remembered device is
    served while the local store lists it as a member and no live link holds
    its address. A live link always wins. A removed or cut device is never
    served from memory. Model: `proofs/names_model.py`. A name that resolved
    elsewhere is checked again within a minute. These checks send device
    names to the host's DNS servers. Not checked: a single-label name a LAN
    host answers only over LLMNR or mDNS; there, both may answer.
- **Clock-bound expiry everywhere** ("until 21 Dec 08:27").

## 9. Join keys

A join key is an introduction with a lifetime, created once with owner proof.
A device presenting it is **enrolled** into the groups the key names, within
its use count and expiry. It is a first-class way to join, alongside the code.
It is for any device, your own laptop as much as a server or a CI runner: it
lets a device join with no one at it. Whether that device becomes one of
yours or a temporary one is a choice made when it joins, not a property of
the key: "One of my devices" or "Temporary" (below), and one of your
devices only once you approve it.

- **Options:** `--uses N` or `--reusable`; `--expires <duration|date>`;
  `--ephemeral`; `--group <g>...`.
  - **Ephemeral** means the enrolment ends when the device leaves: on
    `tunlion down`, or after 30 minutes unheard. An owner-enrolled member
    that has watched for 30 minutes, awake and online (the watch starts
    again on waking, on signaling coming back and on regaining links),
    without hearing the device signs a departure (`Left`). Contact on a
    link where the device proved its key counts as hearing it, even when the
    link is then refused, fails or backs off, and the stamp outlives the
    link. A claim (a key a peer only names, a presence name) is not contact,
    and an attempt refused before any key was proved names no device: that
    coverage gap is accepted. Stamps and judgements use one clock, the
    device's effective one. A member records a departure again only once its
    earlier record no longer stands (it has heard the device since). The record is advisory, a member's claim
    about another device: it changes only how a device that holds it treats
    the lease, and only when that device has not heard the lease since the
    record's time and has itself gone 30 minutes without hearing it (by its
    own evidence). It never ends the lease in the lease's own view: there
    the membership ends only by its own `tunlion down`, its key's expiry or
    revocation, or an owner removal or freeze (of it or of its recorder). A
    record dated ahead of the receiver's clock is refused. Cross-member
    liveness (signed "heard" attestations) is not gossiped yet.
- **Scope.** Key-joined devices belong only to the key's groups and not to
  the owner-enrolled mesh group: they never count as "heard from the mesh",
  and get no history gossip. They are explicit-only peers for network reach
  (rule 6), while the owner's default files grant (`all`) covers them like
  owner-enrolled devices. A key never carries owner powers. CI runners are
  just key-joined devices.
- **The token** is about 35 characters: `tlk_` plus, in base58, an 8-byte key
  ID and a 16-byte secret. The full signed `AuthKey` record lives in the mesh
  and is gossiped like any object; no server holds it. It carries the groups,
  expiry, use count, the public key derived from the secret, and the owner
  proof. A redemption reaches a mesh member anyway (to count uses), so the
  token need not be self-contained.
- **Finding members.** A joiner meets members on a channel derived from the
  key ID and the key's public key, so only a token holder finds them. Members
  meet each other on a channel derived from the mesh's genesis; a device that
  once held the mesh's objects (a removed device, or a key-joined device whose
  membership ended) can still compute it.
- **Redemption.**
  - The joining device signs ("redeem", key ID, its own device key, the
    admitting member's nonce, time) with the key derived from the secret.
  - The admitting member records it. Every receiver re-verifies the signature
    against the record's public key.
  - Only a device enrolled with owner proof, and not cut, may record a
    redemption. Its membership is checked, not assumed. Records from a recorder
    that is later cut stop counting.
  - So freezing or removing a device that recorded redemptions cuts every
    device whose redemption it recorded, for example the device that records
    the CI leases' redemptions. Recovery is enrolling those devices again with
    a fresh key; ephemeral leases simply redeem again.
  - The model stands in a string for the signature; PR 3's tests use real
    signatures and real verification for every redemption case.
- **Use counts** are settled first by when the judging device first held
  each redemption, then by recorder time, never by an order an attacker can
  grind: a device is admitted when fewer than the key's count of devices came
  before it (equal times are both admitted). A redemption a device holds later
  never displaces one it already admitted (FIRST-SIGHT). A redemption whose
  sight was never written is stamped when the store opens, after every kept
  sight, and a missing sight otherwise reads as latest: it displaces nobody.
  - **Residual, stated:** a stolen owner-enrolled recorder plus a leaked
    one-use token can game recorder time (backdate its own record) until that
    recorder is cut. Freezing it ends this.
  - **Surplus.** During a partition two members may each admit the last use.
    When their records meet, each device keeps the admission it saw first;
    a device that sees both at once settles by recorder time, and there the
    later one's enrolment lapses: it is told "this key was used up" and its
    sessions end.
  - The residual is bounded by the number of owner-enrolled recorders and is
    accepted. Expiry is exact (each recorder's clock).
- **One of my devices.** At a key join the person chooses "one of my devices"
  or temporary (Enter, a pipe and `--json` are temporary). "One of my
  devices" joins as a temporary member, then asks the owner: the device signs
  one ask carrying exactly its own `Enrol`, which only owner-enrolled devices
  see. The owner approves it on one of their devices (`tunlion requests`, or
  the phone's card) by entering the number the device shows, then the usual
  owner proof, which signs that `Enrol`. A decline sticks to the device until
  it joins again; an hour of silence leaves it temporary. A
  leaked key alone never yields an own device. An ephemeral key never asks.
- **Lifecycle.** The key is shown once. `tl join-keys` lists keys, their uses, and
  the devices they enrolled. Revoking a key stops new joins; removing the
  devices already joined is a separate choice. Freezing a device offers to
  revoke the keys created on it.
- **Agent flow:**

```
tl join-key create --group ci --reusable --ephemeral --expires 30d   # one passkey confirmation
tunlion up --join-key "$TLK"                                    # no prompts
```

## 10. Requests

A request is a **proposed grant** (from, verb, target, until, optional note).
Answering it creates the grant.

- **Who can ask:** only introduced parties, and not for what is already
  allowed. Outsiders may ask for more time, for a target they can see, or for
  "access to…" with a note (you pick the target).
- **Who answers:** the target device's person, or its owner's person from
  anywhere. The asker, the asker's own device and any other person count for
  nothing, and a decline closes that request.
- **Routing picks the shortest path to yes;** tunlion chooses, never the asker:
  (a) if the asker can authorize right there (the target owner's primary key on
  that primary, or a passkey at hand on any device), the card appears at once
  and one touch signs it, and the action continues, with no "do it yourself?"
  question; (b) otherwise the target device's person gets the card (window,
  tray, notification, `tunlion requests`); (c) a headless target (no
  registered acceptance UI; unknown liveness counts as headless) sends the
  card to its owner's primary, and an owner with no primary leaves it with the
  target's person.
- **The one touch is the card.** The signed answer is what the card shows: who,
  what (shell, files, folders), which device, and until. The card offers 1
  hour, today, 7 days and 30 days; a plain length the ask named is offered
  first when it is at most a year, and today ends at the next local midnight.
  One click grants the asked length when it is at most 30 days, and 1 hour when
  the ask named none or no end; otherwise the owner picks. No end is never
  offered. The signed object equals the card, and a test holds the two together.
- **Waiting and withdrawing.** The asker sees one waiting line naming who has
  the request ("Waiting for <device> to accept. Esc to withdraw."). Esc closes
  it, and nothing accepts it later. The client sends Esc as a withdraw: an
  asker's own decline is not an answer (only the target or its owner declines),
  and the action resumes automatically on accept.
- **Owner override.** The owner approves from anywhere for the owner's own
  devices, overriding the local person; other people's devices decide for
  themselves.
- **Lockdown** is the target's own state and is checked before any route. A
  request sees the request verbs: shell and folders get no card, files are
  allowed, and an answer made meanwhile is recorded and usable when lockdown
  ends. No incoming answer and no remote approval switches it off. In the
  engine (LOCKDOWN), lockdown is the device's own setting (`tunlion set
  lockdown on`, local only, written by no object): it refuses every inbound
  ask but files (shell and exec, folders and every sync, every connect, every
  route through it, temporary access), ends every served session before `tunlion
  set lockdown on` returns, and leaves files, relay transit and the device's own outbound asks
  alone. Turning it off takes the owner's approval from a person at the device
  (a passkey or the recovery phrase over a fresh daemon challenge; never the
  owner key held in a file): `tunlion set lockdown off`.
- **Expiry and re-asking.** A request lives 24 h, 1 h for a shell ask, counted
  from when that request was made; a re-ask supersedes the old one and restarts
  the clock; an answer after its TTL counts for nothing.
- **The temporary guest's card** shows the end its temporary access allows; its
  request ends with that access and its grant never outlives it.

```
┌────────────────────────────────────────┐
│ Ana asks to connect to jellyfin        │
│ until Friday · "for movie night"       │
│ [ Until Friday ▾ ]  [ Decline ] [ Allow ]│
└────────────────────────────────────────┘
```

- **Allow** grants exactly what the answer shows. You may narrow it (time, verb,
  targets); you may widen it only by choosing the wider scope on screen, so the
  answer shows and signs it. **Decline** gives no reason; `⋯` offers Mute
  (1 day) and Block. **Batch:** tick several and confirm once.
- **The asker** is offered it at the point of refusal, and Enter is safe:

```
$ tl shell studio
studio doesn't allow you a shell.
Ask Alice for 1 hour? [Y/n]
```

- **Same-mesh override, an allowance:** a device's own never (or an owner
  device's shell closure) yields to an allowance, made with owner proof of
  rank 2 or more (Touch ID on the primary). It names one device, one subject
  and one verb; the subject must be a device of the same mesh enrolled with
  owner proof (never a key-joined device or an outsider). Its end is optional:
  timed, or standing until revoked. It ends when it is revoked (by the device
  it opens or any owner proof), when its subject is frozen, or when a rank-3
  cut ends the key that made it. It is recorded in that device's history, and
  the switch itself is unchanged.

```
$ tl shell studio
studio has shell switched off for itself.
Allow it anyway for 1 hour with Touch ID? [Y/n]
✓ Shell open · studio allows this for 1 hour (made with your Mac's key)
```

- **Shell into a primary device** is off by default and stays discouraged, not
  impossible: an ordinary shell grant from the primary device (or an allowance)
  lets a named device in, with a single plain warning, and the primary device
  shows that it is open (`status` and the window) until it is revoked or ends:

```
Let dvps open a shell on this Mac?
  dvps could then act as you here, including approving devices.
  Until: [ revoked ▾ ]                    [ Cancel ]  [ Allow with Touch ID ]
```

- A request grants nothing until answered; the signed answer is re-checked
  against the current request. Unanswered requests expire 24 h after they were
  made (1 h for a shell ask). One open request per thing: a re-ask replaces it.
  Rate limit 5 an hour per asker (configurable). Notes are one short line,
  shown quoted as the asker's words.

## 11. First run and agents

**README to working in under a minute.** Install, then `tl send` or `tl share`
works with no setup; every question has a safe Enter default.

(a) One-shot user:

```
$ curl -fsSL https://tunlion.autumated.com/install.sh | sh
$ tl send report.pdf
Code: 7-tiger-lamp   (on the other device: tl receive 7-tiger-lamp)
Waiting…  ✓ sent report.pdf (2.1 MB) to ana-laptop
```

(b) Setting up your own two devices:

```
$ tl add
This is your first device. Make it the start of your own fleet? [Y/n]
How do you want to prove you're the owner?
 ● Use my phone as a passkey (recommended)
Scan the code with your phone…  ✓ passkey "iPhone" added
What should your devices be able to do with each other?
 ● Send files (recommended)
On the other device run:  tl join 4-river-coat
Confirm on your phone…  ✓ studio joined (send files)
```

**Every interactive flow has a non-interactive one-liner** with the same
meaning; flags mirror the prompts:

```
tl join 4-river-coat
tunlion up --join-key "$TLK"
tl pair --long-code --for 1d               # a code to send a guest later
tl allow laptops shell servers --until "2026-12-21 08:27"
tl ask jellyfin.alice --for 2h --note "movie night"
tl requests approve <id> --for 1h
tl freeze x1 --yes
tl share 8096 --name jellyfin --to Parents --until revoked
```

Every command supports `--json` with stable output and documented exit codes.
No prompt ever blocks a non-TTY: it fails fast and names the flag to pass
(`refused: needs --yes (or run in a terminal)`).

**Self-teaching to agents.**

- `tl help` and `tl <cmd> --help` show examples first.
- `tl schema` (also `tl help --json`) lists every command, flag, verb, target
  type and JSON output shape.
- `tl skill install` writes an agent skill generated from the same source, so
  it never drifts.
- Every error names the next command to run.
- Owner actions: an agent queues them (any owner command run with `--json`,
  `--yes` or no terminal queues instead of signing, and exits 17), and the
  human confirms with one passkey tap (`tl pending confirm`). Agents never
  hold owner proof.

## 12. Hubs, local data, browser, self-hosting

- **Hubs:** devices with a public IP may opt in to help introductions and
  relaying; own mesh only by default (friends separately); bandwidth and
  per-device limits; easy to turn off; found through gossip, with the project
  server as fallback.
- **Local data:** keys in the OS key store where free (Keychain, DPAPI, Secret
  Service), otherwise owner-only files. The phrase is never stored. History is
  metadata only. No telemetry. Disk encryption is the OS's job.
- **Browser:** a device with a key (a non-extractable WebCrypto key, proven on
  every link; CONTRACT.md "Browser device keys"). Non-extractable means the key
  cannot be copied out, not that it cannot be used: any script running on the
  app's origin can sign with it while a tab is open, so that origin serves no
  user content and no third-party scripts. It pairs, sends and receives
  files, opens a shell into devices that allow it, approves requests, performs owner actions with a passkey, and opens
  a shared web service from a link with no install (over WebRTC). It cannot
  serve, route or hold long-lived membership.
- **Self-hosting:** passkeys on the self-hoster's own domain.
- The window's "Exposure" page becomes "what's open to outsiders".

## 13. Stolen-laptop walkthrough

The setup after migration: the Mac is the primary device and holds the
primary-device key (Touch ID or the login password); the iPhone holds a
passkey; the phrase is on paper; studio and dvps are servers; laptops may
shell into servers.

```
10:00  Mac stolen, unlocked.
10:02  Thief: `tl shell studio` → works (device layer: laptops may shell servers).
       studio records it in its hash-chained history and gossips the head.
10:04  `tl shell iphone` / `ssh` to the iPhone over the mesh → refused (an owner
       device: no grant opens a shell there, and it is explicit-only, so nothing
       unshared is reachable).
10:05  The thief copies a join key saved in the Mac's shell history or a CI
       config, and starts a runner with it → it joins only the key's group (ci),
       which reaches only what ci is granted.
10:06  Thief tries to enrol "x1" or make a new key (owner actions) → the primary
       key needs YOUR Touch ID or the Mac's login password → blocked, unless
       the thief also knows the password. Then it can enrol devices, add a key
       of its own and freeze your other devices (the honest risk of the
       password fallback), but it can never remove the phrase or your iPhone's
       passkey.
10:20  Your phone: Face ID → Freeze work-macbook-pro, with "revoke the join keys
       created on it" ticked → its sessions close everywhere; anything it added,
       and any key the thief added through its key, stops counting for routine
       work. A spite freeze the thief signed with the Mac's key, or with a
       passkey it added through that key, still holds, because two rank-2 keys
       freezing each other both hold.
10:25  The phrase settles it: Freeze work-macbook-pro with the phrase → every
       freeze, removal and key the thief signed with the Mac's key lapses, for
       good.
Later  Remove permanently, choosing keep or remove for each thing it added;
       revoke the copied join key if it was made elsewhere, and remove the runner
       it joined. Hand the owner role to the new Mac with the phrase. studio's
       history shows 10:02-10:25, so you check studio for anything planted
       inside the shell (tunlion can't undo what happens inside a shell). If the
       thief edited studio's history, the chain check says so.
```

## 14. Objects

All verified locally against the owner key's fingerprint the device holds;
nothing received changes a device's local switches. One append-only store, one
verify path.

| Object | Signed by | Fields |
|---|---|---|
| `Mesh` | owner key | owner fingerprint, until, fail-closed window |
| `Credential` add / remove | add: a signer of at least its rank (the phrase is only the genesis); remove: the phrase for a rank-2 key, rank 2 or more for a device key; the phrase is never removed | credential (its kind is its rank), label, the device holding it (device keys and primary-device keys) |
| `Enrol`, `Remove`, `Freeze` | owner proof | device key |
| `Unfreeze` | owner proof not held on the frozen device | freeze hash |
| `Group` / `Tag` | owner proof | group, kind, member |
| `Link` | owner proof | other mesh fingerprint, petname, until |
| `MeshName` | owner proof | name (one DNS label), time; the newest holds. Gossiped within the mesh only; never authority |
| `AuthKey` | owner proof | key ID, public key derived from the secret, groups, uses, expiry, ephemeral |
| `Redemption` | the joiner (with the key's secret), recorded by an owner-enrolled member | key ID, joiner's device key, member's nonce, time |
| `KeyRevoke` | owner proof | key ID |
| `Left` | an owner-enrolled member (advisory: never counts in the departed device's own view; ends only the device it names) | departed device's key, time (refused when ahead of the receiver's clock) |
| `Pair` | the device | outside device key, until, introduced_by |
| `Publish` | the device | service name, port, time (a share made again after a stop is a new object) |
| `Grant` | the target device, or owner proof | from, verb (route: CIDR prefix), target, until, intro (the `Pair` it was made under) |
| `Revoke` | grant signer, target, or owner proof; for an allowance, the device it opens or owner proof; for a publish, its device or owner proof | grant, allowance or publish hash |
| `Never` | owner proof (remote, on only) | device, service |
| `Exception` (an allowance) | owner proof of rank 2 or more | device, subject, verb, optional until |
| `Batch` | owner proof | items (never credentials), digest |
| `Request` / `Answer` | asker / answerer | proposed grant, note / request hash, shown scope |
| History entry | the target device | time, subject, verb, outcome, previous hash |

## 15. The reference model

`proofs/access_model.py` is the reference decision (`Engine.decide`, returning
a reason) plus invariants stated from the rules and from ground truth the
engine never sees (which objects a thief signed), not a second copy of the
engine:

- **Randomized:** 300 seeded scenarios of 25 steps, half with passkeys and half
  passkey-less (phrase as genesis). After every step, every decision (513 a
  step) is checked against per-decision invariants. These cover:
  - freeze, including a strip check: deleting what a cut device's keys, and keys
    they added, signed changes nothing;
  - never, owner shell, explicit-only primary devices and key-joined peers;
  - no chaining, cascade, fail-closed;
  - grant witnesses, including route prefixes;
  - revoke (a strip check);
  - join-key joins against an independent ground truth;
  - liveness.

  The thief may take the Mac and sign with its keys, including credentials it
  adds. The cast includes a multi-mesh device and a one-shot device.
- **Adversarial:** every subset of 14 objects a thief on the Mac can sign, in
  both genesis variants (32,850 cases in all). The owner's freeze of the Mac
  holds. The passkeys and phrase never change. Nothing the Mac's keys sign
  counts, including keys the thief added through them and their freezes,
  removals and enrolments.
- **Exhaustive:**
  - stolen-key enrolments, cut and kept;
  - join-key redemptions (forged proofs, unenrolled or cut recorders, expiry,
    use counts settled by recorder time);
  - batches;
  - requests (3,656 states);
  - history chains, and the local history view (what of a device's history
    counts here: a chain walked by `prev` with the held head on it; a gap above
    the held head is incomplete, so the verified prefix counts and nothing
    above it is judged, while on a fork, a break at or below the held head or a
    lost head nothing counts), replayed from
    `proofs/history_vectors.json`;
  - the stateful inbound filter (8,720 packets, both address families: foreign
    sources, connection tracking and related ICMP errors; every interface
    address, including loopback, a Docker bridge and a public address;
    link-local, multicast, broadcast and subnet-broadcast destinations; outsiders
    never routing).
- **Mutants:** 45, each of which must fail. Lifetimes and ephemeral departures are also checked on fixed cases before the random ones.
- **Vectors:** `proofs/access_vectors.json` samples every decision reason,
  weighted towards allows, never and cascade cases, plus fixtures so every
  reason appears whatever the sampling (passkey exceptions, rank-2 freezes that
  never lapse, rank-1 keys that cannot remove a credential), and every filter
  packet case.

## 16. Migration (one guided step)

On the Mac: `tl setup` (app: "Set up your fleet").

1. It creates a **new identity** on the Mac (dvps has held the old key on a
   cloud disk). You add a passkey (phone recommended); a phrase is required
   until one exists.
2. It shows a code for each of your other devices (about five). On each one,
   `tl join <code>` (or the app's "Join your new fleet") re-anchors it to the
   new identity. Then dvps's old `identity.ed25519` is deleted. There is no
   rotation object: nothing signed by the old key counts afterwards.
3. The new identity signs, in one confirmation:
   - an `Enrol` for every device re-anchored;
   - groups for today's per-device settings;
   - grants for today's grants.

   Only held per-subject shell entries become shell grants;
   `fleet.owner_grants=all` is not turned into an allow-shell rule. Today's
   pairings become `Pair` objects that **end in 30 days**. Each device then
   asks once per pairing: "Keep your connection with ana-laptop? [Keep] [Let it
   end]".
4. Done. dvps becomes an ordinary server. Nothing old is read afterwards.

## 17. Retired

No compatibility is kept; there are no other users.

| Retired | Replaced by |
|---|---|
| The capability store (`caps.json`), CapOps, cap header and ratchet | `Grant`, `Revoke` and the engine |
| Fleet grant sets (15-minute) and `fleet.owner_grants` | grants with lifetimes; the never switch |
| Pair secrets as access | `Pair` is an introduction only |
| Invitation files (`add --for … --out`, `join --invite-file`) and their joined-device refusals and hints | codes (short or long) and join keys |
| Roster v1 and DeviceCert v1 | `Enrol`, `Remove`, `Freeze`, credentials |
| The ask/requests store | `Request` / `Answer` objects |
| `identity.ed25519` on an online server | passkeys, primary devices, phrase on paper |
| Helpers (and the earlier "admin" role) | nothing: passkeys make them unnecessary; runners join by join key |
| The "multiple primaries" design | this document |
| The PIN/PAKE gate, 2-of-3 voting, keep-list timelines, `tl why`, built-in groups, yearly renewals, attestation and key badges, "most restrictive wins", a general "two stories" claim | cut |

Proof models retire with the code they model, in the migration PR (step 4).
They stay as CI gates until that code is deleted:

| Model | Becomes |
|---|---|
| `proofs/capability_ledger_model.py` (capability ledger laws) | `proofs/access_model.py` |
| `proofs/fleet_trust_model.py` (fleet grant sets) | `proofs/access_model.py` |
| `proofs/two_store_end_model.py` (an end held in two stores) | nothing: there is one store |

Two models are rewritten in steps 3 and 4 rather than deleted:

- `proofs/fleet_automesh_model.py` models Roster v1 and DeviceCert sibling
  generations. Auto-mesh behaviour stays, so it is remodelled on `Enrol`,
  `Remove` and `Freeze` objects.
- `proofs/identity_expose_model.py` models certificate delivery after SPAKE2.
  Delivery stays; it is updated to the new `Pair` and `Enrol` objects.

Unaffected: the transport models (establishment, lifecycle, upgrade, link
manager, stall ladder, local discovery) and `proofs/card_vectors.py` (an fc1
card is reachability, not authority).

Kept: every signed object is verified locally before it counts; a uid alone is
never authority; nothing received changes a local setting.

## 18. Code structure

- **One pure access engine**, a crate with no I/O (`tunlion-access`). It takes
  the held signed objects, local settings, the request and the time, and returns
  a decision with its reason. It is the only place rules live; the CLI, the
  daemon, the inbound filter and the desktop app call it. Its
  tests replay `proofs/access_vectors.json`.
- **Functional core, imperative shell.** Signing, verification, the store and
  gossip are thin adapters around the engine.
- **One object format** in one append-only store, with one verify path.
- **One command layer.** Each command has one definition that drives prompts,
  flags, `--json`, help, `tl schema` and the agent skill.
- **Delete, don't wrap.** Section 17's mechanisms are removed in the migration
  PR, with no adapters or dual paths.
- **Small modules, plain names**, and no new abstraction without a second user.

## 19. Implementation plan

Each PR ships a demo: a scripted CLI run in tmux, Slint renders where there is
UI, and an agent-driven run using only one-liners and `--json`. Each summary
counts lines removed against lines added, and each PR leaves the codebase
simpler.

1. **The engine and the inbound filter.** `tunlion-access` replaying the
   vectors, and the stateful per-peer L3 inbound filter calling it (sources and
   connection tracking, own and routed addresses, ports; strict IPv4/IPv6
   parsing; drop counters). Demo: the L3 lab gate on two machines;
   `tl status --json` drop counters.
2. **Owner proof.** Credentials with ranks and cut-following liveness, the
   phrase-until-passkey rule, the pending queue and batch (phone confirmation
   by QR, CTAP security keys, platform passkeys in the app), `tl pending`.
   Demo: `tl setup`; an agent queues, a human confirms.
3. **Primitives.** The object store and gossip. It also brings:
   - enrol, short and long codes, **join keys** (mesh-held records, ~35-character
     tokens, redemption proofs, use counts);
   - grant, revoke, never, freeze (with its confirmation screen and key
     revocation) and unfreeze, removal with keep/remove;
   - the history hash chain;
   - removal of invitation files and the joined-device hints that recommend
     them.

   Demo: the stolen-laptop walkthrough on the two-machine rig;
   `tl join-key create` plus `tunlion up --join-key` from an agent.
4. **Migration.** `tl setup` on today's fleet (section 16) and deletion of
   section 17's mechanisms. Demo: the owner's fleet migrated; the line count.
   Acceptance items from the proof models, each with a Rust test:
   - the sweep after an insert closes every link whose peer the engine no
     longer counts as enrolled, including a peer enrolled only by a key held
     on a frozen device (`access_store::all_cut_devices` lists only devices a
     Freeze or Remove names: `fleet_automesh_model.py` mutant
     `sweep-named-only`);
   - the joiner keeps a join bundle only when the engine counts its own
     Enrol (today `activate_from_join_bundle` checks only that an Enrol naming
     it is present, `store_has_enrol`: `identity_expose_model.py` mutant
     `no-signer-check`);
   - accept-join re-sends the bundle until an acknowledgement naming the
     bundle's hash arrives from the verified joiner, and the joiner lingers
     (today one send, an acknowledgement counted from any sender and naming no
     object, success either way: mutants `send-once`, `ok-without-ack`,
     `ack-unbound`, `no-linger`);
   - the v1 models (`fleet_automesh_v1_model.py`,
     `identity_expose_v1_model.py`) are deleted with the code they gate.
5. **Posture and groups.** Onboarding question, `tl tag`, `tl allow`, `tl
   block`, the device view, requests and exceptions, `tl schema`, `tl skill
   install`. Demo: transcripts of sections 7, 10 and 11.
6. **Native app window** (Slint, `desktop/ui-slint`): owner keys, pending
   changes with Review, device view, who-can-do-what, requests, the passkey
   ceremony through platform APIs. Demo: renders and a short hands-on.
7. **#889, temporary connections.** Lifetimes everywhere, temporary meshes,
   `tl share` with names, long codes from any device. Demo: from the Mac,
   borrow a GPU box for 2 hours with a long code, then let it expire.

## 20. Designed, not implemented

- **Scoped credentials** (in the style of OAuth clients). They are created
  with owner proof and limited to groups and actions (for example "mint
  ephemeral join keys for group ci" or "remove devices in ci"), and they
  expire and can be revoked. Group owners say who may assign which groups.
  This is also the enterprise path (an identity provider as another owner
  proof, audit export, MDM).
- **Mesh ∪ mesh.** The other mesh is a group keyed by its owner fingerprint,
  under your petname. Both owners agree once, verifying fingerprints. It
  carries their signed removals, and if those go stale their devices are
  refused. It can be pinned to specific devices of theirs.
- **Global names under tunlion.net (decided).** `tunlion.net` is the
  networking base; `tunlion.com` will be the site. Publishing is opt-in: a
  mesh works fully without it (principle 7).
  - **The identity is the fingerprint; the label and the alias are names.**
    `<device>.<label>.tunlion.net` resolves to that device's overlay
    addresses. Reaching the device still means verifying its key over the
    mesh, so a wrong answer gives confusion or denial of service, never
    access.
  - **Label.** Derived from the mesh root (the genesis credential's
    fingerprint), in base32. It changes only with a new identity (a new
    genesis, section 16); adding or removing credentials does not change it.
  - **Length and collisions.** 10 characters (50 bits), owner-decided,
    lengthened only on a collision, up to the whole fingerprint. The first mesh to publish a prefix keeps it; a later
    collider gets the next length. The label users see is the one the service
    confirmed, never one computed locally from a fingerprint. Residual: the
    fingerprint is public (join codes, mesh IDs), so squatting a chosen
    10-character prefix costs about 2^50 key generations, roughly 13 GPU-days.
    The squatter gains the short label (confusion or denial of service), never
    access. The owner accepts this residual.
  - **Who may publish.** A request signed by any live owner credential,
    carrying the chain from the genesis (Genesis plus the CredAdd and CredRm
    objects that make that credential live). The service verifies the chain
    the way a device does and keeps the union of the verified credential
    objects it has seen per label, so a CredRm it has once seen holds for
    every later request; that is not account state. Residual: a removed but
    stolen credential can still publish until its removal reaches the
    service, which any later publish by the mesh provides.
  - **What is published.** Only the devices the owner opts in, and only their
    overlay addresses under their device names. Those names become public: anyone
    who knows the label can probe them, and a TLS certificate for them puts
    them in Certificate Transparency logs.
  - **Friendly alias (optional).** One alias per mesh, first come first
    served, by a claim signed the same way. A convenience only: nothing trusts
    it for authority. It may follow the mesh to a new label after a new
    genesis.
  - **Local stays local.** The owner-chosen mesh name (section 8) is a name for
    this mesh on its own devices, gossiped only within the mesh. It is never
    published under tunlion.net.
- **Compact device certificates with ECQV** (SEC 4 implicit certificates on
  P-256, using the owner's crate `Abdk4Moura/ecqv`, which passes the CAMP/SCMS
  known-answer vectors and has not been independently audited).
  - **Where it pays off:** device certificates are sent again and again in
    handshakes and gossip, where bytes matter.
  - **The rule:** a reconstructed key is trusted only after it has worked in a
    handshake, the immediate proof. ECQV reconstruction always yields some
    key, even from a forged certificate.
  - **Why not for join keys:** the holder's private key is d_U = e·k_U + r, and
    r depends on the issuer's private key d_CA. So a self-contained bearer token
    must carry 32 secret bytes. A mesh-held record needs only a 16-byte secret.

| Form | Token length |
|---|---|
| ECQV, self-contained | ~105 characters |
| Ed25519 public key plus signature, self-contained | ~126 characters |
| Mesh-held record (chosen for join keys) | ~35 characters |
