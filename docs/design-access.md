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
  - Internally everything is a service (`pop-os/shell`, `pop-os/files`,
    `home-nas/jellyfin`) with one verb, "use". The UI shows devices and
    services with familiar verbs. Groups are typed (devices or services); a
    mismatched rule is refused when it is made, with a plain sentence.
- **Introductions** (who we know). An introduction grants nothing by itself.
  There are exactly two ways to make one:
  1. **A code** (live): spoken or typed, a PAKE between the two devices.
  2. **An auth key** (pasted; section 9): one-use or reusable, created with
     owner proof, it **enrols** whoever presents it into the key's groups.
     A device with no owner proof may mint a **pair token** instead: the same
     format, signed by the device's own key, one use, short-lived (default
     1 day), and it only pairs the redeemer with that one device. That covers
     delayed or remote guests without owner proof.

  Pairing a person or guest is device layer (the device signs it). Enrolling
  into the mesh needs owner proof. Linking another mesh (verified by
  fingerprint) needs owner proof. **Vouching** is a pair with an
  `introduced_by` field: B introduces A to C, C accepts, and the result is an
  ordinary direct A-C pair that names B and survives B. It is the only chaining.
- **Grant:** **from** (device, group or mesh) **may** (send files, open folders,
  open a shell, route a prefix, connect) **on** (target) **until** (lifetime).
  A route grant carries a CIDR scope (`192.168.1.0/24`, or `0.0.0.0/0` for an
  exit node).
- **Revoke:** names a grant by its hash; signed by the grant's signer, by the
  target device, or with owner proof.
- **Lifetimes are first-class.** Every introduction, grant, mesh, service and
  key has one: a duration, an absolute date and time (stored absolutely, shown
  in local time), or "until revoked". When something ends, what rests on it
  ends: a grant ends with its introduction or enrolment; anything signed with
  owner proof ends with the mesh. A mesh ending does not end a device's own
  pairs and grants (device layer).

```
from  laptops        may  open a shell  on  servers   until  revoked
from  Parents (mesh) may  connect       on  jellyfin  until  31 Dec 23:59
from  phone          may  route 192.168.1.0/24  via  pop-os  until  revoked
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
   narrows); only the device itself switches it off, or a passkey grants a
   temporary exception (section 10).
   - Owner devices are closed to shell unless admin rights on that device open
     it.
   - **Yes if any rule allows it, unless that device switched it off.**
6. Outside parties reach only granted, named, published services (or granted
   verbs), see nothing else, and route only what a route grant allows. Inside
   your mesh it works like a home LAN: anything listening on `tunlion0` is
   reachable. Each device can switch to "only what I explicitly expose", and
   **owner devices default to it** (so even ssh to an owner device over the
   mesh needs `tl share 22`).
   - **Enforcement point: the per-peer inbound filter**, part of the access
     engine. A packet from peer P is accepted only if its inner source is P's
     overlay address or inside a prefix we accepted P routing for us (return
     traffic, WireGuard allowed-IPs style); its destination is ours, or inside
     a prefix P holds a route grant for; and its port is one the engine allows
     P. IPv4 and IPv6 are parsed strictly (malformed packets are dropped); drops
     are counted per peer and reason.
7. **Fail closed for outsiders, open for your own devices.** A device that
   belongs to a mesh accepts outside parties only if it has **heard from the
   mesh** within the window (default 24 hours, set per mesh). "Heard from the
   mesh" means: received, and verified against the owner key, an object or a
   gossip exchange from a current member of that mesh. Devices in no mesh and
   one-shot users are exempt. A device with no real-time clock uses a time
   floor: the latest signed time it holds. The device view shows "Outsiders
   paused since 14:02 (not heard from your devices)".

## 4. Owner proof

Any one of these is enough:

1. **Passkeys or security keys**, as many as you like (Mac Touch ID, iPhone,
   iPad, YubiKey). Each use needs your fingerprint or face. An iCloud-synced
   passkey counts as one key, and the UI says so.
2. **Owner devices**, for people without passkeys: 1 to 3 chosen devices hold
   an owner key, protected by their login.
3. **Recovery phrase**, on paper. Required with only one owner key; optional
   with two or more independent keys. Never typed on a server such as dovm. If
   it is stolen, the clean exit is a new identity.

**Ranks.** Passkeys and the phrase are rank 2; owner-device keys rank 1.

- The genesis credential is the phrase if there is one, else the first
  passkey, else the first owner device.
- A credential's rank is capped at its adder's. Only rank-2 credentials add or
  remove passkeys and the phrase.
- Ranks are evaluated one at a time (rank 2, then rank 1), so nothing is
  circular.
- The phrase can be removed by a passkey only while another passkey remains.
- Credential additions and removals are never batched; each is confirmed on
  its own.

**The passkey is the ultimate authority.** It can make any decision on behalf
of any of your devices. Changes collect in a **pending queue** that one
confirmation signs as a batch:

- The confirming screen is the phone by default (a separate screen; QR to hand
  over).
- It renders the batch from the exact bytes it will sign and computes the
  challenge itself.
- Each item shows the device that queued it. When any item came from another
  device, the default button is Review.
- A security key signs directly over CTAP (libfido2). If the native app is
  installed, it performs the passkey ceremony itself through platform APIs.
- The browser path depends on the `tunlion.autumated.com` origin page (or a
  self-hoster's domain); native apps and security keys do not.
- A device marked "only accept decisions made on this device" (opt-in, for
  shared or family machines) refuses remote decisions.

```
How do you want to prove you're the owner?
 ● Use my phone as a passkey (recommended)
 ○ Use this device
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
  • pop-os: allow shell from laptops           from pop-os
  • Share jellyfin with Parents until 31 Dec   from mac
        [ Review ]  [ Confirm on phone ]
```

| Action | Layer | Needs |
|---|---|---|
| Let someone shell into or use *this* device; pair a guest with it | Device | access to it |
| Answer a request for *this* device | Device | access to it (or passkey) |
| Add or remove devices, auth keys, fleet-wide rules, link meshes | Fleet | owner proof |
| Freeze a lost device | Fleet | owner proof (Face ID on your phone) |
| Add or remove an owner key | Fleet | owner proof (never batched) |

Any device without owner proof can **report a device lost**. That only prompts
where owner proof is available, is rate-limited, and changes nothing by itself.

## 5. Freeze and removal

- **Freeze is instant and monotone.** No timestamp decides it.
  - Any freeze signed by a live credential freezes its target. The frozen
    device's sessions close everywhere, and nothing its keys sign counts,
    including an owner key held on it.
  - Rank-2 freezes apply first. An owner-device key's freezes and removals
    count unless its own device was frozen or removed at rank 2. Two owner
    devices freezing each other both stay frozen until a passkey settles it.
  - **An unfreeze names the freeze object's hash.** It is signed by owner proof
    of at least the freeze's rank, not held on the frozen device. It exists
    only to undo a thief's spite freeze. A passkey freeze is final.
- **Freeze cuts provisionally.** What the frozen device added or granted stops
  counting at once. **Removal** then offers, for each item it added, **keep**
  (re-signed with one confirmation) or **remove**:

```
Remove macs-macbook-pro
  It added:  x1 (2 Dec 10:06)        ○ keep  ● remove
             ci-runner-3 (1 Dec)     ● keep  ○ remove
             rule: laptops → shell   ● keep  ○ remove
                                  [ Confirm with passkey ]
```

- Removal is permanent, by key, never forgotten. A recovered stolen device
  comes back only through "this is still macs-macbook-pro, replace it" (a new
  key); unfreeze is not the way back.
- **Device-view toggles.**
  - ⏻ on a verb or service line, on that device, switches its never on or off
    for that service.
  - ⏻ on a line for one grantee signs a Revoke of those grants.
  - `tl block pop-os shell` on pop-os sets its own never; anywhere else it
    queues a remote never (owner proof).
  - `tl unblock pop-os shell` works only on pop-os, or with owner proof for a
    remote never.
  - `tl revoke <grant>` signs a Revoke.

## 6. History and gossip

- **History** is recorded on the target device: metadata only, never contents.
  Gossiped within your mesh only, never across bridges; each side keeps its own
  records; 90 days by default, with a size cap.
- **Tamper evidence.** Each device's history is a hash chain; its head (length
  and hash) is gossiped with every exchange. A peer whose stored head is no
  longer a prefix of the device's chain has caught a rewrite or truncation.
  Every device that can confirm owner actions then shows "pop-os's history was
  changed after 14:02", and the device view flags it. Nothing is frozen
  automatically (the alert itself could be a thief's doing elsewhere); the
  owner decides.
- **Gossip.** Each device keeps a fingerprint of what it holds and compares it
  with one or two neighbours in rotation, exchanging only the differences:
  O(n) per round. Every device passes on every object it accepts (enrolments,
  keys, redemptions, grants, revokes, freezes), so an object shown to one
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
now]; "Not now" is final). A device can be in several groups. "Everyone" means
the devices enrolled with owner proof; key-joined devices are only in their
key's groups.

```
Who can do what
  Everyone       may send files
  laptops        may open a shell on  servers
  Parents (mesh) may connect to       jellyfin   until revoked
  [ Add a rule ]
```
```
tl tag pop-os servers
tl allow laptops shell servers
tl block pop-os shell      ·   tl unblock pop-os shell
```

Device view, app:

```
┌────────────────────────────────────────────────────────┐
│ pop-os                                   ● online   ⋯  │
│ Linux · groups: servers, home                          │
├────────────────────────────────────────────────────────┤
│ ON THIS DEVICE, OTHERS CAN                              │
│ Send files      everyone                               │
│ Open folders    macs-macbook-pro                [ ⏻ ]  │
│ Open a shell    laptops                         [ ⏻ ]  │
│ jellyfin        Parents (mesh) · until revoked  [ ⏻ ]  │
├────────────────────────────────────────────────────────┤
│ RECENT                                                 │
│ 03:12  macs-macbook-pro opened a shell                 │
│ 02:58  dovm sent report.pdf               See all  →   │
└────────────────────────────────────────────────────────┘
```

A switched-off line reads "Open a shell: off on this device". The `⋯` menu holds
Freeze, Rename, Change groups and Remove, destructive actions last.

Device view, CLI:

```
$ tl devices pop-os
pop-os  ● online  · groups: servers, home
On this device, others can
  Send files     everyone
  Open folders   macs-macbook-pro
  Open a shell   laptops
Recent
  03:12  macs-macbook-pro opened a shell
Change: tl block pop-os shell · tl unblock pop-os shell · tl freeze pop-os
```

An owner device's lines:

```
Open a shell   nobody · owner devices are closed to shell
               (allow on this device with admin rights)
Ports          only what you share (owner devices default to explicit)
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
                                [ Show code ]  [ Make a link token ]
```

- **Temporary meshes** (a LAN party): the owner key has an end date, every
  enrolled device expires with it, and the key is discarded afterwards.
- **Services.** `tl share 8096` suggests a name (process, well-known port, page
  title, Docker name); Enter accepts. Discovery lists "found 3 things you could
  share" but never shares on its own. Clashes become `jellyfin.home-nas`;
  grants follow renames.
- **Names.** `http://jellyfin` resolves through a local resolver and forwarder,
  port implied; no `.mesh`. Outsiders see their own petname for you:
  `jellyfin.abdul`.
- **Clock-bound expiry everywhere** ("until 21 Dec 08:27").

## 9. Auth keys

An auth key is an introduction with a lifetime, created once with owner proof.
A device presenting it is **enrolled** into the groups the key names, within
its use count and expiry. It is a first-class pairing method alongside the code.

- **Options:** `--uses N` or `--reusable`; `--expires <duration|date>`;
  `--ephemeral` (the enrolment is temporary and ends when the device leaves);
  `--group <g>...`.
- **Scope.** Key-joined devices belong only to the key's groups: not to
  Everyone, not to the mesh as a group. A key never carries owner powers. CI
  runners are just key-joined devices.
- **Lifecycle.** The key is shown once. `tl keys` lists keys, their uses, and
  the devices they enrolled. Revoking a key stops new joins; removing the
  devices already joined is a separate choice.
- **Use counts** are recorded at redemption by the online mesh member that
  admits the device, and gossiped. During a partition a key may be used
  slightly more than its count; expiry is exact (each recorder's clock).
- **Format: ECQV implicit certificates on P-256** (passkeys already bring
  P-256). The token is the implicit certificate (P_U, 33 bytes), a 16-byte
  secret seed (128-bit, matching P-256), and 12 to 20 bytes of details (key ID,
  groups, expiry, flags). Encoded in base58 with a `tlk_` prefix: about 90 to
  95 characters.
  - **The issuer** is a P-256 key generated for that auth key on the creating
    device. Its public key goes into the `AuthKey` object signed with owner
    proof, and its private key is discarded after issuing.
  - **Implicit validation, made explicit.** ECQV reconstruction always yields a
    key, even from a forged certificate. So at redemption the joining device
    must sign a fresh challenge from the admitting member with the
    reconstructed key before anything is stored. The store and the engine
    accept only a `Validated` key type produced by that check; an unvalidated
    key cannot be stored, by type.
  - **The implementation** is the owner's crate `Abdk4Moura/ecqv` (SEC 4).
    Its known-answer tests pass against the CAMP/SCMS vectors, and it has not
    been independently audited.
- **Agent flow:**

```
tl key create --group ci --reusable --ephemeral --expires 30d   # one passkey confirmation
tunlion up --auth-key "$TLK"                                    # no prompts
```

A device-signed **pair token** (section 2) uses the same format with the
device as issuer and pairs only with that device.

## 10. Requests

A request is a **proposed grant** (from, verb, target, until, optional note).
Answering it creates the grant.

- **Who can ask:** only introduced parties, and not for what is already
  allowed. Outsiders may ask for more time, for a target they can see, or for
  "access to…" with a note (you pick the target).
- **Who answers:** the target device, or anyone with the passkey on its behalf.
- **Routing:** to where you are active (each device knows its own idle time;
  coarse "active now" is shared within your mesh only), otherwise to every
  device that can answer. Answered anywhere, it clears everywhere.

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
$ tl shell pop-os
pop-os doesn't allow you a shell.
Ask Abdul for 1 hour? [Y/n]
```

- **Same-mesh override with a passkey:** a device's own never yields to a
  temporary exception (default 1 hour), recorded in that device's history; the
  switch itself is unchanged.

```
$ tl shell pop-os
pop-os has shell switched off for itself.
Allow it anyway for 1 hour with your passkey? [Y/n]
✓ Shell open · pop-os allows this for 1 hour (made by your passkey)
```

- A request grants nothing until answered; the signed answer is re-checked
  against the current request. Unanswered requests expire after 24 h (1 h for
  shell). One open request per thing: a re-ask replaces it. Rate limit 5 an
  hour per asker (configurable). Notes are one short line, shown quoted as the
  asker's words.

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
Confirm on your phone…  ✓ pop-os joined (send files)
```

**Every interactive flow has a non-interactive one-liner** with the same
meaning; flags mirror the prompts:

```
tl join 4-river-coat
tunlion up --auth-key "$TLK"
tl pair --token-for ana --for 1d          # a device-signed pair token
tl allow laptops shell servers --until "2026-12-21 08:27"
tl ask jellyfin.abdul --for 2h --note "movie night"
tl requests approve <id> --for 1h
tl freeze x1 --yes
tl share 8096 --name jellyfin --to Parents --until revoked
```

Every command supports `--json` with stable output and documented exit codes.
No prompt ever blocks a non-TTY: it fails fast and names the flag to pass
(`refused: needs --yes (or run in a terminal)`).

**Self-teaching to agents.** `tl help` and `tl <cmd> --help` show examples
first. `tl schema` (also `tl help --json`) lists every command, flag, verb,
target type and JSON output shape. `tl skill install` writes an agent skill
generated from the same source, so it never drifts. Every error names the next
command to run. Owner actions: an agent queues them (`tl pending add …`, or any
owner command with `--queue`), and the human confirms with one passkey tap.
Agents never hold owner proof.

## 12. Hubs, local data, browser, self-hosting

- **Hubs:** devices with a public IP may opt in to help introductions and
  relaying; own mesh only by default (friends separately); bandwidth and
  per-device limits; easy to turn off; found through gossip, with the project
  server as fallback.
- **Local data:** keys in the OS key store where free (Keychain, DPAPI, Secret
  Service), otherwise owner-only files. The phrase is never stored. History is
  metadata only. No telemetry. Disk encryption is the OS's job.
- **Browser:** pairs, sends and receives files, opens a shell into devices that
  allow it, approves requests, performs owner actions with a passkey, and opens
  a shared web service from a link with no install (over WebRTC). It cannot
  serve, route or hold long-lived membership.
- **Self-hosting:** passkeys on the self-hoster's own domain.
- The dashboard's "Exposure" page becomes "what's open to outsiders".

## 13. Stolen-laptop walkthrough

```
10:00  Mac stolen, unlocked. Mac holds a passkey; laptops may shell into servers.
10:02  Thief: `tl shell pop-os` → works (device layer). pop-os records it in its
       hash-chained history and gossips the head.
10:04  `tl shell dovm` → refused (dovm is an owner device: closed to shell, and
       its ports are explicit-only, so even ssh over the mesh is not reachable).
10:06  Thief tries to enrol "x1" (owner action) → the passkey needs YOUR Touch ID → blocked.
       (No passkey and the Mac is an owner device: the thief could succeed here.
        That is the honest risk the passkey nudge explains.)
10:20  Your phone: Face ID → Freeze macs-macbook-pro → its sessions close everywhere
       instantly; anything it added stops counting.
Later  Remove permanently, choosing keep or remove for each thing it added.
       pop-os's history shows 10:02-10:20, so you check pop-os for anything planted
       inside the shell (tunlion can't undo what happens inside a shell). If the
       thief edited pop-os's history, the chain check says so.
```

## 14. Objects

All verified locally against the owner key's fingerprint the device holds;
nothing received changes a device's local switches. One append-only store, one
verify path.

| Object | Signed by | Fields |
|---|---|---|
| `Mesh` | owner key | owner fingerprint, until, fail-closed window |
| `Credential` add / remove | rank-2 for passkeys and phrase; any for device keys | credential, rank (capped at the adder's), label |
| `Enrol`, `Remove`, `Freeze` | owner proof | device key |
| `Unfreeze` | owner proof not held on the frozen device | freeze hash |
| `Group` / `Tag` | owner proof | group, kind, member |
| `Link` | owner proof | other mesh fingerprint, petname, until |
| `AuthKey` | owner proof | key ID, issuer public key (P-256), groups, uses, expiry, ephemeral |
| `Redemption` | the admitting member | key ID, device key, time, validation proof |
| `KeyRevoke` | owner proof | key ID |
| `Pair` | the device | outside device key, until, introduced_by |
| `PairToken` | the device | token issuer public key, one use, expiry |
| `Publish` | the device | service name, port |
| `Grant` | the target device, or owner proof | from, verb (route: CIDR), target, until |
| `Revoke` | grant signer, target, or owner proof | grant hash |
| `Never` | owner proof (remote, on only) | device, service |
| `Exception` | passkey or phrase | device, subject, verb, until |
| `Batch` | owner proof | items (never credentials), digest |
| `Rotation` | the old owner key | new owner fingerprint |
| `Request` / `Answer` | asker / answerer | proposed grant, note / request hash, shown scope |
| History entry | the target device | time, subject, verb, outcome, previous hash |

## 15. The reference model

`proofs/access_model.py` is the reference decision (`Engine.decide`, returning
a reason) plus invariants stated from the rules and from ground truth, not a
second copy of the engine:

- **Randomized:** 300 seeded scenarios of 25 steps check every decision (468 a
  step) against per-decision invariants. These cover freeze (including a strip
  check: deleting what a frozen device's keys signed changes nothing), never,
  owner shell, explicit-only owner devices, no chaining, cascade, fail-closed,
  grant witnesses, revoke (a strip check), auth-key joins, and liveness.
  The cast includes a multi-mesh device and a one-shot device in no mesh.
- **Adversarial:** every subset of 11 objects a thief on the Mac can sign
  (4,096 cases). The owner's passkey freeze of the Mac always holds, the
  passkeys and phrase never change, and nothing the Mac's owner key signs
  counts.
- **Exhaustive:**
  - stolen-key enrolments, cut and kept;
  - batches (signed bytes, tampering, no credentials);
  - requests (3,656 states: narrowing by time, verb and target; widening only
    when shown);
  - history chains (rewrites and truncations);
  - the inbound filter (1,920 packets: spoofed sources, routed prefixes and
    return traffic, destinations, ports).
- **Mutants:** 32, each of which must fail.
- **Vectors:** `proofs/access_vectors.json` samples every decision reason,
  weighted towards allows, never and cascade cases.

## 16. Migration (one guided step)

On the Mac: `tl setup` (app: "Set up your fleet").

1. It creates a **new identity** on the Mac by default (dovm has held the old
   key on a cloud disk). You add a passkey (phone recommended) and, if you
   want, a phrase.
2. The old dovm key signs one `Rotation` object naming the new owner
   fingerprint. Devices that trust the old key accept it once and re-anchor;
   then the old key is retired and `identity.ed25519` is deleted on dovm. The
   new phrase is never typed on dovm.
3. The new identity signs, in one confirmation:
   - an `Enrol` for every device on today's roster that is not revoked;
   - groups for today's per-device settings;
   - grants for today's grants.

   Only held per-subject shell entries become shell grants;
   `fleet.owner_grants=all` is not turned into an allow-shell rule. Pairs
   become `Pair` objects kept "until revoked".
4. Done. dovm becomes an ordinary device (no special role). Nothing old is read
   afterwards.

## 17. Retired

No compatibility is kept; there are no other users.

| Retired | Replaced by |
|---|---|
| The capability store (`caps.json`), CapOps, cap header and ratchet | `Grant`, `Revoke` and the engine |
| Fleet grant sets (15-minute) and `fleet.owner_grants` | grants with lifetimes; the never switch |
| Pair secrets as access | `Pair` is an introduction only |
| Invitation files (`add --for … --out`, `join --invite-file`) and their joined-device refusals and hints | codes, auth keys, device pair tokens |
| Roster v1 and DeviceCert v1 | `Enrol`, `Remove`, `Freeze`, credentials |
| The ask/requests store | `Request` / `Answer` objects |
| `identity.ed25519` on an online server | passkeys, owner devices, phrase on paper |
| Helpers (and the earlier "admin" role) | nothing: passkeys make them unnecessary; runners join by auth key |
| The "multiple primaries" design | this document |
| The PIN/PAKE gate, 2-of-3 voting, keep-list timelines, `tl why`, built-in groups, yearly renewals, attestation and key badges, "most restrictive wins", a general "two stories" claim | cut |

Kept: every signed object is verified locally before it counts; a uid alone is
never authority; nothing received changes a local setting.

## 18. Code structure

- **One pure access engine**, a crate with no I/O (`tunlion-access`). It takes
  the held signed objects, local settings, the request and the time, and returns
  a decision with its reason. It is the only place rules live; the CLI, the
  daemon, the inbound filter, the dashboard and the desktop app call it. Its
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
   vectors, and the per-peer L3 inbound filter calling it (sources, routed
   prefixes and return traffic, destinations, ports; strict IPv4/IPv6 parsing;
   drop counters). Demo: the L3 lab gate on two machines; `tl status --json`
   drop counters.
2. **Owner proof.** Credentials with ranks, the pending queue and batch
   (phone confirmation by QR, CTAP security keys, platform passkeys in the
   app), `tl pending`. Demo: `tl setup`; an agent queues, a human confirms.
3. **Primitives.** The object store and gossip. It also brings:
   - enrol, codes, **auth keys (ECQV, depends on `Abdk4Moura/ecqv`)** and
     device pair tokens;
   - grant, revoke, never, freeze and unfreeze, removal with keep/remove;
   - the history hash chain;
   - removal of invitation files and the joined-device hints that recommend
     them.

   Demo: the stolen-laptop walkthrough on the two-machine rig;
   `tl key create` plus `tunlion up --auth-key` from an agent.
4. **Migration.** `tl setup` on today's fleet (section 16) and deletion of
   section 17's mechanisms. Demo: the owner's fleet migrated; the line count.
5. **Posture and groups.** Onboarding question, `tl tag`, `tl allow`, `tl
   block`, the device view, requests and exceptions, `tl schema`, `tl skill
   install`. Demo: transcripts of sections 7, 10 and 11.
6. **Native app window** (Slint, `desktop/ui-slint`): owner keys, pending
   changes with Review, device view, who-can-do-what, requests, the passkey
   ceremony through platform APIs. Demo: renders and a short hands-on.
7. **#889, temporary connections.** Lifetimes everywhere, temporary meshes,
   `tl share` with names, pair tokens from any device. Demo: from the Mac,
   borrow a GPU box for 2 hours with a pair token, then let it expire.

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

## 21. Questions for the owner

1. **"Only accept decisions made on this device".** The model refuses
   owner-proof grants, exceptions and remote nevers for such a device, but
   still honours freeze and removal. Agree?
2. **A passkey exception counts as the grant** for its hour, even with no rule
   (the brief's example opens the shell). Agree?
3. **Owner devices' shell closure** behaves like a never switch: a passkey
   exception opens it for its hour. Agree?
4. **Auth-key use counts:** the admitting member records each use. A key
   with `--uses 1` admitted by two partitioned members may admit two devices
   until the records meet. Accept, or require the admitting member to be one
   that holds the key's whole redemption log (fewer admitters, no overuse)?
5. **Kernel L3 today** follows link membership rather than per-service grants;
   the inbound filter (plan step 1) is where rule 6 is enforced. Nothing to
   decide unless you want it sooner.
