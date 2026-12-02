# Access: identity, grants and fleets

Status: **agreed design, not yet built.** Settled with the owner on 2026-12-02
(`tunlion-design-brief`). It replaces the earlier "multiple primaries" design
and the access mechanisms listed in section 15. The rules are pinned in
`CONTRACT.md` ("Access model (design for, not yet implemented)") and in a
Python reference model, `proofs/access_model.py`. The Rust engine must
reproduce that model's decisions (`proofs/access_vectors.json`).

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
- **Introduction** (who we know). It grants nothing by itself. Pairing a person
  or guest is device layer: the device signs it, in every form (code, file,
  link). Owner proof is needed only to enrol into the mesh. (Today every
  invitation-file form is owner-signed and refused on joined devices, while
  their hints recommend it; that goes away.)
  - *enrol* into my mesh (owner proof); *pair* an outside device; *link* an
    outside mesh, verified by fingerprint (owner proof); *create a mesh*;
  - *vouch*: B introduces A to C. C must accept, and the result is a direct A-C
    introduction recorded as "introduced by B". This is the only chaining.
- **Grant:** **from** (device, group or mesh) **may** (send files, open folders,
  open a shell, route, connect) **on** (target) **until** (lifetime).
- **Lifetimes are first-class.** Every introduction, grant, mesh and service
  has one: a duration, an absolute date and time (stored absolutely, shown in
  local time), or "until revoked". When something ends, everything built on it
  ends: grant ≤ introduction ≤ mesh.

```
from  laptops        may  open a shell  on  servers   until  revoked
from  Parents (mesh) may  connect       on  jellyfin  until  31 Dec 23:59
```

## 3. Rules

1. One direction per grant; two-way is two grants.
2. You grant only on your own side; anything on someone else's side needs
   their consent.
3. No automatic chaining; vouching is the only path.
4. Anything outside your mesh ends by default; "Keep" is chosen at
   introduction.
5. Rules only allow. The only "no" is a device's own switch ("never accept
   shell"), and it wins over every rule.
   - Owner devices are closed to shell unless admin rights on that device open
     it.
   - **Yes if any rule allows it, unless that device switched it off.**
6. Outside parties reach only granted, named, published services (or granted
   verbs), see nothing else and route nothing. Inside your mesh it works like a
   home LAN (anything listening on `tunlion0` is reachable); each device can
   switch to "only what I explicitly expose".
   - **Enforcement point: the per-peer inbound filter** on the overlay, part
     of the access engine. A packet from a peer is accepted only if its inner
     source is that peer's own overlay address; its destination is one of ours
     unless a route grant covers it; and, for a peer outside the mesh (or on an
     "explicit only" device), its port is a published service the rule engine
     allows that peer. IPv4 and IPv6 are parsed strictly (a malformed packet is
     dropped), and drops are counted per peer and reason.
7. **Fail closed for outsiders, open for your own devices.** A device accepts
   outside parties only if it has heard from its mesh within the last few
   hours, so a missed revocation cannot be used offline.

## 4. Owner proof

Any one of these is enough:

1. **Passkeys or security keys**, as many as you like (Mac Touch ID, iPhone,
   iPad, YubiKey). Owner actions work from any device, because each use needs
   your fingerprint or face. Bound to `tunlion.autumated.com` (or a
   self-hoster's domain). An iCloud-synced passkey counts as one key, and the UI
   says so.
2. **Owner devices**, for people without passkeys: 1 to 3 chosen devices hold
   an owner key, protected by their login.
3. **Recovery phrase**, on paper. Required with only one owner key; optional
   with two or more independent keys. Never typed on a server such as dovm. If
   it is stolen, the clean exit is a new identity.

**The passkey is the ultimate authority.** It can make any decision on behalf
of any of your devices. Changes collect in a **pending queue** that one
passkey confirmation signs as a batch. A device marked "only accept decisions
made on this device" (opt-in, for shared or family machines) refuses remote
decisions.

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
  • Freeze old-laptop
  • pop-os: allow shell from laptops
  • Share jellyfin with Parents until 31 Dec
        [ Confirm with passkey ]  [ Review ]
```

| Action | Layer | Needs |
|---|---|---|
| Let someone shell into or use *this* device | Device | access to it |
| Answer a request for *this* device | Device | access to it (or passkey) |
| Add or remove devices, fleet-wide defaults, link meshes | Fleet | owner proof |
| Freeze a lost device | Fleet | owner proof (Face ID on your phone) |
| Create a helper | Fleet | owner proof |
| Add or remove an owner key | Fleet | owner proof |

Any device without owner proof can **report a device lost**. That only prompts
where owner proof is available, is rate-limited, and changes nothing by itself.

How credentials fit together: the mesh's owner key (the phrase's key) signs
the first credential list; each credential added later is signed by an
existing one. A verifier holds the owner key's fingerprint from enrolment and
checks every owner action against the credentials it can chain to it, locally.

## 5. Freeze, removal, history, gossip

- **Freeze is instant.** The frozen device's sessions close everywhere, nothing
  it signs counts (including what an owner key held on it signed), and
  everything it added or granted is cut off. A thief's spite freeze is lifted
  by owner proof.
- **Removal is permanent**, by key, never forgotten, with a simple list:
  "devices it added: x1 [remove]". A reinstalled device comes back as a new key
  ("this is still pop-os, replace it").
- **History** is recorded on the target device: metadata only, never contents.
  Gossiped within your mesh only, never across bridges; each side keeps its own
  records; 90 days by default, with a size cap.
- **Gossip.** Each device keeps a fingerprint (hash) of what it holds and
  compares it with one or two neighbours in rotation, exchanging only the
  differences: O(n) per round. Anything shown to one device reaches all, and a
  device that signs two different stories is caught by its own signatures.
  Every verifier passes on every object it accepts, so detection never depends
  on the sender.

## 6. Posture, groups and the device view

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
now]; "Not now" is final). A device can be in several groups.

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

An owner device's shell line:

```
Open a shell   nobody · owner devices are closed to shell
               (allow on this device with admin rights)
```

People (paired persons, guests, linked meshes) are shown apart from your
devices.

## 7. Introductions, bridges, guests, services, names

The scope is chosen at introduction, in one step:

```
Connect with Ana's laptop
  What can Ana do?          ☑ Send files  ☐ Folders  ☐ Shell  ☐ Use a service…
  On which of your devices? ● This one  ○ A group  ○ All
  Until                     [ Today ▾ ]  (or a date and time)
  ☐ Also let me reach Ana's laptop
                                          [ Show code ]
```

- **Temporary meshes** (a LAN party): the owner key has an end date, every
  device expires with it, and the key is discarded afterwards.
- **Mesh ∪ mesh** (later phase): the other mesh is a group keyed by its owner
  fingerprint, under your petname; both owners agree once, verifying
  fingerprints; it carries their signed removals, and if those go stale their
  devices are refused; it can be pinned to specific devices of theirs.
- **Services.** `tl share 8096` suggests a name (process, well-known port, page
  title, Docker name); Enter accepts. Discovery lists "found 3 things you could
  share" but never shares on its own. Clashes become `jellyfin.home-nas`;
  grants follow renames.
- **Names.** `http://jellyfin` resolves through a local resolver and forwarder,
  port implied; no `.mesh`. Outsiders see their own petname for you:
  `jellyfin.abdul`.
- **Clock-bound expiry everywhere** ("until 21 Dec 08:27").

## 8. Requests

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

- **Allow** grants exactly what is shown; you may narrow it first, never widen
  it unseen. **Decline** gives no reason; `⋯` offers Mute (1 day) and Block.
  **Batch:** tick several and confirm once.
- **The asker** is offered it at the point of refusal, and Enter is safe:

```
$ tl shell pop-os
pop-os doesn't allow you a shell.
Ask Abdul for 1 hour? [Y/n]
```

- **Same-mesh override with a passkey:** a device's own "never" yields to a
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

## 9. First run and agents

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
 ○ Use this device
 ○ Security key (YubiKey)
Scan the code with your phone…  ✓ passkey "iPhone" added
What should your devices be able to do with each other?
 ● Send files (recommended)
On the other device run:  tl join 4-river-coat
✓ pop-os joined (send files)
```

**Every interactive flow has a non-interactive one-liner** with the same
meaning; flags mirror the prompts:

```
tl pair --code 4-river-coat --allow files --until today
tl allow laptops shell servers --until "2026-12-21 08:27"
tl ask jellyfin.abdul --for 2h --note "movie night"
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
- Owner actions: an agent queues them (`tl pending add …`, or any owner command
  with `--queue`), and the human confirms with one passkey tap (`tl pending
  confirm`, or the notification). Agents never hold owner proof.

## 10. Helpers, hubs, local data, browser, self-hosting, enterprise

- **Helpers** (dovm): created with owner proof. They keep file and folder access
  working and enrol runners within limits. They never grant shell and never
  perform owner actions. Removing or freezing a helper (owner proof) cuts what
  it signed, as for any device.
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
- **Enterprise (later; must stay possible):** an identity provider as another
  form of owner proof, scoped admins as limited helpers, audit export, MDM. The
  dashboard's "Exposure" page becomes "what's open to outsiders".

## 11. Stolen-laptop walkthrough

```
10:00  Mac stolen, unlocked. Mac holds a passkey; laptops may shell into servers.
10:02  Thief: `tl shell pop-os` → works (device layer). pop-os records it and gossips it.
10:04  `tl shell dovm` → refused (closed to shell).
10:06  Thief tries to enrol "x1" (owner action) → the passkey needs YOUR Touch ID → blocked.
       (No passkey and the Mac is an owner device: the thief could succeed here.
        That is the honest risk the passkey nudge explains.)
10:20  Your phone: Face ID → Freeze macs-macbook-pro → its sessions close everywhere instantly.
Later  Remove permanently. pop-os's history shows 10:02-10:20, so you check pop-os for
       anything planted inside the shell (tunlion can't undo what happens inside a shell).
```

## 12. Objects

All signed with Ed25519 (passkeys with the platform's WebAuthn algorithm,
recorded per credential) over canonical bytes, verified locally against the
owner key's fingerprint the device holds. Nothing received over the network
changes a device's local switches.

| Object | Signed by | Fields |
|---|---|---|
| `Mesh` | owner key | owner fingerprint, petname hint, until |
| `Credential` add / remove | owner proof | credential (passkey public key, owner-device key), kind, label |
| `Enrol` | owner proof | device key, until |
| `Remove`, `Freeze`, `Unfreeze` | owner proof | device key, time |
| `Group` / `Tag` | owner proof | group, kind (devices or services), member |
| `Helper` | owner proof | device key, limits |
| `Link` | owner proof | other mesh fingerprint, petname, until |
| `Pair` | the device | outside device key, until |
| `Vouch` / `Accept` | introducer / target device | A, C, until |
| `Publish` | the device | service name, port |
| `Grant` | the target device, owner proof, or a helper (files, folders) | from, verb, target, until |
| `Exception` | passkey or phrase | device, subject, verb, until |
| `Batch` | owner proof | the list of the above, signed once |
| `Request` / `Answer` | asker / answerer | proposed grant, note / request id and content hash, possibly narrowed |
| History entry | the target device | time, subject, verb, outcome (no contents) |

## 13. The reference model

`proofs/access_model.py` holds the decision twice: `Engine.decide` (written the
way the Rust engine will be) and `Spec.clause` (the rules of section 3, one
named clause each). 300 seeded random scenarios of 25 steps compare them on
280 questions after every step: grants over devices, groups, meshes and
services; lifetimes and the cascade; vouching; the never switch and passkey
exceptions; owner devices closed to shell; outsiders and published services;
"only what I expose"; fail-closed; freeze and removal (including a strip check:
deleting what a frozen or removed device's keys signed changes nothing);
credentials and batches; local-only devices; typed groups. Small exhaustive
checks cover requests (2,242 states), batches, and gossip (every placement of a
two-faced object and every rotation: all devices catch it), and the
per-peer inbound filter (spoofed sources, foreign destinations, and every port
for insiders and outsiders, against the engine's decision). 31 mutants must
each fail. `proofs/access_vectors.json` holds sampled cases for the Rust replay.

Carried over from the primaries model: removal is by key and never forgotten;
no automatic re-signing launders a cut device back in; a removed or frozen
device's later actions (including removing helpers) count for nothing;
detection is distributed.

## 14. Migration (one guided step)

On the Mac: `tl setup` (app: "Set up your fleet").

1. "Enter your recovery phrase" (on the Mac, never on dovm). If dovm's disk or
   snapshots may have leaked the old owner key, the flow offers a new identity
   instead.
2. "Add a passkey" (phone recommended); optionally more.
3. The owner key signs: the credential list, an `Enrol` for every device on
   today's roster except those revoked, groups for today's per-device settings,
   and `Grant`s for today's grants (a pair's remembered caps become a `Pair`
   plus `Grant`s, kept "until revoked"; `fleet.owner_grants=all` becomes an
   allowed shell rule, otherwise shell stays off).
4. dovm becomes a helper; the Mac signs a retire request and dovm deletes
   `identity.ed25519`.
5. Done. Each device switches to the new objects as they arrive; nothing old is
   read after that.

## 15. Retired

No compatibility is kept; there are no other users.

| Retired | Replaced by |
|---|---|
| The capability store (`caps.json`), CapOps, cap header and ratchet | `Grant` objects and the rule engine |
| Fleet grant sets (15-minute) and `fleet.owner_grants` | durable grants with lifetimes; the device's never switch |
| Pair secrets as access | `Pair` is an introduction only; access is a `Grant` |
| Roster v1 and DeviceCert v1 | `Enrol`, `Remove`, `Freeze` and the credential list |
| The ask/requests store | `Request` / `Answer` objects, routed and cleared by gossip |
| `identity.ed25519` on an online server | passkeys, owner devices, the phrase on paper |
| The "multiple primaries" design (earlier rounds of this PR) | this document |
| The PIN/PAKE gate, 2-of-3 voting, keep-list timelines, `tl why`, built-in groups, yearly renewals, attestation and key badges, "most restrictive wins" | cut (brief, section 9) |

Kept: every signed object is verified locally before it counts; a uid alone is
never authority; nothing received widens a local setting.

## 16. Code structure

- **One pure access engine**, a crate with no I/O (`tunlion-access`). It takes
  the held signed objects, local settings, the request and the time, and returns
  a decision with its reason. It is the only place rules live; the CLI, the
  daemon, the L3 inbound filter, the dashboard and the desktop app all call it.
  Its tests replay `proofs/access_vectors.json`.
- **Functional core, imperative shell.** Signing and verification, the store and
  gossip are thin adapters around the engine.
- **One object format.** Introductions, grants, freezes, requests and the rest
  are signed objects in one append-only store, with one verify path.
- **One command layer.** Each command has a single definition that drives the
  interactive prompts, the flags, `--json`, help, `tl schema` and the agent
  skill, so they cannot drift.
- **Delete, don't wrap.** The retired mechanisms (section 15) are removed in the
  migration PR, with no adapters or dual paths left behind.
- **Small modules, plain names**, and no new abstraction without a second user.

## 17. Implementation plan

Each PR ships a demo: a scripted CLI run in a real terminal (tmux), Slint
renders where there is UI, and an agent-driven run that uses only one-liners
and `--json`. Each PR's summary counts lines removed against lines added, and
each leaves the codebase simpler than before.

1. **The engine and the inbound filter.** `tunlion-access` with the rules of
   section 3 replaying the vectors, and the per-peer L3 inbound filter calling
   it (source equals the peer's overlay address; destination ours unless a route
   grant covers it; outsiders only to granted services; LAN-like inside the
   mesh; strict IPv4/IPv6 parsing; drops counted). Demo: the L3 lab gate on two
   machines (scripts in the lab folder), and `tl status --json` drop counters.
2. **Owner proof.** Credentials (passkey via the browser or the phone, owner
   devices, phrase), the pending queue and batch, `tl pending`. Demo: `tl setup`
   in tmux; an agent queues changes and a human confirms with one tap.
3. **Primitives.** The one object store and gossip; enrol, pair, vouch, grant,
   freeze, remove, history. Person and guest introductions are signed by the
   device in every form (code, file, link); owner proof only to enrol. The new
   CLI flows replace the joined-device hints that recommend refused commands.
   Demo: the stolen-laptop walkthrough on the two-machine rig.
4. **Migration.** `tl setup` on today's fleet (section 14), and the deletion of
   everything section 15 retires. Demo: the owner's fleet migrated; the line
   count shows the removal.
5. **Posture and groups.** Onboarding question, `tl tag`, `tl allow`, `tl
   block`, the device view, requests and exceptions, `tl schema` and `tl skill
   install`. Demo: tmux transcripts of sections 6, 8 and 9.
6. **Native app window** (Slint, `desktop/ui-slint`): owner keys, pending
   changes, device view, who-can-do-what, requests. Demo: renders and a short
   hands-on.
7. **#889, temporary connections:** introductions with lifetimes from any
   device, temporary meshes, `tl share` with names. Demo: from the Mac (not an
   owner device), borrow a GPU box for 2 hours by file invitation.

## 18. Questions for the owner

1. **Removing a passkey with a device-held owner key.** The model lets a
   device-held owner key remove another device-held key but not a passkey or
   the phrase, so a stolen owner device cannot lock out the passkeys. The brief
   says only "removing one needs another owner key". Agree?
2. **"Only accept decisions made on this device".** The model refuses owner-proof
   grants and passkey exceptions for such a device, but still honours freeze
   and remove. Agree?
3. **Passkey exception as a grant.** The model treats a passkey exception as
   allowing that subject for its hour even with no rule (the brief's example
   opens the shell). Agree?
4. **Owner devices' shell closure** is treated like a never switch: a passkey
   exception opens it for its hour. Agree?
5. **"Everyone"** means the members of your own mesh, never outsiders. Agree?
6. **Helpers "refresh" file and folder access.** Grants now have lifetimes and
   do not need refreshing, so the model lets a helper sign file and folder
   grants. Is there something else the helper should refresh?
7. **"A few hours"** for fail-closed: the model uses 3 hours. Pick a default?
8. **L3 and 0.0.0.0** (brief, rule 6, "to verify"): checked; the inbound
   filter (plan step 1) is where rule 6 is enforced for kernel L3.
9. **Passkeys from the CLI:** the CLI would use the browser (WebAuthn) or the
   phone's hybrid flow for each confirmation. Acceptable, or should the CLI
   only queue and the phone confirm?
