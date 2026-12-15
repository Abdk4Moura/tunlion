# tunlion-core: a library any process can call

Status: the receive engine is linked. `CoreSession.start`, `stop`,
`receive_code`, `create_code`, `wait_send`, `send_by_code` and
`send_to_device` exist. Receive runs the real shared `recv::dispatch::drive`;
send runs the library sender engine over the same `Conn`, `Session`, SPAKE2
ceremony, `filament-proto` controls and shared `stream_one` byte loop. The CLI
is one process adapter, not the owner of the dispatch body. The reduced host
serves the transfer path and refuses absent desktop endpoints by name.

This is **not** yet a complete FFI product. Pairing create/join, remember, a
directory/stdin send, fleet rendezvous, resume-after-link-loss, and the
app-facing receive/incoming-transfer stream still do not exist. `create_code`
allocates a real transfer code for a one-shot file send; it is not a pairing
code. `start` can serve an already-paired config directory; it cannot make one.

Android is why this crate exists now. It is not the owner of the API. Kotlin
is one binding. A Rust caller, a desktop embedding, or a later language
binding uses the same `Core`. Do not put Android types in this crate. Config
is a directory the caller passes in. On a phone that directory happens to be
`Context.filesDir/tunlion`. On anything else it is whatever directory the
caller owns.

The Kotlin app (Luna) codes against this contract. The app does not spawn the
`tunlion` binary. The CLI Android build stays as proof the protocol compiles
for the NDK. It is not the core.

## What the library is

One Rust type, `Core`, opened on an explicit config directory. On Android that
directory is `Context.filesDir/tunlion`. The library does not read
`TUNLION_CONFIG_DIR`. Keys never leave that directory.

Binding: UniFFI. Crate type `cdylib` plus `rlib`, packaged as
`jniLibs/<abi>/libtunlion_core.so` for `arm64-v8a` and `x86_64`. Not a
hand-written JNI layer.

The Kotlin bindings are generated, not written by hand and not committed. CI
produces them as the `tunlion-core-kotlin` artifact, from the same `.so` the app
links, so the bindings and the symbols cannot drift:

```
cd crates/tunlion-core
cargo run --features cli --bin uniffi-bindgen -- \
  generate --library target/release/libtunlion_core.so \
  --language kotlin --out-dir kotlin
```

The repository **does** have a root workspace `Cargo.toml`. Bindgen still runs
from `crates/tunlion-core` because it shells out to `cargo metadata` and needs
that package's metadata, not the virtual workspace root.

`uniffi::setup_scaffolding!()` in `src/lib.rs` is what exports the surface.
`tunlion_core_abi_version` is a plain build proof and not part of the API. Do
not call it from the app.

Threading: the engine owns its runtime. Kotlin calls in and gets a result or a
callback. Tokio types do not cross the boundary. `start`, `stop` and
`receive_code` are synchronous; `receive_code` blocks for the whole transfer,
so call them off the UI thread.

Core settings come only from the explicit config directory, not
`TUNLION_CONFIG_DIR` or other `TUNLION_*` settings. The transport underneath
still inherits its existing process environment (for example `TUNLION_DIRECT`,
`TUNLION_L2`, `TUNLION_PUBLIC_IP` and timeout overrides); the library does not
scrub it.

Errors are the `CoreError` enum. The app does not parse CLI stderr. Exit-code
meanings in `cli/skills/tunlion/SKILL.md` stay the meaning when a call maps to
a verb. They are not the wire format of this crate.

## Calls that exist now

The names below are the Rust types. The generated Kotlin uses the object names
`CoreSession` and `PendingIdentity`, with the same methods. `CoreSession.open`
is the constructor.

`open(config_dir) -> Core` / `CoreSession.open(config_dir)`

Creates the directory if needed (mode `0700` on Unix, which includes Android).
Does not create an identity. Does not start an engine.

`begin_identity() -> UncommittedIdentity` / `PendingIdentity`

Mints a 12-word recovery phrase in memory. Writes nothing. Fails with
`AlreadyExists` if `identity.ed25519` is already in the config dir. The phrase
is shown once, from `phrase()`. The pending value holds the seed. Dropping it
without `commit_identity` leaves the disk unchanged.

`commit_identity(pending, confirmed_phrase) -> fingerprint`

Writes the key only if the confirmed phrase is the same 12 words. Word order
and a single space between words are what matter; extra whitespace is ignored.
A mismatch returns `PhraseMismatch`, writes nothing, and does NOT consume the
phrase: the caller may ask again. This is the confirm-then-commit order. Do not
commit first and delete on failure.

`fingerprint() -> Option<String>`

`Some` of the first 8 hex characters of the Ed25519 public key, from
`filament-id`. `None` if no identity file exists. Does not mint.

`status() -> Status`

`fingerprint` as above. `engine` is `NotLinked` until `start` installs an
engine. A missing identity is not an error. It is `fingerprint: None`.

`devices() -> Vec<DeviceAccess>` is a read-only stored-relationship snapshot.
It never mints identity, probes peers, or returns pair secrets. Records expose
the name, optional public device key, relationship, composed expiry, revocation,
presence and direction-named action facts. Personal, external and temporary
relationships are distinct from their bounded capability ceilings. Expiry does
not turn a personal device into an external contact.

Presence is currently `Unknown`, not offline; the enum also carries `Live` so a
later authenticated-presence source can express it without changing the record
shape. Outbound `send` authorization is `Unknown`: a receiver-local grant does
not describe the remote receiver's permissions. `receive-inbox` reports
persisted expiry/revocation/denial as `Blocked`; otherwise it remains `Unknown`
until authenticated link facts are available. Every action carries the typed
`ActionKind` (`Send`, `ReceiveInbox`, `Terminal`, `Folder`) in a stable order;
clients switch on that enum, never on a display string. Terminal and folder
serving are `Unsupported` in this Core profile. No state in this snapshot
acknowledges remote grant delivery or global removal. A corrupt devices store
returns `CoreError::Config`, not an empty device list.

The Core receiver also appends completion facts to config `transfers.json`,
using the CLI schema (`direction: "in"`, offered `file`, receiver `stored` path,
`bytes`, verified `sha256`, `ok`, time and peer). The journal is atomically
replaced under a cross-process sidecar lock, bounded to 200 rows, and corrupt
history is preserved rather than overwritten. This is best-effort persistence,
not an incoming event stream or proof that Android published to MediaStore.
The synchronous `ReceiveSummary` remains the current invocation's receipt.

`start() -> Result<(), CoreError>`

Rejects a missing identity, an unreadable `config`, or an explicitly empty
`server`; a missing `server` uses the compiled default. Takes the same-root
`up.lock` lease, claims the engine slot before any host/runtime work, starts the
real receive dispatch on the Core runtime and waits its readiness edge before
returning. It never spawns the `tunlion` binary. The reduced Core host refuses
PTY/exec/ssh/sync/mount/forward/warm/proxy/wireguard/sshd endpoints by name, and
composes only the default shadow transfer gate. It binds no control socket: the
engine's control channel stays inside the process with the `Core`, which uses it
only for `probe`. Every warm stream open on it is still refused. Each start mints a fresh random
consent token; the daemon path accepts proven links, not a guessable token. The
Android profile does not enable the optional `fleet` feature.

`start` is bounded but can block: up to 30 seconds waiting readiness and then
up to 5 seconds trying to join a failed startup. If that cleanup times out,
`start` returns `CoreError::Stop` and retains the task and `up.lock`; the
status is `TimedOut` and a restart is refused until a later `stop` joins it.
It returns `Ok` only after the dispatch published readiness and was still alive
under the engine lock; a dispatch that publishes and immediately returns is
joined and reported as an error, never `Ok`.

`stop() -> Result<(), CoreError>`

Synchronous; cancels and joins the engine without carrying a Tokio runtime
across the FFI boundary. The reduced Core starts no stdin owner, so it has no
detached stdin to report. A dispatch that does not finish within the 5-second
bound is retained and reported as `TimedOut` / `CoreError::Stop`, never
`Stopped`.

`probe(name) -> LinkProbe`

Reads the link the running engine already holds to the known device `name`,
the same request and reply `tunlion reach` reads from a CLI daemon (a `Ping`
answered by `daemon_ctl::handle_warm_ping`). It never establishes a link.

- `Link { relayed, route, rtt_ms }`: a held link that answered one liveness
  round trip just now. `relayed` is the link's own state (its route label or
  the ICE pair's relayed flag). `route` is the engine's route word: `lan`,
  `direct-quic`, `relay`, `direct over <interface>`, or `unknown` when the ICE
  pair could not be read in time. `rtt_ms` is the transport's measured RTT,
  when it has one.
- `NoLink`: no held link to that device, or the link did not answer within the
  liveness window (`TUNLION_REACH_PING_MS`, default 1500 ms), or the engine
  did not reply within 4 seconds.
- `NotRunning`: this Core's engine is not running (`start` was not called, it
  stopped, or it ended). Only a `start` engine serves this; a one-shot
  `receive_code`, a code send or an access session does not.

Synchronous and bounded at about 4 seconds; call it off the UI thread. On a
target without unix sockets it is always `NotRunning`.

`device_facts(name) -> Option<DeviceFacts>`

What this device's stores already hold about the known device `name`. Local,
read-only, no network work. `None` when no device by that name is stored here;
a corrupt devices store is an error. Each field is `None` when it is not known
here:

- `mesh_ipv4`, `mesh_ipv6`: the overlay addresses the device last announced on
  a link here (the store's `overlayV4`/`overlayV6`, the same `address` source
  as `tunlion devices --json`). The reduced profile does not derive addresses
  from keys.
- `mesh_name`: `<device>.<mesh name>`, the `mesh` spelling of
  `tunlion devices --json`, only when this device's access store names a mesh.
- `os`: always `None`; no store records another device's operating system.
- `last_seen`: when a link here last saw the device, in unix seconds.
- `device_key`: the device's public key in hex, from its stored certificate.

`receive_code(code, dir, yes, timeout) -> ReceiveSummary`

Runs the real one-shot `recv::dispatch::drive` with `code: Some`,
`daemon: false`, `keep_open: false`, `output: None`, the same reduced
`CoreHost`/ports/identity/store as `start`, and the caller's `dir`. `yes`
accepts matching offers without a prompt; `timeout` is the seconds to wait for
a sender, matching the CLI's `--timeout`.

**This call blocks** until the transfer finishes, the timeout expires with
nothing received, the sender/refusal path ends, or `stop` cancels it. Call it
off the UI thread. No Tokio runtime crosses the boundary; the library owns its
runtime. A one-shot receive has transfer-completion semantics, so it does not
wait for the daemon readiness edge that `start` publishes.

The code must be a well-formed claim: words followed by a trailing 3-5 digit
nameplate (`brave-otter-ruby-3141`). Malformed input returns `Usage` before any
network work, and the code/words are never logged. `stop` / `stop_blocking`
cancels an in-flight receive and it returns `Cancelled`, never a fake empty
success. A deadline with nothing received returns `Unreachable`, the library
equivalent of the CLI's exit 6.

`ReceiveSummary` is small and stable:

```text
ReceiveSummary { stored: Vec<StoredFile>, refused: Vec<RefusedFile>, bytes: u64 }
StoredFile { name, stored_name, bytes, sha256: Option<String> }
RefusedFile { name, reason, message }
```

A file is in exactly one list. Files stored or refused before an error are
returned in the summary rather than silently dropped. Refusal reasons are the
existing transfer vocabulary (`no_space`, `declined`, `no_tty`, ...); the
library does not re-implement admission, consent, verification or the reduced
profile's refusals, and the CLI's process exit codes stay out of the FFI.

`receive_code` and `start` honor the persistent `relay` setting: `relay always`
uses relay-only ICE (both peers can be behind hard NAT), while the default
`auto` stays direct-first with relay fallback. The real CLI sender + Core relay
acceptance is `cli/tests/core-receive-relay-nat-gates.sh`.

`receive_code` takes the same-directory `up.lock` lease and releases it on
completion, refusal or error. It refuses with `EngineAlreadyRunning` when this
Core already owns an engine, and with `EngineLease` when another Core or CLI
daemon owns the root.

`create_code(paths, timeout) -> CreatedCode`

Starts a one-shot library sender for regular-file `paths` and returns a real,
claimable transfer code plus its remaining lifetime. It is not a random-words
helper: the engine connects to the configured signaling server, registers a v2
nameplate (`pair-create`), keeps the socket and room alive in this Core's engine
slot, and returns only after the server acknowledges the allocation. The files
are resolved and hashed first, so a bad local path fails without spending a
code. The code stays claimable until a receiver uses it, its TTL expires, or
`stop` cancels the engine. Call `wait_send` to collect the transfer and release
the same-root lease. This call is synchronous; it does network work but is
bounded (30s for the allocation), so call it off the UI thread.

`wait_send() -> SendResult`

Blocks until the code send started by `create_code` completes, fails, or `stop`
cancels it; joins the engine and releases the root lease. It returns the code,
its expiry, one `SentFile` per input with `name`, `stored_name`, `bytes`,
`sha256`, `delivered`, and the total stored bytes. `delivered` is true only for
the receiver's whole-file `delivery-ack` (or a file with no digest to verify).
A failure is typed (`Usage`, `Unreachable`, `Refused`, `Partial`, `Cancelled`,
`Engine`), never a fake success.

`send_by_code(paths, timeout) -> SendResult`

The blocking convenience form: allocate the code, wait for the transfer, return
the summary. Because the code is only returned at the end, an app that must show
it before the receiver claims should use `create_code` then `wait_send`.

`send_to_device(paths, device, timeout) -> SendResult`

The same one-shot engine for an already paired device petname. It subscribes to
that device's presence channel, proves the pair secret and the device identity,
then sends. Unknown names fail with `Usage` before any transfer; a device that
never appears fails with `Unreachable`. Fleet siblings, brokered rendezvous and
the CLI's interactive/`--remember` paths are not part of this API.

The shared send engine currently accepts **regular files** only. Directories,
stdin, and the CLI's tar spool are not exposed; they remain CLI concerns. The
caller's timeout bounds the wait for a receiver to claim or for a known device
to establish, not a transfer that has already started; after a claim the code
TTL and claim timeout stop applying, and a separate idle/progress bound prevents
a silent hang. There is no resume after a link loss in this slice, and the
engine uses the same direct-QUIC/WebRTC transports as the CLI.

`preview_invitation(bytes) -> InvitationPreview` and
`preview_invitation_request(request) -> InvitationPreview`

Parse or preview a signed invitation without minting. The preview reports the
exact requested ceiling, with `route` expanded to `route:<cidr>`, plus the
owner name, relationship, expiry, offline budget and reuse shape. It is a
request review, never a claim that access was granted. The default ceiling is
inbox transfer only; mount is an explicit opt-in. No seed or recovery words are
returned.

`create_invitation(request) -> ByteArray`

Mints and arms an invitation through the shared `filament-peerloop::invitation`
policy. Requires an owner identity. Lifetime is 1 second to 30 days, bounded
reuse is 1 to 250 or reusable, `route` needs explicit prefixes, and shell or
all-ports requires `confirm_remote_authority`. Returns the opaque token bytes;
never log them or pass them in an argument list.

`join_invitation(bytes, name, timeout) -> JoinResult`

Runs the real shared join driver on this Core's engine slot from a blank config
directory. It mints no owner identity. The acknowledgement persistence checks
every signed bound, verifies the invitation against the owner certificate, and
writes the local certificate last. Blocking; call it off the UI thread.
For a signed own-device invitation, `JoinResult.owner_consent` carries the
question the app must put to this device's person, word for word; `None`
otherwise. The join holds the inviter without recording it.

`join_with_key(key, name, timeout, join_as) -> JoinResult`

Joins a mesh with a join key (`tlk_...`, as `tunlion up --join-key` takes),
through the shared join-key driver. The key is passed as bytes. The core
holds its copy in zeroized memory and never puts it in an error, a log or the
result; the copies the binding layer makes (UniFFI, JNA) are not wiped, so the
app should hold the key no longer than the call. A key longer than 128 bytes, or not a join key, is
refused (`Usage`, "that is not a join key") before anything is sent; a device
that already holds a mesh is refused (`Refused`). The result is the same
`JoinResult` as an invitation join, with `ceiling` the key's groups,
`expires` the membership's end (0 when it has none) and `owner_consent` always
`None`: a join key alone never makes this device one of an
owner's own devices. Blocking; call it off the UI thread.

`join_as` is the person's choice at the join: `CoreJoinAs::Temporary` (the
default to offer) or `CoreJoinAs::Mine`. With `Mine` the device still joins as
a temporary member, then asks the owner to make it one of their devices, and
`JoinResult.approval` is a `JoinApproval`: `state` (`Waiting`, `Approved`,
`Declined`, `Expired`, `Closed`), the `number` and `device_short` to show large
while it waits, `expires_at`, and the `line` to show word for word. An
ephemeral key cannot make an own device: `state` is `Closed` and `line` says so.

`join_approval() -> JoinApproval?`

The same state later: poll it every few seconds while the waiting screen
shows. `None` when this device never asked. Local read.

`join_asks() -> [JoinAskCard]` (owner's phone)

The open asks of key-joined devices that want to be one of the owner's
devices; empty unless this phone is one of them. Each card: `ask_id` and
`device_key` (never shown), `title`, `detail` lines (the short device key, the
key's groups, what it becomes), `caution`, `question` ("Which number does it
show?"), and three `choices`. Poll it with `owner_asks`. Lay it out as the owner
ask card: title, detail, caution, question, the three numbers, `Decline`.

`answer_join_ask(ask_id, number, accept) -> JoinAskAnswer`

`accept` with the picked number: a right number opens the chip prompt for
exactly that device's `Enrol` (the prompt is the core's "Add ... as one of your
devices"); a wrong number declines it, with no prompt. `accept` false declines,
with no prompt. Results: `Approved`, `Declined`, `WrongNumber`, `Gone` (no
longer open). Show `line` word for word. Blocking: call it off the UI thread.
There is no default yes: only a tap on a number followed by the fingerprint
approves.

`answer_owner(device_pub, yes) -> OwnerAnswer`

The person's answer to `owner_consent`, bound to the join it was asked about
by that join result's `device_pub`. Yes records the held inviter, so the
device may take that owner's mesh once the owner enrols it; no forgets it.
Returns what the answer did: `Recorded`, `AlreadyRecorded` (an earlier yes
stands; this answer changed nothing), `Declined`, or `NothingWaiting`, so the
app's result line is always true. The app defaults to no: leaving the
question unanswered answers no.

This phone's security chip as an owner key:

`set_owner_signer(signer)`, where the app implements `OwnerSigner { sign(message,
prompt) -> signature }`: show `prompt` (title and one detail line) in the
system's strong-biometric prompt and sign `message` with the hardware P-256 key
(ECDSA with SHA-256, DER). The core calls it only for an owner action it built
and named, on the calling thread; a cancel is `OwnerSignError::Cancelled`.
The core builds the same WebAuthn-shaped assertion the Mac's Touch ID key signs
(authenticatorData with UP and UV for `tunlion.autumated.com`, a `webauthn.get`
clientDataJSON) and verifies it with the fleet's owner verifier, UV required,
before anything is recorded.

`owner_key_status() -> OwnerKeyStatus`

`NoMesh` (not one of the owner's devices with a rooted access store),
`NotSetUp`, `Ready` (a live owner key held on this phone), `OtherKeyHere` (one
owner key per device) or `NotCounting` (removed, or this phone was cut off).

`owner_key_enrol(public_key, recovery_words) -> OwnerKeyReceipt`

Records `CredAdd { kind: Passkey, label: "Phone security chip", held_on: this
phone }` (rank 2), signed by the recovery phrase as `tunlion owner add --passkey`
requires for a key held elsewhere, then the key's own declaration, signed by
the chip through the signer (the one biometric). The words are checked against
the mesh's genesis before any prompt (`PhraseMismatch`). The app checks the
key's hardware attestation once, before this call.

`owner_enrol_device(device_key) -> EnrolReceipt`

The signing engine for adding a device as one of the owner's devices: the chip
key signs `Enrol { device }` after the prompt "Add <name> (<key>) as one of
your devices", which the core builds from the object and this phone's own
records (`prompt_for`; a kind with no sentence is never signed). Refused before
any prompt when the chip key does not count, or the mesh already holds an
`Enrol`, freeze or removal naming the device. Its caller is the request card
("ask my phone", over the requests engine, #1075); the core discovers nothing.

Ask my phone (the phone's side). Every sentence the app shows comes from these
calls; the app writes none of its own.

`owner_asks(utc_offset_minutes) -> OwnerAsks`

The asks on this phone: `cards` (title, sub, detail lines, warn, caution,
question, the three `choices` in display order, `state` and, when not open,
its `state_line`), `floods` (one collapsed row per asker past 5 asks in 10
minutes, with `line` and the `freeze_label` button), `notices` (one per asker,
`tag` to replace by, `public_text` for the lock screen) and `generation`.

`owner_ask_generation() -> u64`: moves whenever `owner_asks` changes; poll it
every 2 s from the service and refetch on a move.

`mark_owner_ask_shown(ask_id)`: call when the card or its notification is on
screen; the asker is told it is being shown.

`answer_owner_ask(ask_id, number, accept) -> OwnerAskAnswer`

`accept` with the number picked. The right number opens the system prompt
through `OwnerSigner` (title, subtitle and description from the card) and the
chip key signs exactly the asked change, which goes back to the asker over the
link only. A wrong number or `accept = false` signs this phone's decline with
its device key, with no prompt. `result` says what happened and `line` is the
sentence to show. Blocking; call it off the UI thread.

`owner_ask_history(utc_offset_minutes) -> Vec<OwnerAskHistoryRow>`: the last 30
days, newest first, local only.

`owner_freeze_device(device_key) -> String`: the flood row's freeze, signed by
the chip key after its prompt; returns the result line.

`OwnerPrompt` gains `subtitle` (empty for the other prompts).

Accepted residual: the recovery words cross the binding as a Kotlin `String`
and a Rust `String`. The core wipes its copies (`Zeroizing`), but the JVM
string and the text field's buffer cannot be wiped; they are dropped when the
screen goes and left to the garbage collector.

`invitations() -> Vec<OutstandingInvitation>` and
`withdraw_invitation(selector) -> Vec<String>`

List claimable invitations and withdraw them by name or id prefix. Withdrawal is
durable and immediate for a running receiver.

`servable_capabilities() -> Vec<String>`

The invitation ceiling vocabulary this core can express and enforce. It is not
a claim that every serving backend is compiled into this profile.

`device_name() -> Option<String>` and `set_device_name(name)`

The name in the explicit config directory, written under the config lock.

`status().engine` is the slot state a UI polls: `NotLinked` (nothing started),
`Starting` (startup claimed the Core, or the dispatch is spawned and readiness
is pending), `Running`, `Stopping` (a stop is joining), `FinishedUnjoined` (the task returned
but its handle has not been joined, so its `Ok` / `Err` / panic is still owned
by `Core`), `Stopped` (confirmed join), `Failed` (the joined dispatch returned
an error or panicked), and `TimedOut` (a stop bound expired and the task is
retained). `Stopped` and `Failed` are only reported after a confirmed join; a
finished-but-unjoined task is `FinishedUnjoined`, never `Stopped`, and a
restart is refused with `EngineNotJoined` until `stop` joins it. `TimedOut` is
not `Stopped`, and a restart is refused while a retained task may still run.

`Core::drop` is a fallback, not a joined stop. It requests cancellation, drops
the `up.lock` and shuts the instance runtime down with `shutdown_background`
(non-blocking and safe inside an async context); tasks that have not observed
cancellation are abandoned. Reopening the same config directory immediately
after `drop` can therefore race that abandoned work. Callers that need the
dispatch epilogue call `stop` first.

Identity bytes are `filament-id`'s format: `filament-id-seed-v1\0` plus the
32-byte seed, written by `secret-write` (mode `0600` on Unix). Do not invent a
second file. Do not call `UserKey::generate`. That path writes a PKCS8 key and
no recovery phrase. The phone uses `PendingIdentity`.

### Bringing a device or a person in

`make_join_code(kind, request) -> JoinCode`

Makes the CLI's signed invitation for `kind`, through the same shared policy
(`filament_peerloop::invitation::mint_armed`) and with the CLI's defaults.
Needs the owner identity (`Identity` otherwise, nothing made). Every refusal of
the request (a lifetime outside 1 second to 30 days, `shell` or `all-ports`
without `confirm_remote_authority`, `route` without prefixes) comes first;
then, if this Core's receiver is off, it is started (`start`), because a code
nothing can claim is not offered. Another engine holding the root (a CLI
daemon) serves the claim itself. Blocking; call it off the UI thread.

| `JoinCodeKind` | CLI | default length | the token |
|---|---|---|---|
| `OwnDevice` | `add --for device` (#1082) | 30 days | the owner's own device: the joiner is asked, in the core's words, whether it joins as one of the owner's devices (`JoinResult.owner_consent` on a Core joiner) |
| `Person` | `add --for person` | 1 hour | kind `person` is signed in: the joiner is never asked to hand over control |
| `JoinKey` | main menu `An unattended device` (`add --for runner`; not a `tlk_` join key, which `join-key create` makes) | 1 hour | ephemeral, for any device; one box unless `reuse` says more |

```text
JoinCodeRequest { length_secs: Option<u64>, name: Option<String>,
                  capabilities: Vec<String>, confirm_remote_authority: bool,
                  reuse: Option<CoreInvitationReuse> }
JoinCode { id, kind, token: Vec<u8>, expires_at, capabilities, max_uses: Option<u32>, reusable }
```

Empty `capabilities` is send files only. `route:<cidr>[,<cidr>]` entries are
split into the signed `route` ability and its prefixes, as the CLI's
`--allow` does. `reuse` is for unattended devices; a code for one device or one person
is used once (`Usage` otherwise). `token` is the invitation another device
joins with, as UTF-8 bytes, returned once (like `create_invitation`): the app
shows it as text and draws the QR from the same bytes (`tunlion join` takes it
pasted, or as a file; a Core joins with `join_invitation`). It is a credential:
never log it, never put it in a notification, never keep it in a String longer
than the screen needs; the record's `Debug` redacts it. `make_join_code`
starts this device's receiver when it is off, so the app's screen should say
so.

`join_code_status(id) -> JoinCodeStatus` and
`wait_join_code(id, timeout_secs) -> JoinCodeStatus`

```text
JoinCodeStatus { id, kind, state, joined: Vec<JoinedDevice>, uses, expires_at }
JoinCodeState  = Waiting | NotListening | Joined | Expired | Withdrawn | Failed { reason }
JoinedDevice   { name, device_pub, capabilities, access_ends: Option<u64>, owner_proof }
OwnerProofStep = NotNeeded | NoMesh | NeedsOwnerProof | Enrolled
```

The state is read from the files the CLI reads: the durable invitation use
count and the device record the claim wrote (an own device or a person carries
the invitation's end as its access end, the rule `add` reports uptake by; a
unattended device's box is a new ephemeral record). `Waiting`: claimable and this
device listens. `NotListening`: claimable, but no receiver runs here, so nobody
can join until it is on. `Joined`: every join it allows happened. `Expired`:
its time ran out (a reusable invitation for unattended devices still lists who joined). `Withdrawn`:
taken back. `Failed { reason }`: it was counted, but no device record followed
(the claim was refused after the count, for example a revoked device key).

`wait_join_code` blocks until the state leaves `Waiting`, or someone joins (a
reusable invitation for unattended devices stays `Waiting` with a longer `joined`), or `timeout_secs`
(at most 3600) passes, which returns the current status. Call it again to keep
following the code; it is the live stream as repeated calls, like `wait_send`.
A code made by another process, or before a restart, is still found by its id
in `armed.json`; an unattended device's boxes can then not be attributed.

`owner_proof` is for an own device: `NoMesh` when this device keeps no owner
mesh (no access store; the join made it one of the owner's devices),
`Enrolled` when its `Enrol` is signed, `NeedsOwnerProof` when its mesh
enrolment waits for owner proof. The CLI signs that `Enrol` with a key at hand
(Touch ID, an owner-device key) or queues it for `tunlion pending confirm`.
This build does not sign it: the phone's chip-key signer (`OwnerSigner`) is
not in this build, and it reports `NeedsOwnerProof` instead of claiming it.

`end_join_code(id) -> JoinCodeStatus`

Withdraws the code, as the CLI does when its code screen is cancelled. Who
already joined keeps their access. Same durable withdrawal as
`withdraw_invitation`.

### Restore from the recovery phrase

`check_recovery_phrase(words) -> RecoveryPhraseCheck`

```text
RecoveryPhraseCheck   { problem: Option<RecoveryPhraseProblem>, message: Option<String> }
RecoveryPhraseProblem = WordCount { count } | UnknownWord { position } | Checksum
```

The full check, writing nothing: 12 words, each on the word list, and the
phrase's own checksum, by `filament-id` (the parse `restore` runs). `words` is
what was typed or what the sheet's QR holds: the bare words (the sheet), or
the CLI's export text `filament-recovery:v1:<words>`. Case and extra spaces do
not matter. `message` is the sentence to show, for example `Word 4 is not a
recovery word. Check it against your paper. Nothing was restored.` It never
repeats a word.

`restore_identity(words) -> RestoreReceipt { fingerprint, device_name }`

The same check, then the CLI's `id recover`: the owner key from the words
(`UserKey::restore`, written by `secret-write`), then this device certified
under it, all under the identity lock. Refusals write nothing: a phrase
problem is `Usage` with the check's sentence; an identity already here is
`AlreadyExists`; a device that holds a different owner's certificate is
`Refused` (`This device already belongs to another owner's mesh, and these
words are a different owner's. Nothing was restored.`). A device that joined
the same owner's mesh is restored and re-certified, as the CLI does. Like the
CLI, recovery does not revoke a stolen device or a key it holds.

## Calls that do not exist yet

These are the rest of issue #465. Do not stub them as success.

- the spoken pairing code (`add --for device` shown as words, the CLI's
  SPAKE2 enrol-offer/grant ceremony in `cli/src/pair_cmd.rs`), joining a
  code, and remember. Bringing a device in is `make_join_code` above.
- signing a joined own device's `Enrol` on the phone (it needs the chip-key
  signer).
- directories, stdin, and send resume.
- an app-facing receive/incoming-transfer **stream**. `receive_code` is one
  blocking call with a final summary; there is no progress/event/callback
  surface, and `start` writes accepted files to the config directory's inbox
  rather than telling the app about them.
- shell bytes and resize, only toward a device that granted shell. The phone
  does not serve a shell (`openpty` on Android already refuses).

`up` on the CLI is `recv_cmd(..., daemon: true)`. There is no separate daemon
loop. The library `Engine` driver runs that function's dispatch, not a copy of
`send_cmd`. The send-side mechanics shared with the CLI (`send::stream`,
`send::ceremony`, `send::source`, `send::liveness`) live in
`filament-peerloop`; Core's one-shot sender composes them with `Conn`, `Session`
and the `filament-proto` controls. The CLI keeps argument parsing, interactive
choices and fleet brokering; it does not provide the library sender.

`Conn` now lives in `filament-peerloop::conn`; `cli/src/conn.rs` is only a
re-export shim. The library owns link state and adoption. The CLI still owns
argument parsing, terminal copy, the pidfile, service install, the control
socket, and `/etc` writes. `Core::start` now runs the library dispatch with the
reduced host; the remaining server/daemon handlers and the optional fleet
profile are listed in `docs/engine-driver.md`.
Lookups use the petname (`verified_name`), never the broadcast display name. A
signaling close is current only when it carries the live client id and the same
link generation.

## What a caller must not do

- Do not `Runtime.exec` the CLI and call that this library.
- Do not pass invitation material as a loggable string in an argument list.
  Pass bytes into the library call, once that call exists.
- Do not rename frozen `filament/` protocol literals.
- Do not treat `tunlion_core_abi_version` as an API.

## Future, not this crate's v1

Mesh VPN via `VpnService` and a tun fd for the userspace overlay. Kernel TUN
stays closed. Port-forward UI. Mount. The phone serving a shell. Android
Keystore behind `filament-id`'s `KeyStore` trait. Member-to-member links.
Browser device key. A public hub.
