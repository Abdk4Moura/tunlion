# Changelog

All notable, user-facing changes to tunlion are recorded here. This file was
started at the 0.7 capability cutover; earlier history lives in the git log and
the GitHub release notes.

Versions here are CLI versions, tagged `cli-vX.Y.Z`. 0.9.1 is the first
release published as `tunlion`; 0.8.x and earlier shipped the predecessor's
`filament-*` binaries. The separate `v1.0.0` tag and release
(2026-06-06) is the filament-era web app's first stable release; it is not a
CLI version and does not mean the CLI is at 1.0. The `cli-v0.9.0` tag exists, but its
release build failed and nothing was published under it.

## [Unreleased]

## [0.9.11] - 2027-01-02

### Changes
- One join key, with knobs: `tunlion join-key create` makes each device that
  joins one of your own devices (`--own-devices`) or a temporary member, and
  a group is optional (`--group`). Uses, expiry and, for temporary members,
  `--ephemeral` work the same either way. Making the key is your approval:
  nothing is asked at the join. A device is never treated differently for
  having joined with a key. Keys made before keep what they were.
- `tunlion expose <port> --peer mine` is reachable by your own devices only,
  however each one joined, never by a temporary member.
- The desktop app lists temporary members with the temporary
  devices, and "Let someone in" makes a join key with an optional group for
  either kind of device.

### Fixes
- Windows: "Let someone in" in the desktop app sends the pairing offer
  again. In 0.9.10 the other device waited and then reported that the
  device disconnected before setup finished. Scripts that pipe into
  `tunlion add --json` on Windows were affected the same way.
- `tunlion forward <device>:<port>` to a device that just went offline
  starts listening at once and reaches the device on the first
  connection. In 0.9.10 it printed nothing for up to 20 seconds first.

### Known issues
- A device that was renamed, then reset and joined again as one of your
  own devices under its first name, is listed as online by your other
  devices but cannot be reached from them. This is also the case in
  0.9.10.
- A device you forget and then add again without resetting it is not
  made one of your own devices again: it keeps the certificate it had and
  refuses the new one, and the owner is not left with a record of it. This
  is also the case in 0.9.10.

## [0.9.10] - 2027-01-01

### Set every device up again
- This release does not read state that older releases wrote. Update the CLI, the desktop app and the Android app on
  all of your devices and set each one up fresh.
- An access log object this build cannot read makes the store corrupt
  again, whatever its kind (0.9.9 left out such objects when they only
  granted). Also gone: the one-time permission repair of files older
  releases wrote (and its `permissions-migration` stamp), the `caps.json`
  corrupt-state check, the two-line `up.pid`, the bare-size `.part.meta`
  sidecar, join keys signed without a `max_offline` ceiling, and the
  `status` fallback to the daemon log.
- Older builds and their state are no longer accommodated. A stored owner
  object signed by a passkey without user verification makes the access
  store corrupt like any invalid signature. A direct link no longer carries
  a `proto` field in its transport-offer; a peer of another direct link
  protocol is refused at the handshake (DIRECT-VERSION-REFUSED). Without
  the peer's uid, role election waits for presence instead of guessing (CLI
  and browser). An invitation without its `v2:` prefix is refused. The PAKE
  ceremony no longer advertises `handoff`: every peer runs the
  make-before-break promotion. A shell bootstrap answer without its `sshd`
  report is refused. The did-you-mean for renamed commands (`recv`, `pair`,
  `identity`, `invite`) and the hidden legacy enrolment path are gone, and
  fields the current build always writes are required when files are read.
- `setup` no longer moves an old config into the access store and no longer
  turns advertised routes into grants. `expose` and `unexpose` write the
  access store, or refuse before saving anything when there is none.
- `TUNLION_DIRECT_STREAMS` is gone: a file streams over its link's one
  transport. Striping over parallel connections gained about 1% and could
  end a file short.
- `devices vouch` is removed: your devices already meet through the mesh.

### Routes and exit nodes by grant, from any device
- A home network or an exit node is now one owner grant, made from any of
  your devices: `tunlion grant phone route:192.168.1.0/24 --on studio`, or
  `tunlion grant` at a terminal with no words, which asks who and what and
  offers each forwarding device's networks and its exit node as rows.
- `advertise-routes` and `accept-routes` are removed. A router serves
  exactly the prefixes live owner grants name it for, while it can forward
  (Linux, kernel TUN) and is on that network; a revoke, an expiry or a move
  off the network withdraws them. A receiver installs a route only on an
  owner-signed grant, and judges it again when grants or its own networks
  change, so a grant or revoke takes effect without a reconnect.
- A route grant is never signed with the router's own device key. An exit
  route (0.0.0.0/0 or ::/0) needs rank 2 or more (a passkey, Touch ID or
  the recovery phrase), says it carries all traffic, and its question
  defaults to no. A new exit grant for a device replaces the one it held,
  in the same owner proof.
- Each device announces signed facts: the networks it is on, with their
  interface, and whether it can forward. They help the owner pick a
  router; they grant nothing. `devices --json` lists each router's networks
  and its advertised and installed routes.
- A new `exit-node` setting picks the exit node in use: `granted` (the
  default), `none`, or a granted router by name. With two granted and none
  named, none is in use. `tunlion status` says which exit node is in use.
- A route that overlaps a network the receiving device is on is refused
  there, with the reason. Exit route carve-outs fall through to the
  main table, so a granted LAN route and the device's own networks still
  win, and a device with no default gateway gets its exit route.
- A Mac can use an exit node: all internet traffic goes to it (IPv6 too
  when the exit serves it), while tunlion's own connections, your LAN and
  the private ranges keep the ordinary path. A lost or revoked exit falls
  back to the ordinary route. An exit reached at an address the Mac cannot
  keep off the tunnel (100.64.0.0/10, another overlay, or IPv6 ULA while
  IPv6 is captured) is refused with the reason. Refresh the network helper
  once for it: `tunlion up --install` (the helper then allows exit nodes).
- tunlion keeps its own connections off an exit route by marking its
  sockets where they are made (Linux: a socket mark and a rule ahead of the
  exit table; macOS: its sockets are bound to the physical interface while
  an exit is in use), instead of keeping a list of server addresses. Any
  link to the exit node will do, WebRTC and relayed included. Linux reads the rules and
  routes that are installed on every pass, so a killed daemon's exit routes
  are found and removed. The Linux exit is IPv4 only (an IPv6-only exit is
  refused, and IPv6 keeps its own path). An exit is refused, in one line,
  where tunlion's own sockets cannot be kept off it (Linux without
  CAP_NET_ADMIN, macOS without a physical interface).
- `set exit-node` takes effect in the running daemon at once on macOS and
  Windows too; before, the daemon kept the previous exit node until it
  noticed the file.
- `status` says an exit node is in use only while its routes are
  installed, on every platform (it used to name the chosen one even where
  the route was ignored).

### Asking for a route or an exit node
- A device that cannot give owner proof asks the owner instead of failing:
  `tunlion grant <this device> route:<cidr> --on <router>` offers to file a
  signed request at a terminal, files it with `--yes`, or exits 4 and says
  how to ask. `set exit-node <router>` offers the same ask when no exit
  grant through that router is held.
- `tunlion requests` lists these signed requests ("phone asks to use
  studio's network 192.168.1.0/24", "phone asks to use studio as exit
  node") with what approving does. `requests approve <id>` signs the
  owner's answer (an exit at rank 2, defaulting to no); `requests deny <id>`
  declines, or withdraws your own. `requests --json` fills
  `access_requests`.
- Only the owner approves the use of a router's network; the router's own
  key may decline but is never an approval. Before, the router's key could
  answer its own network into a grant.

### Desktop app
- Let someone in is a page: the four ways in (a new device of yours, a
  device of yours with nobody at it, another person, someone who asks
  later), what each gets, and the codes, invitation files and join keys
  still open, with Cancel, Withdraw or Revoke. Show code makes the code it
  shows, for the access and length picked. Make a code no longer needs a
  name: the joiner keeps its own.
- Networks and exit nodes: a router's page lists the networks it is on and
  who the rules let use each, and its exit node grants with Revoke. A
  device page offers Use for another device's network or exit node, or Ask
  owner when this device cannot give owner proof. Settings has an Exit node
  row. A request to use a network or an exit node shows as the owner's
  card.
- Waiting group changes show on the Groups page with Confirm and Discard.
  Revoke on a rule asks first, with Cancel the default; End now on a
  device acts at once and offers Undo.
- Make a join key says before the click what this device will ask (the
  owner's phone, then Touch ID), and a key that is not made says why.
- A device link opened while the window is already open shows that device
  in the open window, however the link started the app; before, a second
  start could not hand its link over.
- Every change on the Rules and Groups pages, and End now, reaches the
  person at the window: it asks for owner proof there (your phone, then
  Touch ID, Windows Hello or the OS password), and queues only where none
  of them is reachable. Before, End now on the primary device queued
  "Waiting for your primary device to confirm" with nothing to confirm it.
- End now and Extend write a device's new access and the end of its old
  access as one change, all of it or none, even across a power loss. Undo
  brings back only what End ended on this device, never a grant the owner
  ended.
- An offline device's page says when it was last seen and what is known
  about why. Each line of Who can do what here opens to the devices and
  rules behind it.
- Opening the window again brings the running one to the front instead of
  replacing it and losing a code in progress. A window that ends with an
  error says so in a notification.
- On macOS the app shows one Dock tile, and the login item follows the copy
  of the app that runs.
- Every command follows the tray's current choice of tunlion, so two
  windows no longer show different rules.
- Fixed: Create a group closed a moment after it opened; a closed rule
  composer, rename or group change left text behind; `--on @all` and
  `--on @default` were refused as account names.

### Android app
- New screens for owner approvals, networks, a router's page and its users,
  grants, and Let someone in. Home drops the Files row.
- The phone reads and answers signed requests, including route and exit
  node asks, and keeps its exit node choice across restarts.
- A phone joins under its device name from Android's settings (else its
  model), shown first in the name field and editable, on every kind of
  join. Before, a code join from a phone with no recorded name joined as a
  key-derived name such as `device-557a`; such a phone now proposes its
  device name instead.
- Sheets (the exit node picker and the rest) reach the bottom of the screen
  instead of stopping above the navigation bar with the page showing under
  it.
- The phone no longer tries to read the kernel's route and neighbour tables
  every 5 s (Android denies them; each try only logged a denial).
- The VPN offers and routes only an exit node whose default routes the
  route decision installed. Before, choosing a device with no exit grant
  sent all phone traffic into a tunnel that carried none of it. A device
  that cannot be chosen is listed with the reason.

### Telemetry and STUN
- Connection diagnostics are on by default, in the CLI, the desktop app and
  the browser app, the same way the Google STUN server is. `tunlion setup`
  at a terminal asks (default yes); join, pairing codes and setup without a
  terminal do not ask. Turn them off with `tunlion set telemetry off`, the
  desktop app's Settings, or the browser's Devices toggle. The local
  diagnostics log is kept.
- An existing install that never stored `telemetry` starts sending
  diagnostics after this upgrade unless you turn them off.
- A failed connection's diagnostic reason is a fixed code (`link-refused`,
  `signaling-ended`, `send-ended`), never the error's words, so a refusal
  that names a device does not reach the report.
- The STUN list is your setting (`stun`, default
  `stun:stun.l.google.com:19302`; `none` turns STUN off and keeps the
  relays). The server no longer hands out a STUN server, only relays.
  List settings take `+item` and `-item` (after `--`).
- Setup asks about both once at a terminal. `doctor` shows the STUN list,
  and the desktop Settings page has the diagnostics switch and the list.
- [PRIVACY.md](PRIVACY.md) says what the hosted servers see and keep.

### Owner keys
- On a Mac with the chip, setup makes the primary device's owner key a
  Touch ID key in the Secure Enclave, in the same ceremony, with no owner
  key file beside it. Elsewhere `--primary-device` keeps its rank-1 file
  key and setup says no hardware key was made.
- One rule decides which keys may add an owner key: a signer of at least
  its rank, the recovery phrase only at the start. `pending confirm --json`
  without `--yes` asks for the phone, then Touch ID, and signs at rank 2
  only.
- An owner action is signed only after a person confirms it in that run:
  at the terminal, with `--primary-device`, in the desktop window's join
  question, with the recovery phrase, at an OS or security key prompt, or
  on the phone.
- Inside a remote exec, shell or web shell served by tunlion, owner actions
  are refused, also with a terminal, `--yes`, `--primary-device` or the
  phrase. Each command says so in one sentence; most say "Owner actions are
  not taken from a remote session; approve on one of your devices.", and
  join keys and lockdown off keep their own. This guards against approving
  from the wrong place; code running as your account can get around it, as
  it can read the owner key file. A program started in such a session and
  used later at the device itself (tmux, screen) is not refused.
- On a primary device whose owner key no prompt can reach (a Linux
  primary), a queued owner action is confirmed there: the CLI says to run
  `tunlion pending confirm`, the queued `--json` answer carries it as
  `confirm_here`, and the desktop window offers "Approve in a terminal"
  instead of waiting for the primary.

### Fixes
- macOS: `tunlion up --install --system` no longer installs a root
  LaunchDaemon. That daemon ran as root with root's config directory, a
  different identity from your user service. It now refuses before asking for
  your password: `tunlion up --install` is all a Mac needs, and the network
  helper it offers gives the kernel overlay. `up --install` and `uninstall`
  remove a LaunchDaemon an earlier `--system` left, or say what to run.
- A relayed link whose TURN server stops answering is noticed on the next
  send, not about ten seconds later, and is redialled at once instead of at
  the next warm-hold tick (relay gate R5).
- A silent WebRTC link is rebuilt when its path is lost, instead of sitting
  down for minutes where direct cannot work. A dying relay leg no longer
  starts an hour's direct cooldown.
- Revoking access ends a forward on that link: the refusal is no longer
  dropped while the link it came on is still held. A removed device learns
  it was removed on the first link back, whoever carries the notice.
- A mount right after a link moves to a direct path waits for the identity
  proof instead of being refused.
- A device that was removed and joins again gets its name back without a
  suffix. Two renames within one second keep the last one on every device.
- Grants reach a member whose link moved from WebRTC to direct QUIC; before,
  both ends could stay silent.
- `remove` no longer lists a linked device among those that get the change
  later.
- Removal plans and Undo count a revoke only from someone with a say over
  the grant.
- A refused stranger is backed off instead of redialled on every refusal.
- Local discovery offers and dials only addresses on shared networks, never
  a docker, veth, VM or overlay address that repeats across hosts.
- `tunlion doctor`'s overlay row reports the running daemon's mode, not the
  doctor process's own rights.
- `tunlion reset` on a device with an owner credential says only what this
  device knows, under its mesh name.
- A browser guest whose temporary session ended lands on Home and is told
  so.
- The desktop release build is smaller (the Linux popover drops about
  1.4 MB).

### More changes and fixes
- `tunlion ssh` works to every device the daemon can reach: it used to
  report "the daemon holds no link" for a device whose answer carried no
  ssh host keys, and now says plainly when the device runs no sshd (on a
  Mac, Remote Login is off) and to use `tunlion shell`. ssh, `nc`,
  `forward` and a mount wait for a link that is still coming up, as `exec`
  and `shell` do, including right after the daemon starts. A device with no
  kernel overlay no longer waits 10 s on the system resolver first, and the
  name line names the device instead of printing its key twice.
- End now on a device's page ends that device's files, folders, shell and
  service access here, including access it got from a pairing code, and
  says so by name. Extend is offered only where the end can move: it keeps
  a shell's accounts and a service's name, and the new end is the one the
  rules will enforce (a temporary member's access never outlasts its
  membership). Routes and exit nodes stay the owner's to end with
  `tunlion revoke`.
- Windows desktop: the kernel overlay runs through the tunlion overlay
  service, installed once with one administrator approval for the Windows
  account that installs it. The desktop installer offers it, `tunlion up
  --install` offers it, and `tunlion uninstall` removes it; the daemon keeps
  running as you. The installer ships the signed Wintun driver DLL. An
  elevated tunlion inside the user's profile refuses the overlay and says
  why, and without the overlay devices are reached through tunlion's own
  commands. The installer puts tunlion on the command line by default
  (`/NOPATH` opts out, an update keeps the earlier choice) with `tl` beside
  it. The hints no longer send Windows users to `up --install --system`.
- `tl` comes with the desktop app wherever it puts tunlion on the command
  line: `/usr/bin/tl` from the .deb and .rpm when the name is free,
  `~/.local/bin/tl` on macOS and for the AppImage.
- Groups can be deleted: `tunlion group <g> delete` (`--preview` shows who
  loses what) and "Delete group" on a group's page in the desktop app. One
  owner-approved change takes every member out and revokes every rule that
  names the group, and says which, including devices whose membership has
  ended, so renewing one does not bring the group back; the name is free
  to use again. `@default` and `@all` cannot be deleted,
  and a group a join key still admits devices into is refused until the key
  is revoked. `tunlion groups` now lists only groups that something holds
  (a member, an open join key or a rule), so a group emptied of members and
  rules is gone.
- A device's name is the one the owner signed, everywhere: `tunlion set name
  <name>` (and the desktop's rename) on one of your devices is a signed
  rename that asks for owner proof, as `tunlion devices rename` does, and
  every device picks it up. Without a terminal it asks through your phone or
  Touch ID, or queues for `tunlion pending confirm` when neither is here; a
  key in a file never signs it unattended. `TUNLION_NAME` names a device only
  until the owner has named it. The desktop shows a new name at once.
- `tunlion owner list --json` says whether an owner key on this device can
  sign here (`owner_key_here`: a key file here, or this Mac's Touch ID key
  with its helper installed), and the desktop shows Fleet and join keys from
  that answer. A Mac whose owner key is only its Touch ID key now gets them.
  The CLI, the desktop, the phone and owner requests all ask one question
  for it, and `owner list --json` adds `own_device_refused`: why `add --for
  device` would refuse here, or null. The desktop's My own new device shows
  the code's sentence or that refusal, never a guess.
- `tunlion devices`, the desktop and the phone list each device under the
  same section from one reading of its facts. A device the owner removed is
  not listed at all.
- `forward` and the SOCKS proxy reach every device `exec` reaches; from a
  device that joined with a key they said "no known device named" one that
  `exec` reached.
- Two devices that joined through keys of different groups reach each other
  when an owner grant names both; without such a grant, groups stay hidden
  from each other.
- Access that ended (End now, a revoke or an expiry) is said in one
  sentence everywhere (`exec`, `shell`, and a live shell on both ends),
  naming the device as your devices list shows it, instead of "not granted"
  with a key and four lines of remedies. Rules, history, requests and the
  desktop's ask card name devices the same way, and requests stay filed
  under the asking device's address.
- Temporary access made with `--expires` (`tunlion add --allow shell
  --expires 30m`) ends at the time asked, counted from when the code is
  made. Before, the 10-minute claim window was added, so a 30m code read
  "for 40 min more" in the browser. The browser's card states the time
  from the signed end.
- `tunlion ssh` dials on its own only when the daemon holds no usable link
  to the device (none, or one that did not answer the ssh bootstrap within
  12 s, which the daemon then drops), or when no daemon runs. A refusal, the
  daemon's own no, or a daemon that runs and does not answer is reported
  instead of being tried around.
- Shell requests for another account are checked the same way on every
  platform.
- Stopping a share always takes effect.
- Each IPv4 overlay address is used for one device. `status` and `doctor`
  say when a device's IPv4 overlay address is kept by another device.
- A history report shorter than the chain a device already holds for a peer
  is no longer called tampering; only a contradiction in the chain itself
  is. A real cut still shows as a fork as soon as the device writes again.
- State this build cannot read (written by an older release, or damaged)
  is refused in one sentence that names the fix: `up` does not start and
  every command that reads this device's state (all but `down`, `reset`,
  `restart`, `update`, `uninstall`, `backup`, `config`, `demo`, `skill`,
  `doctor` with no device, and the ones that only print help or logs)
  says "the state on
  this device was written by an older release or is damaged, and this
  build cannot read it: run `tunlion down`, then `tunlion reset`, then
  `tunlion setup` (or `tunlion join <code>`)" and exits 9. `doctor` lists
  it with the state file problems. Before, a daemon ran on such state,
  closed links to devices nobody revoked as "device revoked", and told
  those devices they were revoked. A store another program holds locked is
  busy, never unreadable.
- `tunlion update` refuses a release that cannot read the state this build
  reads, before it replaces anything, so the daemon it restarts does not
  refuse to start.
- A .deb or .rpm upgrade asks the same question after it installs (a
  package cannot refuse before): when the new version cannot read the state
  a running daemon reads, it says not to restart that daemon, which keeps
  running the previous binary.
- A daemon that cannot read its access store while it runs still refuses
  every link and joiner and ends live shells, but no longer tells a peer
  it was revoked, refuses a joiner as "frozen or removed", or ends a live
  shell as revoked, on any path: only a device the owner removed or froze
  is told so.
- A link whose heartbeat answers while the channel sessions ride has
  carried nothing from its peer for 20 s is no longer Up: it is given up and
  dialled again. After a Mac woke on a new network, its shell reattached
  every 2.5 s and `exec` failed for minutes on a link both ends called Up.
- A control message larger than a peer accepts (256 KiB) is refused by the
  sender on a direct link too, instead of ending the link at the peer (and
  again each time it came back). Access gossip packs objects by size as well
  as count, so a message of large objects always fits.
- `setup` on a Mac says why no Touch ID key was made: this build carries no
  Touch ID helper, the helper is not installed beside tunlion, or it is not
  the one this build was made with. It no longer says the Mac has no Touch
  ID chip when it never looked. `--json` names the cause in
  `no_hardware_key` (`no_helper_in_build`, `helper_missing`,
  `helper_not_pinned`, `not_mac`; `no_person` as before).
- Direct connections use one UDP port per device, 47822 by default (setting
  `direct-port`: `auto` or 1-65535, applied when the daemon restarts; the
  desktop app lists it under Settings, Advanced). A host behind a firewall
  opens that one port for UDP (on Linux with ufw: `sudo ufw allow 47822/udp`)
  and devices reach it directly instead of through the relay; before, every direct attempt took
  a new random port no rule could name. If another program holds the port,
  the daemon uses a random one and its log and `tunlion doctor` say so.
  When a link falls back to the relay although the other device has a
  public address that never answered, the log and `tunlion reach` say that
  it may be blocking incoming UDP and which port to open there. The direct
  link protocol changed (its auth tags name both devices);
  a device on an older build links to it only through the relay until both
  are updated.
- Builds say which versions they speak and read, and refuse by version.
  The direct link protocol is one number (now 5: `filament-direct/5`), the
  ALPN and the transport-offer's `"v"` are derived from it, and a device
  whose offer states another version is not dialed directly: it is refused
  in one sentence that names the device and both versions, instead of a
  silent failed handshake, and the two link over WebRTC instead. The saved state carries its format (`format`
  in the access store's local state); a build refuses state a newer one
  wrote, by version. `tunlion --version` ends with
  `tunlion-versions: state <oldest>-<newest> link <n>;`, and `tunlion
  update` reads that stamp from the download and compares it with this
  device's state before installing, instead of running the new build.
  A new CI job runs two daemons of different builds (the PR head against the
  last release and the previous commit) through pairing, exec and a send.

### Known issues
- A phone you just paired from the desktop window is listed under "Show N
  offline" until you turn tunlion on in the phone app.
- A temporary member (a device a join key admitted as temporary) may not be
  offered as an exit node; your own devices work, however they joined.

## [0.9.9] - 2026-12-27

### Do not install 0.9.8
- 0.9.8 could not open the access store an older build wrote. A device
  that updated to 0.9.8 refused its whole store, dropped off the mesh and
  knew none of its devices by name. 0.9.9 opens the store an older build
  wrote. If you installed 0.9.8, install 0.9.9 over it.
- A join key made before 0.9.8 is in a shape this build no longer reads,
  so it and the joins made with it are left out when the store opens. A
  device that joined with a key made before 0.9.8 must rejoin with a new
  key.
- A store that cannot be opened is now read once per change, not by every
  reader, so a broken store no longer stalls the daemon for seconds.

## [0.9.8] - 2026-12-27

### Update every device together
- This release changes the direct-link protocol. A device on 0.9.8 and a
  device on an earlier build do not hold a direct link with each other;
  update the CLI, the desktop app and the Android app on all of your
  devices, then restart their daemons.

### Your devices link to each other directly
- Every member of a mesh now derives the same fleet secret from the mesh
  itself, so your devices meet each other and hold direct QUIC links
  between their daemons instead of staying on WebRTC. Only enrolled
  members take the secret, and holding it admits nothing without the
  device key's proof.
- `reach` names what carries a link: a direct QUIC link or a WebRTC link,
  not only its network route.

### Sessions and paths
- A link is one session with paths under it: a direct path and a warm
  relay path ride the same connection, and a path that goes quiet,
  changes address or has its relay allocation rotated is changed under
  the session instead of ending it.
- A session is never ended by idleness. A CLI session that goes silent is
  paused and shows as unreachable until it answers again.
- When a better path replaces an old one, the old path closes only after
  every session stream on it (exec, forward, shell, mount, sync, a warm
  send) has finished and both ends have read each other's last data. A
  large transfer that switched from the relay to a direct path could
  previously arrive cut short.
- A direct path that keeps failing early is struck and cooled down, and the
  link uses WebRTC meanwhile instead of redialling in a loop.

### Slow and lossy paths
- On a lossy WebRTC path, retransmission timers back off to at most 3
  seconds, round-trip estimates no longer count retransmitted data, and the
  send buffer accounting cannot lose a low-water signal. A link at high
  packet loss now slows down instead of going silent for tens of seconds.
- A writer waiting for room on a busy WebRTC channel no longer stalls when
  the room appears without a signal, which could hang an exec reply.
- A served exec ending no longer writes to disk on the link's own thread,
  so a slow disk does not delay the last output of other sessions.

### Joining and access
- A join with a key that no reachable device holds gives up within its
  stated time and says so, and names the device that holds the key when it
  was seen but could not be reached.
- Pairing over a forced WebRTC fallback on macOS keeps the messages that
  arrive before the pairing is confirmed, instead of dropping them.
- After the members agree on the access state, gossip sends only what
  changed.
- Traffic is counted under the sending device's key, so a device's own
  traffic is never mistaken for an outsider's when its link is renamed.

## [0.9.7] - 2026-12-25

### Links on slow and busy paths
- Data on a direct link rides its own stream beneath control traffic, so a
  large transfer or a big `exec` output no longer delays other commands,
  acknowledgements or keepalives on the same link. On a WebRTC link, bulk
  data takes at most half of the send queue, so control and keepalive
  traffic always find room.
- A slow path that keeps answering stays up. A link is judged by how long
  ago the other device last answered, however late the answer, and a link
  whose connection is still open is no longer torn down and rebuilt over
  the same path.
- `exec` waits for answers in proportion to the link's measured round trip,
  so it works over very slow links. An `exec` whose output did not all
  arrive now fails and says how much was missing, instead of reporting the
  remote exit status as success.
- `exec` to a device in your mesh says why the daemon declined the request,
  instead of claiming it holds no link.

### Reconnecting and cleanup
- After a network partition heals, a device probes for a direct path beside
  a link that has not connected yet and switches to it at once, instead of
  waiting out the connect timeout.
- When a direct connection wins, the WebRTC attempt it beat is closed on
  both ends, and a replaced path is retired without holding up the new
  link. Ended links release their sockets right away, which lowers idle
  CPU and open file use on a busy mesh.
- A daemon whose signaling connection is replaced continues the same
  session, so other devices stop seeing and dialling its old session.
- A device that left is no longer redialled, and a link that never proved
  its peer is ended instead of being held until shutdown.

### Devices and pairing
- `tunlion add` that fails because the other device refused the link says
  why (for example a version mismatch), instead of saying the other device
  disconnected.
- A removed device that comes back is refused the same way on every path,
  and is named under the device name it claimed.
- Security fix in link identity handling.

### macOS
- The network helper's socket is held by launchd, so the daemon connects
  even while the helper is being restarted, and notices at once when a
  helper session ends.
- If the helper was not ready when the daemon started, the kernel overlay
  opens as soon as the helper comes up, with its addresses, routes and
  names, instead of staying off until the daemon restarts.
- Device name registration is judged from what the system reports, so a
  DNS outage no longer marks working names as failed.
- Background services are unloaded before they are loaded again, so an
  update or restart no longer trips over a copy that was still loaded.

### Status
- An overlay that started but has no working endpoint is no longer
  reported as ready.

## [0.9.6] - 2026-12-21

### Desktop app
- First public release of the tunlion desktop app for Linux, Windows and
  macOS. It puts the tray icon, popover and window beside the tunlion CLI:
  see your devices and their routes, answer requests, make pairing codes and
  join keys, send files, and lock down or manage your own devices. It starts
  or attaches to the tunlion daemon, includes the same tunlion CLI, and
  updates itself with signed updates.
- Linux packages are .deb, .rpm and AppImage. Windows has a per-user
  installer. macOS has installers for Apple Silicon and Intel. The macOS app
  is ad-hoc signed and the Windows app is unsigned for now; the install notes
  explain how to open them.
- Lost or stolen... (freeze) and Remove... are on each device's card and in
  its menu. The app asks for owner approval through your phone, Touch ID or
  your OS password before the action runs.

### Android app
- Every CLI release now includes a signed Android APK, tunlion-android.apk,
  with its SHA-256 checksum, built from the same commit as the CLI archives.
- One join field for codes, links and invitations. Join by code, invitation
  file or join key, and an own-device join asks for your consent before it
  takes effect.
- The phone shows your device list and owner actions: remove, freeze and
  unfreeze a device, and revoke a grant. Approval requests appear wherever
  you are in the app, and the phone tells you when an approval cannot reach
  it.
- A device asking to be one of yours can be confirmed from the phone. The
  invite screen takes the code expiry from the server instead of the phone's
  clock.
- Android can now run as a system-wide VPN. While availability is on, the
  phone routes your mesh addresses through tunlion, and device names resolve
  in any app. Other names keep using the phone's normal DNS.
- Choose an exit node on the phone to send internet traffic through one of
  your devices, and turn it off to remove that route. Android asks for VPN
  permission the first time, shows a persistent notification while the VPN
  is on, and works with always-on VPN. Tunlion's own links and DNS requests
  stay outside the VPN so they never loop through the tunnel.

### Browser
- Link status in the browser now reflects whether a link is alive when you
  look at it, instead of showing an old verdict.

### CLI
- The join key (formerly auth key) is one concept for any device that joins
  your mesh with a key: `tunlion join-key create`, `tunlion join-key revoke`
  and `tunlion join-keys`, with `--join-key` and `--join-key-file` on `up`,
  and `TUNLION_JOIN_KEY`. The old names are gone.
- A join key can add one of your own devices. At a terminal, `up` with a key
  asks "One of my devices" or "Temporary". An own device waits for your
  approval in `tunlion requests`; `tunlion requests approve <id>` takes the
  number the device shows and your owner proof, asking your phone first when
  you have one. A decline or an hour without an answer leaves it temporary.
- New `tunlion ssh <device>` runs your own ssh client over tunlion, and
  `tunlion nc <device> <port>` is the ProxyCommand form for ssh configs.
  They replace `shell --ssh` and `forward --stdio`.
- New `tunlion restart` stops and starts the running daemon in the same mode
  and waits for the new process to serve.
- Renamed devices keep their owner-signed name on every surface, and devices
  joined by key show the name they chose.
- Adding one of your own devices locally now records it under the new key
  too, so when the device that first admitted it is removed, the remaining
  device keeps its membership and still answers join keys.
- Removing, revoking or freezing a device now takes effect immediately on the
  running daemon. Removing a device also retires the owner credentials it
  held. Frozen and removed devices are no longer redialled. A device that
  knows it was removed lists no devices from that mesh and keeps only its own
  pairings.
- Direct connections try hole punching by default, so more links connect
  directly instead of through the relay. Active sends move onto a newly
  available direct path without being cut, and recover when a direct
  connection is replaced.
- The overlay uses the kernel TUN device when your platform and permissions
  allow it, and `tunlion up` offers the one-time permission on macOS and
  Linux. Declining or running without a terminal keeps the userspace overlay.
  On Linux, device names are registered with systemd-resolved, and restarting
  releases old tunnel addresses and routes before creating new ones.
- Shell sessions reattach after a dropped connection and resume from where
  they left off. Requests for `exec`, shell and send wait for a link that is
  still being established instead of failing early, and duplicate links to
  the same device are resolved to one.
- Refusals say what to do next with the same words across the CLI, browser,
  desktop and Android. A send whose bytes all left but whose confirmation did
  not arrive now says delivery was not confirmed and the receiver may have
  the file, instead of calling the receiver unreachable.
- Device listings and owner actions respond faster on a mesh with a long
  access history. When another tunlion process is writing the device list,
  commands now say tunlion is busy instead of claiming the device is unknown.

## [0.9.4] - 2026-11-13

### Added

- Running commands, terminals and SSH on your other devices now goes through
  one shared access decision, so the command line and the background service
  agree on who may do what.
- Android app: the phone loads the shared core directly for its identity and
  for sending and receiving with a code. Showing each device's access and
  removing devices from the phone arrive with the device lifecycle update.

### Changed

- `tunlion revoke <device> shell` now also ends that device's SSH session if
  one is already open, not just new ones. Terminals and remote commands
  already stopped when their permission was withdrawn.
- `tunlion up --shell` lets devices you paired with directly run commands,
  once their pairing is verified, including devices paired without a
  certificate. It does not let in other devices in your fleet, devices you
  never paired, a device whose shell access you denied or whose certificate
  you revoked, or a device whose identity has not been confirmed. On Linux
  and macOS it still needs `--i-know` or `--shell-user`.

### Fixed

- A transfer to a device that had just reconnected no longer fails after a
  20 second wait for its identity.
- A direct connection offer that arrived before the connection was ready is
  no longer lost.
- When terminal access is withdrawn, the open terminal now closes with an
  error that says access was revoked, and the device can still receive files.
- `--remember` is no longer lost when the connection switches to a direct path
  in the middle of pairing.
- A file whose delivery confirmation was lost is confirmed again instead of
  being stored a second time.

## [0.9.3] - 2026-10-30

### Added

- `tunlion set` with no arguments at a terminal opens a settings menu: groups,
  each setting's value and where it comes from, and the right control for its
  kind (toggle, picker, checklist, ordered list, checked text). Changes apply
  to a running background service as `set <key> <value>` does. Piped, with
  `--json` or `--no-interactive`, `set` behaves exactly as before.
- CI and other short-lived machines can join as ephemeral runners
  (`tunlion add --for runner`): reachable by name, listed under EPHEMERAL,
  never shown on your other devices, with a certificate that ends with the
  lease (`TUNLION_LEASE`, 6 hours by default). The owner removes a runner when
  its lease ends, after 15 minutes offline, or when it runs `tunlion down`.
- crates.io: `cargo install --locked tunlion`.
- Paired devices and fleet siblings on the same network find each other
  directly: presence beacons carry no device name or key, the existing
  authenticated handshake still decides who the peer is, and the address is
  remembered and retried on later links beside signaling. `tunlion doctor`
  shows the `lan` row and `--json` carries it. `tunlion set network.transports
  direct,relay` turns discovery off; `tunlion set network.lan-skip
  eth1,10.20.0.0/16` opts interfaces out.

### Changed

- Pairing a browser through `tunlion add`, "Another device I own", now ends
  with one line saying a browser cannot join your fleet, and exits 0 when the
  pairing itself worked.
- `devices forget`, `revoke` and `demote --to cut` print one short line per
  device (what happened, links closed, how long the key stays refused)
  instead of two paragraphs. `--json` and exit codes are unchanged.
- Device names in printed commands are quoted for the shell, apostrophes
  included.
- Your other devices drop entries for devices whose certificate expired or
  that the owner no longer lists.

### Fixed

- A remembered browser sending to a CLI device no longer waits 60 s and fails
  with "no peer connected": the link kept the device's pairing binding when a
  browser's channel replaced the direct attempt.
- `tunlion shell` (and exec) from one of your devices to another that has not
  granted it shell is refused within about 2 s, naming the
  `tunlion grant <device> shell` to run, instead of timing out after 45 s.
- A forgotten device is always told "not recognized", never "device revoked",
  whatever the timing.
- Two control messages sent at the same moment over a data channel could
  arrive glued together and be dropped, making a shell or service open time
  out after 10 s. Writes on a channel now go one at a time, with a bound.
- The web app: a name already used by another remembered device no longer
  deletes that device; a device connected but not yet remembered on its side
  shows online; same-network pairing no longer fails with "That code didn't
  work" when the joining side re-entered the room.

## [0.9.2] - 2026-10-30

### Added

- You can now see and withdraw the invitations you handed out.
  `tunlion devices` lists every invitation that can still be claimed under
  INVITATIONS: who it was made for, what kind (your device, a person, a
  runner), what it allows, uses left out of its total, when it expires and
  when it was made. `tunlion devices --json` carries the same list as
  `data.invitations`, and the dashboard shows it under Codes and invitations.
  Used-up, withdrawn and expired invitations are not listed.
- `tunlion add --withdraw <name>` withdraws an invitation, so nobody can join
  with it again, even if the file leaked and it has uses or time left. It
  applies at once (a running receiver refuses the next claim, including one
  already in progress) and lasts across restarts. Devices that already joined
  with it keep their access, and the command names them with the way to cut
  one off (`tunlion demote <device> --to cut`). Run `tunlion add --withdraw`
  at a terminal to pick one, choose an invitation in the `tunlion promote`
  picker, use "Withdraw an invitation" under More, or press Withdraw on the
  dashboard. Someone claiming a withdrawn invitation is told the owner
  withdrew it; a 0.9.1 joiner sees `enrollment denied: the owner withdrew
  this invitation`.
- Devices certified by your owner key now reach each other without pairing.
  `tunlion reach <device>` works between two of your devices that were each
  added to your mesh but never paired with each other, over the link their
  background services form on their certificates. Shell, exec, forward and
  mount between them follow the target device's grants, as before.
- `tunlion promote` / `tunlion demote`: one ladder for what a device may do
  (cut off, paired, your device, your device + shell; for someone else's
  device: files, files + your shared folder, + shell). One step at a time or
  `--to <rung>`, `--json`, the exact undo command after every move, and an
  interactive picker at a terminal (also under More, and on the dashboard's
  device page).
- `tunlion grant <device> <capability> --on <other-device>` on your owner
  device gives one of your devices `transfer`, `shell` or `mount` on another of
  your devices. It is signed with your owner key, delivered to that device, and
  stops applying if your owner device stays offline for 15 minutes.
  `tunlion revoke <device> <capability> --on <other-device>` withdraws it. A
  `revoke` made on the device itself still wins.
- `tunlion set fleet.owner_grants off|files|all` on each device decides what
  such an owner grant may give there: `files` (the default) applies transfer
  and mount but never shell, `all` also applies shell, `off` ignores owner
  grants entirely. It is set on the device only; nothing over the network
  changes it, and narrowing it applies at once.
- `tunlion add` for a device you own is one step: the owner side says what the
  device will become before you confirm, the joining side says what it became,
  and nothing silently ends up as someone else's device. Device names are
  normalized like hostnames (`a-z`, `0-9`, `-`) and found case-insensitively.
  The guided `tunlion join` code prompt turns spaces into dashes as you type.
- The CLI relays over TURN on TCP and on TLS port 443 when UDP is blocked, as
  the browser already did, so a CLI behind a UDP-blocking firewall still
  connects.

### Changed

- Two of your devices that were never paired with each other can send each
  other files with no grant, and nothing else: shell, forward and mount between
  them need a grant. `tunlion devices` lists them as "your device".
- A grant made on your owner device is no longer copied onto your other devices
  as if it were their own. Use `grant --on` for that.
- Removed `revoke --certificate`, `devices revoke` and `devices restore`:
  `tunlion demote <device> --to cut` and `tunlion promote <device>` replace
  them. `grant` / `revoke <device> <capability>` stay for single capabilities.
- `devices vouch` introduces only between two of your own certified devices;
  for anyone else it names the code pairing their person has to accept. A
  daemon now ignores an introduction from a device that is not its own
  owner's.
- A transfer by code starts sooner across networks: the authenticated link
  carries the file while the direct QUIC path comes up, instead of waiting for
  it. A peer on 0.9.1 keeps the old behaviour.
- A send ends as soon as the receiver confirms every file, instead of waiting
  up to a second for the network to acknowledge its last packet.
- Pages see each other faster after a load or reload, and a reload no longer
  makes other devices see this one leave and come back.
- `tunlion exec` and `tunlion shell` start from the environment a new login of
  that account gets (as sshd does), not from the background service's own
  environment, so a tool installed after the service started is found. On
  Windows the default shell is PowerShell, starting in your profile folder.
- `tunlion update` says how to restart a background service that is still
  running the old binary, matched to how it was started, on Windows too.
  `status` and `down` keep recognising that service after the update.
- Installer and CLI output no longer use em dashes.

### Fixed

- A code ceremony message lost on the network is sent again until the next
  step is seen, so a cross-network code transfer no longer sits at
  "authenticating..." for 60 s or fails with "confirmation arrived before key
  exchange".
- A code pairing delivers each side's certificate reliably: it is sent again
  until the other side confirms it, and if it never arrives both sides fail
  and say why, instead of reporting success with the device left uncertified
  ("needs review"). A peer on 0.9.1 keeps the old behaviour.
- `tunlion join <code>` no longer drops out of the creator's room right after
  claiming the code (a race most often seen on Windows).
- A browser tab restored from the back/forward cache reconnects on both
  transports, and a closed tab leaves the other devices at once.
- A browser that dies without closing its tab (killed renderer, phone OS
  kill) on the long-polling transport disappears from other devices in
  seconds instead of about 85 s, and a briefly unreachable peer shows "away,
  back soon".
- `tunlion exec <device> -- tunlion status` reports the device's running
  background service instead of "not running" when that service uses a custom
  config directory.
- `up --shell-only <device>` is honoured when that device reaches it over the
  background service's existing link, not only over a fresh one.
- Windows: the native overlay adapter gets its IPv4 address (it fell back to a
  169.254 address before), `tunlion down` stops the background service,
  `up --detach` no longer hangs a pipe, and `expose`, `status` and `init`
  report the real state.
- Windows: `install.ps1` installs over a running `tunlion.exe` and restarts the
  background service it stopped.
- Behind a proxy that inspects TLS, signaling now trusts the same certificates
  as tunlion's other connections: the operating system's trust store, plus
  `SSL_CERT_FILE` / `SSL_CERT_DIR`. Previously only the built-in Mozilla roots
  were trusted there, so commands failed even with your company's CA installed.
  An untrusted server certificate is now reported as such, with its own exit
  code 13 (`tls_certificate` under `--json`) and in `tunlion doctor`, instead
  of "Can't reach the tunlion server (no internet or DNS?)".

### Security

- Removing a pairing no longer leaves its secret in `devices.json.bak`.
- Revoking a device on your owner device now cuts it off from your other
  devices too. Previously only the owner refused it; your other devices kept
  their links to it and still exchanged files with it. Each device now follows
  the owner's signed device list and closes the link within seconds of
  receiving it, and a device whose certificate has expired loses its links the
  same way.

## [0.9.1] - 2026-10-26

### Added

- `tunlion dashboard`: a page for the device it runs on, opened in your browser.
  It lists devices and people with their access and end dates, creates pairing
  codes (with a QR code) and invitations from templates, grants and removes
  access, cuts devices off (with Undo), and shows pending requests, an exposure
  view and history. It listens on localhost only, signs in with a one-time
  secret in the link, checks Host and Origin on every request, refuses other
  local users, and closes when the background service stops.
- `tunlion demo`: an offline guided tour of ten common tasks. You type each
  command (or press Enter) and see what it does; nothing touches the network or
  your identity. `--auto` plays it without input.
- `tunlion skill install` (and `show`, `uninstall`): installs an agent skill
  file that lists the exact command for each task and what each exit code means.
- Shells survive a dropped connection: the session reattaches on the new link
  and only the output you missed is replayed, in the CLI and in the browser
  ("reconnecting" while it happens). A detached shell is kept for up to 10
  minutes, never past the device's access, and ends at once on revoke or expiry.
  `TUNLION_SHELL_SESSION=<name>` picks a named detached shell back up from the
  same device.
- The web app has the new design: one code box, a devices list with buttons only
  for access you have, a full-screen shell on phones with a key bar, light and
  dark themes, keyboard access throughout, and links that carry the code after
  `#` so it never reaches a server.
- `join <file>` accepts an invitation file; the guided menu has
  "I have a code or an invitation".

### Changed

- CLI output uses the new palette, readable on light and dark terminals, with a
  waiting animation; piped output is always plain text.
- The default server is `api.tunlion.autumated.com`.
- Exit codes are distinct and documented in every command's help: 2 usage,
  3 unknown device, 4 denied, 6 unreachable, 7 network, 8 partial, 9 not set up,
  130 interrupted (including Ctrl-C at a prompt), 143 terminated.
- `ephemeral` is removed; use `join <file>`.

### Fixed

- The browser works with the CLI again: receiving by code, pairing and the web
  shell had been broken since late July (a handshake check, link promotion and
  the message header had drifted). Codes made in the browser can be claimed from
  the CLI.
- The web app no longer reloads itself on a first visit, which lost a code from
  the link and could interrupt whatever the visitor was doing.
- Several code transfers can run at once from one machine.
- Joining no longer hangs when both sides wait for the other to speak first.
- `receive` in a terminal returns as soon as the files are in.
- A missing invitation file is reported as missing.
- Direct links report their route as "direct".
- The daemon closes its links when it exits.

- The web shell no longer waits out the direct-QUIC budget before connecting. A
  browser cannot answer a QUIC `transport-offer`, but the acceptor treated it
  like a CLI peer and suppressed the WebRTC offer until the direct attempt
  expired (5s plus the fallback tick), which the web client showed as
  "connecting". The browser now sends `{type:"transport-hint",direct:false}`
  before any SDP; the CLI cancels/skips the direct ladder for that peer and
  answers WebRTC immediately. CLI peers carry no hint, so direct-first is
  unchanged for them.
- **Windows sync file receiving is enabled with handle-relative confinement.**
  The previous fail-closed path is gone. A received file is staged in a
  `.part` created relative to a chain of pinned directory HANDLEs (every
  component opened with `FILE_OPEN_REPARSE_POINT` and refused if it is a
  junction/symlink). The admitted root is opened ONCE at admission, with
  `FILE_OPEN_REPARSE_POINT` and a volume-serial/file-index check, and the
  staging parent HANDLE is retained through finalization; neither is ever
  reopened by path. The open staging HANDLE is committed with
  `NtSetInformationFile(FILE_RENAME_INFORMATION, RootDirectory=pinned parent)`.
  Root/parent renames and junction swaps fail closed (the handles are opened
  without `FILE_SHARE_DELETE`), and a destination symlink/junction is replaced
  as a name and never followed. This covers receive/staging/finalization only:
  sync delete remains on the existing path-based `delete_within` rule. Filesystems that cannot express the replace return the named
  "Windows sync finalization is not supported on this filesystem" error. Unix
  receive behavior is unchanged.

- The first command typed into `tunlion shell` before the remote prompt appears
  now runs when Enter is pressed. Input typed ahead is captured while the local
  terminal is still in cooked mode, where Enter arrives as LF; a Windows ConPTY
  shell (PowerShell/PSReadLine) treats LF as a new line in the edit buffer
  rather than a submit, so the command sat behind a `>>` continuation prompt and
  its output only appeared, out of order, after a later command. Typeahead now
  restores the CR a raw terminal sends. Piped stdin and raw-mode keystrokes are
  unchanged, including a deliberate Ctrl-J to a remote TUI. With a tty stdin
  and a piped stdout (where raw mode is never entered) the same restoration
  applies for the whole session, and a CRLF split across reads stays one Enter.

### Security

- Invitation end times are enforced on every path: commands, shells, forwards,
  mounts, transfers, mesh traffic and renewal. A session that is open when the
  invitation ends is cut, and every later attempt is refused.

### Breaking

- **tunlion no longer shares anything local with filament.** Both tools can be
  installed on one machine, so every local name is now tunlion's own, with no
  fallback to the old one:
  - environment variables: every `FILAMENT_*` the CLI reads is now `TUNLION_*`
    (`TUNLION_CONFIG_DIR`, `TUNLION_SERVER`, `TUNLION_L2`, ...);
  - config dir: `~/.config/tunlion` (and the platform equivalents); the
    `filament` dir is never read, written or migrated;
  - default drop dir: `~/Tunlion`, even when `~/Filament` exists;
  - OS service names: systemd unit `tunlion.service`, launchd label
    `autumated.tunlion`, Windows autostart `Tunlion`, SCM service `tunlion`,
    firewall rule `Tunlion QUIC`, sudoers drop-in `/etc/sudoers.d/tunlion`;
  - on-disk markers: `tunlion-managed` authorized_keys blocks, the
    `# Added by tunlion ...` sshd_config blocks, `/etc/ssh/tunlion_ca.pub`,
    `/etc/ssh/tunlion_principals`, the `tunlion-mesh` /etc/hosts block and the
    `tunlion-<peer>` ssh host alias;
  - network interfaces: `tunlion0` (overlay) and `tunlion-wg` (WireGuard).
  - installers: `install.sh`, the Homebrew formula and the npm package no
    longer create a `filament` command or fall back to pre-rename assets.

  Wire formats (signing domains, ALPN, invite and recovery prefixes, the
  signaling server URL) are unchanged.

- `filament-transport` removes the process-global correctness hooks
  `hooks::set_settings_get_str`, `hooks::set_raw_membership` and
  `hooks::set_config_path` together with their getters. Pass an explicit
  `TransportContext` to the transport config/discovery APIs instead; its DNS
  cache path defaults to `None`, never the current directory. The shared
  diagnostic hooks (`trace`, `debug`, `say`, `critical`) remain process-wide.

## [0.8.5] - 2026-08-08

### Breaking

- **The command surface got its one deliberate break.** The 0.8.3 collapse
  fixed the connect verbs; this round fixes the serve and tunnel verbs, the
  help surface, and three prompts that asked before they knew. Two names moved,
  and both removed forms teach with a did-you-mean rather than an alias:

  ```
  receive --background   ->  up --install
  reach <device>:<port>   ->  forward <device>:<port>
  ```

  `receive --background` was a second name for `up --install` (literally the
  same call), created because `up` was hidden from help. `up` is now visible,
  so the alias has no reason to exist. `reach` was both a probe and a tunnel
  depending on whether a `:port` was present; `forward` is now the one tunnel
  verb (accepting `<device>:<port>`, with `--socks` and the proxy flags), and
  `reach` is the probe only.

### Changed

- **The help surface is one source of truth.** The banner's COMMANDS list is
  now checked against clap's actual visibility by a test, so a command that
  works but is invisible, or one that is listed but hidden, cannot drift. The
  functional command set (up, down, reset, forward, reach, expose, status,
  addr, doctor, grant, revoke, requests) is visible; config, update,
  completions, man, mint, backup, ephemeral, depart, and set stay deliberately
  hidden.
- **`add --for` takes a name.** A bare word that is not the literal
  `device`/`person` is treated as a device name and selects device-kind; the
  literals still work for scripts.
- **`send` validates the file before asking anything else.** A typo at the
  "what do you want to send" prompt now costs one re-prompt, not two questions
  and a raw syscall error.
- **`send` no longer asks local-vs-code.** The question was unanswerable at ask
  time (you cannot know whether anyone is nearby until you wait). The sender
  mints a shareable code immediately. The full escalation (watch local AND
  mint a code, whoever arrives first wins) needs the sender reachable in two
  rendezvous points, a transport change, and is flagged rather than pushed
  through.
- **A machine-wide Windows service is refused until it can work.** `sc create`
  on a plain console program can never start (exit 1053); the path now errors
  with that explanation. The per-user autostart (the default) is unaffected.

## [0.8.4] - 2026-08-08

### Breaking

- **Invitation tokens are 184 characters, down from 780.** The old token was
  serialized as JSON with hex-encoded binary fields and then base64-encoded,
  so roughly three quarters of it was encoding rather than content. It is now
  a compact binary form: the same signature, the same enrollment key, an
  8-byte issuer fingerprint that selects which owner key to check (the
  signature is what binds), and packed capability, expiry, budget and reuse
  fields. The enrollment channel derives from the fingerprint, so a joiner
  holding only the token can subscribe without the full owner key.

  The invitation QR now fits an 80-column terminal (68 columns, down from 104)
  **and** carries stronger error correction than before. The QR was never
  independently oversized; it was a faithful rendering of an oversized token,
  and the error-correction level had been lowered to buy back space. Fixing
  the payload made that unnecessary.

  **Invitations minted before 0.8.4 cannot be claimed.** They are refused with
  a message saying so rather than failing to parse. Mint a new one with
  `tunlion add --for`.

### Fixed

- **Windows: setting up background receive now actually starts receiving.**
  `tunlion receive --background` installed the autostart entry and reported
  success, but started nothing. The entry only fires at logon, so the receiver
  stayed down, `tunlion status` correctly said "not running", and an
  invitation minted on that machine could never be claimed: the joining device
  waited and then failed with `enrollment timed out after 60s`. Three commands
  each behaved correctly on their own and the product could not pair.

  The receiver is now started immediately as well as registered for logon,
  which is what `systemctl --user enable --now` and a bootstrapped LaunchAgent
  already did on the other platforms. The message says "receiving now, and at
  every logon" rather than describing only the part that happens later.

- **Your inbox is no longer relative to the directory you ran tunlion from.**
  On Windows the inbox resolved to `.\Tunlion` and the fleet share root to
  `.\filament-share`, because four call sites read the `HOME` environment
  variable directly. Windows does not set `HOME`, so each fell back to the
  current directory. Received files landed wherever the command happened to be
  invoked, and the receiver started at logon disagreed with the CLI about where
  the inbox was.

  All four now use the platform helper that was already present and already
  correct (`%USERPROFILE%` on Windows). The fleet share root matters most: it
  is the directory a same-owner device may mount read-only without an explicit
  grant, and a trust boundary that moves with the working directory is not one
  anyone can reason about. A test now fails the build if `HOME` is read outside
  a Unix-only path, so this class cannot return quietly.

- **Windows devices are no longer all called "cli".** The default device name
  was built from `USER` and `/etc/hostname`, neither of which exists on
  Windows, so every machine was offered the same meaningless fallback. Windows
  now uses its own username and computer name. The settings help no longer
  promises a default the platform cannot produce.

- **The join screen is readable and lets you name the device.** It printed the
  expiry as a raw Unix timestamp on the one screen where a person decides
  whether to accept a grant, and offered no way to set the device name, so a
  device joined under whatever default it had. It now shows a formatted expiry
  and prompts for a name, as `init` does.

- **A failed install no longer suggests a command that cannot work.** After a
  successful per-user install, a note recommended `tunlion up --install-system`
  for a machine-wide service. That path registers a plain executable as a
  Windows service, which can never start, so following the advice turned a
  working install into a failure. The note is gone until a real service entry
  point exists.

### Security

- **An invitation's secret half no longer travels to the device verifying it.**
  While shortening the token, the enrollment payload briefly carried the
  enrollment private key to the verifier, because the token form and the wire
  form were the same structure. That would have made the possession proof
  decorative, since anyone holding the payload could produce it, and would
  have exposed a reusable invitation's secret on every claim. It was caught in
  review and never shipped in a release.

  The two forms are now distinct: the token given to the joining device carries
  the secret, and the payload sent to the verifier carries only the derived
  public key. The signature covers the public key, so the verifier can check
  everything it needs without ever seeing the secret, and a device that parses
  a payload holds a zeroed secret field and cannot mint a possession proof.
  Four tests assert the properties directly, including that an intercepted
  payload cannot be replayed by whoever intercepted it.
## [0.8.3] - 2026-08-08

### Breaking

- **The command surface changed twice in one week, and we are telling you why.**
  0.8.0 shipped three verbs for connecting a device: `add`, `invite`, and
  `join`. The person who designed them could not work out which to use,
  standing in front of the QR code the command had just printed. Three
  verbs with illegible boundaries are a worse product than one verb with a
  clear split, and we would rather break the surface once more before anyone
  depends on it than defend a confusing shape for a year.

  The surface now has TWO roles, not three:

  - **MINT** is `tunlion add`. It prints a code (the other device claims it
    with `add <code>`) or, with `add --for <device|person>`, a bounded
    invitation (the other device claims it with `join`).
  - **CLAIM** is `add <code>` (a pairing code) or `join` (a bounded
    invitation).

  `invite` is gone. The bare verb errors with a did-you-mean to `add --for`,
  not an alias: an alias silently works, a did-you-mean refuses and teaches.
  The pairing protocol and the capability ceiling are unchanged; only the
  surface over them moved.

## [0.8.2] - 2026-08-08

### Fixed

- **Windows: no more "repaired permissions" on every command.** Every
  invocation, including `--version` and `--help`, began with
  `tunlion: repaired permissions on 4 sensitive config path(s)`. Nothing was
  being repaired. The Windows arm of the check reasserted the owner-only ACL
  and reported a repair unconditionally, so the number was simply how many
  sensitive files existed.

  The sweep is a migration: files this version writes already get the right
  ACL when created, and the sweep exists only to catch files from older
  releases. It now runs once, records a version stamp, and is skipped
  entirely after that. A security-flavoured message printed on every command
  is worse than useless, because a real permissions problem would have been
  invisible inside noise the tool had always emitted.

- **Windows: a failed install no longer reports success.** Setting up
  background receive printed `installed as a system service (autostart at
  boot)` immediately after Windows had refused to start the service. Neither
  half was true. Exit statuses are now checked, so a failure is reported as
  one, and `sc` output is captured instead of leaking raw `[SC]` text.

- **Creating an invitation no longer requires a running receiver.** `invite`
  refused to mint unless the background receiver was already up, and sent the
  user to a command that could not succeed on Windows, so one broken installer
  disabled the whole flow. Minting an invitation is a local act: it produces a
  bounded key. The receiver matters when someone claims it. `invite` now mints
  and arms the receiver when it can, with a note when it cannot. The
  precondition is also no longer checked after the interactive prompt, so the
  flow cannot ask a question and then discard the answer.

- **The pairing screen says to keep the window open.** `add` and `invite`
  printed a code and a QR without mentioning that the command must keep
  running until the other device claims it. Leaving the screen cancelled the
  pairing with `Error: interrupted` and no explanation.

## [0.8.1] - 2026-08-08

### Fixed

- **Windows: setting up background receive no longer fails for a normal user.**
  Answering yes to "Stay available in the background?" in the first-run wizard
  aborted with `schtasks failed: ERROR: Access is denied.` for any account
  without administrator rights, which is the default. No UAC prompt appeared,
  because the code that raises one could not run.

  Three things were wrong. `is_elevated()` returned true unconditionally on
  Windows, on the assumption that its only caller was an already-elevated
  re-launch; it is also the first, non-elevated call, so the elevation path was
  unreachable. The advertised fallback to a user-level autostart dispatched to
  the same function as the system install, so it retried the operation that had
  just failed and reported the same error. And the task was created in the
  Task Scheduler root, which requires administrator rights.

  Background receive is now a per-user autostart
  (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`) that needs no
  elevation, matching what Linux and macOS already did with a systemd user
  service and a LaunchAgent. Starting your own receiver when you log in is not
  an administrative act. A machine-wide service that starts before login is
  still available through `--install-system`, and that path now genuinely
  elevates: `is_elevated()` reads the process token instead of assuming.

  The `[SC] OpenSCManager FAILED 5` line printed alongside the error came from
  an unconditional `sc delete` during cleanup. It now runs only when elevated,
  so an ordinary uninstall is quiet.

  Found by running the wizard on Windows as a non-administrator, which nothing
  had done before.

## [0.8.0] - 2026-08-07

### Breaking

- **The command surface is a clean break.** `identity`, `pair`, and `recv`
  are gone. The commands are `id`, `add`, and `receive`; the old names error
  with a did-you-mean to the renamed verb. The audience meets the product
  afresh, so there are no compatibility aliases.

### Security

- **Revocation binds for a first typed-code transfer once the sender's
  identity resolves, on both transports.**
  A revoked device that reconnects through a freshly minted code was authorized
  until its identity resolved, because shadow mode never issued the identity
  challenge and the first offer was decided before the DirectReady challenge.
  In earlier releases revocation did not bind on any transport; 0.8.0 makes it
  bind on the direct path and the WebRTC/relay path alike. The receiver issues
  the possession challenge in both modes for a typed-code link (at DirectReady
  on the direct path and at PAKE confirm, re-issued at ChannelReady when the
  transport arrives late, on the WebRTC path) and holds the first offer until
  the sender's identity resolves, so the gate's absolute denial of a durably
  revoked device fires before any bytes land. The bound is explicit: a peer
  whose identity resolves is decided with it (revoked denied, legitimate
  accepted); a peer whose identity ceremony does NOT complete within the hold
  window (a slow fallback link or a lost challenge) is decided by the normal
  gate. Peers too old to run the encrypted handshake abort earlier with an
  update message and never reach this hold; peers that can run the handshake,
  including 0.7.7 senders, answer the possession challenge and resolve within
  the window on a functioning link. The probe that found the window stays
  permanently: it goes quiet only when the ordering is fixed.


- **Revoking a device now actually denies it.** `tunlion revoke <name>
  --certificate` cut fleet auto-trust and nothing else. Two separate paths kept
  authorizing a revoked device:

  - an **explicit grant** for the attempted action authorized independently of
    revocation. Grants are how the deliberate tier is reached (shell,
    write-mount, out-of-scope reach), so revocation failed hardest for the
    devices holding the most authority.
  - in the **default (shadow) mode**, which is what ships, the decision falls
    through to a caller-supplied `legacy_allowed` that never saw the revocation
    at all. This was not gated behind `FILAMENT_CAP_AUTHORITATIVE`; it applied
    with no flag set.

  Revocation is now an absolute denial evaluated before any grant is consulted,
  in both modes.

  **Neither of those two defects exposed anything** in the sense of an attacker
  gaining access they did not have: both failed to *withdraw* authorization
  rather than conferring it. What was wrong is that a revocation you performed
  did less than its message said.

  **Introduced in 0.7.7, with certificate revocation itself.** Earlier releases
  have no `revoke --certificate` and are unaffected: you cannot have a defect in
  revocation in a release that has no revocation.

  The one residual this fix left open, a revoked device completing a *first*
  operation over a freshly typed pairing code before its identity resolved, is
  closed by "Revocation binds before the first typed-code transfer" in this same
  release. Both halves shipped together, so no release ever carried the absolute
  denial without the ordering fix.

  Both messages that described the old behaviour are corrected. The pre-action
  warning no longer claims revocation removes access "entirely", and the success
  line names the capability gate rather than "fleet access".

### Added

- **Recoverable identity.** `tunlion init` creates your identity from a
  random 12-word BIP39 recovery phrase. The identity is committed only after
  you prove you wrote the phrase down (a word transcription check); `id
  recover` restores the same identity from the phrase on another device.
  Recovery phrases and invitation secrets are written only to owner-only
  files or a terminal, never to argv, logs, or stdout.
- **Bounded invitations.** `tunlion invite` mints a key with a capability
  ceiling and a lifetime; `tunlion join` claims it and becomes a delegated
  device whose ceiling is persisted in one record and restored on reconnect.
  A re-joining device gets the NEW key's bounds, never a wider inherited set;
  a lapsed device revives, a revoked one does not.
- **Device lifecycle.** A joined device has an effective deadline (the
  earliest of its cert expiry, its offline budget, and its absolute stop),
  named in `devices` output. Idle-but-connected devices do not decay
  (liveness is observed, not traffic-driven). Past-deadline devices are
  marked `lapsed` and kept as evidence. `devices revoke`/`restore` durably
  revokes: the marker survives cert renewal and overrides any standing grant.
  `tunlion depart` signs and announces a goodbye; it is advisory, never
  load-bearing.
- **Ephemeral enrollment.** An ephemeral auth key admits a device in memory
  only, gone at restart; a persistent key writes the durable record. The
  device validates the ack against the key's persistence choice.
- **Guided flows.** Bare `tunlion` on a terminal opens a picker; every
  file, mount, and identity flow shows a review screen naming the exact
  replay command. Mounts default to read-only with an explicit
  `--read-write`; the remote side still enforces its share root and grant.

### Fixed

- **A device that was never revoked is no longer treated as revoked.**
  `device_cert_revoked` returned "revoked" for four conditions, three correctly
  fail-closed and one not: a **known** device record carrying no `certRevoked`
  field. Nothing writes that field except an explicit revoke, so every device
  enrolled normally read as revoked. Under `FILAMENT_CAP_AUTHORITATIVE=1` that
  made fleet auto-trust (the same-owner recognition added in 0.7.4)
  unreachable for every existing device. An unknown device, an unreadable store
  and unparseable JSON still fail closed.

- **An unidentified peer is no longer treated as a revoked one.** The gate
  derived its revocation input as "no device identity ⇒ revoked". Harmless while
  that only cut fleet auto-trust; once revocation became an absolute denial it
  would have refused every peer before its identity resolved, breaking transfers
  outright. The unknown-*device* case remains fail-closed where that judgement
  belongs.

- **Releases no longer publish stray repository files as assets.** The release
  job began checking out the repository in 0.7.7 so notes could be generated from
  this changelog, which put the working tree where two `tunlion-*` globs could
  match it. `cli-v0.7.7` consequently shipped three unrelated repository
  documents (`filament-status-2026-06-14.md`,
  `filament-update-2026-06-14b.md` and
  `filament-webshell-redesign-2026-06-15.md`, all ordinary session records) as
  release assets and attested them in `SHA256SUMS`. Artifacts are now assembled
  in a dedicated directory that the globs are scoped to, and a check refuses to
  publish unless the asset set is exactly the four platform archives plus
  `SHA256SUMS`. `cli-v0.7.7` is not regenerated: its manifest and its assets
  agree with each other, and rewriting a published checksum file would break that.

### Removed

- **The cone-NAT gate is retired**, along with its STUN fixture. Its hole-punch
  assertion had never passed on any NAT topology, only on the no-NAT control,
  so it had no positive control **under NAT** and could not discriminate there.
  Separately, its "cone" proof measured endpoint-independent *mapping* only;
  cone requires endpoint-independent mapping **and** filtering, and Linux
  `MASQUERADE` is EI mapping with ED filtering, so a correct measurement of one
  property was being read as a claim about another. To be precise about what is
  lost: the transfer assertion **ran and failed** under NAT rather than being
  skipped, so the gate was never silently reporting success; it simply could
  never demonstrate the thing it existed to demonstrate. Cone-NAT traversal was
  not verified before this change and is not verified after it. The mapping probe
  that was correct is kept and still classifies both mapping types.
## [0.7.7] - 2026-08-06

### Security

- **`.part` files are no longer opened through a symlink or directory junction.**
  A junction or symlink planted at the `.part` path was followed when the receiver
  opened it, redirecting the write outside the download directory with the
  authority of the user running tunlion.

  **The affected platforms differ by version. Read the row that applies to you.**

  **Every released version is affected.** The pattern is present in `cli-v0.1.0`,
  the first tag this project ever cut, so there is no unaffected release to
  upgrade sideways to. What changes across versions is which platforms:

  | versions | affected platforms |
  |---|---|
  | **every release through 0.7.1** (0.1.0 onward, stable and beta alike) | **all platforms**, including Linux and macOS |
  | **0.7.2** through 0.7.6 | **Windows only** |

  Through 0.7.1 the receiver opened the `.part` path with a bare
  `OpenOptions::new().write(true).open(&part_path)` and there was no file-type
  check on any platform: no `cfg` split, no helper, no guard. 0.7.2 introduced the
  `safe_resume_part` / `safe_create_part` helpers and fixed the unix arm, which
  fstats the open file descriptor and refuses non-regular files.
  The Windows arm was explicitly deferred in the 0.7.2 and 0.7.3 release notes, and
  the deferral was never closed, so from 0.7.2 to 0.7.6 unix is guarded and Windows
  is not.

  Fixed by opening with `FILE_FLAG_OPEN_REPARSE_POINT` so the link is not followed,
  then rejecting reparse points and non-regular files via
  `GetFileInformationByHandle` on the open handle. Handle-based, so there is no
  TOCTOU window between the check and the use, matching what the unix arm already
  did.

  **Scope, stated plainly.** This is a local issue, not a remote one. An attacker
  must already be able to write into the download directory in order to plant the
  reparse point; a remote sender can influence the `.part` filename but cannot
  create the link. It is not remote code execution. What it is, is a confused
  deputy that converts write access to the download directory into write access
  anywhere the running user can write, which matters most on shared machines and in
  the download-style directories where untrusted content lands.

  Demonstrated rather than inferred: with the fix removed, the helper returns
  `Ok(File)` whose resolved handle path is the outside directory, and one
  regression test that asserts the refusal goes red
  (`win_safe_resume_part_refuses_symlink`). Two did at the time of the finding;
  the second, `win_safe_open_part_refuses_symlink`, was removed along with the
  dead `safe_open_part` helper it exercised, so the difference is a deletion and
  not a regression. Both numbers are recorded because two independent reds were
  stronger evidence that the control discriminated than one is, and that was
  true when the finding was made.

### Fixed

- **Files whose names are not valid UTF-8 can be read through a mount again.**
  Two conversions inside `safe_open_beneath` went through a UTF-8 string on the
  way to the syscall: the Linux `openat2` path and the component walk used on
  other Unix. A name containing a byte like `0xFF` was either refused outright
  or silently emptied, so a file that exists on the server was unreadable, or
  readable as nothing, through the mount. Both now carry the raw bytes to the
  syscall, and interior-NUL validation is unchanged. Lookup and open of a
  non-UTF-8 name are byte-exact.

- **Directory listing through a mount works again.** `ls` and `find` over a
  mount returned `EINVAL` and enumerated nothing, for every filename, not only
  unusual ones. `safe_open_beneath` computed the `openat2` mode as
  `if (flags & (O_CREAT | O_TMPFILE)) != 0 { 0o644 }`, but `O_TMPFILE` is a
  multi-bit constant that CONTAINS `O_DIRECTORY`, so the test was true for every
  directory open. Each one sent a non-zero mode without `O_CREAT`, which
  `openat2` rejects with `EINVAL` exactly as documented. File opens carry no
  `O_DIRECTORY` bit, so they kept working, which is why reading a known path
  succeeded while listing the directory containing it did not. A root-directory
  open also resolved to an empty relative path, which `openat2` rejects
  separately; it is now normalized to `.`.

  Broken in 0.7.3, when this call site moved to `openat2`. It was masked until
  0.7.6 by a NUL-termination bug in the same call that failed earlier with
  `EFAULT`; fixing that in 0.7.6 exposed this one. `cli-v0.6.0` enumerates
  correctly, `cli-v0.7.6` does not.

  The reason this survived four releases is that no test enumerated a mounted
  directory. The one gate that listed anything was the non-UTF-8 name gate, so a
  total enumeration failure could only ever present as a name-encoding problem.
  A gate that lists a plain ASCII directory now exists.

- **The Linux `openat2` path now actually applies `RESOLVE_BENEATH`.** The
  constants were declared as `RESOLVE_BENEATH = 0x02` and
  `RESOLVE_NO_MAGICLINKS = 0x04`; those values are really `NO_MAGICLINKS` and
  `NO_SYMLINKS`. `RESOLVE_BENEATH` was therefore never passed to the kernel from
  0.7.3 through 0.7.6, while a comment on the non-Linux arm stated that Linux was
  relying on it for containment.

  **No release was exposed.** Containment held throughout by other means: peer
  supplied paths are normalized and rejected by a lexical `starts_with(root)`
  guard before the syscall, so no `..` component ever reaches it, and the value
  set by mistake was `NO_SYMLINKS`, which is stricter on symlinks than
  `RESOLVE_BENEATH` is. Every vector `RESOLVE_BENEATH` would have covered was
  covered by something else. This entry records a corrected safety claim, not a
  vulnerability.

  Because the corrected flags are less strict about symlinks by design, the
  `.part` write path now passes `RESOLVE_NO_SYMLINKS` explicitly. A symlink at
  a `.part` path is still refused, including one pointing at a file in the same
  directory, which the flag correction alone would have permitted.

## [0.7.6] - 2026-07-31

`shell` defaults to a native PTY, and file transfers stop spuriously rejecting
perfectly good files.

### Changed

- **`tunlion shell <device>` now opens tunlion's own native PTY by default**
  (the peer must run `up --shell`). Use `tunlion shell <device> --ssh` to run
  your real ssh over the data channel via ProxyCommand as before. The refined PTY
  engine (warm-link reuse, resumable reconnect, single shared stdin reader) is
  unchanged; only which command drives it changed.

### Fixed

- **Transfers no longer spuriously reject good files as "corrupt" (Linux).** The
  intermittent "received all bytes but whole-file checksum FAILED, refusing to
  accept a corrupt file" was never corrupted data: `safe_open_beneath` passed a
  non-NUL-terminated `&str` as the `openat2` pathname, so the kernel read past the
  name into adjacent memory and created the `.part` under a garbage-suffixed
  filename (mode 000). Verification then hashed the clean intended path, found
  nothing, and refused a byte-perfect file. Fixed by NUL-terminating the pathname
  (and setting the file mode only when creating). A cross-machine rig confirms the
  verify-failure rate drops from ~77% / ~89% to 0% on both transports, with the
  received bytes byte-identical to source every time. This was also the cause of
  intermittent `.part` symlink-refusal test flakiness.
- **A single bad `.part` no longer takes down the whole receive session.** A
  leftover `.part` from an interrupted transfer, or a common filename re-offered
  by another peer, made the fresh `O_EXCL` create return `EEXIST`, and that error
  unwound the entire receive loop, killing every other in-flight transfer.
  Restart-from-zero now replaces a stale partial, and a per-file open failure
  declines just that file instead of aborting the loop.
- **Remote file names are stripped of control bytes** before becoming a path, so
  a peer cannot embed a NUL (or other control characters) in an offered filename.

### Internal

- DataChannel now frames the absolute chunk offset like the QUIC transport, the
  reassembly coverage map is written by the writer after the bytes land (not as
  pre-write intent), completion gates on a contiguous byte range, and a contiguity
  guard reports the exact gap on any future regression instead of a bare digest
  mismatch. Concurrent coverage writers use `fetch_max` so a reordered store can
  never regress the received count.

## [0.7.5] - 2026-07-31

The command surface, finished: a clean ~15-verb CLI with no legacy names.

### Changed

- **Legacy commands are deleted, not aliased.** With no external users yet, the old names
  are simply gone (a deleted name errors with a "did you mean" suggestion): `ssh`/`pty` →
  `shell`; `netcat`/`dial` → `reach` (`--socks` for a proxy); `unexpose` → `expose --off`;
  `unmount` → `mount --off`; `cap-status`/`ping` → `status`/`doctor`; `get`/`unset` → `set`
  (`set <key>` shows, `set <key> <val>` sets, `set <key> --unset` clears); `introduce` →
  `devices vouch`; `serve-tun`/`tag-bind` removed. `tunlion --help` now lists exactly the
  real verbs, grouped (Connect / Share / Devices / Identity / Mesh). ~360 lines removed.

## [0.7.4] - 2026-07-31

Command-surface simplification and a genuinely useful `--help`, plus the
same-owner-devices "auto-detect" half of fleet trust.

### Changed

- **`tunlion --help` is now a grouped, curated command reference** (Connect / Share /
  Devices / Identity / Mesh) instead of a flat dump of every subcommand with deprecated
  and canonical names side by side. Each command still has its own `tunlion <cmd> --help`.
- **Simpler verbs:** `tunlion shell <device>` (folds `ssh`/`pty`), `tunlion reach
  <device>:<port>` (folds `netcat`/`dial`; `--socks` for a local proxy), `tunlion devices
  vouch <a> <b>` (folds `introduce`). All 13 old names keep working as deprecation aliases
  with a one-line note to stderr (suppress with `FILAMENT_NO_DEPRECATION=1`), so no
  existing script or muscle memory breaks.

### Added

- **Same-owner device auto-recognition (opt-in enforcement).** A genuine second device of
  your own (same user key, its own device key, your owner-signed cert) now reaches Proven
  and gets scoped auto-trust over direct, relay, AND reconnect, not just at your desk.
  Rig-verified cross-machine on all three paths. Enforcement stays opt-in
  (`FILAMENT_CAP_AUTHORITATIVE=1`).

### Fixed

- The Linux transfer-resume path no longer hangs if a FIFO is planted at the `.part` path
  (`O_NONBLOCK` on open; the non-regular-file refusal still applies).

### Notes

- Still landing (0.7.5): the `mint` wizard, `identity restore/rotate/guardians`,
  `devices promote`, and the `expose --off` / `mount --off` / `status`-absorbing folds.

## [0.7.3] - 2026-07-30

Release-engineering fixes for the 0.7.2 content. 0.7.2's release build failed on Windows
and its crates.io publish failed, so no 0.7.2 binaries or crates shipped; 0.7.3 carries
the same features and actually builds and publishes.

### Fixed

- **Windows build broke on the mount server.** `do_create` used `libc::O_CREAT | O_EXCL`
  without a cfg gate (introduced by the 0.7.2 transfer/mount symlink hardening), which
  does not compile on Windows where `libc` is absent. Gated the POSIX flags to Unix; the
  non-Unix `safe_open_beneath` fallback is used on Windows.
- **crates.io publish of the CLI failed to verify.** `filament-cap` gained new public API
  in this release (fleet-trust: `fleet_auto_trust`, `evaluate_grants_only`,
  `is_scoped_default_action`, and the shared delegated-ceiling helper) but was still
  `0.1.0` on crates.io and got skipped as already-published, so the CLI's publish
  verification built against a `filament-cap` that lacked those functions. Bumped
  `filament-cap` to `0.1.1` and the CLI's dependency pin to match, so the crate
  republishes and the CLI verifies against the API it actually uses.

## [0.7.2] - 2026-07-30 (release build failed on Windows; superseded by 0.7.3)

### Added

- **Fleet trust: the auth-key half: your own devices join with a minted key and
  just work, scoped.** Enroll a device with an ephemeral auth key and it becomes a
  Proven member of your fleet. Within scoped defaults it needs no per-capability
  grant: it can drop files in your inbox and reach the ports you've exposed. Opening
  a shell, writing to a mount, or reaching a port you did NOT expose stays the
  deliberate tier: an explicit grant, every time. Delegated enrollment reaches
  Proven over any transport (direct or relay). (Same-account "your devices find each
  other" auto-detection is not in this release; it is the next slice.)

### Security / Fixed

- **Fleet shell revocation now actually removes the SSH key.** The shell-key
  reconciler used the owner shortcut, so a same-owner (fleet) device was never listed
  as revoked and its managed `authorized_keys` block survived forever after you
  revoked its shell grant: permanent SSH on the one surface that bypasses every
  tunlion gate. It now tracks the grant exactly like an external device: revoke
  shell → key removed. Proven live via a fixed-vs-buggy binary differential.
- **Transfer scope is enforced against the real write target, not asserted.** The
  fleet transfer scope check was a dead binding; it now verifies the landing path is
  within the receiving directory, failing closed to grant-only if the sanitizer or
  the receive directory ever changes.
- **Transfer writes refuse symlinks and non-regular files (Unix).** Received `.part`
  files are created and resumed with symlink/FIFO/device refusal,
  `openat2`/`RESOLVE_BENEATH` on Linux, `O_NOFOLLOW` + a post-open `fstat` on other
  Unix: so a symlink or FIFO planted at the target cannot redirect a write. On
  Windows the resume path is not yet hardened (tracked as a follow-up); this
  protection is Unix-only in 0.7.2.
  [correction 2026-08-04: it was NOT tracked. Nothing followed it up. The
  Windows arm shipped unhardened through 0.7.6 and was found only when a branch
  pushed on 2026-07-31 with no PR was noticed. The parenthetical above is left
  as written because it is what the release said; this note records that it was
  false. See the entry under `[Unreleased]`.]
- **Shared the delegated-principal ceiling and the grant scan** between the two
  authorization paths so they cannot diverge (the recurring "two copies of a
  security check drift apart" bug class).

### Changed

- **Enrollment presence oracle closed in production.** The signaling server now
  handles `channel-goodbye` (unsubscribe without dropping the socket) on the Redis
  path. Deployed and verified live.
- **The mount scoped-default is not shipped yet.** A fleet device does not get an
  automatic read-only mount in this release: it is not drivable end-to-end yet, so
  its scope enforcement has never been exercised. Mount requires an explicit grant.
  It ships, rig-verified, with the same-account auto-detect slice.

### Notes

- Enforcement remains opt-in (`FILAMENT_CAP_AUTHORITATIVE=1`). Fleet auto-trust for
  the scoped defaults works in both shadow and authoritative mode.

## [0.7.1] - 2026-07-29

### Changed

- **Reverted the default-on capability flip: enforcement is opt-in again.** The
  0.7.0 default-on flip was premature. Real same-owner fleets show
  `flip_ready=false` (paired daemons aren't provisioned), so authoritative-by-
  default broke the owner's own ssh/transfer/mount until every capability was
  granted by hand. `cap_authoritative()` now defaults OFF (legacy shadow
  gating); enable enforcement explicitly with `FILAMENT_CAP_AUTHORITATIVE=1`
  (or `true`). Any other value, or leaving it unset, keeps shadow gating. The
  env var is now the opt-in switch, pending same-owner fleet-trust that makes a
  default-on flip safe. Everything else the 0.7.0 flip added (the self-genesis
  header, the restrictive gates, the shell-key reconciler) stays; only the
  default changed. See `docs/cap-flip-checklist.md`.

### Added

- **`tunlion reset`**: a conservative clean slate for the local machine.
  Wipes only tunlion's own state (identity + overlay keys, the paired-device
  store, the capability store, pending consent requests, exposed-service and
  mount records, per-peer + global settings, the managed ssh material) and
  strips the delimited `# BEGIN/END filament-managed <device>` blocks it
  installed in `~/.ssh/authorized_keys`. Your own ssh keys and any lines
  outside those blocks are never touched. Destructive: prompts for
  confirmation (required `-y`/`--yes` from a non-TTY) and refuses while the
  daemon is running (`tunlion down` first). Prints exactly what it removed.

### Fixed

- CLI ergonomics: `tunlion init` now hints `tunlion identity init`;
  `tunlion help` works as an alias for `--help`; `tunlion devices remove <x>`
  now suggests `forget` (the semantic match) instead of clap's `rename`; and
  the Windows managed-key install no longer leaks `icacls`' "Successfully
  processed 1 files" banner to stdout (captured, surfaced only on error).

## [0.7.0] - unreleased

### Changed

- **BREAKING: capability enforcement is now authoritative by default.** Devices
  without a matching grant are denied shell/transfer/mount. Opt out with
  `FILAMENT_CAP_AUTHORITATIVE=0` (shadow mode), which restores the previous
  legacy gating. The environment variable is the rollback: unset (or `=1`)
  keeps enforcement on, `=0`/`=false` turns it off. See
  `docs/cap-flip-checklist.md` for the evidence trail behind the flip.
  **(Reverted in 0.7.1: see above.)**
