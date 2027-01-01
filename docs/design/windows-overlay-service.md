# Windows overlay service

Status: built for 0.9.10 (owner decision 2027-01-01). Code:
`crates/filament-peerloop/src/l3/tun/overlay_svc.rs` (protocol, framing,
access rules; pure, tested on every platform), `overlay_svc/shell.rs` (pipe,
account checks, Wintun, both ends), `cli/src/platform/overlay_service.rs`
(SCM entry, install, uninstall, the `up --install` offer),
`desktop/packaging/nsis-hooks.nsh` (the desktop installer's one approval).

## The problem

Every tunlion install on Windows is per user and lives under the profile
(the desktop in `%LOCALAPPDATA%\tunlion`, the CLI installers in
`%LOCALAPPDATA%\Programs\bin` or `%USERPROFILE%\bin`). The tray starts
`tunlion up` as the logged-in user, never elevated. Wintun needs
Administrator to create an adapter and start a session, and the NRPT rules
that give device names need it too. So a standard user's daemon got the
userspace netstack: `doctor` said USERSPACE, `ping <device>` from other
apps did not work, names were not registered.

An elevated daemon cannot simply run from the per-user folder: any program
the user runs can replace tunlion.exe or wintun.dll there and so act as
Administrator. That case is refused (`l3::tun::user_writable_refusal`,
decided by `inside_user_profile` from the process token).

## The design

The macOS network helper's split, on Windows.

| | macOS network helper | Windows overlay service |
|---|---|---|
| runs as | root, launchd LaunchDaemon | LocalSystem, SCM service `tunlion-overlay` |
| binary | root-owned copy in /Library/PrivilegedHelperTools | own copy of tunlion.exe and wintun.dll in `%ProgramFiles%\tunlion-overlay` (administrators-only) |
| installed by | `sudo tunlion utun-helper install` (`up --install` offers it) | `tunlion overlay-service install`, one UAC approval (`up --install` and the desktop installer offer it) |
| serves | one uid, recorded in the plist | one account SID, recorded in the service's command line |
| endpoint | Unix socket, mode 0600, owned by that uid; peer uid checked | named pipe `\\.\pipe\tunlion-overlay`, DACL SYSTEM + that SID; client token SID checked |
| requests | `open`, `addr`, `route add/del`, `dns set/clear`, `exit ...` | the same lines, the same parser and validator |
| device | utun fd handed over (SCM_RIGHTS) | the service owns the Wintun session; packets cross the pipe |
| teardown | connection ends: utun, routes, DNS keys removed | connection ends: NRPT rules removed, adapter closed (Wintun deletes it with its addresses and routes) |

### Who decides what

- `overlay_svc::source_from(elevated, user_writable, service)` is the one
  decision of where a Windows daemon's kernel overlay comes from: its own
  Wintun (elevated, outside the profile), the service (installed for this
  account), refused (elevated inside the profile, no service), or missing.
  `kernel_rights`, `l3_blocker`, `ensure_net_admin_for_l3` and
  `KernelTun::open` all read it (`l3::tun::windows::source`).
- `l3::tun::helper` is the one privileged-helper module both helpers use:
  `parse` and `validate` decide every request, `install_allow_route` an
  install-time allowlist entry, `protocol_note` and `refresh` what the
  person is told about an out-of-date helper, `HELPER_NAME` what it is
  called, and `install_disclosure` what the install prompt says it does.
  `utun_helper` and `overlay_svc` hold only their platform's mechanics
  (`privileged_helper_guard`). The Windows service builds the same `Host`
  facts from the live address table (`GetUnicastIpAddressTable`), routing
  table (`GetIpForwardTable2`), the DNS client's search suffixes and NRPT
  namespaces other than ours, and the public-DNS check of each label.
- `packaging/windows-payload.txt` is the one Windows payload manifest: the
  files every package ships, the files the service copies, the Wintun
  version and pins. `fetch-wintun.ps1`, `check-windows-payload.ps1` (CLI
  zip, Inno), `check-wintun.sh` (desktop) and the service (compiled in)
  read it; `wintun_pin_guard` refuses a pin anywhere else.
- `overlay_svc::parse_options` / `service_args` / `parse_image_path` are the
  service's command line, written at install and read back for staleness.
- `mesh::kernel_overlay_how(Windows)` is the one hint; it now names the
  overlay service.

### Install flow

1. `tunlion up --install` (or the desktop installer's post-install step,
   or `tunlion overlay-service install` by hand) runs as the user. It reads
   the user's SID from its own token and prints exactly what will run as
   SYSTEM (`overlay_service::plan`).
2. On consent it relaunches itself through `ShellExecuteEx("runas")` with
   `overlay-service install --owner-sid <that SID> ...`: the UAC prompt.
   The SID is passed, not re-read, because an over-the-shoulder approval
   runs the elevated copy as the administrator's account.
3. The elevated copy's first act is to hold its own tunlion.exe and the
   wintun.dll beside it with read-only sharing (nobody can write, rename or
   delete them while held) and read both through those handles. The held
   tunlion.exe must be the file the process runs from (its NT path equals
   the image's mapped-file name, which follows a rename), and wintun.dll
   must hash to its pin in `packaging/windows-payload.txt` (the one Windows
   payload manifest, compiled in), the DLL tunlion ships
   (WireGuard LLC's Wintun 0.14.1). Neither is reopened by path. Then it
   stops an existing service and writes those bytes to `%ProgramFiles%\tunlion-overlay` (from the shell's known folder,
   not the environment; a link there is refused; a folder only the service
   uses, so `install.ps1 -AllUsers` and hand copies in `%ProgramFiles%\tunlion`
   are never touched, and uninstall removes only its own files), creates or reconfigures
   the service (automatic start, LocalSystem, restart on failure), starts it
   and waits for RUNNING, which the service reports only once its pipe
   exists.
4. The service's stderr goes to `%ProgramFiles%\tunlion-overlay\overlay-service.log`.

The elevated process loads nothing from the folder it runs from: its
static imports resolve from System32 only (`/DEPENDENTLOADFLAG:0x800`,
`cli/build.rs`), and `overlay-service` sets `SetDefaultDllDirectories
(LOAD_LIBRARY_SEARCH_SYSTEM32)` before anything else. The service loads
wintun.dll by absolute path and checks its hash first. Every program it
runs (`netsh`, `powershell`) is named by its System32 path
(`GetSystemDirectoryW`), never found through PATH.

An install that is not given `--owner-sid` (the desktop installer) never
moves a service that serves another account; only `up --install`, after
saying so, does. Uninstall removes only a service that serves this account
(as Administrator, any), and removes the device-name rules even when the
service was not running.

An update of tunlion does not touch the service. `up --install` and the
desktop installer's `/UPDATE` run `overlay-service install`, which does
nothing when the installed service is this exact build for this account
(same bytes, same protocol, same SID), and otherwise asks for the approval
and replaces it. So the service binary changes only through the elevated
installer. `tunlion uninstall` and the desktop uninstaller remove it, with
one approval.

### Data path

Chosen: the service owns the Wintun session and the packets cross the same
named pipe as the requests, framed: one kind byte (`C` control line, `P`
packet), a big-endian u16 length, the body. Each side has one writer task
that puts control lines first, batches whatever is queued into a 256 KiB
buffered write and flushes when its queues are empty; one reader task
demultiplexes. Packets are bounded queues of 1024 per direction; a full
Wintun send ring drops the packet, as a NIC would.

Why not hand the daemon the session, as macOS hands over the utun fd:
a Wintun session is a pair of rings the driver maps from the process that
called `WintunStartSession` (`TUN_IOCTL_REGISTER_RINGS` on a handle to the
adapter's device, which only administrators may open). There is no
supported way to use it from another process, and re-implementing the ring
protocol against a duplicated device handle would depend on driver
internals. A shared-memory ring between service and daemon would copy the
same bytes once fewer but needs its own synchronisation and a second IPC
object to secure. The pipe is one object, one DACL, one client check, and
its teardown is its close: the simplest thing that is correct. Its cost is
one extra copy and a syscall per batch, not per packet.

Throughput: not measured yet (see "Measured").

### Threat model

Assets: Administrator/SYSTEM on the PC; the machine's routing and DNS;
the user's overlay traffic.

- Who can open the pipe: the DACL (`overlay_svc::pipe_sddl`) grants SYSTEM
  full access and the installing account read/write without
  `FILE_CREATE_PIPE_INSTANCE`; nobody else, not Administrators, not other
  users, not network clients (`reject_remote_clients`). After the client's
  first frame the service impersonates it (`ImpersonateNamedPipeClient`,
  identification level), reads the SID from the thread token, reverts, and
  refuses any other account (`overlay_svc::sid_allowed`). The owner must be
  a user account (`LookupAccountSid` says `SidTypeUser`) at install and at
  every start. A different user cannot connect.
- A malicious program running as the same user can connect, as on macOS
  (any process of that uid can use the helper). It can ask for at most what
  the installer allowed: one adapter with an overlay address, routes inside
  the overlay, RFC 1918, 100.64/10, ULA or the install-time allowlist that
  nothing else on the machine already uses (no default routes, no halves,
  nothing over loopback, link-local or multicast), NRPT rules for at most
  two single labels the public DNS says do not exist. It cannot name an
  interface, a file, a command or a DNS server; every value in every
  command the service runs is a validated address, prefix or label. Exit
  routes are refused outright on Windows until built, even when
  `--allow-exit` was given at install. Such a program could already read
  the daemon's memory and keys, so the service gives it nothing new beyond
  the overlay routes the owner allowed.
- One session at a time: a second connection queues behind the first,
  within its own open deadline, and is refused when that passes. A daemon
  reopening its overlay ends its old session and waits until that pipe is
  closed before it connects again, so the new session waits only for the
  old one's teardown (its name rules and adapter, a few seconds). A
  connection has one 10 s deadline, from connect, to open; whatever it
  sends before does not extend it. Control replies queue at most 64 deep (a
  client that does not read stalls only itself; a request the full queue
  refuses is owed no reply, so later replies keep pairing with their own
  requests), and the log takes at most 16 refusals per session and 4 MB per
  run.
- Pipe squatting: the service creates the first instance with
  `FILE_FLAG_FIRST_PIPE_INSTANCE`, so it fails to start if anything else
  holds the name. Before sending anything the client checks the pipe's
  owner is SYSTEM (`GetSecurityInfo`; the service sets `O:SY`, which no
  standard user can; a standard user may not open the SYSTEM process to ask
  who runs it, measured on a runner) and connects with
  identification-level impersonation only.
- The service never reads tunlion's config, keys, settings or the
  environment beyond what Windows gives a service: `main.rs` routes
  `overlay-service` before any start-up.
- DLL planting: the service loads wintun.dll only from beside its own
  binary in Program Files (or System32, located by `GetSystemDirectoryW`,
  never `%SystemRoot%`), never the CWD or PATH, and holds the file shared
  for reading only from its hash check through the load.
- Fail open: when the connection ends for any reason (daemon stop, crash,
  logoff) the service removes its NRPT rules and closes the adapter; Wintun
  deletes the adapter with its addresses and routes. A service that dies
  outright loses the adapter with its process; its NRPT rules are removed
  when the SCM restarts it. Nothing of ours is left to capture traffic.
  Each registrant's NRPT rules carry its adapter in their comment
  (`tunlion:<adapter>`, `names_svc::nrpt_comment`), so the service removes
  only its own rules, never an elevated daemon's.
- The install step: the elevated copy is the tunlion.exe in the user's
  folder, which a same-user program could have replaced before the approval
  (it is held and checked only once the elevated process runs). This is
  inherent to installing a per-user program's privileged part (the macOS
  helper's `sudo` has the same shape); the UAC prompt names the binary and
  its signature. Until tunlion.exe is Authenticode-signed, the prompt shows
  an unknown publisher, so EVERY approval (the first install and each
  update that changes tunlion.exe) is a moment a same-user program could
  have swapped the binary the administrator approves. wintun.dll is not:
  only the pinned bytes are ever installed or loaded. After install,
  nothing in the user's folder runs elevated.
- Machine-wide overlay (decided, disclosed): the adapter, its routes and
  the NRPT rules are the machine's, so other local accounts' programs reach
  the mesh as the owner's device while the session is up. This is the
  macOS helper's and the Linux service's behaviour too, and `plan()` says
  so before the approval. Per-account filtering is feasible with WFP
  (block at `ALE_AUTH_CONNECT_V4/V6` and `ALE_AUTH_RECV_ACCEPT_V4/V6` on the
  adapter's LUID unless `FWPM_CONDITION_ALE_USER_ID` matches a descriptor
  admitting the owner and SYSTEM), and it is not in this release: it would
  make Windows the only platform with the restriction (the rule belongs to
  all three, decided once), its filters need their own failure tests (a
  dynamic WFP session dies with the service, but ICMP and forwarded
  packets sit at other layers), and no Windows machine was available to
  prove it in this change.
- Private ranges over the default route (decided): `validate` counts
  another interface's routes, addresses and subnets as taken, but not the
  default route. So the owner may route a private range that is reached
  through the default gateway today (say a corporate 10/8) over the mesh;
  that is what subnet routes are for, it is the same on macOS, and `plan()`
  says so. A range on another interface (a LAN subnet, another VPN's
  route) stays refused.

### Tests

- `privileged_helper_guard` and `wintun_pin_guard` (source guards above).
- `overlay_svc::tests`: the source decision (every row), framing (every
  kind byte, the length bounds), account SIDs (well-known and malformed ones
  refused, no SDDL injection), the pipe's SDDL, options and the command
  line round trip, staleness notes, and a table of requests a same-account
  client may and may not make, plus 20 000 generated lines through the
  parser and validator; the manifest's pins and service files; the
  session's own refusals (exit, route removal it did not add); overlap by
  interface index.
- `windows-native-overlay.yml` job `windows-overlay-service`: installs the
  service as Administrator for a standard local user created for the run,
  runs that user's daemon unelevated, and asserts `doctor` says KERNEL, the
  adapter has the overlay addresses, `ping <own device name>` answers over
  the kernel overlay, and the adapter and rules are gone when the daemon
  stops.

### Measured (win-test, Windows Server 2025 runner, 2027-01-01)

With `scripts/windows-overlay-service-acceptance.ps1 -Adapter tlsvc0` (the
box's own tunlion held `tunlion0`):

- `overlay-service install --owner-sid <standard user> --adapter tlsvc0`
  as Administrator: the service ran as LocalSystem from
  `C:\Program Files\tunlion\tunlion.exe` (the folder before it became `tunlion-overlay`) with wintun.dll beside it, and
  logged `serving <sid> on \\.\pipe\tunlion-overlay, adapter tlsvc0`.
- The pipe refused the Administrator account (not the owner).
- The standard user (not in Administrators, batch logon) ran `setup` and
  `up` unelevated. The first run found the daemon userspace: the SCM
  refuses `QueryServiceConfig` to a batch logon, so the daemon did not see
  the service. The installed command line is now read from the service's
  registry key, which every account may read.
- The run after that fix lost the box: the exec link to win-test died
  while the test daemon was starting and win-test was then removed from the
  owner's mesh, so the doctor KERNEL row, the
  adapter addresses, `ping <device>` and teardown were not observed live.
  The CI job proves them: runs 53126005554 and 53127264864 (the code at
  093d3e61d) on fresh windows-latest runners
  passed every check (doctor `overlay KERNEL`; `ping wsvc-a` resolved to
  `wsvc-a.b.<mesh>` and answered 3/3 from its overlay address; adapter and
  rules gone after `down`; service and folder gone after uninstall). The
  first CI runs found two more bugs, both fixed: the daemon identified the
  server by opening its process, which a standard user may not do for a
  SYSTEM service (it now reads the pipe's owner), and the offer bypassed the
  held-sources install path.

### Not built

- Exit nodes through the service (`exit ...` is parsed and validated, then
  refused with `EXIT_NOT_BUILT`).
- A tray menu item to install the service later; `tunlion up --install`
  does it.
- A throughput measurement of the pipe data path.
- WFP per-account filtering (see the threat model).
- Authenticode signing of tunlion.exe.
