# Windows kernel overlay for a non-admin desktop user (design, not built)

## What happens today

- The desktop installer (NSIS, per user, no elevation) puts tunlion.exe,
  wintun.dll and tl.cmd in `%LOCALAPPDATA%\tunlion`. The tray starts
  `tunlion up` as the logged-in user and never elevates
  (`desktop/common/src/lib.rs`, `desktop/tray/src/app.rs`).
- Wintun needs Administrator to create the adapter and open a session. The
  overlay decision (`mesh::overlay_mode`) reads token elevation as the kernel
  right (`l3::tun::windows::kernel_rights`). A standard user's daemon (medium
  integrity, or an admin's filtered UAC token) has no right, so `auto` picks
  the userspace netstack: `doctor` says USERSPACE, devices are reachable only
  through tunlion's own commands, and `ping <device>` from other apps does
  not work. Device names (NRPT rules) also need Administrator, so they are
  not registered.
- `up --install` on Windows is an HKCU Run entry (per user, not elevated).
  `up --install --system` is refused: tunlion has no Windows service
  protocol (`platform/service.rs`, #177).
- What works now: a daemon started as Administrator
  (`tunlion down`, then `tunlion up --detach` in an Administrator terminal).
  It creates `tunlion0`, registers names, and the tray attaches to it. It
  does not survive logoff or reboot. Every hint says this, from
  `mesh::kernel_overlay_how`.

Measured on a Windows Server 2025 runner (0.9.10, wintun 0.14.1 beside
tunlion.exe): an elevated daemon reports `overlay KERNEL`, `names
system-wide`, and `ping <own name>` answers over `tunlion0`. The same binary
under a token without the Administrators group reports `overlay DOWN refused:
create Wintun adapter 'tunlion0': Failed to create adapter`.

## Smallest design that closes it

One privileged piece, no new protocol: an overlay helper service that owns
only the Wintun adapter, the same split the macOS network helper already has
(`utun_helper`: a root helper hands the user daemon a utun fd over a socket).

1. `tunlion-overlay-svc`: tunlion.exe run as a Windows service (LocalSystem,
   SCM protocol via `windows-service`), installed once by an elevated
   installer step (`up --install --system`, or the NSIS installer with a
   one-time UAC prompt). Its only job: create/open `tunlion0`, set the
   addresses, routes and NRPT rules it is told, and pump packets.
2. The user daemon talks to it over a named pipe whose DACL admits only the
   installing user's SID. Messages: open(addr v4/v6, mtu), routes(set),
   names(set), close. Packets cross the same pipe (or a second one), like the
   macOS helper's fd handoff. The daemon keeps all identity, keys and policy;
   the service never sees a peer key.
3. `kernel_rights()` on Windows becomes Present when the service answers a
   version ping, exactly as macOS reads `utun_helper::installed`.
   `kernel_overlay_how(Windows)` then names the one install step.

Not built here: it adds a privileged process and a new IPC boundary, which
needs the coordinator's approval and its own security review.
