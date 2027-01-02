# Overlay kernel mode by default

## Where the decision lives today

There is no single decision. The pieces disagree:

- `recv/dispatch.rs` maps the `l3-mode` setting (`auto`, `kernel`, `userspace`)
  to `L3Mode`. `auto` asks `L3::start_with` to try the kernel TUN and silently
  fall back to the userspace netstack on any error (`crates/filament-peerloop/src/l3/mod.rs`).
- `crates/filament-peerloop/src/l3/tun/{linux,macos,windows,android}.rs` each
  have separate right checks (`have_net_admin`, root or `utun_helper::installed`,
  token elevation, Android always refuses).
- `cli/src/up_logs.rs` only offers the macOS network helper inside the
  `up --install` branch. Plain `up` and `up --detach` never acquire privileges.
- `cli/src/platform/install_service.rs` on Linux writes the system unit with
  `AmbientCapabilities=CAP_NET_ADMIN` and the systemd-resolved polkit rule, but
  the user unit from `up --install` gets neither. `cli/src/tun` maps the
  Linux capability grant (`ensure_net_admin_for_l3`) and `tunlion set tun-addr`
  only calls that grant.
- `cli/src/doctor.rs` reports `overlay USERSPACE` only from the daemon's
  published L3 state, not from a platform/rights decision.

## One decision

Add one pure function in `crates/filament-peerloop/src/l3/tun/mod.rs`:

```rust
overlay_mode(platform, rights, preference) -> L3Mode
```

`platform` is Linux, macOS, Windows, Android or other. `rights` is the kernel
right present now: present, missing with a one-time grant available, or
unavailable. `preference` is auto, explicit kernel, or forced userspace.
Auto returns Kernel when the platform has a kernel backend and the right is
present, otherwise Userspace. Android and unknown platforms never choose
kernel. Explicit userspace and kernel override the default.

Platform modules expose `kernel_rights()` from their existing checks:
Linux `have_net_admin` + `l3_blocker`, macOS root or `utun_helper::installed`,
Windows token elevation, Android unavailable. The daemon's dispatch, `up`,
and `doctor` all call this same function.

## What changes

- Plain `up`, `up --detach` and `up --install` (user tier) prepare the kernel
  privilege before starting/installing the daemon when preference is not
  userspace and `overlay_mode` reports `KernelRights::Missing`.
- On macOS, reuse `platform::network_helper_offer` (`utun_helper::offer`), the
  existing helper install path `up --install` already calls.
- On Linux, reuse `ensure_net_admin_for_l3` (the existing one-time `sudo
  setcap cap_net_admin+eip` grant) and the installer's existing
  `polkit_resolved_rule` / root-file write path so a non-root daemon can
  register names with systemd-resolved. The installer helper is extracted and
  shared with `install_system_service`, not duplicated.
- Linux file capabilities only take effect on the next exec, so plain `up`
  re-executes the same command (minus any consumed join-key argument) once
  after a successful grant. `up --detach` already spawns a fresh process, and
  `up --install` writes a unit that starts fresh.
- Only an interactive consent step is attempted. Declined or no terminal
  leaves the right missing, so `overlay_mode` returns Userspace.
- Doctor's overlay row calls the same decision and prints KERNEL or USERSPACE
  from it. Userspace notes, name hints, the Wintun banner and the NRPT error
  all print `mesh::kernel_overlay_how(platform)`, the one per-platform hint:
  `tunlion up --install` on Linux and macOS; on Windows, which has no service
  (#177), a daemon started as Administrator. See
  [windows-overlay-service.md](windows-overlay-service.md).

No new privileged mechanism is added: only the existing setcap command,
polkit rule write, and macOS helper installer are reused.

## Tests

Unit tests cover every platform and rights combination, including forced
preferences, in `l3::tun`, plus the doctor row using the same decision. The
red test is added before the implementation.
