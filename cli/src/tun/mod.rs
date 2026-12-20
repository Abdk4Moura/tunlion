//! CLI shim for the L3 TUN/netstack backends.
//!
//! The implementation moved to `filament-peerloop::l3::tun` (the library that
//! owns the overlay data plane). This module keeps every existing
//! `crate::tun::...` call site resolving to the same item; there is no second
//! copy here.
pub use filament_peerloop::l3::tun::*;

use filament_peerloop::l3::tun::{KernelRights, OverlayPlatform, OverlayPreference};

/// Internal marker for a re-exec after a Linux capability grant: a file
/// capability applies on the next exec, and if that exec still lacks it the
/// grant must not prompt a second time.
pub(crate) const GRANT_ATTEMPTED_ENV: &str = "TUNLION_L3_GRANT_ATTEMPTED";

/// What `up` should do after preparing the overlay: ready to start the daemon,
/// or re-exec once because a newly granted Linux file capability needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OverlayPrep {
    Ready,
    Reexec,
}

/// The overlay preference from the persisted setting and the --userspace/env
/// override. The environment wins over the setting.
pub(crate) fn overlay_preference() -> OverlayPreference {
    let userspace_env = std::env::var("TUNLION_L3_USERSPACE").as_deref() == Ok("1");
    OverlayPreference::from_setting(crate::settings::get_str("l3-mode", None).as_deref(), userspace_env)
}

/// Acquire the missing kernel-overlay privilege with one consent step at a
/// terminal, before `up` starts or installs a daemon. Reuses the existing
/// platform installers: the macOS network helper offer and Linux's one-time
/// setcap grant plus the installer's resolved polkit rule. Declining or having
/// no terminal leaves the right missing, so the decision falls back to userspace.
pub(crate) fn prepare_overlay(caps: &crate::UiCapability, refresh_helper: bool) -> OverlayPrep {
    let overlay_off = crate::settings::get_str("tun-addr", None).is_some_and(|v| v.trim().is_empty());
    if overlay_off || overlay_preference() == OverlayPreference::Userspace {
        return OverlayPrep::Ready;
    }
    let platform = OverlayPlatform::host();
    if platform == OverlayPlatform::Macos && refresh_helper {
        crate::platform::network_helper_offer(caps);
    }
    let rights = filament_peerloop::l3::tun::kernel_rights();
    let mut reexec = false;
    if matches!(platform, OverlayPlatform::Linux | OverlayPlatform::Macos)
        && rights == KernelRights::Missing
    {
        if caps.interactive && std::env::var_os(GRANT_ATTEMPTED_ENV).is_none() {
            match platform {
                OverlayPlatform::Linux => {
                    if filament_peerloop::l3::tun::ensure_net_admin_for_l3() {
                        #[cfg(target_os = "linux")]
                        crate::platform::ensure_resolved_polkit_rule();
                        // The file capability only appears on the next exec.
                        reexec = filament_peerloop::l3::tun::kernel_rights() != KernelRights::Present;
                    }
                }
                OverlayPlatform::Macos => {
                    if !refresh_helper {
                        crate::platform::network_helper_offer(caps);
                    }
                }
                _ => {}
            }
        }
    } else if platform == OverlayPlatform::Linux {
        // A capability granted earlier (set tun-addr, update, manual setcap)
        // still needs the resolved polkit rule for device names.
        #[cfg(target_os = "linux")]
        if caps.interactive || unsafe { libc::geteuid() } == 0 {
            crate::platform::ensure_resolved_polkit_rule();
        }
    }
    if reexec { OverlayPrep::Reexec } else { OverlayPrep::Ready }
}
