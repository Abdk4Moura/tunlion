//! Kernel-overlay preparation and re-exec at `up` time. The platform branches
//! live here so `up_logs` calls one portable decision on every target.

/// Internal marker for a re-exec after a Linux capability grant: a file
/// capability applies on the next exec, and if that exec still lacks it the
/// grant must not prompt a second time.
pub(crate) const GRANT_ATTEMPTED_ENV: &str = "TUNLION_L3_GRANT_ATTEMPTED";

/// Prepare the kernel-overlay right before `up` installs or starts a daemon.
/// Returns true when this process must re-exec once to pick up a Linux file
/// capability granted above. A build without the l3 data plane only offers the
/// macOS network helper when installing.
pub(crate) fn prepare_overlay(caps: &crate::UiCapability, refresh_helper: bool) -> bool {
    #[cfg(l3)]
    {
        crate::tun::prepare_overlay(caps, refresh_helper) == crate::tun::OverlayPrep::Reexec
    }
    #[cfg(not(l3))]
    {
        if refresh_helper {
            super::network_helper_offer(caps);
        } else {
            let _ = caps;
        }
        false
    }
}

/// Replace this process with the same command when a capability granted at
/// `up` needs a fresh exec to take effect. A no-op elsewhere or when not needed.
pub(crate) fn reexec_after_overlay_grant(reexec: bool) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    if reexec {
        return reexec_for_grant();
    }
    #[cfg(not(target_os = "linux"))]
    let _ = reexec;
    Ok(())
}

#[cfg(target_os = "linux")]
fn reexec_for_grant() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe()?;
    let mut args = Vec::new();
    let mut skip_value = false;
    for arg in std::env::args_os().skip(1) {
        if skip_value {
            skip_value = false;
            continue;
        }
        let text = arg.to_string_lossy();
        if text == "--join-key" || text == "--join-key-file" {
            skip_value = true;
        } else if !text.starts_with("--join-key=") && !text.starts_with("--join-key-file=") {
            args.push(arg);
        }
    }
    unsafe { std::env::set_var(GRANT_ATTEMPTED_ENV, "1") };
    let err = super::command(&exe).args(&args).exec();
    Err(err).with_context(|| format!("re-exec {} after granting the overlay capability", exe.display()))
}
