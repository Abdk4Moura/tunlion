//! `tunlion restart`: stop the daemon and start it again the way it was
//! running.
//!
//! One decision picks the mode from the running daemon, and each mode uses the
//! code that already owns that job: a service through its service manager, a
//! `--detach` daemon through `down`'s stop and `up --detach`'s start, and an
//! attached `tunlion up` left running because another terminal owns starting
//! it. The confirmation is dispatch's `UiCapability::confirm`, the same one
//! `down` uses.

use crate::platform;
use crate::ui;
use crate::update_cmd::{manager_restart_args, supervisor_of, Supervisor};
use anyhow::{Result, bail};

pub(crate) async fn restart_cmd() -> Result<()> {
    let Some(pid) = crate::daemon_alive().or_else(crate::daemon_stop::orphaned_lock_holder)
    else {
        ui::say("  not running");
        return Ok(());
    };
    let supervisor = supervisor_of(pid);
    if supervisor != Supervisor::None {
        return restart_service(&supervisor, pid).await;
    }
    if !platform::process_is_detached(pid) {
        bail!(
            "the daemon (pid {pid}) was started attached to a terminal (`tunlion up`). \
             `tunlion restart` can stop it, but it cannot start an attached daemon from here, \
             so it left the daemon running. Stop it in that terminal (Ctrl-C or `tunlion down --yes`) \
             and run `tunlion up` there again."
        );
    }
    let flags = daemon_flags(pid).await?;
    let mut daemon_argv = vec!["up".to_string()];
    daemon_argv.extend(flags);
    if crate::stop_daemon()?.is_none() {
        bail!("the daemon (pid {pid}) stopped before it could be restarted");
    }
    crate::restart_detached(&daemon_argv).await
}

/// What the detached daemon was started with, as the `up` argv after `up`.
/// The process argv is exact where the platform exposes it; elsewhere the
/// daemon's own `cap-status` launch report carries the same effective settings.
async fn daemon_flags(pid: u32) -> Result<Vec<String>> {
    if let Some(flags) = platform::process_argv(pid)
        .and_then(|argv| crate::update_cmd::up_flags_from_argv(&argv))
    {
        return Ok(flags);
    }
    let why = match crate::ctl::try_cap_status().await {
        crate::ctl::DaemonReply::Answered(reply) => match crate::up_logs::DaemonOpts::from_launch_report(&reply) {
            Some(opts) => return Ok(opts.daemon_argv().into_iter().skip(1).collect()),
            None => "it does not report them".to_string(),
        },
        crate::ctl::DaemonReply::Refused(words) => words,
        crate::ctl::DaemonReply::NoAnswer(why) => why.sentence().to_string(),
    };
    bail!(
        "the daemon (pid {pid}) is running detached, but its start flags could not be read ({why}); \
         stop it with `tunlion down --yes`, then start it with `up --detach` and the flags it used"
    )
}

/// A service is restarted by its manager, the same command the restart advice
/// names, which for systemd's Type=notify unit returns only after READY=1.
async fn restart_service(supervisor: &Supervisor, old_pid: u32) -> Result<()> {
    let Some(args) = manager_restart_args(supervisor) else {
        bail!("no service manager is known for the daemon (pid {old_pid})");
    };
    let shown = args.join(" ");
    let output = platform::command(&args[0])
        .args(&args[1..])
        .output()
        .map_err(|e| anyhow::anyhow!("could not run `{shown}`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        bail!(
            "`{shown}` failed ({}): {}",
            output.status,
            if detail.is_empty() { "no output" } else { detail }
        );
    }
    let Some(pid) = crate::daemon_alive() else {
        bail!("`{shown}` finished, but no daemon is serving this config directory; `tunlion logs` may say why");
    };
    if pid == old_pid {
        bail!("`{shown}` finished, but the daemon is still pid {old_pid}, so it did not restart");
    }
    let health = crate::daemon_health::check().await;
    if !health.is_serving() || health.pid != Some(pid) {
        let why = health
            .stall_reason
            .clone()
            .unwrap_or_else(|| health.state.as_str().to_string());
        bail!("the daemon (pid {pid}) is not serving after `{shown}`: {why}");
    }
    ui::say(&format!(
        "  {} {}",
        ui::paint(ui::Tone::Ok, ui::glyph_ok()),
        crate::daemon_version::restarted_line(pid)?
    ));
    Ok(())
}
