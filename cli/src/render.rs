//! Single CLI renderer for command outcomes and status lines.
//!
//! Command and I/O modules return typed outcomes or invoke renderers here
//! instead of calling `ui::say`, `println!`, or `eprintln!` directly.

use crate::ui;

mod wording {
    pub(super) fn mesh_name_queued(name: &str) -> String {
        format!(
            "  Run `tunlion pending confirm` to sign it. Then every device answers as <device>.{name}, and by its bare name."
        )
    }

    pub(super) fn daemon_holder_starting(pid: u32) -> String {
        format!(
            "  {} daemon already running (pid {pid}, still starting); nothing to do",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    pub(super) fn orphan_transfer_finalized(name: &str) -> String {
        format!("  ({name} fully received, sender left before file-end; finalizing)")
    }

    pub(super) fn wg_direct_up(peer_overlay: &str) -> String {
        format!(
            "  {} WireGuard direct to {peer_overlay} (kernel to kernel)",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    pub(super) fn shell_reconnect_expired() -> &'static str {
        "shell session ended after the reconnect window expired"
    }

    pub(super) fn daemon_loop_stalled(code: i32, secs: u64) -> String {
        format!("tunlion: daemon exiting with code {code} after a {secs}s event-loop stall")
    }

    pub(super) fn exec_retrying(err: &anyhow::Error, attempt: u32) -> String {
        format!("tunlion: {err} -- re-establishing the link (attempt {attempt})")
    }

    pub(super) fn l2_opening(role: &str, peer_name: &str) -> String {
        match role {
            "bootstrap" => format!("tunlion: authenticating with '{peer_name}'..."),
            _ => format!("\rtunlion: waiting for known device '{peer_name}'..."),
        }
    }

    pub(super) fn l2_still_reaching(peer_name: &str, secs: u64) -> String {
        format!("tunlion: still reaching '{peer_name}'... ({secs}s)")
    }

    pub(super) fn helper_installed(what: &str, dest: &std::path::Path) -> String {
        format!("installed the {what} helper -> {}", dest.display())
    }

    pub(super) fn helper_install_failed(what: &str, err: &std::io::Error) -> String {
        format!(
            "note: the CLI updated, but the {what} helper could not be installed ({err}); owner actions will use another owner credential"
        )
    }

    pub(super) fn shared_terminal_closed(detached: bool, outcome: &Result<(), String>) -> String {
        match outcome {
            Ok(()) if detached => "  Shared terminal detached here; the host session was closed.".to_string(),
            Ok(()) => "  Shared terminal ended; the host session is closed.".to_string(),
            Err(error) => format!(
                "  Shared terminal closed: {}",
                crate::access_ui::terminal_label(error)
            ),
        }
    }
}

pub(crate) fn indented_line(line: &str) {
    ui::say(&format!("  {line}"));
}

pub(crate) fn error_line(e: &anyhow::Error) {
    ui::say(&ui::paint(
        ui::Tone::Err,
        &format!("  {} {e:#}", ui::glyph_err()),
    ));
}

pub(crate) fn mesh_name_queued(name: Option<&str>) {
    if let Some(name) = name {
        ui::say(&wording::mesh_name_queued(name));
    }
}

pub(crate) fn daemon_holder_starting(pid: u32) {
    ui::say(&wording::daemon_holder_starting(pid));
}

pub(crate) fn exec_ends_soon(peer: &str, end: u64, now: u64) {
    ui::say(&crate::exec_send::ends_soon_line(peer, end, now));
}

pub(crate) fn orphan_transfer_finalized(name: &str) {
    ui::say(&ui::paint(
        ui::Tone::Dim,
        &wording::orphan_transfer_finalized(name),
    ));
}

pub(crate) fn wg_direct_up(peer_overlay: &str) {
    ui::say(&wording::wg_direct_up(peer_overlay));
}

pub(crate) fn line(s: &str) {
    ui::say(s);
}

pub(crate) fn line_folded(s: &str) {
    ui::say_folded(s);
}

pub(crate) fn blank_line() {
    ui::say("");
}

pub(crate) fn shell_reconnect_expired() {
    ui::say(wording::shell_reconnect_expired());
}

pub(crate) fn daemon_loop_stalled(code: i32, secs: u64) {
    eprintln!("{}", wording::daemon_loop_stalled(code, secs));
}

pub(crate) fn exec_retrying(err: &anyhow::Error, attempt: u32) {
    ui::say(&wording::exec_retrying(err, attempt));
}

pub(crate) fn l2_opening(role: &str, peer_name: &str) {
    ui::say(&wording::l2_opening(role, peer_name));
}

pub(crate) fn l2_still_reaching(peer_name: &str, secs: u64) {
    ui::say(&wording::l2_still_reaching(peer_name, secs));
}

pub(crate) fn helper_installed(what: &str, dest: &std::path::Path) {
    ui::say(&wording::helper_installed(what, dest));
}

pub(crate) fn helper_install_failed(what: &str, err: &std::io::Error) {
    ui::say(&wording::helper_install_failed(what, err));
}

pub(crate) fn shared_terminal_closed(detached: bool, outcome: &Result<(), String>) {
    ui::say(&wording::shared_terminal_closed(detached, outcome));
}
