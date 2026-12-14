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

    pub(super) fn history_changed(name: &str, kind: &str, seq: u64, after: Option<u64>) -> String {
        format!(
            "{} {name}'s history was changed{} ({kind} at entry {seq}).",
            crate::ui::paint(crate::ui::Tone::Warn, "!"),
            after.map(|t| [" after ", crate::ask_window::end_text(t).as_str()].concat()).unwrap_or_default()
        )
    }

    pub(super) fn history_held_count(name: &str, count: usize) -> String {
        format!(
            "  {count} entries are held, none verified. Nothing is frozen automatically: check {name}, then decide."
        )
    }

    pub(super) fn history_empty(name: &str) -> String {
        format!("No history from {name} here yet.")
    }

    pub(super) fn history_header(name: &str, count: usize, against_held: bool) -> String {
        format!(
            "History of {name} ({count} entries, chain verified{}):",
            if against_held { " against the head held here" } else { "" }
        )
    }

    pub(super) fn history_entry(at: u64, subject: &str, verb: &str, outcome: &str) -> String {
        format!(
            "  {}  {subject:<16} {verb:<8} {outcome}",
            crate::ask_window::end_text(at)
        )
    }

    pub(super) fn history_latest(at: u64) -> String {
        format!("  latest: {}", crate::ask_window::end_text(at))
    }

    pub(super) fn skill_skipped(path: &std::path::Path, marker: &str) -> String {
        format!(
            "left {} alone: it has no {marker} marker, so this CLI did not install it",
            path.display()
        )
    }

    pub(super) fn skill_nothing_to_remove() -> &'static str {
        "nothing to remove: this CLI found no skill it had installed"
    }

    pub(super) fn access_stopped_waiting(id: u64, peer: &str) -> String {
        format!("  Stopped waiting. Request {id} is still waiting on '{peer}'.")
    }

    pub(super) fn backup_starting(source: &str, peer: &str, dest: &str) -> String {
        format!("backing up {source} -> {peer}:{dest}")
    }

    pub(super) fn backup_complete() -> &'static str {
        "backup complete"
    }

    pub(super) fn reauthenticating(peer: &str) -> String {
        format!("tunlion: re-authenticating with '{peer}'...")
    }

    pub(super) fn l3_ssh_fallback() -> &'static str {
        "tunlion: L3 ssh failed, falling back to the tunnel"
    }

    pub(super) fn l3_overlay_reviving(peer: &str) -> String {
        format!("tunlion: L3 overlay to '{peer}' down, falling back to the tunnel; reviving in background")
    }

    pub(super) fn ssh_shell_tip(peer: &str) -> String {
        format!(
            "  tip: `tunlion {peer}` opens a tunlion shell instead (no sshd needed, survives link repairs)"
        )
    }

    pub(super) fn join_mine_approved(name: &str, short_dev: &str) -> String {
        format!(
            "{} {} ({}) is one of your devices now",
            crate::ui::paint(crate::ui::Tone::Ok, "ok"),
            name,
            short_dev
        )
    }

    pub(super) fn join_mine_declined(name: &str, short_dev: &str) -> String {
        format!(
            "{} declined. {} ({}) stays temporary.",
            crate::ui::paint(crate::ui::Tone::Ok, "ok"),
            name,
            short_dev
        )
    }

    pub(super) fn lockdown_device_off(device: &str) -> String {
        format!(
            "{} lockdown on {device}: on {} off",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok()),
            crate::ui::glyph_arrow()
        )
    }

    pub(super) fn lockdown_global_off() -> String {
        format!(
            "{} lockdown: on {} off (global)",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok()),
            crate::ui::glyph_arrow()
        )
    }

    pub(super) fn recv_partial_expired(name: &str, human_bytes: &str, days: u64) -> String {
        format!(
            "  removed an interrupted transfer's partial of {name} ({human_bytes}), unresumed for {days} days"
        )
    }

    pub(super) fn recv_duplicate_discarded(name: &str, err: &std::io::Error) -> String {
        format!("  (stream for {name} already finalized, duplicate discarded: {err})")
    }

    pub(super) fn recv_finalized(shown: &str, size_ok: bool) -> String {
        format!(
            "    {} {}{}",
            crate::ui::paint(crate::ui::Tone::Dim, crate::ui::glyph_arrow()),
            crate::ui::link(&format!("file://{shown}"), shown),
            if size_ok {
                String::new()
            } else {
                crate::ui::paint(crate::ui::Tone::Err, "  SIZE MISMATCH")
            }
        )
    }

    pub(super) fn recv_extracted(count: usize, dir: &std::path::Path) -> String {
        format!(
            "    {} extracted {count} file{} into {}",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok()),
            if count == 1 { "" } else { "s" },
            dir.display()
        )
    }

    pub(super) fn recv_extract_skipped(err: &anyhow::Error) -> String {
        format!("    auto-extract skipped ({err}); the archive is kept as-is")
    }

    pub(super) fn recovery_restored(fp: &str) -> String {
        format!(
            "  {} identity restored: {fp}",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    pub(super) fn recovery_stolen_warning() -> &'static str {
        "  Recovery does not revoke a stolen device or a key it already holds."
    }

    pub(super) fn consent_queue_evicted(max: usize, id: u64, peer: &str, cap: &str) -> String {
        format!(
            "consent queue full ({max}), evicting oldest pending: id={id} peer={peer} cap={cap}"
        )
    }

    pub(super) fn sync_summary(
        partial: bool,
        moved_human: &str,
        total_human: &str,
        dry_run: bool,
        sent: u64,
        updated: u64,
        same: u64,
        skipped: u64,
        deleted: u64,
        failed: u64,
    ) -> String {
        format!(
            "  {} {} of {} {}{}: {} sent, {} updated, {} same, {} skipped{}{}",
            if partial {
                crate::ui::glyph_warn()
            } else {
                crate::ui::glyph_ok()
            },
            moved_human,
            total_human,
            if dry_run { "would move" } else { "moved" },
            if dry_run { " (dry run, nothing moved)" } else { "" },
            sent,
            updated,
            same,
            skipped,
            if deleted > 0 {
                format!(", {deleted} deleted")
            } else {
                String::new()
            },
            if partial {
                format!(", {failed} FAILED")
            } else {
                String::new()
            },
        )
    }

    pub(super) fn sync_dest_line(dry_run: bool, dest: &str) -> String {
        format!(
            "  {} {dest}",
            if dry_run { "would land in" } else { "on" }
        )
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

pub(crate) fn history_changed(name: &str, kind: &str, seq: u64, after: Option<u64>, held_count: usize) {
    ui::say(&wording::history_changed(name, kind, seq, after));
    ui::say(&wording::history_held_count(name, held_count));
}

pub(crate) fn history_entries(
    name: &str,
    entries: &[(u64, &str, &str, &str)],
    against_held: bool,
    last_ok: Option<u64>,
) {
    if entries.is_empty() {
        ui::say(&wording::history_empty(name));
        return;
    }
    ui::say(&wording::history_header(name, entries.len(), against_held));
    for (at, subject, verb, outcome) in entries {
        ui::say(&wording::history_entry(*at, subject, verb, outcome));
    }
    if let Some(t) = last_ok {
        ui::say(&wording::history_latest(t));
    }
}

pub(crate) fn skill_installed(installed: &[std::path::PathBuf], updated: &[std::path::PathBuf]) {
    for p in installed {
        let how = if updated.contains(p) { "updated" } else { "installed" };
        println!("{how} {}", p.display());
    }
}

pub(crate) fn skill_uninstalled(
    removed: &[std::path::PathBuf],
    skipped: &[std::path::PathBuf],
    marker: &str,
) {
    for p in removed {
        println!("removed {}", p.display());
    }
    for p in skipped {
        ui::say(&wording::skill_skipped(p, marker));
    }
    if removed.is_empty() {
        ui::say(wording::skill_nothing_to_remove());
    }
}

pub(crate) fn access_stopped_waiting(id: u64, peer: &str) {
    ui::say(&wording::access_stopped_waiting(id, peer));
}

pub(crate) fn backup_starting(source: &str, peer: &str, dest: &str) {
    ui::say(&wording::backup_starting(source, peer, dest));
}

pub(crate) fn backup_complete() {
    ui::say(wording::backup_complete());
}

pub(crate) fn reauthenticating(peer: &str) {
    ui::say(&wording::reauthenticating(peer));
}

pub(crate) fn l3_ssh_fallback() {
    ui::say(wording::l3_ssh_fallback());
}

pub(crate) fn l3_overlay_reviving(peer: &str) {
    ui::say(&wording::l3_overlay_reviving(peer));
}

pub(crate) fn ssh_shell_tip(peer: &str) {
    ui::say(&ui::paint(ui::Tone::Dim, &wording::ssh_shell_tip(peer)));
}

pub(crate) fn join_mine_prompt(title: &str, details: &[String], caution: Option<&str>) {
    ui::say(title);
    for line in details {
        indented_line(line);
    }
    if let Some(c) = caution {
        indented_line(c);
    }
}

pub(crate) fn join_mine_approved(name: &str, short_dev: &str) {
    ui::say(&wording::join_mine_approved(name, short_dev));
}

pub(crate) fn join_mine_declined(name: &str, short_dev: &str) {
    ui::say(&wording::join_mine_declined(name, short_dev));
}

pub(crate) fn lockdown_device_off(device: &str) {
    ui::say(&wording::lockdown_device_off(device));
}

pub(crate) fn lockdown_global_off(note: &str) {
    ui::say(&wording::lockdown_global_off());
    ui::say(&format!("  {}", ui::paint(ui::Tone::Dim, note)));
}

pub(crate) fn recv_partial_expired(name: &str, human_bytes: &str, days: u64) {
    ui::say(&wording::recv_partial_expired(name, human_bytes, days));
}

pub(crate) fn recv_duplicate_discarded(name: &str, err: &std::io::Error) {
    ui::say(&ui::paint(
        ui::Tone::Dim,
        &wording::recv_duplicate_discarded(name, err),
    ));
}

pub(crate) fn recv_finalized(shown: &str, size_ok: bool) {
    ui::say(&wording::recv_finalized(shown, size_ok));
}

pub(crate) fn recv_extracted(count: usize, dir: &std::path::Path) {
    ui::say(&wording::recv_extracted(count, dir));
}

pub(crate) fn recv_extract_skipped(err: &anyhow::Error) {
    ui::say(&ui::paint(
        ui::Tone::Warn,
        &wording::recv_extract_skipped(err),
    ));
}

pub(crate) fn recovery_prompt_banner() {
    eprintln!("  Enter your 12 recovery words.");
    eprintln!(
        "  They remain visible while you correct them; this screen is cleared afterward."
    );
}

pub(crate) fn json_pretty_value(v: &serde_json::Value) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

pub(crate) fn json_line_value(v: &serde_json::Value) {
    println!("{v}");
}

pub(crate) fn recovery_restored(fp: &str) {
    ui::say(&wording::recovery_restored(fp));
    ui::say(&ui::paint(
        ui::Tone::Warn,
        wording::recovery_stolen_warning(),
    ));
}

pub(crate) fn consent_queue_evicted(max: usize, id: u64, peer: &str, cap: &str) {
    ui::say(&wording::consent_queue_evicted(max, id, peer, cap));
}

pub(crate) fn sync_summary(
    partial: bool,
    moved_human: &str,
    total_human: &str,
    dry_run: bool,
    sent: u64,
    updated: u64,
    same: u64,
    skipped: u64,
    deleted: u64,
    failed: u64,
    dest: &str,
    kept_line: Option<&str>,
) {
    ui::say(&wording::sync_summary(
        partial,
        moved_human,
        total_human,
        dry_run,
        sent,
        updated,
        same,
        skipped,
        deleted,
        failed,
    ));
    ui::say(&wording::sync_dest_line(dry_run, dest));
    if let Some(l) = kept_line {
        ui::say(l);
    }
}
