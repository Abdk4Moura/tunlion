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

    pub(super) fn l2_opening(role: &str, peer_name: &crate::device_names::DeviceAddr) -> String {
        match role {
            "bootstrap" => format!("tunlion: authenticating with '{peer_name}'...", peer_name = peer_name.shown()),
            _ => format!("\rtunlion: waiting for known device '{peer_name}'...", peer_name = peer_name.shown()),
        }
    }

    pub(super) fn l2_still_reaching(peer_name: &crate::device_names::DeviceAddr, secs: u64) -> String {
        format!("tunlion: still reaching '{peer_name}'... ({secs}s)", peer_name = peer_name.shown())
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

    pub(super) fn access_stopped_waiting(id: u64, peer: &crate::device_names::DeviceAddr) -> String {
        format!("  Stopped waiting. Request {id} is still waiting on '{peer}'.", peer = peer.shown())
    }

    pub(super) fn backup_starting(source: &str, peer: &crate::device_names::DeviceAddr, dest: &str) -> String {
        format!("backing up {source} -> {peer}:{dest}", peer = peer.shown())
    }

    pub(super) fn backup_complete() -> &'static str {
        "backup complete"
    }

    pub(super) fn reauthenticating(peer: &crate::device_names::DeviceAddr) -> String {
        format!("tunlion: re-authenticating with '{peer}'...", peer = peer.shown())
    }

    pub(super) fn l3_ssh_fallback() -> &'static str {
        "tunlion: L3 ssh failed, falling back to the tunnel"
    }

    pub(super) fn l3_overlay_reviving(peer: &crate::device_names::DeviceAddr) -> String {
        format!("tunlion: L3 overlay to '{peer}' down, falling back to the tunnel; reviving in background", peer = peer.shown())
    }

    pub(super) fn ssh_shell_tip(peer: &crate::device_names::DeviceAddr) -> String {
        format!(
            "  tip: `tunlion {peer}` opens a tunlion shell instead (no sshd needed, survives link repairs)",
            peer = peer.shown()
        )
    }



    pub(super) fn lockdown_device_off(device: &crate::device_names::DeviceAddr) -> String {
        format!(
            "{} lockdown on {device}: on {} off",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok()),
            crate::ui::glyph_arrow(),
            device = device.shown()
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

    pub(super) fn consent_queue_evicted(max: usize, id: u64, peer: &crate::device_names::DeviceAddr, cap: &str) -> String {
        format!(
            "consent queue full ({max}), evicting oldest pending: id={id} peer={peer} cap={cap}",
            peer = peer.shown()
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

    pub(super) fn ping_header(peer: &crate::device_names::DeviceAddr, suffix: Option<&str>) -> String {
        match suffix {
            Some(s) => format!(
                "{} {} {}",
                crate::ui::paint(crate::ui::Tone::Dim, "tunlion reach →"),
                crate::ui::paint(crate::ui::Tone::Brand, &peer.shown()),
                crate::ui::paint(crate::ui::Tone::Dim, s)
            ),
            None => format!(
                "{} {}",
                crate::ui::paint(crate::ui::Tone::Dim, "tunlion reach →"),
                crate::ui::paint(crate::ui::Tone::Brand, &peer.shown())
            ),
        }
    }

    pub(super) fn ping_relay_warn() -> &'static str {
        "⚠ on relay, no direct path · still end-to-end encrypted"
    }

    pub(super) fn ping_relay_warn_caused() -> &'static str {
        "⚠ on relay · still end-to-end encrypted"
    }

    pub(super) fn relay_cause_line(shown: &str, cause: &filament_peerloop::relay_cause::RelayCause) -> String {
        let peer = shown;
        let (ip, port) = (cause.addr.ip(), cause.addr.port());
        let heard = if cause.on_interface {
            format!("{peer} has a public address ({ip}) but did not answer direct connections on UDP {port}, so the link uses the relay.")
        } else {
            format!("{peer} did not answer direct connections at its public address {ip} on UDP {port}, so the link uses the relay.")
        };
        let advice = match (cause.port_fixed, cause.on_interface) {
            (true, true) => format!("{peer} may be blocking incoming UDP: open UDP port {port} in its firewall."),
            (true, false) => format!(
                "A NAT or firewall in front of {peer} may be dropping incoming UDP; if you manage it, let UDP port {port} through to {peer}."
            ),
            (false, _) => format!(
                "That port is not {peer}'s fixed direct port (it may be in use there by another program), so no firewall rule covers it; `tunlion doctor` on {peer} says which port it uses."
            ),
        };
        format!("{heard} {advice}")
    }

    pub(super) fn roaming_pin_rejected(retries: Option<u64>) -> String {
        let left = retries
            .map(|n| format!(" {n} tries left before the key locks."))
            .unwrap_or_default();
        format!("  That PIN was not accepted.{left}")
    }

    pub(super) fn roaming_ready_for_phrase(kind_word: &str) -> String {
        format!("  Your {kind_word} is ready. The recovery phrase approves adding it.")
    }

    pub(super) fn roaming_added(kind_word: &str, label: &str) -> String {
        format!(
            "{}  Added {kind_word} '{label}'. Owner actions on any of your devices can now be approved with it.",
            crate::ui::paint(crate::ui::Tone::Ok, "ok")
        )
    }

    pub(super) fn roaming_did_not_sign(err: &anyhow::Error) -> String {
        format!("  The security key did not sign: {err:#}. Use another owner credential.")
    }

    pub(super) fn roaming_touch_other(label: &str) -> String {
        format!("  That was your key '{label}'. Touch it once more to approve with it.")
    }

    pub(super) fn temp_access_declined(label: &str) -> String {
        format!("  Temporary access declined: {label}")
    }

    pub(super) fn temp_access_connected(lifetime: &str) -> String {
        format!("  \u{2713} Connected \u{b7} {lifetime}")
    }

    pub(super) fn temp_service_unavailable(id_label: &str, why: &str) -> String {
        format!("  Service {id_label}: unavailable ({why}).")
    }

    pub(super) fn temp_service_listening(target_label: &str, address: std::net::SocketAddr) -> String {
        format!("  \u{2713} {target_label} is now at {address}")
    }

    pub(super) fn temp_service_failed(reason_label: &str) -> String {
        format!("  Temporary service unavailable: {reason_label}")
    }

    pub(super) fn utun_helper_installed(binary: &str, owner: u32, socket: &str) -> String {
        format!("network helper installed: {binary}, serving uid {owner} on {socket}")
    }

    pub(super) fn overlay_service_installed(binary: &str, owner: &str, pipe: &str) -> String {
        format!("overlay service installed: {binary} runs as SYSTEM, serving {owner} on {pipe}")
    }

    pub(super) fn overlay_service_not_installed(interactive: bool, install_cmd: &str) -> String {
        format!(
            "  {} overlay service not installed{}: the overlay stays userspace-only. To add it later: {install_cmd}",
            crate::ui::paint(crate::ui::Tone::Dim, "·"),
            if interactive { "" } else { " (non-interactive; pass --yes to ask for the administrator approval)" }
        )
    }

    pub(super) fn overlay_service_offer_installed() -> String {
        format!(
            "  {} overlay service installed: the daemon gets a kernel overlay",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    pub(super) fn overlay_service_offer_failed(err: &anyhow::Error, install_cmd: &str) -> String {
        format!(
            "  {} overlay service not installed: {err:#}. The overlay stays userspace-only. To retry: {install_cmd}",
            crate::ui::paint(crate::ui::Tone::Warn, "!")
        )
    }

    pub(super) fn overlay_service_removing(service: &str, dir: &str) -> String {
        format!("  Removing the overlay service asks for an administrator's approval, then stops and deletes the {service} service and {dir}.")
    }

    pub(super) fn utun_helper_dns_cleanup_failed(err: &anyhow::Error) -> String {
        format!("  could not remove the helper's DNS keys: {err:#}")
    }

    pub(super) fn utun_helper_not_installed(interactive: bool, install_cmd: &str) -> String {
        format!(
            "  {} network helper not installed{}: the overlay stays userspace-only. To add it later: {install_cmd}",
            crate::ui::paint(crate::ui::Tone::Dim, "·"),
            if interactive { "" } else { " (non-interactive; pass --yes to install it with sudo -n)" }
        )
    }

    pub(super) fn utun_helper_offer_installed() -> String {
        format!(
            "  {} network helper installed: the daemon gets a kernel overlay",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    pub(super) fn utun_helper_offer_failed(err: &anyhow::Error, install_cmd: &str) -> String {
        format!(
            "  {} network helper not installed: {err:#}. The overlay stays userspace-only. To retry: {install_cmd}",
            crate::ui::paint(crate::ui::Tone::Warn, "!")
        )
    }

    pub(super) fn utun_helper_removing(label: &str, plist: &str, binary: &str, socket: &str, log: &str) -> String {
        format!(
            "  Removing the network helper runs, as root: launchctl bootout system/{label}, then deletes {plist}, {binary}, {socket} and {log}."
        )
    }

    pub(super) fn proxy_socks_listening(bind: &str, port: u16) -> String {
        format!("tunlion: SOCKS5 proxy on {bind}:{port} (no TUN, no sudo)")
    }

    pub(super) fn proxy_point_apps(host_example: &str) -> String {
        format!("  point apps here; {host_example} rides the mesh, everything else connects directly")
    }

    pub(super) fn proxy_http_listening(bind: &str, port: u16) -> String {
        format!("tunlion: HTTP CONNECT proxy on {bind}:{port}")
    }

    pub(super) fn proxy_pac_line(port: u16) -> String {
        format!("  PAC file: http://127.0.0.1:{port}/proxy.pac (browsers ask for the same user/password)")
    }

    pub(super) fn proxy_curl_example(user: &str, token_path: &std::path::Path, port: u16) -> String {
        format!(
            "  e.g.  curl -x \"http://{user}:$(cat '{}')@127.0.0.1:{port}\" https://<device>",
            token_path.display()
        )
    }

    pub(super) fn proxy_link_recovered(peer: &crate::device_names::DeviceAddr) -> String {
        format!("tunlion: link to {peer} recovered", peer = peer.shown())
    }

    pub(super) fn membership_departed(owner_name: &str) -> String {
        format!(
            "  {} told {owner_name} you are departing",
            crate::ui::paint(crate::ui::Tone::Dim, "->")
        )
    }

    pub(super) fn membership_depart_ack(owner_name: &str, acked: bool) -> String {
        if acked {
            format!(
                "  {} {owner_name} acknowledged; your slot is freed",
                crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
            )
        } else {
            format!(
                "  {} departure advisory: if {owner_name} was unreachable, the offline budget still lapses you",
                crate::ui::paint(crate::ui::Tone::Dim, "·")
            )
        }
    }

    pub(super) fn membership_waiting_pair(a_name: &str, b_name: &str) -> String {
        format!(
            "  waiting for {} and {} to be online...",
            crate::ui::paint(crate::ui::Tone::Bold, a_name),
            crate::ui::paint(crate::ui::Tone::Bold, b_name)
        )
    }

    pub(super) fn membership_vouched_to(dev_name: &str) -> String {
        format!(
            "  {} vouched to {}",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok()),
            crate::ui::paint(crate::ui::Tone::Bold, dev_name)
        )
    }

    pub(super) fn membership_vouch_done(a_name: &str, b_name: &str) -> String {
        format!(
            "  {} {a_name} and {b_name} now know each other (no codes needed)",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    pub(super) fn service_installing(unit_path: &str) -> String {
        format!("tunlion: installing system service at {unit_path}")
    }

    pub(super) fn service_enabled() -> String {
        format!(
            "  {} system service enabled; CAP_NET_ADMIN comes from systemd, so no setcap on update",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    pub(super) fn service_sudoers_ok(user: &str) -> String {
        format!(
            "  {} passwordless `systemctl restart tunlion` for {user}",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    #[allow(dead_code)] // macOS only
    pub(super) fn stale_system_service_removing(target: &str, plist: &str) -> String {
        format!(
            "  A root system service from an earlier `tunlion up --install --system` is installed ({plist}). Removing it runs, as root: launchctl bootout {target}, then deletes {plist}."
        )
    }

    #[allow(dead_code)] // macOS only
    pub(super) fn stale_system_service_removed() -> String {
        format!(
            "  {} removed the root system service",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    pub(super) fn enrollment_loaded(caps: &str) -> String {
        format!(
            "{} invitation loaded (caps: {caps})",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    pub(super) fn enrollment_joined(name: &str, device_pub_hex: &str) -> String {
        format!(
            "{} joined as '{name}' with a persisted ceiling (device_pub: {device_pub_hex})",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    pub(super) fn enrollment_delegated(caps: &str) -> String {
        format!(
            "  {} enrolling as delegated (caps: {caps})",
            crate::ui::paint(crate::ui::Tone::Dim, "->")
        )
    }

    pub(super) fn enrollment_establish_timeout(pid: &str, secs: u64) -> String {
        format!(
            "tunlion: establish for '{pid}' exceeded {secs}s and was abandoned; the event loop was released (#350)"
        )
    }

    pub(super) fn enrollment_request_sent() -> String {
        format!("  {} enrollment request sent", crate::ui::paint(crate::ui::Tone::Dim, "->"))
    }

    pub(super) fn enrollment_joined_short(name: &str) -> String {
        format!("  {} joined as {name}", crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok()))
    }

    pub(super) fn enrollment_sending_files(count: usize) -> String {
        format!("  {} sending {count} file(s)", crate::ui::paint(crate::ui::Tone::Dim, "->"))
    }

    pub(super) fn enrollment_sent_file(name: &str, total: u64) -> String {
        format!(
            "  {} sent {name} ({total} bytes)",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    pub(super) fn enrollment_ephemeral_remember_warn() -> String {
        format!(
            "  {} --remember cannot persist this enrollment: the key is signed ephemeral. For a remembered device, the owner mints `tunlion add --for device` and it joins (`tunlion join`).",
            crate::ui::paint(crate::ui::Tone::Warn, "·")
        )
    }

    pub(super) fn enrollment_persistent_ok(name: &str) -> String {
        format!(
            "  {} enrolled persistently as '{name}'",
            crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
        )
    }

    pub(super) fn folder_shared_terminal_unavailable(label: &str) -> String {
        format!("  Shared terminal unavailable: {label}")
    }

    pub(super) fn folder_unavailable(label: &str) -> String {
        format!("  Folder unavailable: {label}")
    }

    pub(super) fn folder_header(name_label: &str, read_only: bool) -> String {
        format!(
            "  \u{2713} Folder {name_label} \u{b7} {}",
            if read_only { "read-only" } else { "read & write" }
        )
    }

    pub(super) fn folder_entries_count(count: usize) -> String {
        format!("  Folder entries ({count}):")
    }

    pub(super) fn folder_entry_row(name_label: &str, size: u64) -> String {
        format!("    {name_label} · {size} bytes")
    }

    pub(super) fn folder_preview_header(len: usize, size: u64, sha_hex: &str) -> String {
        format!("  Read preview: {len} of {size} bytes · SHA-256 {sha_hex}")
    }

    pub(super) fn folder_downloaded(path_label: &str, bytes: u64, sha_hex: &str) -> String {
        format!("  Download complete: {path_label} · {bytes} bytes · local SHA-256 {sha_hex}")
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

/// `peer` is the address the exec went under (a key name once the record
/// holds the device's key); the line names the device through the one display
/// edge, as the exec's refusal does.
pub(crate) fn exec_ends_soon(peer: &crate::device_names::DeviceAddr, end: u64, now: u64) {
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
    ui::critical(&wording::daemon_loop_stalled(code, secs));
}

pub(crate) fn exec_retrying(err: &anyhow::Error, attempt: u32) {
    ui::say(&wording::exec_retrying(err, attempt));
}

pub(crate) fn l2_opening(role: &str, peer_name: &crate::device_names::DeviceAddr) {
    ui::say(&wording::l2_opening(role, peer_name));
}

pub(crate) fn l2_still_reaching(peer_name: &crate::device_names::DeviceAddr, secs: u64) {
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
        ui::out_line(&format!("{how} {}", p.display()));
    }
}

pub(crate) fn skill_uninstalled(
    removed: &[std::path::PathBuf],
    skipped: &[std::path::PathBuf],
    marker: &str,
) {
    for p in removed {
        ui::out_line(&format!("removed {}", p.display()));
    }
    for p in skipped {
        ui::say(&wording::skill_skipped(p, marker));
    }
    if removed.is_empty() {
        ui::say(wording::skill_nothing_to_remove());
    }
}

pub(crate) fn access_stopped_waiting(id: u64, peer: &crate::device_names::DeviceAddr) {
    ui::say(&wording::access_stopped_waiting(id, peer));
}

pub(crate) fn backup_starting(source: &str, peer: &crate::device_names::DeviceAddr, dest: &str) {
    ui::say(&wording::backup_starting(source, peer, dest));
}

pub(crate) fn backup_complete() {
    ui::say(wording::backup_complete());
}

pub(crate) fn reauthenticating(peer: &crate::device_names::DeviceAddr) {
    ui::say(&wording::reauthenticating(peer));
}

pub(crate) fn l3_ssh_fallback() {
    ui::say(wording::l3_ssh_fallback());
}

pub(crate) fn l3_overlay_reviving(peer: &crate::device_names::DeviceAddr) {
    ui::say(&wording::l3_overlay_reviving(peer));
}

pub(crate) fn ssh_shell_tip(peer: &crate::device_names::DeviceAddr) {
    ui::say(&ui::paint(ui::Tone::Dim, &wording::ssh_shell_tip(peer)));
}

pub(crate) fn lockdown_device_off(device: &crate::device_names::DeviceAddr) {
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
    ui::critical("  Enter your 12 recovery words.");
    ui::critical("  They remain visible while you correct them; this screen is cleared afterward.");
}

pub(crate) fn json_pretty_value(v: &serde_json::Value) -> anyhow::Result<()> {
    ui::out_line(&serde_json::to_string_pretty(v)?);
    Ok(())
}

pub(crate) fn json_line_value(v: &serde_json::Value) {
    ui::out_line(&v.to_string());
}

pub(crate) fn recovery_restored(fp: &str) {
    ui::say(&wording::recovery_restored(fp));
    ui::say(&ui::paint(
        ui::Tone::Warn,
        wording::recovery_stolen_warning(),
    ));
}

pub(crate) fn consent_queue_evicted(max: usize, id: u64, peer: &crate::device_names::DeviceAddr, cap: &str) {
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

pub(crate) fn dim_indented(text: &str) {
    ui::say(&format!("  {}", ui::paint(ui::Tone::Dim, text)));
}

pub(crate) fn wording_own_device_waiting(name: &str) -> String {
    format!("  waiting for {name} to accept...")
}

pub(crate) fn wording_own_device_done(name: &str) -> String {
    format!("  done: {name} is one of your devices")
}

/// What `tunlion add` says before the code when the new device becomes one of
/// the owner's own: one line, naming it when the owner did. `caps` is what the
/// invitation allows (the default is files only).
pub(crate) fn wording_own_device_intro(name: Option<&str>, caps: &[String]) -> String {
    let who = match name {
        Some(n) => format!("Adding {n} as one of your own devices."),
        None => "Adding one of your own devices.".to_string(),
    };
    format!("  {who} It may {}.", crate::pair_cmd::plain_caps(caps))
}

/// Where the code goes, under it on the code screen.
pub(crate) fn wording_code_where() -> &'static str {
    "  On the other device: tunlion join, then enter this code. Keep this window open."
}

/// The code screen's last line: how long the code lasts, and the other way in
/// (`not_both_here`: the file path, for a device that is not beside this one).
pub(crate) fn wording_code_lifetime(not_both_here: bool) -> &'static str {
    if not_both_here {
        "  It works once, for 10 minutes. Not both here? tunlion add --via file"
    } else {
        "  It works once, for 10 minutes. The Tunlion app can scan it."
    }
}

/// The owner said yes and the device has not yet stored its certificate.
pub(crate) fn own_device_waiting(name: &str) {
    ui::say(&wording_own_device_waiting(name));
}

/// The device stored the certificate: it is one of the owner's devices.
pub(crate) fn own_device_done(name: &str) {
    ui::say(&wording_own_device_done(name));
}

/// The one line a device prints when it joins as an owner's own device.
pub(crate) fn own_device_joining(line: &str) {
    ui::say(&format!("  {line}"));
}

pub(crate) fn ping_header(peer: &crate::device_names::DeviceAddr, suffix: Option<&str>) {
    ui::say(&wording::ping_header(peer, suffix));
}

pub(crate) fn ping_relay_warn(peer: &crate::device_names::DeviceAddr, cause: Option<&filament_peerloop::relay_cause::RelayCause>) {
    match cause {
        None => ui::say(&format!("  {}", ui::paint(ui::Tone::Warn, wording::ping_relay_warn()))),
        Some(c) => {
            ui::say(&format!("  {}", ui::paint(ui::Tone::Warn, wording::ping_relay_warn_caused())));
            ui::say(&format!("  {}", ui::paint(ui::Tone::Dim, &wording::relay_cause_line(&peer.shown(), c))));
        }
    }
}

/// The one sentence that says why a link rides the relay although the other
/// device has a public address (`filament_peerloop::relay_cause` decides
/// when): the daemon's log line and `reach` both say it. Pure.
pub(crate) fn relay_cause_line(peer: &crate::device_names::DeviceAddr, cause: &filament_peerloop::relay_cause::RelayCause) -> String {
    wording::relay_cause_line(&peer.shown(), cause)
}

pub(crate) fn raw_out(s: &str) {
    crate::outln!("{s}");
}

pub(crate) fn roaming_pin_rejected(retries: Option<u64>) {
    ui::say(&wording::roaming_pin_rejected(retries));
}

pub(crate) fn roaming_ready_for_phrase(kind_word: &str) {
    ui::say(&wording::roaming_ready_for_phrase(kind_word));
}

pub(crate) fn roaming_added(kind_word: &str, label: &str) {
    ui::say(&wording::roaming_added(kind_word, label));
}

pub(crate) fn roaming_did_not_sign(err: &anyhow::Error) {
    ui::say(&wording::roaming_did_not_sign(err));
}

pub(crate) fn roaming_touch_other(label: &str) {
    ui::say(&wording::roaming_touch_other(label));
}

pub(crate) fn temp_access_declined(label: &str) {
    ui::say(&wording::temp_access_declined(label));
}

pub(crate) fn temp_access_connected(lifetime: &str) {
    ui::say(&wording::temp_access_connected(lifetime));
}

pub(crate) fn temp_service_unavailable(id_label: &str, why: &str) {
    ui::say(&wording::temp_service_unavailable(id_label, why));
}

pub(crate) fn temp_service_listening(target_label: &str, address: std::net::SocketAddr) {
    ui::say(&wording::temp_service_listening(target_label, address));
}

pub(crate) fn temp_service_failed(reason_label: &str) {
    ui::say(&wording::temp_service_failed(reason_label));
}

pub(crate) fn utun_helper_installed(binary: &str, owner: u32, socket: &str) {
    ui::say(&wording::utun_helper_installed(binary, owner, socket));
}

pub(crate) fn overlay_service_installed(binary: &str, owner: &str, pipe: &str) {
    ui::say(&wording::overlay_service_installed(binary, owner, pipe));
}

pub(crate) fn overlay_service_not_installed(interactive: bool, install_cmd: &str) {
    ui::say(&wording::overlay_service_not_installed(interactive, install_cmd));
}

pub(crate) fn overlay_service_offer_installed() {
    ui::say(&wording::overlay_service_offer_installed());
}

pub(crate) fn overlay_service_offer_failed(err: &anyhow::Error, install_cmd: &str) {
    ui::say(&wording::overlay_service_offer_failed(err, install_cmd));
}

pub(crate) fn overlay_service_removing(service: &str, dir: &str) {
    ui::say(&wording::overlay_service_removing(service, dir));
}

pub(crate) fn utun_helper_dns_cleanup_failed(err: &anyhow::Error) {
    ui::say(&wording::utun_helper_dns_cleanup_failed(err));
}

pub(crate) fn helper_warn_note(note: &str) {
    ui::say(&format!("  {} {note}", ui::paint(ui::Tone::Warn, "!")));
}

pub(crate) fn utun_helper_not_installed(interactive: bool, install_cmd: &str) {
    ui::say(&wording::utun_helper_not_installed(interactive, install_cmd));
}

pub(crate) fn utun_helper_offer_installed() {
    ui::say(&wording::utun_helper_offer_installed());
}

pub(crate) fn utun_helper_offer_failed(err: &anyhow::Error, install_cmd: &str) {
    ui::say(&wording::utun_helper_offer_failed(err, install_cmd));
}

pub(crate) fn utun_helper_removing(label: &str, plist: &str, binary: &str, socket: &str, log: &str) {
    ui::say(&wording::utun_helper_removing(label, plist, binary, socket, log));
}

pub(crate) fn proxy_socks_listening(bind: &str, port: u16) {
    ui::say(&wording::proxy_socks_listening(bind, port));
}

pub(crate) fn proxy_serve_banner(host_example: &str, usage_lines: &[String], no_daemon: bool) {
    ui::say(&wording::proxy_point_apps(host_example));
    for l in usage_lines {
        ui::say(l);
    }
    if no_daemon {
        ui::say(&ui::paint(
            ui::Tone::Dim,
            "  note: no local daemon; each device connection brings up its own link. `tunlion up` makes them instant.",
        ));
    }
}

pub(crate) fn proxy_http_banner(bind: &str, port: u16, user: &str, token_path: &std::path::Path) {
    ui::say(&wording::proxy_http_listening(bind, port));
    ui::say(&wording::proxy_pac_line(port));
    ui::say(&wording::proxy_curl_example(user, token_path, port));
}

pub(crate) fn proxy_link_recovered(peer: &crate::device_names::DeviceAddr) {
    ui::say(&wording::proxy_link_recovered(peer));
}

pub(crate) fn membership_departed(owner_name: &str) {
    ui::say(&wording::membership_departed(owner_name));
}

pub(crate) fn membership_depart_ack(owner_name: &str, acked: bool) {
    ui::say(&wording::membership_depart_ack(owner_name, acked));
}

pub(crate) fn membership_waiting_pair(a_name: &str, b_name: &str) {
    ui::say(&wording::membership_waiting_pair(a_name, b_name));
}

pub(crate) fn membership_vouched_to(dev_name: &str) {
    ui::say(&wording::membership_vouched_to(dev_name));
}

pub(crate) fn membership_vouch_done(a_name: &str, b_name: &str) {
    ui::say(&wording::membership_vouch_done(a_name, b_name));
}

pub(crate) fn service_installing(unit_path: &str, am_root: bool) {
    ui::say(&wording::service_installing(unit_path));
    if !am_root {
        ui::say("  (one-time sudo for the system unit; updates afterward need none)");
    }
}

pub(crate) fn service_manual_install(unit_path: &str, unit: &str, exe: &str) {
    ui::say("tunlion: could not elevate; install the system unit by hand:");
    ui::say(&format!("  sudo tee {unit_path} >/dev/null <<'UNIT'\n{unit}UNIT"));
    ui::say(&format!("  sudo setcap -r {exe} 2>/dev/null || true"));
    ui::say("  sudo systemctl daemon-reload && sudo systemctl enable --now tunlion");
}

pub(crate) fn service_enabled() {
    ui::say(&wording::service_enabled());
    ui::say("  logs: journalctl -u tunlion");
}

pub(crate) fn service_enable_failed() {
    ui::say("  wrote the unit, but `systemctl daemon-reload` / `enable --now tunlion` failed");
}

pub(crate) fn service_sudoers_ok(user: &str) {
    ui::say(&wording::service_sudoers_ok(user));
}

pub(crate) fn service_sudoers_skipped() {
    ui::say("  (skipped the restart sudoers rule: visudo validation failed)");
}

/// The refusal of `up --install --system` where the system tier is not
/// needed (macOS). Returned as the error text, so it is not printed here.
pub(crate) fn system_tier_not_needed() -> String {
    "On macOS a system service is not needed: `tunlion up --install` installs the user service and offers the network helper, which gives it the kernel overlay.".to_string()
}

#[allow(dead_code)] // macOS only
pub(crate) fn stale_system_service_removing(target: &str, plist: &str) {
    ui::say(&wording::stale_system_service_removing(target, plist));
}

#[allow(dead_code)] // macOS only
pub(crate) fn stale_system_service_removed() {
    ui::say(&wording::stale_system_service_removed());
}

/// A stale root system service that was not removed: said, with what to
/// run by hand, and the command goes on.
#[allow(dead_code)] // macOS only
pub(crate) fn stale_system_service_left(target: &str, plist: &str) {
    ui::say(&format!(
        "  {} a root system service from an earlier `tunlion up --install --system` is still installed. Remove it: sudo launchctl bootout {target}; sudo rm -f {plist}",
        ui::paint(ui::Tone::Warn, "!")
    ));
}

pub(crate) fn enrollment_loaded(caps: &str) {
    ui::say(&wording::enrollment_loaded(caps));
}

pub(crate) fn enrollment_joined(name: &str, device_pub_hex: &str) {
    ui::say(&wording::enrollment_joined(name, device_pub_hex));
}

pub(crate) fn enrollment_delegated(caps: &str) {
    ui::say(&wording::enrollment_delegated(caps));
}

pub(crate) fn enrollment_establish_timeout(pid: &str, secs: u64) {
    ui::say(&wording::enrollment_establish_timeout(pid, secs));
}

pub(crate) fn enrollment_request_sent() {
    ui::say(&wording::enrollment_request_sent());
}

pub(crate) fn enrollment_joined_short(name: &str) {
    ui::say(&wording::enrollment_joined_short(name));
}

pub(crate) fn enrollment_sending_files(count: usize) {
    ui::say(&wording::enrollment_sending_files(count));
}

pub(crate) fn enrollment_sent_file(name: &str, total: u64) {
    ui::say(&wording::enrollment_sent_file(name, total));
}

pub(crate) fn enrollment_remember_result(name: &str, ephemeral: bool) {
    if ephemeral {
        ui::say(&wording::enrollment_ephemeral_remember_warn());
    } else {
        ui::say(&wording::enrollment_persistent_ok(name));
    }
}

pub(crate) fn folder_shared_terminal_unavailable(label: &str) {
    ui::say(&wording::folder_shared_terminal_unavailable(label));
}

pub(crate) fn folder_unavailable(label: &str) {
    ui::say(&wording::folder_unavailable(label));
}

pub(crate) fn folder_header(name_label: &str, read_only: bool) {
    ui::say(&wording::folder_header(name_label, read_only));
}

pub(crate) fn folder_listing(entries: &[(String, u64)]) {
    ui::say(&wording::folder_entries_count(entries.len()));
    for (name_label, size) in entries {
        ui::say(&wording::folder_entry_row(name_label, *size));
    }
}

pub(crate) fn folder_preview(len: usize, size: u64, sha_hex: &str, escaped: &str) {
    ui::say(&wording::folder_preview_header(len, size, sha_hex));
    indented_line(escaped);
}

pub(crate) fn folder_downloaded(path_label: &str, bytes: u64, sha_hex: &str) {
    ui::say(&wording::folder_downloaded(path_label, bytes, sha_hex));
}

pub(crate) fn folder_unmounted_note() {
    ui::say("  OS mount and device-name DNS integration are unavailable; this is not a mounted folder.");
}

#[cfg(test)]
mod relay_cause_tests {
    use filament_peerloop::relay_cause::RelayCause;

    /// The sentence names the device, its public address and the one UDP
    /// port to open there, with no one OS's firewall tool; behind a NAT it
    /// does not tell anyone to open a port on the device itself; a port that
    /// is not the peer's fixed one is never offered as a rule to add. No em
    /// dash in user text.
    #[test]
    fn the_relay_cause_names_the_port_to_open() {
        let fw = RelayCause { addr: "46.62.187.220:47822".parse().unwrap(), on_interface: true, port_fixed: true };
        let line = super::relay_cause_line(&crate::device_names::DeviceAddr::new("build-1"), &fw);
        assert!(line.contains("build-1 has a public address (46.62.187.220)"), "{line}");
        assert!(line.contains("open UDP port 47822 in its firewall") && !line.contains("ufw"), "{line}");
        let nat = RelayCause { addr: "102.89.84.102:47822".parse().unwrap(), on_interface: false, port_fixed: true };
        let line2 = super::relay_cause_line(&crate::device_names::DeviceAddr::new("mac"), &nat);
        assert!(line2.contains("NAT or firewall in front of mac") && !line2.contains("ufw"), "{line2}");
        let random = RelayCause { addr: "46.62.187.220:39001".parse().unwrap(), on_interface: true, port_fixed: false };
        let line3 = super::relay_cause_line(&crate::device_names::DeviceAddr::new("build-1"), &random);
        assert!(!line3.contains("open UDP port") && line3.contains("not build-1's fixed direct port"), "{line3}");
        for l in [line, line2, line3] {
            assert!(!l.contains('\u{2014}') && !l.contains('\u{2013}'), "{l}");
        }
    }
}
