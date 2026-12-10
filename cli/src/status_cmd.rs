//! The inspect commands (`tour`, `status`, `requests`) and the state helpers they share.
//!
//! These are the read-mostly commands: what this daemon is doing (`status_cmd`), a
//! guided first look (`tour_cmd`), and approving or denying what others asked for
//! (`requests_cmd`). Alongside them sit the pieces of mesh state those views depend
//! on: `delegated_device_state`, `mesh_enrolment`, and `detach_up`.
//!
//! NO CFG ANYWHERE: no member carries a definition- or statement-level attribute,
//! and no dependency this group calls is gated (checked with cfg-pair awareness).
//! No spawns and no nested fns either. All six are called from non-test modules, so
//! the crate-root re-export is a single unconditional group.
use crate::exit_codes::{err, ExitKind};
use crate::DeadlineClock;
use crate::PRINCIPAL_STATE_LAPSED;
use crate::PRINCIPAL_STATE_REVOKED;
use crate::cli_def::RequestsAction;
use crate::daemon_alive;
use crate::devices_store::devices_load;
use crate::effective_principal_deadline;
use crate::expose;
use crate::fleet_ui;
use crate::format_approval_expiry;
use crate::identity;
use crate::identity_flow::local_device_cert;
use crate::local_request;
use crate::pidfile;
use crate::request_entries;
use crate::ui;
use crate::up_log;
use std::io::IsTerminal;
use anyhow::{Result, anyhow};
use filament_peerloop::authkey_access::SelfMembership;
use serde_json::{Value, json};
use std::time::Duration;

/// Bare-command tour: what tunlion is, the current state, and the two or three
/// things you'd actually do next, adapted to whether you've paired anyone yet. No
/// flags to learn; `--help` still has the full surface. (CLI-UX work, point #2.)
pub(crate) fn tour_cmd() -> Result<()> {
    let color = ui::stdout_color();
    ui::say(&format!(
        "  {}  {}",
        ui::paint_when(color, ui::Tone::Brand, "tunlion"),
        ui::paint_when(color, ui::Tone::Dim, "/ one thread across every device"),
    ));
    ui::say("");
    match daemon_alive() {
        Some(pid) => ui::say(&format!(
            "  {} daemon up (pid {pid})",
            ui::paint_when(color, ui::Tone::Ok, ui::glyph_ok())
        )),
        None => ui::say(&format!(
            "  {} daemon not running",
            ui::paint_when(color, ui::Tone::Dim, "·")
        )),
    }
    let n = devices_load().len();
    let identity = identity::UserKey::load(&crate::platform::PlatformKeyStore)?;
    ui::say(&format!("  {n} device{}", if n == 1 { "" } else { "s" }));
    // U1: this screen READS the identity, it does not mint one. Bare `tunlion`
    // is the command people run to see what tunlion is, and it must not write
    // a private key as a side effect of being looked at, nor fail on the two
    // devices that cannot mint (joined, opt-out set). What U1 changes here is
    // the verdict: a missing identity stopped being a warning, because `init`
    // stopped being a precondition and the next verb creates the key itself.
    match identity {
        Some(key) => ui::say(&format!(
            "  identity {}",
            ui::paint_when(color, ui::Tone::Bold, &key.fingerprint())
        )),
        None if local_device_cert().is_some() => ui::say(&format!(
            "  identity {}",
            ui::paint_when(color, ui::Tone::Dim, "joined device (owner holds the key)")
        )),
        None => ui::say(&format!(
            "  identity {}",
            ui::paint_when(
                color,
                ui::Tone::Dim,
                "none yet: tunlion init, or tunlion join <invitation>"
            )
        )),
    }
    ui::say("");
    ui::say(&ui::paint_when(color, ui::Tone::Dim, "  do this:"));
    let act = |cmd: &str, desc: &str| ui::say(&format!("    {:<24} {}", cmd, desc));
    act("tunlion send <file>", "send something");
    if n == 0 {
        act("tunlion add", "add a device or person");
    } else {
        act("tunlion mount", "open files from another device");
        // A real name from this device's list, so the line runs as printed.
        if let Some((first, _)) = devices_load().first() {
            act(&format!("tunlion shell {}", crate::refusal::word(first)), "open an authorized terminal");
        }
    }
    act("tunlion receive", "receive once");
    act("tunlion up", "serve: receive, mount, shell (each as its grants allow)");
    act("tunlion up --install", "the same, always-on");
    ui::say(&ui::paint_when(
        color,
        ui::Tone::Dim,
        "  more:  tunlion --help  /  tunlion devices  /  tunlion id",
    ));
    Ok(())
}

/// The identity as `--json` reports it, as two fields that each mean one
/// thing: `identity` is always the owner fingerprint (the same 8 hex `id`
/// shows) or null with none yet, and `role` is "owner" (holds the signing
/// key), "joined-device" (`id --json`'s spelling) or null. `identity` used to be
/// a fingerprint on one device and the string "joined" on another.
pub(crate) fn identity_fields(membership: Option<&(SelfMembership, String)>) -> (Value, Value) {
    match identity::UserKey::load(&crate::platform::PlatformKeyStore) {
        Ok(Some(key)) => (json!(key.fingerprint()), json!("owner")),
        _ => match local_device_cert() {
            Some(cert) => (json!(owner_fingerprint(&cert.user_pub)), json!("joined-device")),
            // Joined with an auth key: no owner key, no certificate. The
            // device belongs to a mesh, not to an owner fingerprint it holds.
            None => match membership {
                Some((SelfMembership::Key(_), _)) => (Value::Null, json!("key-joined")),
                _ => (Value::Null, Value::Null),
            },
        },
    }
}

/// `status --json`'s `device`: this device's key and key name. Pure.
pub(crate) fn device_json(key: Option<&[u8; 32]>) -> Value {
    match key {
        Some(k) => json!({ "key": hex::encode(k), "keyName": filament_peerloop::petname::key_name(k) }),
        None => Value::Null,
    }
}

/// `status --json`'s `membership`. Pure.
pub(crate) fn membership_json(m: Option<&(SelfMembership, String)>) -> Value {
    let end = |t: i64| (t != tunlion_access::FOREVER).then_some(t);
    match m {
        None => Value::Null,
        Some((SelfMembership::Owner { until }, mesh)) => json!({
            "by": "owner",
            "mesh": mesh,
            "until": end(*until),
        }),
        Some((SelfMembership::Key(k), mesh)) => json!({
            "by": "key",
            "mesh": mesh,
            "keyId": k.key_id,
            "groups": k.groups,
            "until": end(k.until),
            "ephemeral": k.ephemeral,
        }),
    }
}

/// What `id` says on a device that holds no owner key and no certificate but
/// joined its mesh with an auth key: what it is, instead of "no identity yet".
/// `None` for anything else, which keeps the no-identity answer. The text
/// names no key, device or mesh ID; `--json` carries the same `membership`
/// object as `status --json`. Pure.
pub(crate) fn id_key_member_view(m: Option<&(SelfMembership, String)>, name: &str, json: bool) -> Option<String> {
    let (SelfMembership::Key(k), _) = m? else { return None };
    if json {
        let v = json!({
            "ok": true,
            "verb": "id",
            "name": name,
            "configured": true,
            "identity": Value::Null,
            "role": "key-joined",
            "membership": membership_json(m),
        });
        return Some(serde_json::to_string_pretty(&v).unwrap_or_default());
    }
    let at = (k.until != tunlion_access::FOREVER).then(|| format_approval_expiry(k.until.max(0) as u64));
    let ends = match (k.ephemeral, at) {
        (true, Some(t)) => format!("ephemeral: ends on `tunlion down`, or at {t}"),
        (true, None) => "ephemeral: ends on `tunlion down`".to_string(),
        (false, Some(t)) => format!("ends at {t}"),
        (false, None) => "no end set".to_string(),
    };
    let groups = if k.groups.is_empty() { "none".to_string() } else { k.groups.join(", ") };
    Some(format!(
        "  role:              mesh member by auth key (no owner signing key)\n  groups:            {groups}\n  membership:        {ends}"
    ))
}

/// The fingerprint of an owner public key, as `UserKey::fingerprint` renders
/// it. Pure.
pub(crate) fn owner_fingerprint(user_pub: &[u8; 32]) -> String {
    hex::encode(user_pub).chars().take(8).collect()
}

/// The daemon pid whose bound-port record counts: only a daemon that answers
/// serves anything. A frozen or wedged one binds nothing a peer can use.
fn serving_pid(pid: Option<u32>, responding: Option<bool>) -> Option<u32> {
    pid.filter(|_| responding != Some(false))
}

/// How long `status` waits for the daemon to answer on its control socket.
const STATUS_PROBE: Duration = Duration::from_millis(1500);

/// The status line while this device is in lockdown. Pure.
pub(crate) fn lockdown_line(on: bool) -> Option<&'static str> {
    on.then_some(LOCKDOWN_LINE)
}

/// What status says when the lockdown setting cannot be read: it counts as
/// off, why, and the command that sets it again. Pure.
pub(crate) fn lockdown_problem_line(problem: &str) -> String {
    format!("Lockdown counts as off here: {problem}. To lock this device down, run:  tunlion set lockdown on")
}

/// What status and the window say while lockdown is on (owner wording).
pub(crate) const LOCKDOWN_LINE: &str = "Locked down: no remote access to this device";

pub(crate) async fn status_cmd(json: bool) -> Result<()> {
    // A live pid is not a working daemon. Ask it something, briefly: a stopped
    // (SIGSTOP) or wedged daemon, or one whose control socket could not be
    // created, keeps its pid and used to be reported "up".
    let pid_alive = daemon_alive();
    let responding = match pid_alive {
        Some(_) => crate::ctl::daemon_responds(STATUS_PROBE).await,
        None => Some(false),
    };
    // Suspended (SIGSTOP) is told apart from wedged where the kernel says so.
    let suspended = pid_alive.is_some_and(|p| crate::platform::process_stopped(p) == Some(true));
    // A daemon on its way up (or down) is neither "not running" nor wedged.
    // `up` takes the election lock first and writes its pidfile only after
    // the inbox and the sweep of what a previous daemon left, and it opens
    // its control socket after that. A `status` in the first window found no
    // pidfile and said "not running" right after `launchctl kickstart`; in
    // the second it found a pid that did not answer and said "wedged". The
    // first is the lock held with no pidfile (a daemon that is stopping is
    // in it too: it removes its pidfile before it lets go of the lock); the
    // second is a pidfile younger than the start grace `up` itself allows.
    let starting = match pid_alive {
        None => crate::daemon_stop::election_holder(),
        Some(p) if responding == Some(false) && !suspended && crate::up_logs::pidfile_is_young() => Some(p),
        Some(_) => None,
    };
    // Answering is not serving either: a daemon whose signaling link is down
    // or flapping answers here while no peer can reach it. It reports its link.
    // Nor does a daemon whose store reads have stopped coming back (its read
    // lane is stuck): peers' events and warm-link requests wait behind it.
    let (signaling, read_lane) = if responding == Some(true) {
        crate::daemon_health::health().await
    } else {
        (None, None)
    };
    let degraded = signaling
        .as_ref()
        .and_then(crate::daemon_health::degraded_reason)
        .or_else(|| read_lane.as_ref().and_then(crate::daemon_health::read_lane_reason));
    // The peers it holds a live link to: those links do not need the server,
    // so while it is off the server they are what still works (#940).
    let warm = if responding == Some(true) { crate::ctl::try_list_warm().await } else { None };
    let linked = crate::daemon_health::linked_names(warm.as_ref());
    // Links the daemon refused because the peer did not run the link key
    // exchange, with the reason (empty when none; null when no daemon answered).
    let refused = crate::daemon_health::refused_links(warm.as_ref());
    let off_server = signaling.as_ref().is_some_and(|s| s["state"] != "connected");
    // The verdict comes first, before anything is printed: the human text, the
    // JSON and the exit code are three renderings of ONE answer. `--json` used
    // to say `"ok": true` with exit 0 for a daemon that was down or frozen,
    // while the same question without `--json` exited 11 or 6.
    let membership = crate::auth_keys::self_membership();
    let code = status_identity_code(
        status_exit_code(pid_alive.is_some(), responding),
        crate::identity_flow::has_identity() || membership.is_some(),
    );
    // ...and a reader that closes the pipe early (`status | head -1`) must not
    // turn that answer into 0: the closed-pipe exit is this code (ui.rs).
    crate::ui::exit_code_on_closed_pipe(code);
    // The SOCKS proxy runs inside the daemon, so it serves only while the
    // daemon answers: a frozen daemon's proxy record still names a live pid
    // and was reported `"proxy": {"running": true}`.
    let proxy = proxy_if_serving(responding, crate::proxy_state::current());
    let daemon_version = crate::daemon_version::current();
    if json {
        let pid = pid_alive;
        // `bound` is what the daemon actually serves, read from its own record
        // AND the live endpoint. The record alone is history: a matching PID
        // with L3 down was reported as serving by both outputs.
        let bound = expose::bound_state(serving_pid(pid_alive, responding));
        let l3 = crate::l3_state::current().await;
        let l3_ready = crate::l3_state::is_ready(&l3);
        let exposed: Vec<Value> = expose::load()
            .iter()
            .map(|b| {
                json!({
                    "port": b.port,
                    "target": b.target,
                    "peers": b.peers.clone().unwrap_or_default(),
                    "bound": expose::bound_now(&bound, b, l3_ready),
                })
            })
            .collect();
        // Structured transfer records from both directions, newest last.
        let recent = crate::transfer_history::recent(RECENT);
        let (identity, role) = identity_fields(membership.as_ref());
        // One line, like every other `--json` answer (ui::json_out): a script
        // reads it with one `readline`, and `| head -1` is the whole document.
        // It was pretty-printed over ~40 lines.
        let names_json = {
            crate::names_doctor::status_names_json(std::env::consts::OS, &crate::names_doctor::facts())
        };
        ui::json_out(&json!({
                "verb": "status",
                // `ok` is the exit code's answer: true only when a daemon
                // serves this config dir and answers. `error` names why not.
                "ok": code == 0,
                "error": departed_error(status_error(code, pid, starting), crate::auth_keys::departed_at()),
                "running": pid.is_some(),
                "pid": pid,
                // A daemon holds this config's election and is not serving
                // yet: it is starting (or, with no pidfile, stopping). The
                // exit code and `error` are unchanged; ask again shortly.
                "starting": starting,
                // false: a process holds the pidfile but does not answer on its
                // control socket. null: this platform cannot ask.
                "responding": responding,
                "suspended": suspended,
                // The daemon's own view of its signaling link, and the reason
                // it is degraded (null when healthy or not running).
                "signaling": signaling,
                // Its store-read lane (`ok`, `stuck`, `failing`; null when
                // not running or too old to say).
                "read_lane": read_lane,
                "degraded": degraded,
                // The peers the daemon holds a live link to now (sorted
                // names; null when no daemon answered). Established links
                // do not need the server, so these stay reachable while
                // `signaling` is not connected.
                "linked": linked,
                // Peers whose link was refused, each {name, reason, at}: the
                // link key exchange did not run. Null when no daemon answered.
                "refused": refused.as_ref().map(|r| {
                    r.iter().map(|(n, why, at)| json!({ "name": n, "reason": why, "at": at })).collect::<Vec<_>>()
                }),
                // The running daemon's build (up.version): pid, version,
                // api_version, sha, supervised, and stale_binary when the
                // file it started from was replaced. Null when no daemon runs
                // or its record does not name the live pid.
                "daemon": daemon_version.as_ref().map(|(i, _)| i),
                "devices": devices_load().len(),
                // This device's lockdown (`tunlion set lockdown`): true while
                // it refuses every remote access but files.
                "lockdown": crate::settings::lockdown_on(),
                // Why the lockdown setting cannot be trusted (it then counts
                // as off), or null.
                "lockdown_problem": crate::settings::lockdown_problem(),
                // The local names this device answers to, or when they start.
                "names": names_json,
                // A running daemon's inbox that is missing or not a directory
                // (null when fine, or when no daemon runs).
                "inbox_problem": pid
                    .is_some()
                    .then(|| crate::recv_files::inbox_problem(&crate::recv_files::inbox_to_check(true)))
                    .flatten(),
                "exposed": exposed,
                // The live overlay endpoint, with the inbound gate's drops per
                // peer and reason under `access` (null fields when not running).
                "l3": l3,
                "recent": recent,
                // Always the owner fingerprint or null; `role` says whether
                // this device is the owner or a joined one. Read only; status
                // never mints.
                "identity": identity,
                "role": role,
                // This device's key (`key`, 64 hex) and the name others
                // address it by when no petname is given (`keyName`), or
                // null when the key cannot be read.
                "device": device_json(crate::overlay::overlay_pubkey_bytes().ok().as_ref()),
                // Its membership in its access mesh: `by` "owner" (enrolled
                // with owner proof) or "key" (an auth key, with the key, its
                // groups, its end and whether it is ephemeral), and the
                // mesh's ID; null when it is not a member now.
                "membership": membership_json(membership.as_ref()),
                // The SOCKS proxy the daemon auto-starts without a TUN: its
                // address and how to use it (the token's PATH, never the
                // token), or null when none is running.
                "proxy": crate::proxy_state::to_json(proxy.as_ref()),
                // Interrupted transfers waiting in the inbox for a resume, with
                // their size, age and when they expire.
                "partials": crate::recv_files::partials_json(
                    &crate::recv_files::inbox_to_check(pid.is_some()),
                ),
            }));
        return match code {
            0 => Ok(()),
            code => std::process::exit(code),
        };
    }
    if !crate::identity_flow::has_identity() && membership.is_none() {
        let why = if crate::auth_keys::departed_at().is_some() {
            crate::auth_keys::KEY_DEVICE_LEFT
        } else {
            crate::identity_flow::NO_IDENTITY_MSG
        };
        ui::say(&format!("  {} {why}", ui::paint(ui::Tone::Dim, "·")));
    }
    if let Some(line) = lockdown_line(crate::settings::lockdown_on()) {
        ui::say(&format!("  {}", ui::paint(ui::Tone::Warn, line)));
    }
    if let Some(problem) = crate::settings::lockdown_problem() {
        ui::say(&format!("  {}", ui::paint(ui::Tone::Warn, &lockdown_problem_line(&problem))));
    }
    match pid_alive {
        _ if starting.is_some() => {
            let pid = starting.unwrap_or_default();
            let what = if pid_alive.is_some() {
                "starting: its control socket is not open yet"
            } else {
                "starting or stopping: it holds this config's daemon lock and has no pidfile"
            };
            ui::say(&format!(
                "  {} {what} (pid {pid}); `tunlion status` again in a moment",
                ui::paint(ui::Tone::Warn, "!"),
            ))
        }
        Some(pid) if responding == Some(false) && suspended => ui::say(&format!(
            "  {} running but not responding (pid {pid}): it is suspended (SIGSTOP), so it serves nothing. `kill -CONT {pid}` resumes it; `tunlion down` stops it",
            ui::paint(ui::Tone::Err, ui::glyph_err()),
        )),
        Some(pid) if responding == Some(false) => {
            let sock = crate::ctl::control_sock_path();
            // Say which: no socket at all (it was never bound, or was removed)
            // is a different fault from a socket nobody answers on.
            let at = if sock.exists() {
                format!("it did not answer on its control socket ({}) within {}s", sock.display(), STATUS_PROBE.as_secs_f32())
            } else {
                format!("its control socket ({}) does not exist", sock.display())
            };
            ui::say(&format!(
                "  {} running but not responding (pid {pid}): {at}. It may be stopped (SIGSTOP) or wedged; `tunlion down` then `tunlion up` restarts it",
                ui::paint(ui::Tone::Err, ui::glyph_err()),
            ))
        }
        Some(pid) if degraded.is_some() => {
            ui::say(&format!(
                "  {} up but degraded (pid {pid}): {}",
                ui::paint(ui::Tone::Warn, "!"),
                degraded.as_deref().unwrap_or_default()
            ));
            if let Some(linked) = linked.as_ref().filter(|_| off_server) {
                ui::say(&format!("    {}", crate::daemon_health::linked_line(linked)));
            }
        }
        Some(pid) => ui::say(&format!(
            "  {} up (pid {pid})",
            ui::paint(ui::Tone::Ok, ui::glyph_ok())
        )),
        // Said above: it left, and `up` refuses here.
        None if crate::auth_keys::departed_at().is_some() => ui::say(&format!(
            "  {} not running",
            ui::paint(ui::Tone::Dim, "·")
        )),
        None => ui::say(&format!(
            "  {} not running, start with: tunlion up",
            ui::paint(ui::Tone::Dim, "·")
        )),
    }
    for line in crate::daemon_health::refused_lines(refused.as_deref().unwrap_or_default()) {
        ui::say(&format!("  {} {line}", ui::paint(ui::Tone::Err, ui::glyph_err())));
    }
    // Kernel or userspace overlay, and what that means for other apps here.
    if pid_alive.is_some() && responding != Some(false) {
        let l3 = crate::l3_state::current().await;
        if crate::l3_state::is_ready(&l3) {
            ui::say(&format!("  overlay: {}", l3["mode"].as_str().unwrap_or("none")));
            for note in crate::l3_state::native_notes(&l3) {
                ui::say(&format!("    {}", ui::paint(ui::Tone::Dim, &note)));
            }
        }
    }
    if let Some(note) = crate::platform::network_helper_note() {
        ui::say(&format!("  {} {note}", ui::paint(ui::Tone::Warn, "!")));
    }
    if let Some((info, sup)) = daemon_version.filter(|(i, _)| i.stale_binary) {
        ui::say(&format!(
            "  {} {}",
            ui::paint(ui::Tone::Warn, "!"),
            crate::daemon_version::stale_advice(&info, sup)
        ));
    }
    let n = devices_load().len();
    ui::say(&format!(
        "  {} known device{}",
        n,
        if n == 1 { "" } else { "s" }
    ));
    ui::say(&format!("  {}", crate::names_doctor::status_names_line(std::env::consts::OS, &crate::names_doctor::facts())));
    // An inbox deleted under a running daemon refused every file with a bare
    // "No such file or directory"; say so here rather than at the next send.
    // Only for a running daemon: before the first `up` there is no inbox yet,
    // and that is not a problem.
    if let Some(problem) = pid_alive
        .is_some()
        .then(|| crate::recv_files::inbox_problem(&crate::recv_files::inbox_to_check(true)))
        .flatten()
    {
        ui::say(&format!("  {} {problem}", ui::paint(ui::Tone::Warn, "!")));
    }
    let exposed = expose::load();
    if !exposed.is_empty() {
        let bound = expose::bound_state(serving_pid(pid_alive, responding));
        let l3 = crate::l3_state::current().await;
        let l3_ready = crate::l3_state::is_ready(&l3);
        ui::say(&ui::paint(ui::Tone::Dim, "  exposed on the overlay:"));
        for b in exposed {
            let scope = match &b.peers {
                Some(p) if !p.is_empty() => p.join(","),
                _ => "any".into(),
            };
            let state = if expose::bound_now(&bound, &b, l3_ready) {
                String::new()
            } else if !l3_ready {
                ui::paint(ui::Tone::Warn, "  NOT bound (no live L3 endpoint)")
            } else {
                ui::paint(ui::Tone::Warn, "  NOT bound (configured only)")
            };
            ui::say(&format!(
                "    :{} {} {}  ({}){state}",
                b.port,
                ui::glyph_arrow(),
                b.target,
                scope
            ));
        }
    }
    if let Some(p) = &proxy {
        for line in crate::proxy_state::status_lines(p) {
            ui::say(&line);
        }
    }
    for line in crate::recv_files::partial_status_lines(
        &crate::recv_files::inbox_to_check(pid_alive.is_some()),
    ) {
        ui::say(&line);
    }
    let recent = crate::transfer_history::recent(RECENT);
    if !recent.is_empty() {
        ui::say(&ui::paint(ui::Tone::Dim, "  recent transfers:"));
        for r in &recent {
            ui::say(&format!("    {}", crate::transfer_history::human_line(r)));
        }
    } else if let Ok(log) = std::fs::read_to_string(up_log()) {
        // A daemon from before the structured history only has its log.
        let recent: Vec<&str> = log.lines().rev().take(RECENT).collect();
        if !recent.is_empty() {
            ui::say(&ui::paint(ui::Tone::Dim, "  recent receives:"));
            for l in recent.iter().rev() {
                ui::say(&format!("    {l}"));
            }
        }
    }
    match code {
        0 => Ok(()),
        code => std::process::exit(code),
    }
}

/// The proxy to report: the recorded one, only while its daemon answers (a
/// platform that cannot ask, `responding` null, keeps the record). Pure.
pub(crate) fn proxy_if_serving<T>(responding: Option<bool>, proxy: Option<T>) -> Option<T> {
    proxy.filter(|_| responding != Some(false))
}

/// The `error` object `status --json` carries when it exits nonzero, in the
/// shape every verb's failure envelope uses (`code` token, `exit`, `message`),
/// or null when the daemon serves and answers. Pure.
pub(crate) fn status_error(code: i32, pid: Option<u32>, starting: Option<u32>) -> Value {
    match code {
        0 => Value::Null,
        // On its way up or down: not "no daemon", and not "wedged". The code
        // and exit stay those of the state it is in.
        _ if starting.is_some() && code != 9 => json!({
            "code": if code == STATUS_NOT_RUNNING { "not_running" } else { "unreachable" },
            "exit": code,
            "message": format!(
                "a daemon (pid {}) is starting or stopping for this config directory; ask again in a moment",
                starting.unwrap_or_default()
            ),
        }),
        9 => json!({
            "code": "no_identity",
            "exit": code,
            "message": crate::identity_flow::NO_IDENTITY_MSG,
        }),
        STATUS_NOT_RUNNING => json!({
            "code": "not_running",
            "exit": code,
            "message": "no daemon is running for this config directory; start it with `tunlion up`",
        }),
        _ => json!({
            "code": "unreachable",
            "exit": code,
            "message": format!(
                "the daemon (pid {}) is running but did not answer on its control socket",
                pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into())
            ),
        }),
    }
}

/// What this device should hear when it LEFT its mesh (an ephemeral
/// `down`): `departed`, whether a daemon runs or not, never "run init" or
/// "start it with `tunlion up`" (which refuses there). The exit code stays
/// the status code. Pure.
pub(crate) fn departed_error(error: Value, departed_at: Option<u64>) -> Value {
    match departed_at {
        Some(at) if !error.is_null() => json!({
            "code": "departed",
            "exit": error["exit"].clone(),
            "message": crate::auth_keys::KEY_DEVICE_LEFT,
            "departedAt": at,
        }),
        _ => error,
    }
}

/// `status` exits 0 only when a daemon serves this config dir and answers.
/// Otherwise a script branches on the code instead of parsing prose (it exited
/// 0 for both of these):
///
/// - 11 (`STATUS_NOT_RUNNING`): no daemon serves this config dir.
/// - 6 (`unreachable` in the exit-code taxonomy): a daemon holds this config
///   dir but did not answer on its control socket in time (suspended, wedged,
///   or no socket).
///
/// `status --json` exits with the SAME code, with `"ok"` equal to `code == 0`
/// and an `error` naming the reason; the data fields (`running`,
/// `responding`, ...) are all still there. It used to exit 0 with `"ok": true`
/// for a down or frozen daemon, so a script gating on `status --json` went
/// ahead against a machine the plain `status` called down. A platform that
/// cannot ask the daemon (`responding` null) is not a failure.
pub(crate) fn status_exit_code(running: bool, responding: Option<bool>) -> i32 {
    match (running, responding) {
        (false, _) => STATUS_NOT_RUNNING,
        (true, Some(false)) => STATUS_NOT_RESPONDING,
        _ => 0,
    }
}

/// A daemon that answers on a device with no identity is not "ok, up": it can
/// receive by code and nothing else, and every verb that names a device fails
/// with 9. status said "up" and exited 0 there, so a script gating on it went
/// ahead and hit 9 on its next command. The daemon's own trouble (11, 6) is
/// the more urgent answer and wins. Pure.
pub(crate) fn status_identity_code(code: i32, has_identity: bool) -> i32 {
    if code == 0 && !has_identity {
        crate::exit_codes::ExitKind::NoIdentity.code()
    } else {
        code
    }
}

/// No daemon serves this config dir. A status-only code (like `up`'s 10),
/// listed under EXIT CODES in `tunlion --help`.
pub(crate) const STATUS_NOT_RUNNING: i32 = crate::exit_codes::STATUS_NOT_RUNNING;
/// A daemon runs but did not answer in time: the taxonomy's 6, `unreachable`
/// ("did not answer in time"), so one number keeps one meaning across verbs.
pub(crate) const STATUS_NOT_RESPONDING: i32 = 6;

#[cfg(test)]
mod status_exit_tests {
    use super::status_exit_code;

    /// J6: status with no identity but a daemon running said "ok up", exit 0.
    #[test]
    fn a_daemon_with_no_identity_is_status_9() {
        use super::status_identity_code as id;
        assert_eq!(id(0, true), 0);
        assert_eq!(id(0, false), 9, "answers, but no identity: the taxonomy's 9");
        assert_eq!(id(11, false), 11, "no daemon is the more urgent answer");
        assert_eq!(id(6, false), 6, "a frozen daemon is the more urgent answer");
        let e = super::status_error(9, Some(1), None);
        assert_eq!(e["code"], serde_json::json!("no_identity"));
        assert_eq!(e["exit"], serde_json::json!(9));
        // A device that left its mesh is told so, not to run init.
        let d = super::departed_error(e.clone(), Some(5));
        assert_eq!(d["code"], serde_json::json!("departed"));
        assert_eq!(d["exit"], serde_json::json!(9));
        assert_eq!(super::departed_error(e.clone(), None), e);
        // No daemon on a departed dir: departed too, with the status exit.
        let down = super::departed_error(super::status_error(super::STATUS_NOT_RUNNING, None, None), Some(5));
        assert_eq!(down["code"], serde_json::json!("departed"));
        assert_eq!(down["exit"], serde_json::json!(super::STATUS_NOT_RUNNING));
        assert_eq!(super::departed_error(serde_json::Value::Null, Some(5)), serde_json::Value::Null);
    }

    /// A device that joined with an auth key is a member: status says by
    /// what, in which mesh, with which key and groups; its own key is named.
    #[test]
    fn a_key_joined_device_reports_its_membership_and_key() {
        use filament_peerloop::authkey_access::{KeyMember, SelfMembership};
        let k = KeyMember {
            device: [7; 32],
            key_id: "79f5a8270fccf810".into(),
            groups: vec!["ci".into()],
            until: tunlion_access::FOREVER,
            ephemeral: true,
        };
        let m = (SelfMembership::Key(k), "ed746647ec436dda".to_string());
        let v = super::membership_json(Some(&m));
        assert_eq!(v["by"], serde_json::json!("key"));
        assert_eq!(v["mesh"], serde_json::json!("ed746647ec436dda"));
        assert_eq!(v["groups"], serde_json::json!(["ci"]));
        assert_eq!(v["until"], serde_json::Value::Null, "no end of its own");
        assert_eq!(v["ephemeral"], serde_json::json!(true));
        let o = (SelfMembership::Owner { until: 5 }, "aa".to_string());
        assert_eq!(super::membership_json(Some(&o))["by"], serde_json::json!("owner"));
        assert_eq!(super::membership_json(None), serde_json::Value::Null);
        let d = super::device_json(Some(&[7; 32]));
        assert_eq!(d["keyName"], serde_json::json!("07070707070707070707"));
        assert_eq!(super::device_json(None), serde_json::Value::Null);
    }

    /// `id` on an auth-key member says what it is, with no key, device or
    /// mesh ID in the text; on a device that is no member it gives nothing,
    /// so the caller keeps the no-identity answer.
    #[test]
    fn id_describes_a_key_member_and_leaves_no_identity_alone() {
        use filament_peerloop::authkey_access::{KeyMember, SelfMembership};
        let k = |until, ephemeral| KeyMember {
            device: [7; 32],
            key_id: "79f5a8270fccf810".into(),
            groups: vec!["ci".into()],
            until,
            ephemeral,
        };
        let mesh = "ed746647ec436dda".to_string();
        let m = (SelfMembership::Key(k(tunlion_access::FOREVER, true)), mesh.clone());
        let text = super::id_key_member_view(Some(&m), "box", false).expect("a key member is described");
        assert!(text.contains("mesh member by auth key"), "{text}");
        assert!(text.contains("groups:            ci"), "{text}");
        assert!(text.contains("ephemeral: ends on `tunlion down`"), "{text}");
        for id in ["79f5a827", "ed746647", "0707070707"] {
            assert!(!text.contains(id), "{id} in {text}");
        }
        let timed = (SelfMembership::Key(k(1_800_000_000, false)), mesh.clone());
        let text = super::id_key_member_view(Some(&timed), "box", false).unwrap();
        assert!(text.contains("ends at 2027-01-15 08:00 UTC"), "{text}");
        let v: serde_json::Value =
            serde_json::from_str(&super::id_key_member_view(Some(&m), "box", true).unwrap()).unwrap();
        assert_eq!(v["ok"], serde_json::json!(true));
        assert_eq!(v["role"], serde_json::json!("key-joined"));
        assert_eq!(v["identity"], serde_json::Value::Null);
        assert_eq!(v["membership"]["groups"], serde_json::json!(["ci"]));
        assert_eq!(v["membership"]["ephemeral"], serde_json::json!(true));
        // No membership, or an owner-enrolled one: not this answer.
        assert_eq!(super::id_key_member_view(None, "box", false), None);
        assert_eq!(super::id_key_member_view(None, "box", true), None);
        let owner = (SelfMembership::Owner { until: 5 }, mesh);
        assert_eq!(super::id_key_member_view(Some(&owner), "box", false), None);
    }

    #[test]
    fn status_exits_nonzero_unless_a_daemon_serves_and_answers() {
        assert_eq!(status_exit_code(true, Some(true)), 0);
        assert_eq!(status_exit_code(true, None), 0, "a platform that cannot ask is not a failure");
        assert_eq!(status_exit_code(true, Some(false)), 6);
        assert_eq!(status_exit_code(false, Some(false)), 11);
        assert_eq!(status_exit_code(false, None), 11);
    }

    /// A `down` that ran after the spawn vetoes "detached", even while the
    /// stopping daemon is still alive with its pidfile in place.
    #[test]
    fn up_detach_never_claims_a_daemon_a_down_is_stopping() {
        use super::may_claim_detached as claim;
        assert!(claim(true, true, false));
        assert!(!claim(true, true, true), "a down since the spawn: it is stopping");
        assert!(!claim(false, true, false), "the child exited");
        assert!(!claim(true, false, false), "another process holds the pidfile");
    }

    /// A frozen daemon's proxy is not reported as running.
    #[test]
    fn a_proxy_is_reported_only_while_its_daemon_answers() {
        use super::proxy_if_serving;
        assert_eq!(proxy_if_serving(Some(false), Some(1080)), None);
        assert_eq!(proxy_if_serving(Some(true), Some(1080)), Some(1080));
        assert_eq!(proxy_if_serving(None, Some(1080)), Some(1080));
        assert_eq!(proxy_if_serving::<u16>(Some(true), None), None);
    }

    /// The JSON's `ok` and `error` are the exit code, said again: never
    /// `ok: true` beside a daemon that is down or not answering.
    #[test]
    fn status_json_error_matches_the_exit_code() {
        use super::status_error;
        assert!(status_error(0, Some(7), None).is_null());
        let down = status_error(status_exit_code(false, Some(false)), None, None);
        assert_eq!(down["code"], "not_running");
        assert_eq!(down["exit"], 11);
        let frozen = status_error(status_exit_code(true, Some(false)), Some(2830), None);
        assert_eq!(frozen["code"], "unreachable");
        assert_eq!(frozen["exit"], 6);
        assert!(frozen["message"].as_str().unwrap().contains("2830"));
        // Starting: the same code and exit, never "no daemon is running".
        let starting = status_error(status_exit_code(false, Some(false)), None, Some(4242));
        assert_eq!((starting["code"].as_str(), starting["exit"].as_i64()), (Some("not_running"), Some(11)));
        let msg = starting["message"].as_str().unwrap();
        assert!(msg.contains("starting") && msg.contains("4242") && !msg.contains("no daemon"), "{msg}");
    }
}

/// How many transfers `status` shows.
const RECENT: usize = 8;

/// Human state text for a DELEGATED device's row, quoting the binding clock
/// from effective_principal_deadline (never restating a bound we do not compute).
/// Returns None for owner devices (they keep the existing cert countdown).
pub(crate) fn delegated_device_state(
    name: &str,
    cert: Option<&identity::DeviceCert>,
    now: u64,
    records: &[Value],
) -> Option<(String, ui::Tone)> {
    let cert = cert?;
    let record = records.iter().find(|d| d["name"].as_str() == Some(name))?;
    // REVOCATION FIRST, before the principal-kind gate. Revoking is a decision
    // about a device, not about a principal kind, and it applies to any record we
    // hold. A fleet sibling is indexed WITHOUT a delegated principal, so gating
    // this behind "delegated" meant `demote <sibling> --to cut` succeeded, wrote
    // certRevoked, correctly denied the device on reconnect, and then listed it
    // as perfectly healthy. A revocation you cannot see is one you cannot trust.
    if record["certRevoked"].as_bool() == Some(true)
        || record["principalState"].as_str() == Some(PRINCIPAL_STATE_REVOKED)
    {
        return Some(("revoked".to_string(), ui::Tone::Err));
    }
    if record["principalKind"].as_str() != Some("delegated") {
        return None;
    }
    let not_after = record["principalExpires"].as_u64();
    let last_seen = record["lastSeen"].as_u64();
    let max_offline = record["principalMaxOffline"].as_u64();
    let (deadline, clock) =
        effective_principal_deadline(cert.expires, not_after, last_seen, max_offline);
    if record["principalState"].as_str() == Some(PRINCIPAL_STATE_LAPSED) || deadline <= now {
        // The same word and the same time the gate refuses with ("access
        // expired at ..."), never the internal "lapsed".
        let at = match record["lapsedAt"].as_u64() {
            Some(l) if l > 0 && l < deadline => l,
            _ => deadline,
        };
        // `devices --json` calls a record marked lapsed before its invitation
        // ended "lapsed"; everything else past its deadline is "expired".
        let word = if record["principalState"].as_str() == Some(PRINCIPAL_STATE_LAPSED)
            && not_after.is_some_and(|e| e > now)
        {
            "lapsed"
        } else {
            "expired"
        };
        return Some((format!("{word} {}", format_approval_expiry(at)), ui::Tone::Warn));
    }
    let left = crate::device_view::remaining_span(deadline - now);
    Some((deadline_text(clock, &left), ui::Tone::Dim))
}

/// The countdown for the clock that binds, worded like the owner-device rows
/// ("cert expires in 90d"), so the same fact reads the same on every row: it
/// was "30d left (cert expires)" here and "expires in 90d" there. Pure.
pub(crate) fn deadline_text(clock: DeadlineClock, span: &str) -> String {
    match clock {
        DeadlineClock::CertExpiry => format!("cert expires in {span}"),
        DeadlineClock::AbsoluteStop => format!("access stops in {span}"),
        DeadlineClock::LivenessBudget => format!("offline budget ends in {span}"),
    }
}

#[cfg(test)]
mod deadline_text_tests {
    use super::deadline_text;
    use crate::DeadlineClock;

    #[test]
    fn every_clock_reads_as_what_ends_and_when() {
        assert_eq!(deadline_text(DeadlineClock::CertExpiry, "30d"), "cert expires in 30d");
        assert_eq!(deadline_text(DeadlineClock::AbsoluteStop, "5d"), "access stops in 5d");
        assert_eq!(deadline_text(DeadlineClock::LivenessBudget, "2d"), "offline budget ends in 2d");
    }
}

/// CLI handler for `tunlion requests`
pub(crate) async fn requests_cmd(action: Option<RequestsAction>) -> Result<()> {
    // One JSON document, nothing else: the report the tray and the window read.
    if crate::exit_codes::json_mode() {
        return crate::requests_report::requests_json().await;
    }
    match action {
        None => requests_list(false).await,
        Some(RequestsAction::List { all }) => requests_list(all).await,
        Some(RequestsAction::Approve { id, allow, duration }) => match id {
            None => pick_and_answer(false).await,
            Some(id) => match crate::cli_def::request_id(&id) {
                Some(crate::cli_def::RequestId::Signed(prefix)) => {
                    approve_signed(prefix, allow.as_deref(), duration.as_deref()).await
                }
                Some(crate::cli_def::RequestId::Consent(n)) => approve_legacy(n, allow, duration).await,
                None => crate::bail_usage!(
                    "'{id}' is neither a request id (1 to 20 digits) nor a signed request's hex id (at least 8 hex digits)"
                ),
            },
        },
        Some(RequestsAction::Deny { id }) => match id {
            None => pick_and_answer(true).await,
            Some(id) => match crate::cli_def::request_id(&id) {
                Some(crate::cli_def::RequestId::Signed(prefix)) => deny_signed(prefix).await,
                Some(crate::cli_def::RequestId::Consent(n)) => deny_legacy(n).await,
                None => crate::bail_usage!(
                    "'{id}' is neither a request id (1 to 20 digits) nor a signed request's hex id (at least 8 hex digits)"
                ),
            },
        },
    }
}

/// The plain, non-interactive list (3.5): live rows, the hidden count, the
/// footer, and a prose line for an older peer's consent asks (which have no
/// signed card; a working command is printed for them, C4).
async fn requests_list(all: bool) -> Result<()> {
    // C6's verbose view is the one `-v` names, and the hidden-count line
    // prints `tunlion requests -v`, so the flag must show them.
    let all = all || matches!(ui::verbosity(), ui::Level::Debug | ui::Level::Trace);
    let now = crate::capability::now_secs();
    let rows = crate::requests_report::signed_rows_here(now);
    let live: Vec<&crate::requests_report::SignedRow> =
        rows.iter().filter(|r| crate::requests_report::live_answerable(r)).collect();
    // Older requests this device could have answered: answered, withdrawn or
    // expired, which the default view leaves out (C6). Our own asks waiting
    // elsewhere are not "hidden" here.
    let hidden = rows
        .iter()
        .filter(|r| (r.request.target_is_here || r.answer_as_owner) && r.request.status != "pending")
        .count();
    let interactive = !all
        && ui::caps().live
        && std::io::stdin().is_terminal()
        && crate::policy::interactive_allowed();
    // An older tunlion's consent ask has no signed card (there is no device
    // key here to sign an answer with). When it is the only thing waiting, it
    // keeps its own list; the prose line below says how to answer it.
    let legacy = crate::ctl::try_list_pending().await;
    let legacy_rows = legacy
        .as_ref()
        .map(|v| request_entries(v, false))
        .unwrap_or_default();
    if live.is_empty() && !all && !legacy_rows.is_empty() {
        ui::say(&fleet_ui::requests::render_requests(&legacy_rows));
        return Ok(());
    }
    if interactive {
        return requests_screen(&live, now).await;
    }
    if live.is_empty() && !all {
        ui::say(&format!("  {}", crate::request_flow::NOTHING_WAITING));
        ui::say(&format!("  {}", ui::paint(ui::Tone::Dim, crate::request_flow::NEW_REQUESTS_HERE)));
    } else {
        let mut plain: Vec<crate::request_flow::PlainRow> = Vec::new();
        if all {
            for r in rows.iter() {
                let mut row = plain_row(r);
                if r.request.status != "pending" {
                    row.wants = None;
                    row.ago = format!("{} · {}", row.ago, r.request.status);
                }
                plain.push(row);
            }
        } else {
            for r in &live {
                plain.push(plain_row(r));
            }
        }
        for line in crate::request_flow::plain_rows(&plain) {
            ui::say(&line);
        }
        if hidden > 0 && !all {
            ui::say(&format!("  {}", crate::request_flow::hidden_line(hidden)));
        }
        if !live.is_empty() {
            ui::say(&format!("  {}", crate::request_flow::LIST_FOOTER));
        }
    }
    // Mixed: signed cards above, an older peer's asks named after them.
    if let Some(v) = legacy {
        let ids: Vec<u64> = v
            .get("requests")
            .and_then(|r| r.as_array())
            .map(|rows| {
                rows.iter()
                    .filter(|r| r["status"].as_str() == Some("pending"))
                    .filter_map(|r| r["id"].as_u64())
                    .collect()
            })
            .unwrap_or_default();
        if let Some(id) = ids.first().filter(|_| !live.is_empty()) {
            ui::say(&format!(
                "  {} older requests are waiting (from an earlier tunlion); approve one by its id:  tunlion requests approve {id}",
                ids.len()
            ));
        }
    }
    Ok(())
}

/// One row of the plain list, with names only (P6).
fn plain_row(r: &crate::requests_report::SignedRow) -> crate::request_flow::PlainRow {
    let verb = crate::request_flow::VerbTag::from_wire(&r.request.capability).unwrap_or(crate::request_flow::VerbTag::Shell);
    crate::request_flow::PlainRow {
        name: r.request.asker_name.clone(),
        verb,
        on: if r.request.target_is_here {
            crate::request_flow::here_in_sentence()
        } else {
            r.request.target.clone()
        },
        ago: crate::request_flow::ago_text(crate::capability::now_secs(), r.request.asked_at),
        wants: r.request.wants.as_deref().and_then(|w| {
            crate::request_flow::wants_phrase(Some(w)).map(|s| s.trim_start_matches("wants ").to_string())
        }),
    }
}

/// The interactive card list (3.4): the open requests waiting on this device,
/// newest first, one card each, answered in place.
async fn requests_screen(live: &[&crate::requests_report::SignedRow], now: u64) -> Result<()> {
    if live.is_empty() {
        ui::say(&format!("  {}", crate::request_flow::NOTHING_WAITING));
        ui::say(&format!("  {}", ui::paint(ui::Tone::Dim, crate::request_flow::NEW_REQUESTS_HERE)));
        return Ok(());
    }
    let mut rows: Vec<crate::requests_report::SignedRow> = live.iter().map(|r| (**r).clone()).collect();
    rows.sort_by(|a, b| b.request.asked_at.cmp(&a.request.asked_at));
    let today = crate::request_flow::today_end(now);
    let creds = crate::request_flow::credentials_here();
    let mut cards: Vec<crate::request_flow::ScreenCard> = rows
        .iter()
        .map(|r| crate::request_flow::ScreenCard::new(answer_card(r, &creds, now, today)))
        .collect();
    let header = crate::request_flow::list_header(rows.len());
    let mut answer = |ci: usize, accept: bool, pick: &str| -> Result<crate::request_flow::AnswerDone> {
        let row = rows[ci].clone();
        let verb = crate::request_flow::VerbTag::from_wire(&row.request.capability)
            .unwrap_or(crate::request_flow::VerbTag::Shell);
        // A second answer, or a request answered, withdrawn or expired
        // meanwhile, is refused: read the state again before signing (2.4).
        let fresh = crate::requests_report::signed_rows_here(now)
            .into_iter()
            .find(|r| r.request.request_id == row.request.request_id);
        let Some(fresh) = fresh else {
            return Ok(crate::request_flow::AnswerDone::Gone { done: "No longer waiting".into() });
        };
        if fresh.request.status != "pending" {
            let device = fresh.request.holder_device.clone().unwrap_or_default();
            return Ok(crate::request_flow::AnswerDone::Gone {
                done: crate::request_flow::done_elsewhere(&fresh.request.status, &device),
            });
        }
        let hash = match hex::decode(&row.request.request_id).ok().and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()) {
            Some(h) => h,
            None => return Ok(crate::request_flow::AnswerDone::Gone { done: "No longer waiting".into() }),
        };
        let on = if row.request.target_is_here {
            crate::request_flow::here_in_sentence()
        } else {
            row.request.target.clone()
        };
        let len = crate::request_flow::len_label(
            &crate::api_types::card_lengths(row.request.wants.as_deref())
                .into_iter()
                .find(|(v, _)| v.as_str() == pick)
                .map(|(_, l)| l)
                .unwrap_or_default(),
        );
        if accept {
            let end = crate::request_flow::pick_end(pick, now, today);
            let object = crate::request_flow::answer_object(hash, &row.asker_key, &row.target_key, verb, end);
            let signed = if row.request.target_is_here {
                crate::request_flow::sign_this_device(object)
            } else if let Some(proof) = creds.first() {
                crate::request_flow::sign_here(proof.proof, object)
            } else {
                return Ok(crate::request_flow::AnswerDone::Disabled {
                    line: crate::request_flow::answer_elsewhere_line(&row.request.target, &crate::display_name()),
                });
            };
            match signed {
                Ok(signed) => {
                    crate::request_flow::record(&signed)?;
                    Ok(crate::request_flow::AnswerDone::Signed {
                        done: crate::request_flow::done_accepted(&len),
                        result: Some(crate::request_flow::result_accepted(
                            &row.request.asker_name,
                            verb,
                            &on,
                            end,
                            now,
                        )),
                        ok: true,
                    })
                }
                Err(_) => Ok(crate::request_flow::AnswerDone::Disabled {
                    line: crate::request_flow::answer_elsewhere_line(&row.request.target, &crate::display_name()),
                }),
            }
        } else {
            let object = crate::request_flow::withdraw_object(hash);
            let signed = if row.request.target_is_here {
                crate::request_flow::sign_this_device(object)
            } else if let Some(proof) = creds.first() {
                crate::request_flow::sign_here(proof.proof, object)
            } else {
                return Ok(crate::request_flow::AnswerDone::Disabled {
                    line: crate::request_flow::answer_elsewhere_line(&row.request.target, &crate::display_name()),
                });
            };
            match signed {
                Ok(signed) => {
                    crate::request_flow::record(&signed)?;
                    Ok(crate::request_flow::AnswerDone::Signed {
                        done: crate::request_flow::done_declined(),
                        result: Some(crate::request_flow::result_declined()),
                        ok: false,
                    })
                }
                Err(_) => Ok(crate::request_flow::AnswerDone::Disabled {
                    line: crate::request_flow::answer_elsewhere_line(&row.request.target, &crate::display_name()),
                }),
            }
        }
    };
    let end = crate::request_flow::run_screen(
        &mut cards,
        false,
        Some(header.as_str()),
        crate::request_flow::LIST_LEGEND,
        &mut answer,
    )?;
    match end {
        crate::request_flow::ScreenEnd::AllAnswered => {
            ui::say(&format!("  {}", crate::request_flow::NOTHING_ELSE));
            Ok(())
        }
        crate::request_flow::ScreenEnd::Interrupted => std::process::exit(130),
        _ => Ok(()),
    }
}

/// The answerer's card for one signed request (3.4): who, what, which device,
/// until, and the credential the accept button names.
fn answer_card(
    r: &crate::requests_report::SignedRow,
    creds: &[crate::request_flow::HereProof],
    now: u64,
    today: u64,
) -> crate::request_flow::Card {
    let verb = crate::request_flow::VerbTag::from_wire(&r.request.capability).unwrap_or(crate::request_flow::VerbTag::Shell);
    let answer_here = r.request.target_is_here;
    let proof = if answer_here { None } else { creds.first().map(|c| c.proof) };
    let facts = crate::request_flow::Facts {
        asker: r.request.asker_name.clone(),
        asker_kind: r.asker_kind,
        target: r.request.target.clone(),
        target_is_here: answer_here,
        verb,
        as_root: false,
        wants: r.request.wants.clone(),
        made: r.request.asked_at,
        note: r.request.note.clone(),
        holds_until: None,
        lockdown: false,
        target_headless: false,
        kind: if answer_here { crate::request_flow::Kind::Here } else { crate::request_flow::Kind::Proof },
        proof,
        one_touch: false,
    };
    let mut card = crate::request_flow::Card::build(&facts, now, today);
    if !answer_here && proof.is_none() {
        card.disable(crate::request_flow::answer_elsewhere_line(&r.request.target, &crate::display_name()));
    }
    card
}

/// A bare `requests approve` / `requests deny` (C0): a picker of the open
/// requests, by their card title (names, never ids).
async fn pick_and_answer(decline: bool) -> Result<()> {
    let now = crate::capability::now_secs();
    let rows: Vec<crate::requests_report::SignedRow> = crate::requests_report::signed_rows_here(now)
        .into_iter()
        .filter(crate::requests_report::live_answerable)
        .collect();
    if rows.is_empty() {
        ui::say(&format!("  {}", crate::request_flow::NOTHING_WAITING));
        return Ok(());
    }
    if !(ui::caps().live && std::io::stdin().is_terminal() && crate::policy::interactive_allowed()) {
        let first = &rows[0];
        if decline {
            crate::bail_usage!(
                "a request id is needed: list them with `tunlion requests`, then withdraw the first: tunlion requests deny {id}",
                id = first.request.request_id
            );
        } else {
            crate::bail_usage!(
                "a request id is needed: list them with `tunlion requests`, then answer the first: tunlion requests approve {id}",
                id = first.request.request_id
            );
        }
    }
    let labels: Vec<String> = rows
        .iter()
        .map(|r| {
            let verb = crate::request_flow::VerbTag::from_wire(&r.request.capability)
                .unwrap_or(crate::request_flow::VerbTag::Shell);
            format!("{} asks to {}", r.request.asker_name, verb.words(false))
        })
        .collect();
    let Some(picked) = crate::codeentry::pick("Answer a request", &labels)? else {
        return Ok(());
    };
    let id = rows[picked].request.request_id.clone();
    if decline {
        deny_signed(&id).await
    } else {
        approve_signed(&id, None, None).await
    }
}

/// `requests approve <hex>`: sign the answer with the credential that can,
/// exactly the length picked (REQ-CARD), and say what was granted (2.4).
async fn approve_signed(id: &str, allow: Option<&str>, duration: Option<&str>) -> Result<()> {
    let now = crate::capability::now_secs();
    let rows = crate::requests_report::signed_rows_here(now);
    let Some(row) = find_signed(&rows, id) else {
        crate::bail_usage!("no request {id} is waiting; `tunlion requests` lists the open ones");
    };
    let verb = crate::request_flow::VerbTag::from_wire(&row.request.capability).unwrap_or(crate::request_flow::VerbTag::Shell);
    if row.request.mine {
        crate::bail_usage!(
            "request {} is yours; wait for its answer, or withdraw it: tunlion requests deny {}",
            short_id(&row.request.request_id),
            row.request.request_id
        );
    }
    if row.request.status != "pending" {
        return Err(err(ExitKind::Denied, "No longer waiting. Nothing was granted."));
    }
    if let Some(a) = allow {
        if !allow_matches(a, verb) {
            crate::bail_usage!(
                "request {} asks to {}; --allow must name it",
                short_id(&row.request.request_id),
                verb.words(false)
            );
        }
    }
    let (_pick, end) = choose_length(row, duration, now)?;
    let Some(hash) = decode_id(&row.request.request_id) else {
        crate::bail_usage!("request {} is not a request id", row.request.request_id);
    };
    let object = crate::request_flow::answer_object(hash, &row.asker_key, &row.target_key, verb, end);
    let signed = if row.request.target_is_here {
        crate::request_flow::sign_this_device(object)?
    } else if let Some(proof) = crate::request_flow::credentials_here().first().map(|c| c.proof) {
        // The owner's own devices, answered from the primary: the one touch is
        // the OS presence prompt (or the file owner key, which has none).
        crate::request_flow::sign_here(proof, object)?
    } else {
        return Err(err(
            ExitKind::Denied,
            "The owner's answer needs one touch, and no owner key is at hand here. Answer it on your primary device:  tunlion requests",
        ));
    };
    crate::request_flow::record(&signed)?;
    let on = if row.request.target_is_here {
        crate::request_flow::here_in_sentence()
    } else {
        row.request.target.clone()
    };
    ui::say(&format!(
        "  {}",
        crate::request_flow::result_accepted(&row.request.asker_name, verb, &on, end, now)
    ));
    Ok(())
}

/// `requests deny <hex>`: a decline from the target, or the asker's own
/// withdraw (the same object: an answer with no scope, told apart by signer).
async fn deny_signed(id: &str) -> Result<()> {
    let now = crate::capability::now_secs();
    let rows = crate::requests_report::signed_rows_here(now);
    let Some(row) = find_signed(&rows, id) else {
        crate::bail_usage!("no request {id} is waiting; `tunlion requests` lists the open ones");
    };
    if row.request.status != "pending" {
        return Err(err(ExitKind::Denied, crate::request_flow::result_gone(&row.request.asker_name)));
    }
    let Some(hash) = decode_id(&row.request.request_id) else {
        crate::bail_usage!("request {} is not a request id", row.request.request_id);
    };
    let object = crate::request_flow::withdraw_object(hash);
    let signed = if row.request.target_is_here || row.request.mine {
        crate::request_flow::sign_this_device(object)?
    } else if let Some(proof) = crate::request_flow::credentials_here().first().map(|c| c.proof) {
        crate::request_flow::sign_here(proof, object)?
    } else {
        return Err(err(
            ExitKind::Denied,
            "The owner's answer needs one touch, and no owner key is at hand here. Answer it on your primary device:  tunlion requests",
        ));
    };
    crate::request_flow::record(&signed)?;
    if row.request.mine {
        ui::say("  Withdrawn. Nothing was granted.");
    } else {
        ui::say(&format!("  {}", crate::request_flow::result_declined()));
    }
    Ok(())
}

/// The row whose id starts with `id` (a prefix is enough to name one).
fn find_signed<'a>(
    rows: &'a [crate::requests_report::SignedRow],
    id: &str,
) -> Option<&'a crate::requests_report::SignedRow> {
    let want = id.to_ascii_lowercase();
    rows.iter().find(|r| r.request.request_id.starts_with(&want))
}

/// A hash from a request id. Pure.
fn decode_id(id: &str) -> Option<[u8; 32]> {
    hex::decode(id).ok().and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
}

/// A request id as a message prints it (contract 4): 12 hex digits, more when
/// those 12 are all decimal digits, until a letter appears or there are 21, so
/// a printed id can never be mistaken for a consent ask's number. Ids are
/// `--json`/verbose material (P6), so this only ever appears inside a command.
fn short_id(id: &str) -> &str {
    let bytes = id.as_bytes();
    let mut end = bytes.len().min(12);
    if bytes[..end].iter().all(|b| b.is_ascii_digit()) {
        while end < bytes.len() && end < 21 && bytes[end].is_ascii_digit() {
            end += 1;
        }
    }
    &id[..end]
}

/// An answer may only grant a length the card offered (R5): name them and
/// print a working command with one of them (C4).
fn offered_length_error(row: &crate::requests_report::SignedRow) -> anyhow::Error {
    let lengths = crate::api_types::card_lengths(row.request.wants.as_deref());
    let labels: Vec<String> = lengths.iter().map(|(_, l)| crate::request_flow::len_label(l)).collect();
    let first = lengths.first().map(|(v, _)| v.clone()).unwrap_or_else(|| "1h".to_string());
    err(
        ExitKind::Usage,
        format!(
            "request {} takes one of its card's lengths ({}): tunlion requests approve {} --for {first}",
            short_id(&row.request.request_id),
            labels.join(", "),
            row.request.request_id
        ),
    )
}

/// The length a signed answer grants: `--for` when given (never no end), the
/// one-click length, else a picker in a terminal or a working command (C0).
fn choose_length(
    row: &crate::requests_report::SignedRow,
    duration: Option<&str>,
    now: u64,
) -> Result<(String, u64)> {
    let today = crate::request_flow::today_end(now);
    if let Some(d) = duration {
        if d.trim().eq_ignore_ascii_case("never") {
            return Err(err(
                ExitKind::Usage,
                "--for never: a request's answer has an end; pick a length, e.g. --for 1d",
            ));
        }
        // An answer takes one of the card's lengths (R5): `today` keeps its
        // token, a plain duration is the token as typed, and anything else
        // (an `until ...` end, a length in seconds) is not a card length.
        let token = if d.trim().eq_ignore_ascii_case("today") {
            Some("today".to_string())
        } else if crate::api_types::valid_duration(d.trim()) {
            Some(d.trim().to_ascii_lowercase())
        } else {
            None
        };
        let Some(token) = token else {
            return Err(offered_length_error(row));
        };
        let Some(end) = crate::request_flow::offered_end(
            row.request.wants.as_deref(),
            &token,
            now,
            today,
        ) else {
            return Err(offered_length_error(row));
        };
        return Ok((token, end));
    }
    if let Some(w) = crate::api_types::accept_window(row.request.wants.as_deref()) {
        let end = crate::request_flow::pick_end(&w, now, today);
        return Ok((w, end));
    }
    let lengths = crate::api_types::card_lengths(row.request.wants.as_deref());
    if ui::caps().live && std::io::stdin().is_terminal() && crate::policy::interactive_allowed() {
        let labels: Vec<String> = lengths.iter().map(|(_, l)| crate::request_flow::len_label(l)).collect();
        let initial = lengths
            .iter()
            .position(|(v, _)| *v == crate::request_flow::default_pick(row.request.wants.as_deref()))
            .unwrap_or(0);
        if let crate::codeentry::Picked::Item(i) = crate::codeentry::pick_opts(
            "How long?",
            &labels,
            crate::codeentry::PickOpts {
                initial,
                collapse: Some(crate::codeentry::Collapse::Summary),
                ..Default::default()
            },
        )? {
            let (v, _) = &lengths[i];
            let end = crate::request_flow::pick_end(v, now, today);
            return Ok((v.clone(), end));
        }
        return Err(err(ExitKind::Denied, "Nothing was granted."));
    }
    crate::bail_usage!(
        "request {} asks for a length this answer does not grant without one you pick: tunlion requests approve {} --for 1d",
        short_id(&row.request.request_id),
        row.request.request_id
    )
}

/// Whether `--allow` names the request's verb: the CLI's capability names and
/// the wire words are both accepted (existing values, no new flag).
fn allow_matches(allow: &str, verb: crate::request_flow::VerbTag) -> bool {
    match verb {
        crate::request_flow::VerbTag::Shell => allow == "shell",
        crate::request_flow::VerbTag::Folders => matches!(allow, "folders" | "mount"),
        crate::request_flow::VerbTag::Files => matches!(allow, "files" | "transfer"),
    }
}

/// `requests approve <decimal>`: the consent store's ask, answered by the
/// daemon (the path an older tunlion's ask takes).
async fn approve_legacy(id: u64, allow: Option<String>, duration: Option<String>) -> Result<()> {
    let now = crate::capability::now_secs();
    let req = local_request(id);
    let allow = match (allow, req.as_ref()) {
        (Some(a), _) => a,
        (None, Some(r)) => r.capability.clone(),
        (None, None) => return Err(request_reply_missing(id, "approve")),
    };
    let asked = req.as_ref().and_then(|r| r.ask());
    let plan = approve_window(duration.as_deref(), asked, now, approve_can_confirm())
        .map_err(|e| crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, e))?;
    let window = match plan {
        ApprovePlan::Grant(w) => w,
        ApprovePlan::ConfirmNoEnd => {
            let peer = req.as_ref().map(|r| r.peer.as_str()).unwrap_or("the device");
            if confirm_no_end(peer, &allow)? {
                filament_peerloop::consent::Ask::NoEnd
            } else {
                return Err(crate::exit_codes::err(
                    crate::exit_codes::ExitKind::Denied,
                    format!("Nothing granted. To grant a bounded window instead: tunlion requests approve {id} --for 1d"),
                ));
            }
        }
    };
    let expires = match window {
        filament_peerloop::consent::Ask::For(s) => Some(now.saturating_add(s)),
        filament_peerloop::consent::Ask::NoEnd => None,
    };
    let why_window = window_reason(duration.is_some(), asked, window);
    if let Some(req) = req {
        if let Some(bar) = crate::request_bar(&req.peer) {
            crate::withdraw_requests_for(&req.peer);
            return Err(crate::exit_codes::err(
                crate::exit_codes::ExitKind::Denied,
                crate::request_bar_refusal(id, &req.peer, bar),
            ));
        }
    }
    let reply = crate::ctl::try_approve_request(id, &allow, expires).await;
    match reply {
        Some(v) if v.get("unchanged").and_then(|u| u.as_bool()) == Some(true) => {
            let peer = v.get("peer").and_then(|v| v.as_str()).unwrap_or("the device");
            let cap = v.get("capability").and_then(|v| v.as_str()).unwrap_or(&allow);
            ui::say(&format!(
                "  {}",
                filament_peerloop::consent::approval_unchanged_line(peer, cap, v.get("expires").and_then(|e| e.as_u64()))
            ));
        }
        Some(v) => {
            let peer = v.get("peer").and_then(|v| v.as_str());
            let cap = v.get("capability").and_then(|v| v.as_str());
            let granted = match v.get("expires") {
                Some(Value::Null) if expires.is_none() => Some(None),
                Some(e) => e.as_u64().map(Some),
                None => None,
            };
            match (peer, cap, granted) {
                (Some(peer), Some(cap), Some(granted_expires)) => {
                    let expiry = match granted_expires {
                        Some(t) => format_approval_expiry(t),
                        None => "no end".to_string(),
                    };
                    ui::say(&format!(
                        "{} {}",
                        fleet_ui::requests::render_approve_success(peer, cap, &expiry),
                        ui::paint(ui::Tone::Dim, &format!("({why_window})"))
                    ));
                    let held = crate::access_held_until(peer, cap, crate::capability::now_secs());
                    if let Some(line) = clamped_line(peer, granted_expires, held) {
                        ui::say(&format!("  {line}"));
                    }
                }
                _ => {
                    return Err(anyhow!(
                        "the daemon accepted request {id} but its reply is missing {}; \
                         check `tunlion devices --json` for what was granted",
                        [("peer", peer.is_none()), ("capability", cap.is_none()), ("expiry", granted.is_none())]
                            .iter()
                            .filter(|(_, missing)| *missing)
                            .map(|(f, _)| *f)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
        }
        None => return Err(request_reply_missing(id, "approve")),
    }
    Ok(())
}

/// `requests deny <decimal>`: the old consent store's decline.
async fn deny_legacy(id: u64) -> Result<()> {
    let peer = local_request(id).map(|request| request.peer);
    let reply = crate::ctl::try_deny_request(id).await;
    match reply {
        Some(_) => match peer {
            Some(peer) => ui::say(&fleet_ui::requests::render_deny_success(&peer)),
            None => ui::say(&format!("  request {id} denied")),
        },
        None => return Err(request_reply_missing(id, "deny")),
    }
    Ok(())
}

/// What a `requests approve` grants. Pure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApprovePlan {
    Grant(filament_peerloop::consent::Ask),
    /// The ask was for NO END and no `--for` was given: a person must
    /// confirm it at a terminal. Never granted silently.
    ConfirmNoEnd,
}

/// The window for an approval: `--for` when given (which overrides the ask
/// either way); else the one rule every surface uses
/// ([`crate::api_types::accept_window`]: what was asked, else one hour; a
/// length past 30 days or not plain needs `--for`). An
/// asked "no end" with no `--for` needs confirming at a terminal
/// (`can_confirm`), and without one it is refused with the command that
/// grants it on purpose. Pure.
pub(crate) fn approve_window(
    for_: Option<&str>,
    asked: Option<filament_peerloop::consent::Ask>,
    now: u64,
    can_confirm: bool,
) -> Result<ApprovePlan, String> {
    if let Some(w) = for_ {
        return crate::ask_window::parse_window(w, now, true).map(ApprovePlan::Grant).map_err(|e| format!("--for: {e}"));
    }
    let wants = asked.map(crate::ask_window::wire_word);
    match asked {
        Some(filament_peerloop::consent::Ask::NoEnd) if can_confirm => Ok(ApprovePlan::ConfirmNoEnd),
        Some(filament_peerloop::consent::Ask::NoEnd) => Err(
            "this request asks for access with NO END, which is never granted without saying so. \
             Grant it on purpose with `--for never`, or bound it, e.g. `--for 1d`"
                .to_string(),
        ),
        _ => match crate::api_types::accept_window(wants.as_deref()) {
            Some(w) => crate::ask_window::parse_window(&w, now, false).map(ApprovePlan::Grant),
            // Longer than 30 days, or not a plain length: never a default.
            None => Err(format!(
                "this request asks for {}, which an approval does not grant without a length you pick. \
                 Pick one with --for, e.g. `--for 1d`{}",
                asked.map(crate::ask_window::words).unwrap_or_default(),
                wants.as_deref().filter(|w| crate::api_types::valid_length(w)).map(|w| format!(", or `--for {w}` for what it asked")).unwrap_or_default()
            )),
        },
    }
}

/// The line after an approval whose end an EARLIER end clamps (the
/// earliest-end rule: the device's invitation deadline, or the end of the
/// grant that backs the record), or None when the approval's own end holds.
/// `granted`: the approval's end (None: no end); `held`: the end the gates
/// now hold the capability to ([`crate::device_caps::existing_cap_end`]).
/// Pure.
pub(crate) fn clamped_line(peer: &str, granted: Option<u64>, held: Option<Option<u64>>) -> Option<String> {
    let Some(Some(t)) = held else { return None };
    if granted.is_some_and(|g| g <= t) {
        return None;
    }
    Some(format!(
        "It ends earlier, at {}: {peer}'s access here ends then, and the earliest end applies.",
        format_approval_expiry(t)
    ))
}

/// The parenthetical after a successful approve: which window, and why. Pure.
pub(crate) fn window_reason(
    typed: bool,
    asked: Option<filament_peerloop::consent::Ask>,
    window: filament_peerloop::consent::Ask,
) -> String {
    let w = crate::ask_window::short(window);
    if typed {
        format!("{w}, as you chose with --for")
    } else if asked.is_some() {
        format!("{w}, the window it asked for; --for changes it")
    } else {
        format!("{w}, the default; --for changes it")
    }
}

/// May `requests approve` ask a person to confirm? A terminal on both ends,
/// and not `--no-interactive` / TUNLION_NONINTERACTIVE. `--yes` does NOT
/// count: "no end" is only ever granted by a person or by `--for never`.
fn approve_can_confirm() -> bool {
    std::io::stdin().is_terminal()
        && std::io::stderr().is_terminal()
        && !crate::NO_INTERACTIVE.load(std::sync::atomic::Ordering::Relaxed)
        && std::env::var_os("TUNLION_NONINTERACTIVE").is_none()
}

/// The two-choice confirm for an asked "no end": y grants it, n (the default)
/// grants nothing.
fn confirm_no_end(peer: &str, cap: &str) -> Result<bool> {
    let what = if cap == "shell" { "OWNER-EQUIVALENT shell" } else { cap };
    ui::say(&format!("  {peer} asks for {what} with NO END (until you revoke it). Grant with no end?"));
    let items = ["Grant with no end".to_string(), "Don't grant".to_string()];
    let picked = crate::codeentry::pick_opts(
        "",
        &items,
        crate::codeentry::PickOpts {
            collapse: Some(crate::codeentry::Collapse::Summary),
            item_keys: &['y', 'n'],
            initial: 1,
            ..Default::default()
        },
    )?;
    Ok(picked == crate::codeentry::Picked::Item(0))
}

/// Why an approve/deny got no ok reply, as an error (nonzero exit). The two
/// causes are told apart, because one is fixed by `tunlion up` and the other
/// by picking an id from `tunlion requests`.
fn request_reply_missing(id: u64, verb: &str) -> anyhow::Error {
    match daemon_alive() {
        None => anyhow!(
            "could not {verb} request {id}: the daemon is not running (pending requests live in the daemon; start it with `tunlion up`)"
        ),
        Some(pid) => anyhow!(
            "could not {verb} request {id}: the daemon (pid {pid}) has no pending request with that id, or refused it; `tunlion requests` lists the pending ones"
        ),
    }
}

/// The owner-signed artifact that makes a peer a member of this mesh.
///
/// A certificate for the peer's device key, our own certificate so it can verify
/// the chain, and (for a PERSISTENT member) the fleet meeting point plus the
/// capability header and signed policy.
///
/// This exists as ONE function because it is the only place a DeviceCert is
/// minted for somebody else. It was written inline in the enrol handler, and the
/// pairing ceremony could not produce one, which is why `tunlion add` left a
/// device paired but not on the mesh. Hand-writing it a second time is how the
/// fleet handshake ended up with four per-peer bugs in copies that had drifted.
///
/// `persistent` is the whole distinction between a member and a borrower: an
/// ephemeral peer holds a certificate for one session and never receives
/// `fleet_rv`, so it cannot take part in the fleet's standing presence.
pub(crate) fn mesh_enrolment(
    owner_key: &identity::UserKey,
    device_pub: [u8; 32],
    caps: &[String],
    expires: u64,
    persistent: bool,
) -> Result<(identity::DeviceCert, Value)> {
    filament_peerloop::recv::enrollment::build_enrolment(
        &crate::devices_store::store(),
        &filament_peerloop::recv::store::OverlayKey::new(
            crate::platform::Paths::config_path("overlay.ed25519"),
        ),
        &crate::display_name(),
        owner_key,
        device_pub,
        caps,
        expires,
        persistent,
    )
}

/// How long `up --detach` re-watches a daemon it has just called detached.
const DETACH_SETTLE: Duration = Duration::from_millis(400);

/// May `up --detach` say the daemon it spawned is running? Only while the
/// child has not exited, the pidfile names it, and no `down` has run since it
/// was spawned (a daemon that is shutting down is still alive for a moment,
/// with its pidfile in place, and must not be reported as detached). Pure.
pub(crate) fn may_claim_detached(child_running: bool, pidfile_names_child: bool, down_since_spawn: bool) -> bool {
    child_running && pidfile_names_child && !down_since_spawn
}

/// this terminal. The detached child writes the pidfile and serves; its console
/// output goes to {config}/daemon.log so `tunlion logs` can follow it. The
/// detach itself is one portable operation in `platform::spawn_detached`, whose
/// two arms ship together (#215 was the half-written version: the Windows arm
/// computed the log path and threw it away).
///
/// `daemon_argv` is the whole `up` argv from `up_logs::DaemonOpts`, so the
/// detached daemon gets every flag this `up --detach` was given (it used to get
/// `--server` and `--dir` only, and silently lost `--shell`, `--relay`,
/// `--userspace` and the rest).
pub(crate) async fn detach_up(daemon_argv: &[String]) -> Result<()> {
    let exe = std::env::current_exe()?;
    let log_path = crate::platform::Paths::config_path("daemon.log");
    let args: Vec<&str> = daemon_argv.iter().map(String::as_str).collect();
    // daemon.log is appended to, so remember where THIS run's output starts:
    // a failure report must quote this daemon, not the last one.
    let log_start = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
    // Elect before spawning: if a daemon holds the lock, there is nothing to
    // start. (The children elect again, atomically, for the race this check
    // cannot see: two `up --detach` that both pass it at the same instant.)
    let lock_path = crate::platform::Paths::config_path("up.lock");
    match crate::platform::InstanceLock::try_acquire(&lock_path) {
        Ok(Some(lock)) => drop(lock),
        Ok(None) => {
            return crate::daemon_stop::report_holder(
                crate::daemon_stop::lock_holder(&lock_path),
                &lock_path,
            );
        }
        Err(e) => return Err(crate::up_logs::lock_error(e, &lock_path)),
    }
    // For the startup-death message below: a `down` that ran after this
    // moment is the likely reason a fresh daemon died by a signal.
    let spawned_at = std::time::SystemTime::now();
    let mut child = crate::platform::spawn_detached(&exe, &args, &log_path)?;
    let pid = child.id();
    // "ok daemon detached" used to mean only "a pidfile appeared", and `up`
    // writes its pidfile before it has done anything, so a daemon that died a
    // moment later (no network, a bad --dir) was reported as running and this
    // exited 0. Wait, bounded, for the daemon to say it is SERVING (the ready
    // marker it writes beside sd_notify READY=1, or its control socket), or to
    // exit, whichever comes first.
    let deadline = std::time::Instant::now() + DETACH_READY_WAIT;
    let outcome = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break DetachOutcome::Exited(status.code());
        }
        if crate::file_io::ready_marker_pid() == Some(pid)
            || (crate::ctl::daemon_present().await && daemon_alive() == Some(pid))
        {
            break DetachOutcome::Ready;
        }
        if std::time::Instant::now() >= deadline {
            break DetachOutcome::NotReadyYet;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    // Re-check before claiming "serving": a `down` racing this start can stop
    // the daemon after it signalled ready (the ready marker outlives it), and
    // "detached and serving (pid N)" was then printed for a pid already gone.
    let outcome = match outcome {
        DetachOutcome::Ready => match child.try_wait() {
            Ok(Some(status)) => DetachOutcome::Exited(status.code()),
            // A `down` since the spawn vetoes "serving" even while the
            // stopping daemon is still alive with its pidfile in place.
            _ if !may_claim_detached(
                true,
                daemon_alive() == Some(pid),
                crate::daemon_stop::stopped_by_down_since(spawned_at),
            ) =>
            {
                DetachOutcome::Exited(None)
            }
            _ => DetachOutcome::Ready,
        },
        other => other,
    };
    // With local discovery the daemon serves (control socket, ready edge)
    // before it reaches the server, so "ready" alone no longer means
    // connected. A daemon that says it is still reconnecting is not claimed to
    // be serving (gate 21).
    let outcome = match outcome {
        DetachOutcome::Ready
            if crate::daemon_health::signaling()
                .await
                .is_some_and(|s| s["state"].as_str() == Some("reconnecting")) =>
        {
            DetachOutcome::NotReadyYet
        }
        other => other,
    };
    let tail = log_tail_since(&log_path, log_start, DETACH_LOG_LINES);
    match outcome {
        // Another `up` won the single-instance election at the same instant: a
        // daemon is running, which is what was asked for.
        // Say which process holds it; a suspended or unnamed holder is not
        // "running".
        DetachOutcome::Exited(Some(code)) if code == crate::up_logs::UP_LOST_ELECTION_EXIT => {
            crate::daemon_stop::report_holder(
                crate::daemon_stop::lock_holder(&lock_path),
                &lock_path,
            )
        }
        DetachOutcome::Ready => {
            ui::say(&format!(
                "  {} daemon detached and serving (pid {pid}, pidfile at {}) - output: {}",
                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                pidfile().display(),
                log_path.display()
            ));
            // Verify AFTER the sentence too. A daemon told to stop shuts down
            // gracefully, so for a moment it is still alive with its pidfile in
            // place: `up --detach` and `down` half a second apart printed
            // "stopped (pid N)" and "detached (pid N)" and both exited 0 with
            // nothing running. A claim that stopped being true while it was
            // printed is corrected, and the exit says so.
            std::thread::sleep(DETACH_SETTLE);
            if !may_claim_detached(
                child.try_wait().ok().flatten().is_none(),
                daemon_alive() == Some(pid),
                crate::daemon_stop::stopped_by_down_since(spawned_at),
            ) {
                return Err(anyhow!(
                    "the daemon (pid {pid}) stopped right after starting{}, so it is NOT running; see {}",
                    if crate::daemon_stop::stopped_by_down_since(spawned_at) {
                        ". A `tunlion down` ran while it was starting and stopped it"
                    } else {
                        ""
                    },
                    log_path.display()
                ));
            }
            Ok(())
        }
        DetachOutcome::NotReadyYet => {
            // Alive, not serving yet: it is still waiting for the network (the
            // daemon retries by design rather than exit), so this is not a
            // failure, but it must not read as "serving" either.
            ui::say(&format!(
                "  {} daemon started (pid {pid}) but is not connected yet; it keeps retrying in the background (paired devices on the local network can still reach it). Check with `tunlion status`. Output: {}",
                ui::paint(ui::Tone::Warn, "!"),
                log_path.display()
            ));
            if let Some(last) = tail.last() {
                ui::say(&format!("    last: {last}"));
            }
            Ok(())
        }
        DetachOutcome::Exited(code) => {
            let kind = detach_failure_kind(&tail);
            ui::critical(&format!(
                "{} the daemon exited during startup ({}){}. Its last output ({}):",
                ui::paint(ui::Tone::Err, ui::glyph_err()),
                code.map(|c| format!("exit {c}")).unwrap_or_else(|| "killed by a signal".into()),
                if crate::daemon_stop::stopped_by_down_since(spawned_at) {
                    "; a `tunlion down` ran while it was starting and stopped it"
                } else {
                    ""
                },
                log_path.display()
            ));
            if tail.is_empty() {
                ui::critical("    (nothing was written)");
            }
            for line in &tail {
                ui::critical(&format!("    {line}"));
            }
            Err(crate::exit_codes::reported(kind))
        }
    }
}

/// How long `up --detach` waits for the daemon to report it is serving.
const DETACH_READY_WAIT: Duration = Duration::from_secs(10);
/// How many lines of the daemon's own output a failed `up --detach` quotes.
const DETACH_LOG_LINES: usize = 12;

/// What became of a detached daemon within `DETACH_READY_WAIT`.
enum DetachOutcome {
    Ready,
    NotReadyYet,
    Exited(Option<i32>),
}

/// The last `n` non-empty lines written to `path` after byte `start`, without
/// terminal colour codes. Pure apart from the read.
pub(crate) fn log_tail_since(path: &std::path::Path, start: u64, n: usize) -> Vec<String> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let from = usize::try_from(start).unwrap_or(0).min(bytes.len());
    tail_lines(&String::from_utf8_lossy(&bytes[from..]), n)
}

/// The last `n` non-empty lines of `text`, ANSI escapes removed.
pub(crate) fn tail_lines(text: &str, n: usize) -> Vec<String> {
    let lines: Vec<String> = text
        .lines()
        .map(strip_ansi)
        .map(|l| l.trim_end().to_string())
        .filter(|l| !l.trim().is_empty())
        .collect();
    lines[lines.len().saturating_sub(n)..].to_vec()
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for d in chars.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// The exit kind for a daemon that died during `up --detach`, read from what
/// it printed: the network or an untrusted server certificate if that is what
/// it said, otherwise "other".
pub(crate) fn detach_failure_kind(tail: &[String]) -> crate::exit_codes::ExitKind {
    let text = tail.join("\n");
    match crate::exit_codes::classify_text(&text) {
        crate::exit_codes::ExitKind::Network => crate::exit_codes::ExitKind::Network,
        crate::exit_codes::ExitKind::TlsCertificate => crate::exit_codes::ExitKind::TlsCertificate,
        _ => crate::exit_codes::ExitKind::Other,
    }
}

#[cfg(test)]
mod approve_window_tests {
    use super::{ApprovePlan, approve_window, window_reason};
    use filament_peerloop::consent::Ask;

    const NOW: u64 = 1_796_032_800;

    #[test]
    fn a_bare_approve_grants_the_asked_window_or_one_hour() {
        assert_eq!(approve_window(None, None, NOW, false), Ok(ApprovePlan::Grant(Ask::For(3600))));
        assert_eq!(approve_window(None, Some(Ask::For(3 * 86400)), NOW, false), Ok(ApprovePlan::Grant(Ask::For(3 * 86400))));
    }

    #[test]
    fn an_end_clamped_by_an_earlier_one_says_so() {
        use super::clamped_line;
        assert_eq!(clamped_line("dvps", Some(NOW + 3600), Some(Some(NOW + 3600))), None);
        assert_eq!(clamped_line("dvps", Some(NOW + 3600), Some(Some(NOW + 7200))), None);
        let l = clamped_line("dvps", Some(NOW + 7 * 86400), Some(Some(NOW + 3600))).unwrap();
        assert!(l.contains("ends earlier") && l.contains("dvps's access here ends then"), "{l}");
        assert!(clamped_line("dvps", None, Some(Some(NOW + 3600))).is_some(), "no end, clamped by a deadline");
        assert_eq!(clamped_line("dvps", None, Some(None)), None);
        assert_eq!(clamped_line("dvps", Some(NOW + 60), None), None);
    }

    /// #881: the CLI's bare approve and every other surface read ONE rule
    /// (api_types::accept_window), so they grant the same length for the
    /// same ask, including an asked window in seconds (rounded down).
    #[test]
    fn a_bare_approve_grants_what_every_surface_shows() {
        for asked in [None, Some(Ask::For(1800)), Some(Ask::For(7 * 86400)), Some(Ask::For(30 * 86400))] {
            let shown = crate::api_types::accept_window(asked.map(crate::ask_window::wire_word).as_deref()).unwrap();
            let secs = crate::api_types::length_secs(&shown).unwrap();
            assert_eq!(approve_window(None, asked, NOW, false), Ok(ApprovePlan::Grant(Ask::For(secs))), "{asked:?}");
            if let Some(Ask::For(s)) = asked {
                assert!(secs <= s, "never more than was asked: {asked:?} -> {shown}");
            }
        }
        // An ask in seconds, or past 30 days: every surface leaves the length
        // to the owner, and the CLI says how; it never grants more (30 s
        // used to become 1 minute).
        for asked in [Ask::For(30), Ask::For(90), Ask::For(7432), Ask::For(45 * 86400)] {
            assert_eq!(crate::api_types::accept_window(Some(&crate::ask_window::wire_word(asked))), None, "{asked:?}");
            let e = approve_window(None, Some(asked), NOW, false).unwrap_err();
            assert!(e.contains("--for"), "{e}");
        }
        assert!(approve_window(None, Some(Ask::For(45 * 86400)), NOW, false).unwrap_err().contains("`--for 45d`"));
    }

    #[test]
    fn an_asked_no_end_is_confirmed_on_a_terminal_and_refused_off_one() {
        assert_eq!(approve_window(None, Some(Ask::NoEnd), NOW, true), Ok(ApprovePlan::ConfirmNoEnd));
        let e = approve_window(None, Some(Ask::NoEnd), NOW, false).unwrap_err();
        assert!(e.contains("--for never"), "{e}");
        // Typed on purpose, it is granted either way.
        assert_eq!(approve_window(Some("never"), Some(Ask::NoEnd), NOW, false), Ok(ApprovePlan::Grant(Ask::NoEnd)));
    }

    #[test]
    fn the_approver_overrides_the_window() {
        assert_eq!(approve_window(Some("2h"), Some(Ask::For(86400)), NOW, false), Ok(ApprovePlan::Grant(Ask::For(7200))));
        assert_eq!(approve_window(Some("1h"), Some(Ask::NoEnd), NOW, true), Ok(ApprovePlan::Grant(Ask::For(3600))));
        let e = approve_window(Some("1hr"), None, NOW, false).unwrap_err();
        assert!(e.contains(crate::ask_window::FORMS), "{e}");
    }

    #[test]
    fn the_success_line_says_which_window_and_why() {
        assert_eq!(window_reason(false, None, Ask::For(3600)), "1h, the default; --for changes it");
        assert_eq!(window_reason(false, Some(Ask::For(86400)), Ask::For(86400)), "1d, the window it asked for; --for changes it");
        assert_eq!(window_reason(true, Some(Ask::For(86400)), Ask::For(7200)), "2h, as you chose with --for");
    }
}
