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
use crate::DeadlineClock;
use crate::PRINCIPAL_STATE_LAPSED;
use crate::PRINCIPAL_STATE_REVOKED;
use crate::cli_def::RequestsAction;
use crate::daemon_alive;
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
use anyhow::{Result, anyhow};
use filament_peerloop::authkey_access::SelfMembership;
use serde_json::{Value, json};
use std::time::Duration;

/// Bare-command tour: what tunlion is, the current state, and the two or three
/// things you'd actually do next, adapted to whether you've paired anyone yet. No
/// flags to learn; `--help` still has the full surface. (CLI-UX work, point #2.)
pub(crate) async fn tour_cmd() -> Result<()> {
    let color = ui::stdout_color();
    ui::say(&format!(
        "  {}  {}",
        ui::paint_when(color, ui::Tone::Brand, "tunlion"),
        ui::paint_when(color, ui::Tone::Dim, "/ one thread across every device"),
    ));
    ui::say("");
    let health = crate::daemon_health::check().await;
    match (health.serving_pid(), health.pid) {
        (Some(pid), _) => ui::say(&format!(
            "  {} daemon up (pid {pid})",
            ui::paint_when(color, ui::Tone::Ok, ui::glyph_ok())
        )),
        (None, Some(pid)) => ui::say(&format!(
            "  {} daemon running but not serving (pid {pid}); `tunlion status` says why",
            ui::paint_when(color, ui::Tone::Warn, "!")
        )),
        (None, None) => ui::say(&format!(
            "  {} daemon not running",
            ui::paint_when(color, ui::Tone::Dim, "·")
        )),
    }
    let n = crate::dispatch::read_verbs::device_count().await;
    let role = crate::identity_role::Role::current();
    let owner_fp = role.is_owner().then(|| role.fingerprint()).flatten();
    ui::say(&format!("  {n} device{}", if n == 1 { "" } else { "s" }));
    match owner_fp {
        Some(fp) => ui::say(&format!(
            "  identity {}",
            ui::paint_when(color, ui::Tone::Bold, &fp)
        )),
        None if role.is_joined() => ui::say(&format!(
            "  identity {}",
            ui::paint_when(color, ui::Tone::Dim, &format!("{} (owner holds the key)", crate::identity_role::Role::joined_name()))
        )),
        None => ui::say(&format!(
            "  identity {}",
            ui::paint_when(
                color,
                ui::Tone::Dim,
                "none yet: tunlion setup, or tunlion join <invitation>"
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
        if let Some(first) = crate::devices_store::paired_labels().first() {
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
    let role = crate::identity_role::Role::current();
    if let Some(word) = role.word() {
        return (json!(role.fingerprint()), json!(word));
    }
    // Joined with a join key: no owner key, no certificate. The device belongs
    // to a mesh, not to an owner fingerprint it holds.
    match membership {
        Some((SelfMembership::Key(_), _)) => (Value::Null, json!("key-joined")),
        // Enrolled by the owner: it names its owner, and is a member.
        Some((SelfMembership::Owner { .. }, _)) => match crate::auth_keys::store_owner_key() {
            Some(owner) => (json!(owner_fingerprint(&owner)), json!("member")),
            None => (Value::Null, Value::Null),
        },
        _ => (Value::Null, Value::Null),
    }
}

/// `status --json`'s `device`: this device's key and key name. Pure.
pub(crate) fn device_json(key: Option<&[u8; 32]>) -> Value {
    match key {
        Some(k) => json!({ "key": hex::encode(k), "keyName": filament_peerloop::device_ref::DeviceRef::for_key(k, None).key_name }),
        None => Value::Null,
    }
}

/// `status --json`'s `standing`: this device's own, when it was cut.
pub(crate) fn standing_json() -> Value {
    match crate::device_names::own_standing_here() {
        Some((state, text)) => json!({ "state": state, "text": text }),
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
/// is a mesh member: through a join key, or enrolled by the owner (`owner`
/// is the mesh's owner key, `device` this device's key). It says what it is,
/// instead of "no identity yet". `None` for no membership, which keeps the
/// no-identity answer. The key-joined text names no key, device or mesh ID;
/// `--json` carries the same `membership` object as `status --json`. Pure.
pub(crate) fn id_key_member_view(
    m: Option<&(SelfMembership, String)>,
    owner: Option<&[u8; 32]>,
    device: Option<&[u8; 32]>,
    name: &str,
    json: bool,
) -> Option<String> {
    let k = match m? {
        (SelfMembership::Key(k), _) => k,
        (SelfMembership::Owner { .. }, _) => return Some(id_enrolled_view(m, owner?, device, name, json)),
    };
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
        "  role:              mesh member by join key (no owner signing key)\n  groups:            {groups}\n  membership:        {ends}"
    ))
}

/// `id` on a device the owner enrolled in the mesh (a store member): its
/// owner, its own key, and that it holds no signing key. Pure.
fn id_enrolled_view(
    m: Option<&(SelfMembership, String)>,
    owner: &[u8; 32],
    device: Option<&[u8; 32]>,
    name: &str,
    json: bool,
) -> String {
    let fp = owner_fingerprint(owner);
    if json {
        let v = json!({
            "ok": true,
            "verb": "id",
            "name": name,
            "configured": true,
            "identity": fp,
            "fingerprint": fp,
            "role": "member",
            "holdsOwnerSigningKey": false,
            "device": device_json(device),
            "membership": membership_json(m),
        });
        return serde_json::to_string_pretty(&v).unwrap_or_default();
    }
    let mut out = format!(
        "  identity:          {fp}\n  role:              mesh member, enrolled by the owner (no owner signing key)"
    );
    if let Some(d) = device {
        out.push_str(&format!("\n  device key:        {}", hex::encode(d)));
    }
    out
}

/// The fingerprint of an owner public key, as `owner_fingerprint` renders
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

/// Everything `status` says in any rendering, gathered ONCE: the text, the
/// JSON (served to every caller by the daemon, `read_verbs`) and the exit code
/// are renderings of this one answer.
pub(crate) struct Gathered {
    pub h: crate::daemon_health::DaemonHealth,
    pub pid_alive: Option<u32>,
    pub responding: Option<bool>,
    pub suspended: bool,
    pub starting: Option<u32>,
    pub signaling: Option<Value>,
    pub read_lane: Option<Value>,
    pub degraded: Option<String>,
    pub linked: Option<Vec<String>>,
    pub refused: Option<Vec<(String, String, u64)>>,
    pub off_server: bool,
    pub membership: Option<(filament_peerloop::authkey_access::SelfMembership, String)>,
    pub code: i32,
    pub proxy: Option<crate::proxy_state::ProxyInfo>,
    pub daemon_version: Option<(crate::api_types::DaemonInfo, crate::update_cmd::Supervisor)>,
    /// The rows `devices` lists, counted by the same builder.
    pub devices: usize,
}

pub(crate) async fn gather() -> Gathered {
    let h = crate::daemon_health::check().await;
    let pid_alive = h.pid;
    let responding = h.responding;
    let suspended = h.suspended;
    let starting = h.starting;
    let signaling = h.signaling.clone();
    let read_lane = h.read_lane.clone();
    let degraded = h.degraded.clone();
    // The peers it holds a live link to: those links do not need the server,
    // so while it is off the server they are what still works (#940).
    // Data only: null in the report when the daemon gave no list of them.
    let warm = if responding == Some(true) { crate::ctl::try_list_warm().await.answered().cloned() } else { None };
    let linked = crate::daemon_health::linked_names(warm.as_ref());
    // Links the daemon refused because the peer did not run the link key
    // exchange, with the reason (empty when none; null when no daemon answered).
    let refused = crate::daemon_health::refused_links(warm.as_ref());
    let off_server = signaling.as_ref().is_some_and(|s| s["state"] != "connected");
    // The verdict comes first, before anything is printed: the human text, the
    // JSON and the exit code are three renderings of ONE answer.
    let membership = crate::auth_keys::self_membership();
    let code = h.exit_code(crate::identity_flow::has_identity() || membership.is_some());
    // The SOCKS proxy runs inside the daemon, so it serves only while the
    // daemon answers: a frozen daemon's proxy record still names a live pid
    // and was reported `"proxy": {"running": true}`.
    let proxy = proxy_if_serving(responding, crate::proxy_state::current());
    let daemon_version = crate::daemon_version::current();
    let devices = crate::dispatch::read_verbs::device_count().await;
    Gathered { h, pid_alive, responding, suspended, starting, signaling, read_lane, degraded, linked, refused, off_server, membership, code, proxy, daemon_version, devices }
}

/// The exit node line: the router in use, or none with the routers the
/// owner granted when there are several and no `exit-node` picks one.
/// Nothing when no exit route is granted. Pure.
/// `l3.exits.labels` as (value, name) pairs for `api_types::exit_label`.
pub(crate) fn exit_labels(l3: &Value) -> Vec<(String, String)> {
    l3["exits"]["labels"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(v, l)| Some((v.clone(), l.as_str()?.to_string())))
        .collect()
}

pub(crate) fn exit_node_line(l3: &Value) -> Option<String> {
    let labels = exit_labels(l3);
    if let Some(r) = l3["exits"]["inUse"].as_str() {
        return Some(format!("exit node: {}", crate::api_types::exit_label(&labels, r)));
    }
    let allowed: Vec<String> =
        l3["exits"]["allowed"].as_array()?.iter().filter_map(Value::as_str).map(|a| crate::api_types::exit_label(&labels, a)).collect();
    if allowed.is_empty() {
        // Granted, but no router can carry it: say so, with the router's
        // reason, in the words every client shows.
        let unusable: Vec<String> = l3["exits"]["unusable"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|u| Some(crate::api_types::exit_unusable_words(u["router"].as_str()?, u["why"].as_str()?)))
            .collect();
        return (!unusable.is_empty()).then(|| format!("exit node: none. {}", unusable.join(" ")));
    }
    Some(format!("exit node: none (granted: {}; `tunlion set exit-node` picks one)", allowed.join(", ")))
}

/// The JSON `status --json` prints, with the exit code it carries. Built here,
/// in whichever process answers (`read_verbs`).
pub(crate) async fn status_json() -> (Value, i32) {
    let Gathered { h, pid_alive, responding, suspended, starting, signaling, read_lane, degraded, linked, refused, membership, code, proxy, daemon_version, devices, .. } = gather().await;
        let pid = pid_alive;
        // `bound` is what the daemon actually serves, read from its own record
        // AND the live endpoint. The record alone is history: a matching PID
        // with L3 down was reported as serving by both outputs.
        let bound = expose::bound_state(h.serving_pid());
        let l3 = crate::l3_state::current().await;
        let l3_ready = crate::l3_state::is_ready(&l3);
        let exposed: Vec<Value> = expose::load()
            .iter()
            .map(|b| {
                json!({
                    "port": b.port,
                    "target": b.target,
                    "peers": b.peers.clone().unwrap_or_default(),
                    "reachableBy": expose::reach_text(&b.peers),
                    "bound": expose::bound_now(&bound, b, l3_ready),
                    "addrs": bound.addrs.get(&b.port).cloned().unwrap_or_default(),
                    "addrErrors": bound.addr_errors.get(&b.port).cloned().unwrap_or_default(),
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
            crate::names_doctor::status_names_json(std::env::consts::OS, &crate::names_doctor::facts().await)
        };
        let value = json!({
                "verb": "status",
                // `ok` is the exit code's answer: true only when a daemon
                // serves this config dir and answers. `error` names why not.
                "ok": code == 0,
                "health": h.state.as_str(),
                "stall_reason": h.stall_reason,
                "error": departed_error(status_error(code, pid, starting), crate::auth_keys::departed_at()),
                "running": pid.is_some(),
                // What restarts it when it exits (null: nothing does).
                "supervisor": h.supervisor().word(),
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
                "devices": devices,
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
                // This device can give owner proof now (an owner key here, or
                // a phone to ask): without it a route for this device is
                // asked of the owner (`grant` files the request).
                "owner_proof_here": crate::grant_cmd::owner_proof_here_now(),
                // This device's key (`key`, 64 hex) and the name others
                // address it by when no petname is given (`keyName`), or
                // null when the key cannot be read.
                "device": device_json(crate::overlay::existing_pubkey_bytes().as_ref()),
                // Its membership in its access mesh: `by` "owner" (enrolled
                // with owner proof) or "key" (a join key, with the key, its
                // groups, its end and whether it is ephemeral), and the
                // mesh's ID; null when it is not a member now.
                "membership": membership_json(membership.as_ref()),
                // Set when the owner removed or froze THIS device: `state` and
                // the sentence every verb says of such a device (from the
                // signed objects, the one standing_of). Null otherwise.
                "standing": standing_json(),
                // The SOCKS proxy the daemon auto-starts without a TUN: its
                // address and how to use it (the token's PATH, never the
                // token), or null when none is running.
                "proxy": crate::proxy_state::to_json(proxy.as_ref()),
                // Interrupted transfers waiting in the inbox for a resume, with
                // their size, age and when they expire.
                "partials": crate::recv_files::partials_json(
                    &crate::recv_files::inbox_to_check(pid.is_some()),
                ),
            });
    (value, code)
}

pub(crate) async fn status_cmd(json: bool) -> Result<()> {
    if json {
        // The one read path: the running daemon answers every caller.
        let (value, code) = crate::dispatch::read_verbs::answer_status().await?;
        // A reader that closes the pipe early (`status | head -1`) must not
        // turn the answer into 0: the closed-pipe exit is this code (ui.rs).
        crate::ui::exit_code_on_closed_pipe(code);
        ui::json_out(&value);
        return match code {
            0 => Ok(()),
            code => Err(crate::exit_codes::exit_with(code)),
        };
    }
    let Gathered { h, pid_alive, responding, suspended, starting, signaling: _, read_lane: _, degraded, linked, refused, off_server, membership, code, proxy, daemon_version, devices } = gather().await;
    crate::ui::exit_code_on_closed_pipe(code);
    if !crate::identity_flow::has_identity() && membership.is_none() {
        let why = if crate::auth_keys::departed_at().is_some() {
            crate::auth_keys::KEY_DEVICE_LEFT
        } else {
            crate::identity_flow::NO_IDENTITY_MSG
        };
        ui::say(&format!("  {} {why}", ui::paint(ui::Tone::Dim, "·")));
    }
    if let Some((_, text)) = crate::device_names::own_standing_here() {
        ui::say(&format!("  {} {text}", ui::paint(ui::Tone::Err, ui::glyph_err())));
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
                "  {} running but not responding (pid {pid}): {at}. It may be stopped (SIGSTOP) or wedged; restart it: {}",
                ui::paint(ui::Tone::Err, ui::glyph_err()),
                crate::update_cmd::restart_line(None),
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
            if let Some(line) = exit_node_line(&l3) {
                ui::say(&format!("  {line}"));
            }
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
    let n = devices;
    ui::say(&format!(
        "  {} known device{}",
        n,
        if n == 1 { "" } else { "s" }
    ));
    ui::say(&format!("  {}", crate::names_doctor::status_names_line(std::env::consts::OS, &crate::names_doctor::facts().await)));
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
        let bound = expose::bound_state(h.serving_pid());
        let l3 = crate::l3_state::current().await;
        let l3_ready = crate::l3_state::is_ready(&l3);
        ui::say(&ui::paint(ui::Tone::Dim, "  exposed on the overlay:"));
        for b in exposed {
            let scope = format!("reachable by {}", expose::reach_text(&b.peers));
            let is_bound = expose::bound_now(&bound, &b, l3_ready);
            let state = if is_bound {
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
            if is_bound {
                let at = expose::where_text(&bound, b.port);
                if !at.is_empty() {
                    ui::say(&ui::paint(ui::Tone::Dim, &format!("      on {at}")));
                }
            }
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
    }
    match code {
        0 => Ok(()),
        code => Err(crate::exit_codes::exit_with(code)),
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
mod status_exit_node_tests {
    use serde_json::json;

    #[test]
    fn status_says_the_exit_node_in_use_or_why_none() {
        let line = |v| super::exit_node_line(&v);
        assert_eq!(line(json!({"exits": {"allowed": ["studio"], "inUse": "studio"}})).as_deref(), Some("exit node: studio"));
        assert_eq!(
            line(json!({"exits": {"allowed": ["nas", "studio"], "inUse": null}})).as_deref(),
            Some("exit node: none (granted: nas, studio; `tunlion set exit-node` picks one)")
        );
        assert_eq!(line(json!({"exits": {"allowed": [], "inUse": null}})), None, "nothing granted, nothing said");
        assert_eq!(
            line(json!({"exits": {"allowed": [], "inUse": null, "unusable": [{"router": "dovm", "why": "userspace"}]}})).as_deref(),
            Some("exit node: none. Granted, but dovm cannot carry it: it runs without the kernel overlay."),
            "granted, but the router cannot forward: said with its reason"
        );
        // Every reason a router can give has its own words.
        let fallback = crate::api_types::exit_unusable_words("r", filament_peerloop::mesh::route::NOT_SERVING);
        for b in filament_peerloop::mesh::route::ForwardBlock::ALL {
            let w = crate::api_types::exit_unusable_words("r", b.code());
            assert!(w != fallback && !w.contains('\u{2014}'), "{b:?}: {w}");
            let here = crate::api_types::exit_unusable_words("r", &b.here_code());
            assert!(here != fallback && here != w && here.contains("this device"), "{b:?} here: {here}");
        }
        assert_eq!(
            crate::api_types::exit_unusable_words("nas", &filament_peerloop::mesh::route::ForwardBlock::Userspace.here_code()),
            "Granted, but this device cannot use nas: this device runs without the kernel overlay."
        );
        assert_eq!(line(json!({"mode": "kernel"})), None);
    }
}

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

    /// A device that joined with a join key is a member: status says by
    /// what, in which mesh, with which key and groups; its own key is named.
    #[test]
    fn a_name_a_member_holds_is_not_given_to_an_invitation() {
        let group = crate::device_names::name_in_use_by_a_member("dev-c", false);
        assert_eq!(
            group,
            "dev-c is already in your mesh through a group key; to make it your device, run `tunlion add --for device` here and `tunlion join <code>` on dev-c"
        );
        assert!(crate::device_names::name_in_use_by_a_member("dev-c", true).contains("already one of your devices"));
        // A group-key member has no owner-given name: its link's name counts.
        let warm = serde_json::json!({"links": [{"name": "0404", "said": "dev-c", "key": hex::encode([4u8; 32])}, {"name": "x"}]});
        let links = filament_peerloop::warm_view::WarmView::parse(&warm).as_known();
        let given = std::collections::HashMap::new();
        let named = |n: &str| crate::device_names::key_named(&links, &given, n);
        assert_eq!(named("dev-c"), Some([4u8; 32]));
        assert_eq!(named("x"), None, "a link with no proven key names no device");
    }

    #[test]
    fn a_cut_device_states_its_standing_not_null() {
        use filament_peerloop::access_store::Standing;
        let said = |s| crate::device_names::own_standing_sentence(s);
        assert_eq!(
            said(Standing::Removed).as_deref(),
            Standing::Removed.said_of("this device").as_deref()
        );
        assert_eq!(
            said(Standing::Frozen).as_deref(),
            Standing::Frozen.said_of("this device").as_deref()
        );
        assert_eq!(said(Standing::InMesh), None);
        assert_eq!(said(Standing::Outside), None, "a device that never joined has no standing to state");
        // The same words as every verb says of any removed device.
        assert_eq!(
            crate::device_names::standing_refusal("laptop", Standing::Removed).as_deref().map(|t| t.replace("laptop", "this device")),
            said(Standing::Removed)
        );
    }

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

    /// `id` on a join-key member says what it is, with no key, device or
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
        let text = super::id_key_member_view(Some(&m), None, None, "box", false).expect("a key member is described");
        assert!(text.contains("mesh member by join key"), "{text}");
        assert!(text.contains("groups:            ci"), "{text}");
        assert!(text.contains("ephemeral: ends on `tunlion down`"), "{text}");
        for id in ["79f5a827", "ed746647", "0707070707"] {
            assert!(!text.contains(id), "{id} in {text}");
        }
        let timed = (SelfMembership::Key(k(1_800_000_000, false)), mesh.clone());
        let text = super::id_key_member_view(Some(&timed), None, None, "box", false).unwrap();
        assert!(text.contains("ends at 2027-01-15 08:00 UTC"), "{text}");
        let v: serde_json::Value =
            serde_json::from_str(&super::id_key_member_view(Some(&m), None, None, "box", true).unwrap()).unwrap();
        assert_eq!(v["ok"], serde_json::json!(true));
        assert_eq!(v["role"], serde_json::json!("key-joined"));
        assert_eq!(v["identity"], serde_json::Value::Null);
        assert_eq!(v["membership"]["groups"], serde_json::json!(["ci"]));
        assert_eq!(v["membership"]["ephemeral"], serde_json::json!(true));
        // No membership: not this answer.
        assert_eq!(super::id_key_member_view(None, None, None, "box", false), None);
        assert_eq!(super::id_key_member_view(None, None, None, "box", true), None);
        // Enrolled by the owner (no certificate, no owner key here): a member
        // that says who its owner is and which key it is, never "no identity".
        let owner = (SelfMembership::Owner { until: 5 }, mesh);
        let (okey, dkey) = ([0xab; 32], [0xcd; 32]);
        let text = super::id_key_member_view(Some(&owner), Some(&okey), Some(&dkey), "box", false)
            .expect("an enrolled member is described");
        assert!(text.contains("abababab"), "the owner: {text}");
        assert!(text.contains(&hex::encode(dkey)), "this device's key: {text}");
        assert!(text.contains("enrolled by the owner"), "{text}");
        let v: serde_json::Value = serde_json::from_str(
            &super::id_key_member_view(Some(&owner), Some(&okey), Some(&dkey), "box", true).unwrap(),
        )
        .unwrap();
        assert_eq!(v["role"], serde_json::json!("member"));
        assert_eq!(v["identity"], serde_json::json!("abababab"));
        assert_eq!(v["device"]["key"], serde_json::json!(hex::encode(dkey)));
        assert_eq!(v["membership"]["by"], serde_json::json!("owner"));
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
    let record = records.iter().find(|d| filament_peerloop::recv::store::record_label(&d) == Some(name))?;
    // REVOCATION FIRST, before the principal-kind gate. Revoking is a decision
    // about a device, not about a principal kind, and it applies to any record we
    // hold. A fleet sibling is indexed WITHOUT a delegated principal, so gating
    // this behind "delegated" meant `demote <sibling> --to cut` succeeded, wrote
    // certRevoked, correctly denied the device on reconnect, and then listed it
    // as perfectly healthy. A revocation you cannot see is one you cannot trust.
    if crate::device_view::record_is_revoked(record) {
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
pub(crate) async fn requests_cmd(action: Option<RequestsAction>, yes: bool) -> Result<()> {
    if crate::exit_codes::json_mode() && matches!(action, Some(RequestsAction::Approve { .. })) {
        return Err(crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, "--json does not answer a request; approve it without it"));
    }
    // The signed requests (a route ask among them) list under the consent
    // asks, read from the access store with no daemon.
    let signed = crate::signed_requests::render_here();
    let say_list = |text: String| ui::say(&with_signed(text, &signed));
    match action {
        None | Some(RequestsAction::List { all: false }) => {
            let reply = crate::ctl::try_list_pending().await;
            match reply {
                crate::ctl::DaemonReply::Answered(v) => say_list(fleet_ui::requests::render_requests(&request_entries(
                    &v, false,
                ))),
                _ if !signed.is_empty() => say_list(fleet_ui::requests::render_empty()),
                crate::ctl::DaemonReply::Refused(why) => ui::say(&format!("  the daemon did not list its requests: {why}")),
                // Not running is not the same as a daemon that runs and
                // gave no answer. Saying "not running" while `status` shows
                // it up is the contradiction a first-time-user test hit.
                crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning) => {
                    ui::say("  daemon not running; no pending request state")
                }
                crate::ctl::DaemonReply::NoAnswer(why) => ui::say(&format!(
                    "  the daemon gave no answer on its control socket at {} ({why}); check `tunlion up`'s output for why",
                    crate::ctl::control_sock_path().display()
                )),
            }
        }
        Some(RequestsAction::List { all: true }) => {
            let reply = crate::ctl::try_list_pending().await;
            match reply {
                crate::ctl::DaemonReply::Answered(v) => say_list(fleet_ui::requests::render_requests(&request_entries(
                    &v, true,
                ))),
                crate::ctl::DaemonReply::Refused(why) => ui::say(&format!("  the daemon did not list its requests: {why}")),
                crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning) => ui::say("  daemon not running; no request state"),
                crate::ctl::DaemonReply::NoAnswer(why) => ui::say(&format!("  no request state: {why}")),
            }
        }
        Some(RequestsAction::Approve {
            id,
            allow,
            duration,
        }) if crate::signed_requests::answers_signed(&id, allow.as_deref(), &crate::signed_requests::rows_here())? => {
            crate::signed_requests::approve(&id, duration.as_deref(), crate::exit_codes::json_mode(), yes).await?;
        }
        Some(RequestsAction::Deny { id }) if crate::signed_requests::answers_signed(&id, None, &crate::signed_requests::rows_here())? => {
            crate::signed_requests::deny(&id, crate::exit_codes::json_mode(), yes).await?;
        }
        Some(RequestsAction::Approve {
            id,
            allow,
            duration,
        }) => {
            let id = request_number(&id)?;
            let now = crate::capability::now_secs();
            let req = local_request(id);
            // What to grant: the capability asked for, unless --allow names
            // one (which must still match it; the daemon checks).
            let allow = match (allow, req.as_ref()) {
                (Some(a), _) => a,
                (None, Some(r)) => r.capability.clone(),
                (None, None) => return Err(request_not_here(id, "approve")),
            };
            let asked = req.as_ref().and_then(|r| r.ask());
            let plan = approve_window(duration.as_deref(), asked, now, approve_can_confirm())
                .map_err(|e| crate::exit_codes::err(crate::exit_codes::ExitKind::Usage, e))?;
            let window = match plan {
                ApprovePlan::Grant(w) => w,
                ApprovePlan::ConfirmNoEnd => {
                    let peer = req.as_ref().map(|r| r.peer.as_str()).unwrap_or("the device");
                    if confirm_no_end(&crate::device_names::DeviceAddr::new(peer), &allow)? {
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
            let why_window = (duration.is_some(), asked, window);
            // A revoked, forgotten or expired device cannot be let in by a
            // grant: the gate refuses it first. Approving used to exit 0 with
            // "ok ... can act as you" while every open was still refused.
            if let Some(req) = req {
                if let Some(bar) = crate::request_bar(&req.peer, req.device_key().as_ref()) {
                    crate::withdraw_requests_for(&req.peer);
                    return Err(crate::exit_codes::err(
                        crate::exit_codes::ExitKind::Denied,
                        crate::request_bar_refusal(id, &req.peer, bar),
                    ));
                }
            }
            let reply = crate::ctl::try_approve_request(id, &allow, expires).await;
            match reply {
                crate::ctl::DaemonReply::Answered(v) if v.get("unchanged").and_then(|u| u.as_bool()) == Some(true) => {
                    // The device already holds it at least as long: an
                    // approval only widens, so nothing was written.
                    let peer = v.get("peer").and_then(|v| v.as_str()).unwrap_or("the device");
                    let cap = v.get("capability").and_then(|v| v.as_str()).unwrap_or(&allow);
                    ui::say(&format!(
                        "  {}",
                        filament_peerloop::consent::approval_unchanged_line(peer, cap, v.get("expires").and_then(|e| e.as_u64()))
                    ));
                }
                crate::ctl::DaemonReply::Answered(v) => {
                    let peer = v.get("peer").and_then(|v| v.as_str());
                    let cap = v.get("capability").and_then(|v| v.as_str());
                    // `expires: null` is a grant with no end (only after the
                    // owner confirmed it); absent is a malformed reply.
                    let granted = match v.get("expires") {
                        Some(Value::Null) if expires.is_none() => Some(None),
                        Some(e) => e.as_u64().map(Some),
                        None => None,
                    };
                    match (peer, cap, granted) {
                        (Some(peer), Some(cap), Some(granted_expires)) => {
                            let held = crate::access_held_until(peer, cap, crate::capability::now_secs());
                            for line in approve_said(&crate::device_names::DeviceAddr::new(peer), cap, granted_expires, held, why_window) {
                                ui::say(&line);
                            }
                        }
                        // The daemon said ok but the reply does not say what
                        // was granted to whom, or until when. Printing nothing
                        // and exiting 0 read as success with no evidence.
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
                not_done => return Err(request_reply_missing(id, "approve", not_done.map(|_| ()))),
            }
        }
        Some(RequestsAction::Deny { id }) => {
            // A full 64-hex id is this device's own ask to the owner's
            // phone: the asker withdraws it (design spec 10.9).
            if crate::phone_ask::ask_id_arg(&id).is_some() {
                crate::phone_ask::withdraw_by_id(&crate::settings::config_dir(), &id)?;
                ui::say(&format!("  {}", crate::owner_ask_api::asker_line(
                    &crate::owner_ask_api::AskEvent::Withdrawn, &[], 0, 0, 0, true).main));
                return Ok(());
            }
            let id: u64 = id.trim().parse().map_err(|_| {
                crate::exit_codes::err(
                    crate::exit_codes::ExitKind::Usage,
                    format!("no request {id}: give the number `tunlion requests` shows, or an ask's 64-hex id"),
                )
            })?;
            let peer = local_request(id).map(|request| request.peer);
            let reply = crate::ctl::try_deny_request(id).await;
            match reply {
                crate::ctl::DaemonReply::Answered(_) => {
                    if let Some(peer) = peer {
                        ui::say(&fleet_ui::requests::render_deny_success(&crate::device_names::DeviceAddr::new(peer.as_str())));
                    } else {
                        ui::say(&format!(
                            "  {} request {id} denied",
                            ui::paint(ui::Tone::Ok, ui::glyph_ok())
                        ));
                    }
                }
                not_done => return Err(request_reply_missing(id, "deny", not_done.map(|_| ()))),
            }
        }
    }
    Ok(())
}

/// The consent asks' text with the signed requests' lines under it. When no
/// consent ask waits, the signed ones stand alone under their count. Pure.
pub(crate) fn with_signed(consent: String, signed: &[String]) -> String {
    if signed.is_empty() {
        return consent;
    }
    let count = signed.iter().filter(|l| l.starts_with("  ") && !l.starts_with("         ") && !l.trim().is_empty()).count();
    if consent == fleet_ui::requests::render_empty() {
        let head = format!("  {} {}", ui::paint(ui::Tone::Bold, &count.to_string()), ui::paint(ui::Tone::Dim, "waiting"));
        return format!("{head}\n\n{}", signed.join("\n").trim_end());
    }
    format!("{}\n\n{}", consent.trim_end(), signed.join("\n").trim_end())
}

/// A request number from `requests approve|deny <id>`, once the id named no
/// join ask. A hex id that names none is said as such.
fn request_number(id: &str) -> Result<u64> {
    id.trim().parse::<u64>().map_err(|_| {
        crate::exit_codes::err(
            crate::exit_codes::ExitKind::Usage,
            format!("no request {}: `tunlion requests` lists the ones waiting", crate::access_target::shown(id)),
        )
    })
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

/// What a successful `requests approve` says: one sentence that leads with
/// the end that applies, then the grant's own end when that differs
/// ([`filament_peerloop::consent::access_end_words`]), then which window was
/// picked and why. `granted`: the approval's end (None: no end); `held`: the
/// engine's answer for the device now ([`crate::access_held_until`]). Pure.
pub(crate) fn approve_said(
    peer: &crate::device_names::DeviceAddr,
    cap: &str,
    granted: Option<u64>,
    held: Option<Option<u64>>,
    (typed, asked, window): (bool, Option<filament_peerloop::consent::Ask>, filament_peerloop::consent::Ask),
) -> Vec<String> {
    let clamped = filament_peerloop::consent::effective_end(granted, held) != granted;
    vec![format!(
        "{} {}",
        fleet_ui::requests::render_approve_success(peer, cap, &filament_peerloop::consent::access_end_words(granted, held)),
        ui::paint(ui::Tone::Dim, &format!("({})", window_reason(typed, asked, window, clamped)))
    )]
}

/// The parenthetical after a successful approve: which window, and why.
/// `clamped`: an earlier end applies, and the sentence before it already
/// named the grant's own window, so only the why is left. Pure.
pub(crate) fn window_reason(
    typed: bool,
    asked: Option<filament_peerloop::consent::Ask>,
    window: filament_peerloop::consent::Ask,
    clamped: bool,
) -> String {
    let why = if typed {
        "as you chose with --for"
    } else if asked.is_some() {
        "the window it asked for; --for changes it"
    } else {
        "the default; --for changes it"
    };
    match clamped {
        true => why.to_string(),
        false => format!("{}, {why}", crate::ask_window::short(window)),
    }
}

/// May `requests approve` ask a person to confirm? A terminal on both ends,
/// and not `--no-interactive` / TUNLION_NONINTERACTIVE. `--yes` does NOT
/// count: "no end" is only ever granted by a person or by `--for never`.
fn approve_can_confirm() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
        && std::io::stderr().is_terminal()
        && !crate::NO_INTERACTIVE.load(std::sync::atomic::Ordering::Relaxed)
        && std::env::var_os("TUNLION_NONINTERACTIVE").is_none()
}

/// The two-choice confirm for an asked "no end": y grants it, n (the default)
/// grants nothing.
fn confirm_no_end(peer: &crate::device_names::DeviceAddr, cap: &str) -> Result<bool> {
    let what = if cap == "shell" { "OWNER-EQUIVALENT shell" } else { cap };
    ui::say(&format!("  {peer} asks for {what} with NO END (until you revoke it). Grant with no end?", peer = peer.shown()));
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
/// The error for a request this device holds no record of and no daemon
/// named: it is not pending here.
fn request_not_here(id: u64, verb: &str) -> anyhow::Error {
    match daemon_alive() {
        None => anyhow!(
            "could not {verb} request {id}: the daemon is not running (pending requests live in the daemon; start it with `tunlion up`)"
        ),
        Some(_) => anyhow!("could not {verb} request {id}: no pending request has that id; `tunlion requests` lists the pending ones"),
    }
}

/// The error when the daemon did not do `verb` to request `id`: its refusal
/// in its own words, or why it gave no answer. Never a guess between them.
fn request_reply_missing(id: u64, verb: &str, reply: crate::ctl::DaemonReply<()>) -> anyhow::Error {
    match reply {
        crate::ctl::DaemonReply::Refused(why) => anyhow!("could not {verb} request {id}: the daemon refused: {why}"),
        crate::ctl::DaemonReply::NoAnswer(crate::ctl::NoAnswer::NotRunning) => anyhow!(
            "could not {verb} request {id}: the daemon is not running (pending requests live in the daemon; start it with `tunlion up`)"
        ),
        crate::ctl::DaemonReply::NoAnswer(why) => anyhow!("could not {verb} request {id}: {why}"),
        crate::ctl::DaemonReply::Answered(()) => anyhow!("could not {verb} request {id}"),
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
    owner_key: &ring::signature::Ed25519KeyPair,
    device_pub: [u8; 32],
    caps: &[String],
    expires: u64,
    persistent: bool,
) -> Result<(identity::DeviceCert, Value)> {
    filament_peerloop::recv::enrollment::build_enrolment(
        &crate::devices_store::store(),
        &filament_peerloop::recv::store::OverlayKey::new(
            crate::overlay::key_path(),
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
    start_detached(daemon_argv, DetachStart::Up).await
}

/// `tunlion restart` on a `--detach` daemon: the same spawn, election and
/// ready-pipe wait as `up --detach`, ending in the new pid and version instead
/// of the detached line. A daemon that did not reach the ready edge is an
/// error here, not "still starting".
pub(crate) async fn restart_detached(daemon_argv: &[String]) -> Result<()> {
    start_detached(daemon_argv, DetachStart::Restart).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetachStart {
    Up,
    Restart,
}

async fn start_detached(daemon_argv: &[String], start: DetachStart) -> Result<()> {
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
    let (mut child, ready_pipe) = crate::platform::spawn_detached_with_ready(&exe, &args, &log_path)?;
    let pid = child.id();
    // Wait on the inherited ready pipe (the daemon writes once it is serving,
    // or closes on exit), bounded by DETACH_READY_WAIT.
    let edge = match ready_pipe {
        Some(mut reader) => {
            tokio::task::spawn_blocking(move || reader.wait_until_ready(DETACH_READY_WAIT))
                .await
                .unwrap_or(crate::platform::ReadyEdge::Timeout)
        }
        None => crate::platform::ReadyEdge::Timeout,
    };
    let outcome = match edge {
        crate::platform::ReadyEdge::Ready => DetachOutcome::Ready,
        crate::platform::ReadyEdge::Closed => {
            // Child exited (or closed the pipe) before signaling ready.
            DetachOutcome::Exited(exit_code_of(&mut child))
        }
        crate::platform::ReadyEdge::Timeout => match child.try_wait() {
            Ok(Some(status)) => DetachOutcome::Exited(status.code()),
            _ => DetachOutcome::Timeout,
        },
    };
    // Re-check via daemon_health before claiming "serving": a `down` racing
    // this start can stop the daemon right as it signals ready.
    let outcome = match outcome {
        DetachOutcome::Ready => match child.try_wait() {
            Ok(Some(status)) => DetachOutcome::Exited(status.code()),
            _ if !may_claim_detached(
                true,
                crate::daemon_health::check().await.pid == Some(pid),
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
            if crate::daemon_health::check()
                .await
                .signaling
                .is_some_and(|s| s["state"].as_str() == Some("reconnecting")) =>
        {
            DetachOutcome::Reconnecting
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
        DetachOutcome::Ready if start == DetachStart::Restart => {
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
            ui::say(&format!(
                "  {} {}",
                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                crate::daemon_version::restarted_line(pid)?
            ));
            Ok(())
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
        // The ready edge told us the loop is serving, but it has not reached
        // the signaling server: still a live daemon, not yet connected.
        DetachOutcome::Reconnecting if start == DetachStart::Restart => {
            if !may_claim_detached(
                child.try_wait().ok().flatten().is_none(),
                daemon_alive() == Some(pid),
                crate::daemon_stop::stopped_by_down_since(spawned_at),
            ) {
                return Err(anyhow!(
                    "the daemon (pid {pid}) stopped right after starting; see {}",
                    log_path.display()
                ));
            }
            ui::say(&format!(
                "  {} {} (not connected to the server yet; `tunlion status` says when it is)",
                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                crate::daemon_version::restarted_line(pid)?
            ));
            Ok(())
        }
        DetachOutcome::Timeout if start == DetachStart::Restart => Err(anyhow!(
            "the daemon (pid {pid}) started but did not report serving within {}s{}; see {}",
            DETACH_READY_WAIT.as_secs(),
            tail.last().map(|l| format!(" (last: {l})")).unwrap_or_default(),
            log_path.display()
        )),
        DetachOutcome::Reconnecting | DetachOutcome::Timeout => {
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

/// The exit code of a detached child whose ready pipe closed. The pipe closes
/// as the child exits, and the exit status can lag it (on a loaded machine
/// `try_wait` still says "running"), which read as no code: "killed by a
/// signal", even for the child that lost the single-instance election and
/// exited with `UP_LOST_ELECTION_EXIT`. Wait for the status: `None` is then a
/// real signal.
pub(crate) fn exit_code_of(child: &mut std::process::Child) -> Option<i32> {
    child.wait().ok().and_then(|status| status.code())
}

/// How long `up --detach` waits for the daemon to report it is serving.
const DETACH_READY_WAIT: Duration = Duration::from_secs(10);
/// How many lines of the daemon's own output a failed `up --detach` quotes.
const DETACH_LOG_LINES: usize = 12;

/// What became of a detached daemon within `DETACH_READY_WAIT`.
enum DetachOutcome {
    Ready,
    /// The ready edge fired but the daemon is still reconnecting to the server.
    Reconnecting,
    /// The daemon is alive but the ready edge did not fire in time.
    Timeout,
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
mod detach_exit_tests {
    use super::exit_code_of;
    use std::io::Write;
    use std::process::{Command, Stdio};

    /// A child that has closed its ready pipe but has not finished exiting still
    /// has its code: the one that lost the single-instance election exits 11,
    /// and `up --detach` reported it as "killed by a signal" when it asked
    /// before the exit status was there.
    #[test]
    fn a_child_still_exiting_has_its_exit_code_not_a_signal() {
        let mut child = Command::new("sh").args(["-c", "read x; exit 11"]).stdin(Stdio::piped()).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"go\n").unwrap();
        drop(stdin);
        assert_eq!(exit_code_of(&mut child), Some(11));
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

    /// What `requests approve` printed, plain, one string per line.
    fn said(granted: Option<u64>, held: Option<Option<u64>>, window: Ask) -> Vec<String> {
        let peer = crate::device_names::DeviceAddr::new("fancy-hummingbird");
        super::approve_said(&peer, "shell", granted, held, (true, None, window))
            .iter()
            .map(|l| crate::ui::strip_ansi(l))
            .collect()
    }

    /// The owner's case: `--for never` to a temporary device whose own
    /// access here ends on 2027-01-01 16:02 UTC. The line used to say "until
    /// you revoke it (NO END)" and then contradict itself on the next line.
    #[test]
    fn a_no_end_grant_to_a_temporary_device_leads_with_its_real_end() {
        let standing = 1_798_819_320; // 2027-01-01 16:02 UTC
        let l = said(None, Some(Some(standing)), Ask::NoEnd);
        assert_eq!(l.len(), 1, "one sentence, no second line that contradicts it: {l:?}");
        assert!(
            l[0].contains(
                "fancy-hummingbird can act as you through a shell (OWNER-EQUIVALENT) until 2027-01-01 16:02 UTC, \
                 when its own access here ends. Your grant itself has no end."
            ),
            "{l:?}"
        );
        assert!(!l[0].contains("NO END") && !l[0].contains("revoke"), "{l:?}");
        assert!(l[0].ends_with("(as you chose with --for)"), "{l:?}");
    }

    #[test]
    fn a_timed_grant_shorter_than_the_standing_says_its_own_end() {
        let end = NOW + 3600;
        let l = said(Some(end), Some(Some(end)), Ask::For(3600));
        assert_eq!(l.len(), 1, "{l:?}");
        let at = crate::format_approval_expiry(end);
        assert!(l[0].contains(&format!("can act as you through a shell (OWNER-EQUIVALENT) until {at}. (1h, as you chose with --for)")), "{l:?}");
        assert!(!l[0].contains("grant itself"), "{l:?}");
    }

    #[test]
    fn a_timed_grant_longer_than_the_standing_leads_with_the_standing() {
        let (end, standing) = (NOW + 7 * 86400, NOW + 3600);
        let l = said(Some(end), Some(Some(standing)), Ask::For(7 * 86400));
        assert_eq!(l.len(), 1, "{l:?}");
        let (at, own) = (crate::format_approval_expiry(standing), crate::format_approval_expiry(end));
        assert!(
            l[0].contains(&format!("until {at}, when its own access here ends. Your grant itself ends at {own}. (as you chose with --for)")),
            "{l:?}"
        );
    }

    #[test]
    fn a_no_end_grant_with_no_standing_end_says_no_end() {
        let l = said(None, Some(None), Ask::NoEnd);
        assert_eq!(l.len(), 1, "{l:?}");
        assert!(l[0].contains("can act as you through a shell (OWNER-EQUIVALENT) until you revoke it (NO END). (no end, as you chose with --for)"), "{l:?}");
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
        assert_eq!(window_reason(false, None, Ask::For(3600), false), "1h, the default; --for changes it");
        assert_eq!(window_reason(false, Some(Ask::For(86400)), Ask::For(86400), false), "1d, the window it asked for; --for changes it");
        assert_eq!(window_reason(true, Some(Ask::For(86400)), Ask::For(7200), false), "2h, as you chose with --for");
        assert_eq!(window_reason(true, None, Ask::NoEnd, true), "as you chose with --for", "the sentence already named it");
    }
}
