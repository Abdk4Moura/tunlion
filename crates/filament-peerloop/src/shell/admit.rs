//! Inbound shell-class admission: may a `pty-open`/`exec-open` exist?
//!
//! This is the security half of the two CLI handlers, moved so both live arms
//! and both parked re-drive arms ask one function. The endpoint decides WHO may
//! open, in what order, with which exact refusal, and returns a sanitized frame
//! plan. It never touches a mux, a session map, a PTY or a child process: the
//! caller still owns registration, reattach, acking and spawning.
//!
//! The acceptance order is the contract, preserved from the handlers:
//!
//! * pty: transport, serving close, `wire_sid` + `is_l2_sid`, the shared gate,
//!   the user-drop feasibility check, then frame fields.
//! * exec: serving close (only with transport AND sid, as the old arm),
//!   transport, frame parse, `wire_sid` + `is_l2_sid`, the shared gate.
//!
//! A gate denial is returned, never sent: the caller's existing
//! settle-then-evaluate rule decides whether to park it, and only when it does
//! not does it log, record one consent ask and send the refusal. Serving-off
//! and user-drop refusals are decided and sent here, because they are final and
//! never parked -- [`ShellAdmission::Ignored`] says "nothing left to do".
//!
//! `serving` is passed per call, not captured, so a PARKED open re-reads the
//! L2 switch on every re-drive. That is the fix for the parked exec-open that
//! used to be re-driven straight into the handler and served after L2 was
//! turned off.
//!
//! Nothing here reads a setting, an environment variable, a file or a clock;
//! the host and the link supply every fact. `user_drop_unavailable` is a lazy
//! closure because the uid/argv check is a process fact and runs only after the
//! gate allows, exactly where the CLI ran it.

use crate::conn::{dropped_no_transport, Conn};
use crate::l2::{is_l2_sid, note_inbound_sid, wire_sid};
use crate::login_account::{self, Lend, Login};
use crate::refusal::{Code, Refusal};
use crate::shell::exec::{parse_exec_open, ExecOpen};
use crate::shell::off::serving_off_refusal;
use crate::shell_gate::shell_gate;
use filament_transport::net::Transport;
use serde_json::Value;
use std::sync::Arc;

/// The two host/config facts an inbound shell open needs. The library never
/// reads `TUNLION_L2`, a settings key, an environment variable, a clock or a
/// file.
pub struct ShellAdmissionConfig {
    /// The caller's `l2_enabled` at this open/re-drive. Passed per call so a
    /// parked open re-reads the switch and cannot be served after it turns off.
    pub serving: bool,
}

/// One admission decision.
pub enum ShellAdmission<A> {
    /// Admitted. The caller owns the shared mux, ack, session lookup, spawn.
    Admitted {
        /// The account the shell opens as ([`crate::login_account`]).
        login: Login,
        /// The link the decision examined; use this, not a second lookup.
        transport: Arc<dyn Transport>,
        sid: u32,
        /// The verified name (`gather`'s `dev`) and the resolved device key.
        /// These are admission facts, not frame fields, so they live here
        /// rather than in the verb plan.
        device: Option<String>,
        device_pub: Option<[u8; 32]>,
        /// When the grant the open was admitted on ends (the decision's
        /// own `until`): no second decision is made for it.
        until: Option<u64>,
        plan: A,
    },
    /// Refused by the shared shell gate. The caller's existing
    /// settle-then-evaluate rule decides whether to park it; if not, the caller
    /// logs, records one consent ask, and sends `denial.refusal.close_frame`.
    Denied(ShellDenial),
    /// Nothing to send: no transport, malformed/non-L2 sid, or a local refusal
    /// the endpoint already sent (serving off, user-drop unavailable).
    Ignored,
}

/// A shell-gate denial, before the caller's reinvite and parking rules.
pub struct ShellDenial {
    pub sid: u32,
    pub transport: Arc<dyn Transport>,
    /// The verified device name the gate resolved, if any. `gather` captures it
    /// from the link before `peer_authz`; `resolve_peer_identity` does not set
    /// `verified_name`, so the pre- and post-gate values are the same and this
    /// is also the name the old handler re-read for the consent ask.
    pub device: Option<String>,
    /// The resolved device key, for the caller's expiry re-invite lookup.
    pub device_pub: Option<[u8; 32]>,
    /// The engine's reason for the refusal, which decides whether a proof of
    /// possession could change it (`park_on_deny`).
    pub engine: Option<tunlion_access::Reason>,
    /// The exact wording the caller logs and passes to `park_on_deny`.
    /// pty and exec deliberately differ here (see the module docs).
    pub reason: String,
    /// Code/name already applied; `reinvite` is added by the caller from its
    /// own identity store, exactly where the CLI did it before.
    pub refusal: Refusal,
}

/// A validated `pty-open` frame. No shell resolution, no argv, no spawn.
pub struct PtyOpen {
    /// Device-scoped stable session id (`<device key hex>\u{1}<client id>`, or
    /// `<pid>:<sid>` when the client omitted it).
    pub session: String,
    /// Validated/capped terminal name; terminfo fallback still happens at spawn.
    pub term: String,
    /// One-shot command; empty means an interactive login shell.
    pub cmd: String,
    pub resume: bool,
    pub resume_from: Option<u64>,
    pub cols: u16,
    pub rows: u16,
}

/// Sanitized terminal fields shared by the standing PTY endpoint and the
/// agreement PTY endpoint. This is WIRE SANITIZATION ONLY: who may open, under
/// which policy, remains in the caller's admission path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PtyOpenFields {
    pub term: String,
    pub cmd: String,
    pub cols: u16,
    pub rows: u16,
}

/// Apply the historical PTY field defaults/bounds once. `cols`/`rows` keep the
/// existing truncating `as u16` behaviour; `$TERM` is validated and capped.
pub fn parse_pty_open_fields(v: &Value) -> PtyOpenFields {
    PtyOpenFields {
        term: v["term"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic()))
            .unwrap_or("xterm-256color")
            .to_string(),
        cmd: v["cmd"].as_str().unwrap_or("").to_string(),
        cols: v["cols"].as_u64().unwrap_or(80) as u16,
        rows: v["rows"].as_u64().unwrap_or(24) as u16,
    }
}

/// Admit one `pty-open` frame.
///
/// `user_drop_unavailable` is evaluated only after the gate allows, exactly
/// where the CLI checked `--shell-user`/root today. The host owns the uid and
/// argv facts; this endpoint only names the moment.
pub async fn admit_pty_open(
    conn: &mut Conn,
    pid: &str,
    v: &Value,
    cfg: &ShellAdmissionConfig,
    shell_user: &Option<String>,
    user_drop_unavailable: impl Fn(&Option<String>) -> bool,
) -> ShellAdmission<PtyOpen> {
    let Some(t) = conn.transport_of(pid) else {
        dropped_no_transport(conn.log.as_ref(), pid, "pty open");
        return ShellAdmission::Ignored;
    };
    // #219: this process serves no shells (not the `up` daemon and no
    // TUNLION_L2). Say so, so the initiator errors instead of waiting.
    if !cfg.serving {
        let sid = wire_sid(v).unwrap_or(0);
        let refusal = serving_off_refusal(conn, pid, Code::ShellOff, Some(v));
        let _ = t.send_control(&refusal.close_frame(sid)).await;
        return ShellAdmission::Ignored;
    }
    // wire_sid rejects a missing OR out-of-range sid instead of
    // defaulting to 0 / wrapping into a forged is_l2_sid value.
    let Some(sid) = wire_sid(v) else {
        return ShellAdmission::Ignored;
    };
    if !is_l2_sid(sid) {
        return ShellAdmission::Ignored;
    }
    note_inbound_sid(t.as_ref(), sid, "pty-open");
    // One shared shell gate (the same question exec-open asks).
    let gate = shell_gate(conn, pid);
    let device = gate.device.clone();
    if !gate.allowed() {
        let refusal = gate.refusal();
        return ShellAdmission::Denied(ShellDenial {
            sid,
            transport: t,
            device,
            device_pub: gate.device_pub,
            engine: Some(gate.verdict.reason),
            reason: refusal.reason.clone(),
            refusal,
        });
    }
    // A configured user drop (`--shell-user`, or `set shell-user` applied
    // live) needs root for runuser. Without it the spawn "succeeds" into a
    // shell that dies at once with runuser's own complaint; refuse up front
    // and say which setting is the problem.
    let login = match resolve_login(conn, v, &gate, shell_user) {
        Ok(l) => l,
        Err(refusal) => {
            conn.log.say(&format!("l2: pty refused: {}", refusal.reason));
            let _ = t.send_control(&refusal.close_frame(sid)).await;
            return ShellAdmission::Ignored;
        }
    };
    if user_drop_unavailable(&login.drop_to()) {
        let refusal = Refusal::new(Code::UserDropUnavailable, device.clone());
        conn.log
            .say(&format!("l2: pty refused: {}", refusal.reason));
        let _ = t.send_control(&refusal.close_frame(sid)).await;
        return ShellAdmission::Ignored;
    }
    // #4: a stable, client-chosen session id binds reconnects to the same
    // persistent PTY. DEVICE-SCOPED by the AUTHENTICATED key (hex) the engine
    // admitted, never by a petname: a client id from device A can never
    // address device B's session, and a second device a petname now names
    // cannot inherit it. The random per-invocation client id then only needs
    // to be unique per device. Absent/invalid client id -> a per-sid id that
    // never reattaches, still in the SAME scope, so a client that omits its id
    // cannot sidestep the per-device bound on detached shells (#927). See
    // `pty_session_id`. The engine admits only a proven key; were a gate
    // change ever to admit none, nothing opens (no link id enters the scope).
    let Some(device_key) = gate.device_pub else {
        conn.log.say("l2: pty refused: admitted without a device key");
        let _ = t
            .send_control(&serde_json::json!({ "type": "l2-close", "sid": sid, "err": "this device is not authenticated" }))
            .await;
        return ShellAdmission::Ignored;
    };
    let scope = hex::encode(device_key);
    let session = pty_session_id(&scope, v["session"].as_str(), sid);
    let fields = parse_pty_open_fields(v);
    let plan = PtyOpen {
        session,
        term: fields.term,
        // One-shot command (non-empty when pty one-shot was requested).
        cmd: fields.cmd,
        // RESUME-ONLY (warm-drop fall-through): the client wants to REATTACH an
        // existing session and never start a fresh shell, so a clean warm exit
        // can't turn into a surprise re-login.
        resume: v["resume"].as_bool().unwrap_or(false),
        resume_from: v["resume_from"].as_u64(),
        cols: fields.cols,
        rows: fields.rows,
    };
    ShellAdmission::Admitted {
        login,
        transport: t,
        sid,
        device,
        device_pub: gate.device_pub,
        until: gate.verdict.until,
        plan,
    }
}

/// The account a shell-class open asked for (`as`, absent = the default),
/// resolved through the one decision. A refusal is the frame to send, naming
/// the lock that refused, and the one log line of the login is written for an
/// allow.
fn resolve_login(
    conn: &Conn,
    v: &Value,
    gate: &crate::shell_gate::ShellGate,
    shell_user: &Option<String>,
) -> Result<Login, Refusal> {
    let who = conn.host.machine_label();
    let login = login_for(&conn.host.daemon_account(), v["as"].as_str(), gate, shell_user, &who)?;
    let key = gate.device_pub.map(hex::encode).unwrap_or_default();
    conn.log.say(&format!("login: {key} as {} on {who}", login.account));
    Ok(login)
}

/// [`resolve_login`] over its facts: the daemon's account and whether it is
/// root, the account the open asked for, the gate's decision, the `shell-user`
/// setting (the lend set, comma separated) and the machine's name. Pure.
pub(crate) fn login_for(
    daemon: &(String, bool),
    requested: Option<&str>,
    gate: &crate::shell_gate::ShellGate,
    shell_user: &Option<String>,
    who: &str,
) -> Result<Login, Refusal> {
    with_lend(daemon, shell_user, |lend| {
        login_account::resolve(lend, &gate.cover, requested).map_err(|r| Refusal::account(&r, who, gate.device.clone()))
    })
}

/// [`login_for`] for an ssh login name ([`login_account::ssh_request`]).
/// Pure.
pub fn ssh_login_for(
    daemon: &(String, bool),
    user: &str,
    exists: impl Fn(&str) -> bool,
    gate: &crate::shell_gate::ShellGate,
    shell_user: &Option<String>,
    who: &str,
) -> Result<Login, Refusal> {
    let requested = with_lend(daemon, shell_user, |lend| login_account::ssh_request(lend, user, exists));
    login_for(daemon, requested, gate, shell_user, who)
}

/// The account an ssh login name is about, for the words of a refusal: the
/// name when it is a request ([`login_account::ssh_request`]), else the
/// default account; and whether it was named. Pure.
pub fn ssh_account_asked(daemon: &(String, bool), user: &str, exists: impl Fn(&str) -> bool, shell_user: &Option<String>) -> (String, bool) {
    with_lend(daemon, shell_user, |lend| match login_account::ssh_request(lend, user, exists) {
        Some(u) => (u.to_string(), true),
        None => (login_account::default_account(lend).unwrap_or_else(|| user.to_string()), false),
    })
}

/// The machine's lend set: the daemon's account and the `shell-user`
/// setting (comma separated).
fn with_lend<T>(daemon: &(String, bool), shell_user: &Option<String>, f: impl FnOnce(&Lend) -> T) -> T {
    let (daemon, daemon_is_root) = (&daemon.0, daemon.1);
    let lent: Vec<String> = shell_user
        .as_deref()
        .map(|s| s.split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect())
        .unwrap_or_default();
    let lend = Lend { daemon, daemon_is_root, accounts: &lent };
    f(&lend)
}

/// Admit one `exec-open` frame.
pub async fn admit_exec_open(
    conn: &mut Conn,
    pid: &str,
    v: &Value,
    cfg: &ShellAdmissionConfig,
    shell_user: &Option<String>,
) -> ShellAdmission<ExecOpen> {
    // The live arm denies an exec-open when serving is off BEFORE the handler,
    // but a PARKED open is re-driven straight here, bypassing that guard. Apply
    // it here so "re-drive re-gathers every input" holds for the L2 switch. The
    // old arm required BOTH a transport and a usable sid to send the close and
    // stayed silent when either was absent; preserve that exactly.
    if !cfg.serving {
        if let (Some(t), Some(sid)) = (conn.transport_of(pid), wire_sid(v)) {
            let refusal = serving_off_refusal(conn, pid, Code::ShellOff, Some(v));
            let _ = t.send_control(&refusal.close_frame(sid)).await;
        }
        return ShellAdmission::Ignored;
    }
    let Some(t) = conn.transport_of(pid) else {
        dropped_no_transport(conn.log.as_ref(), pid, "exec-open");
        return ShellAdmission::Ignored;
    };
    let Some(sid) = wire_sid(v) else {
        return ShellAdmission::Ignored;
    };
    if !is_l2_sid(sid) {
        return ShellAdmission::Ignored;
    }
    let Some(plan) = parse_exec_open(v) else {
        let _ = t
            .send_control(&serde_json::json!({
                "type": "l2-close",
                "sid": sid,
                "err": "malformed exec-open request",
            }))
            .await;
        return ShellAdmission::Ignored;
    };
    note_inbound_sid(t.as_ref(), sid, "exec-open");
    note_inbound_sid(t.as_ref(), plan.err_sid, "exec-open stderr");
    crate::test_hooks::latmark("exec admit-start");
    let gate = shell_gate(conn, pid);
    crate::test_hooks::latmark("exec admit-decided");
    if !gate.allowed() {
        let refusal = gate.refusal();
        return ShellAdmission::Denied(ShellDenial {
            sid,
            transport: t,
            device: gate.device,
            device_pub: gate.device_pub,
            engine: Some(gate.verdict.reason),
            reason: refusal.reason.clone(),
            refusal,
        });
    }
    let login = match resolve_login(conn, v, &gate, shell_user) {
        Ok(l) => l,
        Err(refusal) => {
            conn.log.say(&format!("l2: exec refused: {}", refusal.reason));
            let _ = t.send_control(&refusal.close_frame(sid)).await;
            return ShellAdmission::Ignored;
        }
    };
    crate::test_hooks::latmark("exec admit-login");
    ShellAdmission::Admitted {
        login,
        transport: t,
        sid,
        device: gate.device,
        device_pub: gate.device_pub,
        until: gate.verdict.until,
        plan,
    }
}

/// The PTY session id for an open from `scope` (the verified device, else the
/// link): `<scope>\u{1}<client id>` for a usable client id, else the per-sid
/// `<scope>\u{1}#<sid>`, which never reattaches. Both stay in the device's
/// scope, so a client that omits or garbles its id cannot step outside the
/// per-device bound on detached shells (#927), and `#` is reserved for the
/// per-sid form so no client id can spell it. Pure.
pub(crate) fn pty_session_id(scope: &str, client: Option<&str>, sid: u32) -> String {
    match client.filter(|s| !s.is_empty() && s.len() <= 128 && !s.contains('\u{1}') && !s.starts_with('#')) {
        Some(s) => format!("{scope}\u{1}{s}"),
        None => format!("{scope}\u{1}#{sid:#x}"),
    }
}

#[cfg(test)]
mod session_id_tests {
    use super::pty_session_id;

    #[test]
    fn every_pty_session_id_stays_in_its_device_scope() {
        let sid = crate::l2::L2_SID_BASE + 7;
        assert_eq!(pty_session_id("phone", Some("abc"), sid), "phone\u{1}abc");
        // Absent, empty, over-long, separator-carrying, or `#`-prefixed: the
        // per-sid form, in the same device's scope.
        for bad in [None, Some(""), Some(&*"x".repeat(129)), Some("dev\u{1}client"), Some(&*format!("#{sid:#x}"))] {
            let id = pty_session_id("phone", bad, sid);
            assert_eq!(id, format!("phone\u{1}#{sid:#x}"), "{bad:?}");
            assert_eq!(crate::l2::pty_session_scope(&id), "phone", "{bad:?}");
        }
    }
}
