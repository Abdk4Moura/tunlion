//! Why a peer said no to a shell-class open: the wire vocabulary.
//!
//! An acceptor knows the precise cause of a refusal (serving is off, this device
//! holds no grant there, the grant was revoked, the certificate was revoked, the
//! invitation ceiling excludes it, the configured user drop cannot run), and it
//! knows the name it has filed the initiator under. The initiator knows neither,
//! so the refusal carries a reason CODE (`code`) and the acceptor's name for the
//! initiator (`as`) next to the human `err`, and the initiator maps the code to
//! exactly one remedy. Older peers send only `err`; for those the code is
//! recovered from the canonical reason strings below, which are the only strings
//! an acceptor of this build produces for these causes.
//!
//! Wire: additive fields on `l2-close` and `shell-bootstrap-deny`. An older
//! initiator ignores them and still prints `err`.
//!
//! The moved part is the WIRE vocabulary and the pure reason strings/parsers:
//! that is what the mount endpoint and the other serving loops need to build a
//! refusal without naming a terminal. What a PERSON should do about it (the
//! `tunlion grant ...` remedy text, the re-enrolment steps, the clap parse
//! tests) stays in the CLI, where the commands live.

use serde_json::{Value, json};

// ------------------------------------------------------- canonical reasons --

/// Shell serving is OFF on the acceptor: it was started without `--shell` and
/// no device holds a shell grant there. The fix is the grant (serving turns on
/// live when the first one lands); the old wording sent people to
/// `tunlion up --shell`, which refuses without `--i-know` and was never needed.
/// Older peers still send that wording, so recognise the stable prefix
/// ([`SHELL_OFF_PREFIX`]), never the whole sentence.
/// A terminal withdrawn with no more specific cause.
pub const REVOKED_REASON: &str = "access revoked";

pub const SHELL_OFF_REASON: &str =
    "shell serving is off there (no device holds a shell grant on it)";
/// The part of [`SHELL_OFF_REASON`] every build has sent.
pub const SHELL_OFF_PREFIX: &str = "shell serving is off there";

/// The L2 tunnel acceptor is OFF on the peer entirely, so `forward`, `netcat`
/// and the ssh bootstrap have nothing to open against. Like SHELL_OFF_REASON
/// this is not a capability problem and a grant does not help.
pub const TUNNEL_OFF_REASON: &str =
    "tunnelling is off there (no device holds a shell grant on it, and forwarding rides that grant)";
/// The part of [`TUNNEL_OFF_REASON`] every build has sent.
pub const TUNNEL_OFF_PREFIX: &str = "tunnelling is off there";

/// The peer's ENROLMENT CEILING excludes this capability. A grant cannot widen a
/// ceiling, so any hint built on this reason must not prescribe one: the fix is a
/// fresh invitation that includes the capability.
pub const CEILING_REASON: &str = "this capability is outside the device's invitation ceiling";

/// The device's access ENDED: the invitation that admitted it carried an end
/// time and that time has passed. Distinct from the ceiling on purpose: the
/// capability may well be inside the ceiling, it simply expired, and the fix
/// is a fresh invitation, not a wider one. Every reason built on this starts
/// with [`EXPIRED_PREFIX`], which is what an initiator recognises.
pub const EXPIRED_PREFIX: &str = "access expired";

/// Canonical words for [`Code::StaleCert`]: peer presented a cert not signed
/// by the current registry owner authority.
pub const LEGACY_CERT_REASON: &str =
    "certificate not signed by the current owner authority: re-enrol this device";

/// Canonical words for [`Code::MembershipEnded`], first in its reason.
pub const MEMBERSHIP_ENDED_REASON: &str =
    "membership ended: the membership, enrolment or introduction this access rested on has ended";

/// The canonical expiry reason, naming WHEN in UTC to the second.
pub fn expired_reason(at: u64) -> String {
    let when = chrono::DateTime::from_timestamp(at as i64, 0)
        .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| at.to_string());
    format!("{EXPIRED_PREFIX} at {when}: the invitation that admitted this device has ended")
}

/// What every [`owner_grant_ended_reason`] starts with.
pub const OWNER_GRANT_ENDED_PREFIX: &str = "access ended at";

/// Why a session held on this device closed when the owner's grant for it
/// (`grant <subject> <cap> --on <this device> --for ...`) reached its end:
/// the grant ended, nothing was revoked. Its own words, not the invitation
/// expiry's, because the remedy differs: the owner grants it again, nobody
/// is re-invited. Pure.
pub fn owner_grant_ended_reason(action: &str, at: u64) -> String {
    let when = chrono::DateTime::from_timestamp(at as i64, 0)
        .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| at.to_string());
    format!("{OWNER_GRANT_ENDED_PREFIX} {when}: the owner's grant for {action} on this device has ended")
}





/// The daemon's log line for a refusal or close that names an ended grant
/// ("bravo shell ended at 16:05 UTC"), when `reason` is one. Pure.
pub fn ended_log_for(name: &str, reason: &str, now: u64) -> Option<String> {
    let (action, at) = grant_ended_from_reason(reason)?;
    Some(crate::consent::ended_log_line(name, &action, at, now))
}

/// The capability and end an [`owner_grant_ended_reason`] names, when it
/// parses. Pure.
pub fn grant_ended_from_reason(reason: &str) -> Option<(String, u64)> {
    let rest = reason.trim().strip_prefix(OWNER_GRANT_ENDED_PREFIX)?.trim_start();
    let stamp = rest.get(..23)?; // "YYYY-MM-DD HH:MM:SS UTC"
    let at = chrono::NaiveDateTime::parse_from_str(stamp.trim_end_matches(" UTC"), "%Y-%m-%d %H:%M:%S")
        .ok()?
        .and_utc()
        .timestamp()
        .max(0) as u64;
    let action = rest.get(23..)?.strip_prefix(": the owner's grant for ")?.split(" on this device").next()?;
    (!action.is_empty() && action.len() <= 32 && !action.contains(char::is_whitespace)).then(|| (action.to_string(), at))
}

/// The expiry time named in an [`expired_reason`], when it parses. Pure.
pub fn expired_at_from_reason(reason: &str) -> Option<u64> {
    let rest = reason.trim().strip_prefix(EXPIRED_PREFIX)?.trim_start().strip_prefix("at ")?;
    let stamp = rest.get(..23)?; // "YYYY-MM-DD HH:MM:SS UTC"
    chrono::NaiveDateTime::parse_from_str(stamp.trim_end_matches(" UTC"), "%Y-%m-%d %H:%M:%S")
        .ok()
        .map(|t| t.and_utc().timestamp().max(0) as u64)
}

// ------------------------------------------------------------ wire types --

/// The precise cause of a shell-class refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// Shell serving is off on the acceptor (no `--shell`, no grant at all).
    ShellOff,
    /// The tunnel acceptor is off (forward/netcat/ssh have nothing to open).
    TunnelOff,
    /// Serving is on, but this device holds no shell grant there.
    NotGranted,
    /// The acceptor's owner revoked shell for this device.
    Revoked,
    /// The acceptor revoked this device's certificate.
    CertRevoked,
    /// A primary (owner) device opens a shell only to a device granted one on
    /// that device itself: nothing on the asking device changes it.
    OwnerShell,
    /// The enrolment ceiling excludes shell; a grant cannot widen it.
    Ceiling,
    /// The acceptor is configured to drop shells to another account
    /// (`--shell-user`) and cannot do so (it is not running as root).
    UserDropUnavailable,
    /// The account asked for is not one this device lends, or not one the
    /// owner's grant covers: the reason says which lock refused.
    Account,
    /// The acceptor does not know this device at all: it claimed a pairing
    /// the acceptor no longer holds (forgotten there) or never held. Decided
    /// before any capability question, so it is never reported as a missing
    /// grant or as serving being off.
    Unrecognized,
    /// The invitation that admitted this device carried an end time, and it
    /// has passed. The capability may be inside the ceiling; it simply ended.
    /// The fix is a fresh invitation from the owner, never a grant or a wider
    /// ceiling.
    Expired,
    /// A key membership has ended: the device left, its key expired, its
    /// admission lapsed or its key was used up. Not an invitation's end: the
    /// remedy is never a reset and a new invitation on the asking device. (The
    /// engine's `Cascade`, an ended chain of any kind, is `Expired`; the asking
    /// device picks the remedy that fits it, see the CLI's `remedy_code`.)
    MembershipEnded,
    /// The acceptor is in lockdown: it refuses everything but files, whatever
    /// this device holds. Only someone at that device turns it off.
    Lockdown,
    /// The peer presented a certificate not signed by this device's current
    /// registry owner authority (stale/legacy cert); re-enrol it.
    StaleCert,
}

/// What the acceptor knows about the invitation that ended, so the initiator
/// can print a re-invite that restores exactly what the device had: its
/// original capabilities and its original lifetime. Carried as additive
/// fields on the refusal frame (`ceiling`, `lifetime`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reinvite {
    pub ceiling: Vec<String>,
    pub lifetime: u64,
}

/// A lifetime as an `--expires` value, rounded UP to one unit (an invitation
/// joined a few seconds after it was minted still reads as the "4m" it was
/// minted with) and never above the 30-day maximum `add` accepts. Pure.
///
/// Never in seconds: an invitation's expiry is carried in whole minutes
/// (`expires_min` in the token), and the lifetime here is measured from when
/// the device JOINED, so anything under a minute is the join delay eating into
/// a "1m" invitation. It used to be suggested back as `--expires 51s`.
pub fn expires_text(secs: u64) -> String {
    let secs = secs.clamp(1, 30 * 86400);
    if secs >= 86400 {
        format!("{}d", secs.div_ceil(86400))
    } else if secs >= 3600 {
        format!("{}h", secs.div_ceil(3600))
    } else {
        format!("{}m", secs.div_ceil(60))
    }
}

/// What an expiry reason carries about the invitation, appended by the
/// acceptor (`capability::expired_reason_for`): ` (it allowed transfer,shell
/// for 4m)`. Read back by [`reinvite_from_reason`]. Pure.
pub fn reinvite_suffix(r: &Reinvite) -> String {
    format!(" (it allowed {} for {})", r.ceiling.join(","), expires_text(r.lifetime))
}

/// A capability word that may be printed inside a command. Peer-supplied.
fn cap_word_ok(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 32
        && c.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == ':' || ch == '.' || ch == '/')
}

/// An [`expires_text`] value back to seconds. Pure.
fn expires_secs(t: &str) -> Option<u64> {
    let unit = t.chars().last()?;
    let n: u64 = t[..t.len() - unit.len_utf8()].parse().ok()?;
    let mul = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        _ => return None,
    };
    (n > 0).then(|| n.saturating_mul(mul))
}

/// The re-invite an expiry REASON carries ([`reinvite_suffix`]), so a path
/// that only has the reason string (a warm-link refusal, a mount error, a
/// file-decline) builds the same remedy as one that got the frame fields.
/// Pure; anything malformed is no re-invite, never a command fragment.
pub fn reinvite_from_reason(reason: &str) -> Option<Reinvite> {
    let start = reason.rfind(" (it allowed ")? + " (it allowed ".len();
    let body = reason[start..].strip_suffix(')')?;
    let (caps, life) = body.rsplit_once(" for ")?;
    let ceiling: Vec<String> = caps.split(',').map(str::to_string).collect();
    if ceiling.iter().any(|c| !cap_word_ok(c)) {
        return None;
    }
    Some(Reinvite { ceiling, lifetime: expires_secs(life)? })
}

/// The re-invite from a refusal frame, when the acceptor sent one. Pure.
pub fn reinvite_from_frame(v: &Value) -> Option<Reinvite> {
    let raw = v["ceiling"].as_array()?;
    // Peer-supplied and printed as a command: capability words only, and a
    // frame carrying anything else is not trusted at all.
    let ceiling: Vec<String> = raw.iter().filter_map(|c| c.as_str()).map(str::to_string).collect();
    if ceiling.len() != raw.len() || ceiling.iter().any(|c| !cap_word_ok(c)) {
        return None;
    }
    // An invitation carries no authority now, so an empty ceiling still
    // re-invites with its lifetime.
    let lifetime = v["lifetime"].as_u64()?;
    Some(Reinvite { ceiling, lifetime })
}

impl Code {
    pub fn as_wire(self) -> &'static str {
        match self {
            Code::ShellOff => "shell-off",
            Code::TunnelOff => "tunnel-off",
            Code::NotGranted => "not-granted",
            Code::Revoked => "revoked",
            Code::CertRevoked => "cert-revoked",
            Code::OwnerShell => "owner-shell",
            Code::Ceiling => "ceiling",
            Code::UserDropUnavailable => "user-drop-unavailable",
            Code::Account => "account",
            Code::Unrecognized => "not-recognized",
            Code::Expired => "expired",
            Code::MembershipEnded => "membership-ended",
            Code::Lockdown => "lockdown",
            Code::StaleCert => "stale-cert",
        }
    }

    pub fn from_wire(s: &str) -> Option<Code> {
        Some(match s {
            "shell-off" => Code::ShellOff,
            "tunnel-off" => Code::TunnelOff,
            "not-granted" => Code::NotGranted,
            "revoked" => Code::Revoked,
            "cert-revoked" => Code::CertRevoked,
            "owner-shell" => Code::OwnerShell,
            "ceiling" => Code::Ceiling,
            "user-drop-unavailable" => Code::UserDropUnavailable,
            "account" => Code::Account,
            "not-recognized" => Code::Unrecognized,
            "expired" => Code::Expired,
            "membership-ended" => Code::MembershipEnded,
            "lockdown" => Code::Lockdown,
            "stale-cert" => Code::StaleCert,
            _ => return None,
        })
    }
}

/// Canonical human reason for a device with no grant, naming the acceptor's
/// petname for it when known. Keeps the words "not granted" (gates and older
/// tooling match on them).
pub fn not_granted_reason(as_name: Option<&str>) -> String {
    match as_name {
        Some(n) => format!("shell not granted to '{n}' here"),
        None => "shell capability not granted".to_string(),
    }
}

/// Canonical human reason for an owner-revoked shell grant.
pub fn revoked_reason(as_name: Option<&str>) -> String {
    match as_name {
        Some(n) => format!("shell revoked for '{n}' here"),
        None => "shell revoked for this device here".to_string(),
    }
}

/// Canonical human reason for a device the acceptor does not recognize.
pub const UNRECOGNIZED_REASON: &str =
    "this device is not recognized here: it was forgotten, or was never paired";

/// Canonical human reason for a user drop the acceptor cannot perform.
pub const USER_DROP_REASON: &str =
    "this device is set to run shells as another account (--shell-user) but is not running as root, so it cannot switch to it";

/// A refusal as the acceptor decided it.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub code: Code,
    pub reason: String,
    /// The acceptor's petname for the initiator, when proven.
    pub as_name: Option<String>,
    /// For an expiry: what to re-invite with.
    pub reinvite: Option<Reinvite>,
    /// The access request this device has filed here for the refused
    /// capability, when it asked (`ask` on the open) or is waiting on one.
    /// Never filed without an ask: a refusal alone queues nothing.
    pub request: Option<crate::consent::AskState>,
}

/// Refusal codes an owner's approval can lift, so an ask is worth offering:
/// serving off, no grant, or a grant the owner withdrew. A ceiling, an
/// expiry, a revoked certificate or an unknown device cannot be approved
/// away. Pure.
/// Whether a refusal for this engine reason may become a request on the
/// refusing device. Lockdown files nothing: no card, no request (requests
/// spec 2.6); nothing granted would count while it lasts. Pure.
pub fn files_a_request(reason: Option<tunlion_access::Reason>) -> bool {
    reason != Some(tunlion_access::Reason::Lockdown)
}

pub fn askable(code: Code) -> bool {
    matches!(code, Code::ShellOff | Code::NotGranted | Code::Revoked)
}

/// What an open frame asks for (`"ask": <seconds>` or `"ask": "never"`),
/// when it asks. An open without it files nothing. Pure.
pub fn ask_of(open: &Value) -> Option<crate::consent::Ask> {
    crate::consent::Ask::from_json(open.get("ask")?)
}

fn status_word_ok(status: &str) -> bool {
    !status.is_empty() && status.len() <= 16 && status.chars().all(|c| c.is_ascii_lowercase())
}

/// The suffix a refusal's reason carries for its request: ` [request 4:
/// pending]`. Read back by [`request_from_reason`]. Pure.
pub fn request_suffix(a: &crate::consent::AskState) -> String {
    format!(" [request {}: {}]", a.id, a.status)
}

/// The request a reason names ([`request_suffix`]). Pure.
pub fn request_from_reason(reason: &str) -> Option<crate::consent::AskState> {
    let start = reason.rfind(" [request ")? + " [request ".len();
    let body = reason[start..].strip_suffix(']')?;
    let (id, status) = body.split_once(": ")?;
    let id = id.parse().ok()?;
    // Peer-supplied and printed: a status word only.
    status_word_ok(status).then(|| crate::consent::AskState { id, status: status.to_string() })
}

/// The reason without its request suffix. Pure.
pub fn strip_request_suffix(reason: &str) -> &str {
    match (reason.rfind(" [request "), request_from_reason(reason)) {
        (Some(i), Some(_)) => &reason[..i],
        _ => reason,
    }
}

/// The request a refusal frame reports (`"request": {"id", "status"}`, else
/// the suffix on its `err`/`reason`). Pure.
pub fn request_from_frame(v: &Value) -> Option<crate::consent::AskState> {
    if let Some(r) = v.get("request") {
        let id = r.get("id").and_then(Value::as_u64);
        let status = r.get("status").and_then(Value::as_str).filter(|s| status_word_ok(s));
        if let (Some(id), Some(status)) = (id, status) {
            return Some(crate::consent::AskState { id, status: status.to_string() });
        }
        return None;
    }
    ["err", "reason"].iter().find_map(|k| v.get(*k).and_then(Value::as_str).and_then(request_from_reason))
}

impl Refusal {
    pub fn new(code: Code, as_name: Option<String>) -> Refusal {
        let reason = match code {
            Code::ShellOff => SHELL_OFF_REASON.to_string(),
            Code::TunnelOff => TUNNEL_OFF_REASON.to_string(),
            Code::NotGranted => not_granted_reason(as_name.as_deref()),
            Code::Revoked => revoked_reason(as_name.as_deref()),
            Code::CertRevoked => "device revoked".to_string(),
            Code::OwnerShell => crate::access_gate::Verdict::refused(tunlion_access::Reason::OwnerShell).text("shell"),
            Code::Ceiling => CEILING_REASON.to_string(),
            Code::UserDropUnavailable => USER_DROP_REASON.to_string(),
            // Worded by `Refusal::account`.
            Code::Account => "that account is not available here".to_string(),
            Code::Unrecognized => UNRECOGNIZED_REASON.to_string(),
            // Without the time; `Refusal::expired` names it.
            Code::Expired => format!(
                "{}: the invitation that admitted this device has ended",
                EXPIRED_PREFIX
            ),
            Code::MembershipEnded => MEMBERSHIP_ENDED_REASON.to_string(),
            Code::Lockdown => crate::access_gate::Verdict::refused(tunlion_access::Reason::Lockdown).text("access"),
            Code::StaleCert => LEGACY_CERT_REASON.to_string(),
        };
        Refusal {
            code,
            reason,
            as_name,
            reinvite: None,
            request: None,
        }
    }

    /// The refusal for an account the machine does not lend or the owner's grant
    /// does not cover: it says which lock refused. `device` is this machine's
    /// name for itself in the sentence.
    pub fn account(refused: &crate::login_account::Refused, device: &str, as_name: Option<String>) -> Refusal {
        let mut r = Refusal::new(Code::Account, as_name);
        r.reason = crate::login_account::refusal_text(refused, device);
        r
    }

    /// The refusal for a device whose invitation ended at `at`.
    pub fn expired(at: u64, as_name: Option<String>, reinvite: Option<Reinvite>) -> Refusal {
        Refusal {
            code: Code::Expired,
            reason: expired_reason(at),
            as_name,
            reinvite,
            request: None,
        }
    }

    /// Classify any gate reason (exec, pty, ssh-sign, forward, mount): the
    /// expiry and revocation causes get their own codes, everything else is
    /// left to the caller. Pure.
    pub fn final_cause(cap_reason: Option<&str>, as_name: Option<String>) -> Option<Refusal> {
        let r = cap_reason?.trim();
        if r.starts_with(EXPIRED_PREFIX) {
            let mut out = match expired_at_from_reason(r) {
                Some(at) => Refusal::expired(at, as_name, None),
                None => Refusal::new(Code::Expired, as_name),
            };
            out.reason = r.to_string();
            return Some(out);
        }
        if r == "device revoked" {
            return Some(Refusal::new(Code::CertRevoked, as_name));
        }
        None
    }

    /// The refusal for an engine verdict on `what` (shell, folders, files,
    /// a forward). Pure.
    pub fn from_verdict(v: crate::access_gate::Verdict, what: &str, as_name: Option<String>) -> Refusal {
        // A refusal for want of a grant whose grant reached its own end says
        // so, with when: it is not a revoke, and the remedy is asking again
        // (#881). The engine names the end (`Engine::ended_at`).
        if let (false, tunlion_access::Reason::NoGrant, Some(at)) = (v.allowed, v.reason, v.ended) {
            let mut r = Refusal::new(Code::NotGranted, as_name);
            r.reason = owner_grant_ended_reason(what, at);
            return r;
        }
        let code = code_for_engine_reason(v.reason);
        let mut r = Refusal::new(code, as_name);
        r.reason = match code {
            // The canonical words stay first: initiators match on them. The
            // "not granted" and "revoked" sentences name the shell; any other
            // verb says its own refusal.
            // The engine knows only that what it rested on ended (a pairing,
            // an invitation, an enrolment or a membership); it says that, not
            // "invitation". A key membership's own end is `MembershipEnded`.
            Code::Expired => format!("{EXPIRED_PREFIX}: {}", v.text(what)),
            Code::MembershipEnded => format!("{}: {}", r.reason, v.text(what)),
            Code::NotGranted | Code::Revoked if what == "shell" => format!("{}: {}", r.reason, v.text(what)),
            Code::NotGranted | Code::Revoked | Code::Lockdown | Code::OwnerShell => v.text(what),
            _ => r.reason,
        };
        r
    }

    /// Add the code and name to an outgoing refusal frame.
    pub fn annotate(&self, frame: &mut Value) {
        frame["code"] = json!(self.code.as_wire());
        if let Some(n) = &self.as_name {
            frame["as"] = json!(n);
        }
        if let Some(r) = &self.reinvite {
            frame["ceiling"] = json!(r.ceiling);
            frame["lifetime"] = json!(r.lifetime);
        }
        if let Some(r) = &self.request {
            frame["request"] = json!({ "id": r.id, "status": r.status });
        }
    }

    /// The `l2-close` that carries this refusal.
    pub fn close_frame(&self, sid: u32) -> Value {
        let mut f = json!({ "type": "l2-close", "sid": sid, "err": self.reason });
        self.annotate(&mut f);
        f
    }
}

/// The refusal code for an engine refusal reason. Pure.
pub fn code_for_engine_reason(reason: tunlion_access::Reason) -> Code {
    use tunlion_access::Reason;
    match reason {
        Reason::Freeze => Code::CertRevoked,
        Reason::Cascade => Code::Expired,
        Reason::Never => Code::Revoked,
        Reason::Lockdown => Code::Lockdown,
        Reason::OwnerShell => Code::OwnerShell,
        _ => Code::NotGranted,
    }
}

/// Every engine refusal reason, for reading one back from its sentence.
const ENGINE_REFUSALS: [tunlion_access::Reason; 10] = [
    tunlion_access::Reason::NoGrant,
    tunlion_access::Reason::Freeze,
    tunlion_access::Reason::Never,
    tunlion_access::Reason::Cascade,
    tunlion_access::Reason::NoChain,
    tunlion_access::Reason::FailClosed,
    tunlion_access::Reason::Outsider,
    tunlion_access::Reason::Expose,
    tunlion_access::Reason::OwnerShell,
    tunlion_access::Reason::Lockdown,
];

/// Recover the code from a reason string alone (older peers, and paths whose
/// plumbing carries only the string).
pub fn code_from_reason(reason: &str) -> Option<Code> {
    let r = reason.trim();
    // An engine refusal ("<what> refused: <why>"), on any verb: the sentence
    // names its reason, so the initiator reads a policy refusal, never a
    // transport one ("nothing is listening").
    for why in ENGINE_REFUSALS {
        let text = crate::access_gate::Verdict::refused(why).text("x");
        if let Some(tail) = text.strip_prefix("x refused: ") {
            if r.contains(" refused: ") && r.ends_with(tail) {
                return Some(code_for_engine_reason(why));
            }
        }
    }
    // By prefix: older peers send the same cause with a different tail (the
    // retired "run `tunlion up --shell`" advice), and it is the same cause.
    if r.starts_with(SHELL_OFF_PREFIX) {
        return Some(Code::ShellOff);
    }
    if r.starts_with(TUNNEL_OFF_PREFIX) {
        return Some(Code::TunnelOff);
    }
    if r == CEILING_REASON {
        return Some(Code::Ceiling);
    }
    if r.starts_with(EXPIRED_PREFIX) {
        return Some(Code::Expired);
    }
    if r.starts_with(MEMBERSHIP_ENDED_REASON)
        || r == crate::authkey_access::KEY_MEMBERSHIP_ENDED
        || r == crate::authkey_access::KEY_USED_UP
        || r == crate::authkey_access::KEY_LEFT
    {
        return Some(Code::MembershipEnded);
    }
    // An owner grant held on the acceptor reached its end: the device holds
    // no grant there now, and the remedy is the owner granting it again.
    if r.starts_with(OWNER_GRANT_ENDED_PREFIX) {
        return Some(Code::NotGranted);
    }
    if r.starts_with("shell revoked for") {
        return Some(Code::Revoked);
    }
    // A revoked certificate is "device revoked", on every path (the live
    // cut says it since the two words were made one). REVOKED_REASON is the
    // mid-session close for a WITHDRAWN grant (a revoke of the capability, a
    // narrowed ceiling), never a certificate: reading it as one told a device
    // whose grant had simply ended that its certificate was revoked (#881).
    if r == "device revoked" {
        return Some(Code::CertRevoked);
    }
    if r == REVOKED_REASON {
        return Some(Code::Revoked);
    }
    if r == USER_DROP_REASON {
        return Some(Code::UserDropUnavailable);
    }
    if r == UNRECOGNIZED_REASON {
        return Some(Code::Unrecognized);
    }
    if r.contains("certificate not signed by the current owner authority") {
        return Some(Code::StaleCert);
    }
    if r.starts_with("shell not granted to")
        || r.starts_with("shell capability not granted")
        || r.starts_with("not authorized: device lacks shell grant")
    {
        return Some(Code::NotGranted);
    }
    None
}

/// The quoted name inside a canonical reason (`... to 'NAME' here`).
pub fn name_from_reason(reason: &str) -> Option<String> {
    let start = reason.find('\'')? + 1;
    let len = reason[start..].find('\'')?;
    let n = &reason[start..start + len];
    (!n.is_empty()).then(|| n.to_string())
}

/// A refusal as the peer sent it: its words, and the typed code and name the
/// frame carried. The code is never read back out of the words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub reason: String,
    pub code: Option<Code>,
    pub as_name: Option<String>,
}

impl Refused {
    /// Words with no typed code (a close that carried none).
    pub fn plain(reason: impl Into<String>) -> Refused {
        Refused { reason: reason.into(), code: None, as_name: None }
    }

    /// From a link-revoked frame (`reason` is the words); `None` for a frame
    /// without words.
    pub fn from_revoked(frame: &Value) -> Refused {
        Refused {
            reason: frame["reason"].as_str().unwrap_or("this device was cut off").to_string(),
            code: frame["code"].as_str().and_then(Code::from_wire),
            as_name: frame["as"].as_str().filter(|s| !s.is_empty()).map(str::to_string),
        }
    }

    /// Words and their typed code, as a sender that knows the cause makes them.
    pub fn coded(reason: impl Into<String>, code: Code) -> Refused {
        Refused { reason: reason.into(), code: Some(code), as_name: None }
    }

    /// From a close/refusal frame: `err` is the words, `code` and `as` the typed
    /// parts. `None` when the frame has no words.
    pub fn from_close(frame: &Value) -> Option<Refused> {
        let reason = frame["err"].as_str()?;
        Some(Refused {
            reason: reason.to_string(),
            code: frame["code"].as_str().and_then(Code::from_wire),
            as_name: frame["as"].as_str().filter(|s| !s.is_empty()).map(str::to_string),
        })
    }
}

impl Refused {
    /// The `l2-close` frame for `sid` carrying these words and their code.
    pub fn close_frame(&self, sid: u32) -> Value {
        let mut f = json!({ "type": "l2-close", "sid": sid, "err": self.reason });
        if let Some(c) = self.code {
            f["code"] = json!(c.as_wire());
        }
        if let Some(n) = &self.as_name {
            f["as"] = json!(n);
        }
        f
    }

    /// The typed parts as fields to merge into a control reply.
    pub fn annotate(&self, reply: &mut Value) {
        if let Some(c) = self.code {
            reply["code"] = json!(c.as_wire());
        }
        if let Some(n) = &self.as_name {
            reply["as"] = json!(n);
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

/// The code and name from a refusal frame, falling back to its reason string.
pub fn from_frame(v: &Value, reason_key: &str) -> (Option<Code>, Option<String>) {
    let reason = v[reason_key].as_str().unwrap_or("");
    let code = v["code"]
        .as_str()
        .and_then(Code::from_wire)
        .or_else(|| code_from_reason(reason));
    let as_name = v["as"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| name_from_reason(reason));
    (code, as_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Code; 13] = [
        Code::ShellOff,
        Code::TunnelOff,
        Code::NotGranted,
        Code::Revoked,
        Code::CertRevoked,
        Code::Ceiling,
        Code::UserDropUnavailable,
        Code::Account,
        Code::Unrecognized,
        Code::Expired,
        Code::MembershipEnded,
        Code::Lockdown,
        Code::StaleCert,
    ];

    #[test]
    fn wire_codes_round_trip() {
        for c in ALL {
            assert_eq!(Code::from_wire(c.as_wire()), Some(c), "{c:?}");
        }
        assert_eq!(Code::from_wire("nonsense"), None);
    }

    /// Every canonical reason maps back to its own code, so a peer whose
    /// plumbing carries only the string still gets the right remedy.
    #[test]
    fn canonical_reasons_map_back_to_their_code() {
        // `Account`'s reason is a sentence about the lock that refused: the
        // frame's code carries it, there is no fixed string to map back.
        for c in ALL.into_iter().filter(|c| *c != Code::Account) {
            for n in [None, Some("p1-b".to_string())] {
                let r = Refusal::new(c, n.clone());
                assert_eq!(code_from_reason(&r.reason), Some(c), "{c:?} {:?}", r.reason);
                if matches!(c, Code::NotGranted | Code::Revoked) {
                    assert_eq!(name_from_reason(&r.reason), n, "{c:?}");
                }
            }
        }
    }

    #[test]
    fn an_account_refusal_names_its_lock_on_the_wire() {
        use crate::login_account::Refused;
        let r = Refusal::account(
            &Refused::NotLent { account: "root".into(), lent: vec!["builder".into()] },
            "build-1",
            Some("laptop".into()),
        );
        assert_eq!(r.reason, "build-1 does not lend root: it lends only builder");
        let f = r.close_frame(7);
        assert_eq!(f["code"], "account");
        assert_eq!(from_frame(&f, "err"), (Some(Code::Account), Some("laptop".into())));
        assert_eq!(f["err"], "build-1 does not lend root: it lends only builder");
    }

    #[test]
    fn frame_carries_code_and_name_and_reads_back() {
        let r = Refusal::new(Code::NotGranted, Some("laptop".into()));
        let f = r.close_frame(7);
        assert_eq!(f["code"], "not-granted");
        assert_eq!(f["as"], "laptop");
        assert_eq!(from_frame(&f, "err"), (Some(Code::NotGranted), Some("laptop".into())));
        // An older acceptor: only the string. Still classified.
        let old = json!({"type": "l2-close", "sid": 7, "err": SHELL_OFF_REASON});
        assert_eq!(from_frame(&old, "err").0, Some(Code::ShellOff));
    }

    #[test]
    fn expires_text_rounds_up_and_caps_at_thirty_days() {
        // A "1m" invitation joined 9 s after it was minted is suggested as 1m,
        // not 51s: invitation expiry is whole minutes.
        assert_eq!(expires_text(51), "1m");
        assert_eq!(expires_text(20), "1m");
        assert_eq!(expires_text(223), "4m");
        assert_eq!(expires_text(3600), "1h");
        assert_eq!(expires_text(30 * 86400 - 5), "30d");
        assert_eq!(expires_text(90 * 86400), "30d");
    }

    /// An expired device is told it EXPIRED and when, never that the
    /// capability is outside its ceiling.
    #[test]
    fn an_expiry_names_the_time_and_reinvite_round_trips() {
        let at = 1_760_384_363; // 2025-10-13 19:39:23 UTC
        let r = Refusal::final_cause(Some(&expired_reason(at)), Some("guest-b".into())).unwrap();
        assert_eq!(r.code, Code::Expired);
        assert!(r.reason.starts_with("access expired at 2025-10-13 19:39:23 UTC"), "{}", r.reason);
        assert!(!r.reason.contains("ceiling"), "{}", r.reason);
        assert_eq!(expired_at_from_reason(&r.reason), Some(at));
        let inv = Reinvite { ceiling: vec!["transfer".into(), "shell".into()], lifetime: 240 };
        let mut f = Refusal { reinvite: Some(inv.clone()), ..r }.close_frame(9);
        assert_eq!(f["code"], "expired");
        assert_eq!(reinvite_from_frame(&f), Some(inv));
        // A hostile ceiling never survives the parse.
        f["ceiling"] = serde_json::json!(["shell; rm -rf /"]);
        assert_eq!(reinvite_from_frame(&f), None);
    }


    #[test]
    fn a_request_rides_the_close_frame_and_reads_back() {
        let mut r = Refusal::new(Code::ShellOff, Some("dvps".into()));
        assert!(r.close_frame(7).get("request").is_none(), "no ask, no request field");
        r.request = Some(crate::consent::AskState { id: 4, status: "pending".into() });
        let f = r.close_frame(7);
        let back = request_from_frame(&f).unwrap();
        assert_eq!((back.id, back.status.as_str()), (4, "pending"));
        // A hostile status is not printed.
        assert!(request_from_frame(&json!({"request": {"id": 1, "status": "x; rm -rf"}})).is_none());
        assert_eq!(ask_of(&json!({"ask": 3600})), Some(crate::consent::Ask::For(3600)));
        assert_eq!(ask_of(&json!({"ask": "never"})), Some(crate::consent::Ask::NoEnd));
        assert_eq!(ask_of(&json!({"ask": 0})), None);
        assert_eq!(ask_of(&json!({})), None);
        // The reason carries it too, for paths that relay only the reason.
        let a = crate::consent::AskState { id: 12, status: "denied".into() };
        let reason = format!("{}{}", SHELL_OFF_REASON, request_suffix(&a));
        assert_eq!(request_from_reason(&reason), Some(a));
        assert_eq!(code_from_reason(&reason), Some(Code::ShellOff));
        assert_eq!(strip_request_suffix(&reason), SHELL_OFF_REASON);
        assert_eq!(request_from_frame(&json!({"err": reason})).unwrap().id, 12);
        assert!(request_from_reason("shell not granted to 'x' here").is_none());
    }

    #[test]
    fn only_causes_an_approval_lifts_are_askable() {
        for c in ALL {
            let want = matches!(c, Code::ShellOff | Code::NotGranted | Code::Revoked);
            assert_eq!(askable(c), want, "{c:?}");
        }
    }
}


#[cfg(test)]
mod owner_grant_ended_tests {
    use super::*;

    /// The close for an owner grant that reached its end names the end and
    /// the grant, and is not read as a revocation or an invitation expiry.
    #[test]
    fn an_ended_owner_grant_is_its_own_reason() {
        let r = owner_grant_ended_reason("shell", 0);
        assert_eq!(r, "access ended at 1970-01-01 00:00:00 UTC: the owner's grant for shell on this device has ended");
        assert!(!r.starts_with(EXPIRED_PREFIX), "not the invitation's expiry, whose remedy is a re-invite");
        assert_ne!(r, REVOKED_REASON);
        assert_eq!(code_from_reason(&r), Some(Code::NotGranted), "a refusal (exit 4) whose remedy is a new grant");
        assert_eq!(grant_ended_from_reason(&r), Some(("shell".to_string(), 0)));
        assert_eq!(grant_ended_from_reason(&owner_grant_ended_reason("mount", 1_796_032_800)), Some(("mount".to_string(), 1_796_032_800)));
        assert_eq!(grant_ended_from_reason(REVOKED_REASON), None);
        assert_eq!(grant_ended_from_reason("access ended at garbage"), None);
    }

    #[test]
    fn a_verdict_maps_to_the_code_its_remedy_needs() {
        use crate::access_gate::Verdict;
        use tunlion_access::Reason;
        let r = |reason| Refusal::from_verdict(Verdict::refused(reason), "shell", Some("dvps".into()));
        assert_eq!(r(Reason::Freeze).code, Code::CertRevoked);
        // An ended membership, enrolment or introduction is its own cause,
        // never an invitation's end (whose remedy resets the asking device).
        // An ended chain is the engine's `Cascade`: the access expired. The
        // asking device picks the remedy (an invited device: the invitation's
        // steps; a mesh member: never a reset).
        let ended = r(Reason::Cascade);
        assert_eq!(ended.code, Code::Expired);
        assert!(ended.reason.starts_with(EXPIRED_PREFIX), "{}", ended.reason);
        assert_eq!(code_from_reason(&ended.reason), Some(Code::Expired));
        // A key member evicted when its membership lapsed or its key was used
        // up hears the same cause on every live stream.
        assert_eq!(code_from_reason(crate::authkey_access::KEY_MEMBERSHIP_ENDED), Some(Code::MembershipEnded));
        assert_eq!(code_from_reason(crate::authkey_access::KEY_USED_UP), Some(Code::MembershipEnded));
        // A recorded departure is the same membership end, and says so.
        assert_eq!(code_from_reason(crate::authkey_access::KEY_LEFT), Some(Code::MembershipEnded));
        // No authenticated key yet is a "not granted" a later proof can lift,
        // so the open may wait for that proof.
        assert_eq!(r(Reason::NoChain).code, Code::NotGranted);
        assert_eq!(r(Reason::Never).code, Code::Revoked);
        assert_eq!(r(Reason::OwnerShell).code, Code::OwnerShell);
        assert_eq!(r(Reason::Lockdown).code, Code::Lockdown);
        // Lockdown files no request, by either path: no card, no request.
        assert!(!askable(Code::Lockdown));
        assert!(!files_a_request(Some(Reason::Lockdown)));
        assert!(files_a_request(Some(Reason::NoGrant)) && files_a_request(None));
        let none = r(Reason::NoGrant);
        assert_eq!(none.code, Code::NotGranted);
        assert!(none.reason.starts_with("shell not granted to 'dvps' here"), "{}", none.reason);
        assert_eq!(code_from_reason(&none.reason), Some(Code::NotGranted));
    }
}

#[cfg(test)]
mod engine_reason_tests {
    use super::*;

    /// Every engine refusal on any verb is read back as a policy refusal with
    /// the code its verdict carries, so a forward the engine refuses is never
    /// reported as "nothing is listening".
    #[test]
    fn an_engine_refusal_reads_back_as_its_code() {
        for why in ENGINE_REFUSALS {
            for what in ["forward", "files", "folders", "shell"] {
                let v = crate::access_gate::Verdict::refused(why);
                let r = Refusal::from_verdict(v, what, None);
                assert_eq!(code_from_reason(&r.reason), Some(code_for_engine_reason(why)), "{}", r.reason);
            }
        }
        // A transport refusal is not one of them.
        assert_eq!(code_from_reason("connection refused"), None);
    }
}

#[cfg(test)]
mod ended_verdict_tests {
    use super::*;
    use tunlion_access::Reason;

    /// A refusal for want of a grant whose grant ended reads as an end, with
    /// its time, on every verb; any other refusal never does.
    #[test]
    fn an_ended_grant_reads_as_an_end_and_nothing_else_does() {
        let at = 1_796_032_800;
        for what in ["shell", "files", "folders", "forward"] {
            let v = crate::access_gate::Verdict { ended: Some(at), ..crate::access_gate::Verdict::refused(Reason::NoGrant) };
            let r = Refusal::from_verdict(v, what, Some("bravo".into()));
            assert_eq!(grant_ended_from_reason(&r.reason), Some((what.to_string(), at)), "{}", r.reason);
            assert_eq!(code_from_reason(&r.reason), Some(Code::NotGranted));
            assert_eq!(ended_log_for("bravo", &r.reason, at + 5).as_deref().map(|l| l.starts_with(&format!("bravo {what} ended at "))), Some(true));
        }
        for why in [Reason::NoGrant, Reason::Freeze, Reason::Never, Reason::Cascade] {
            let r = Refusal::from_verdict(crate::access_gate::Verdict::refused(why), "shell", None);
            assert_eq!(grant_ended_from_reason(&r.reason), None, "{}", r.reason);
        }
        // A non-NoGrant refusal ignores a stray end.
        let v = crate::access_gate::Verdict { ended: Some(at), ..crate::access_gate::Verdict::refused(Reason::Freeze) };
        assert_eq!(grant_ended_from_reason(&Refusal::from_verdict(v, "shell", None).reason), None);
    }
}
