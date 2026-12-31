//! CONSENT QUEUE: the pending-access record and its pure wording.
//!
//! A peer's refused action becomes a request the owner can approve or deny. The
//! record moves through `pending`, `approved`, `denied`, `expired` and
//! `withdrawn`; the store itself (where the file lives, how it is written) is a
//! host fact and stays behind [`HostServices`](crate::host::HostServices).
//!
//! What lives here is everything that has no opinion about the host: the record
//! shape on the wire, the reason a device is barred, and the sentence that
//! refusal prints. The CLI keeps the readers and writers, and its device-store
//! lookups, because those need the machine.
//!
//! NO item here calls back into the CLI, so the moved wording cannot drift from
//! the wording the CLI prints.

use serde::{Deserialize, Serialize};

/// One pending ask: a peer, the capability it wants, when it asked and where
/// the decision stands. The field names are the on-disk JSON keys, so moving
/// this struct must not change a single stored or printed byte.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRequest {
    pub id: u64,
    pub peer: String,
    pub capability: String,
    pub timestamp: u64,
    /// `pending`, `approved`, `denied`, `expired` or `withdrawn`.
    pub status: String,
    pub granted_at: Option<u64>,
    /// How long the asker asked for, in seconds, when it named a window
    /// (`exec --request --for 1d`, the "Ask for 1 day" choice). Absent when
    /// the ask named none; a bare `requests approve` then grants one hour (the CLI's `api_types::accept_window`, the one
    /// rule every surface reads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wants_secs: Option<u64>,
    /// The asker asked for access with NO END. A bare approve never grants
    /// that: the owner confirms it on a terminal or types `--for never`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wants_no_end: Option<bool>,
    /// The asker's authenticated device key (64 hex), recorded when the
    /// request was filed. An approval grants THIS key; the name above is only
    /// what the owner is shown, and is never resolved again. A request without
    /// one cannot be approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
}

/// How many asks may wait at once; the oldest is evicted past it (the CLI's
/// `MAX_PENDING`).
pub const MAX_PENDING_ASKS: usize = 100;

/// The longest bounded window an ask may carry (365 days). "No end" is its
/// own choice ([`Ask::NoEnd`]), never a large number.
pub const MAX_ASK_SECS: u64 = 365 * 86400;

/// What an asker asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    /// Access for this many seconds from the approval.
    For(u64),
    /// Access until the owner revokes it.
    NoEnd,
}

impl Ask {
    /// The wire/JSON value: seconds, or the word `never`.
    pub fn to_json(self) -> serde_json::Value {
        match self {
            Ask::For(s) => serde_json::json!(s),
            Ask::NoEnd => serde_json::json!("never"),
        }
    }
    /// Read the wire value; zero, negative or anything else is no ask. Pure.
    pub fn from_json(v: &serde_json::Value) -> Option<Ask> {
        if v.as_str() == Some("never") {
            return Some(Ask::NoEnd);
        }
        v.as_u64().filter(|s| *s > 0).map(|s| Ask::For(s.min(MAX_ASK_SECS)))
    }
}

impl PendingRequest {
    /// The device key an approval grants, if the request recorded one.
    pub fn device_key(&self) -> Option<[u8; 32]> {
        let bytes = hex::decode(self.device.as_deref()?).ok()?;
        bytes.try_into().ok()
    }

    /// What this request asked for, if it named anything.
    pub fn ask(&self) -> Option<Ask> {
        if self.wants_no_end == Some(true) {
            return Some(Ask::NoEnd);
        }
        self.wants_secs.filter(|s| *s > 0).map(|s| Ask::For(s.min(MAX_ASK_SECS)))
    }
}

/// Does access the device already holds settle `r`? `held` is the
/// capability's end in force (`None`: not held; `Some(None)`: no end). An ask
/// that named no window is settled by any live grant; one for a window by a
/// grant lasting at least that long from when it ASKED (so the answer does
/// not drift as time passes); one for no end only by a no-end grant. A grant
/// that covers part of it leaves it waiting. Pure.
pub fn ask_covered(r: &PendingRequest, held: Option<Option<u64>>, now: u64) -> bool {
    match held {
        None => false,
        Some(None) => true,
        Some(Some(t)) => match r.ask() {
            None => t > now,
            Some(Ask::NoEnd) => false,
            Some(Ask::For(s)) => t >= r.timestamp.saturating_add(s),
        },
    }
}

/// Where an ask stands, as the asker is told it on a refusal frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskState {
    pub id: u64,
    /// `pending`, `approved`, `denied`, `expired` or `withdrawn`.
    pub status: String,
}

/// Capabilities a device may ask for over the wire.
pub fn askable_capability(cap: &str) -> bool {
    matches!(cap, "shell" | "mount" | "transfer")
}

/// File (or refresh) `peer`'s ask for `cap` in `requests`: a pending one for
/// the same capability is reused, its window updated to the latest ask, so
/// asking twice never queues twice. Bounded at `max_pending` pending asks
/// (the oldest is evicted). Returns the request's id. Pure over the list.
pub fn file_ask(
    requests: &mut Vec<PendingRequest>,
    peer: &str,
    device: &[u8; 32],
    cap: &str,
    wants: Option<Ask>,
    now: u64,
    max_pending: usize,
) -> u64 {
    let device_hex = hex::encode(device);
    let set = |r: &mut PendingRequest| match wants {
        Some(Ask::For(s)) => {
            r.wants_secs = Some(s.clamp(1, MAX_ASK_SECS));
            r.wants_no_end = None;
        }
        Some(Ask::NoEnd) => {
            r.wants_secs = None;
            r.wants_no_end = Some(true);
        }
        None => {}
    };
    if let Some(r) = requests
        .iter_mut()
        .find(|r| r.device.as_deref() == Some(device_hex.as_str()) && r.capability == cap && r.status == "pending")
    {
        set(r);
        r.peer = peer.to_string();
        return r.id;
    }
    while requests.iter().filter(|r| r.status == "pending").count() >= max_pending.max(1) {
        match requests.iter().position(|r| r.status == "pending") {
            Some(pos) => {
                requests.remove(pos);
            }
            None => break,
        }
    }
    let id = requests.iter().map(|r| r.id).max().unwrap_or(0) + 1;
    let mut r = PendingRequest {
        id,
        peer: peer.to_string(),
        capability: cap.to_string(),
        timestamp: now,
        status: "pending".to_string(),
        granted_at: None,
        wants_secs: None,
        wants_no_end: None,
        device: Some(device_hex),
    };
    set(&mut r);
    requests.push(r);
    id
}

/// The newest ask from `peer` for `cap` that the asker may still be waiting
/// on: pending, or decided (approved/denied) or lapsed since. None when it
/// never asked. Pure.
pub fn latest_ask(requests: &[PendingRequest], peer: &str, cap: &str) -> Option<AskState> {
    requests
        .iter()
        .filter(|r| r.peer == peer && r.capability == cap)
        .max_by_key(|r| (r.timestamp, r.id))
        .map(|r| AskState { id: r.id, status: r.status.clone() })
}

/// Status of a request settled by access that arrived another way (a
/// `grant`, an Extend, fleet policy): not waiting, and an approval of
/// it still applies (it can only widen).
pub const REQUEST_GRANTED: &str = "granted";

/// May `requests approve` act on a request in this status? Pure.
pub fn approvable_status(status: &str) -> bool {
    status == "pending" || status == REQUEST_GRANTED
}

/// Status of a request withdrawn because its device can no longer be let in.
pub const REQUEST_WITHDRAWN: &str = "withdrawn";

/// Why a device can neither file an access request nor have one approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestBar {
    /// Revoked here (`demote --to cut`), or its key is refused (forgotten).
    Revoked,
    /// The invitation that admitted it ended at this time.
    Expired(u64),
    /// No record of it any more (`devices forget`).
    Forgotten,
}

/// Why `requests approve` refuses a barred device, with the one command that
/// actually restores its access. Pure.
pub fn request_bar_refusal(id: u64, peer: &str, bar: RequestBar) -> String {
    let w = word(peer);
    match bar {
        RequestBar::Revoked => format!(
            "request {id} is from '{peer}', which is revoked here; approving cannot let it in. \
             To restore it, forget its record and enrol it again:  tunlion devices forget {w} -y  then  tunlion add --for {w}"
        ),
        RequestBar::Expired(at) => format!(
            "request {id} is from '{peer}', whose access expired {}; approving cannot extend it. \
             Only a fresh invitation admits it again:  tunlion add --for {w}",
            format_approval_expiry(at)
        ),
        RequestBar::Forgotten => format!(
            "request {id} is from '{peer}', which is no longer paired here (forgotten); approving cannot let it in. \
             Pair it again with `tunlion add`"
        ),
    }
}

/// A name as a command word the person can paste: unchanged when every
/// character is shell-safe, else quoted so it stays ONE argument with every
/// character intact (`Alice's iPad` must not become `Alices iPad`, which names
/// no device). POSIX shells get single quotes with `'\''` for a quote inside;
/// Windows (PowerShell, where the hints are pasted) gets single quotes with
/// the quote doubled. Pure. The one rule every hint that prints a device name
/// uses (re-exported as `cli::refusal::word`).
pub fn word(s: &str) -> String {
    if cfg!(windows) {
        word_powershell(s)
    } else {
        word_posix(s)
    }
}

fn shell_safe(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':'))
}

/// POSIX sh quoting: `it's` -> `'it'\''s'`. Pure.
pub fn word_posix(s: &str) -> String {
    if shell_safe(s) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// PowerShell quoting: `it's` -> `'it''s'`. Pure.
pub fn word_powershell(s: &str) -> String {
    if shell_safe(s) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "''"))
    }
}

/// What an approval writes, given the access the device already has for the
/// capability. An approval only widens: the end in force afterwards is the
/// LATER of the existing end and the approval's, and no end beats any end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalEnd {
    /// Write the approval's end (nothing, or something shorter, was there).
    Write(u64),
    /// Nothing changes: the device already has the capability with no end
    /// (`None`) or until a time at or after the approval's (`Some`).
    Unchanged(Option<u64>),
}

/// `existing`: None when the device does not hold the capability now;
/// Some(None) when it holds it with no end; Some(Some(t)) until `t`. Pure.
pub fn approval_end(existing: Option<Option<u64>>, approval: u64) -> ApprovalEnd {
    match existing {
        Some(None) => ApprovalEnd::Unchanged(None),
        Some(Some(t)) if t >= approval => ApprovalEnd::Unchanged(Some(t)),
        _ => ApprovalEnd::Write(approval),
    }
}

/// [`approval_end`] for an approval that may have NO END (`None`): no end
/// widens anything but an existing no-end grant. Pure.
pub fn approval_end_opt(existing: Option<Option<u64>>, approval: Option<u64>) -> ApprovalEnd2 {
    match approval {
        Some(a) => match approval_end(existing, a) {
            ApprovalEnd::Write(t) => ApprovalEnd2::Write(Some(t)),
            ApprovalEnd::Unchanged(h) => ApprovalEnd2::Unchanged(h),
        },
        None => match existing {
            Some(None) => ApprovalEnd2::Unchanged(None),
            _ => ApprovalEnd2::Write(None),
        },
    }
}

/// What [`approval_end_opt`] writes: an end, or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalEnd2 {
    Write(Option<u64>),
    Unchanged(Option<u64>),
}

/// How long before a grant's end the device using it is told, when it opens
/// a command (the exec-open-ack's `ends`): 10 minutes.
pub const WARN_BEFORE_END_SECS: u64 = 10 * 60;

/// A length as the daemon log says it: `1h`, `7d`, `90m`, `1h30m`, rounded to
/// the minute. Pure.
pub fn span_word(secs: u64) -> String {
    let m = secs.saturating_add(30) / 60;
    if m >= 1440 && m % 1440 == 0 {
        format!("{}d", m / 1440)
    } else if m >= 60 && m % 60 == 0 {
        format!("{}h", m / 60)
    } else if m >= 60 {
        format!("{}h{}m", m / 60, m % 60)
    } else {
        format!("{}m", m.max(1))
    }
}

/// An end as the daemon log says it: `16:05 UTC` within a day of `now`,
/// else with its date. Pure.
pub fn clock_text(at: u64, now: u64) -> String {
    let secs = i64::try_from(at).unwrap_or(i64::MAX).min(chrono::DateTime::<chrono::Utc>::MAX_UTC.timestamp());
    let Some(t) = chrono::DateTime::from_timestamp(secs, 0) else { return at.to_string() };
    if at.abs_diff(now) < 86400 {
        t.format("%H:%M UTC").to_string()
    } else {
        t.format("%Y-%m-%d %H:%M UTC").to_string()
    }
}

/// The daemon log line for an approval, by device name, so `tunlion logs |
/// grep dvps` finds it (#881): "approved dvps shell for 1h, ends 16:05 UTC".
/// `held` is set when the device already held it at least as long and
/// nothing changed. Pure.
pub fn approval_log_line(peer: &str, cap: &str, expires: Option<u64>, held: Option<Option<u64>>, now: u64) -> String {
    match (held, expires) {
        (Some(None), _) => format!("approved {peer} {cap}: it already has it with no end; nothing changed"),
        (Some(Some(t)), _) => {
            format!("approved {peer} {cap}: it already has it until {}; nothing changed", clock_text(t, now))
        }
        (None, Some(t)) => {
            format!("approved {peer} {cap} for {}, ends {}", span_word(t.saturating_sub(now)), clock_text(t, now))
        }
        (None, None) => format!("approved {peer} {cap} with no end"),
    }
}

/// The daemon log line when a bounded grant reaches its end: "dvps shell
/// ended at 16:05 UTC". Pure.
pub fn ended_log_line(name: &str, cap: &str, at: u64, now: u64) -> String {
    format!("{name} {cap} ended at {}", clock_text(at, now))
}

/// The line an approval that changed nothing prints. Pure.
pub fn approval_unchanged_line(peer: &str, cap: &str, end: Option<u64>) -> String {
    match end {
        None => format!("{peer} already has {cap} with no end; nothing changed"),
        Some(t) => format!("{peer} already has {cap} until {}; nothing changed", format_approval_expiry(t)),
    }
}

/// When the access a grant gives really ends: the earliest end applies, so a
/// grant never outlasts the grantee's own access here (an invitation's
/// deadline, a temporary membership, the owner grant that backs it).
/// `granted`: the grant's own end (None: no end). `held`: what the access
/// engine answers for the device now ([`crate::access_gate::held_until_in`]),
/// which already takes the earliest end; None when it was not read. None
/// back: no end. Pure.
pub fn effective_end(granted: Option<u64>, held: Option<Option<u64>>) -> Option<u64> {
    match (granted, held) {
        (g, Some(Some(t))) if g.is_none_or(|g| t < g) => Some(t),
        (g, _) => g,
    }
}

/// How long the access a grant gives lasts, as every confirmation says it
/// (`requests approve`, `grant`, a signed request's approval): the end that
/// applies ([`effective_end`]) first, then, only when the grant's own end is
/// different, what that was. Starts at "until", ends with a full stop. Pure.
pub fn access_end_words(granted: Option<u64>, held: Option<Option<u64>>) -> String {
    match effective_end(granted, held) {
        Some(t) if Some(t) != granted => {
            let own = match granted {
                Some(g) => format!("ends at {}", format_approval_expiry(g)),
                None => "has no end".to_string(),
            };
            format!("until {}, when its own access here ends. Your grant itself {own}.", format_approval_expiry(t))
        }
        Some(t) => format!("until {}.", format_approval_expiry(t)),
        None => "until you revoke it (NO END).".to_string(),
    }
}

/// The absolute time an invitation or grant ends, as the CLI prints it. Pure.
/// An end past the last representable time prints as that time: a plain cast
/// wrapped a huge `u64` negative and printed a date in 1969.
pub fn format_approval_expiry(expires: u64) -> String {
    let last = chrono::DateTime::<chrono::Utc>::MAX_UTC.timestamp();
    let secs = i64::try_from(expires).unwrap_or(i64::MAX).min(last);
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|at| at.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| expires.to_string())
}

/// May the paired device `hub` introduce a new device into this store?
///
/// An introduction (`devices vouch`) stores a pairing secret this device never
/// agreed to by itself. That is only this device's owner's decision to make,
/// so it is accepted only from a device certified by THE SAME OWNER as this
/// one (`owner` is this device's owner key, from its keystore or its own
/// certificate). From anyone else (someone else's device, or a plain pairing)
/// it is refused: the way in for them is a code this device's person types.
/// Pure over the records.
pub fn intro_hub_is_same_owner(records: &[serde_json::Value], hub: &str, owner: Option<[u8; 32]>) -> bool {
    let Some(owner) = owner else { return false };
    let want = hex::encode(owner);
    records.iter().any(|r| {
        crate::recv::store::record_label(&r) == Some(hub)
            && crate::recv::store::record_user_key_hex(r).is_some_and(|u| u.eq_ignore_ascii_case(&want))
            && !crate::recv::store::record_is_revoked(r)
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    /// The end a confirmation leads with is the one the engine holds the
    /// device to; the grant's own end follows only when it differs.
    #[test]
    fn a_confirmation_leads_with_the_end_that_applies() {
        use super::{access_end_words, effective_end, format_approval_expiry as at};
        let now = 1_796_032_800;
        // A grant with no end, to a device whose own access here ends.
        let standing = now + 3600;
        assert_eq!(effective_end(None, Some(Some(standing))), Some(standing));
        assert_eq!(
            access_end_words(None, Some(Some(standing))),
            format!("until {}, when its own access here ends. Your grant itself has no end.", at(standing))
        );
        // A timed grant shorter than the standing: its own end.
        let g = now + 600;
        assert_eq!(effective_end(Some(g), Some(Some(g))), Some(g));
        assert_eq!(access_end_words(Some(g), Some(Some(g))), format!("until {}.", at(g)));
        // Held longer by another grant: this grant still ends at its own end.
        assert_eq!(access_end_words(Some(g), Some(Some(standing))), format!("until {}.", at(g)));
        // A timed grant longer than the standing: the standing, then the grant.
        let g = now + 7 * 86400;
        assert_eq!(effective_end(Some(g), Some(Some(standing))), Some(standing));
        assert_eq!(
            access_end_words(Some(g), Some(Some(standing))),
            format!("until {}, when its own access here ends. Your grant itself ends at {}.", at(standing), at(g))
        );
        // Both unbounded.
        assert_eq!(effective_end(None, Some(None)), None);
        assert_eq!(access_end_words(None, Some(None)), "until you revoke it (NO END).");
        // Not read: the grant's own end, never a guess.
        assert_eq!(access_end_words(Some(g), None), format!("until {}.", at(g)));
        assert_eq!(access_end_words(None, None), "until you revoke it (NO END).");
    }

    /// `devices vouch` cannot introduce a third party through someone else's
    /// device or a plain pairing, only through the same owner's own device.
    #[test]
    fn only_the_same_owners_device_may_introduce() {
        let owner = [7u8; 32];
        let cert = |u: [u8; 32]| json!({"userPub": hex::encode(u), "devicePub": hex::encode([1u8; 32])});
        let records = vec![
            json!({"label": "laptop", "deviceCert": cert(owner)}),
            json!({"label": "carol", "deviceCert": cert([8u8; 32])}),
            json!({"label": "plain"}),
            json!({"label": "cut", "deviceCert": cert(owner), "certRevoked": true}),
        ];
        assert!(intro_hub_is_same_owner(&records, "laptop", Some(owner)));
        assert!(!intro_hub_is_same_owner(&records, "carol", Some(owner)), "someone else's device");
        assert!(!intro_hub_is_same_owner(&records, "plain", Some(owner)), "a plain pairing");
        assert!(!intro_hub_is_same_owner(&records, "cut", Some(owner)), "a cut-off device");
        assert!(!intro_hub_is_same_owner(&records, "nobody", Some(owner)));
        // A durable device revoke (principalState) cuts it as surely as the
        // certificate marker does: one reading of "revoked".
        let durable = vec![json!({"name": "durable", "deviceCert": cert(owner), "principalState": crate::recv::store::PRINCIPAL_STATE_REVOKED})];
        assert!(!intro_hub_is_same_owner(&durable, "durable", Some(owner)), "a device revoked by its principal state");
        // A device with no identity of its own accepts introductions from nobody.
        assert!(!intro_hub_is_same_owner(&records, "laptop", None));
    }

    use super::*;

    /// The three sentences name the one command that restores access, and an
    /// expired device is never told that approving could help.
    #[test]
    fn a_barred_device_is_named_for_why_and_given_the_restoring_command() {
        let r = request_bar_refusal(2, "guest2", RequestBar::Revoked);
        assert!(
            r.contains("revoked")
                && r.contains("tunlion devices forget guest2 -y")
                && r.contains("tunlion add --for guest2"),
            "{r}"
        );
        let e = request_bar_refusal(2, "guest2", RequestBar::Expired(10));
        assert!(
            e.contains("expired") && e.contains("tunlion add --for guest2"),
            "{e}"
        );
        assert!(
            !e.contains("approve"),
            "an expired device is never told to approve: {e}"
        );
        let f = request_bar_refusal(2, "guest2", RequestBar::Forgotten);
        assert!(f.contains("no longer paired") && f.contains("tunlion add"), "{f}");
    }

    /// An approval never shortens: the later end wins, and no end beats all.
    #[test]
    fn an_approval_only_widens() {
        assert_eq!(approval_end(None, 100), ApprovalEnd::Write(100), "nothing held: the approval applies");
        assert_eq!(approval_end(Some(None), 100), ApprovalEnd::Unchanged(None), "open-ended stays open-ended");
        assert_eq!(approval_end(Some(Some(500)), 100), ApprovalEnd::Unchanged(Some(500)), "a longer end stays");
        assert_eq!(approval_end(Some(Some(100)), 100), ApprovalEnd::Unchanged(Some(100)));
        assert_eq!(approval_end(Some(Some(50)), 100), ApprovalEnd::Write(100), "a shorter end is extended");
        assert_eq!(approval_unchanged_line("laptop", "shell", None), "laptop already has shell with no end; nothing changed");
        assert!(approval_unchanged_line("laptop", "shell", Some(0)).ends_with("until 1970-01-01 00:00 UTC; nothing changed"));
    }

    /// An end too large for a date never prints as a date in the past.
    #[test]
    fn a_huge_end_never_prints_as_the_past() {
        for e in [u64::MAX, i64::MAX as u64, (i64::MAX as u64) + 1] {
            let s = format_approval_expiry(e);
            assert!(!s.starts_with("1969") && !s.starts_with("1970"), "{e}: {s}");
            assert!(s.ends_with("UTC"), "{e}: {s}");
        }
        assert_eq!(format_approval_expiry(0), "1970-01-01 00:00 UTC");
    }

    /// A petname with a space or a quote becomes one shell word with every
    /// character kept; a plain name is unchanged.
    #[test]
    fn a_name_is_quoted_only_when_it_needs_to_be() {
        assert_eq!(word("alpha"), "alpha");
        assert_eq!(word("studio.home"), "studio.home");
        assert_eq!(word("two words"), "'two words'");
        assert_eq!(word_posix("Alice's iPad"), r"'Alice'\''s iPad'");
        assert_eq!(word_posix("it's"), r"'it'\''s'");
        assert_eq!(word_posix(""), "''");
        assert_eq!(word_posix("a\"b"), "'a\"b'");
        assert_eq!(word_posix("$(rm -rf ~)"), "'$(rm -rf ~)'");
        assert_eq!(word_powershell("Alice's iPad"), "'Alice''s iPad'");
        assert_eq!(word_powershell("two words"), "'two words'");
        assert_eq!(word_powershell("alpha"), "alpha");
    }

    /// The bar refusal names a device with an apostrophe so it can be pasted.
    #[test]
    fn a_refusal_quotes_an_apostrophe_name_intact() {
        let r = request_bar_refusal(3, "Alice's iPad", RequestBar::Revoked);
        assert!(r.contains(&format!("tunlion devices forget {} -y", word("Alice's iPad"))), "{r}");
        assert!(r.contains(&format!("tunlion add --for {}", word("Alice's iPad"))), "{r}");
        assert!(!r.contains("Alices"), "{r}");
    }

    /// The stored shape uses the same JSON keys the CLI always wrote.
    #[test]
    fn a_pending_request_keeps_its_stored_field_names() {
        let req = PendingRequest {
            id: 1,
            peer: "alpha".into(),
            capability: "shell".into(),
            timestamp: 10,
            status: "pending".into(),
            granted_at: None,
            wants_secs: None,
            wants_no_end: None,
            device: None,
        };
        let v = serde_json::to_value(&req).unwrap();
        // Absent, not null: the stored bytes of an ask with no window are
        // exactly what they always were.
        assert!(v.get("wants_secs").is_none(), "{v}");
        assert!(v.get("wants_no_end").is_none(), "{v}");
        assert_eq!(v["id"], 1);
        assert_eq!(v["peer"], "alpha");
        assert_eq!(v["capability"], "shell");
        assert_eq!(v["timestamp"], 10);
        assert_eq!(v["status"], "pending");
        assert!(v["granted_at"].is_null());
        let back: PendingRequest = serde_json::from_value(v).unwrap();
        assert_eq!(back.id, 1);
        assert_eq!(back.status, "pending");
    }

    #[test]
    fn a_bare_approval_grants_what_was_asked_or_one_hour_never_unbounded() {
        // The default length itself is the CLI's api_types::accept_window,
        // the one rule every surface reads (#881). The log names it:
        let now = 1_796_731_200; // 2026-12-08 12:00:00 UTC
        assert_eq!(approval_log_line("dvps", "shell", Some(now + 3600), None, now), "approved dvps shell for 1h, ends 13:00 UTC");
        assert_eq!(approval_log_line("dvps", "mount", Some(now + 7 * 86400), None, now), "approved dvps mount for 7d, ends 2026-12-15 12:00 UTC");
        assert_eq!(approval_log_line("dvps", "shell", None, None, now), "approved dvps shell with no end");
        assert!(approval_log_line("dvps", "shell", Some(now + 60), Some(Some(now + 7200)), now).contains("already has it until 14:00 UTC; nothing changed"));
        assert_eq!(ended_log_line("dvps", "shell", now - 5, now), "dvps shell ended at 11:59 UTC");
        assert_eq!(span_word(5400), "1h30m");
        assert_eq!(span_word(20), "1m");
        assert_eq!(Ask::from_json(&serde_json::json!("never")), Some(Ask::NoEnd));
        assert_eq!(Ask::from_json(&serde_json::json!(0)), None);
        assert_eq!(Ask::from_json(&serde_json::json!("forever")), None);
        assert_eq!(Ask::from_json(&Ask::For(60).to_json()), Some(Ask::For(60)));
    }

    #[test]
    fn asking_twice_files_once_and_keeps_the_latest_window() {
        let mut reqs = Vec::new();
        let a = file_ask(&mut reqs, "dvps", &[9; 32], "shell", Some(Ask::For(3600)), 10, 100);
        let b = file_ask(&mut reqs, "dvps", &[9; 32], "shell", Some(Ask::For(86400)), 20, 100);
        assert_eq!(a, b);
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].ask(), Some(Ask::For(86400)));
        file_ask(&mut reqs, "dvps", &[9; 32], "shell", Some(Ask::NoEnd), 25, 100);
        assert_eq!(reqs[0].ask(), Some(Ask::NoEnd));
        file_ask(&mut reqs, "dvps", &[9; 32], "shell", Some(Ask::For(86400)), 26, 100);
        // A status poll (no window) leaves the window alone.
        file_ask(&mut reqs, "dvps", &[9; 32], "shell", None, 30, 100);
        assert_eq!(reqs[0].wants_secs, Some(86400));
        // A decided request is not reused: a new ask is a new request.
        reqs[0].status = "denied".into();
        let c = file_ask(&mut reqs, "dvps", &[9; 32], "shell", None, 40, 100);
        assert_ne!(c, a);
        assert_eq!(latest_ask(&reqs, "dvps", "shell").unwrap(), AskState { id: c, status: "pending".into() });
        assert!(latest_ask(&reqs, "other", "shell").is_none());
    }

    /// A request belongs to the key that asked, not to the name it showed: a
    /// second device under the same name files its own request, and an
    /// approval reads the key the request recorded.
    #[test]
    fn a_request_is_keyed_by_the_asking_device() {
        let mut reqs = Vec::new();
        let a = file_ask(&mut reqs, "laptop", &[1; 32], "transfer", None, 10, 100);
        let b = file_ask(&mut reqs, "laptop", &[2; 32], "transfer", None, 11, 100);
        assert_ne!(a, b, "the same name from another key is another request");
        assert_eq!(reqs[0].device_key(), Some([1; 32]));
        assert_eq!(reqs[1].device_key(), Some([2; 32]));
        let unkeyed = PendingRequest { device: None, ..reqs[0].clone() };
        assert_eq!(unkeyed.device_key(), None, "a request with no recorded key grants nothing");
    }

    #[test]
    fn the_queue_stays_bounded() {
        let mut reqs = Vec::new();
        for i in 0..5 {
            file_ask(&mut reqs, &format!("p{i}"), &[i as u8; 32], "shell", None, i, 3);
        }
        assert_eq!(reqs.iter().filter(|r| r.status == "pending").count(), 3);
        assert!(reqs.iter().any(|r| r.peer == "p4"));
    }

    #[test]
    fn an_old_stored_request_without_a_window_still_reads() {
        let r: PendingRequest = serde_json::from_str(
            r#"{"id":1,"peer":"a","capability":"shell","timestamp":1,"status":"pending","granted_at":null}"#,
        )
        .unwrap();
        assert_eq!(r.ask(), None);
    }

    #[test]
    fn a_grant_settles_what_it_covers_and_leaves_the_rest_waiting() {
        let mut r: PendingRequest = serde_json::from_str(
            r#"{"id":3,"peer":"mac","capability":"shell","timestamp":1000,"status":"pending","granted_at":null}"#,
        )
        .unwrap();
        let now = 2000;
        // Not held: waits.
        assert!(!ask_covered(&r, None, now));
        // No window named: any live grant settles it; a lapsed one does not.
        assert!(ask_covered(&r, Some(Some(now + 1)), now));
        assert!(!ask_covered(&r, Some(Some(now)), now));
        assert!(ask_covered(&r, Some(None), now));
        // Asked for a day: a grant to the end of that day settles it, a
        // shorter one leaves it waiting (and that does not drift with time).
        r.wants_secs = Some(86400);
        assert!(ask_covered(&r, Some(Some(1000 + 86400)), now));
        assert!(ask_covered(&r, Some(Some(1000 + 86400)), 50_000));
        assert!(!ask_covered(&r, Some(Some(1000 + 3600)), now));
        assert!(ask_covered(&r, Some(None), now));
        // Asked for no end: only a no-end grant settles it.
        r.wants_secs = None;
        r.wants_no_end = Some(true);
        assert!(!ask_covered(&r, Some(Some(u64::MAX)), now));
        assert!(ask_covered(&r, Some(None), now));
    }
}
