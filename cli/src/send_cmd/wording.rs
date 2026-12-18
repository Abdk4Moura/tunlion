//! What a send says when it cannot finish: offline, unreachable, refused,
//! unanswered or revoked. Pure text over the facts the send loop gathered.

use super::*;

/// The answer when THIS machine could not reach the tunlion server and the
/// peer was not found on the local network either. Nothing is known about
/// the peer, so the sentence is about this machine's connection; it never
/// suggests forgetting or re-pairing the device. Pure.
pub(crate) fn unreachable_from_here_message(peer: &crate::device_names::DeviceAddr) -> String {
    format!(
        "can't reach the tunlion server from this machine, and '{peer}' was not found on the local \
         network either: check this machine's network connection (`tunlion doctor` checks it). \
         Nothing was sent.",
         peer = peer.shown()
    )
}

/// The answer for a known device that never appeared. Pure.
pub(crate) fn offline_message(peer: &crate::device_names::DeviceAddr, after: Duration) -> String {
    offline_message_with(peer, after, None)
}

/// [`offline_message`], naming `successor` when a newer record looks like the
/// same machine re-paired after a reset (see reset_hints). Pure.
pub(crate) fn offline_message_with(peer: &crate::device_names::DeviceAddr, after: Duration, successor: Option<&str>) -> String {
    format!(
        "{peer} is offline: it did not appear on the tunlion server within {}s. \
         Is `tunlion up` running there? {} Nothing was sent.",
        after.as_secs(),
        crate::reset_hints::offline_hint(&crate::device_names::DeviceAddr::new(peer.address_form()), successor),
        peer = peer.shown()
    )
}

/// A path to send that cannot be read: a usage error (exit 2) about the local
/// input, never a statement about the peer.
pub(crate) fn missing_input(path: &str, e: &std::io::Error) -> anyhow::Error {
    let why = if e.kind() == std::io::ErrorKind::NotFound {
        "no such file or directory".to_string()
    } else {
        e.to_string()
    };
    exit_codes::err(
        ExitKind::Usage,
        format!("cannot send '{path}': {why} (a local file problem; nothing was sent)"),
    )
}

/// The receiver's reason, for a `file-decline` that carries one (a typed
/// refusal); `None` for a plain decline (a person said no).
pub(crate) fn refusal_text(v: &Value) -> Option<String> {
    v.get("reason").and_then(Value::as_str)?;
    let error = v
        .get("error")
        .and_then(Value::as_str)
        .filter(|e| !e.trim().is_empty())
        .unwrap_or("the receiver could not store it");
    // Bounded: the text is peer-supplied and goes to a terminal.
    let clean: String = error.chars().filter(|c| !c.is_control()).take(300).collect();
    Some(clean)
}

/// The remedy for a refusal no retry changes (an expiry or a revoked
/// device), worded exactly as exec, forward and mount word it. None for every
/// other refusal. Pure but for this device's display name.
pub(crate) fn final_refusal_remedy(peer: &crate::device_names::DeviceAddr, code: Option<crate::refusal::Code>, reason: &str) -> Option<String> {
    use crate::refusal::Code;
    let code = code?;
    if !matches!(code, Code::Expired | Code::MembershipEnded | Code::CertRevoked) {
        return None;
    }
    let me = crate::refusal::name_from_reason(reason).unwrap_or_else(crate::display_name);
    Some(match crate::refusal::remedy_from_reason(code, &peer, &me, reason) {
        (text, Some(cmd)) => format!("  {text}\n    {cmd}"),
        (text, None) => format!("  {text}"),
    })
}

/// The refusal a send reports when the target device no longer recognizes
/// this one (forgotten there). Pure.
pub(crate) fn unrecognized_message(peer: &crate::device_names::DeviceAddr, reason: Option<&str>) -> String {
    let reason = reason
        .filter(|r| !r.is_empty())
        .unwrap_or(crate::refusal::UNRECOGNIZED_REASON);
    format!(
        "'{peer}' refused this send: {reason}. Only the owner of '{peer}' can let this device back in, by pairing or enrolling it again. Nothing was sent.",
        peer = peer.shown()
    )
}

/// What to say when no link came up before the deadline. A peer that showed
/// up on the tunlion server and still never connected points at the path
/// between the two machines first: the chaos fuzzer found the old "is it
/// online, with `tunlion up` running there?" while the peer was up and only
/// UDP between the two was blocked. Presence is not proof of life (a frozen
/// or killed daemon stays listed for a while), so the peer going away stays
/// in the sentence, second. Pure.
pub(crate) fn establish_timeout_hint(relay: bool, to: Option<&str>, seen_on_server: bool, peer_hint: &str) -> String {
    match (relay, seen_on_server) {
        (true, true) => "the peer is on the tunlion server, but no relayed path came up: the TURN relay \
             may be unreachable from here (--relay forces it; drop --relay to try a direct path)"
            .to_string(),
        (false, true) => {
            let (who, doctor) = match to {
                Some(d) => (format!("'{d}'"), format!("`tunlion doctor {}`", crate::refusal::word(d))),
                None => ("the peer".to_string(), "`tunlion doctor`".to_string()),
            };
            format!(
                "{who} is listed on the tunlion server, but no connection to it came up: a firewall may \
                 block every path between you (direct UDP, and the relay), or it went offline just now. \
                 {doctor} shows which paths were tried"
            )
        }
        _ => peer_hint.to_string(),
    }
}

/// What to check when nobody connected, worded for who we were waiting for.
/// A device name is another tunlion; only a code can be opened in a browser.
pub(crate) fn no_peer_hint(to: Option<&str>, use_code: bool, room: Option<&str>) -> String {
    match (to, use_code, room) {
        (Some(dev), _, _) => format!("is '{dev}' online, with `tunlion up` running there?"),
        (None, true, _) => {
            "has the receiver entered the code (`tunlion receive <code>`, or the code in a browser)?"
                .to_string()
        }
        (None, false, Some(r)) => format!("is a receiver waiting in room '{r}'?"),
        _ => "is a receiver running on this network?".to_string(),
    }
}

/// What the link to the receiver did while an offer waited for its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AnswerLink {
    /// Never seen down: the receiver had the offer and said nothing.
    Up,
    /// Down for this many seconds and still down when the bound ran out.
    DownFor(u64),
    /// Down at some point during the wait, back up at the end.
    WasDown,
}

/// Classify the link during the answer wait that started at `wait_started`.
/// `seen_down` is the last moment it was seen down, `down_since` when the
/// current outage began (None when it is up now). Pure but for the clock.
pub(super) fn answer_link_state(
    wait_started: Instant,
    seen_down: Option<Instant>,
    down_since: Option<Instant>,
) -> AnswerLink {
    if let Some(t) = down_since {
        return AnswerLink::DownFor(t.max(wait_started).elapsed().as_secs());
    }
    match seen_down {
        Some(t) if t >= wait_started => AnswerLink::WasDown,
        _ => AnswerLink::Up,
    }
}

/// The line printed and the reason recorded when an offer got no answer
/// within the bound. A link that was down during the wait is the cause most
/// likely true there (the offer may never have arrived), so the receiver's
/// storage is blamed only when the link stayed up: finding 83e2d5588e had a
/// send over a lossy link say "a full disk" after 52 s of "the link is down".
pub(super) fn no_answer_message(peer: &str, names: &str, secs: u64, link: AnswerLink) -> (String, String) {
    let reason = match link {
        AnswerLink::Up => {
            return (
                format!(
                    "  the receiver neither accepted nor refused {names} in {secs}s; it may be unable to save it (a full disk, a name its filesystem refuses). Its log says why: `tunlion logs` there. (TUNLION_SEND_STALL_SECS changes this bound, 0 disables it.)"
                ),
                format!("the receiver neither accepted nor refused {names} in {secs}s; it may be unable to save it"),
            )
        }
        AnswerLink::DownFor(down) => format!(
            "no answer from {peer} to the offer of {names} in {secs}s: the link to it has been down for {down}s and is not back, so the offer may never have reached it",
            peer = crate::device_names::shown(&peer)
        ),
        AnswerLink::WasDown => format!(
            "no answer from {peer} to the offer of {names} in {secs}s: the link to it went down during the wait, so the offer may never have reached it",
            peer = crate::device_names::shown(&peer)
        ),
    };
    (
        format!(
            "  {reason}. Check the network between the two machines and re-run the same `tunlion send`; it continues from any partial. (TUNLION_SEND_STALL_SECS changes this bound, 0 disables it.)"
        ),
        reason,
    )
}

#[cfg(test)]
mod no_answer_tests {
    use super::*;

    #[test]
    fn a_link_down_during_the_wait_is_named_not_the_disk() {
        let (line, reason) = no_answer_message("'bravo'", "a.bin", 60, AnswerLink::DownFor(52));
        assert!(line.contains("down for 52s") && line.contains("'bravo'") && line.contains("a.bin"), "{line}");
        assert!(!line.contains("disk") && !line.contains("filesystem"), "{line}");
        assert!(reason.contains("link") && !reason.contains("unable to save"), "{reason}");
        let (line, _) = no_answer_message("'bravo'", "a.bin", 60, AnswerLink::WasDown);
        assert!(line.contains("went down during the wait") && !line.contains("disk"), "{line}");
        // A link that stayed up: the receiver had the offer, its storage is the
        // likely cause, as before.
        let (line, reason) = no_answer_message("'bravo'", "a.bin", 60, AnswerLink::Up);
        assert!(line.contains("full disk") && reason.contains("unable to save"), "{line}");
    }

    #[test]
    fn the_link_state_counts_only_this_wait() {
        let start = Instant::now();
        let before = start - Duration::from_secs(5);
        assert_eq!(answer_link_state(start, None, None), AnswerLink::Up);
        // Down before this offer went out, up since: not this wait's cause.
        assert_eq!(answer_link_state(start, Some(before), None), AnswerLink::Up);
        assert_eq!(answer_link_state(start, Some(start), None), AnswerLink::WasDown);
        // An outage that began before the wait counts from the wait.
        assert!(matches!(answer_link_state(start, Some(start), Some(before)), AnswerLink::DownFor(0)));
    }
}

#[cfg(test)]
mod unrecognized_tests {
    use super::unrecognized_message;
    use crate::exit_codes::{classify_text, ExitKind};

    /// A forgotten device's send reads as a refusal (exit 4) naming why, for
    /// the daemon's own reason and for the fallback alike.
    #[test]
    fn a_forgotten_senders_refusal_is_denied_and_named() {
        for m in [
            unrecognized_message(&crate::device_names::DeviceAddr::new("a"), None),
            unrecognized_message(&crate::device_names::DeviceAddr::new("a"), Some("")),
            unrecognized_message(&crate::device_names::DeviceAddr::new("a"), Some(crate::refusal::UNRECOGNIZED_REASON)),
        ] {
            assert!(m.contains("not recognized"), "{m}");
            assert!(m.contains("'a'"), "{m}");
            assert_eq!(classify_text(&m), ExitKind::Denied, "{m}");
        }
    }

    /// The exec counterpart: a session ended by a forget is a refusal too.
    #[test]
    fn an_exec_ended_by_a_forget_is_denied() {
        let v = serde_json::json!({ "type": "link-revoked", "reason": crate::refusal::UNRECOGNIZED_REASON });
        let m = crate::exec_send::revoked_mid_session(&crate::device_names::DeviceAddr::new("a"), &v);
        assert!(m.contains("not recognized"), "{m}");
        assert_eq!(classify_text(&m), ExitKind::Denied, "{m}");
        let m = crate::exec_send::revoked_mid_session(&crate::device_names::DeviceAddr::new("a"), &serde_json::json!({ "type": "link-revoked" }));
        assert_eq!(classify_text(&m), ExitKind::Denied, "{m}");
    }
}

/// The refusal for a send to a device this one has revoked, or None. A
/// revoked device is denied (exit 4), not offline: the remedy is a decision
/// here, not a check on the other machine. Pure over the records.
pub(crate) fn revoked_send_refusal(name: &str, records: &[serde_json::Value]) -> Option<String> {
    let record = records
        .iter()
        .find(|d| filament_peerloop::recv::store::record_label(&d).is_some_and(|n| n.eq_ignore_ascii_case(name)))?;
    let revoked = crate::device_view::record_is_revoked(record);
    revoked.then(|| {
        let w = crate::refusal::word(name);
        format!(
            "'{name}' is revoked on this device, so nothing is sent to it. To let it back in, forget it and pair again: `tunlion devices forget {w} -y`"
        )
    })
}

#[cfg(test)]
mod revoked_send_tests {
    use super::revoked_send_refusal;
    use serde_json::json;

    #[test]
    fn a_send_to_a_revoked_device_is_refused_as_revoked() {
        let records = vec![
            json!({"label": "p9-b", "certRevoked": true}),
            json!({"label": "laptop", "principalState": "revoked"}),
            json!({"label": "desk", "certRevoked": false}),
        ];
        let r = revoked_send_refusal("p9-b", &records).expect("revoked is refused");
        assert!(r.contains("revoked") && !r.contains("offline"), "{r}");
        assert!(r.contains("tunlion devices forget p9-b -y"), "{r}");
        assert!(revoked_send_refusal("LAPTOP", &records).is_some(), "durable revoke, any case");
        assert_eq!(revoked_send_refusal("desk", &records), None);
        assert_eq!(revoked_send_refusal("nobody", &records), None);
        use clap::Parser;
        for cmd in ["tunlion devices forget p9-b -y"] {
            let argv: Vec<&str> = cmd.split_whitespace().collect();
            assert!(crate::Cli::try_parse_from(&argv).is_ok(), "{cmd}");
        }
    }
}

#[cfg(test)]
mod membership_ended_tests {
    /// A send refused because what it rested on ended is told so, worded as
    /// exec and forward word it for this device. A device never a mesh member
    /// (what unit tests see) gets the invitation's steps; a member's remedy,
    /// which never advises a reset, is `refusal::an_ended_membership_never_advises_a_reset`.
    #[test]
    fn a_send_refused_for_an_ended_chain_is_worded_as_exec_words_it() {
        let _cfg = crate::tests::scratch_config_dir("a_send_refused_for_an_ended_chain_is_wor");
        let r = filament_peerloop::refusal::Refusal::from_verdict(
            filament_peerloop::access_gate::Verdict::refused(tunlion_access::Reason::Cascade),
            "files",
            None,
        );
        let sent = super::final_refusal_remedy(&crate::device_names::DeviceAddr::new("e6d8ea7639d488fdb004"), Some(r.code), &r.reason).expect("a final refusal");
        assert!(sent.contains("has ended"), "{sent}");
        let me = crate::refusal::name_from_reason(&r.reason).unwrap_or_else(crate::display_name);
        let (text, cmd) = crate::refusal::remedy_for_device(crate::refusal::Code::Expired, &crate::device_names::DeviceAddr::new("e6d8ea7639d488fdb004"), &me, None, false);
        let exec = match cmd {
            Some(c) => format!("  {text}\n    {c}"),
            None => format!("  {text}"),
        };
        assert_eq!(sent, exec);
        assert!(sent.contains("tunlion join --invite-file "), "{sent}");
    }
}
