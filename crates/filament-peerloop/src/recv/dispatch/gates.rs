//! Per-message admission rules the loop applies before acting: consent,
//! the `file-offer` transfer gate, the refusals for opens this build or this
//! state does not serve, and the overlay-key and caps re-announce checks.

use super::*;

/// The `caps` this receive loop sends on a link when it is ready: whether it
/// offers a terminal (the browser's Shell button), and whether this process is
/// the device's DAEMON (`up`), the one that answers what another daemon routes
/// at a link to this device (offers, exec, pty, open, reach). A `recv` says
/// `false`; a device's command processes (`shell`, `exec`, `send`) run no
/// receive loop and send no `caps` at all. Pure.
pub(super) fn caps_message(serving_shell: bool, daemon: bool) -> Value {
    json!({ "type": "caps", "shell": serving_shell, "daemon": daemon })
}


/// Answer a dial from a device this daemon no longer recognizes (it was
/// forgotten here while we ran) with the refusal, over signaling: no link is
/// built for it, and its sender reports the reason at once instead of
/// waiting out its establishment window.
/// A named close for an open this build does not serve. Valid L2 sids get a
/// frame; malformed opens cannot be answered on a stream that does not exist.
pub(super) fn unserved_open_close(v: &Value, reason: &str) -> Option<Value> {
    let sid = l2::wire_sid(v).filter(|sid| l2::is_l2_sid(*sid))?;
    Some(json!({
        "type": "l2-close",
        "sid": sid,
        "err": reason,
    }))
}

pub(super) async fn refuse_unserved_open(conn: &Conn, pid: &str, v: &Value, reason: &str) {
    let Some(close) = unserved_open_close(v, reason) else {
        return;
    };
    if let Some(t) = conn.transport_of(pid) {
        let _ = t.send_control(&close).await;
    }
}

pub(super) async fn refuse_unrecognized_dial(sio: &filament_signal::Client, pid: &str, log: &dyn LogSink) {
    let refusal = crate::refusal::Refusal::new(crate::refusal::Code::Unrecognized, None);
    let mut data = json!({ "type": "not-recognized", "reason": refusal.reason });
    refusal.annotate(&mut data);
    let _ = sio.emit("signal", json!({ "to": pid, "data": data })).await;
    log.debug(&format!(
        "refused a dial from {pid}: a device forgotten here"
    ));
}

/// The honest "not recognized" answer for a peer that dials on a meeting place
/// we forgot or revoked.
///
/// The peer is waiting for this answer, and the truth does not change because
/// we still hold a link to it: a stale link used to suppress the answer, so
/// the forgotten device appeared, never connected, and said nothing about the
/// owner. Only a live direct pending suppresses the answer: that means we are
/// dialing this peer right now on the same credential, so its offer is part
/// of our own race rather than a claim to be admitted.
///
/// The answer is a refusal over signaling: it builds no link and grants no
/// authority, so a peer that gets it cannot use it as a second path.
///
/// `_has_link` is deliberately NOT consulted: a stale link must not swallow
/// the answer. It stays in the signature so the rule is stated in one place
/// and the tests can say "a link exists" out loud.
pub fn refuse_forgotten_dial(
    has_direct_pending: bool,
    _has_link: bool,
    offer_channel_forgotten: bool,
) -> bool {
    offer_channel_forgotten && !has_direct_pending
}

/// May this overlay key hold a route here? Not when its device was revoked,
/// and not once the invitation that admitted it ended: a route is access too,
/// the one a device keeps without opening anything.
pub fn overlay_key_refused(ports: &RecvPorts, host: &dyn HostServices, pubkey: &[u8; 32]) -> bool {
    ports.identity.device_cert_revoked(pubkey)
        || host
            .delegated_access_for(pubkey)
            .is_some_and(|a| a.expired(filament_id::now_secs()))
}

/// The refusal for a shell-class open while serving is OFF here (`off` is
/// ShellOff or TunnelOff). The ceiling-aware decision and the one consent ask
/// moved to `crate::shell::off` with the admission endpoint; this
/// keeps the old call-site name for `l2-open` and `shell-bootstrap`, and is not
/// a second rule.
pub(super) fn serving_off_refusal(
    conn: &Conn,
    pid: &str,
    off: crate::refusal::Code,
    open: Option<&serde_json::Value>,
) -> crate::refusal::Refusal {
    crate::shell::off::serving_off_refusal(conn, pid, off, open)
}

/// Whether a person at a foreground receive consented to an offer: `-y`, a
/// re-enqueued answer they already gave, the resume of a partial they already
/// accepted, or the CODE (typing the code a sender's ceremony was bound to is
/// the consent, `receive --help`). A daemon has no person to consent: only the
/// access engine admits an offer there. Pure.
pub fn offer_has_consent(
    daemon: bool,
    yes: bool,
    consented: bool,
    resuming_partial: bool,
    code_consent: bool,
) -> bool {
    !daemon && (yes || consented || resuming_partial || code_consent)
}

/// The `file-offer` gate: the engine's "files" verdict for the sender, and
/// whether the offer may still be taken on the person's consent. Returns
/// `(accept, refusal)`: `refusal` is `Some` when the offer must be declined
/// without asking (a daemon has nobody to ask; a frozen or removed device is
/// never asked about).
pub(crate) fn file_offer_gate(
    conn: &Conn,
    pid: &str,
    daemon: bool,
    consent: bool,
    sender_name: &str,
    log: &dyn LogSink,
) -> (bool, Option<crate::refusal::Refusal>) {
    let verdict = crate::access_gate::decide_link(
        conn,
        pid,
        &crate::access_gate::use_ask(tunlion_access::Verb::Files),
    );
    // The principal the link was admitted as rides along (the same pair the
    // warm-hold line prints), so a gate can tell a sibling link's refusal
    // from a paired one's.
    let (kind, sibling) = conn
        .links
        .get(pid)
        .map(|l| (format!("{:?}", l.principal_kind), l.is_sibling_link()))
        .unwrap_or_default();
    log.debug(&format!(
        "transfer-gate: from={sender_name} allowed={} reason={} consent={consent} principal={kind} sibling={sibling}",
        verdict.allowed,
        verdict.reason.as_str()
    ));
    if verdict.allowed {
        return (true, None);
    }
    match crate::access_gate::offer_after_refusal(verdict.reason, daemon, consent) {
        crate::access_gate::Offer::Decline => {
            (false, Some(crate::refusal::Refusal::from_verdict(verdict, "files", None)))
        }
        crate::access_gate::Offer::OnConsent => (consent, None),
    }
}

/// Is this the peer a transfer's explicit consent names, for identity
/// settling purposes? A pair-trusted link is consent by construction (its MAC
/// proved the paired device); a code send names its ceremony peer, on the
/// exact session and transport the ceremony confirmed
/// (`Conn::holds_code_authority`); a room send is consented by -y or a daemon,
/// which accepts every offer it receives.
pub(crate) async fn consented_identity_peer(
    conn: &Conn,
    pid: &str,
    recv_code_path: bool,
    recv_pake_done: bool,
    yes: bool,
    daemon: bool,
) -> bool {
    if conn.link(pid).is_some_and(|l| l.trusted) {
        return true;
    }
    if recv_code_path {
        recv_pake_done && conn.holds_code_authority(pid).await
    } else {
        // A room with -y / a daemon accepts every offer it consents to, so
        // each such link settles its own identity; no single active slot is
        // required to decide which peer the consent names.
        yes || daemon
    }
}
