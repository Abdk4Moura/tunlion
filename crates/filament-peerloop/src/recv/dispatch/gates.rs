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

/// The `caps` message to re-send on live links when what this machine serves
/// changed (a grant, or the revoke of the last shell grant), else None. Pure.
pub(super) fn caps_reannounce(was_serving_shell: bool, serving_shell: bool, daemon: bool) -> Option<Value> {
    (was_serving_shell != serving_shell).then(|| caps_message(serving_shell, daemon))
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

/// Whether an offer is accepted without asking, before the capability layer.
/// A daemon accepts only proven links (the caller may also pass an exact
/// authenticated LAN DEVICE binding it has already checked against the current
/// store; that is baseline transfer consent, not link trust). A foreground
/// receive accepts on `-y`, on a re-enqueued answer the person already gave, on
/// a proven link, on the resume of a partial it already accepted, and on the
/// CODE: typing the code a sender's ceremony was bound to is the consent
/// (`receive --help`). Pure.
pub fn offer_has_consent(
    daemon: bool,
    yes: bool,
    consented: bool,
    link_trusted: bool,
    resuming_partial: bool,
    code_consent: bool,
) -> bool {
    if daemon {
        link_trusted
    } else {
        yes || consented || link_trusted || resuming_partial || code_consent
    }
}

/// The `file-offer` transfer gate, exactly as the receive loop composes it:
/// the signed-store outcome under the trust floor, the fleet inputs, the
/// FleetSibling mapping, the pair mapping, then the injected policy site.
/// `landing_in_bounds` is the caller's verified drop-dir bound. Returns
/// `(allowed, cap_reason, decision)`. A function (not an inline block) so the
/// composition the loop runs is the one its tests drive.
#[allow(clippy::too_many_arguments)]
pub(crate) fn file_offer_transfer_gate(
    conn: &mut Conn,
    pid: &str,
    sibling: &crate::shell_gate::SiblingFacts,
    legacy_ok: bool,
    link_trusted: bool,
    authoritative: bool,
    landing_in_bounds: bool,
    sender_name: &str,
    log: &dyn LogSink,
) -> (bool, Option<String>, cap::GateDecision) {
    let host = conn.host.clone();
    let az = crate::shell_gate::peer_authz(conn, pid);
    let (idev, iusr, binding, expires, cert_revoked, ak_caps) = az.parts();
    let store = host.cap_store();
    let now = host.now_secs();
    let outcome = cap::authorize_in(&store, "self", cap::CAP_TRANSFER, idev, iusr, ak_caps, now);
    // Trust floor: under authoritative, an untrusted link
    // must never authorize transfer (pair-proof vs device-key).
    let outcome = cap::cap_trust_floor(&outcome, link_trusted, binding, authoritative);
    let (own_user, has_grant) =
        cap::fleet_inputs_in(&store, "self", cap::CAP_TRANSFER, idev, iusr, ak_caps, now);
    // FleetSibling: the kind implies transfer into the drop
    // dir and nothing else; grants from either source count.
    let (scoped_in_bounds, has_grant) = crate::shell_gate::sibling_gate_inputs(
        sibling,
        cap::CAP_TRANSFER,
        landing_in_bounds,
        has_grant,
    );
    // Pair: this device's own record transfer grant counts as
    // an explicit grant in authoritative mode too. A deny
    // recorded for transfer keeps it from counting.
    let (outcome, has_grant) = crate::shell_gate::pair_facts(conn, pid, cap::CAP_TRANSFER, ak_caps)
        .apply(outcome, has_grant);
    // No deny list is consulted on the transfer path today;
    // false preserves that exactly.
    let d = host.cap_gate_effective(CapGate {
        legacy_allowed: legacy_ok,
        outcome: &outcome,
        action: cap::CAP_TRANSFER,
        resource: "self",
        device_pub: idev,
        user_pub: iusr,
        binding,
        cert_expires: expires,
        auth_key_caps: ak_caps,
        own_user_pub: own_user.as_ref(),
        scoped_in_bounds,
        has_explicit_grant: has_grant,
        cert_revoked,
        identity_state: conn.identity_state_of(pid),
        // A sibling's local deny wins over its kind default and grants;
        // no deny list is consulted for anyone else on this path.
        denied: sibling.denied,
        ceiling_authorizes: false,
    });
    let reason = if let cap::GateDecision::Deny { cap_reason } = &d {
        cap_reason.clone()
    } else {
        None
    };
    log.debug(&format!(
        "transfer-gate: from={sender_name} allowed={} legacy_ok={legacy_ok} trusted={link_trusted} binding={binding:?} own_user={} has_grant={has_grant} in_bounds={scoped_in_bounds} revoked={cert_revoked} authoritative={} reason={:?}",
        d.allowed(),
        own_user.is_some(),
        authoritative,
        reason
    ));
    (d.allowed(), reason, d)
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
