//! Identity, principal and capability state helpers.
//!
//! The read and write side of this device's identity state: naming and sanitising
//! device names, computing a principal's effective ceiling and deadline from its
//! records, reading and merging the owner-signed capability ops, checking and
//! setting revocation, certifying a local device, summarising a capability list,
//! minting a capability, and marking a lapsed principal.
//!
//! SIXTEEN scattered blocks. NO CFG ANYWHERE: no member carries a definition- or
//! statement-level attribute, and no dependency is gated once cfg pairs are taken
//! into account. All sixteen are called from sibling modules, so they are pub(crate)
//! here and re-exported from the crate root in one unconditional group. The stray
//! #[test] fn that sat between mint_capability and mark_lapsed_now stayed in main.rs.
use crate::device_view::device_cert_revoked;
use crate::devices_store::with_devices_mut;
use crate::{
    DeadlineClock, PRINCIPAL_STATE_LAPSED, fleet_ui, identity, ui,
};
use anyhow::{Result, bail};
use serde_json::{Value, json};

pub(crate) use filament_peerloop::recv::store::{
    effective_principal_deadline, sanitize_device_name,
};

pub(crate) fn persisted_principal_for_cert(
    cert: &identity::DeviceCert,
) -> (
    crate::capability::PrincipalKind,
    Option<u64>,
    Option<u64>,
    Option<u64>,
) {
    let own_user_pub = filament_peerloop::owner_authority::owner_pub(&crate::settings::config_dir());
    crate::devices_store::store().persisted_principal_for_cert(cert, own_user_pub.as_ref())
}

/// Reject a peer name that is not in the device store, and say what IS.
///
/// #241: `reach LAPTOP` on a name that had never been paired reported
/// "unreachable, gave up at the establishing phase (~0ms) — LAPTOP may be
/// offline, or not running `tunlion up`". It described a lookup miss as a
/// reachability outcome and sent the user to go and check a machine that was
/// not in their store. The `~0ms` was the tell: it gave up instantly because
/// there was nothing to look up.
///
/// The realistic case is a stale name, not a typo. A device that existed before
/// a `tunlion reset` and came back under a different name is exactly what
/// someone reaches for.
///
/// This is #221 in another verb. That one was fixed for `send --to` and left
/// everywhere else, so the resolution lives here now and the verbs share it.
///
/// Listing the known names is the part that makes it a fix rather than a better
/// error: the next question is always "then what is it called".
pub(crate) fn require_known_device(name: &str) -> Result<()> {
    // The one resolver's list ([`crate::device_names::known_devices`]): this
    // function keeps no list of its own. A name is known when it is a device's
    // name or the name its requests go under.
    let devices = crate::device_names::known_devices();
    // A device the owner removed or froze is known (it keeps its name), and
    // refused in the owner's words before anything is dialled, for every verb
    // that asks here, whether or not a record of it is left.
    if let Some(why) = crate::device_names::named_standing_refusal(name) {
        return Err(crate::exit_codes::err(crate::exit_codes::ExitKind::Denied, crate::refusal::refused_before_any_verb(&crate::device_names::DeviceAddr::new(name), &why)));
    }
    if devices.iter().any(|k| k.name == name || k.addr.as_deref() == Some(name)) {
        return Ok(());
    }
    let known: Vec<String> = devices.into_iter().map(|k| k.name).collect();
    // Classified, not left to the text: an unknown device is exit 3 for every
    // verb that asks (exit_codes::ExitKind::UnknownDevice).
    use crate::exit_codes::{ExitKind, err};
    if known.is_empty() {
        return Err(err(
            ExitKind::UnknownDevice,
            format!(
                "no device named '{name}'. You have not paired any devices yet: `tunlion add` to pair one{}",
                crate::device_names::daemon_refusal_note()
            ),
        ));
    }
    Err(err(
        ExitKind::UnknownDevice,
        format!(
            "no device named '{name}'. Known devices: {}\n  tunlion devices   to see them\n  tunlion add       to pair a new one{}",
            known.join(", "),
            crate::device_names::daemon_refusal_note()
        ),
    ))
}

/// #157 call-site derivation for the gate's `cert_revoked` input. A peer with
/// NO resolved device identity is UNIDENTIFIED, not revoked: revocation is a
/// decision about a KNOWN device, and an unidentified peer is one the gate
/// must judge by binding strength, trust floor and grants. An unknown DEVICE
/// (a device_pub with no record) is likewise not revoked; it is a fresh peer
/// the normal gate decides by consent and grants.
pub(crate) fn cert_revoked_for(idev: Option<&[u8; 32]>) -> bool {
    idev.map(device_cert_revoked).unwrap_or(false)
}

/// Is this device FORGOTTEN here: its key is on `revoked-keys.json`, the block
/// `devices forget` writes and an explicit re-add or `promote` lifts?
/// Deliberately separate from [`cert_revoked_for`], which folds the block in so
/// an open is denied either way: the CAUSE decides the words the peer hears,
/// and a forgotten device must read "not recognized", not "device revoked".
/// The block has exactly one writer (`forget_device`); a future second-purpose
/// writer would have to carry its own reason rather than reuse this list.
pub(crate) fn cert_forgotten_for(idev: Option<&[u8; 32]>) -> bool {
    idev.is_some_and(|p| crate::fleet_support::device_key_revoked(p, crate::identity::now_secs()))
}

/// The revocation re-check interval, overridable for tests. Clamped so a
/// misconfiguration cannot make the re-check effectively never run, or spin on a
/// read-heavy stream by re-reading the device store every operation.
pub(crate) fn revoke_recheck_interval() -> std::time::Duration {
    let ms = std::env::var("TUNLION_REVOKE_RECHECK_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0) // 0 and garbage mean "default", never "never re-check"
        .unwrap_or(5_000);
    std::time::Duration::from_millis(ms.clamp(250, 300_000))
}

/// How long a shell-class open waits for identity proof before denying it
/// outright. Setting `gate.settle_ms` (default 2000, hard max 5000); 0 and
/// garbage mean "default", never "wait forever" -- an unbounded hold would
/// be a parked-open DoS surface, which the per-link/per-daemon count bounds
/// below then could not mitigate.
pub(crate) fn gate_settle_ms() -> u64 {
    crate::settings::get_str("gate.settle_ms", None)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(2_000)
        .clamp(250, 5_000)
}

/// Mark a stored device certificate revoked locally. The check path must
/// consult this marker before granting fleet trust; expiry remains separate.
pub(crate) fn set_device_cert_revoked(name: &str, revoked: bool) -> Result<()> {
    with_devices_mut(|arr| {
        let Some(device) = arr.iter_mut().find(|d| filament_peerloop::recv::store::record_label(&d) == Some(name)) else {
            bail!("device '{name}' is not in the device store");
        };
        device["certRevoked"] = json!(revoked);
        Ok(())
    })
}

/// Durable device-level revoke. The decision is the single `certRevoked` marker
/// on the kept record (a decision about the device, not a certificate): the gate
/// refuses the device on every reconnect, and a cert renewal must not clear it.
/// `revokedAt`/`principalState` are display only. Goes through the shared
/// removal service so CutOff ordering and the Restore lift cannot diverge.
pub(crate) fn set_device_revoked(name: &str, revoked: bool) -> Result<()> {
    let store = crate::devices_store::store();
    let record = store
        .devices_records()
        .into_iter()
        .find(|record| filament_peerloop::recv::store::record_label(&record) == Some(name));
    let cert = record
        .as_ref()
        .and_then(|record| filament_peerloop::recv::store::record_cert(&record));
    let now = crate::identity::now_secs();
    let plan = match (record.as_ref(), revoked) {
        (Some(record), true) => filament_peerloop::removal::plan_removal(
            record,
            cert.as_ref(),
            crate::fleet::my_owner_pub(),
            filament_peerloop::removal::RemovalMode::CutOff,
            now,
        ),
        (Some(record), false) => filament_peerloop::removal::plan_removal(
            record,
            cert.as_ref(),
            crate::fleet::my_owner_pub(),
            filament_peerloop::removal::RemovalMode::Restore,
            now,
        ),
        (None, true) => bail!("device '{name}' is not in the device store"),
        (None, false) => bail!("device '{name}' is not in the device store"),
    };
    store.apply_removal(&plan).map(|_| ())
}

pub(crate) fn certify_local_device(
    owner: &ring::signature::Ed25519KeyPair,
    name: &str,
) -> Result<identity::DeviceCert> {
    let device_pub = crate::overlay::overlay_pubkey_bytes()?;
    let cert = identity::DeviceCert::certify_with(
        owner,
        device_pub,
        identity::now_secs(),
        identity::CERT_TTL_SECS,
    )?;
    let body = json!({ "name": name, "cert": cert.to_json() });
    crate::devices_store::store().write_local_device_cert_record(&body)?;
    Ok(cert)
}

/// The one supported way to give a joined device a capability its invitation
/// ceiling does not include: enrol it again with the capability in a fresh
/// invitation. A grant cannot widen a ceiling, and a joined device refuses a
/// second invitation while it holds the first ("already joined an identity"),
/// so the advice that used to be printed here (`add --for <dev> --allow shell`
/// alone) dead-ended on the device. These are the steps that work, in order,
/// with the machine each one runs on; `cli/tests/reenrol-advice-gates.sh`
/// follows them end to end.
///
/// `ceiling` is the device's current ceiling: `--allow` REPLACES the default
/// ceiling, so what it already had is carried over rather than lost.
pub(crate) fn reenrol_steps(device: &str, owner: &str, capability: &str, ceiling: &[String]) -> String {
    let mut caps: Vec<String> = ceiling.to_vec();
    if !caps.iter().any(|c| c == capability) {
        caps.push(capability.to_string());
    }
    let caps = caps.join(",");
    let invite = format!("{device}-invite.txt", device = crate::device_names::address_form(&device));
    let on_owner = format!("on {owner}:");
    let on_device = format!("on {device}:", device = crate::device_names::shown(&device));
    let w = on_owner.len().max(on_device.len());
    let pad = " ".repeat(w);
    let (dw, iw) = (crate::refusal::word(device), crate::refusal::word(&invite));
    format!(
        "To give {device} {capability}, enrol it again with {capability} in its invitation:\n  \
         {on_owner:<w$}  tunlion devices forget {dw} -y\n  \
         {pad}  tunlion add --for {dw} --allow {caps} --out {iw} --yes\n  \
         {pad}  (copy {invite} to {device})\n  \
         {on_device:<w$}  tunlion down -y\n  \
         {pad}  tunlion reset -y\n  \
         {pad}  tunlion join --invite-file {iw} --name {dw}\n  \
         {pad}  tunlion up --detach\n  \
         (reset clears {device}'s local tunlion state; the forget freed its name, so it rejoins as {device})",
         device = crate::device_names::shown(&device)
    )
}

/// The refusal for `shell`, `exec` or `mount` to a device whose enrolment
/// ceiling (recorded HERE, from its invitation) excludes the capability. The
/// decision is made locally before anything is sent, so the words say so: it
/// used to read "exec denied by bravo", and bravo was never asked. The remedy
/// is the re-enrolment that works (`reenrol_steps`), not a grant, which cannot
/// widen a ceiling.
pub(crate) fn ceiling_refusal_here(verb: &str, peer: &str, capability: &str, ceiling: &[String]) -> String {
    format!(
        "{verb} refused here, before contacting {peer}: {peer} joined with an invitation ceiling of ({}), which does not include {capability}, so it cannot serve {verb}. Nothing was sent.\n{}",
        ceiling.join(", "),
        reenrol_steps(peer, &crate::display_name(), capability, ceiling),
        peer = crate::device_names::shown(&peer)
    )
}

/// The persisted capability ceiling of a device record, when that record is a
/// delegated (joined) device. None for an owner device or a plain pair, which
/// are not ceiling-restricted.
pub(crate) fn principal_ceiling_for(name: &str) -> Option<Vec<String>> {
    // The records as every reader lists them (the daemon's answers when it
    // gave them, else the store).
    let arr = crate::listing_snapshot::device_records();
    let record = arr
        .iter()
        .find(|d| filament_peerloop::recv::store::record_label(&d) == Some(name))?;
    filament_peerloop::recv::store::delegated_ceiling(record)
}


/// What a delegated (invitation-admitted) device may still do, read fresh from
/// its record: the ceiling it was admitted with and the single moment its access
/// ends. Every gate and every live-session re-check asks THIS, so the deadline a
/// gate enforces and the one a running stream is cut at cannot drift apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DelegatedAccess {
    pub ceiling: Vec<String>,
    /// When access ends: `min(cert expiry, invitation end, offline budget)`, and
    /// the moment the record was marked lapsed when it was.
    pub deadline: u64,
    pub clock: DeadlineClock,
}

impl DelegatedAccess {
    pub(crate) fn expired(&self, now: u64) -> bool {
        now >= self.deadline
    }
}

/// Pure: the delegated access a device record grants, or None when the record
/// is not a delegated principal (an owner device, a plain pair, a fleet sibling
/// enrolled without an end). A delegated record with no readable certificate
/// has already ended: fail closed.
pub(crate) fn delegated_access_from_record(record: &Value) -> Option<DelegatedAccess> {
    let ceiling: Vec<String> = filament_peerloop::recv::store::delegated_ceiling(record)?;
    let cert_expires = filament_peerloop::recv::store::record_cert(&record)
        .map(|c| c.expires)
        .unwrap_or(0);
    let (mut deadline, mut clock) = effective_principal_deadline(
        cert_expires,
        // A delegated record ALWAYS carries its invitation end. Absent means a
        // half-written record, and that ends now rather than never.
        Some(record["principalExpires"].as_u64().unwrap_or(0)),
        record["lastSeen"].as_u64(),
        record["principalMaxOffline"].as_u64(),
    );
    if record["principalState"].as_str() == Some(PRINCIPAL_STATE_LAPSED) {
        let at = record["lapsedAt"].as_u64().unwrap_or(0);
        if at < deadline {
            deadline = at;
            clock = DeadlineClock::AbsoluteStop;
        }
    }
    Some(DelegatedAccess { ceiling, deadline, clock })
}

/// The delegated access of the device with this key, read fresh from the store.
pub(crate) fn delegated_access_for(device_pub: &[u8; 32]) -> Option<DelegatedAccess> {
    let record = crate::devices_store::store().devices_find_by_device_pub(device_pub)?;
    delegated_access_from_record(&record)
}

/// What to re-invite an expired delegated device with: the ceiling it was
/// admitted with and the lifetime its invitation granted (`principalIssued`,
/// stamped at enrolment, to `principalExpires`). Pure.
pub(crate) use filament_peerloop::recv::store::reinvite_from_record;

/// [`reinvite_from_record`] for the device with this key.
pub(crate) fn reinvite_for(device_pub: &[u8; 32]) -> Option<crate::refusal::Reinvite> {
    crate::devices_store::store().reinvite_for(device_pub)
}

/// The one wording for a device revoked here, at open and mid-session.
pub(crate) const DEVICE_REVOKED_REASON: &str = "device revoked";

/// Why a LIVE session (exec, pty, forward, mount) must end now, if it must.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LiveCut {
    /// The device was revoked here (in place: its record stays).
    Revoked,
    /// The invitation that admitted it ended at this time (UTC seconds).
    Expired(u64),
    /// The device was FORGOTTEN here: its record is gone (or is being
    /// dropped) and its key is on the forget block. It must read as "not
    /// recognized", the same words a later open meets, never as a revocation
    /// of a device we still know.
    Forgotten,
}

impl LiveCut {
    /// The reason the acceptor sends with the close, which the initiator maps
    /// to its exit code and remedy (the close frame carries the code of the cause).
    pub(crate) fn reason(self) -> String {
        match self {
            // The words the gate refuses a revoked device with at open
            // ("device revoked"): one cause, one wording, mid-session or not.
            // It said "access revoked" here, so a revoke read two ways.
            LiveCut::Revoked => DEVICE_REVOKED_REASON.to_string(),
            LiveCut::Expired(at) => crate::capability::expired_reason(at),
            // The words a forgotten device's next open meets (gate R): the
            // record is gone, so there is nothing to "revoke".
            LiveCut::Forgotten => filament_peerloop::refusal::UNRECOGNIZED_REASON.to_string(),
        }
    }

    /// [`LiveCut::reason`] with what the device's invitation allowed, read
    /// from this store, so a mid-session cut gives the same remedy as a
    /// refusal at open (`capability::expired_reason_for`).
    pub(crate) fn reason_for(self, idev: Option<&[u8; 32]>) -> String {
        match self {
            LiveCut::Revoked | LiveCut::Forgotten => self.reason(),
            LiveCut::Expired(at) => crate::capability::expired_reason_for(at, idev),
        }
    }
}

/// The one live re-check every serving loop asks. Forget and revocation first
/// (they are the decisions a person made), then the delegated deadline. An
/// unidentified peer has no opinion here: its opens were judged by the gate.
pub(crate) fn live_session_cut(idev: Option<&[u8; 32]>) -> Option<LiveCut> {
    let idev = idev?;
    // The forget block is consulted FIRST. `device_cert_revoked` folds it in
    // (a forgotten key must not pass fleet-hello either), so asking it first
    // would report a forgotten device as revoked: the wrong promise, and the
    // wrong remedy for the person on the other side.
    if cert_forgotten_for(Some(&idev)) {
        return Some(LiveCut::Forgotten);
    }
    if cert_revoked_for(Some(&idev)) {
        return Some(LiveCut::Revoked);
    }
    match delegated_access_for(idev) {
        Some(a) if a.expired(crate::identity::now_secs()) => return Some(LiveCut::Expired(a.deadline)),
        Some(_) => return None,
        None => {}
    }
    // An owner device ends when its Enrol's end passes, as the engine counts it
    // (never because a certificate lapsed): the same rule the device list shows.
    enrol_lapsed(crate::device_names::owner_enrol_end_here(idev), crate::identity::now_secs())
}

/// The cut for an owner device whose `Enrol` ended at `end` (None: it has no end).
fn enrol_lapsed(end: Option<u64>, now: u64) -> Option<LiveCut> {
    end.filter(|at| *at <= now).map(LiveCut::Expired)
}

/// Liveness re-check for live sessions: recompose the delegated deadline
/// (cert expiry, absolute stop, offline budget) for the peer's STORED cert
/// and report whether it is still ahead. None means unresolvable (no
/// identity, no record, unparsable cert) -- no opinion, never a kill;
/// revocation has its own check. Some(false) ends the session.
pub(crate) fn peer_liveness_alive(idev: Option<&[u8; 32]>) -> Option<bool> {
    let idev = idev?;
    let record = crate::devices_store::store().devices_find_by_device_pub(idev)?;
    let cert = filament_peerloop::recv::store::record_cert(&record)?;
    let now = crate::identity::now_secs();
    if cert.verify(now).is_err() {
        return Some(false);
    }
    let (_, not_after, max_offline, last_seen) = persisted_principal_for_cert(&cert);
    let (deadline, _) =
        effective_principal_deadline(cert.expires, not_after, last_seen, max_offline);
    Some(deadline > now)
}

pub(crate) fn capability_list_summary(caps: &[String]) -> String {
    filament_peerloop::owner_words::capability_summary(caps)
}

pub(crate) fn mint_capability(raw: &str) -> Result<String> {
    match raw {
        "send" => Ok("transfer".to_string()),
        "write" => Ok("mount".to_string()),
        // `all-ports` shapes an invitation, it is not a cap-store action, so it
        // is deliberately absent from CANONICAL_CAPABILITIES and stays explicit.
        "all-ports" => Ok(raw.to_string()),
        "reuse" => bail!("reuse is a lifetime option, not a capability"),
        "mesh" => {
            let (message, _) = fleet_ui::mint::err_mesh_not_grantable();
            bail!("{message}")
        }
        // DERIVED from the canonical list, not a second hardcoded copy of it.
        // This arm used to spell out shell|mount|transfer, so adding `route` to
        // CANONICAL_CAPABILITIES left `add --allow route` rejecting a capability
        // every other layer already accepted. The visible symptom was the CLI
        // printing "re-invite with route in the invitation" as the remedy for a
        // ceiling error and then refusing that exact command. Two lists that
        // must agree, and only one of them was updated.
        other if crate::capability::CANONICAL_CAPABILITIES.contains(&other) => {
            Ok(other.to_string())
        }
        other => bail!(
            "unsupported capability '{other}' (valid: {}, all-ports)",
            crate::capability::CANONICAL_CAPABILITIES.join(", ")
        ),
    }
}

/// Mark a device record lapsed immediately (advisory depart, or manual). The
/// record is KEPT (option b): evidence survives. Returns the device name.
pub(crate) fn mark_lapsed_now(device_pub: &[u8; 32]) -> Option<String> {
    crate::devices_store::store().mark_lapsed_now(device_pub)
}
#[cfg(test)]
mod tests {
    /// An owner device is cut when its Enrol's end passed, and not before, and
    /// never for want of an end.
    #[test]
    fn an_owner_device_is_cut_when_its_enrol_ended() {
        assert!(matches!(super::enrol_lapsed(Some(50), 100), Some(super::LiveCut::Expired(50))));
        assert!(super::enrol_lapsed(Some(500), 100).is_none());
        assert!(super::enrol_lapsed(None, 100).is_none());
    }

    use crate::{cert_revoked_for, sanitize_device_name};

    #[test]
    fn sanitize_device_name_strips_escape_junk() {
        // The exact corruption observed on the snapshot: a terminal
        // device-attributes reply captured ahead of the real name.
        let dirty = "\u{1b}[?1;2c\u{1b}[?1;2c\u{1b}[>0;276;0cpixel";
        assert_eq!(sanitize_device_name(dirty), "pixel");
        // Lone control chars dropped; surrounding whitespace trimmed.
        assert_eq!(sanitize_device_name("  lap\u{7}top \n"), "laptop");
        // A clean name is unchanged.
        assert_eq!(sanitize_device_name("someone@studio"), "someone@studio");
    }

    #[test]
    fn unidentified_peer_is_not_revoked_but_unknown_device_is() {
        // Its own empty config dir: the machine's real device store (a live
        // worker's changes under the test) must not decide the answer.
        let _cfg = crate::tests::scratch_config_dir("unknown-not-revoked");
        // #157 call-site derivation: a peer with NO resolved device identity
        // (idev=None) must derive cert_revoked=false. The old
        // `.map(device_cert_revoked).unwrap_or(true)` at the call sites
        // conflated "we do not know who you are" with "you are revoked", and
        // the absolute gate Deny turned that into a total transfer outage for
        // every freshly paired peer before identity resolution settles. An
        // unknown DEVICE (a device_pub with no record) is likewise not revoked:
        // revocation is a decision about a known device, and a fresh code peer
        // legitimately has no record yet (#161 composition).
        // `_cfg` already holds the shared config lock over an empty
        // TUNLION_CONFIG_DIR: taking the lock again here would deadlock.
        let none_revoked = !cert_revoked_for(None);
        let unknown = [0x44u8; 32];
        let unknown_revoked = cert_revoked_for(Some(&unknown));
        assert!(none_revoked, "no identity must not read as revoked");
        assert!(!unknown_revoked, "an unknown device (no record) is not revoked");
    }
}

#[cfg(test)]
mod delegated_access_tests {
    use super::{delegated_access_from_record, reinvite_from_record};
    use serde_json::json;

    fn record(cert_expires: u64, principal_expires: u64) -> serde_json::Value {
        json!({
            "name": "guest-b",
            "principalKind": "delegated",
            "principalCeiling": ["transfer", "shell"],
            "principalExpires": principal_expires,
            "principalIssued": principal_expires - 240,
            "deviceCert": {
                "devicePub": hex::encode([7u8; 32]),
                "userPub": hex::encode([9u8; 32]),
                "issued": 0,
                "expires": cert_expires,
                "sig": hex::encode([0u8; 64]),
            },
        })
    }

    /// A renewed certificate does not move the end: the invitation end binds.
    #[test]
    fn the_invitation_end_binds_even_past_a_renewed_cert() {
        let r = record(1_000 + 394, 1_000 + 240);
        if filament_peerloop::recv::store::record_cert(&r).is_none() {
            // The fixture must parse, or the test proves nothing.
            panic!("fixture certificate does not parse");
        }
        let a = delegated_access_from_record(&r).expect("delegated");
        assert_eq!(a.deadline, 1_240);
        assert!(!a.expired(1_239));
        assert!(a.expired(1_240));
    }

    #[test]
    fn a_lapsed_record_ends_when_it_lapsed() {
        let mut r = record(5_000, 5_000);
        r["principalState"] = json!("lapsed");
        r["lapsedAt"] = json!(1_500);
        assert_eq!(delegated_access_from_record(&r).unwrap().deadline, 1_500);
    }

    #[test]
    fn a_non_delegated_record_has_no_invitation_end() {
        let mut r = record(5_000, 5_000);
        r["principalKind"] = serde_json::Value::Null;
        assert!(delegated_access_from_record(&r).is_none());
    }

    /// The re-invite preserves exactly the ceiling and the lifetime.
    #[test]
    fn the_reinvite_keeps_caps_and_lifetime() {
        let r = record(1_240, 1_240);
        let inv = reinvite_from_record(&r).unwrap();
        assert_eq!(inv.ceiling, vec!["transfer".to_string(), "shell".to_string()]);
        assert_eq!(inv.lifetime, 240);
        assert_eq!(crate::refusal::expires_text(inv.lifetime), "4m");
    }
}

#[cfg(test)]
mod live_cut_wording_tests {
    /// RC lab item 9: a revoke read "device revoked" at open and "access
    /// revoked" when it cut a live session. One cause, one wording.
    #[test]
    fn a_revoked_live_cut_reads_like_the_refusal_at_open() {
        assert_eq!(super::LiveCut::Revoked.reason(), "device revoked");
        assert_eq!(
            crate::refusal::Refusal::new(crate::refusal::Code::CertRevoked, None).reason,
            super::LiveCut::Revoked.reason()
        );
    }

    /// A forget that cuts a live session must read exactly like the refusal
    /// its next open meets ("not recognized"), and must map back to that code
    /// rather than to the revocation one. The key block makes
    /// `device_cert_revoked` true too, so the two causes are one `if` apart.
    #[test]
    fn a_forgotten_live_cut_reads_like_the_refusal_at_open() {
        let reason = super::LiveCut::Forgotten.reason();
        assert_eq!(
            reason,
            crate::refusal::Refusal::new(crate::refusal::Code::Unrecognized, None).reason
        );
        assert!(reason.contains("not recognized"), "{reason}");
        // The cause is the typed code, not the words: a forget is the one
        // cut that is neither a revoke nor an expiry.
        let end = filament_peerloop::liveness::session_end(
            &crate::host_impl::CliHost, None, Some(crate::refusal::Refusal::new(crate::refusal::Code::Unrecognized, None)),
        );
        assert_eq!(end.map(|e| e.code), Some(crate::refusal::Code::Unrecognized));
    }
}

#[cfg(test)]
mod forgotten_admission_tests {
    //! The real-store admission seam: a fixture on disk, read through the same
    //! production functions the daemon uses (`cert_forgotten_for`,
    //! `cert_revoked_for`), and the refusal built by the real classifier. This
    //! is the forget write window as a forget leaves it: the key block is
    //! already written, the record is still there.
    use crate::refusal::{Code, Refusal};

    #[test]
    fn a_key_block_with_the_record_still_present_is_unrecognized_through_the_production_apis() {
        let _guard = crate::tests::lock_test_config();
        let dir = std::env::temp_dir().join(format!(
            "tunlion-forget-admit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prior = std::env::var_os("TUNLION_CONFIG_DIR");
        unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };

        let key = [0x5bu8; 32];
        let hex = hex::encode(key);
        let now = crate::identity::now_secs();
        let devices_file = dir.join(filament_peerloop::recv::store::DEVICES_FILE);
        let rev_file = filament_peerloop::recv::store::RevocationStore::open(&dir).path();
        std::fs::write(
            &devices_file,
            serde_json::to_string(&serde_json::json!([
                {"name": "guest", "deviceKey": hex, "deviceCert": {"devicePub": hex}, "caps": []},
            ]))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            &rev_file,
            serde_json::to_string(&serde_json::json!([
                {"devicePub": hex, "certExpires": now + 3600, "revokedAt": now, "name": "guest"},
            ]))
            .unwrap(),
        )
        .unwrap();

        // What admission and the live re-check read, from the real files.
        let forgotten = super::cert_forgotten_for(Some(&key));
        let revoked = super::cert_revoked_for(Some(&key));
        assert!(forgotten, "the key block names the device");
        assert!(revoked, "the open is still denied: the block folds into revoked");

        // A device revoked in place: the record stays,
        // marked certRevoked, and no key block is written.
        std::fs::remove_file(&rev_file).unwrap();
        std::fs::write(
            &devices_file,
            serde_json::to_string(&serde_json::json!([
                {
                    "name": "guest",
                    "deviceKey": hex, "deviceCert": {"devicePub": hex},
                    "certRevoked": true,
                    "caps": [],
                },
            ]))
            .unwrap(),
        )
        .unwrap();
        let forgotten = super::cert_forgotten_for(Some(&key));
        let revoked = super::cert_revoked_for(Some(&key));
        assert!(!forgotten, "no block was written");
        assert!(revoked, "the kept record is marked revoked");

        match prior {
            Some(v) => unsafe { std::env::set_var("TUNLION_CONFIG_DIR", v) },
            None => unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") },
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod standing_in_the_resolver_tests {
    /// The one target resolver says a removed or frozen device's standing
    /// itself, so no verb that takes a device (send, shell, mount, forward,
    /// expose, sync) dials it and reports "not granted".
    #[test]
    fn the_target_resolver_refuses_a_device_out_of_the_mesh() {
        // A Windows checkout has CRLF line endings; the shape below is about LF.
        let src = tunlion_source_scan::source!("identity_state.rs");
        let body = &src[src.find("pub(crate) fn require_known_device").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(body.contains("named_standing_refusal("), "require_known_device must ask the one membership answer");
    }
}
