//! Identity proof, expose and certificate renewal, with an explicit host.
//!
//! This is the implementation half of [`RecvIdentity`](crate::recv::ports::RecvIdentity)
//! for the handlers that only need the device store, the overlay signing key
//! and a log sink. Both are instance inputs:
//!
//! * [`DeviceStore`] — the explicit-root store from `recv::store`;
//! * [`OverlayKey`] — the explicit-path Ed25519 key that proves possession.
//!
//! The CLI builds one of these over its process paths and forwards; there is no
//! second copy of the proof/expose/renew rules. The remaining `RecvIdentity`
//! methods (auth-key enrolment, roster/depart, fleet rendezvous) still need
//! per-instance enrollment/nonce/burn state and the fleet files; they stay on
//! the CLI adapter until those stores move, and are named in
//! `docs/engine-driver.md`.
//!
//! Certificates, capability ceilings, revocation and expiry are unchanged: the
//! only edits from `cli/src/identity_lifecycle.rs` are the host facts
//! (`ui::*` became a log sink, `overlay::*` became `self.overlay`, store reads
//! became `self.store`, and `fleet_renewal` became the library module).

use crate::conn::Conn;
use crate::host::{LogSink, Tone};
use crate::identity::{principal_after_proof, ProofFacts};
use crate::recv::ports::CertRenewal;
use crate::recv::renewal;
use crate::recv::store::{
    effective_principal_deadline, DeviceStore, OverlayKey, PRINCIPAL_STATE_LAPSED,
    PRINCIPAL_STATE_REVOKED,
};
use filament_cap::capability::{BindingStrength, IdentityState, PrincipalKind};
use filament_id::{now_secs, DeviceCert, IntroScope, UserKey, CERT_TTL_SECS};
use filament_transport::net::Transport;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use filament_transport::clock::Instant;

/// #161: how long the possession challenge stays LIVE. Must be raised in
/// lockstep with the offer hold and the nonce lifetime: if the challenge entry
/// expires first, a re-issue clobbers the in-flight nonce and the peer's answer
/// verifies against the wrong nonce and never reaches Proven.
pub const PROVEN_CHALLENGE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

/// The identity host for one instance: explicit store, explicit overlay key,
/// explicit display name and settle window, and the log sink the caller chose.
pub struct IdentityService {
    store: DeviceStore,
    overlay: OverlayKey,
    display_name: String,
    settle_ms: u64,
    log: Arc<dyn LogSink>,
    /// Per-instance drop-once bookkeeping, so two services do not share a
    /// "already said that" set.
    drop_seen: Mutex<HashSet<String>>,
}

impl IdentityService {
    pub fn new(
        store: DeviceStore,
        overlay: OverlayKey,
        display_name: impl Into<String>,
        settle_ms: u64,
        log: Arc<dyn LogSink>,
    ) -> Self {
        Self {
            store,
            overlay,
            display_name: display_name.into(),
            settle_ms,
            log,
            drop_seen: Mutex::new(HashSet::new()),
        }
    }

    pub fn store(&self) -> &DeviceStore {
        &self.store
    }

    pub fn gate_settle_ms(&self) -> u64 {
        self.settle_ms
    }

    fn note_drop(&self, pid: &str, why: &str) {
        const DROP_ONCE_CAP: usize = 512;
        let key = format!("{pid}|{why}");
        if let Ok(mut seen) = self.drop_seen.lock() {
            if seen.contains(&key) || seen.len() >= DROP_ONCE_CAP {
                return;
            }
            seen.insert(key);
        }
        self.log.say(&format!(
            "l2: identity-expose dropped for {pid}: {why} (not repeated for this link)"
        ));
    }

    /// The one invalid-expose drop path: one user-visible line per
    /// `(pid, why)` for this instance, plus a debug line for every occurrence.
    fn reject_expose(&self, pid: &str, why: &'static str) -> bool {
        // A second answer to a challenge already settled (a device answers
        // every challenge it gets) is routine: debug only.
        if why != NO_CHALLENGE_HELD {
            self.note_drop(pid, why);
        }
        self.log
            .debug(&format!("identity-expose dropped for {pid}: {why}"));
        false
    }

    /// Whether a recorded challenge hold has served its whole deadline. Pure.
    pub fn hold_expired(&self, deadline: Instant, now: Instant) -> bool {
        now >= deadline
    }

    /// This device's certificate, minting the self-cert on demand exactly where
    /// the CLI always did.
    pub fn local_device_cert(&self) -> Option<DeviceCert> {
        local_device_cert(&self.store, &self.overlay, &self.display_name)
    }

    async fn send_identity_challenge(
        &self,
        t: &Arc<dyn Transport>,
        pid: &str,
        identity_nonces: &mut HashMap<String, ([u8; 32], Instant, [u8; 32])>,
    ) {
        if let Ok(own_dpub) = self.overlay.public_key_bytes() {
            {
                use ring::rand::{SecureRandom, SystemRandom};
                let rng = SystemRandom::new();
                let mut nonce = [0u8; 32];
                let _ = rng.fill(&mut nonce);
                identity_nonces.insert(pid.to_string(), (nonce, Instant::now(), own_dpub));
                let challenge = json!({
                    "type": "identity-nonce-challenge",
                    "nonce": hex::encode(nonce),
                    "receiver_device_pub": hex::encode(own_dpub),
                    "binding_type": 0x03,
                });
                if let Err(e) = t.send_control(&challenge).await {
                    self.log.say(&format!(
                        "l2: identity challenge to {pid} could NOT be sent ({e})"
                    ));
                }
            }
        }
    }

    /// Register the Proven hold, then issue the possession challenge. Both
    /// readiness sites call this one method so their ordering cannot diverge.
    pub async fn issue_proven_challenge_and_hold(
        &self,
        _conn: &Conn,
        pid: &str,
        t: &Arc<dyn Transport>,
        pending_proven: &Arc<Mutex<HashMap<String, (Arc<dyn Transport>, Instant)>>>,
        identity_nonces: &mut HashMap<String, ([u8; 32], Instant, [u8; 32])>,
    ) {
        {
            let mut pend = pending_proven.lock().unwrap();
            if let Some((held_t, deadline)) = pend.get(pid) {
                if Instant::now() < *deadline && Arc::ptr_eq(held_t, t) {
                    return;
                }
            }
            pend.insert(
                pid.to_string(),
                (t.clone(), Instant::now() + PROVEN_CHALLENGE_DEADLINE),
            );
        }
        self.send_identity_challenge(t, pid, identity_nonces)
            .await;
    }

    /// Re-send the challenge already held for this link, SAME nonce, on the
    /// transport that owns the waiting offer. Using the link's current
    /// transport instead can target the other side of a make-before-break
    /// promotion, where the response is lost with the old path.
    pub async fn resend_identity_challenge(
        &self,
        t: &Arc<dyn Transport>,
        pid: &str,
        identity_nonces: &HashMap<String, ([u8; 32], Instant, [u8; 32])>,
    ) -> bool {
        let Some((nonce, _issued, recv_dpub)) = identity_nonces.get(pid) else {
            return false;
        };
        let challenge = json!({
            "type": "identity-nonce-challenge",
            "nonce": hex::encode(nonce),
            "receiver_device_pub": hex::encode(recv_dpub),
            "binding_type": 0x03,
        });
        if let Err(e) = t.send_control(&challenge).await {
            self.log.say(&format!(
                "l2: identity challenge to {pid} could NOT be sent ({e}); the peer cannot prove until this link carries frames"
            ));
            return false;
        }
        true
    }

    /// Handle a possession-sig identity-expose response sent by a peer after we
    /// challenged it, inline: check it, write the provisional identity record
    /// (and pin a first identity) and mark the link proven. BLOCKING: the
    /// write is a durable one. The daemon loop does not call this; it runs the
    /// same three steps with the write off the loop
    /// ([`verify_identity_expose`](Self::verify_identity_expose),
    /// [`record_exposed_identity`](Self::record_exposed_identity),
    /// [`apply_identity_proof`]).
    pub fn handle_identity_expose(
        &self,
        conn: &mut Conn,
        pid: &str,
        v: &Value,
        identity_nonces: &mut HashMap<String, ([u8; 32], Instant, [u8; 32])>,
        link_fps: Option<(&str, &str)>,
    ) -> bool {
        let Some(cert) = self.verify_identity_expose(conn, pid, v, identity_nonces, link_fps) else {
            return false;
        };
        let petname = conn.link(pid).map(|l| l.name.clone()).unwrap_or_default();
        let rec = self.record_exposed_identity(pid, &petname, &cert);
        apply_identity_proof(conn, pid, &cert, &rec, &petname, self.log.as_ref());
        identity_nonces.remove(pid);
        true
    }

    /// Check an identity-expose against the challenge held for its link: the
    /// certificate it proves, or None (the drop is logged). Reads the held
    /// nonce, the link and this device's key; writes nothing.
    pub fn verify_identity_expose(
        &self,
        conn: &Conn,
        pid: &str,
        v: &Value,
        identity_nonces: &HashMap<String, ([u8; 32], Instant, [u8; 32])>,
        link_fps: Option<(&str, &str)>,
    ) -> Option<DeviceCert> {
        let own_dpub = self.overlay.public_key_bytes().ok();
        match verify_expose(conn, pid, v, identity_nonces, own_dpub, link_fps) {
            Ok(cert) => Some(cert),
            Err(why) => {
                self.reject_expose(pid, why);
                None
            }
        }
    }

    /// The durable side of a verified proof: store the provisional identity
    /// record (a tmp write, an fsync and a rename), read the principal the
    /// device records give the certificate, and pin a first identity for the
    /// paired device named `petname` when it has none. BLOCKING.
    pub fn record_exposed_identity(
        &self,
        pid: &str,
        petname: &str,
        cert: &DeviceCert,
    ) -> ExposeRecord {
        let _ = self
            .store
            .store_provisional_identity(&format!("peer-{pid}"), cert);
        let own_user_pub = self.store.owner_pub_from_keystore();
        let (principal_kind, not_after, max_offline, last_seen) = self
            .store
            .persisted_principal_for_cert(cert, own_user_pub.as_ref());
        // Is the proven key a recognized sibling (recorded, or on a joined
        // device listed by the owner's roster)?
        let recognized = self.store.sibling_recognized(&cert.device_pub);
        let (deadline, _clock) =
            effective_principal_deadline(cert.expires, not_after, last_seen, max_offline);
        let pinned = (!petname.is_empty()
            && self.store.device_cert_valid_for(petname).is_none()
            && self.store.devices_load().iter().any(|(n, _)| n == petname))
        .then(|| {
            self.store
                .update_peer_identity(petname, cert, VOUCH_CERT_SCOPE)
                .map_err(|e| e.to_string())
        });
        ExposeRecord {
            principal_kind,
            deadline,
            recognized,
            pinned,
        }
    }

    async fn say_identity_unavailable(t: &Arc<dyn Transport>, nonce_hex: &str) {
        let _ = t
            .send_control(&json!({ "type": "identity-unavailable", "nonce": nonce_hex }))
            .await;
    }

    /// Answer a challenge addressed to us, proving device-key possession.
    /// `link_fps`: the DTLS fingerprints of the link the challenge came on,
    /// read from our own link (never from the frame). A device with no owner
    /// can answer only with them: its proof is bound to that link.
    pub async fn respond_to_identity_challenge(
        &self,
        t: &Arc<dyn Transport>,
        v: &Value,
        link_fps: Option<(String, String)>,
    ) {
        let nonce_hex = v["nonce"].as_str().unwrap_or_default();
        let recv_dpub_hex = v["receiver_device_pub"].as_str().unwrap_or_default();
        let (Ok(nonce_bytes), Ok(recv_dpub_bytes)) =
            (hex::decode(nonce_hex), hex::decode(recv_dpub_hex))
        else {
            self.log
                .debug("identity challenge ignored: malformed nonce/receiver fields");
            return;
        };
        if nonce_bytes.len() != 32 || recv_dpub_bytes.len() != 32 {
            self.log
                .debug("identity challenge ignored: nonce/receiver wrong length");
            return;
        }
        let mut nonce_arr = [0u8; 32];
        nonce_arr.copy_from_slice(&nonce_bytes);
        let mut recv_dpub_arr = [0u8; 32];
        recv_dpub_arr.copy_from_slice(&recv_dpub_bytes);
        if let Ok(own_dpub) = self.overlay.public_key_bytes() {
            if recv_dpub_arr == own_dpub {
                self.log
                    .debug("identity challenge ignored: it names my own device key");
                Self::say_identity_unavailable(t, nonce_hex).await;
                return;
            }
        }
        let Some(local_cert) = self.local_device_cert() else {
            if self.store.has_identity() {
                self.log.say(
                    "identity challenge NOT answered: this device holds no certificate for its own key",
                );
                Self::say_identity_unavailable(t, nonce_hex).await;
                return;
            }
            // No owner: prove the device key as a browser does, with a
            // self-certificate on a proof bound to this link.
            self.answer_with_self_cert(t, nonce_hex, &nonce_arr, &recv_dpub_arr, link_fps).await;
            return;
        };
        match self.overlay.public_key_bytes() {
            Ok(own_pub) if local_cert.device_pub == own_pub => {}
            Ok(_) => {
                self.log.say(
                    "identity challenge NOT answered: the local certificate is not this device's key (refusing to sign as another identity)",
                );
                return;
            }
            Err(e) => {
                self.log.say(&format!(
                    "identity challenge NOT answered: this device's key is unreadable ({e}); nothing can be signed"
                ));
                return;
            }
        }
        // Identity proofs are bound to the link they are made on (0x03):
        // without the link's binding there is no proof to give.
        let Some((ours, theirs)) = link_fps else {
            self.log.debug("identity challenge NOT answered: no link-bound proof is possible here");
            Self::say_identity_unavailable(t, nonce_hex).await;
            return;
        };
        let msg = link_possession_message(&nonce_arr, &ours, &theirs, &local_cert, &recv_dpub_arr);
        if let Ok(sig) = self.overlay.sign(&msg) {
            let payload = expose_answer(&nonce_arr, &local_cert, &sig);
            match t.send_control(&payload).await {
                Ok(()) => self
                    .log
                    .debug("identity challenge answered (identity-expose sent)"),
                Err(e) => self.log.say(&format!(
                    "l2: identity-expose could NOT be sent ({e}); the challenger will see no proof"
                )),
            }
        } else {
            self.log
                .debug("identity challenge NOT answered: possession signing failed");
        }
    }

    /// Answer a challenge with this device's self-certificate, bound to the
    /// link's DTLS fingerprints (`0x03`), as a browser does. Without the
    /// fingerprints there is no such proof: identity-unavailable.
    async fn answer_with_self_cert(
        &self,
        t: &Arc<dyn Transport>,
        nonce_hex: &str,
        nonce: &[u8; 32],
        receiver: &[u8; 32],
        link_fps: Option<(String, String)>,
    ) {
        let (Some((ours, theirs)), Ok(kp)) = (link_fps, self.overlay.keypair()) else {
            self.log.debug("identity challenge NOT answered: no link-bound proof is possible here");
            Self::say_identity_unavailable(t, nonce_hex).await;
            return;
        };
        let Ok(cert) = DeviceCert::self_certify(&kp, now_secs(), SELF_CERT_TTL_SECS) else {
            Self::say_identity_unavailable(t, nonce_hex).await;
            return;
        };
        let msg = link_possession_message(nonce, &ours, &theirs, &cert, receiver);
        let Ok(sig) = self.overlay.sign(&msg) else {
            Self::say_identity_unavailable(t, nonce_hex).await;
            return;
        };
        let mut payload = expose_answer(nonce, &cert, &sig);
        payload["binding_type"] = json!(0x03);
        match t.send_control(&payload).await {
            Ok(()) => self.log.debug("identity challenge answered with this device's self-certificate"),
            Err(e) => self.log.say(&format!(
                "l2: identity-expose could NOT be sent ({e}); the challenger will see no proof"
            )),
        }
    }

    /// Ask a peer to renew our certificate, if it is time and we are a fleet
    /// member. Cheap and idempotent.
    pub async fn maybe_request_cert_renewal(&self, conn: &Conn, pid: &str) {
        if self.store.owner_pub_from_keystore().is_some() {
            return;
        }
        let Some(cert) = self.local_device_cert() else {
            return;
        };
        if !renewal::renewal_due(&cert, now_secs()) {
            return;
        }
        if let Some(t) = conn.transport_of(pid) {
            let _ = t
                .send_control(&json!({"type": "identity-cert-renew-request"}))
                .await;
        }
    }

    fn renewal_standing_for(&self, device_pub: &[u8; 32]) -> renewal::Standing {
        let Some(record) = self.store.devices_find_by_device_pub(device_pub) else {
            return renewal::Standing::default();
        };
        let stored = record["deviceCert"]["devicePub"]
            .as_str()
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok());
        renewal::Standing {
            known: true,
            revoked: record["certRevoked"].as_bool() == Some(true)
                || record["principalState"].as_str() == Some(PRINCIPAL_STATE_REVOKED),
            lapsed: record["principalState"].as_str() == Some(PRINCIPAL_STATE_LAPSED),
            stored_device_pub: stored,
            access_until: (record["principalKind"].as_str() == Some("delegated"))
                .then(|| record["principalExpires"].as_u64().unwrap_or(0)),
        }
    }

    /// OWNER SIDE: re-sign a fleet device's certificate, or refuse.
    ///
    /// `device_pub` is the key the asking link proved (the caller checks the
    /// proof). Blocking: it reads the device store and keystore and, on a
    /// renewal, upserts the renewed certificate (a locked read-modify-write of
    /// devices.json with an fsync). The caller answers the requester with the
    /// result, so the ack never goes out before the write.
    pub fn renew_device_cert(&self, device_pub: &[u8; 32]) -> CertRenewal {
        let device_pub = *device_pub;
        let Some(owner_key) = UserKey::load(&self.store.keystore()).ok().flatten() else {
            self.log
                .debug("  cert renewal declined: this device holds no owner signing key");
            return CertRenewal::Refused;
        };
        let standing = self.renewal_standing_for(&device_pub);
        match renewal::owner_decides(&standing, device_pub) {
            renewal::Decision::Refuse(why) => {
                self.log.debug(&format!("  cert renewal refused: {why}"));
                CertRenewal::Refused
            }
            renewal::Decision::Renew => {
                let now = now_secs();
                let Some(current) = self
                    .store
                    .devices_find_by_device_pub(&device_pub)
                    .as_ref()
                    .and_then(|r| DeviceCert::from_json(&r["deviceCert"]))
                else {
                    self.log
                        .debug("  cert renewal refused: no stored certificate to extend");
                    return CertRenewal::Refused;
                };
                let Some(expires) =
                    renewal::renewal_expiry(&current, now, CERT_TTL_SECS, standing.access_until)
                else {
                    self.log.debug(
                        "  cert renewal declined: the device's invitation ends before this would extend its certificate",
                    );
                    return CertRenewal::Refused;
                };
                let ttl = expires.saturating_sub(now);
                let Ok(fresh) = DeviceCert::certify(&owner_key, device_pub, now, ttl) else {
                    self.log.debug("  cert renewal failed: could not sign");
                    return CertRenewal::Unsigned;
                };
                if let Some(record) = self.store.devices_find_by_device_pub(&device_pub) {
                    if let Some(name) = record["name"].as_str() {
                        let _ = self.store.devices_upsert_atomic(
                            name,
                            None,
                            Some(&fresh),
                            None,
                            None,
                            None,
                            None,
                            false,
                        );
                    }
                }
                let own_user_pub = self.store.owner_pub_from_keystore();
                let (_, not_after, max_offline, last_seen) = self
                    .store
                    .persisted_principal_for_cert(&fresh, own_user_pub.as_ref());
                let (deadline, _) =
                    effective_principal_deadline(fresh.expires, not_after, last_seen, max_offline);
                self.log.debug(&format!(
                    "  renewed certificate for {}",
                    hex::encode(device_pub).chars().take(8).collect::<String>()
                ));
                CertRenewal::Renewed { cert: fresh, deadline }
            }
        }
    }

    /// REQUESTING SIDE: adopt a renewed certificate, or keep the one we have.
    /// Blocking: on accept it writes the local certificate record.
    pub fn adopt_renewed_cert(&self, v: &Value) {
        let Some(fresh) = DeviceCert::from_json(&v["cert"]) else {
            self.log
                .debug("  renewal ack carried no readable certificate");
            return;
        };
        let Some(current) = self.local_device_cert() else {
            self.log
                .debug("  renewal ack ignored: this device holds no certificate to extend");
            return;
        };
        let owner_pub = current.user_pub;
        if let Err(e) = renewal::accept_renewal(&current, &fresh, &owner_pub, now_secs()) {
            self.log.debug(&format!("  renewal rejected: {e}"));
            return;
        }
        let name = self
            .store
            .local_device_cert_record()
            .as_ref()
            .and_then(|r| r["name"].as_str().map(str::to_string))
            .unwrap_or_default();
        let body = json!({ "name": name, "cert": fresh.to_json() });
        match self.store.write_local_device_cert_record(&body) {
            Ok(()) => self.log.debug(&format!(
                "  certificate renewed, now valid for {}",
                short_duration(fresh.expires.saturating_sub(now_secs()))
            )),
            Err(e) => self
                .log
                .debug(&format!("  could not persist renewed certificate: {e}")),
        }
    }

    pub fn device_name_for_pub(&self, device_pub: &[u8; 32]) -> Option<String> {
        self.store.device_name_for_pub(device_pub)
    }

    /// The signed goodbye an ephemeral device's daemon sends its owner when
    /// it stops. Only on a joined device (no owner key here) whose local
    /// certificate record says it joined with a runner invitation.
    pub fn ephemeral_depart_frame(&self) -> Option<Value> {
        if self.store.owner_pub_from_keystore().is_some() {
            return None;
        }
        let record = self.store.local_device_cert_record()?;
        if record["ephemeral"].as_bool() != Some(true) {
            return None;
        }
        let device_pub = self.overlay.public_key_bytes().ok()?;
        let msg = crate::recv::membership::depart_message(&device_pub);
        let sig = self.overlay.sign(msg.as_bytes()).ok()?;
        Some(json!({
            "type": "depart",
            "device_pub": hex::encode(device_pub),
            "msg": msg,
            "sig": hex::encode(sig),
        }))
    }

    pub fn device_cert_revoked(&self, device_pub: &[u8; 32]) -> bool {
        self.store.device_cert_revoked(device_pub)
    }

    pub fn device_tombstoned(&self, device_pub: &[u8; 32]) -> bool {
        self.store.delisted_sibling_tombstoned(device_pub)
    }

    pub fn owner_pub_for_resources(&self) -> Option<[u8; 32]> {
        let local = self.overlay.public_key_bytes().ok();
        self.store.owner_pub_for_resources(local.as_ref())
    }

    pub fn reinvite_for(&self, device_pub: &[u8; 32]) -> Option<crate::refusal::Reinvite> {
        self.store.reinvite_for(device_pub)
    }

    pub fn enroll_channel(&self, public_key: &[u8; 32]) -> String {
        filament_cap::ephemeral::enroll_channel(public_key)
    }

    pub fn is_armed(&self) -> bool {
        self.store.is_armed()
    }
}

/// The refusal for an answer with no challenge held on its link.
pub const NO_CHALLENGE_HELD: &str = "no challenge is held for this link (proof arrived on a different link?)";

/// How long a self-certificate made for one proof lives.
pub const SELF_CERT_TTL_SECS: u64 = 24 * 3600;

/// This device's certificate, minting the self-cert on demand exactly where
/// the CLI always did. Free-standing so a caller that only needs the cert (the
/// CLI's one-shot commands) does not construct an IdentityService and thereby
/// reset its drop-once state.
pub fn local_device_cert(
    store: &DeviceStore,
    overlay: &OverlayKey,
    display_name: &str,
) -> Option<DeviceCert> {
    let overlay_pub = overlay.public_key_bytes().ok();
    if let Some(cert) = store.local_device_cert(overlay_pub.as_ref(), display_name) {
        return Some(cert);
    }
    if let (Ok(Some(user_key)), Ok(overlay_pub)) =
        (UserKey::load(&store.keystore()), overlay.public_key_bytes())
    {
        if let Ok(cert) = DeviceCert::certify(&user_key, overlay_pub, now_secs(), CERT_TTL_SECS) {
            return Some(cert);
        }
    }
    None
}

/// What the durable side of a verified identity-expose found and wrote
/// ([`IdentityService::record_exposed_identity`]): the facts the link is
/// marked proven with.
#[derive(Debug, Clone)]
pub struct ExposeRecord {
    /// The principal the device records give the certificate.
    pub principal_kind: PrincipalKind,
    /// Its composed deadline (`effective_principal_deadline`).
    pub deadline: u64,
    /// The proven key is a recognized sibling (recorded, or on a joined
    /// device listed by the owner's roster).
    pub recognized: bool,
    /// The first identity for the paired device the link names: pinned, or
    /// why not. None when there was nothing to pin.
    pub pinned: Option<std::result::Result<(), String>>,
}

/// Check an identity-expose against the challenge held for link `pid`: the
/// certificate it proves, or why it is dropped. `own_dpub` is this device's
/// key (None when it has none). `link_fps` are the DTLS fingerprints of the
/// link (ours, theirs), which a `0x03` proof signs. Pure: reads the held
/// nonce and the link, writes nothing.
pub fn verify_expose(
    conn: &Conn,
    pid: &str,
    v: &Value,
    identity_nonces: &HashMap<String, ([u8; 32], Instant, [u8; 32])>,
    own_dpub: Option<[u8; 32]>,
    link_fps: Option<(&str, &str)>,
) -> std::result::Result<DeviceCert, &'static str> {
    let Some((held_nonce, _ts, _held_recv_dpub)) = identity_nonces.get(pid) else {
        return Err(NO_CHALLENGE_HELD);
    };
    let cert = check_expose(v, held_nonce, own_dpub, link_fps)?;
    // A fleet-admitted sibling link may only be proven by the key it was
    // admitted on. Checked before anything is stored or changed.
    if admitted_as_another_device(conn, pid, &cert) {
        return Err("the certificate names a different device than the sibling admitted on this link");
    }
    if conn.link(pid).is_some_and(|l| paired_as_another_device(l, &cert)) {
        return Err("the certificate names a different device than the one this link's pairing names");
    }
    Ok(cert)
}

/// Check one identity-expose answer to the challenge `held_nonce`: the
/// certificate (its own signature and lifetime; a browser's is a
/// self-certificate, which names a key and grants nothing), and the
/// possession signature over the nonce (`0x02`) or over the nonce and both
/// DTLS fingerprints of the link (`0x03`, `link_fps` = ours, theirs). Pure.
pub fn check_expose(
    v: &Value,
    held_nonce: &[u8; 32],
    own_dpub: Option<[u8; 32]>,
    link_fps: Option<(&str, &str)>,
) -> std::result::Result<DeviceCert, &'static str> {
    let nonce_hex = v["nonce"].as_str().unwrap_or_default();
    let Ok(nonce_bytes) = hex::decode(nonce_hex) else {
        return Err("malformed nonce");
    };
    if nonce_bytes.len() != 32 {
        return Err("nonce wrong length");
    }
    let mut nonce_arr = [0u8; 32];
    nonce_arr.copy_from_slice(&nonce_bytes);
    if held_nonce != &nonce_arr {
        return Err("nonce does not match the one held for this link");
    }
    let Some(cert_json) = v.get("cert") else {
        return Err("no certificate in the frame");
    };
    let Some(cert) = DeviceCert::from_json(cert_json) else {
        return Err("unparseable certificate");
    };
    if cert.verify(now_secs()).is_err() {
        return Err("certificate expired or malformed");
    }
    let Some(sig_hex) = v.get("possession_sig").and_then(|x| x.as_str()) else {
        return Err("no possession signature");
    };
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return Err("possession signature is not hex");
    };
    if sig_bytes.len() != 64 {
        return Err("possession signature wrong length");
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let Some(own_dpub) = own_dpub else {
        return Err("this device has no overlay key");
    };
    // Identity proofs are bound to the link they are made on: the proof signs
    // this link's binding (both DTLS fingerprints, or a direct link's
    // exporter) with the nonce. Nothing else is a proof here.
    let msg = match v.get("binding_type").and_then(|b| b.as_u64()) {
        Some(0x03) => {
            let Some((ours, theirs)) = link_fps else {
                return Err("a link-bound proof on a link whose fingerprints are not known");
            };
            link_possession_message(&nonce_arr, ours, theirs, &cert, &own_dpub)
        }
        None | Some(0x02) => return Err("an identity proof must be bound to this link"),
        Some(_) => return Err("unknown binding type"),
    };
    if filament_id::verify_possession_sig(&cert.device_pub, &msg, &sig_arr).is_err() {
        return Err("possession signature does not verify");
    }
    if cert.device_pub == own_dpub {
        return Err("reflection: the certificate is this device's own");
    }
    Ok(cert)
}

/// Link `pid` was admitted as a sibling on a different device key than the
/// one `cert` names: one link cannot be two devices.
pub fn admitted_as_another_device(conn: &Conn, pid: &str, cert: &DeviceCert) -> bool {
    conn.link(pid).is_some_and(|l| {
        let f = ProofFacts {
            current: &l.principal_kind,
            admitted_device: l.identity_device_pub.as_ref(),
            proven_device: &cert.device_pub,
            recognized: true,
            cert_expires: cert.expires,
        };
        principal_after_proof(&f, PrincipalKind::OwnerDevice, 0, 0).is_none()
    })
}

/// A link authenticated by a pair record (its pair proof verified the record's
/// name, on a trusted link) names that record's device key: a proof of another
/// key on it is refused, never swapped in. One link cannot be two devices.
pub fn paired_as_another_device(link: &crate::conn::Link, cert: &DeviceCert) -> bool {
    link.trusted
        && link.verified_name.is_some()
        && link.identity_binding != BindingStrength::None
        && link.identity_device_pub.is_some_and(|k| k != cert.device_pub)
}

/// The possession message a `0x02` (nonce) proof signs: the challenge nonce,
/// the transfer scope and caps, the certificate's hash and both device keys.
pub fn possession_message(
    nonce: &[u8; 32],
    cert: &DeviceCert,
    receiver_dpub: &[u8; 32],
) -> Vec<u8> {
    let scope = IntroScope::User.to_byte();
    let caps_d = filament_id::caps_digest("transfer");
    let chash = filament_id::cert_hash(cert);
    filament_id::possession_msg(
        0x02,
        nonce,
        scope,
        &caps_d,
        &chash,
        &cert.device_pub,
        receiver_dpub,
    )
}

/// The possession message a `0x03` (link) proof signs: as `0x02`, with the
/// nonce replaced by [`filament_id::link_binding`] of the link's two DTLS
/// fingerprints and the nonce, so the proof holds only on the link whose
/// DTLS handshake both ends ran. A browser device key proves itself this way.
pub fn link_possession_message(
    nonce: &[u8; 32],
    fp_a: &str,
    fp_b: &str,
    cert: &DeviceCert,
    receiver_dpub: &[u8; 32],
) -> Vec<u8> {
    let scope = IntroScope::User.to_byte();
    let caps_d = filament_id::caps_digest("transfer");
    let chash = filament_id::cert_hash(cert);
    filament_id::possession_msg(
        0x03,
        &filament_id::link_binding(fp_a, fp_b, nonce),
        scope,
        &caps_d,
        &chash,
        &cert.device_pub,
        receiver_dpub,
    )
}

/// The `identity-expose` answer to a challenge with `nonce`: our certificate
/// and the possession signature over [`possession_message`].
pub fn expose_answer(nonce: &[u8; 32], cert: &DeviceCert, sig: &[u8; 64]) -> Value {
    json!({
        "type": "identity-expose",
        "v": 2,
        "binding_type": 0x03,
        "nonce": hex::encode(nonce),
        "cert": cert.to_json(),
        "possession_sig": hex::encode(sig)
    })
}

/// Mark link `pid` proven by `cert`, with the principal `rec` found, and say
/// so (and what the pin of a first identity for `petname` came to). Decided
/// against the link's state as it is now, before it is overwritten. No store
/// access.
pub fn apply_identity_proof(
    conn: &mut Conn,
    pid: &str,
    cert: &DeviceCert,
    rec: &ExposeRecord,
    petname: &str,
    log: &dyn LogSink,
) {
    if let Some(l) = conn.link_mut(pid) {
        // A sibling stays a sibling, with its certificate's own expiry rather
        // than a persisted deadline (see `principal_after_proof`).
        let f = ProofFacts {
            current: &l.principal_kind,
            admitted_device: l.identity_device_pub.as_ref(),
            proven_device: &cert.device_pub,
            recognized: rec.recognized,
            cert_expires: cert.expires,
        };
        let (next, expires) =
            principal_after_proof(&f, rec.principal_kind.clone(), rec.deadline, now_secs())
                .unwrap_or((PrincipalKind::Delegated { caps: Vec::new() }, 0));
        l.identity_device_pub = Some(cert.device_pub);
        l.identity_user_pub = Some(cert.user_pub);
        l.identity_binding = BindingStrength::Proven;
        l.identity_state = IdentityState::Resolved;
        l.identity_cert_expires = Some(expires);
        l.principal_kind = next;
    }
    let principal = conn
        .link(pid)
        .map(|l| format!("{:?}", l.principal_kind))
        .unwrap_or_default();
    log.debug(&format!(
        "{} identity proven for peer {} principal={}",
        log.paint(Tone::Ok, log.glyph_ok()),
        pid,
        principal
    ));
    say_pin_outcome(rec, petname, log);
}

/// Say what the pin of a first identity for `petname` came to, if one was
/// attempted.
pub fn say_pin_outcome(rec: &ExposeRecord, petname: &str, log: &dyn LogSink) {
    match &rec.pinned {
        None => {}
        Some(Ok(())) => log.say(&format!(
            "  {} first identity for '{}' pinned; a freeze with owner proof (`tunlion pending add freeze`) can now reach it",
            log.paint(Tone::Ok, log.glyph_ok()),
            petname,
        )),
        Some(Err(e)) => log.caution(
            &format!("'{petname}' is paired but not certified"),
            Some(&format!(
                "its certificate was not stored ({e}), so revoke has nothing to key on."
            )),
            &[format!("remove it instead: tunlion devices forget {petname} -y")],
        ),
    }
}

/// The intro scope a vouch stores. A vouch introduces a DEVICE, not a user.
pub const VOUCH_CERT_SCOPE: u8 = 0x01; // IntroScope::Device

fn short_duration(secs: u64) -> String {
    if secs >= 86400 && secs % 86400 == 0 {
        format!("{}d", secs / 86400)
    } else if secs >= 3600 && secs % 3600 == 0 {
        format!("{}h", secs / 3600)
    } else if secs >= 60 && secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::{Level, VecLog};

    const BROWSER_KEY: &str = include_str!("../../../../proofs/browser_key_vectors.json");

    /// The browser key vector: its self-certificate, the expose frame it sends
    /// for the vector's challenge, the daemon key it answers and the link's
    /// fingerprints (daemon, browser).
    fn browser_expose() -> (DeviceCert, Value, [u8; 32], [u8; 32], String, String) {
        let d: Value = serde_json::from_str(BROWSER_KEY).unwrap();
        let cert = DeviceCert::from_json(&d["cert"]).unwrap();
        let nonce: [u8; 32] = hex::decode(d["nonce"].as_str().unwrap()).unwrap().try_into().unwrap();
        let receiver: [u8; 32] =
            hex::decode(d["receiver_device_pub"].as_str().unwrap()).unwrap().try_into().unwrap();
        let v = json!({
            "type": "identity-expose",
            "v": 2,
            "binding_type": 3,
            "nonce": hex::encode(nonce),
            "cert": d["cert"].clone(),
            "possession_sig": d["possession_sig"].clone(),
        });
        let fp = |k: &str| d[k].as_str().unwrap().to_string();
        (cert, v, nonce, receiver, fp("fp_daemon"), fp("fp_browser"))
    }

    #[test]
    fn the_link_bound_possession_message_is_the_vector() {
        let d: Value = serde_json::from_str(BROWSER_KEY).unwrap();
        let (cert, _, nonce, receiver, daemon, browser) = browser_expose();
        // The browser sends its fingerprint lowercased; the binding does not care.
        let binding = filament_id::link_binding(&browser.to_lowercase(), &daemon, &nonce);
        assert_eq!(hex::encode(binding), d["link_binding"].as_str().unwrap());
        assert_eq!(filament_id::link_binding(&daemon, &browser, &nonce), binding, "order-independent");
        let msg = link_possession_message(&nonce, &daemon, &browser, &cert, &receiver);
        assert_eq!(hex::encode(msg), d["possession_message"].as_str().unwrap());
        assert_eq!(cert.device_pub, cert.user_pub, "a browser key travels as a self-certificate");
    }

    #[tokio::test]
    async fn a_link_bound_proof_holds_only_on_the_link_it_names() {
        use crate::shell_gate::link_fixture::{conn_with, link, StoreHost, PID};
        let (cert, v, nonce, receiver, daemon, browser) = browser_expose();
        let dir = std::env::temp_dir().join(format!("fil-id-link-{}-{}", std::process::id(), line!()));
        let host: Arc<dyn crate::host::HostServices> = Arc::new(StoreHost { dir: dir.clone(), me: receiver });
        let (conn, _far) = conn_with(host.clone(), link(host, None, None)).await;
        let mut nonces = HashMap::new();
        nonces.insert(PID.to_string(), (nonce, Instant::now(), receiver));
        let on = |fps: Option<(&str, &str)>, v: &Value| verify_expose(&conn, PID, v, &nonces, Some(receiver), fps);

        let proven = on(Some((&daemon, &browser)), &v).expect("the link it was made on");
        assert_eq!(proven.device_pub, cert.device_pub);
        assert!(on(Some((&browser, &daemon)), &v).is_ok(), "either end's order");
        let other = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:88";
        assert_eq!(
            on(Some((other, &browser)), &v).unwrap_err(),
            "possession signature does not verify",
            "another link's fingerprints"
        );
        assert!(on(None, &v).is_err(), "a link whose fingerprints are unknown proves nothing");
        let mut as_nonce = v.clone();
        as_nonce["binding_type"] = json!(2);
        assert!(on(Some((&daemon, &browser)), &as_nonce).is_err(), "the signature is not a nonce-only proof");
        let mut unknown = v.clone();
        unknown["binding_type"] = json!(9);
        assert_eq!(on(Some((&daemon, &browser)), &unknown).unwrap_err(), "unknown binding type");
        // Another challenge (nonce) on the same link: refused.
        nonces.insert(PID.to_string(), ([9u8; 32], Instant::now(), receiver));
        assert!(verify_expose(&conn, PID, &v, &nonces, Some(receiver), Some((&daemon, &browser))).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A device with no owner proves its key as a browser does: a
    /// self-certificate, on a proof bound to the link. A nonce-only proof with
    /// it is refused, and it never chains to an owner.
    #[test]
    fn a_device_without_an_owner_proves_its_key_only_on_the_link() {
        let root = std::env::temp_dir().join(format!("fil-id-self-{}-{}", std::process::id(), line!()));
        let key = OverlayKey::new(root.join("overlay.ed25519"));
        let kp = key.keypair().unwrap();
        let cert = DeviceCert::self_certify(&kp, now_secs(), SELF_CERT_TTL_SECS).unwrap();
        assert!(cert.is_self_cert() && cert.verify(now_secs()).is_ok());
        assert_eq!(cert.device_pub, key.public_key_bytes().unwrap());
        let (nonce, receiver) = ([7u8; 32], [8u8; 32]);
        let (a, b) = ("AA:BB", "CC:DD");
        let frame = |binding: u64, msg: Vec<u8>| {
            let mut v = expose_answer(&nonce, &cert, &key.sign(&msg).unwrap());
            v["binding_type"] = json!(binding);
            v
        };
        let linked = frame(3, link_possession_message(&nonce, a, b, &cert, &receiver));
        let proven = check_expose(&linked, &nonce, Some(receiver), Some((b, a))).expect("link-bound");
        assert_eq!(proven.device_pub, cert.device_pub);
        let bare = frame(2, possession_message(&nonce, &cert, &receiver));
        assert_eq!(
            check_expose(&bare, &nonce, Some(receiver), Some((a, b))).unwrap_err(),
            "an identity proof must be bound to this link"
        );
        // Denied: it is no owner's certificate.
        let owner = UserKey::from_seed(&[3u8; 32]).unwrap();
        assert!(cert.verify_chain(&owner.public_key_bytes(), now_secs()).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A transport that keeps what is sent on it, with an optional channel
    /// binding (a direct link's exporter).
    #[derive(Default)]
    struct Capture {
        sent: std::sync::Mutex<Vec<Value>>,
        binding: Option<Vec<u8>>,
    }

    #[async_trait::async_trait]
    impl Transport for Capture {
        async fn send_control(&self, msg: &Value) -> anyhow::Result<()> {
            self.sent.lock().unwrap().push(msg.clone());
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        async fn flush(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            64 * 1024
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn channel_binding(&self) -> Option<Vec<u8>> {
            self.binding.clone()
        }
    }

    impl Capture {
        fn last(&self) -> Value {
            self.sent.lock().unwrap().last().cloned().expect("an answer")
        }
    }

    fn tmp(label: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("fil-id-resp-{label}-{}-{}", std::process::id(), line!()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    const CHALLENGER: [u8; 32] = [8u8; 32];
    const NONCE: [u8; 32] = [7u8; 32];

    fn challenge() -> Value {
        json!({
            "type": "identity-nonce-challenge",
            "nonce": hex::encode(NONCE),
            "receiver_device_pub": hex::encode(CHALLENGER),
            "binding_type": 0x03,
        })
    }

    /// Answer the challenge on a link whose binding is `fps` (or none).
    async fn answer(svc: &IdentityService, fps: Option<(&str, &str)>) -> Value {
        let cap = Arc::new(Capture::default());
        let t: Arc<dyn Transport> = cap.clone();
        svc.respond_to_identity_challenge(&t, &challenge(), fps.map(|(a, b)| (a.to_string(), b.to_string()))).await;
        cap.last()
    }

    const LINK: (&str, &str) = ("SHA-256 AA:01", "SHA-256 BB:02");
    const OTHER_LINK: (&str, &str) = ("SHA-256 AA:01", "SHA-256 CC:03");

    /// A device with no owner proves its key with a self-certificate, bound to
    /// the link; the challenger verifies it on that link and on no other; with
    /// no link binding it says identity-unavailable.
    #[tokio::test]
    async fn an_ownerless_device_proves_its_key_only_on_the_link() {
        let root = tmp("ownerless");
        let svc = service(&root, Arc::new(VecLog::new()));
        let me = OverlayKey::new(root.join("overlay.ed25519")).public_key_bytes().unwrap();
        let v = answer(&svc, Some(LINK)).await;
        assert_eq!(v["type"], "identity-expose");
        assert_eq!(v["binding_type"], 0x03);
        let cert = check_expose(&v, &NONCE, Some(CHALLENGER), Some((LINK.1, LINK.0))).expect("verifies on its link");
        assert!(cert.is_self_cert() && cert.device_pub == me);
        assert_eq!(
            check_expose(&v, &NONCE, Some(CHALLENGER), Some(OTHER_LINK)).unwrap_err(),
            "possession signature does not verify",
            "carried onto another link"
        );
        assert_eq!(answer(&svc, None).await["type"], "identity-unavailable", "no link binding, no proof");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A device with an owner (or a joined certificate) never self-certifies:
    /// it proves its key under that certificate, bound to the link, and says
    /// identity-unavailable where the link has no binding (never a proof bound
    /// only to the challenger's key).
    #[tokio::test]
    async fn an_owned_or_joined_device_proves_under_its_certificate_on_the_link() {
        // Owned: the owner key is on this device.
        let root = tmp("owned");
        let store = DeviceStore::open(&root);
        let owner = UserKey::generate(&store.keystore()).unwrap();
        let svc = service(&root, Arc::new(VecLog::new()));
        let v = answer(&svc, Some(LINK)).await;
        assert_eq!(v["binding_type"], 0x03);
        let cert = check_expose(&v, &NONCE, Some(CHALLENGER), Some(LINK)).unwrap();
        assert!(!cert.is_self_cert());
        assert_eq!(cert.user_pub, owner.public_key_bytes());
        assert!(check_expose(&v, &NONCE, Some(CHALLENGER), Some(OTHER_LINK)).is_err());
        assert_eq!(answer(&svc, None).await["type"], "identity-unavailable");
        let _ = std::fs::remove_dir_all(&root);

        // Joined: a certificate from another owner, no owner key here.
        let root = tmp("joined");
        let store = DeviceStore::open(&root);
        let me = OverlayKey::new(root.join("overlay.ed25519")).public_key_bytes().unwrap();
        let other = tmp("joined-owner");
        let owner = UserKey::generate(&DeviceStore::open(&other).keystore()).unwrap();
        let joined = DeviceCert::certify(&owner, me, now_secs(), 3600).unwrap();
        store.write_local_device_cert_record(&json!({ "name": "test-device", "cert": joined.to_json() })).unwrap();
        let svc = service(&root, Arc::new(VecLog::new()));
        let v = answer(&svc, Some(LINK)).await;
        let cert = check_expose(&v, &NONCE, Some(CHALLENGER), Some(LINK)).unwrap();
        assert!(!cert.is_self_cert(), "a joined device answers under its certificate");
        assert_eq!(cert.user_pub, owner.public_key_bytes());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&other);
    }

    /// A proof bound only to the challenger's key (not the link) is refused,
    /// for an owned certificate too: it could have been made for another link.
    #[tokio::test]
    async fn a_proof_not_bound_to_the_link_is_refused() {
        let root = tmp("unbound");
        let store = DeviceStore::open(&root);
        let _owner = UserKey::generate(&store.keystore()).unwrap();
        let svc = service(&root, Arc::new(VecLog::new()));
        let cert = svc.local_device_cert().unwrap();
        let key = OverlayKey::new(root.join("overlay.ed25519"));
        let mut other = expose_answer(&NONCE, &cert, &key.sign(&possession_message(&NONCE, &cert, &CHALLENGER)).unwrap());
        other["binding_type"] = json!(0x02);
        assert_eq!(
            check_expose(&other, &NONCE, Some(CHALLENGER), Some(LINK)).unwrap_err(),
            "an identity proof must be bound to this link"
        );
        other.as_object_mut().unwrap().remove("binding_type");
        assert!(check_expose(&other, &NONCE, Some(CHALLENGER), Some(LINK)).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A direct link's proof signs its exporter (hashed under its own label),
    /// the same on both ends of one connection; a proof made on one exporter
    /// does not verify on another; a link with neither an exporter nor DTLS
    /// fingerprints has nothing to bind.
    #[tokio::test]
    async fn a_direct_link_s_proof_is_bound_to_its_exporter() {
        let ends = |b: &[u8]| -> Arc<dyn Transport> { Arc::new(Capture { binding: Some(b.to_vec()), ..Default::default() }) };
        let (here, there) = (ends(&[1u8; 32]), ends(&[1u8; 32]));
        let a = crate::conn::transport_proof_fps(Some(&here), None).await.unwrap();
        let b = crate::conn::transport_proof_fps(Some(&there), None).await.unwrap();
        assert_eq!(a, b, "both ends of one connection");
        assert!(a.0.starts_with("EXPORTER ") && a.0 != format!("EXPORTER {}", hex::encode_upper([1u8; 32])), "hashed, not the raw exporter");
        let other = crate::conn::transport_proof_fps(Some(&ends(&[2u8; 32])), None).await.unwrap();
        assert_ne!(a, other);
        let none: Arc<dyn Transport> = Arc::new(Capture::default());
        assert_eq!(crate::conn::transport_proof_fps(Some(&none), None).await, None);

        let root = tmp("exporter");
        let svc = service(&root, Arc::new(VecLog::new()));
        let v = answer(&svc, Some((&a.0, &a.1))).await;
        assert!(check_expose(&v, &NONCE, Some(CHALLENGER), Some((&b.0, &b.1))).is_ok(), "verifies at the other end");
        assert_eq!(
            check_expose(&v, &NONCE, Some(CHALLENGER), Some((&other.0, &other.1))).unwrap_err(),
            "possession signature does not verify",
            "a proof made on one exporter, presented on another link"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A proof holds only on the link it was made on: after the link moves to
    /// another transport it no longer counts as proven (a paired link falls
    /// back to what its pair record infers; any other link has no key until it
    /// proves again).
    #[tokio::test]
    async fn a_moved_link_proves_again() {
        use crate::shell_gate::link_fixture::{link, StoreHost};
        let dir = tmp("moved");
        let host: Arc<dyn crate::host::HostServices> = Arc::new(StoreHost { dir: dir.clone(), me: [5u8; 32] });
        let key = [6u8; 32];
        let on = |b: &[u8]| -> Arc<dyn Transport> { Arc::new(Capture { binding: Some(b.to_vec()), ..Default::default() }) };
        let mut l = link(host, Some(key), None);
        l.transport = Some(on(&[1u8; 32]));
        let proven = crate::conn::exporter_fps(&[1u8; 32]);
        l.identity_proven_fps = Some((proven.clone(), proven));
        assert_eq!(crate::access_gate::peer_device_key(&l), Some(key), "proven on this link");
        l.transport = Some(on(&[2u8; 32]));
        assert_eq!(crate::access_gate::peer_device_key(&l), None, "another transport: prove again");
        l.trusted = true;
        assert_eq!(crate::access_gate::peer_device_key(&l), Some(key), "a paired link keeps what its record infers");
        l.trusted = false;
        // A WebRTC proof (DTLS fingerprints) does not hold once the link rides
        // a direct transport.
        l.identity_proven_fps = Some((LINK.0.into(), LINK.1.into()));
        assert_eq!(crate::access_gate::peer_device_key(&l), None);
        l.transport = Some(Arc::new(Capture::default()));
        assert_eq!(crate::access_gate::peer_device_key(&l), Some(key), "still that WebRTC channel");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A link its pair record authenticates names that record's key: a proof
    /// of another key on it is refused, never swapped in.
    #[test]
    fn a_paired_link_cannot_prove_another_key() {
        use crate::shell_gate::link_fixture::{link, StoreHost};
        let host: Arc<dyn crate::host::HostServices> = Arc::new(StoreHost { dir: std::env::temp_dir(), me: [5u8; 32] });
        let mut l = link(host, Some([6u8; 32]), None);
        l.trusted = true;
        l.identity_binding = BindingStrength::Inferred;
        let cert = |k: [u8; 32]| DeviceCert { device_pub: k, user_pub: k, expires: u64::MAX, issued: 0, sig: [0; 64] };
        assert!(paired_as_another_device(&l, &cert([9u8; 32])), "a different key on a paired link");
        assert!(!paired_as_another_device(&l, &cert([6u8; 32])), "the record's own key");
        l.trusted = false;
        assert!(!paired_as_another_device(&l, &cert([9u8; 32])), "not a paired link: nothing to compare");
        l.trusted = true;
        l.identity_device_pub = None;
        assert!(!paired_as_another_device(&l, &cert([9u8; 32])), "a record with no key yet: the first identity");
    }

    /// The verifier refuses, on a link its pair record authenticates, a valid
    /// link-bound proof of a key other than the record's.
    #[tokio::test]
    async fn the_verifier_refuses_another_key_on_a_paired_link() {
        use crate::shell_gate::link_fixture::{conn_with, link, StoreHost, PID};
        let dir = tmp("paired-verify");
        let other_root = tmp("paired-other");
        let other = OverlayKey::new(other_root.join("overlay.ed25519"));
        let cert = DeviceCert::self_certify(&other.keypair().unwrap(), now_secs(), 3600).unwrap();
        let host: Arc<dyn crate::host::HostServices> = Arc::new(StoreHost { dir: dir.clone(), me: CHALLENGER });
        let mut paired = link(host.clone(), Some([6u8; 32]), None);
        paired.trusted = true;
        paired.identity_binding = BindingStrength::Inferred;
        let (conn, _far) = conn_with(host, paired).await;
        let mut frame = expose_answer(&NONCE, &cert, &other.sign(&link_possession_message(&NONCE, LINK.0, LINK.1, &cert, &CHALLENGER)).unwrap());
        frame["binding_type"] = json!(0x03);
        let mut nonces = HashMap::new();
        nonces.insert(PID.to_string(), (NONCE, Instant::now(), CHALLENGER));
        assert!(check_expose(&frame, &NONCE, Some(CHALLENGER), Some(LINK)).is_ok(), "the proof itself is valid");
        assert_eq!(
            verify_expose(&conn, PID, &frame, &nonces, Some(CHALLENGER), Some(LINK)).unwrap_err(),
            "the certificate names a different device than the one this link's pairing names"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other_root);
    }

    fn service(root: &std::path::Path, log: Arc<VecLog>) -> IdentityService {
        IdentityService::new(
            DeviceStore::open(root),
            OverlayKey::new(root.join("overlay.ed25519")),
            "test-device",
            0,
            log,
        )
    }

    #[test]
    fn a_drop_is_logged_once_per_instance_and_instances_are_isolated() {
        let root = std::env::temp_dir().join(format!("fil-id-{}-{}", std::process::id(), line!()));
        let log = Arc::new(VecLog::new());
        let one = service(&root, log.clone());
        assert!(!one.reject_expose("peer", "malformed nonce"));
        assert!(!one.reject_expose("peer", "malformed nonce"));
        let lines = log.take();
        assert_eq!(
            lines.iter().filter(|(l, _)| *l == Level::Info).count(),
            1,
            "one drop line for the instance, not one per call"
        );
        assert_eq!(
            lines.iter().filter(|(l, _)| *l == Level::Debug).count(),
            2,
            "the per-occurrence debug line is preserved"
        );

        let second_log = Arc::new(VecLog::new());
        let two = service(&root, second_log.clone());
        assert!(!two.reject_expose("peer", "malformed nonce"));
        assert_eq!(
            second_log
                .take()
                .iter()
                .filter(|(l, _)| *l == Level::Info)
                .count(),
            1,
            "a second service has its own drop-once state"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
