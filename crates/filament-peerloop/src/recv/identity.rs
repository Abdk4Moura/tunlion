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

use crate::recv::SendControlBounded;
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
use filament_id::{now_secs, DeviceCert, IntroScope, CERT_TTL_SECS};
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
                if let Err(e) = t.send_control_bounded(&challenge).await {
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
        if let Err(e) = t.send_control_bounded(&challenge).await {
            self.log.say(&format!(
                "l2: identity challenge to {pid} could NOT be sent ({e}); the peer cannot prove until this link carries frames"
            ));
            return false;
        }
        true
    }

    /// Handle a possession-sig identity-expose response sent by a peer after we
    /// challenged it, inline: check it, write the provisional identity record
    /// and mark the link proven. BLOCKING: the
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
        let rec = self.record_exposed_identity(pid, &cert);
        apply_identity_proof(conn, pid, &cert, &rec, self.log.as_ref());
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
    /// record (a tmp write, an fsync and a rename) and read the principal the
    /// device records give the certificate. A proof never writes a key into a
    /// paired device's record: a record gets its key from pairing. BLOCKING.
    pub fn record_exposed_identity(&self, pid: &str, cert: &DeviceCert) -> ExposeRecord {
        let _ = self
            .store
            .store_provisional_identity(&format!("peer-{pid}"), cert);
        let own_user_pub = crate::owner_authority::owner_pub(self.store.root());
        let (principal_kind, not_after, max_offline, last_seen) = self
            .store
            .persisted_principal_for_cert(cert, own_user_pub.as_ref());
        // Is the proven key a recognized sibling (recorded, or on a joined
        // device the access store holds as a member)?
        let recognized = self.store.sibling_recognized(&cert.device_pub, now_secs());
        let (deadline, _clock) =
            effective_principal_deadline(cert.expires, not_after, last_seen, max_offline);
        ExposeRecord {
            principal_kind,
            deadline,
            recognized,
        }
    }

    async fn say_identity_unavailable(t: &Arc<dyn Transport>, nonce_hex: &str) {
        let _ = t
            .send_control_bounded(&json!({ "type": "identity-unavailable", "nonce": nonce_hex }))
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
            match t.send_control_bounded(&payload).await {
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
        match t.send_control_bounded(&payload).await {
            Ok(()) => self.log.debug("identity challenge answered with this device's self-certificate"),
            Err(e) => self.log.say(&format!(
                "l2: identity-expose could NOT be sent ({e}); the challenger will see no proof"
            )),
        }
    }

    /// Ask a peer to renew our certificate, if it is time and we are a fleet
    /// member. Cheap and idempotent.
    pub async fn maybe_request_cert_renewal(&self, conn: &Conn, pid: &str) {
        if crate::owner_authority::owner_pub(self.store.root()).is_some() {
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
                .send_control_bounded(&json!({"type": "identity-cert-renew-request"}))
                .await;
        }
    }

    fn renewal_standing_for(&self, device_pub: &[u8; 32]) -> renewal::Standing {
        let Some(record) = self.store.devices_find_by_device_pub(device_pub) else {
            return renewal::Standing::default();
        };
        let stored = crate::recv::store::record_key(&record);
        renewal::Standing {
            known: true,
            revoked: crate::recv::store::record_is_revoked(&record),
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
        let owner_kp = match crate::owner_authority::load_owner_device_signer(self.store.root()) {
            Ok(kp) => kp,
            Err(e) => {
                self.log.debug(&format!("  cert renewal declined: {e}"));
                return CertRenewal::Refused;
            }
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
                    .and_then(|r| crate::recv::store::record_cert(&r))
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
                let Ok(fresh) = DeviceCert::certify_with(&owner_kp, device_pub, now, ttl) else {
                    self.log.debug("  cert renewal failed: could not sign");
                    return CertRenewal::Unsigned;
                };
                if let Some(record) = self.store.devices_find_by_device_pub(&device_pub) {
                    if let Some(name) = crate::recv::store::record_label(&record) {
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
                let own_user_pub = crate::owner_authority::owner_pub(self.store.root());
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
            .and_then(|local| local["name"].as_str().map(str::to_string))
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
        if crate::owner_authority::owner_pub(self.store.root()).is_some() {
            return None;
        }
        let record = self.store.local_device_cert_record()?;
        if record["ephemeral"].as_bool() != Some(true) {
            return None;
        }
        let device_pub = self.overlay.public_key_bytes().ok()?;
        // Addressed to the owner this device joined, at this moment.
        let owner = DeviceCert::from_json(&record["cert"])?.user_pub;
        let msg = crate::recv::membership::depart_message(&device_pub, &owner, now_secs());
        let sig = self.overlay.sign(msg.as_bytes()).ok()?;
        Some(json!({
            "type": "depart",
            "device_pub": hex::encode(device_pub),
            "msg": msg,
            "sig": hex::encode(sig),
        }))
    }

    pub fn device_cert_revoked(&self, device_pub: &[u8; 32]) -> bool {
        self.store.device_cert_revoked(device_pub, now_secs())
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
        crate::recv::store::ArmedStore::open(self.store.root()).is_armed()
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
    if let (Some(overlay_pub), Ok(owner_kp)) = (
        overlay_pub,
        crate::owner_authority::load_owner_device_signer(store.root()),
    ) {
        if let Ok(cert) = DeviceCert::certify_with(&owner_kp, overlay_pub, now_secs(), CERT_TTL_SECS) {
            return Some(cert);
        }
    }
    if let Ok(kp) = overlay.keypair() {
        if let Ok(cert) = DeviceCert::self_certify(&kp, now_secs(), CERT_TTL_SECS) {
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
    /// device the access store holds as a member).
    pub recognized: bool,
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
    // admitted on, and a link its pairing names by the key that record holds.
    // Checked before anything is stored or changed.
    if let Some(why) = proves_another_device(conn, pid, &cert) {
        return Err(why);
    }
    Ok(cert)
}

/// An identity proof not bound to this link (no binding type, or a nonce-only
/// `0x02`): what a tunlion before link-bound proofs sends.
pub const PROOF_FROM_OLDER: &str =
    "the other side runs an older tunlion and its identity proof is not bound to this link; update it";
/// An identity proof of a binding type this build does not know.
pub const PROOF_FROM_NEWER: &str =
    "the other side runs a newer tunlion and its identity proof is of a kind this one does not know; update tunlion";

/// An identity proof of another form is a version mismatch, not tampering:
/// which side to update, or None for a link-bound (0x03) proof. Pure; the web
/// app words the same case for its side.
pub fn proof_version_mismatch(v: &Value) -> Option<&'static str> {
    match v.get("binding_type").and_then(|b| b.as_u64()) {
        Some(0x03) => None,
        None | Some(0x02) => Some(PROOF_FROM_OLDER),
        Some(_) => Some(PROOF_FROM_NEWER),
    }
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
    if let Some(why) = proof_version_mismatch(v) {
        return Err(why);
    }
    let msg = match v.get("binding_type").and_then(|b| b.as_u64()) {
        Some(0x03) => {
            let Some((ours, theirs)) = link_fps else {
                return Err("a link-bound proof on a link whose fingerprints are not known");
            };
            link_possession_message(&nonce_arr, ours, theirs, &cert, &own_dpub)
        }
        _ => return Err(PROOF_FROM_NEWER),
    };
    if filament_id::verify_possession_sig(&cert.device_pub, &msg, &sig_arr).is_err() {
        return Err("possession signature does not verify");
    }
    if cert.device_pub == own_dpub {
        return Err("reflection: the certificate is this device's own");
    }
    Ok(cert)
}

/// The sender's `--remember` capture: the receiver's key proof `v` is taken
/// only on the link the code ceremony confirmed (`authority_holds`,
/// `Conn::holds_code_authority`), and only when it verifies over that link's
/// binding ([`check_expose`]). Pure.
pub fn check_remember_expose(
    authority_holds: bool,
    v: &Value,
    held_nonce: &[u8; 32],
    own_dpub: Option<[u8; 32]>,
    link_fps: Option<(&str, &str)>,
) -> std::result::Result<DeviceCert, &'static str> {
    if !authority_holds {
        return Err("the proof came on a link the code did not confirm");
    }
    check_expose(v, held_nonce, own_dpub, link_fps)
}

/// Why a proof of `cert` on link `pid` names a different device than the one
/// the link already is, or None when it does not. One link cannot be two
/// devices: a fleet-admitted sibling link is the key it was admitted on, and
/// a link with a verified name is the device key that name's RECORD holds
/// (read from the record, never from the link, whose key an earlier proof
/// may have set). A record that holds no key takes none from a proof.
pub fn proves_another_device(conn: &Conn, pid: &str, cert: &DeviceCert) -> Option<&'static str> {
    if admitted_as_another_device(conn, pid, cert) {
        return Some("the certificate names a different device than the sibling admitted on this link");
    }
    let l = conn.link(pid)?;
    if matches!(l.principal_kind, PrincipalKind::FleetSibling) {
        return None;
    }
    l.verified_name.as_deref()?;
    let secret = l.pair_secret()?;
    let view = conn.store_view();
    match crate::identity::record_device_key(l, secret, view.as_deref()) {
        Some(k) if k == cert.device_pub => None,
        Some(_) => Some("the certificate names a different device than the record this link is paired as"),
        None => Some("this link's paired record holds no certificate; pair again to give it one"),
    }
}

/// The links a device's new daemon incarnation replaces. A device runs one
/// daemon, so when a daemon link proves device key `key` on sid `proven`, any
/// other daemon link holding that key belongs to an earlier incarnation of it
/// (a restart, a new signaling socket): it cannot carry bytes again, yet its
/// transport reads as alive until its heartbeat times out, and the device
/// shows as down for that long. A command process is not a daemon and is left
/// alone. Pure over `(sid, device key, is daemon)`.
pub fn superseded_daemon_links(
    links: &[(String, Option<[u8; 32]>, bool)],
    proven: &str,
    key: &[u8; 32],
) -> Vec<String> {
    let proven_is_daemon = links.iter().any(|(sid, _, daemon)| sid == proven && *daemon);
    if !proven_is_daemon {
        return Vec::new();
    }
    let mut out: Vec<String> = links
        .iter()
        .filter(|(sid, k, daemon)| sid != proven && *daemon && k.as_ref() == Some(key))
        .map(|(sid, _, _)| sid.clone())
        .collect();
    out.sort();
    out
}

/// [`superseded_daemon_links`] with each link's route: (sid, key, daemon,
/// lan). A proof never retires a LAN link of that key, whatever route proved
/// it. Each end proves its links in its own order, so "the earlier one" names
/// a different connection on each end: two daemons that discovered each other
/// dial at once and hold two local links, and a direct link may prove the key
/// a moment after the LAN one. Retiring by that order left the two ends with
/// no link in common, and both died. Which LAN link stays is the LAN duplicate
/// rule's alone (`lan_glue::lan_duplicates_for`, the link the lower key
/// dialed), the one answer both ends compute; a LAN link otherwise ends only
/// with its own liveness. Pure.
pub fn superseded_daemon_links_lan(
    links: &[(String, Option<[u8; 32]>, bool, bool)],
    proven: &str,
    key: &[u8; 32],
) -> Vec<String> {
    let plain: Vec<(String, Option<[u8; 32]>, bool)> = links.iter().map(|(s, k, d, _)| (s.clone(), *k, *d)).collect();
    superseded_daemon_links(&plain, proven, key)
        .into_iter()
        .filter(|old| !links.iter().any(|(sid, _, _, lan)| sid == old && *lan))
        .collect()
}

#[cfg(test)]
mod superseded_daemon_links_tests {
    use super::{superseded_daemon_links, superseded_daemon_links_lan};

    #[test]
    fn a_daemon_proving_a_key_replaces_the_earlier_daemon_links_of_that_key_only() {
        let k = [7u8; 32];
        let other = [8u8; 32];
        let links = vec![
            ("new".to_string(), Some(k), true),
            ("old-daemon".to_string(), Some(k), true),
            ("old-command".to_string(), Some(k), false),
            ("another-device".to_string(), Some(other), true),
            ("unproven".to_string(), None, true),
        ];
        assert_eq!(superseded_daemon_links(&links, "new", &k), ["old-daemon"]);
        // A command process proving the key replaces nothing.
        let cmd = vec![("cmd".to_string(), Some(k), false), ("old".to_string(), Some(k), true)];
        assert!(superseded_daemon_links(&cmd, "cmd", &k).is_empty());
    }

    /// Two local-discovery links that the two daemons dialed at each other
    /// prove the same key in either order on either end. Which one stays is
    /// the LAN duplicate rule's (`lan_duplicates_for`: the one the lower key
    /// dialed, the same answer on both ends); retiring "the earlier one" here
    /// kept a different connection on each end, and both died (the pty-resume
    /// V1 setup after a stopped daemon re-linked).
    #[test]
    fn a_lan_link_never_supersedes_another_lan_link_of_the_same_key() {
        let k = [7u8; 32];
        let links = vec![
            ("lan-new".to_string(), Some(k), true, true),
            ("lan-old".to_string(), Some(k), true, true),
            ("wan-old".to_string(), Some(k), true, false),
        ];
        assert_eq!(superseded_daemon_links_lan(&links, "lan-new", &k), ["wan-old"]);
    }

    /// A link of any other route proving the key does not retire a LAN link
    /// either: the far end keeps that LAN link (its duplicate rule chose it),
    /// so retiring it here left the two ends holding no link in common. Seen
    /// in exec gate R: boxb retired its LAN link when a direct link proved
    /// boxa's key a moment later, boxa kept it, and the exec placed on it died.
    #[test]
    fn a_link_of_another_route_never_supersedes_a_lan_link() {
        let k = [7u8; 32];
        let links = vec![
            ("wan-new".to_string(), Some(k), true, false),
            ("lan-old".to_string(), Some(k), true, true),
            ("wan-old".to_string(), Some(k), true, false),
        ];
        assert_eq!(superseded_daemon_links_lan(&links, "wan-new", &k), ["wan-old"]);
    }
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
/// so. Decided against the link's state as it is now, before it is
/// overwritten. No store access.
pub fn apply_identity_proof(
    conn: &mut Conn,
    pid: &str,
    cert: &DeviceCert,
    rec: &ExposeRecord,
    log: &dyn LogSink,
) {
    if let Some(l) = conn.link_mut(pid) {
        mark_link_proven(l, cert, rec);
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
}

/// The link half of [`apply_identity_proof`]: the link is proven by `cert`,
/// with the principal `rec` found. Decided against the link's state as it is
/// now, before it is overwritten. No store access.
pub fn mark_link_proven(l: &mut crate::conn::Link, cert: &DeviceCert, rec: &ExposeRecord) {
    {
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

    /// A proof of another version is named as such (which side to update),
    /// never as tampering, and only a link-bound proof is checked further.
    #[test]
    fn another_versions_proof_says_which_side_to_update() {
        assert_eq!(proof_version_mismatch(&serde_json::json!({"type":"identity-expose"})), Some(PROOF_FROM_OLDER));
        assert_eq!(proof_version_mismatch(&serde_json::json!({"binding_type": 2})), Some(PROOF_FROM_OLDER));
        assert_eq!(proof_version_mismatch(&serde_json::json!({"binding_type": 9})), Some(PROOF_FROM_NEWER));
        assert_eq!(proof_version_mismatch(&serde_json::json!({"binding_type": 3})), None);
        assert!(PROOF_FROM_OLDER.contains("older tunlion") && PROOF_FROM_NEWER.contains("newer tunlion"));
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
        // A link no pairing names: the proof alone binds the key to it.
        let mut unnamed = link(host.clone(), None, None);
        unnamed.verified_name = None;
        let (conn, _far) = conn_with(host, unnamed).await;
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
        assert_eq!(on(Some((&daemon, &browser)), &unknown).unwrap_err(), PROOF_FROM_NEWER);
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
        let key = OverlayKey::new(root.join(crate::recv::store::OVERLAY_KEY_FILE));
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
            PROOF_FROM_OLDER
        );
        // Denied: it is no owner's certificate.
        use ring::signature::KeyPair;
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[3u8; 32]).unwrap();
        assert!(cert.verify_chain(&owner.public_key().as_ref().try_into().unwrap(), now_secs()).is_err());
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
        let me = OverlayKey::new(root.join(crate::recv::store::OVERLAY_KEY_FILE)).public_key_bytes().unwrap();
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

    /// The sender's remember capture takes a proof only from the link the
    /// code ceremony confirmed: the same valid answer on a link without code
    /// authority is refused, and on that link it is still checked against
    /// the link's binding.
    #[tokio::test]
    async fn a_remember_takes_a_proof_only_from_the_code_confirmed_link() {
        let root = tmp("remember-authority");
        let svc = service(&root, Arc::new(VecLog::new()));
        let me = OverlayKey::new(root.join(crate::recv::store::OVERLAY_KEY_FILE)).public_key_bytes().unwrap();
        let v = answer(&svc, Some(LINK)).await;
        let cert = check_remember_expose(true, &v, &NONCE, Some(CHALLENGER), Some(LINK)).expect("the confirmed link");
        assert_eq!(cert.device_pub, me);
        assert_eq!(
            check_remember_expose(false, &v, &NONCE, Some(CHALLENGER), Some(LINK)).unwrap_err(),
            "the proof came on a link the code did not confirm",
        );
        assert!(check_remember_expose(true, &v, &NONCE, Some(CHALLENGER), Some(OTHER_LINK)).is_err(), "another binding");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A device with an owner (or a joined certificate) never self-certifies:
    /// it proves its key under that certificate, bound to the link, and says
    /// identity-unavailable where the link has no binding (never a proof bound
    /// only to the challenger's key).
    fn write_owner_genesis(root: &std::path::Path) -> ring::signature::Ed25519KeyPair {
        use ring::signature::KeyPair;
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
        let phrase_sk = phrase.signing_key();
        let phrase_pk = phrase_sk.public_key();
        let cred = tunlion_objects::Credential {
            kind: tunlion_objects::CredKind::Phrase,
            key: phrase_pk.clone(),
            label: "recovery phrase".into(),
            held_on: None,
        };
        let obj = tunlion_objects::Object::Genesis { cred };
        let signed = tunlion_objects::Signed::sign(obj, phrase_pk.clone(), |m| phrase_sk.sign(m).to_vec());
        let mut ps = crate::access_store::PersistentAccessStore::open(root).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&phrase_pk)).unwrap();
        ps.insert_signed(&signed).unwrap();
        let self_dev = OverlayKey::new(root.join(crate::recv::store::OVERLAY_KEY_FILE)).public_key_bytes().unwrap();
        let mesh_obj = tunlion_objects::Object::Mesh { window: 3600, until: None };
        ps.insert_signed(&tunlion_objects::Signed::sign(mesh_obj, phrase_pk.clone(), |m| phrase_sk.sign(m).to_vec())).unwrap();
        let enrol_obj = tunlion_objects::Object::Enrol { device: self_dev, until: None, name: None };
        ps.insert_signed(&tunlion_objects::Signed::sign(enrol_obj, phrase_pk.clone(), |m| phrase_sk.sign(m).to_vec())).unwrap();
        let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        let pk = tunlion_objects::PublicKey::ed25519(pub_bytes);
        let dev_cred = tunlion_objects::Credential {
            kind: tunlion_objects::CredKind::Device,
            key: pk,
            label: "owner-device".into(),
            held_on: Some(self_dev),
        };
        let add_obj = tunlion_objects::Object::CredAdd { cred: dev_cred };
        let add_signed = tunlion_objects::Signed::sign(add_obj, phrase_pk, |m| phrase_sk.sign(m).to_vec());
        ps.insert_signed(&add_signed).unwrap();
        ps.mark_setup_complete_and_activate(&self_dev).unwrap();
        std::fs::write(root.join("access").join("owner-device.pkcs8"), doc.as_ref()).unwrap();
        kp
    }

    #[tokio::test]
    async fn an_owned_or_joined_device_proves_under_its_certificate_on_the_link() {
        use ring::signature::KeyPair;
        // Owned: the owner key is on this device.
        let root = tmp("owned");
        let _store = DeviceStore::open(&root);
        let owner = write_owner_genesis(&root);
        let svc = service(&root, Arc::new(VecLog::new()));
        let v = answer(&svc, Some(LINK)).await;
        assert_eq!(v["binding_type"], 0x03);
        let cert = check_expose(&v, &NONCE, Some(CHALLENGER), Some(LINK)).unwrap();
        assert!(!cert.is_self_cert());
        let expected: [u8; 32] = owner.public_key().as_ref().try_into().unwrap();
        assert_eq!(cert.user_pub, expected);
        assert!(check_expose(&v, &NONCE, Some(CHALLENGER), Some(OTHER_LINK)).is_err());
        assert_eq!(answer(&svc, None).await["type"], "identity-unavailable");
        let _ = std::fs::remove_dir_all(&root);

        // Joined: a certificate from another owner, no owner key here.
        let root = tmp("joined");
        let store = DeviceStore::open(&root);
        let me = OverlayKey::new(root.join(crate::recv::store::OVERLAY_KEY_FILE)).public_key_bytes().unwrap();
        let other = tmp("joined-owner");
        let owner = write_owner_genesis(&other);
        let joined = DeviceCert::certify_with(&owner, me, now_secs(), 3600).unwrap();
        store.write_local_device_cert_record(&json!({ "name": "test-device", "cert": joined.to_json() })).unwrap();
        let svc = service(&root, Arc::new(VecLog::new()));
        let v = answer(&svc, Some(LINK)).await;
        let cert = check_expose(&v, &NONCE, Some(CHALLENGER), Some(LINK)).unwrap();
        assert!(!cert.is_self_cert(), "a joined device answers under its certificate");
        let expected: [u8; 32] = owner.public_key().as_ref().try_into().unwrap();
        assert_eq!(cert.user_pub, expected);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&other);
    }

    /// A proof bound only to the challenger's key (not the link) is refused,
    /// for an owned certificate too: it could have been made for another link.
    #[tokio::test]
    async fn a_proof_not_bound_to_the_link_is_refused() {
        let root = tmp("unbound");
        let _store = DeviceStore::open(&root);
        let _owner = write_owner_genesis(&root);
        let svc = service(&root, Arc::new(VecLog::new()));
        let cert = svc.local_device_cert().unwrap();
        let key = OverlayKey::new(root.join(crate::recv::store::OVERLAY_KEY_FILE));
        let mut other = expose_answer(&NONCE, &cert, &key.sign(&possession_message(&NONCE, &cert, &CHALLENGER)).unwrap());
        other["binding_type"] = json!(0x02);
        assert_eq!(
            check_expose(&other, &NONCE, Some(CHALLENGER), Some(LINK)).unwrap_err(),
            PROOF_FROM_OLDER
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

    // The record decides the key (merged from #1013, on link-bound proofs).
    // Each instance has its own device store; the link under test is
    // `link_fixture::PID`, its paired record `NAME`.
    mod record_keyed {
        use super::*;
        use crate::host::{HostServices, NoHost};
        use crate::shell_gate::link_fixture::{conn_with, link, PID};
        use ring::signature::{Ed25519KeyPair, KeyPair};

        const NAME: &str = "laptop";
        const LINK: (&str, &str) = ("SHA-256 AA:01", "SHA-256 BB:02");

        /// A device key and its certificate from `owner`.
        fn device(seed: u8, owner: &ring::signature::Ed25519KeyPair) -> (Ed25519KeyPair, DeviceCert) {
            let kp = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
            let mut dpub = [0u8; 32];
            dpub.copy_from_slice(kp.public_key().as_ref());
            let cert = DeviceCert::certify_with(owner, dpub, now_secs(), 3600).unwrap();
            (kp, cert)
        }

        /// `dev`'s link-bound answer to the challenge `nonce` from `receiver`.
        fn answer(dev: &(Ed25519KeyPair, DeviceCert), nonce: &[u8; 32], receiver: &[u8; 32]) -> Value {
            let msg = link_possession_message(nonce, LINK.0, LINK.1, &dev.1, receiver);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(dev.0.sign(&msg).as_ref());
            expose_answer(nonce, &dev.1, &sig)
        }

        /// This device: its device records (a real store), its key, and the
        /// access store a gate decides from.
        struct RecordHost {
            records: DeviceStore,
            access: std::path::PathBuf,
            me: [u8; 32],
        }

        impl HostServices for RecordHost {
            fn settings_get_str(&self, key: &str) -> Option<String> { NoHost.settings_get_str(key) }
            fn pairings(&self) -> Vec<crate::recv::store::Pairing> { self.records.pairings() }
            fn cert_for_key(&self, key: &[u8; 32]) -> Option<DeviceCert> { self.records.cert_for_key(key) }
            fn pairing_proves_key(&self, key: &[u8; 32]) -> bool { self.records.pairing_proves_key(key) }
            fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool { NoHost.is_self_uid(a, b) }
            fn rejoin_unwarned(&self) -> std::time::Duration { NoHost.rejoin_unwarned() }
            fn relay_banner(&self) -> String { NoHost.relay_banner() }
            fn relay_forbidden(&self) -> bool { NoHost.relay_forbidden() }
            fn channel_of(&self, secret: &str) -> String { NoHost.channel_of(secret) }
            fn fleet_rv_present(&self) -> bool { false }
            fn config_dir(&self) -> std::path::PathBuf { self.access.clone() }
            fn device_pubkey_bytes(&self) -> Option<[u8; 32]> { Some(self.me) }
            fn now_secs(&self) -> u64 { crate::access_store::now_utc_secs() }
        }

        /// One instance on its own store: the identity service, and the store
        /// holding the paired record `NAME` (with `record_cert`, or none).
        struct Rig {
            root: std::path::PathBuf,
            svc: IdentityService,
            me: [u8; 32],
            mesh: crate::access_gate::test_store::TestMesh,
            /// The access store the gate decides from.
            access: std::path::PathBuf,
        }

        impl Rig {
            fn new(tag: u32, record_cert: Option<&DeviceCert>) -> Self {
                let root = std::env::temp_dir().join(format!("fil-id-rec-{}-{}", std::process::id(), tag));
                let _ = std::fs::remove_dir_all(&root);
                std::fs::create_dir_all(&root).unwrap();
                let svc = service(&root, Arc::new(VecLog::new()));
                let secret = "ab".repeat(32);
                match record_cert {
                    Some(c) => {
                        svc.store()
                            .devices_upsert_atomic(NAME, Some(&secret), Some(c), None, None, None, None, false)
                            .unwrap();
                    }
                    None => {
                        svc.store().devices_store_new(NAME, &secret, None).unwrap();
                    }
                }
                let me = svc.overlay.public_key_bytes().unwrap();
                let mesh = crate::access_gate::test_store::TestMesh::new(me, &[]);
                let access = mesh.dir.clone();
                Rig { root, svc, me, mesh, access }
            }

            /// An instance whose record `NAME` a `receive --remember`
            /// ceremony stored, with the certificate that ceremony proved
            /// (`remember_received`), and whose access store holds the
            /// introduction it made.
            fn remembered(tag: u32, ceremony: &DeviceCert) -> Self {
                let root = std::env::temp_dir().join(format!("fil-id-rem-{}-{}", std::process::id(), tag));
                let _ = std::fs::remove_dir_all(&root);
                std::fs::create_dir_all(&root).unwrap();
                let svc = service(&root, Arc::new(VecLog::new()));
                let me = svc.overlay.public_key_bytes().unwrap();
                let (stored, _) = crate::recv::remember::remember_received(
                    svc.store(),
                    &root,
                    NAME,
                    &"ab".repeat(32),
                    Some(ceremony),
                    crate::access_store::now_utc_secs(),
                )
                .unwrap();
                assert_eq!(stored, NAME);
                let mesh = crate::access_gate::test_store::TestMesh::new(me, &[]);
                let access = root.clone();
                Rig { root, svc, me, mesh, access }
            }

            /// A fresh link `PID` on this instance: no pair proof yet, no
            /// name, no identity, reading its records from this store.
            async fn link(&self) -> (Conn, tokio::net::TcpStream) {
                let host: Arc<dyn HostServices> = Arc::new(RecordHost {
                    records: DeviceStore::open(&self.root),
                    access: self.access.clone(),
                    me: self.me,
                });
                let mut l = link(host.clone(), None, None);
                l.name = NAME.to_string();
                l.verified_name = None;
                l.identity_binding = BindingStrength::None;
                l.identity_state = IdentityState::Pending;
                l.identity_cert_expires = None;
                conn_with(host, l).await
            }

            /// The pair proof for `NAME` verified on link `PID`, through the
            /// function `on_pair_proof` calls.
            fn pair_proof(conn: &mut Conn) {
                let l = conn.link_mut(PID).unwrap();
                crate::identity::admit_pair_proof(l, NAME, &"ab".repeat(32), None);
            }

            /// Handle `dev`'s answer to a fresh challenge on link `PID`.
            fn prove(&self, conn: &mut Conn, dev: &(Ed25519KeyPair, DeviceCert)) -> bool {
                let nonce = [3u8; 32];
                let mut nonces = HashMap::from([(PID.to_string(), (nonce, Instant::now(), self.me))]);
                self.svc.handle_identity_expose(conn, PID, &answer(dev, &nonce, &self.me), &mut nonces, Some(LINK))
            }
        }

        impl Drop for Rig {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.root);
                let _ = std::fs::remove_dir_all(&self.mesh.dir);
            }
        }

        fn proven_as(conn: &Conn) -> Option<[u8; 32]> {
            conn.link(PID)
                .filter(|l| l.identity_binding == BindingStrength::Proven)
                .and_then(|l| l.identity_device_pub)
        }

        #[tokio::test]
        async fn a_named_link_is_proven_only_by_the_key_its_record_holds() {
            let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
            let paired = device(10, &owner);
            let other = device(11, &owner);
            let rig = Rig::new(line!(), Some(&paired.1));
            let (mut conn, _far) = rig.link().await;
            Rig::pair_proof(&mut conn);
            // Denied: a valid link-bound proof of another key, same owner.
            assert!(!rig.prove(&mut conn, &other), "another key on a named link");
            assert_ne!(proven_as(&conn), Some(other.1.device_pub));
            // Allowed: the record's own key.
            assert!(rig.prove(&mut conn, &paired), "the record's own key");
            assert_eq!(proven_as(&conn), Some(paired.1.device_pub));
        }

        /// The record is read at each proof, never the key the link carries:
        /// once the record holds another key (paired again), a proof of the
        /// key the link was named with is refused and the record's new key
        /// proves.
        #[tokio::test]
        async fn a_proof_is_checked_against_the_record_as_it_is_now() {
            let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
            let before = device(22, &owner);
            let now = device(23, &owner);
            let rig = Rig::new(line!(), Some(&before.1));
            let (mut conn, _far) = rig.link().await;
            Rig::pair_proof(&mut conn);
            assert_eq!(conn.link(PID).unwrap().identity_device_pub, Some(before.1.device_pub));
            rig.svc
                .store()
                .devices_upsert_atomic(NAME, None, Some(&now.1), None, None, None, None, true)
                .unwrap();
            assert!(!rig.prove(&mut conn, &before), "the key the link was named with, after the record moved on");
            assert_ne!(proven_as(&conn), Some(before.1.device_pub));
            assert!(rig.prove(&mut conn, &now), "the record's key now");
            assert_eq!(proven_as(&conn), Some(now.1.device_pub));
        }

        #[tokio::test]
        async fn a_named_link_whose_record_holds_no_key_takes_none_from_a_proof() {
            let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
            let any = device(12, &owner);
            let rig = Rig::new(line!(), None);
            let (mut conn, _far) = rig.link().await;
            Rig::pair_proof(&mut conn);
            assert!(!rig.prove(&mut conn, &any), "a key from a proof on a certless named link");
            assert_eq!(conn.link(PID).unwrap().identity_device_pub, None);
        }

        /// A proof answered BEFORE the pair proof names the link does not
        /// survive the naming: the link then carries the record's key (or
        /// none), and a later answer for the earlier key is refused.
        #[tokio::test]
        async fn a_key_proven_before_the_name_does_not_outlive_the_naming() {
            let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
            let paired = device(16, &owner);
            let other = device(17, &owner);
            for record in [Some(&paired.1), None] {
                let rig = Rig::new(line!() * 10 + record.is_some() as u32, record);
                let (mut conn, _far) = rig.link().await;
                assert!(rig.prove(&mut conn, &other), "an unnamed link proves");
                assert_eq!(proven_as(&conn), Some(other.1.device_pub));
                Rig::pair_proof(&mut conn);
                let l = conn.link(PID).unwrap();
                assert_eq!(l.identity_device_pub, record.map(|c| c.device_pub), "the record decides the key");
                assert_ne!(proven_as(&conn), Some(other.1.device_pub));
                assert!(!rig.prove(&mut conn, &other), "the earlier key, answered again after the name");
                assert_ne!(proven_as(&conn), Some(other.1.device_pub));
            }
            // An honest device that answered before its pair proof keeps Proven.
            let rig = Rig::new(line!(), Some(&paired.1));
            let (mut conn, _far) = rig.link().await;
            assert!(rig.prove(&mut conn, &paired));
            Rig::pair_proof(&mut conn);
            assert_eq!(proven_as(&conn), Some(paired.1.device_pub));
        }

        /// Allowed arms that must keep proving: a link no pairing names (a
        /// code peer, a browser), and a fleet sibling on the key it was
        /// admitted on.
        #[tokio::test]
        async fn an_unnamed_link_and_an_admitted_sibling_still_prove() {
            let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
            let peer = device(13, &owner);
            let sib = device(14, &owner);
            let rig = Rig::new(line!(), None);
            let (mut conn, _far) = rig.link().await;
            assert!(rig.prove(&mut conn, &peer), "a code peer proves");
            assert_eq!(proven_as(&conn), Some(peer.1.device_pub));

            let (mut conn, _far) = rig.link().await;
            {
                let l = conn.link_mut(PID).unwrap();
                l.admit_fleet(owner.public_key().as_ref().try_into().unwrap(), sib.1.device_pub, sib.1.expires);
                l.verified_name = Some(NAME.to_string());
            }
            assert!(!rig.prove(&mut conn, &peer), "another key on an admitted sibling link");
            assert!(rig.prove(&mut conn, &sib), "an admitted sibling proves");
            assert_eq!(proven_as(&conn), Some(sib.1.device_pub));
        }

        /// A proof on a link nothing else authenticates binds its key, and
        /// the key gets only what the owner-signed access objects give it: a
        /// certificate from this device's own owner is no standing. The same
        /// proven key, once the owner enrols and grants it, is allowed. The
        /// engine reads no certificate, so no proof yields a same-owner
        /// default.
        #[tokio::test]
        async fn a_proof_alone_gets_no_same_owner_default() {
            let root = std::env::temp_dir().join(format!("fil-id-rec-owner-{}-{}", std::process::id(), line!()));
            let _ = std::fs::remove_dir_all(&root);
            let rig = Rig::new(line!(), None);
            // This device's own owner key certifies the peer.
            let owner = write_owner_genesis(rig.svc.store().root());
            let peer = device(18, &owner);
            let shell = |conn: &Conn| crate::shell_gate::shell_gate(conn, PID);
            let files = |conn: &Conn| {
                crate::access_gate::decide_for(
                    conn.host.as_ref(),
                    conn.access_cache(),
                    conn.authenticated_device_key(PID),
                    &crate::access_gate::use_ask(tunlion_access::Verb::Files),
                )
            };

            // Denied: an unnamed, unadmitted link proven as a key its owner
            // certified, with nothing in the access store for it.
            let (mut conn, _far) = rig.link().await;
            assert!(rig.prove(&mut conn, &peer));
            assert_eq!(proven_as(&conn), Some(peer.1.device_pub), "the key is still bound");
            assert_eq!(conn.authenticated_device_key(PID), Some(peer.1.device_pub));
            let v = files(&conn);
            assert!(!v.allowed, "a proof alone took a default: {:?}", v.reason);
            assert_eq!(v.reason, tunlion_access::Reason::NoChain);
            assert!(!shell(&conn).allowed(), "a proof alone opened the shell");

            // Allowed: the owner enrols the key and grants it.
            rig.mesh.owner(tunlion_objects::Object::Enrol { device: peer.1.device_pub, until: None, name: None });
            rig.mesh.grant(peer.1.device_pub, tunlion_objects::Verb::Files);
            assert!(files(&conn).allowed, "an enrolled, granted key on a proven link");
            let _ = std::fs::remove_dir_all(&root);
        }

        /// A `--remember` record holds the key its ceremony proved. On a
        /// later link named by that record, the same key is keyed from the
        /// record, proves, and its file is admitted; a valid proof of another
        /// key on that link is refused and admits nothing.
        #[tokio::test]
        async fn a_remembered_record_keys_its_next_link_and_refuses_another_key() {
            let ceremony = device(20, &ring::signature::Ed25519KeyPair::from_seed_unchecked(&[2u8; 32]).unwrap());
            let impostor = device(21, &ring::signature::Ed25519KeyPair::from_seed_unchecked(&[2u8; 32]).unwrap());
            let rig = Rig::remembered(line!(), &ceremony.1);
            let files = |conn: &Conn| {
                crate::access_gate::decide_for(
                    conn.host.as_ref(),
                    conn.access_cache(),
                    conn.authenticated_device_key(PID),
                    &crate::access_gate::use_ask(tunlion_access::Verb::Files),
                )
            };

            // Allowed: the next link, named by the record, is keyed from it
            // before any proof, proves the same key, and the file is admitted.
            let (mut conn, _far) = rig.link().await;
            Rig::pair_proof(&mut conn);
            assert_eq!(conn.link(PID).unwrap().identity_device_pub, Some(ceremony.1.device_pub), "keyed from the record");
            assert!(files(&conn).allowed, "the remembered key's file, inferred from the record");
            assert!(rig.prove(&mut conn, &ceremony), "the ceremony's key proves");
            assert_eq!(proven_as(&conn), Some(ceremony.1.device_pub));
            let v = files(&conn);
            assert!(v.allowed, "the remembered key's file: {:?}", v.reason);

            // Denied: another key, validly proven on such a link.
            let (mut conn, _far) = rig.link().await;
            Rig::pair_proof(&mut conn);
            assert!(!rig.prove(&mut conn, &impostor), "another key on a remembered link");
            assert_ne!(proven_as(&conn), Some(impostor.1.device_pub));
            assert_ne!(conn.authenticated_device_key(PID), Some(impostor.1.device_pub));
            assert!(!crate::access_gate::decide_for(
                conn.host.as_ref(),
                conn.access_cache(),
                Some(impostor.1.device_pub),
                &crate::access_gate::use_ask(tunlion_access::Verb::Files),
            )
            .allowed, "the impostor's key holds nothing here");
        }

        /// A proof never writes a key into a paired device's record: a
        /// record paired with no certificate still has none after a proof is
        /// handled, and the link is not proven as the key the proof named.
        #[tokio::test]
        async fn a_proof_pins_nothing_onto_a_certless_record() {
            let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
            let other = device(15, &owner);
            let rig = Rig::new(line!(), None);
            // Named first, then unnamed: neither writes the record.
            let (mut conn, _far) = rig.link().await;
            Rig::pair_proof(&mut conn);
            rig.prove(&mut conn, &other);
            assert!(rig.svc.store().device_cert_for(NAME).is_none(), "a certificate was pinned onto the record");
            assert_eq!(proven_as(&conn), None, "the named link took the proof's key");
            let (mut conn, _far) = rig.link().await;
            assert!(rig.prove(&mut conn, &other));
            assert!(rig.svc.store().device_cert_for(NAME).is_none(), "recording a proof pinned a certificate");
        }
    }

    fn service(root: &std::path::Path, log: Arc<VecLog>) -> IdentityService {
        IdentityService::new(
            DeviceStore::open(root),
            OverlayKey::new(root.join(crate::recv::store::OVERLAY_KEY_FILE)),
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
