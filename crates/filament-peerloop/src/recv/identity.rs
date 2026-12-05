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
        self.note_drop(pid, why);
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
                    "receiver_device_pub": hex::encode(own_dpub)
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
            "receiver_device_pub": hex::encode(recv_dpub)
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
    ) -> bool {
        let Some(cert) = self.verify_identity_expose(conn, pid, v, identity_nonces) else {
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
    ) -> Option<DeviceCert> {
        let own_dpub = self.overlay.public_key_bytes().ok();
        match verify_expose(conn, pid, v, identity_nonces, own_dpub) {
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
        let own_user_pub = self.store.owner_pub_from_keystore();
        let (principal_kind, not_after, max_offline, last_seen) = self
            .store
            .persisted_principal_for_cert(cert, own_user_pub.as_ref());
        // Is the proven key a recognized sibling (recorded, or on a joined
        // device listed by the owner's roster)?
        let recognized = self.store.sibling_recognized(&cert.device_pub);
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
            .send_control(&json!({ "type": "identity-unavailable", "nonce": nonce_hex }))
            .await;
    }

    /// Answer a challenge addressed to us, proving device-key possession.
    pub async fn respond_to_identity_challenge(&self, t: &Arc<dyn Transport>, v: &Value) {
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
            let msg =
                "identity challenge NOT answered: this device holds no certificate for its own key";
            if self.store.has_identity() {
                self.log.say(msg);
            } else {
                self.log.debug(msg);
            }
            Self::say_identity_unavailable(t, nonce_hex).await;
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
        let msg = possession_message(&nonce_arr, &local_cert, &recv_dpub_arr);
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
}

/// Check an identity-expose against the challenge held for link `pid`: the
/// certificate it proves, or why it is dropped. `own_dpub` is this device's
/// key (None when it has none). Pure: reads the held nonce and the link,
/// writes nothing.
pub fn verify_expose(
    conn: &Conn,
    pid: &str,
    v: &Value,
    identity_nonces: &HashMap<String, ([u8; 32], Instant, [u8; 32])>,
    own_dpub: Option<[u8; 32]>,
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
    let Some((held_nonce, _ts, _held_recv_dpub)) = identity_nonces.get(pid) else {
        return Err("no challenge is held for this link (proof arrived on a different link?)");
    };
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
    let msg = possession_message(&nonce_arr, &cert, &own_dpub);
    if filament_id::verify_possession_sig(&cert.device_pub, &msg, &sig_arr).is_err() {
        return Err("possession signature does not verify");
    }
    if cert.device_pub == own_dpub {
        return Err("reflection: the certificate is this device's own");
    }
    // A fleet-admitted sibling link may only be proven by the key it was
    // admitted on, and a link its pairing names by the key that record holds.
    // Checked before anything is stored or changed.
    if let Some(why) = proves_another_device(conn, pid, &cert) {
        return Err(why);
    }
    Ok(cert)
}

/// Why a proof of `cert` on link `pid` names a different device than the one
/// the link already is, or None when it does not. One link cannot be two
/// devices: a fleet-admitted sibling link is the key it was admitted on, and
/// a link with a verified name is the device key that name's record holds
/// (resolved onto the link from the record). A record that holds no key takes
/// none from a proof.
pub fn proves_another_device(conn: &Conn, pid: &str, cert: &DeviceCert) -> Option<&'static str> {
    if admitted_as_another_device(conn, pid, cert) {
        return Some("the certificate names a different device than the sibling admitted on this link");
    }
    let l = conn.link(pid)?;
    if l.verified_name.is_none() {
        return None;
    }
    match l.identity_device_pub {
        Some(k) if k == cert.device_pub => None,
        Some(_) => Some("the certificate names a different device than the record this link is paired as"),
        None => Some("the record this link is paired as holds no device key"),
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

/// The `identity-expose` answer to a challenge with `nonce`: our certificate
/// and the possession signature over [`possession_message`].
pub fn expose_answer(nonce: &[u8; 32], cert: &DeviceCert, sig: &[u8; 64]) -> Value {
    json!({
        "type": "identity-expose",
        "v": 2,
        "binding_type": 0x02,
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

    use crate::shell_gate::pair_fixture::{pair_conn, PairHost, NAME, PID};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    /// A device key and its owner-signed certificate.
    fn device(seed: u8, owner: &UserKey) -> (Ed25519KeyPair, DeviceCert) {
        let kp = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let mut dpub = [0u8; 32];
        dpub.copy_from_slice(kp.public_key().as_ref());
        let cert = DeviceCert::certify(owner, dpub, now_secs(), 3600).unwrap();
        (kp, cert)
    }

    /// `device`'s answer to the challenge `nonce` from the device `receiver`.
    fn answer(dev: &(Ed25519KeyPair, DeviceCert), nonce: &[u8; 32], receiver: &[u8; 32]) -> Value {
        let msg = possession_message(nonce, &dev.1, receiver);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(dev.0.sign(&msg).as_ref());
        expose_answer(nonce, &dev.1, &sig)
    }

    type Nonces = HashMap<String, ([u8; 32], Instant, [u8; 32])>;

    fn held(nonce: [u8; 32], me: [u8; 32]) -> Nonces {
        HashMap::from([(PID.to_string(), (nonce, Instant::now(), me))])
    }

    /// The pair link `PID`, named `NAME` by its pair secret, with the key
    /// identity resolution read from that record (`record_key`; None for a
    /// record that holds none).
    async fn named_link(record_key: Option<[u8; 32]>) -> (Conn, tokio::net::TcpStream) {
        let (mut conn, far) = pair_conn(Arc::new(PairHost::default())).await;
        let l = conn.link_mut(PID).unwrap();
        l.identity_device_pub = record_key;
        l.identity_user_pub = None;
        l.identity_binding = if record_key.is_some() {
            BindingStrength::Inferred
        } else {
            BindingStrength::None
        };
        l.principal_kind = PrincipalKind::OwnerDevice;
        (conn, far)
    }

    #[tokio::test]
    async fn a_named_link_is_proven_only_by_the_key_its_record_holds() {
        let owner = UserKey::from_seed(&[1u8; 32]).unwrap();
        let me = [7u8; 32];
        let nonce = [3u8; 32];
        let paired = device(10, &owner);
        let other = device(11, &owner);
        let (conn, _far) = named_link(Some(paired.1.device_pub)).await;
        let nonces = held(nonce, me);
        // Allowed: the record's own key.
        let ok = verify_expose(&conn, PID, &answer(&paired, &nonce, &me), &nonces, Some(me));
        assert_eq!(ok.map(|c| c.device_pub), Ok(paired.1.device_pub));
        // Denied: a valid proof of another key, same owner, on this link.
        let swap = verify_expose(&conn, PID, &answer(&other, &nonce, &me), &nonces, Some(me));
        assert!(swap.is_err(), "another key on a named link: {:?}", swap.map(|c| c.device_pub));
    }

    #[tokio::test]
    async fn a_named_link_whose_record_holds_no_key_takes_none_from_a_proof() {
        let owner = UserKey::from_seed(&[1u8; 32]).unwrap();
        let me = [7u8; 32];
        let nonce = [3u8; 32];
        let any = device(12, &owner);
        let (conn, _far) = named_link(None).await;
        let res = verify_expose(&conn, PID, &answer(&any, &nonce, &me), &held(nonce, me), Some(me));
        assert!(res.is_err(), "a key from a proof on a certless named link: {:?}", res.map(|c| c.device_pub));
    }

    /// Allowed arms that must keep proving: a link no pairing names (a code
    /// peer), and a fleet sibling on the key it was admitted on.
    #[tokio::test]
    async fn an_unnamed_link_and_an_admitted_sibling_still_prove() {
        let owner = UserKey::from_seed(&[1u8; 32]).unwrap();
        let me = [7u8; 32];
        let nonce = [3u8; 32];
        let peer = device(13, &owner);
        let (mut conn, _far) = named_link(None).await;
        {
            let l = conn.link_mut(PID).unwrap();
            l.trusted = false;
            l.verified_name = None;
        }
        let code = verify_expose(&conn, PID, &answer(&peer, &nonce, &me), &held(nonce, me), Some(me));
        assert_eq!(code.map(|c| c.device_pub), Ok(peer.1.device_pub), "a code peer proves");

        let sib = device(14, &owner);
        {
            let l = conn.link_mut(PID).unwrap();
            l.admit_fleet(owner.public_key_bytes(), sib.1.device_pub, sib.1.expires);
            l.verified_name = Some(NAME.to_string());
        }
        let nonces = held(nonce, me);
        let ok = verify_expose(&conn, PID, &answer(&sib, &nonce, &me), &nonces, Some(me));
        assert_eq!(ok.map(|c| c.device_pub), Ok(sib.1.device_pub), "an admitted sibling proves");
        let swap = verify_expose(&conn, PID, &answer(&peer, &nonce, &me), &nonces, Some(me));
        assert!(swap.is_err(), "another key on an admitted sibling link");
    }

    /// A proof never writes a key into a paired device's record: a record
    /// paired with no certificate still has none after a proof is handled,
    /// and the link is not proven as the key the proof named.
    #[tokio::test]
    async fn a_proof_pins_nothing_onto_a_certless_record() {
        let root = std::env::temp_dir().join(format!("fil-id-{}-{}", std::process::id(), line!()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let svc = service(&root, Arc::new(VecLog::new()));
        svc.store().devices_store_new(NAME, &"ab".repeat(32), None).unwrap();
        let me = svc.overlay.public_key_bytes().unwrap();
        let owner = UserKey::from_seed(&[1u8; 32]).unwrap();
        let other = device(15, &owner);
        let nonce = [3u8; 32];
        let (mut conn, _far) = named_link(None).await;
        conn.link_mut(PID).unwrap().name = NAME.to_string();
        let mut nonces = held(nonce, me);
        svc.handle_identity_expose(&mut conn, PID, &answer(&other, &nonce, &me), &mut nonces);
        assert!(svc.store().device_cert_for(NAME).is_none(), "a certificate was pinned onto the record");
        let l = conn.link(PID).unwrap();
        assert_ne!(l.identity_device_pub, Some(other.1.device_pub), "the link took the proof's key");

        // And the durable side alone writes no key into the record either.
        let _ = svc.record_exposed_identity(PID, &other.1);
        assert!(svc.store().device_cert_for(NAME).is_none(), "recording a proof pinned a certificate");
        let _ = std::fs::remove_dir_all(&root);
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
