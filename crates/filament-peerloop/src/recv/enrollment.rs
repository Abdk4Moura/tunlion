//! Auth-key enrollment: the owner-side request/response handlers.
//!
//! This is the real implementation behind the two `RecvIdentity` methods that
//! used to forward to `cli/src/renewal_lifecycle.rs`. The host facts are
//! explicit:
//!
//! * [`DeviceStore`] — devices/revocations/armed/used-invitations,
//!   all rooted at the caller's config directory;
//! * [`OverlayKey`] — the explicit-path verification key;
//! * [`EnrollmentState`] — an **owned** nonce/burn/rate-limit runtime, so two
//!   engines in one process never share a challenge or a use window;
//! * a [`LogSink`] — terminal output, chosen by the adapter.
//!
//! Trust decisions are unchanged. The signed invitation is still verified under
//! this device's owner key, the payload still binds the nonce and verifier, the
//! durable `used-invitations.json` count is still written before admission, and
//! the device record still carries the signed ceiling, expiry and offline
//! budget. The certificate/ceiling/grant paths are the library store's.

use crate::conn::Conn;
use crate::host::{LogSink, Tone};
use crate::recv::identity::local_device_cert;
use crate::recv::store::{
    sanitize_device_name, DeviceStore, InvitationRefusal, OverlayKey, PRINCIPAL_STATE_LAPSED,
    PRINCIPAL_STATE_REVOKED,
};
use anyhow::{bail, Result};
use base64::Engine;
use filament_cap::ephemeral::{
    EnrollmentPayload, EnrollmentState, Invitation,
};
use filament_id::{now_secs, DeviceCert, IntroScope};
use serde_json::{json, Value};
use std::sync::Arc;

/// The owner-side enrollment handlers for one engine/config identity.
pub struct EnrollmentService {
    store: DeviceStore,
    overlay: OverlayKey,
    display_name: String,
    log: Arc<dyn LogSink>,
    runtime: EnrollmentState,
}

impl EnrollmentService {
    pub fn new(
        store: DeviceStore,
        overlay: OverlayKey,
        display_name: impl Into<String>,
        log: Arc<dyn LogSink>,
    ) -> Self {
        Self {
            store,
            overlay,
            display_name: display_name.into(),
            log,
            runtime: EnrollmentState::default(),
        }
    }

    /// The live enrollment state this instance owns. Exposed so a caller can
    /// observe/inspect it; production paths never share it.
    pub fn runtime(&self) -> &EnrollmentState {
        &self.runtime
    }

    fn local_device_cert(&self) -> Option<DeviceCert> {
        local_device_cert(&self.store, &self.overlay, &self.display_name)
    }

    async fn deny(&self, t: &Arc<dyn filament_transport::net::Transport>, reason: &str) {
        let _ = t
            .send_control(&json!({"type": "identity-auth-key-enroll-error", "reason": reason}))
            .await;
    }

    /// OWNER SIDE: verify an invitation, then challenge the enroller's
    /// possession of the advertised enrollment key.
    pub async fn respond_to_auth_key_enroll_request(&self, conn: &mut Conn, pid: String, v: Value) {
        let Some(t) = conn.transport_of(&pid) else {
            crate::conn::dropped_no_transport(self.log.as_ref(), &pid, "enrolment request");
            return;
        };

        // Rate-limit FIRST — keyed on pid, counts every request including
        // unparseable ones, before any parse cycles.
        if let Err(e) = self.runtime.check_rate_limit_at(&pid, now_secs()) {
            self.log.debug(&format!("enroll request rate-limited: {e}"));
            self.deny(&t, "enrollment denied").await;
            return;
        }

        // ONE READER: the compact invitation payload only.
        let inv = {
            let Some(v2_b64) = v.get("auth_key_v2").and_then(|x| x.as_str()) else {
                self.deny(&t, "enrollment denied").await;
                return;
            };
            let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(v2_b64) else {
                self.deny(&t, "enrollment denied").await;
                return;
            };
            match Invitation::from_payload(&bytes) {
                Some(inv) => inv,
                None => {
                    self.deny(&t, "enrollment denied").await;
                    return;
                }
            }
        };

        let owner_kp = match crate::owner_authority::load_owner_device_signer(self.store.root()) {
            Ok(kp) => kp,
            Err(e) => {
                self.log.debug(&format!("enrollment denied: {e}"));
                self.deny(&t, "enrollment denied").await;
                return;
            }
        };
        let owner_pub: [u8; 32] = {
            use ring::signature::KeyPair as _;
            owner_kp.public_key().as_ref().try_into().expect("ed25519 public key is 32 bytes")
        };
        let verifier_pub = match self.overlay.public_key_bytes() {
            Ok(pk) => pk,
            Err(e) => {
                self.log
                    .debug(&format!("enroll request overlay-key error: {e}"));
                self.deny(&t, "enrollment denied").await;
                return;
            }
        };
        if !inv.verify_against_owner(&owner_pub) {
            self.log
                .debug("enroll request join-key rejected (fingerprint or signature)");
            self.deny(&t, "enrollment denied").await;
            return;
        }
        if now_secs() >= inv.expires {
            self.log.debug("enroll request join-key expired");
            self.deny(&t, "enrollment denied").await;
            return;
        }
        // Refuse a withdrawn invitation at the first message, so the
        // joiner hears why without a challenge round. This is the
        // early answer only; the response handler re-checks under the
        // use-file lock, which is the decision.
        if self
            .store
            .invitation_withdrawn(&hex::encode(inv.enroll_pub), now_secs())
            == Ok(true)
        {
            self.log.debug("enroll request refused: invitation withdrawn");
            self.deny(&t, InvitationRefusal::Withdrawn.wire_reason()).await;
            return;
        }

        let nonce = match self
            .runtime
            .generate_nonce_at(&pid, std::time::Instant::now())
        {
            Ok(n) => n,
            Err(e) => {
                self.log
                    .debug(&format!("enroll request nonce CSPRNG failure: {e}"));
                self.deny(&t, "enrollment denied").await;
                return;
            }
        };
        let cert_value = self.local_device_cert().map(|c| c.to_json());
        let _ = t
            .send_control(&json!({
                "type": "identity-auth-key-enroll-challenge",
                "nonce": hex::encode(nonce),
                "verifier_pub": hex::encode(verifier_pub),
                "device_cert": cert_value,
            }))
            .await;
    }

    /// OWNER SIDE: consume our nonce, verify the enroller's payload, burn the
    /// invitation (live and durable), then admit the delegated principal.
    pub async fn handle_auth_key_enroll_response(&self, conn: &mut Conn, pid: String, v: Value) {
        let Some(t) = conn.transport_of(&pid) else {
            crate::conn::dropped_no_transport(self.log.as_ref(), &pid, "enrolment response");
            return;
        };
        let Some(payload) = EnrollmentPayload::from_json(&v) else {
            self.deny(&t, "enrollment denied").await;
            return;
        };
        let owner_kp = match crate::owner_authority::load_owner_device_signer(self.store.root()) {
            Ok(kp) => kp,
            Err(e) => {
                self.log.debug(&format!("enrollment denied: {e}"));
                self.deny(&t, "enrollment denied").await;
                return;
            }
        };
        let owner_pub: [u8; 32] = {
            use ring::signature::KeyPair as _;
            owner_kp.public_key().as_ref().try_into().expect("ed25519 public key is 32 bytes")
        };
        let verifier_pub = match self.overlay.public_key_bytes() {
            Ok(pk) => pk,
            Err(e) => {
                self.log
                    .debug(&format!("enroll response overlay-key error: {e}"));
                self.deny(&t, "enrollment denied").await;
                return;
            }
        };

        // Structural nonce consumption: never trust a nonce echoed by the peer.
        let nonce = match self
            .runtime
            .consume_latest_nonce_at(&pid, std::time::Instant::now())
        {
            Ok(n) => n,
            Err(e) => {
                self.log
                    .debug(&format!("enroll response nonce consumption failed: {e}"));
                self.deny(&t, "enrollment denied").await;
                return;
            }
        };

        match payload.verify(&owner_pub, &nonce, &verifier_pub) {
            Ok((enroll_pub, device_pub, ak)) => {
                let standing = conn.peer_standing(&device_pub);
                if standing.refuses() {
                    self.log.debug(&format!("enroll response refused: device {pid}: {standing}"));
                    self.deny(&t, &enroll_refusal(standing)).await;
                    conn.cut_link(&pid, Some((&device_pub, "")));
                    return;
                }
                // Burn ON SUCCESS only (never-reset live counter).
                if let Err(e) = self
                    .runtime
                    .burn_auth_key_at(&enroll_pub, &ak.reuse, now_secs())
                {
                    self.log.debug(&format!("enroll response burn failed: {e}"));
                    let msg = e.to_string();
                    let reason = if msg.contains("already used") {
                        "already used"
                    } else if msg.contains("exhausted") {
                        "use limit reached"
                    } else if msg.contains("rate-limited") {
                        "rate-limited"
                    } else {
                        "enrollment denied"
                    };
                    self.deny(&t, reason).await;
                    return;
                }
                // Durable count, apart from every device record. A daemon
                // restart clears the live burn but not this file.
                if let Err(refusal) = self.store.record_invitation_use(
                    &hex::encode(enroll_pub),
                    &ak.reuse,
                    ak.expires,
                    now_secs(),
                ) {
                    self.log.debug(&format!(
                        "enroll response refused: invitation {:?} (durable use count)",
                        refusal
                    ));
                    self.deny(&t, refusal.wire_reason()).await;
                    return;
                }

                let persistent = !ak.ephemeral;
                // An ephemeral device's access ends at its LEASE, not at the
                // invitation's end: one reusable runner invitation lives for
                // weeks, each box it admits for hours. The box may ask for a
                // shorter lease (it only ever narrows), else a default that
                // covers the longest hosted CI job.
                let access_end = if persistent {
                    ak.expires
                } else {
                    ephemeral_lease_end(now_secs(), ak.expires, v["lease"].as_u64())
                };
                let mut requested_name = conn
                    .link(&pid)
                    .map(|link| link.name.clone())
                    .unwrap_or_else(|| "joined-device".to_string());
                if let Some(chosen) =
            crate::recv::store::ArmedStore::open(self.store.root()).invitee_name(&hex::encode(enroll_pub))
        {
                    if chosen != requested_name {
                        self.log.say(&format!(
                            "  a device that calls itself '{requested_name}' joined with the invitation you made for '{chosen}'; it is listed as '{chosen}'"
                        ));
                    }
                    requested_name = chosen;
                }

                let prior = self.store.devices_find_by_device_pub(&device_pub);
                if crate::recv::store::RevocationStore::open(self.store.root())
            .device_key_revoked(&device_pub, now_secs())
        {
                    self.log.debug(&format!(
                        "enroll response refused: device {pid} holds a revoked key"
                    ));
                    self.deny(&t, "this device key was revoked by the owner; run `tunlion reset` on this device for a new key, then join again").await;
                    return;
                }
                if let Some(prior_record) = &prior {
                    if let Some(reason) = enrollment_refusal(prior_record) {
                        self.log.debug(&format!(
                            "enroll response refused: device {pid} was revoked"
                        ));
                        self.deny(&t, &reason).await;
                        return;
                    }
                    if persistent
                        && prior_record["principalState"].as_str() == Some(PRINCIPAL_STATE_LAPSED)
                    {
                        if let Some(name) = crate::recv::store::record_label(&prior_record) {
                            requested_name = name.to_string();
                        }
                    }
                }

                let mut candidate = sanitize_device_name(&requested_name);
                let allow_reanchor =
                    prior.as_ref().and_then(|r| crate::recv::store::record_label(&r)) == Some(candidate.as_str());
                if !allow_reanchor {
                    let base = candidate.clone();
                    let key_hex = hex::encode(device_pub);
                    let mut n = 2u32;
                    while self.store.name_pinned_by_other(&candidate, &key_hex) && n < 1000 {
                        candidate = format!("{base}-{n}");
                        n += 1;
                    }
                    if candidate != base {
                        self.log.say(&format!(
                            "  {} a new device asked to be called {base}, a name another key holds, so it was stored as {candidate}. If {base} was reset and this is the same machine: `tunlion devices forget {bw} -y` then `tunlion devices rename {cw} {bw}`.",
                            self.log.paint(Tone::Warn, self.log.glyph_warn()),
                            bw = crate::consent::word(&base),
                            cw = crate::consent::word(&candidate),
                        ));
                    }
                }
                let requested_name = candidate;
                let secret = crate::secret::fresh_secret();
                let (device_cert, enrolment) = match self
                    .build_enrolment(&owner_kp, device_pub, &ak.caps, access_end, persistent)
                {
                    Ok(pair) => pair,
                    Err(error) => {
                        self.log
                            .debug(&format!("enroll response certificate failed: {error}"));
                        self.deny(&t, "enrollment denied").await;
                        return;
                    }
                };

                // A claim in flight when the owner withdrew the invitation must
                // not complete. The use was counted above, under the use-file
                // lock; a withdrawal that landed after that count is seen here,
                // before anything is stored or sent. An unreadable file refuses.
                match self
                    .store
                    .invitation_withdrawn(&hex::encode(enroll_pub), now_secs())
                {
                    Ok(false) => {}
                    Ok(true) => {
                        self.log.debug(
                            "enroll response refused: invitation withdrawn while the claim was in flight",
                        );
                        self.deny(&t, InvitationRefusal::Withdrawn.wire_reason()).await;
                        return;
                    }
                    Err(refusal) => {
                        self.log.debug(&format!(
                            "enroll response refused: withdrawal state unreadable ({refusal:?})"
                        ));
                        self.deny(&t, refusal.wire_reason()).await;
                        return;
                    }
                }
                // An ephemeral device is recorded too, so the owner can reach
                // it by name (`exec ci-worker-3`) for as long as it is present.
                // The record is marked ephemeral: it holds no fleet meeting
                // point, siblings never list it, nothing renews it past its
                // lease, and it is REMOVED (not kept as evidence) once the
                // lease or the offline budget ends or the box departs.
                let stored_name = match self.store.devices_upsert_atomic(
                    &requested_name,
                    Some(&secret),
                    Some(&device_cert),
                    Some(&ak.caps),
                    Some(IntroScope::Device.to_byte()),
                    None,
                    Some((&ak.caps, access_end, ak.max_offline, ak.max_offline)),
                    allow_reanchor,
                ) {
                    Ok(name) => name,
                    Err(error) => {
                        self.log
                            .debug(&format!("enroll response persistence failed: {error}"));
                        self.deny(&t, "enrollment denied").await;
                        return;
                    }
                };
                if !persistent {
                    if let Err(error) = self.store.devices_mark_ephemeral(&stored_name, now_secs()) {
                        self.log.debug(&format!(
                            "enroll response: could not mark the record ephemeral: {error}"
                        ));
                        let _ = self.store.devices_remove(&stored_name);
                        self.deny(&t, "enrollment denied").await;
                        return;
                    }
                }
                if let Err(error) = introduce_joiner(&self.store, &self.overlay, &stored_name, device_pub, access_end, &ak.caps) {
                    self.log.debug(&format!("enroll response: could not record the introduction: {error}"));
                    self.deny(&t, "enrollment denied").await;
                    return;
                }
                let invited_kind =
                    crate::recv::store::ArmedStore::open(self.store.root()).invitee_kind(&hex::encode(enroll_pub));
                // A person's device is recorded as theirs, so no listing
                // files it with the owner's. Whose device is the owner's is
                // never recorded here: that is the access store's `Enrol`.
                if persistent && invited_kind.as_deref() == Some("person") {
                    if let Err(error) = self.store.devices_mark_invited_as_person(&stored_name) {
                        self.log.say(&format!("  could not record {stored_name} as invited for a person: {error}"));
                    }
                }
                if let Some(why) = crate::identity::binds_another_device(conn, &pid, &device_pub) {
                    self.log.say(&format!("  the enrolled key was not bound to link {pid}: {why}"));
                } else if let Some(link) = conn.link_mut(&pid) {
                    link.verified_name = Some(stored_name.clone());
                    link.admit_delegated(owner_pub, device_pub, access_end, ak.caps.clone());
                }
                let mut ack = enrolment;
                ack["type"] = json!("identity-auth-key-enroll-ack");
                ack["name"] = json!(stored_name);
                ack["owner_name"] = json!(self.display_name);
                ack["secret"] = json!(secret);
                ack["device_pub"] = json!(hex::encode(device_pub));
                ack["max_offline"] = json!(ak.max_offline);
                // A runner box (an ephemeral device's join) is the owner's to run
                // jobs on: it gets the mesh's core objects, adopts them, and
                // grants the owner's devices exactly the invitation's caps
                // (`own_enrol::adopt_runner`). Without them it serves nobody.
                if !persistent {
                    match crate::access_store::PersistentAccessStore::open_shared(self.store.root())
                        .map_err(|e| e.to_string())
                        .and_then(|ps| crate::own_enrol::runner_bundle(&ps).map_err(|e| format!("{e:?}")))
                    {
                        Ok(bundle) => ack[crate::own_enrol::RUNNER_BUNDLE_FIELD] = bundle,
                        Err(e) => self.log.say(&format!(
                            "  the runner {stored_name} gets no access objects ({e}), so it serves none of your devices"
                        )),
                    }
                }
                let _ = t.send_control(&ack).await;
                let kind = if persistent {
                    "device"
                } else {
                    "ephemeral device"
                };
                let until = if persistent {
                    String::new()
                } else {
                    format!(", until it leaves or in {}", short_secs(access_end.saturating_sub(now_secs())))
                };
                self.log.say(&format!(
                    "  {} {kind} {stored_name} joined (caps: {}{until})",
                    self.log.paint(Tone::Ok, self.log.glyph_ok()),
                    crate::owner_words::capability_summary(&ak.caps)
                ));
                // The owner's own device: the join made it a fleet device, not
                // a member of the mesh. That takes owner proof, which only a
                // person gives, in the code flow (nothing is queued for it:
                // `tunlion pending` names the same flow).
                if own_device_needs_proof(persistent, invited_kind.as_deref() == Some("device")) {
                    self.log.say(&format!(
                        "  {stored_name} is not in your mesh yet. To enrol it:  tunlion add --for device, then `tunlion join <code>` on {stored_name}"
                    ));
                }
            }
            Err(e) => {
                self.log
                    .debug(&format!("enroll response verify failed: {e}"));
                self.deny(&t, "enrollment denied").await;
            }
        }
    }

    fn build_enrolment(
        &self,
        owner_key: &ring::signature::Ed25519KeyPair,
        device_pub: [u8; 32],
        caps: &[String],
        expires: u64,
        persistent: bool,
    ) -> Result<(DeviceCert, Value)> {
        build_enrolment(
            &self.store,
            &self.overlay,
            &self.display_name,
            owner_key,
            device_pub,
            caps,
            expires,
            persistent,
        )
    }
}

/// Whether a join just accepted came with an invitation for a device, which
/// is not in the owner's mesh until a person enrols it with owner proof:
/// persistent, and invited for a device. Pure.
pub fn own_device_needs_proof(persistent: bool, recorded_as_device: bool) -> bool {
    persistent && recorded_as_device
}

/// One enrolment builder for the enrollment handler and the pairing ceremony.
/// The signed bounds, owner certificate, fleet rendezvous and cap policy are
/// read from the explicit store; nothing here is a second policy.
pub fn build_enrolment(
    store: &DeviceStore,
    overlay: &OverlayKey,
    display_name: &str,
    owner_key: &ring::signature::Ed25519KeyPair,
    device_pub: [u8; 32],
    caps: &[String],
    expires: u64,
    persistent: bool,
) -> Result<(DeviceCert, Value)> {
    let now = now_secs();
    let cert = DeviceCert::certify_with(owner_key, device_pub, now, expires.saturating_sub(now))
        .map_err(|e| anyhow::anyhow!("could not certify the device: {e}"))?;
    let fleet_rv = if persistent {
        store.fleet_rv_load_or_create().ok()
    } else {
        None
    };
    let payload = json!({
        "device_cert": cert.to_json(),
        "owner_cert": local_device_cert(store, overlay, display_name).map(|c| c.to_json()),
        "fleet_rv": fleet_rv,
        "ceiling": caps,
        "expires": expires,
        "persistent": persistent,
    });
    Ok((cert, payload))
}

/// The inviter's side of an invitation join: the introduction, in the access
/// store, as a pairing records it. A `Pair` for the joiner's key and, under it,
/// a grant for each capability the invitation carries that names one (route
/// and port capabilities name none), ending at `access_end` (the invitation's
/// end, or an ephemeral device's lease). A key already paired here keeps its
/// pairing as it is. Without it the engine counts nothing for the joiner, so a
/// failure removes the joiner's record and the join is refused (fail closed).
/// What a failure leaves (a written Pair, Revokes of grants an earlier pairing
/// made, the counted invitation use) grants nothing.
pub fn introduce_joiner(
    store: &DeviceStore,
    overlay: &OverlayKey,
    stored_name: &str,
    joiner: [u8; 32],
    access_end: u64,
    caps: &[String],
) -> std::result::Result<crate::access_gate::Introduced, String> {
    let verbs: Vec<tunlion_access::Verb> =
        caps.iter().filter_map(|c| crate::access_gate::verb_of_request(c)).collect();
    crate::access_gate::introduce_as(store.root(), overlay, joiner, access_end, &verbs).inspect_err(|_| {
        let _ = store.devices_remove(stored_name);
    })
}

/// Persist the certificates and policy a join acknowledgement carried, and
/// return the name the owner filed this device under.
///
/// This is the JOINER's one write path, shared by the CLI and Core. It keeps
/// every exact bound check the CLI performed:
///
/// * a blank identity: no owner key and no local certificate may already exist;
/// * the acknowledgement may not change the signed ceiling, expiry, offline
///   budget or persistence;
/// * the owner name comes from the signed invitation, never the frame;
/// * the local certificate's device key is this machine's overlay key, its
///   issuer fingerprint is the invitation's issuer, and it verifies at now;
/// * the owner certificate verifies AND the invitation signature verifies
///   against that certificate's user key;
/// * the reconnect secret is 32 bytes of hex.
///
/// The local certificate is written LAST: until every other record is durable
/// this machine is not a joined device, so a partial failure can be retried
/// without pretending the join completed. The whole sequence runs under the
/// same `identity.lock` as owner-key bootstrap, so a blank device cannot race
/// its own first-run identity into existence between the checks and the write.
pub fn persist_join_ack(
    store: &DeviceStore,
    overlay_pub: &[u8; 32],
    inv: &Invitation,
    ack: &Value,
) -> Result<String> {
    store.with_identity_lock(|store| {
        if crate::access_store::PersistentAccessStore::has_files(store.root()) {
            bail!(
                "this device already holds an owner-key registry; join only from a clean Tunlion identity"
            );
        }
        if store.local_device_cert_path().exists() {
            bail!("this device already holds a joined certificate; refusing to overwrite it");
        }
        let assigned_name = ack["name"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("join acknowledgement omitted the device name"))?;
        let owner_name = inv.owner_name.as_str();
        let secret = ack["secret"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("join acknowledgement omitted the reconnect secret"))?;
        if hex::decode(secret).map(|bytes| bytes.len()).ok() != Some(32) {
            bail!("join acknowledgement carried an invalid reconnect secret");
        }
        let expires = ack["expires"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("join acknowledgement omitted its expiry"))?;
        let ceiling = ack["ceiling"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("join acknowledgement omitted its capability ceiling"))?
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow::anyhow!("join ceiling contains a non-string capability"))
            })
            .collect::<Result<Vec<_>>>()?;
        let max_offline = ack["max_offline"].as_u64().ok_or_else(|| {
            anyhow::anyhow!("join acknowledgement omitted its offline budget ceiling")
        })?;
        let persistent = ack["persistent"].as_bool().unwrap_or(false);
        // An ephemeral device's access ends at its lease, which the owner may
        // set EARLIER than the invitation's end, never later. A persistent
        // device's end is the invitation's, exactly. The signed ceiling is the
        // SCOPED one (`route:<cidr>`), so a route invitation compares equal to
        // the acknowledgement instead of failing on the bare spelling.
        let expires_ok = if inv.ephemeral {
            expires <= inv.expires
        } else {
            expires == inv.expires
        };
        let expected_ceiling = inv.scoped_caps();
        if !expires_ok
            || ceiling != expected_ceiling
            || max_offline != inv.max_offline
            || persistent != !inv.ephemeral
        {
            bail!(
                "join acknowledgement changed a signed principal bound (ceiling, expiry, offline budget, or persistence)"
            );
        }
        let local_cert = DeviceCert::from_json(&ack["device_cert"]).ok_or_else(|| {
            anyhow::anyhow!("join acknowledgement omitted the local device certificate")
        })?;
        let owner_cert = DeviceCert::from_json(&ack["owner_cert"]).ok_or_else(|| {
            anyhow::anyhow!("join acknowledgement omitted the owner certificate")
        })?;
        if local_cert.device_pub != *overlay_pub
            || filament_cap::ephemeral::issuer_fingerprint(&local_cert.user_pub) != inv.issuer_fp
            || local_cert.expires != expires
            || local_cert.verify(now_secs()).is_err()
        {
            bail!("join acknowledgement carried an invalid local device certificate");
        }
        if filament_cap::ephemeral::issuer_fingerprint(&owner_cert.user_pub) != inv.issuer_fp
            || owner_cert.verify(now_secs()).is_err()
        {
            bail!("join acknowledgement carried an invalid owner certificate");
        }
        // The certificate says who the owner is; the invitation signature must
        // agree. Without this a peer could forward a valid certificate beside a
        // token signed by a different key and have the ceiling stored.
        if !inv.verify_against_owner(&owner_cert.user_pub) {
            bail!("join acknowledgement's owner certificate does not verify this invitation");
        }


        // Durable principal record first: it is the owner-side relationship.
        store.devices_store_joined_owner(
            owner_name,
            secret,
            &owner_cert,
            &ceiling,
            IntroScope::Device.to_byte(),
        )?;
        // The introduction, in the access store, as a pairing records it: a
        // `Pair` for the inviter's device key and, under it, the default grant
        // (files), ending with the invitation's access. Signed with this
        // device's key, which must be the one the certificate names. A join
        // adds only locally signed objects, and this grant toward the inviter
        // is a fixed default, never taken from anything the inviter or owner
        // signed (the invitation's capabilities are not read here).
        let key = store.overlay_key();
        if key.path().exists() && key.public_key_bytes().ok() == Some(*overlay_pub) {
            crate::access_gate::introduce_as(store.root(), &key, owner_cert.device_pub, expires, &[tunlion_access::Verb::Files])
                .map_err(|e| anyhow::anyhow!("could not record the introduction in the access store: {e}"))?;
        } else {
            bail!("this device's key is not the one the join certificate names; nothing was recorded for the introduction");
        }
        // A runner box: root this store in the owner's mesh and grant the
        // owner's devices exactly what the invitation lists. The bundle's
        // mesh must be the one whose owner key signed the invitation.
        if inv.ephemeral && !inv.person {
            if let Some(bundle) = ack.get(crate::own_enrol::RUNNER_BUNDLE_FIELD) {
                let kp = key.keypair().map_err(|e| anyhow::anyhow!("{e}"))?;
                let sign = |m: &[u8]| kp.sign(m).as_ref().to_vec();
                let verbs = crate::own_enrol::runner_verbs(&ceiling);
                crate::own_enrol::adopt_runner_in(
                    store.root(),
                    overlay_pub,
                    &sign,
                    &owner_cert.user_pub,
                    &verbs,
                    expires,
                    bundle,
                    now_secs(),
                )
                .map_err(|e| anyhow::anyhow!("the runner could not take its owner's mesh: {e}"))?;
            }
        }
        // Fleet rendezvous is optional (an older owner, or a non-persistent
        // join). Its absence is not a failed join; a malformed value is ignored
        // exactly as before.
        if let Some(rv) = ack["fleet_rv"].as_str() {
            let _ = store.store_fleet_rv(rv);
        }
        // The local name is presentation; write it before the certificate so a
        // joined device reports itself by the name the owner filed.
        store.set_device_name(assigned_name)?;
        // LOCAL CERTIFICATE LAST. Reaching this line means every bound was
        // checked and every other record was written.
        let record = if inv.ephemeral {
            // The daemon reads this: an ephemeral device departs (and so is
            // removed at the owner) when it stops, instead of waiting out its
            // offline budget.
            json!({ "name": assigned_name, "cert": local_cert.to_json(), "ephemeral": true })
        } else {
            json!({ "name": assigned_name, "cert": local_cert.to_json() })
        };
        store.write_local_device_cert_record(&record)?;
        Ok(assigned_name.to_string())
    })
}

/// The default lease of an ephemeral device that did not ask for one: the
/// longest a hosted CI job can run (GitHub Actions: 6 hours).
pub const EPHEMERAL_DEFAULT_LEASE_SECS: u64 = 6 * 3600;

/// When an ephemeral device's access ends: `now` plus the lease it asked for
/// (or the default), never past the invitation's own end. A lease of 0 or none
/// means the default. Pure.
pub fn ephemeral_lease_end(now: u64, invitation_end: u64, requested: Option<u64>) -> u64 {
    let lease = requested
        .filter(|l| *l > 0)
        .unwrap_or(EPHEMERAL_DEFAULT_LEASE_SECS);
    now.saturating_add(lease).min(invitation_end)
}

/// `90s`, `45m`, `5h`: the lease in one word for the owner's log line. Pure.
fn short_secs(s: u64) -> String {
    if s < 120 {
        format!("{s}s")
    } else if s < 2 * 3600 {
        format!("{}m", s / 60)
    } else {
        format!("{}h", s / 3600)
    }
}

/// The one refusal wording for a device record that cannot re-enroll.
pub fn enrollment_refusal(prior: &Value) -> Option<String> {
    let revoked = crate::recv::store::record_is_revoked(prior);
    revoked.then(|| {
        "this device was revoked; to allow it back the owner must forget its record \
         ('tunlion devices forget <name>') and enrol it again ('tunlion add --for <name>')"
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recv::store::InvitationRefusal;

    #[test]
    fn an_ephemeral_lease_only_narrows_and_never_outlives_the_invitation() {
        let now = 1_000_000;
        // No lease asked for: the default, which covers a hosted CI job.
        assert_eq!(
            ephemeral_lease_end(now, now + 30 * 86400, None),
            now + EPHEMERAL_DEFAULT_LEASE_SECS
        );
        assert_eq!(
            ephemeral_lease_end(now, now + 30 * 86400, Some(0)),
            now + EPHEMERAL_DEFAULT_LEASE_SECS
        );
        // A two hour lease ends in two hours, not at the invitation's end.
        assert_eq!(ephemeral_lease_end(now, now + 30 * 86400, Some(7200)), now + 7200);
        // Never past the invitation, however long the box asks for.
        assert_eq!(ephemeral_lease_end(now, now + 600, Some(7200)), now + 600);
        assert_eq!(ephemeral_lease_end(now, now + 600, None), now + 600);
    }

    #[test]
    fn a_revoked_record_is_refused_with_the_restoring_steps() {
        let record = json!({"certRevoked": true});
        let refusal = enrollment_refusal(&record).unwrap();
        assert!(refusal.contains("tunlion devices forget <name>"), "{refusal}");
        assert!(refusal.contains("tunlion add --for <name>"), "{refusal}");
        let lapsed = json!({"principalState": PRINCIPAL_STATE_LAPSED});
        assert!(enrollment_refusal(&lapsed).is_none());
    }

    fn temp_root(label: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "enroll-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        path
    }

    /// A joiner's config dir holding its device key, and that key.
    fn joiner_root(label: &str) -> (std::path::PathBuf, [u8; 32]) {
        let root = temp_root(label);
        let key = crate::recv::store::OverlayKey::new(root.join(crate::recv::store::OVERLAY_KEY_FILE));
        let public = key.public_key_bytes().unwrap();
        (root, public)
    }

    fn join_fixture(label: &str) -> ([u8; 32], Invitation, Value, Value, [u8; 32], std::path::PathBuf) {
        join_fixture_caps(label, &["transfer", "mount"])
    }

    fn join_fixture_caps(label: &str, caps: &[&str]) -> ([u8; 32], Invitation, Value, Value, [u8; 32], std::path::PathBuf) {
        use ring::rand::{SecureRandom, SystemRandom};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let owner_root = temp_root(&format!("{label}-owner"));
        let owner_store = DeviceStore::open(&owner_root);
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[0x42u8; 32]).unwrap();
        let now = now_secs();
        let invitation = Invitation::mint(filament_cap::ephemeral::MintParams {
            owner_uk: &owner,
            enroll_private_key: [9u8; 32],
            caps: caps.iter().map(|c| c.to_string()).collect(),
            expires: now + 3600,
            max_offline: 600,
            reuse: filament_cap::ephemeral::Reuse::Once,
            ephemeral: false,
            owner_name: "alice".into(),
            routes: Vec::new(),
        })
        .unwrap();
        let (joiner_dir, joiner_pub) = joiner_root(&format!("{label}-joiner"));
        let mut owner_device_pub = [0u8; 32];
        SystemRandom::new().fill(&mut owner_device_pub).unwrap();
        let local_cert = DeviceCert::certify_with(&owner, joiner_pub, now, 3600).unwrap();
        let owner_cert = DeviceCert::certify_with(&owner, owner_device_pub, now, 3600).unwrap();
        let ack = json!({
            "name": "beta",
            "secret": "ab".repeat(32),
            "ceiling": invitation.scoped_caps(),
            "expires": invitation.expires,
            "max_offline": invitation.max_offline,
            "persistent": true,
            "device_cert": local_cert.to_json(),
            "owner_cert": owner_cert.to_json(),
            "cap_ops": [],
        });
        (joiner_pub, invitation, ack, owner_cert.to_json(), owner.public_key().as_ref().try_into().unwrap(), joiner_dir)
    }

    #[test]
    fn a_join_ack_stores_the_signed_ceiling_and_writes_the_cert_last() {
        let (joiner_pub, invitation, ack, owner_cert, _owner_pub, root) = join_fixture("good");
        let key_before = std::fs::read(root.join(crate::recv::store::OVERLAY_KEY_FILE)).unwrap();
        let store = DeviceStore::open(&root);
        let name = persist_join_ack(&store, &joiner_pub, &invitation, &ack).unwrap();
        assert_eq!(name, "beta");
        assert_eq!(store.device_name().as_deref(), Some("beta"));
        assert!(store.local_device_cert_path().exists());
        assert!(crate::owner_authority::owner_pub(store.root()).is_none());
        let records = store.devices_records();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0]["caps"],
            json!(invitation.scoped_caps()),
            "the stored ceiling is the signed one, not a transfer-only literal"
        );
        // The join records the introduction the engine counts: the inviter's
        // device may send files here until the invitation's access ends; it
        // was granted nothing else.
        let inviter = DeviceCert::from_json(&owner_cert).unwrap().device_pub;
        let ps = crate::access_store::PersistentAccessStore::open(&root).unwrap();
        let ask = |v| crate::access_gate::decide_in(ps.store(), ps.local_state(), &joiner_pub, &inviter, &crate::access_gate::use_ask(v), now_secs());
        let files = ask(tunlion_access::Verb::Files);
        assert!(files.allowed, "{files:?}");
        assert_eq!(files.until, Some(invitation.expires));
        assert!(!ask(tunlion_access::Verb::Shell).allowed);
        assert_eq!(std::fs::read(root.join(crate::recv::store::OVERLAY_KEY_FILE)).unwrap(), key_before, "the join keeps this device's key");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_route_ceiling_compares_in_its_scoped_spelling() {
        use ring::signature::KeyPair;
        let owner_root = temp_root("route-owner");
        let owner_store = DeviceStore::open(&owner_root);
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[0x42u8; 32]).unwrap();
        let now = now_secs();
        let invitation = Invitation::mint(filament_cap::ephemeral::MintParams {
            owner_uk: &owner,
            enroll_private_key: [4u8; 32],
            caps: vec!["transfer".into(), "route".into()],
            expires: now + 3600,
            max_offline: 600,
            reuse: filament_cap::ephemeral::Reuse::Once,
            ephemeral: false,
            owner_name: "alice".into(),
            routes: vec!["10.2.0.0/16".into()],
        })
        .unwrap();
        let (root, joiner_pub) = joiner_root("route-joiner");
        let local_cert = DeviceCert::certify_with(&owner, joiner_pub, now, 3600).unwrap();
        let owner_cert = DeviceCert::certify_with(&owner, [6u8; 32], now, 3600).unwrap();
        let ack = json!({
            "name": "beta",
            "secret": "cd".repeat(32),
            "ceiling": ["transfer", "route:10.2.0.0/16"],
            "expires": invitation.expires,
            "max_offline": invitation.max_offline,
            "persistent": true,
            "device_cert": local_cert.to_json(),
            "owner_cert": owner_cert.to_json(),
        });
        let store = DeviceStore::open(&root);
        persist_join_ack(&store, &joiner_pub, &invitation, &ack).unwrap();
        assert_eq!(
            store.devices_records()[0]["caps"],
            json!(["transfer", "route:10.2.0.0/16"])
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_changed_signed_bound_is_refused_before_the_local_certificate() {
        let (joiner_pub, invitation, mut ack, _owner_cert, _owner_pub, root) = join_fixture("bound");
        ack["ceiling"] = json!(["transfer"]);
        let store = DeviceStore::open(&root);
        let error = persist_join_ack(&store, &joiner_pub, &invitation, &ack).unwrap_err();
        assert!(error.to_string().contains("changed a signed principal bound"), "{error:#}");
        assert!(!store.local_device_cert_path().exists());
        assert!(store.devices_records().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_foreign_owner_certificate_cannot_carry_this_invitation() {
        let (joiner_pub, invitation, mut ack, _owner_cert, _owner_pub, root) = join_fixture("foreign");
        use ring::rand::{SecureRandom, SystemRandom};
        use ring::signature::Ed25519KeyPair;
        let mut seed = [0u8; 32];
        SystemRandom::new().fill(&mut seed).unwrap();
        let mallory = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        use ring::signature::KeyPair;
        let mallory_pub: [u8; 32] = mallory.public_key().as_ref().try_into().unwrap();
        // Build a certificate that claims the invitation's issuer fingerprint
        // is impossible without the owner key, so the signature check is what
        // refuses a certificate signed by someone else.
        let mut cert_json = ack["owner_cert"].clone();
        cert_json["userPub"] = json!(hex::encode(mallory_pub));
        ack["owner_cert"] = cert_json;
        let store = DeviceStore::open(&root);
        assert!(persist_join_ack(&store, &joiner_pub, &invitation, &ack).is_err());
        assert!(!store.local_device_cert_path().exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The joiner's grant toward the inviter is a fixed default (files, until
    /// the invitation's end), never taken from anything the inviter or owner
    /// signed: an owner-signed invitation that carries shell, folders or
    /// anything else makes the joiner grant files and nothing more.
    #[test]
    fn the_joiner_grants_a_fixed_default_whatever_the_invitation_carries() {
        for (label, caps) in [("j-shell", &["shell"][..]), ("j-extra", &["shell", "mount", "transfer"][..])] {
            let (joiner_pub, invitation, ack, owner_cert, _owner_pub, root) = join_fixture_caps(label, caps);
            let store = DeviceStore::open(&root);
            persist_join_ack(&store, &joiner_pub, &invitation, &ack).unwrap();
            let inviter = DeviceCert::from_json(&owner_cert).unwrap().device_pub;
            let ps = crate::access_store::PersistentAccessStore::open(&root).unwrap();
            let ask = |v| crate::access_gate::decide_in(ps.store(), ps.local_state(), &joiner_pub, &inviter, &crate::access_gate::use_ask(v), now_secs());
            let files = ask(tunlion_access::Verb::Files);
            assert!(files.allowed && files.until == Some(invitation.expires), "{label}: files, until the invitation's end: {files:?}");
            for v in [tunlion_access::Verb::Shell, tunlion_access::Verb::Folders] {
                assert!(!ask(v).allowed, "{label}: the joiner granted {v:?} because the invitation carried it");
            }
            assert_eq!(ps.store().of_kind(tunlion_objects::Kind::Grant).count(), 1, "{label}: one grant, files");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    /// The inviter's side of a join: the joiner gets exactly the invitation's
    /// verbs (route and port capabilities name none), ending at the access end
    /// it was given, and nothing else; a key already paired keeps its pairing;
    /// a failure removes the joiner's record.
    #[test]
    fn the_inviter_grants_exactly_the_invitation_s_verbs_until_its_end() {
        use crate::access_gate::{decide_in, use_ask, Introduced};
        use crate::access_store::{now_utc_secs, PersistentAccessStore};
        use tunlion_access::Verb;
        let root = temp_root("inviter");
        let store = DeviceStore::open(&root);
        let overlay = OverlayKey::new(root.join(crate::recv::store::OVERLAY_KEY_FILE));
        let me = overlay.public_key_bytes().unwrap();
        let joiner = [4u8; 32];
        let end = now_utc_secs() + 3600;
        let caps: Vec<String> = ["transfer", "shell", "route:10.0.0.0/8", "port:22"].iter().map(|s| s.to_string()).collect();
        store.devices_store_new("beta", &"cd".repeat(32), None).unwrap();
        let done = introduce_joiner(&store, &overlay, "beta", joiner, end, &caps).unwrap();
        assert!(matches!(done, Introduced::New(_)));
        let ps = PersistentAccessStore::open(&root).unwrap();
        let ask = |v| decide_in(ps.store(), ps.local_state(), &me, &joiner, &use_ask(v), now_utc_secs());
        for v in [Verb::Files, Verb::Shell] {
            let d = ask(v);
            assert!(d.allowed, "{v:?}: {d:?}");
            assert_eq!(d.until, Some(end), "{v:?} ends with the invitation's access");
        }
        assert!(!ask(Verb::Folders).allowed, "nothing the invitation does not carry");
        assert_eq!(
            ps.store().of_kind(tunlion_objects::Kind::Grant).count(),
            2,
            "route and port capabilities write no grant"
        );
        drop(ps);
        // Joining again under a live pairing keeps it as it is.
        let again = introduce_joiner(&store, &overlay, "beta", joiner, end + 60, &["transfer".to_string()]).unwrap();
        assert!(matches!(again, Introduced::Kept(_)));
        let ps = PersistentAccessStore::open(&root).unwrap();
        assert!(decide_in(ps.store(), ps.local_state(), &me, &joiner, &use_ask(Verb::Shell), now_utc_secs()).allowed);
        let _ = std::fs::remove_dir_all(&root);

        // No device key to sign with: refused, and the record goes.
        let root = temp_root("inviter-fail");
        let store = DeviceStore::open(&root);
        store.devices_store_new("beta", &"cd".repeat(32), None).unwrap();
        let unsigned = OverlayKey::new(root.join(crate::recv::store::OVERLAY_KEY_FILE));
        assert!(introduce_joiner(&store, &unsigned, "beta", joiner, end, &caps).is_err());
        assert!(store.devices_records().is_empty(), "the joiner's record is removed");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Denied: a device's self-certificate is never an owner's, so it cannot
    /// carry an invitation (enrolment needs the inviting owner's certificate).
    #[test]
    fn a_self_certificate_cannot_carry_an_invitation() {
        let (joiner_pub, invitation, mut ack, _owner_cert, _owner_pub, root) = join_fixture("selfcert");
        let key = crate::recv::store::OverlayKey::new(root.join("other.ed25519"));
        let own = DeviceCert::self_certify(&key.keypair().unwrap(), now_secs(), 3600).unwrap();
        ack["owner_cert"] = own.to_json();
        let store = DeviceStore::open(&root);
        assert!(persist_join_ack(&store, &joiner_pub, &invitation, &ack).is_err());
        assert!(!store.local_device_cert_path().exists());
        assert!(store.devices_records().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn invitation_refusal_reasons_are_the_wire_reasons() {
        assert_eq!(InvitationRefusal::AlreadyUsed.wire_reason(), "already used");
        assert_eq!(
            InvitationRefusal::UseLimitReached.wire_reason(),
            "use limit reached"
        );
        assert_eq!(
            InvitationRefusal::Unverifiable.wire_reason(),
            "enrollment denied"
        );
        // PROTOCOL LITERAL. A 0.9.1 joiner prints an unknown reason verbatim
        // after "enrollment denied: ", so this must stay a sentence that names
        // the withdrawal; the current joiner matches it exactly.
        assert_eq!(
            InvitationRefusal::Withdrawn.wire_reason(),
            "the owner withdrew this invitation"
        );
    }

    #[tokio::test]
    async fn cut_peer_refused_in_auth_key_enrolment() {
        use filament_transport::net::Transport;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        #[derive(Default)]
        struct CaptureTransport {
            controls: std::sync::Mutex<Vec<Value>>,
        }
        #[async_trait::async_trait]
        impl Transport for CaptureTransport {
            async fn send_control(&self, msg: &Value) -> anyhow::Result<()> {
                self.controls.lock().unwrap().push(msg.clone());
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
            fn is_alive(&self) -> bool {
                true
            }
            fn is_dead(&self) -> bool {
                false
            }
            fn as_any(&self) -> &dyn std::any::Any {
                self
            }
        }

        let owner_root = temp_root("cut-enroll-owner");
        let owner_store = DeviceStore::open(&owner_root);
        let owner_pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let owner = Ed25519KeyPair::from_pkcs8(owner_pkcs8.as_ref()).unwrap();
        {
            let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
            let phrase_sk = phrase.signing_key();
            let phrase_pk = phrase_sk.public_key();
            let genesis_cred = tunlion_objects::Credential {
                kind: tunlion_objects::CredKind::Phrase,
                key: phrase_pk.clone(),
                label: "recovery phrase".into(),
                held_on: None,
            };
            let genesis_obj = tunlion_objects::Object::Genesis { cred: genesis_cred };
            let genesis_signed = tunlion_objects::Signed::sign(genesis_obj, phrase_pk.clone(), |m| phrase_sk.sign(m).to_vec());
            let mut ps = crate::access_store::PersistentAccessStore::open(&owner_root).unwrap();
            ps.set_root(tunlion_objects::owner_fingerprint(&phrase_pk)).unwrap();
            ps.insert_signed(&genesis_signed).unwrap();
            let self_dev = OverlayKey::new(owner_root.join(crate::recv::store::OVERLAY_KEY_FILE)).public_key_bytes().unwrap();
            let mesh_obj = tunlion_objects::Object::Mesh { window: 3600, until: None };
            ps.insert_signed(&tunlion_objects::Signed::sign(mesh_obj, phrase_pk.clone(), |m| phrase_sk.sign(m).to_vec())).unwrap();
            let enrol_obj = tunlion_objects::Object::Enrol { device: self_dev, until: None, name: None };
            ps.insert_signed(&tunlion_objects::Signed::sign(enrol_obj, phrase_pk.clone(), |m| phrase_sk.sign(m).to_vec())).unwrap();
            let pub_bytes: [u8; 32] = owner.public_key().as_ref().try_into().unwrap();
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
            std::fs::write(owner_root.join("access").join("owner-device.pkcs8"), owner_pkcs8.as_ref()).unwrap();
        }
        let owner_overlay = OverlayKey::new(owner_root.join("overlay.key"));
        let verifier_pub = owner_overlay.public_key_bytes().unwrap();

        let enroll_seed = [0x15u8; 32];
        let enroll_kp = Ed25519KeyPair::from_seed_unchecked(&enroll_seed).unwrap();
        let device_kp = Ed25519KeyPair::from_seed_unchecked(&[0x26; 32]).unwrap();
        let device_pub: [u8; 32] = device_kp.public_key().as_ref().try_into().unwrap();

        let now = now_secs();
        let inv = Invitation::mint(filament_cap::ephemeral::MintParams {
            owner_uk: &owner,
            enroll_private_key: enroll_seed,
            caps: vec!["transfer".into()],
            expires: now + 3600,
            max_offline: 600,
            reuse: filament_cap::ephemeral::Reuse::Once,
            ephemeral: false,
            owner_name: "cut-peer".into(),
            routes: Vec::new(),
        })
        .unwrap();

        let svc = EnrollmentService::new(
            owner_store.clone(),
            owner_overlay,
            "owner".to_string(),
            Arc::new(crate::host::NoLog),
        );

        let host: Arc<dyn crate::host::HostServices> = Arc::new(crate::host::NoHost);
        let link = crate::shell_gate::link_fixture::link(host.clone(), Some([0x42; 32]), Some([0x33; 32]));
        let (mut conn, _far) = crate::shell_gate::link_fixture::conn_with(host, link).await;
        let pid = crate::shell_gate::link_fixture::PID.to_string();
        let cap_t = Arc::new(CaptureTransport::default());
        conn.link_mut(&pid).unwrap().transport = Some(cap_t.clone());
        let cache = crate::access_store::SharedAccessStore::new();
        cache.set_cut_snapshot(crate::access_store::CutSnapshot::Active(
            std::iter::once(device_pub).collect(),
        ));
        conn.set_access_cache(cache);

        let nonce = svc
            .runtime()
            .generate_nonce_at(&pid, std::time::Instant::now())
            .unwrap();
        let payload = EnrollmentPayload::build(
            inv,
            device_pub,
            &enroll_kp,
            &device_kp,
            nonce,
            verifier_pub,
        );

        svc.handle_auth_key_enroll_response(&mut conn, pid.clone(), payload.to_json())
            .await;

        let sent = cap_t.controls.lock().unwrap().clone();
        assert!(
            sent.iter()
                .any(|m| m["type"].as_str() == Some("identity-auth-key-enroll-error")),
            "expected enroll error frame in {sent:?}"
        );
        assert!(conn.link(&pid).is_none(), "cut peer link must be dropped");
        assert!(
            owner_store.devices_records().is_empty(),
            "cut peer must not be persisted into devices store"
        );
        let _ = std::fs::remove_dir_all(&owner_root);
    }
}

#[cfg(test)]
mod own_device_tests {
    use super::own_device_needs_proof;

    #[test]
    fn only_the_owners_own_persistent_device_waits_for_owner_proof() {
        assert!(own_device_needs_proof(true, true));
        assert!(!own_device_needs_proof(true, false), "not recorded as a device: nothing offered (fail closed)");
        assert!(!own_device_needs_proof(false, true), "a runner leaves; it is never enrolled");
    }
}

/// What a joiner refused by the access store is told. Only a device the
/// owner cut is told it is frozen or removed; a store this device did not
/// read just now says so and claims nothing about the joiner. Pure.
pub(crate) fn enroll_refusal(standing: crate::access_store::PeerStanding) -> String {
    match standing {
        crate::access_store::PeerStanding::Cut => "this device is frozen or removed; enrollment denied".to_string(),
        _ => format!("{}; enrollment denied, try again", crate::access_store::STANDING_UNKNOWN),
    }
}

#[cfg(test)]
mod enroll_refusal_tests {
    use crate::access_store::PeerStanding;

    /// A joiner is told it is frozen or removed only when the owner cut it;
    /// a store not read just now refuses in its own words. Before, a 0.9.10
    /// daemon on 0.9.9 state refused every joiner as "frozen or removed".
    #[test]
    fn only_a_cut_joiner_is_told_it_is_frozen_or_removed() {
        assert!(super::enroll_refusal(PeerStanding::Cut).contains("frozen or removed"));
        let unknown = super::enroll_refusal(PeerStanding::Unknown);
        assert!(!unknown.contains("frozen") && !unknown.contains("removed") && !unknown.contains("revoked"), "{unknown}");
        assert!(unknown.contains(crate::access_store::STANDING_UNKNOWN), "{unknown}");
        let src = tunlion_source_scan::source!("enrollment.rs");
        let body = src.split("Ok((enroll_pub, device_pub, ak)) => {").nth(1).unwrap();
        let body = &body[..body.find("// Burn ON SUCCESS").unwrap()];
        assert!(body.contains("self.deny(&t, &enroll_refusal(standing))"), "the joiner's refusal is not the standing's words:\n{body}");
    }
}
