//! Invitation APIs: one shared policy, no client-side parsing.
//!
//! The types in this module are the UniFFI records Android binds. They carry no
//! possession seed and no recovery words: an invitation token is returned as
//! opaque bytes, and a preview reports the exact signed ceiling.
//!
//! `join_invitation` runs the real `filament_peerloop::recv::join::drive` on
//! this Core's engine slot. It deliberately does NOT bootstrap an owner
//! identity: a blank device must be able to join, and joining must not make the
//! device an owner.

use crate::{Core, CoreError};
use filament_cap::ephemeral::Reuse;
use filament_peerloop::invitation::{
    self as policy, InvitationKind, InvitationRequest, Outstanding,
};
use filament_peerloop::recv::join::{JoinFailure, JoinRequest, JOIN_BUDGET};
use filament_peerloop::recv::store::{sanitize_device_name, DeviceStore, OverlayKey};
use filament_peerloop::recv::store::CoreLease;
use filament_peerloop::host::{HostServices, LogSink, NoLog};
use filament_peerloop::driver::Cancellation;
use filament_transport::TransportContext;
use std::sync::Arc;
use std::time::Duration;

use crate::host::{CoreHost, CoreSettings};

/// The shared relationship vocabulary, mirrored as a UniFFI enum so Kotlin
/// never invents a second classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EnrollmentRelationship {
    OrdinaryPair,
    OwnDevice,
    OtherPerson,
    TemporaryWorker,
    /// The token does not carry the owner's intended relationship.
    Unknown,
}

impl From<filament_id::enrollment::Relationship> for EnrollmentRelationship {
    fn from(value: filament_id::enrollment::Relationship) -> Self {
        match value {
            filament_id::enrollment::Relationship::OrdinaryPair => Self::OrdinaryPair,
            filament_id::enrollment::Relationship::OwnDevice => Self::OwnDevice,
            filament_id::enrollment::Relationship::OtherPerson => Self::OtherPerson,
            filament_id::enrollment::Relationship::TemporaryWorker => Self::TemporaryWorker,
            filament_id::enrollment::Relationship::Unknown => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CoreInvitationKind {
    Device,
    Person,
    Runner,
}

impl From<CoreInvitationKind> for InvitationKind {
    fn from(value: CoreInvitationKind) -> Self {
        match value {
            CoreInvitationKind::Device => Self::Device,
            CoreInvitationKind::Person => Self::Person,
            CoreInvitationKind::Runner => Self::Runner,
        }
    }
}

/// How many claims an invitation admits. `reusable` means no numeric limit;
/// otherwise `max_uses` is the limit (1 for a single use).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct CoreInvitationReuse {
    pub max_uses: Option<u32>,
    pub reusable: bool,
}

impl CoreInvitationReuse {
    pub(crate) fn to_policy(self) -> Result<Reuse, CoreError> {
        if self.reusable {
            if self.max_uses.is_some() {
                return Err(CoreError::Usage(
                    "an invitation cannot be both reusable and numerically limited".into(),
                ));
            }
            return Ok(Reuse::Reusable);
        }
        match self.max_uses {
            None | Some(1) => Ok(Reuse::Once),
            Some(n) => Ok(Reuse::N(n)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CoreInvitationInput {
    pub owner_name: String,
    pub invitee_name: Option<String>,
    pub kind: CoreInvitationKind,
    /// Empty means the kind's current default (inbox transfer only). Mount is
    /// an explicit opt-in. The requested ceiling, never an effective access
    /// claim.
    pub capabilities: Vec<String>,
    pub expires_secs: u64,
    pub reuse: CoreInvitationReuse,
    pub ephemeral: bool,
    /// `route:<cidr>` prefixes; required iff the ceiling names `route`.
    pub routes: Vec<String>,
    /// The deliberate confirmation for shell/all-ports.
    pub confirm_remote_authority: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CoreInvitationPreview {
    pub owner_name: String,
    pub relationship: EnrollmentRelationship,
    /// The exact signed ceiling, with `route` expanded to `route:<cidr>`.
    pub requested_capabilities: Vec<String>,
    pub expires: u64,
    pub max_offline: u64,
    pub max_uses: Option<u32>,
    pub reusable: bool,
    pub ephemeral: bool,
    pub expired: bool,
}

fn reuse_fields(reuse: &Reuse) -> (Option<u32>, bool) {
    match reuse {
        Reuse::Once => (Some(1), false),
        Reuse::N(n) => (Some(*n), false),
        Reuse::Reusable => (None, true),
    }
}

fn preview_from_policy(preview: policy::InvitationPreview) -> CoreInvitationPreview {
    let (max_uses, reusable) = reuse_fields(&preview.reuse);
    CoreInvitationPreview {
        // A claim the invitation makes: cleaned before any screen prints it.
        owner_name: filament_peerloop::own_enrol::claimed_name(&preview.owner_name),
        relationship: preview.relationship.into(),
        requested_capabilities: preview.review.requested_capabilities,
        expires: preview.expires,
        max_offline: preview.max_offline,
        max_uses,
        reusable,
        ephemeral: preview.ephemeral,
        expired: preview.expired,
    }
}

fn input_to_policy(input: CoreInvitationInput) -> Result<InvitationRequest, CoreError> {
    Ok(InvitationRequest {
        owner_name: input.owner_name,
        invitee_name: input.invitee_name,
        kind: input.kind.into(),
        capabilities: input.capabilities,
        expires_secs: input.expires_secs,
        reuse: input.reuse.to_policy()?,
        ephemeral: input.ephemeral,
        routes: input.routes,
        confirm_remote_authority: input.confirm_remote_authority,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CoreOutstandingInvitation {
    pub id: String,
    pub name: Option<String>,
    pub kind: Option<String>,
    pub allow: Option<Vec<String>>,
    pub uses: u64,
    pub max_uses: Option<u64>,
    pub unlimited: bool,
    pub uses_left: Option<u64>,
    pub expires: u64,
    pub created: Option<u64>,
}

fn outstanding_row(value: &Outstanding) -> CoreOutstandingInvitation {
    let (max_uses, unlimited, uses_left) = match value.total {
        Some(Some(total)) => (
            Some(total),
            false,
            Some(total.saturating_sub(value.uses)),
        ),
        Some(None) => (None, true, None),
        None => (None, false, None),
    };
    CoreOutstandingInvitation {
        id: value.id().to_string(),
        name: value.name.clone(),
        kind: value.kind.clone(),
        allow: value.allow.clone(),
        uses: value.uses,
        max_uses,
        unlimited,
        uses_left,
        expires: value.expires,
        created: value.created,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CoreJoinResult {
    pub name: String,
    pub owner_name: String,
    /// The device public key, hex. Never a private key.
    pub device_pub: String,
    pub ceiling: Vec<String>,
    pub expires: u64,
    pub ephemeral: bool,
    /// For a signed own-device invitation: one line saying whose devices this
    /// one joined (the owner's name cleaned, the start of its key). The app
    /// shows it as information; there is no question and no answer, because
    /// claiming the invitation was this device's consent and the owner said
    /// yes when it signed. `None` for a person's or a runner's invitation.
    pub joining_line: Option<String>,
}

impl Core {
    /// Preview an invitation token. The bytes are the text file's contents
    /// (`filament-invite:v2:...`); UTF-8 input is required.
    pub fn preview_invitation(&self, bytes: Vec<u8>) -> Result<CoreInvitationPreview, CoreError> {
        let text = String::from_utf8(bytes)
            .map_err(|_| CoreError::Usage("invitation is not UTF-8 text".into()))?;
        let invitation = filament_cap::ephemeral::parse_invitation(&text)
            .map_err(|e| CoreError::Usage(format!("{e:#}")))?;
        Ok(preview_from_policy(policy::preview_invitation(
            &invitation,
            filament_id::now_secs(),
        )))
    }

    /// Preview exactly what a create request would ask for, before minting.
    pub fn preview_invitation_request(
        &self,
        request: CoreInvitationInput,
    ) -> Result<CoreInvitationPreview, CoreError> {
        let request = input_to_policy(request)?;
        let preview = policy::preview_request(&request, filament_id::now_secs())
            .map_err(|e| CoreError::Usage(format!("{e:#}")))?;
        Ok(preview_from_policy(preview))
    }

    /// Mint and arm an invitation. Only the owner identity can do this; a
    /// joined device has no owner key and is refused by name.
    pub fn create_invitation(
        &self,
        request: CoreInvitationInput,
    ) -> Result<Vec<u8>, CoreError> {
        let store = DeviceStore::open(&self.dir);
        let owner = filament_peerloop::owner_authority::load_owner_device_signer(&self.dir)?;
        let request = input_to_policy(request)?;
        let minted = policy::mint_armed(&store, &owner, &request, filament_id::now_secs())
            .map_err(|e| CoreError::Usage(format!("{e:#}")))?;
        Ok(minted.token_text().into_bytes())
    }

    /// Every invitation that can still be claimed on this device.
    pub fn invitations(&self) -> Result<Vec<CoreOutstandingInvitation>, CoreError> {
        let store = DeviceStore::open(&self.dir);
        Ok(policy::outstanding(&store, filament_id::now_secs())
            .iter()
            .map(outstanding_row)
            .collect())
    }

    /// Withdraw invitations by name or id prefix. Returns the labels it
    /// withdrew; an unmatched selector is a usage error, not a silent success.
    pub fn withdraw_invitation(&self, selector: String) -> Result<Vec<String>, CoreError> {
        let store = DeviceStore::open(&self.dir);
        let now = filament_id::now_secs();
        let all = policy::outstanding(&store, now);
        let selected = policy::select(&all, &selector);
        if selected.is_empty() {
            return Err(CoreError::Usage(format!(
                "no outstanding invitation matches '{selector}'"
            )));
        }
        let mut withdrawn = Vec::with_capacity(selected.len());
        for invitation in selected {
            policy::withdraw(&store, invitation, now).map_err(|refusal| {
                CoreError::Config(format!(
                    "could not withdraw {}: {refusal:?}",
                    invitation.label()
                ))
            })?;
            withdrawn.push(invitation.label());
        }
        Ok(withdrawn)
    }

    /// The capability vocabulary this core can express in a signed invitation
    /// and enforce as a ceiling. It is not a claim that every serving backend
    /// (a mount daemon, a PTY) is compiled into this profile.
    pub fn servable_capabilities(&self) -> Vec<String> {
        policy::servable_capabilities()
    }

    /// The device name recorded in this config directory's `config` file.
    ///
    /// A name the owner signed for this device wins over the local one, so
    /// the device goes by the one name every other device calls it.
    pub fn device_name(&self) -> Option<String> {
        Core::this_device(&self.dir).chosen()
    }

    /// A name this device can be served under, from `hint` (the platform's
    /// own word for it, such as the phone model): cleaned, and with four hex
    /// digits of its key when the mesh cannot serve the word itself. The
    /// person may edit it; it is only a start. Never empty.
    pub fn suggest_device_name(&self, hint: String) -> String {
        // A label: lowercase letters and digits, one dash between words.
        let mut label = String::new();
        for c in sanitize_device_name(&hint).chars() {
            if c.is_ascii_alphanumeric() {
                label.push(c.to_ascii_lowercase());
            } else if !label.ends_with('-') && !label.is_empty() {
                label.push('-');
            }
        }
        let label = label.trim_end_matches('-').chars().take(40).collect::<String>();
        let clean = if label.is_empty() { "phone".to_string() } else { label };
        match OverlayKey::in_dir(&self.dir).public_key_bytes() {
            Ok(key) => filament_peerloop::access_store::servable_name(&clean, &key),
            Err(_) => clean,
        }
    }

    /// The name this device goes by when nobody typed one: the name chosen
    /// for it (signed or proposed), unless that is only its own key-derived
    /// default (`device-557a`, left by an earlier nameless join), else
    /// [`Self::suggest_device_name`] from `hint`, the platform's word for it
    /// (on Android the owner-set device name, else the model).
    pub fn default_device_name(&self, hint: String) -> String {
        let this = Core::this_device(&self.dir);
        let derived = this.unchosen("");
        this.chosen()
            .filter(|chosen| !chosen.trim().is_empty() && *chosen != derived)
            .unwrap_or_else(|| self.suggest_device_name(hint))
    }

    /// THE name this device proposes when it introduces itself on a join (a
    /// code, a join key, an invitation): the typed name, cleaned, else
    /// [`Self::default_device_name`]. A blank never reaches the join, so a
    /// join never files this device under a key suffix.
    pub fn proposed_name(&self, typed: Option<String>, hint: String) -> String {
        typed
            .map(|t| sanitize_device_name(&t))
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| self.default_device_name(hint))
    }

    /// Set the local device name under the config lock.
    pub fn set_device_name(&self, name: String) -> Result<(), CoreError> {
        let clean = sanitize_device_name(&name);
        if clean.is_empty() {
            return Err(CoreError::Usage("a device name cannot be empty".into()));
        }
        DeviceStore::open(&self.dir)
            .set_device_name(&clean)
            .map_err(|e| CoreError::Config(format!("{e:#}")))
    }

    /// Join an owner's fleet with an invitation file's bytes.
    ///
    /// Blocking, like `receive_code`: the caller's `timeout` is the whole join
    /// budget and defaults to the CLI's 60 seconds. It runs the real shared
    /// join driver on this Core's runtime. A blank config directory is expected
    /// and is NOT turned into an owner: no owner key is minted, and the join
    /// acknowledgement is refused if one appears before it is stored.
    pub fn join_invitation(
        &self,
        bytes: Vec<u8>,
        name: String,
        timeout: Option<u64>,
    ) -> Result<CoreJoinResult, CoreError> {
        let text = String::from_utf8(bytes)
            .map_err(|_| CoreError::Usage("invitation is not UTF-8 text".into()))?;
        let invitation = filament_cap::ephemeral::parse_invitation(&text)
            .map_err(|e| CoreError::Usage(format!("{e:#}")))?;
        if filament_id::now_secs() >= invitation.expires {
            return Err(CoreError::Usage("this invitation has expired".into()));
        }
        let proposed_name = sanitize_device_name(&name);
        if proposed_name.is_empty() {
            return Err(CoreError::Usage("a device name cannot be empty".into()));
        }
        let timeout = timeout.unwrap_or(JOIN_BUDGET.as_secs()).max(1);
        let mut claim = crate::StartClaim::acquire(self)?;
        let (parts, lease) = self.prepare_join()?;
        let JoinParts {
            server,
            relay,
            transport_context,
            log,
            host,
            store,
            overlay,
        } = parts;

        let (done_tx, done_rx) = std::sync::mpsc::channel::<Result<CoreJoinResult, CoreError>>();
        let dir = self.dir.clone();
        let dispatch = move |stop: Cancellation, _readiness: filament_peerloop::driver::Readiness| async move {
            let hold_log = log.clone();
            let request = JoinRequest {
                server,
                invitation,
                proposed_name,
                peer_name: None,
                relay,
                lease: None,
                timeout: Duration::from_secs(timeout),
                quiet: true,
            };
            let result = filament_peerloop::recv::join::drive(
                request,
                &store,
                &overlay,
                transport_context,
                log,
                host,
                &stop,
            )
            .await;
            let mapped = match result {
                Ok(outcome) => {
                    // Claiming the invitation was this device's consent: the
                    // inviter is recorded now, and the line says whose devices
                    // this one joined. A failed record is said, not dropped.
                    let joining_line = outcome.own_inviter.map(|inv| {
                        if let Err(e) = filament_peerloop::own_enrol::record_inviter(&dir, inv) {
                            hold_log.say(&format!("own-device join: could not record the inviter: {e:#}"));
                        }
                        filament_peerloop::own_enrol::joining_line(&outcome.owner_name, &inv.fleet_user)
                    });
                    Ok(CoreJoinResult {
                        name: outcome.name,
                        owner_name: filament_peerloop::own_enrol::claimed_name(&outcome.owner_name),
                        device_pub: hex::encode(outcome.device_pub),
                        ceiling: outcome.ceiling,
                        expires: outcome.expires,
                        ephemeral: outcome.ephemeral,
                        joining_line,
                    })
                }
                Err(JoinFailure::Cancelled) => Err(CoreError::Cancelled),
                Err(JoinFailure::Usage(text)) => Err(CoreError::Usage(text)),
                Err(JoinFailure::Timeout(text)) => Err(CoreError::Unreachable(text)),
                Err(JoinFailure::Denied(text)) => Err(CoreError::Refused(text)),
                Err(JoinFailure::Signaling(text)) | Err(JoinFailure::Storage(text)) => {
                    Err(CoreError::Engine(text))
                }
            };
            let _ = done_tx.send(mapped);
            Ok::<(), String>(())
        };

        let generation = claim.generation();
        let (_handle, engine, _watch) = self.spawn_engine(dispatch)?;
        claim.install(engine)?;
        let published = self.publish_one_shot(lease);
        let result = done_rx.recv().unwrap_or_else(|_| {
            Err(CoreError::Engine(
                "the join dispatch ended without a result".into(),
            ))
        });
        let settled = self.settle_one_shot(generation);
        match result {
            Err(CoreError::Cancelled) => Err(CoreError::Cancelled),
            other => {
                published?;
                settled?;
                other
            }
        }
    }

    /// Join a mesh with a join key (a `tlk_` key, as `up --join-key` takes),
    /// through the shared join-key driver the CLI uses. The key arrives
    /// as bytes, is held in zeroized memory, and never reaches a log, an error
    /// or the result. A group key never makes this device one of an owner's
    /// own devices (an owned key does, with no ask), so the result has no
    /// owner question. Blocking, like
    /// [`Self::join_invitation`], with the same budget; call it off the UI
    /// thread. A device that already holds a mesh is refused before anything
    /// is sent.
    pub fn join_with_key(
        &self,
        key: Vec<u8>,
        name: String,
        timeout: Option<u64>,
    ) -> Result<CoreJoinResult, CoreError> {
        let key = zeroize::Zeroizing::new(key);
        let token = parse_join_key(&key)?;
        let proposed_name = sanitize_device_name(&name);
        if proposed_name.is_empty() {
            return Err(CoreError::Usage("a device name cannot be empty".into()));
        }
        if filament_peerloop::access_store::PersistentAccessStore::exists(&self.dir) {
            return Err(CoreError::Refused(
                "this device already belongs to a mesh, so the join key was not used".into(),
            ));
        }
        let timeout = timeout.unwrap_or(JOIN_BUDGET.as_secs()).max(1);

        let mut claim = crate::StartClaim::acquire(self)?;
        let (parts, lease) = self.prepare_join()?;
        let JoinParts { server, relay, transport_context, log, host, overlay, .. } = parts;
        let self_key = overlay
            .public_key_bytes()
            .map_err(|e| CoreError::Identity(format!("this device's key: {e}")))?;

        let (done_tx, done_rx) = std::sync::mpsc::channel::<Result<CoreJoinResult, CoreError>>();
        let dir = self.dir.clone();
        let dispatch = move |stop: Cancellation, _readiness: filament_peerloop::driver::Readiness| async move {
            let run = filament_peerloop::recv::join_authkey::join_with_authkey(
                &server,
                &token,
                &dir,
                self_key,
                &proposed_name,
                relay,
                Duration::from_secs(timeout),
                transport_context,
                host,
                log,
            );
            let mapped = match stop.run(run).await {
                filament_peerloop::driver::DriverOutcome::Cancelled => Err(CoreError::Cancelled),
                filament_peerloop::driver::DriverOutcome::Returned(Ok(outcome)) => Ok(CoreJoinResult {
                    name: proposed_name.clone(),
                    owner_name: String::new(),
                    device_pub: hex::encode(self_key),
                    ceiling: outcome.groups,
                    expires: key_member_until(&dir, &self_key),
                    ephemeral: outcome.ephemeral,
                    joining_line: None,
                }),
                // The driver's words name no key material (the token is
                // never formatted), so they are safe to show.
                filament_peerloop::driver::DriverOutcome::Returned(Err(e)) => {
                    Err(CoreError::Refused(format!("join key refused: {e:#}")))
                }
            };
            drop(token);
            let _ = done_tx.send(mapped);
            Ok::<(), String>(())
        };

        let generation = claim.generation();
        let (_handle, engine, _watch) = self.spawn_engine(dispatch)?;
        claim.install(engine)?;
        let published = self.publish_one_shot(lease);
        let result = done_rx.recv().unwrap_or_else(|_| {
            Err(CoreError::Engine("the join dispatch ended without a result".into()))
        });
        let settled = self.settle_one_shot(generation);
        match result {
            Err(CoreError::Cancelled) => Err(CoreError::Cancelled),
            other => {
                published?;
                settled?;
                Ok(other?)
            }
        }
    }

    fn prepare_join(&self) -> Result<(JoinParts, CoreLease), CoreError> {
        let store = DeviceStore::open(&self.dir);
        let settings =
            CoreSettings::load(&self.dir).map_err(|e| CoreError::Config(e.to_string()))?;
        let server = crate::resolve_server(&settings)?;
        // NO identity bootstrap here. A blank device joining is the normal
        // case; `persist_join_ack` is what refuses a config that gained an
        // owner key while the join was in flight.
        let lease = store
            .try_acquire_engine_lease()
            .map_err(|e| CoreError::Engine(format!("engine lease: {e}")))?
            .ok_or(CoreError::EngineLease)?;
        let overlay = OverlayKey::in_dir(&self.dir);
        let log: Arc<dyn LogSink> = Arc::new(NoLog);
        let host: Arc<dyn HostServices> = Arc::new(CoreHost::new(
            self.dir.clone(),
            store.clone(),
            settings.clone(),
            overlay.clone(),
        ));
        let settings_for_peer = settings.clone();
        let settings_for_membership = settings.clone();
        let transport_context = TransportContext::new(
            Some(filament_transport::net::signaling_dns_cache_path(&self.dir)),
            move |key, peer| settings_for_peer.setting(key, peer),
            move |peer| settings_for_membership.membership(peer),
        );
        Ok((
            JoinParts {
                server,
                relay: settings.relay_only(),
                transport_context,
                log,
                host,
                store,
                overlay,
            },
            lease,
        ))
    }
}

/// The longest join key accepted: a `tlk_` key is 4 + about 33 characters.
pub const MAX_JOIN_KEY_BYTES: usize = 128;

/// When this device's key membership ends, from its own store right after the
/// join: the engine's `until` for it. 0 when it has no end or cannot be read.
fn key_member_until(dir: &std::path::Path, self_key: &[u8; 32]) -> u64 {
    use filament_peerloop::authkey_access::{self_membership, SelfMembership};
    let Ok(ps) = filament_peerloop::access_store::PersistentAccessStore::open_shared(dir) else { return 0 };
    let now = filament_peerloop::access_store::now_utc_secs();
    match self_membership(ps.store(), self_key, ps.local_state(), now) {
        Some(SelfMembership::Key(m)) if m.until > 0 && m.until < i64::MAX / 2 => m.until as u64,
        _ => 0,
    }
}

/// A join key from the app's bytes: bounded, UTF-8, `tlk_` and 24 bytes of
/// payload. The error never repeats the input.
fn parse_join_key(key: &[u8]) -> Result<filament_peerloop::authkey_access::AuthKeyToken, CoreError> {
    if key.is_empty() || key.len() > MAX_JOIN_KEY_BYTES {
        return Err(CoreError::Usage("that is not a join key".into()));
    }
    let text = std::str::from_utf8(key).map_err(|_| CoreError::Usage("that is not a join key".into()))?;
    filament_peerloop::authkey_access::AuthKeyToken::parse(text)
        .map_err(|_| CoreError::Usage("that is not a join key".into()))
}

struct JoinParts {
    server: String,
    relay: bool,
    transport_context: TransportContext,
    log: Arc<dyn LogSink>,
    host: Arc<dyn HostServices>,
    store: DeviceStore,
    overlay: OverlayKey,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_join_key_is_bounded_and_never_echoed() {
        let root = [7u8; 32];
        let token = filament_peerloop::authkey_access::AuthKeyToken::generate(&root).unwrap();
        let text = token.encode();
        let parsed = parse_join_key(text.as_bytes()).unwrap();
        assert_eq!(parsed, token);
        // surrounding whitespace, as pasted
        assert!(parse_join_key(format!("  {text}\n").as_bytes()).is_ok());
        for bad in [
            Vec::new(),
            b"tlk_".to_vec(),
            b"tlinv1-abc".to_vec(),
            vec![0xff, 0xfe, 0x00],
            vec![b'x'; MAX_JOIN_KEY_BYTES + 1],
            format!("{text}{}", "1".repeat(MAX_JOIN_KEY_BYTES)).into_bytes(),
        ] {
            let e = parse_join_key(&bad).unwrap_err().to_string();
            assert_eq!(e, "that is not a join key");
        }
        // the error for a near-miss names nothing of the input
        let near = format!("{}X", &text[..text.len() - 1]);
        let e = parse_join_key(near.as_bytes()).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(!e.contains(&text[4..12]), "{e}");
    }

    fn input(kind: CoreInvitationKind) -> CoreInvitationInput {
        CoreInvitationInput {
            owner_name: "alice".into(),
            invitee_name: Some("beta".into()),
            kind,
            capabilities: Vec::new(),
            expires_secs: 3600,
            reuse: CoreInvitationReuse {
                max_uses: Some(1),
                reusable: false,
            },
            ephemeral: false,
            routes: Vec::new(),
            confirm_remote_authority: false,
        }
    }

    /// The preview prints the invitation's owner name as a cleaned claim.
    #[test]
    fn the_preview_cleans_the_owner_name() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        crate::owner_key::bootstrap_registry(root.path()).unwrap();
        let mut request = input(CoreInvitationKind::Device);
        // Minting refuses control characters, but a bidi override is a format
        // character the token parser lets through: the preview must not print it.
        request.owner_name = "ali\u{202E}ce".into();
        let token = core.create_invitation(request).unwrap();
        let preview = core.preview_invitation(token).unwrap();
        assert_eq!(preview.owner_name, "alice");
    }

    #[test]
    fn a_preview_reports_the_exact_default_ceiling_without_minting() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        let preview = core.preview_invitation_request(input(CoreInvitationKind::Device)).unwrap();
        assert_eq!(preview.requested_capabilities, vec!["transfer".to_string()]);
        assert_eq!(preview.relationship, EnrollmentRelationship::OwnDevice);
        assert!(preview.max_uses == Some(1));
        assert!(!root.path().join(filament_peerloop::recv::store::ARMED_FILE).exists());
        assert!(!root.path().join("access").exists());
    }

    #[test]
    fn creating_requires_an_owner_identity_and_returns_opaque_bytes() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        assert!(core.create_invitation(input(CoreInvitationKind::Device)).is_err());
        crate::owner_key::bootstrap_registry(root.path()).unwrap();
        let token = core.create_invitation(input(CoreInvitationKind::Device)).unwrap();
        let preview = core.preview_invitation(token).unwrap();
        assert_eq!(preview.owner_name, "alice");
        assert_eq!(preview.requested_capabilities, vec!["transfer".to_string()]);
        assert_eq!(core.invitations().unwrap().len(), 1);
        assert!(!preview.requested_capabilities.iter().any(|c| c == "shell"));
    }

    #[test]
    fn a_route_preview_names_its_prefix_and_never_widens() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        let mut request = input(CoreInvitationKind::Device);
        request.capabilities = vec!["route".into()];
        assert!(core.preview_invitation_request(request.clone()).is_err());
        request.routes = vec!["10.0.0.5/24".into()];
        let preview = core.preview_invitation_request(request).unwrap();
        assert_eq!(
            preview.requested_capabilities,
            vec!["route:10.0.0.0/24".to_string()]
        );
    }

    #[test]
    fn joining_a_malformed_invitation_costs_no_engine_or_identity() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        let error = core
            .join_invitation(b"not an invitation".to_vec(), "phone".into(), Some(1))
            .unwrap_err();
        assert!(matches!(&error, CoreError::Usage(_)), "{error:?}");
        assert!(!root.path().join("access").exists());
        assert!(!root.path().join("identity/device-cert.json").exists());
    }

    #[test]
    fn the_device_name_round_trips_through_the_config_lock() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        assert_eq!(core.device_name(), None);
        core.set_device_name("phone".into()).unwrap();
        assert_eq!(core.device_name().as_deref(), Some("phone"));
        assert!(core.set_device_name("  ".into()).is_err());
    }

    /// One choice of the name a joining device proposes: typed (cleaned)
    /// wins; else its chosen name, unless that is only its key-derived
    /// default; else the suggestion from the platform's word. Never blank,
    /// never `device-<hex>`.
    #[test]
    fn a_join_proposes_the_typed_name_else_the_chosen_else_the_suggestion() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        let hint = || "Ada's Pixel".to_string();
        assert_eq!(core.proposed_name(Some(" kitchen ".into()), hint()), "kitchen");
        let suggested = core.suggest_device_name(hint());
        for blank in [None, Some(String::new()), Some("   ".into())] {
            assert_eq!(core.proposed_name(blank.clone(), hint()), suggested, "{blank:?}");
        }
        assert_eq!(core.default_device_name(hint()), suggested);
        assert!(!suggested.starts_with("device-"), "{suggested}");
        // A name recorded by an earlier nameless join is not a choice.
        let derived = Core::this_device(&core.dir).unchosen("");
        assert!(derived.starts_with("device-"), "{derived}");
        core.set_device_name(derived.clone()).unwrap();
        assert_eq!(core.device_name().as_deref(), Some(derived.as_str()));
        assert_eq!(core.proposed_name(None, hint()), suggested);
        // A name the person chose is kept.
        core.set_device_name("hall-phone".into()).unwrap();
        assert_eq!(core.proposed_name(None, hint()), "hall-phone");
        assert_eq!(core.proposed_name(Some("x".into()), hint()), "x");
    }

    #[test]
    fn a_suggested_name_is_servable_and_never_empty() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        let pixel = core.suggest_device_name("Pixel 8 Pro".into());
        assert!(filament_peerloop::dns::servable(&pixel), "{pixel}");
        assert!(pixel.to_ascii_lowercase().starts_with("pixel"), "{pixel}");
        let blank = core.suggest_device_name("  ".into());
        assert!(!blank.is_empty() && filament_peerloop::dns::servable(&blank), "{blank}");
        // A word the mesh cannot serve gets the key's suffix rather than going unserved.
        let local = core.suggest_device_name("localhost".into());
        assert_ne!(local, "localhost");
        assert!(filament_peerloop::dns::servable(&local), "{local}");
        // The suggestion is only a start: nothing is recorded by asking.
        assert_eq!(core.device_name(), None);
    }
}
