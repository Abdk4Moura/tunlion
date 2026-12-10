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
use filament_id::UserKey;
use filament_peerloop::invitation::{
    self as policy, InvitationKind, InvitationRequest, Outstanding,
};
use filament_peerloop::recv::join::{JoinFailure, JoinRequest, JOIN_BUDGET};
use filament_peerloop::recv::store::{sanitize_device_name, DeviceStore, OverlayKey};
use filament_peerloop::recv::store::CoreLease;
use filament_peerloop::host::{HostServices, LogSink, NoLog};
use filament_peerloop::driver::Cancellation;
use filament_peerloop::pair::{PairEnd, PairEnv, PairRequest, PairSignaling};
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
    /// For a signed own-device invitation: the question the app MUST show
    /// this device's person, word for word (the owner's name cleaned and
    /// quoted), with a No that is the default. Joining as one of that owner's
    /// devices gives the owner full control of this device. Only the person's
    /// explicit Yes, passed to [`Core::answer_owner`] with this result's
    /// `device_pub`, lets this device take that owner's mesh; never answer it
    /// on the person's behalf. `None` for a person's or a runner's invitation.
    pub owner_consent: Option<String>,
}

/// A join's owner question still waiting for an answer (see
/// [`Core::pending_owner_consent`]).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingOwnerConsent {
    pub device_pub: String,
    pub question: String,
}

/// What an answer to a join's `owner_consent` question did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OwnerAnswer {
    /// Yes: this device may now take that owner's mesh once enrolled.
    Recorded,
    /// An earlier Yes is already recorded; this answer changed nothing.
    AlreadyRecorded,
    /// No: the held question is forgotten; nothing was recorded.
    Declined,
    /// No question was waiting for this join; nothing changed.
    NothingWaiting,
}

impl Core {
    /// The person's answer to a join's `owner_consent` question, which the
    /// app MUST have shown them. Call it only from the person's explicit
    /// choice, never by default or on their behalf. `device_pub` is the join
    /// result's: an answer counts only for the join it was asked about. Yes
    /// records the device it joined under as the one that may hand it its
    /// mesh; no forgets it. Returns what the answer did, so the app's result
    /// line is true whatever happened before (a Yes already recorded, say).
    pub fn answer_owner(&self, device_pub: String, yes: bool) -> Result<OwnerAnswer, CoreError> {
        use filament_peerloop::own_enrol;
        let joined: [u8; 32] = hex::decode(device_pub.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| CoreError::Usage("device_pub is not a 32-byte hex key".into()))?;
        match own_enrol::held_join(&self.dir) {
            Some(held) if held != joined => {
                Err(CoreError::Refused("this answer is for another join than the one waiting for it".into()))
            }
            Some(_) if !yes => {
                own_enrol::decline_pending_inviter(&self.dir, &joined);
                Ok(OwnerAnswer::Declined)
            }
            Some(_) => match own_enrol::accept_pending_inviter(&self.dir, &joined) {
                Ok(true) => Ok(OwnerAnswer::Recorded),
                Ok(false) => Ok(OwnerAnswer::NothingWaiting),
                Err(e) => Err(CoreError::Refused(format!("{e:#}"))),
            },
            // Nothing waiting: say whether an earlier Yes for THIS join stands,
            // never "declined", and never another join's Yes.
            None if own_enrol::recorded_inviter(&self.dir).is_some()
                && own_enrol::recorded_join(&self.dir) == Some(joined) =>
            {
                Ok(OwnerAnswer::AlreadyRecorded)
            }
            None => Ok(OwnerAnswer::NothingWaiting),
        }
    }

    /// The owner question of a join still waiting for the person's answer,
    /// worded as when it was first asked, with that join's `device_pub`. The
    /// app asks it again on launch when it lost the question (closed, or
    /// failed after the join), so a held join is never left unanswered.
    /// `None` when nothing is waiting.
    pub fn pending_owner_consent(&self) -> Option<PendingOwnerConsent> {
        filament_peerloop::own_enrol::held_question(&self.dir)
            .map(|(joined, question)| PendingOwnerConsent { device_pub: hex::encode(joined), question })
    }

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
        let owner = UserKey::load(&store.keystore())
            .map_err(|e| CoreError::Identity(format!("{e:#}")))?
            .ok_or_else(|| {
                CoreError::Identity(
                    "this device has no owner identity; create one before minting an invitation"
                        .into(),
                )
            })?;
        let request = input_to_policy(request)?;
        let minted = policy::mint_armed(&store, owner.keypair(), &request, filament_id::now_secs())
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
    pub fn device_name(&self) -> Option<String> {
        DeviceStore::open(&self.dir).device_name()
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
        // A new own-device join supersedes any question an earlier one left
        // unanswered: it is forgotten now, so it can never refuse this join's
        // answers (say, when this join's own hold then fails).
        if invitation.own_device() {
            filament_peerloop::own_enrol::clear_held_join(&self.dir);
        }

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
                    // Held, not recorded: only the person's yes (answer_owner)
                    // records it. A failed hold still asks: the person's Yes
                    // then reads "nothing was recorded" (NothingWaiting), so
                    // they learn the truth; the failure is logged, not dropped.
                    let owner_consent = outcome.own_inviter.map(|inv| {
                        if let Err(e) = filament_peerloop::own_enrol::hold_pending_inviter(
                            &dir,
                            inv,
                            &outcome.device_pub,
                            &outcome.owner_name,
                            filament_peerloop::own_enrol::ClaimedBy::Invitation,
                        ) {
                            hold_log.say(&format!("own-device join: could not hold the owner question: {e:#}"));
                        }
                        filament_peerloop::own_enrol::consent_question(
                            &outcome.owner_name,
                            &inv.fleet_user,
                            filament_peerloop::own_enrol::ClaimedBy::Invitation,
                        )
                    });
                    Ok(CoreJoinResult {
                        name: outcome.name,
                        owner_name: filament_peerloop::own_enrol::claimed_name(&outcome.owner_name),
                        device_pub: hex::encode(outcome.device_pub),
                        ceiling: outcome.ceiling,
                        expires: outcome.expires,
                        ephemeral: outcome.ephemeral,
                        owner_consent,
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

    /// Join by a spoken pairing code another device shows (`tunlion add`):
    /// the claimer's side of the code ceremony, run by the shared driver
    /// (`filament_peerloop::pair`) with no terminal.
    ///
    /// Blocking, like `join_invitation`. `timeout` is the whole budget in
    /// seconds and defaults to [`CODE_JOIN_BUDGET`] (300): when the other side
    /// asks its person whether this is one of their devices, this device waits
    /// for that answer.
    ///
    /// A plain code pairs the two devices: `name` is what the other device is
    /// filed under here, `ceiling` and `expires` what this device lets it do
    /// and until when, and `owner_consent` is `None`. An own-device code
    /// (`add --for device`) certifies this device with the other device's
    /// owner key: the result then carries the `owner_consent` question,
    /// worded as the other device's claim, and nothing lets that owner hand
    /// this device its mesh until the person's explicit yes reaches
    /// [`Core::answer_owner`] with this result's `device_pub`.
    ///
    /// The code is never echoed in an error or a log line.
    pub fn join_code(
        &self,
        code: String,
        name: String,
        timeout: Option<u64>,
    ) -> Result<CoreJoinResult, CoreError> {
        let code = zeroize::Zeroizing::new(code);
        let code = parse_pairing_code(&code)?;
        let my_name = sanitize_device_name(&name);
        if my_name.is_empty() {
            return Err(CoreError::Usage("a device name cannot be empty".into()));
        }
        let timeout = timeout.unwrap_or(CODE_JOIN_BUDGET.as_secs()).max(1);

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
            let result = run_code_join(
                code,
                my_name,
                timeout,
                server,
                relay,
                PairEnv {
                    store,
                    overlay,
                    access_dir: dir.clone(),
                    transport_context,
                    log,
                    host,
                },
                &stop,
            )
            .await;
            let mapped = result.and_then(|(end, overlay)| code_join_result(&dir, end, &overlay));
            let _ = done_tx.send(mapped);
            Ok::<(), String>(())
        };

        let generation = claim.generation();
        let (_handle, engine, _watch) = self.spawn_engine(dispatch)?;
        claim.install(engine)?;
        let published = self.publish_one_shot(lease);
        let result = done_rx.recv().unwrap_or_else(|_| {
            Err(CoreError::Engine("the pairing dispatch ended without a result".into()))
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

    /// Join a mesh with a join key (a `tlk_` key, as `up --auth-key` takes),
    /// through the shared auth-key join driver the CLI uses. The key arrives
    /// as bytes, is held in zeroized memory, and never reaches a log, an error
    /// or the result. A key join never makes this device one of an owner's
    /// own devices, so the result has no owner question. Blocking, like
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
                    owner_consent: None,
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
                other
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
        let overlay = OverlayKey::new(self.dir.join("overlay.ed25519"));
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
            Some(self.dir.join("signaling-dns.json")),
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

/// The whole default budget of [`Core::join_code`]: a certless device may
/// wait for the other side's person to answer whether it is theirs.
pub const CODE_JOIN_BUDGET: Duration = Duration::from_secs(300);
/// The longest pairing code text accepted, before any parsing.
pub const MAX_CODE_LEN: usize = 128;

/// Validate a pairing code before any network work: bounded, not an
/// invitation, words and a nameplate of at least four digits (a 2 or 3 digit
/// one is a transfer code). The error never repeats the code.
fn parse_pairing_code(raw: &str) -> Result<zeroize::Zeroizing<String>, CoreError> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_CODE_LEN {
        return Err(CoreError::Usage(
            "that code doesn't look right, expected something like brave-otter-ruby-3141".into(),
        ));
    }
    if raw.starts_with(filament_cap::ephemeral::INVITE_PREFIX) {
        return Err(CoreError::Usage(
            "that is an invitation, not a pairing code; join it with join_invitation".into(),
        ));
    }
    let code = zeroize::Zeroizing::new(crate::parse_claim_code(raw)?);
    let (nameplate, _) = filament_pair::split_code(&code);
    if nameplate.len() < 4 {
        return Err(CoreError::Usage(
            "that looks like a one-time transfer code, not a pairing code; receive it with receive_code".into(),
        ));
    }
    Ok(code)
}

/// The headless side of a code pairing: no owner key here (a phone joining
/// never certifies the other device), no question is asked, and every screen
/// is silent. Temporary-access codes are refused by the trait's default.
struct HeadlessPair;

impl filament_peerloop::pair::PairEvents for HeadlessPair {
    fn owner_key(&self) -> Option<UserKey> {
        None
    }
}

/// Run the claimer's ceremony on its own signaling connection, bounded by
/// `timeout` and by `stop`. Either bound sends the driver `Interrupted` so it
/// leaves through its own cleanup, then waits for it briefly.
#[allow(clippy::too_many_arguments)]
async fn run_code_join(
    code: zeroize::Zeroizing<String>,
    my_name: String,
    timeout: u64,
    server: String,
    relay: bool,
    env: PairEnv,
    stop: &Cancellation,
) -> Result<(PairEnd, OverlayKey), CoreError> {
    use filament_transport::net::Ev;
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    let signaling = filament_transport::net::connect_signaling_owned(&env.transport_context, &server, tx.clone())
        .await
        .map_err(|e| CoreError::Unreachable(format!("signaling: {e:#}")))?;
    let request = PairRequest {
        server,
        code: Some(code.to_string()),
        name: None,
        my_name,
        my_uid: filament_peerloop::session::command_uid("p", &env.store.install_id()),
        relay,
        internal: false,
        for_person: false,
        posture: Vec::new(),
        enrol_ttl: None,
        custom_words: None,
        preview_nameplate: None,
        can_ask: false,
        ceremony_budget: filament_peerloop::pair::CEREMONY_BUDGET,
        stall: false,
    };
    drop(code);
    let mut events = HeadlessPair;
    let pairing = filament_peerloop::pair::drive(
        request,
        &env,
        PairSignaling { sio: signaling.client().clone(), tx: tx.clone(), rx },
        None,
        &mut events,
    );
    tokio::pin!(pairing);
    let budget = tokio::time::sleep(Duration::from_secs(timeout));
    tokio::pin!(budget);
    let bounded = tokio::select! {
        biased;
        _ = stop.run(std::future::pending::<()>()) => Err(CoreError::Cancelled),
        _ = &mut budget => Err(CoreError::Unreachable(format!(
            "no pairing finished within {timeout}s; the code may have ended, or the other device stopped waiting"
        ))),
        ended = &mut pairing => Ok(ended),
    };
    let ended = match bounded {
        Ok(ended) => ended,
        Err(why) => {
            let _ = tx.send(Ev::Interrupted);
            let _ = tokio::time::timeout(Duration::from_secs(5), &mut pairing).await;
            signaling.shutdown().await;
            return Err(why);
        }
    };
    signaling.shutdown().await;
    match ended {
        Ok(end) => Ok((end, env.overlay.clone())),
        Err(e) => Err(map_pair_error(&format!("{e:#}"))),
    }
}

/// The driver's error sentence, as the Core error kind it is. The driver's
/// sentences never carry the code.
fn map_pair_error(text: &str) -> CoreError {
    let refused = ["code rejected", "pairing REFUSED", "temporary access", "this code grants", "the other device uses an older version"];
    let usage = ["that is an invitation", "that code doesn't look right"];
    let unreachable = ["timed out", "the other device disconnected", "signaling closed", "pairing did not finish"];
    if usage.iter().any(|p| text.starts_with(p)) {
        CoreError::Usage(text.to_string())
    } else if refused.iter().any(|p| text.starts_with(p)) {
        CoreError::Refused(text.to_string())
    } else if unreachable.iter().any(|p| text.starts_with(p)) {
        CoreError::Unreachable(text.to_string())
    } else {
        CoreError::Engine(text.to_string())
    }
}

/// The FFI result of a finished code pairing. An own-device certification is
/// HELD for the person's answer, worded as the other device's claim.
fn code_join_result(dir: &std::path::Path, end: PairEnd, overlay: &OverlayKey) -> Result<CoreJoinResult, CoreError> {
    use filament_peerloop::own_enrol::{claimed_name, clear_held_join, consent_question, hold_pending_inviter, ClaimedBy};
    let PairEnd::Paired(out) = end else {
        return Err(CoreError::Engine("the pairing ended without pairing this device".into()));
    };
    if out.inviter_refused {
        return Err(CoreError::Refused(filament_peerloop::pair::inviter_refused_line(&out.name)));
    }
    let device_pub = match out.joined_device {
        Some(key) => key,
        None => overlay
            .public_key_bytes()
            .map_err(|e| CoreError::Engine(format!("this device's key: {e}")))?,
    };
    let owner_consent = out.own_inviter.map(|inv| {
        // This join's question replaces any earlier one left unanswered.
        clear_held_join(dir);
        // A failed hold still asks: the Yes then reads NothingWaiting, so the
        // person learns nothing was recorded (as `join_invitation` does).
        let _ = hold_pending_inviter(dir, inv, &device_pub, &out.owner_name, ClaimedBy::OtherDevice);
        consent_question(&out.owner_name, &inv.fleet_user, ClaimedBy::OtherDevice)
    });
    Ok(CoreJoinResult {
        name: out.name,
        owner_name: if out.joined_mesh { claimed_name(&out.owner_name) } else { String::new() },
        device_pub: hex::encode(device_pub),
        ceiling: out.ceiling,
        expires: out.expires,
        ephemeral: false,
        owner_consent,
    })
}

/// The longest join key accepted: a `tlk_` key is 4 + about 33 characters.
pub const MAX_JOIN_KEY_BYTES: usize = 128;

/// When this device's key membership ends, from its own store right after the
/// join: the engine's `until` for it. 0 when it has no end or cannot be read.
fn key_member_until(dir: &std::path::Path, self_key: &[u8; 32]) -> u64 {
    use filament_peerloop::authkey_access::{self_membership, SelfMembership};
    let Ok(ps) = filament_peerloop::access_store::PersistentAccessStore::open(dir) else { return 0 };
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

    /// A pairing code is checked before any network work, and no refusal
    /// repeats it.
    #[test]
    fn a_pairing_code_is_bounded_and_never_echoed() {
        let ok = parse_pairing_code("  Brave-Otter-Ruby-3141 ").expect("a pairing code");
        assert_eq!(ok.as_str(), "brave-otter-ruby-3141");
        for bad in [
            "",
            "plain",
            &"a-".repeat(80),
            "silver-heron-314",
            "filament-invite:v2:quietword-1234",
        ] {
            let err = parse_pairing_code(bad).expect_err(bad).to_string();
            // The refusal's example code is fixed text; none of the input is in it.
            assert!(!err.contains("quietword") && !err.contains("heron") && !err.contains("a-a-"), "{err}");
        }
        assert!(matches!(parse_pairing_code("silver-heron-314"), Err(CoreError::Usage(m)) if m.contains("transfer code")));
    }

    /// The driver's sentences land as the error kinds the app branches on.
    #[test]
    fn pairing_errors_map_to_their_kind() {
        assert!(matches!(map_pair_error("code rejected: invalid, codes burn after one use"), CoreError::Refused(_)));
        assert!(matches!(map_pair_error("pairing REFUSED: the code did not match"), CoreError::Refused(_)));
        assert!(matches!(map_pair_error("the other device disconnected before setup finished"), CoreError::Unreachable(_)));
        assert!(matches!(map_pair_error("that code doesn't look right"), CoreError::Usage(_)));
        assert!(matches!(map_pair_error("something else"), CoreError::Engine(_)));
    }

    /// An own-device code join is held as the other device's claim and asked
    /// as one; a plain pair holds nothing and asks nothing.
    #[test]
    fn an_own_device_code_join_is_held_as_the_other_devices_claim() {
        use filament_peerloop::own_enrol::{held_join, held_question, recorded_inviter, Inviter};
        use filament_peerloop::pair::{EnrolOutcome, PairOutcome};
        let root = tempfile::tempdir().unwrap();
        let overlay = OverlayKey::new(root.path().join("overlay.ed25519"));
        let me = [7u8; 32];
        let outcome = |inviter: Option<Inviter>| PairOutcome {
            name: "boxa".into(),
            joined_mesh: inviter.is_some(),
            own_inviter: inviter,
            joined_device: inviter.map(|_| me),
            owner_name: "boxa".into(),
            issued_device: None,
            ceiling: vec!["transfer".into()],
            expires: 9,
            inviter_refused: false,
            outcome: EnrolOutcome::Fine,
        };
        let refused = PairOutcome { inviter_refused: true, ..outcome(None) };
        let e = code_join_result(root.path(), PairEnd::Paired(refused), &overlay).unwrap_err();
        assert_eq!(e, CoreError::Refused(filament_peerloop::pair::inviter_refused_line("boxa")));
        let plain = code_join_result(root.path(), PairEnd::Paired(outcome(None)), &overlay).unwrap();
        assert!(plain.owner_consent.is_none());
        assert_eq!(plain.owner_name, "");
        assert_eq!(plain.ceiling, vec!["transfer".to_string()]);
        assert!(held_join(root.path()).is_none());

        let inv = Inviter { device: [5; 32], fleet_user: [6; 32] };
        let own = code_join_result(root.path(), PairEnd::Paired(outcome(Some(inv))), &overlay).unwrap();
        let q = own.owner_consent.expect("asked");
        assert!(q.starts_with("The other device says its owner is \"boxa\""), "{q}");
        assert_eq!(own.device_pub, hex::encode(me));
        assert_eq!(held_join(root.path()), Some(me));
        assert_eq!(held_question(root.path()).map(|(_, q)| q), Some(q));
        assert!(recorded_inviter(root.path()).is_none(), "held, not recorded");
    }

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

    /// An own-device join through the app holds the inviter until the
    /// person answers: no records nothing, yes records it once.
    #[test]
    fn the_apps_answer_decides_whether_the_device_takes_the_mesh() {
        use filament_peerloop::own_enrol::{hold_pending_inviter, recorded_inviter, Inviter};
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        let inv = Inviter { device: [5; 32], fleet_user: [6; 32] };
        let me = hex::encode([7u8; 32]);
        assert_eq!(core.answer_owner(me.clone(), true).unwrap(), OwnerAnswer::NothingWaiting, "no join held, nothing recorded");
        hold_pending_inviter(root.path(), inv, &[7u8; 32], "Ada", filament_peerloop::own_enrol::ClaimedBy::Invitation).unwrap();
        assert!(core.answer_owner(hex::encode([8u8; 32]), true).is_err(), "an answer for another join is refused");
        assert!(core.answer_owner("not hex".into(), true).is_err());
        assert_eq!(core.answer_owner(me.clone(), false).unwrap(), OwnerAnswer::Declined);
        assert_eq!(recorded_inviter(root.path()), None, "a no records nothing");
        assert_eq!(core.answer_owner(me.clone(), true).unwrap(), OwnerAnswer::NothingWaiting, "and forgets the held one");
        hold_pending_inviter(root.path(), inv, &[7u8; 32], "Ada", filament_peerloop::own_enrol::ClaimedBy::Invitation).unwrap();
        assert_eq!(core.answer_owner(me.clone(), true).unwrap(), OwnerAnswer::Recorded);
        assert_eq!(recorded_inviter(root.path()), Some(inv));
        // After a recorded Yes, a later No (say, from a screen restored after a
        // rotation) is not reported as a decline: the Yes stands.
        assert_eq!(core.answer_owner(me.clone(), false).unwrap(), OwnerAnswer::AlreadyRecorded);
        assert_eq!(core.answer_owner(me, true).unwrap(), OwnerAnswer::AlreadyRecorded);
        assert_eq!(recorded_inviter(root.path()), Some(inv));
        // Another join's answer never reads the Yes recorded for this one.
        assert_eq!(core.answer_owner(hex::encode([8u8; 32]), true).unwrap(), OwnerAnswer::NothingWaiting);
        assert_eq!(core.answer_owner(hex::encode([8u8; 32]), false).unwrap(), OwnerAnswer::NothingWaiting);
    }

    /// A Yes recorded by a prompt that named no held join (the CLI's) is not
    /// reported as this join's.
    #[test]
    fn an_earlier_yes_for_no_named_join_is_not_this_joins() {
        use filament_peerloop::own_enrol::{record_inviter, Inviter};
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        record_inviter(root.path(), Inviter { device: [5; 32], fleet_user: [6; 32] }).unwrap();
        assert_eq!(core.answer_owner(hex::encode([7u8; 32]), true).unwrap(), OwnerAnswer::NothingWaiting);
    }

    /// A held question survives the app: it can be read back, worded as asked,
    /// until it is answered either way.
    #[test]
    fn a_held_question_is_asked_again_until_answered() {
        use filament_peerloop::own_enrol::{hold_pending_inviter, Inviter};
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        assert_eq!(core.pending_owner_consent(), None);
        let inv = Inviter { device: [5; 32], fleet_user: [6; 32] };
        hold_pending_inviter(root.path(), inv, &[7u8; 32], "Ada\u{202E}\r", filament_peerloop::own_enrol::ClaimedBy::Invitation).unwrap();
        let pending = core.pending_owner_consent().expect("held");
        assert_eq!(pending.device_pub, hex::encode([7u8; 32]));
        assert!(pending.question.contains("\"Ada\""), "{}", pending.question);
        assert!(!pending.question.contains('\u{202E}') && !pending.question.contains('\r'));
        assert_eq!(core.answer_owner(pending.device_pub.clone(), false).unwrap(), OwnerAnswer::Declined);
        assert_eq!(core.pending_owner_consent(), None, "answered: nothing waits");
        hold_pending_inviter(root.path(), inv, &[7u8; 32], "Ada", filament_peerloop::own_enrol::ClaimedBy::Invitation).unwrap();
        assert_eq!(core.answer_owner(hex::encode([7u8; 32]), true).unwrap(), OwnerAnswer::Recorded);
        assert_eq!(core.pending_owner_consent(), None);
    }

    /// A new own-device join forgets a question an earlier join left
    /// unanswered, even when the new join then fails: answers never sit
    /// refused on a stale question.
    #[test]
    fn a_new_own_device_join_forgets_an_earlier_unanswered_question() {
        use filament_peerloop::own_enrol::{hold_pending_inviter, Inviter};
        let owner = tempfile::tempdir().unwrap();
        let owner_core = Core::open(owner.path()).unwrap();
        UserKey::generate(&DeviceStore::open(owner.path()).keystore()).unwrap();
        let token = owner_core.create_invitation(input(CoreInvitationKind::Device)).unwrap();

        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        let a = [7u8; 32];
        hold_pending_inviter(root.path(), Inviter { device: [5; 32], fleet_user: [6; 32] }, &a, "Ada", filament_peerloop::own_enrol::ClaimedBy::Invitation).unwrap();
        assert!(core.pending_owner_consent().is_some());
        // Join B: an own-device invitation; nothing serves it here, so it fails.
        let _ = core.join_invitation(token, "phone".into(), Some(1));
        assert_eq!(core.pending_owner_consent(), None, "join A's question is gone");
        let b = hex::encode([9u8; 32]);
        assert_eq!(core.answer_owner(b.clone(), true).unwrap(), OwnerAnswer::NothingWaiting);
        assert_eq!(core.answer_owner(b, false).unwrap(), OwnerAnswer::NothingWaiting);
    }

    /// The preview prints the invitation's owner name as a cleaned claim.
    #[test]
    fn the_preview_cleans_the_owner_name() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        let store = DeviceStore::open(root.path());
        UserKey::generate(&store.keystore()).unwrap();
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
        assert!(!root.path().join("armed.json").exists());
        assert!(!root.path().join("identity.ed25519").exists());
    }

    #[test]
    fn creating_requires_an_owner_identity_and_returns_opaque_bytes() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        assert!(core.create_invitation(input(CoreInvitationKind::Device)).is_err());
        let store = DeviceStore::open(root.path());
        UserKey::generate(&store.keystore()).unwrap();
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
        assert!(!root.path().join("identity.ed25519").exists());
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
}
