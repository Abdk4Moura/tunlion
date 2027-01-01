//! UniFFI surface. Same `Core` any Rust caller uses. Kotlin, Python, and
//! Swift bind to these objects. Android is one of those callers.
//!
//! The wrapper adds no policy. It exists so the phrase cannot be copied: the
//! pending identity lives behind a `Mutex<Option<..>>` and `commit_identity`
//! takes the value.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::{
    ActionKind, CapabilityReceipt, Core, CoreError, CreatedCode, DeviceFacts, DevicePolicy,
    EnrollmentStatus, LinkProbe, ReceiveSummary, RemovalReceipt, SendResult, Status,
    UncommittedIdentity,
};

/// A core opened on a directory the caller owns.
#[derive(uniffi::Object)]
pub struct CoreSession {
    inner: Core,
    /// The app's half of this phone's chip key (owner_key.rs), once set.
    owner_signer: Mutex<Option<crate::owner_key::SharedSigner>>,
}

impl CoreSession {
    fn signer(&self) -> Result<crate::owner_key::SharedSigner, CoreError> {
        self.owner_signer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .ok_or_else(|| CoreError::Usage("no security chip signer is set on this core".into()))
    }
}

/// A phrase that has not been written yet. Commit it, or drop it.
#[derive(uniffi::Object)]
pub struct PendingIdentity {
    inner: Mutex<Option<UncommittedIdentity>>,
}

#[uniffi::export]
impl CoreSession {
    /// Open `config_dir`, creating it if needed. Does not mint an identity.
    #[uniffi::constructor]
    pub fn open(config_dir: String) -> Result<Arc<Self>, CoreError> {
        Ok(Arc::new(Self {
            inner: Core::open(config_dir)?,
            owner_signer: Mutex::new(None),
        }))
    }

    pub fn config_dir(&self) -> String {
        self.inner.config_dir().display().to_string()
    }

    pub fn begin_identity(&self) -> Result<Arc<PendingIdentity>, CoreError> {
        Ok(Arc::new(PendingIdentity {
            inner: Mutex::new(Some(self.inner.begin_identity()?)),
        }))
    }

    /// Write the key only when `confirmed_phrase` is the same 12 words.
    ///
    /// A mismatch does NOT consume the phrase: the caller may ask again. Only
    /// a match takes the value out.
    pub fn commit_identity(
        &self,
        pending: Arc<PendingIdentity>,
        confirmed_phrase: String,
    ) -> Result<String, CoreError> {
        if !pending.matches(&confirmed_phrase)? {
            return Err(CoreError::PhraseMismatch);
        }
        let uncommitted = pending.take()?;
        self.inner.commit_identity(uncommitted, &confirmed_phrase)
    }

    pub fn fingerprint(&self) -> Result<Option<String>, CoreError> {
        self.inner.fingerprint()
    }

    /// Set the platform signer for this phone's security chip key: the app
    /// shows its strong-biometric prompt and signs with the hardware key. The
    /// core asks it only for an owner action this core builds and names.
    pub fn set_owner_signer(&self, signer: Arc<dyn crate::owner_key::OwnerSigner>) {
        *self.owner_signer.lock().unwrap_or_else(|p| p.into_inner()) = Some(signer);
    }

    /// Where this phone's chip key stands as an owner key. Local read only.
    pub fn owner_key_status(&self) -> Result<crate::owner_key::OwnerKeyStatus, CoreError> {
        crate::owner_key::status(self.inner.config_dir())
    }

    /// Sign `Enrol { device_key }` with the chip key: the owner adds that
    /// device as one of their devices. The prompt, "Add <name> (<key>) as one
    /// of your devices", is built by the core from the object and this phone's
    /// own records. The caller is the request card ("ask my phone", #1075);
    /// nothing here discovers devices. Refused before any prompt when the chip
    /// key does not count or the mesh already names the device.
    pub fn owner_enrol_device(&self, device_key: String) -> Result<crate::owner_key::EnrolReceipt, CoreError> {
        let key: [u8; 32] = hex::decode(device_key.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| CoreError::Usage("the device key must be 64 hex characters".into()))?;
        let signer = self.signer()?;
        crate::owner_key::enrol_device(self.inner.config_dir(), &key, signer.as_ref())
    }

    /// Add the chip key `public_key` (33-byte SEC1 compressed P-256) as this
    /// phone's owner key at chip rank, held on this phone, with the recovery
    /// phrase approving the addition as `owner add --passkey` does. The words
    /// are checked against this mesh before any prompt; then the chip signs
    /// its own declaration (one biometric) and both are recorded. Refused when
    /// another owner key is held here: one per device. The caller checks the
    /// key's hardware attestation before it calls this.
    pub fn owner_key_enrol(
        &self,
        public_key: Vec<u8>,
        recovery_words: String,
    ) -> Result<crate::owner_key::OwnerKeyReceipt, CoreError> {
        let signer = self.signer()?;
        let words = zeroize::Zeroizing::new(recovery_words);
        crate::owner_key::enrol(self.inner.config_dir(), &public_key, &words, signer.as_ref())
    }

    /// The owner actions that apply to a device, by its key: the set a page
    /// shows, from the same rule `owner_action_begin` refuses by.
    pub fn owner_actions_for(&self, device_key: String) -> Result<Vec<crate::OwnerActionKind>, CoreError> {
        crate::owner_action::applicable(self.inner.config_dir(), &device_key)
    }

    /// The screen for an owner action started on this phone (remove, rename,
    /// unfreeze): its title, lines, items with their defaults and the one
    /// question, every sentence built by the core. Signs nothing.
    pub fn owner_action_begin(
        &self,
        request: crate::OwnerActionRequest,
        utc_offset_minutes: i32,
    ) -> Result<crate::OwnerActionScreen, CoreError> {
        crate::owner_action::begin(self.inner.config_dir(), utc_offset_minutes, &request)
    }

    /// The person's answer to that screen: `keep` names the items kept, and
    /// `consent` is the one yes. The chip key signs once behind the system
    /// biometric prompt and the result is recorded. The request is made again
    /// from the store: a screen that went stale is refused, not re-signed.
    pub fn owner_action_answer(
        &self,
        request: crate::OwnerActionRequest,
        keep: Vec<String>,
        consent: bool,
        utc_offset_minutes: i32,
    ) -> Result<crate::OwnerActionDone, CoreError> {
        let signer = self.signer()?;
        crate::owner_action::answer(self.inner.config_dir(), utc_offset_minutes, &request, &keep, consent, signer.as_ref())
    }

    /// The grants in this owner's mesh, each with the sentence the screens use
    /// and the `id` a Revoke takes: what a client lists to let a person pick
    /// one, never asking them to type a name. Reads only.
    pub fn owner_grants(&self, utc_offset_minutes: i32) -> Result<Vec<crate::OwnerGrant>, CoreError> {
        crate::owner_action::grants(self.inner.config_dir(), utc_offset_minutes)
    }

    /// "Ask my phone": every ask on this phone now (its cards, flood rows and
    /// notifications), with every sentence built by the core. Cheap; the
    /// service refetches it when `owner_ask_generation` moves.
    pub fn owner_asks(&self, utc_offset_minutes: i32) -> Result<crate::OwnerAsks, CoreError> {
        crate::owner_ask::asks(self.inner.config_dir(), utc_offset_minutes)
    }

    /// Moves whenever anything `owner_asks` returns changes. Poll it every 2 s.
    pub fn owner_ask_generation(&self) -> u64 {
        crate::owner_ask::generation(self.inner.config_dir())
    }

    /// The card or its notification for `ask_id` is on screen: the asker is
    /// told its request is being shown.
    pub fn mark_owner_ask_shown(&self, ask_id: String) -> Result<(), CoreError> {
        crate::owner_ask::mark_shown(self.inner.config_dir(), &ask_id)
    }

    /// The person's answer to the card `ask_id`. `accept` with the number the
    /// asker shows: the strong-biometric prompt (the card's title, sub and
    /// detail), then the chip key signs exactly the asked change. A wrong
    /// number or a decline: this phone's signed decline, no prompt. Blocking:
    /// call it off the UI thread. `line` is the result to show, word for word.
    pub fn answer_owner_ask(&self, ask_id: String, number: u8, accept: bool) -> Result<crate::OwnerAskAnswer, CoreError> {
        let signer = self.signer()?;
        crate::owner_ask::answer(self.inner.config_dir(), &ask_id, number, accept, signer.as_ref())
    }

    /// The last 30 days of asks on this phone, newest first. Local only.
    pub fn owner_ask_history(&self, utc_offset_minutes: i32) -> Result<Vec<crate::OwnerAskHistoryRow>, CoreError> {
        crate::owner_ask::history(self.inner.config_dir(), utc_offset_minutes)
    }

    /// Signed requests waiting for the owner (`tunlion requests`).
    pub fn phone_requests(&self, utc_offset_minutes: i32) -> Result<Vec<crate::PhoneRequest>, CoreError> {
        self.inner.phone_requests(utc_offset_minutes)
    }

    /// Approve or decline one; an approval signs `length`, or the one-touch length.
    pub fn phone_answer_request(
        &self,
        utc_offset_minutes: i32,
        id: String,
        approve: bool,
        length: Option<String>,
    ) -> Result<String, CoreError> {
        let signer = self.signer()?;
        self.inner.phone_answer_request(utc_offset_minutes, &id, approve, length.as_deref(), signer.as_ref())
    }

    pub fn phone_ask_network(&self, router_key: String, cidr: String) -> Result<String, CoreError> {
        self.inner.phone_ask_network(&router_key, &cidr)
    }

    pub fn phone_networks(&self) -> Result<Vec<crate::PhoneNetwork>, CoreError> {
        self.inner.phone_networks()
    }

    pub fn phone_router_page(&self, router_key: String) -> Result<crate::PhoneRouterPage, CoreError> {
        self.inner.phone_router_page(&router_key)
    }

    /// The flood row's freeze: the chip key signs `Freeze { device_key }`
    /// after its prompt. Returns the result line to show.
    pub fn owner_freeze_device(&self, device_key: String) -> Result<String, CoreError> {
        let signer = self.signer()?;
        crate::owner_ask::freeze_device(self.inner.config_dir(), &device_key, signer.as_ref())
    }

    /// Every grant and never with its reach now, as `tunlion rules --json`.
    pub fn access_rules(&self) -> Result<String, CoreError> {
        crate::access_rules::rules(self.inner.config_dir())
    }

    /// Every group, its members and the rules that name it, then @default
    /// and @all, as `tunlion groups --json`.
    pub fn access_groups(&self) -> Result<String, CoreError> {
        crate::access_rules::groups(self.inner.config_dir())
    }

    /// What a change would give and take, as `--preview --json`. Signs
    /// nothing. `request`: `{"op":"grant"|"never"|"group_add"|"group_remove"|
    /// "group_rename", ..}` (access_rules.rs names each shape).
    pub fn access_preview(&self, request: String) -> Result<String, CoreError> {
        crate::access_rules::preview(self.inner.config_dir(), &request)
    }

    /// Make that change: the chip key signs it after its prompt (the change's
    /// sentence). Blocking: call it off the UI thread.
    pub fn access_apply(&self, request: String) -> Result<String, CoreError> {
        let signer = self.signer()?;
        crate::access_rules::apply(self.inner.config_dir(), &request, signer.as_ref())
    }

    /// Confirm one queued change by its name (the chip key signs it).
    pub fn access_pending_confirm(&self, name: String) -> Result<String, CoreError> {
        let signer = self.signer()?;
        crate::access_rules::pending_confirm(self.inner.config_dir(), &name, signer.as_ref())
    }

    /// Discard one queued change by its name.
    pub fn access_pending_discard(&self, name: String) -> Result<String, CoreError> {
        crate::access_rules::pending_discard(self.inner.config_dir(), &name)
    }

    pub fn status(&self) -> Result<Status, CoreError> {
        self.inner.status()
    }

    pub fn devices(&self) -> Result<Vec<crate::DeviceAccess>, CoreError> {
        self.inner.devices()
    }

    /// How many devices are listed and how many are live: the one count behind "N of M online".
    pub fn device_counts(&self) -> Result<crate::DeviceCounts, CoreError> {
        self.inner.device_counts()
    }

    /// One device's typed local policy: relationship, admission facts,
    /// delivery state and one row per action. Read-only and local: no network
    /// work, no identity bootstrap. A corrupt store is an error, never an
    /// empty policy.
    pub fn device_policy(&self, name: String) -> Result<DevicePolicy, CoreError> {
        self.inner.device_policy(&name)
    }

    /// The link the running engine already holds to `name`, read the way
    /// `tunlion reach` reads a daemon's held link. Never dials: no held link,
    /// or one that does not answer a liveness round trip, is `NoLink`, and a
    /// Core whose engine is not running is `NotRunning`. Blocks for up to a
    /// few seconds; call it off the UI thread.
    pub fn probe(&self, name: String) -> Result<LinkProbe, CoreError> {
        self.inner.probe(&name)
    }

    /// What this device's stores already say about the known device `name`:
    /// overlay addresses, mesh name, last seen and public key. `None` when no
    /// device by that name is stored here. Local and read-only.
    pub fn device_facts(&self, name: String) -> Result<Option<DeviceFacts>, CoreError> {
        self.inner.device_facts(&name)
    }

    /// Forget one device on this phone: the key block is written first, its
    /// grants are revoked, and the record is removed last. Local only; the
    /// peer is not contacted and no live session is claimed to have ended.
    pub fn forget_device(&self, name: String) -> Result<RemovalReceipt, CoreError> {
        self.inner.forget_device(&name)
    }

    /// Cut one device off in place: keep the record and grants, write the
    /// revocation marker. Local only. The peer learns why on its next open.
    pub fn cut_off_device(&self, name: String) -> Result<RemovalReceipt, CoreError> {
        self.inner.cut_off_device(&name)
    }

    /// Lift this phone's refusal for one device. A record removed by a forget
    /// is not recreated; a key block left by that forget is lifted by name.
    pub fn restore_device(&self, name: String) -> Result<RemovalReceipt, CoreError> {
        self.inner.restore_device(&name)
    }

    /// Grant one action's enforcing capability to a known device. The receipt
    /// says whether an owner-signed op was written and when it expires.
    pub fn grant_capability(
        &self,
        device: String,
        action: ActionKind,
    ) -> Result<CapabilityReceipt, CoreError> {
        self.inner.grant_capability(&device, action)
    }

    /// Revoke one action's enforcing capability from a known device. A
    /// capability held by a delegated enrollment ceiling returns
    /// `NotRevocableBecauseCeiling`; a grant cannot narrow that ceiling.
    pub fn revoke_capability(
        &self,
        device: String,
        action: ActionKind,
    ) -> Result<CapabilityReceipt, CoreError> {
        self.inner.revoke_capability(&device, action)
    }

    /// Whether this build links an invitation create/join surface. The
    /// `Unsupported` reason is a fact, not an empty success.
    pub fn enrollment_status(&self) -> EnrollmentStatus {
        self.inner.enrollment_status()
    }

    /// Start the real receive engine for this config directory. Synchronous
    /// across the FFI boundary: the library owns the runtime, and readiness is
    /// observed before this returns.
    pub fn start(&self) -> Result<(), CoreError> {
        self.inner.start()
    }

    /// Stop and join the engine synchronously. No Tokio runtime crosses the
    /// FFI boundary.
    pub fn stop(&self) -> Result<(), CoreError> {
        self.inner.stop_blocking()
    }

    /// Receive one transfer by code with the real one-shot dispatch.
    ///
    /// Synchronous across the FFI boundary: this **blocks** until the transfer
    /// completes, the caller's `timeout` (seconds) expires with nothing
    /// received, the sender/refusal path ends, or `stop` cancels it. Call it
    /// off the UI thread; no Tokio runtime crosses the boundary and the
    /// library owns its runtime.
    ///
    /// A malformed code fails with `Usage` before any network work.
    /// Cancellation fails with `Cancelled`, never a fake empty success. A wait
    /// that ends with nothing received fails with `Unreachable` (the CLI's
    /// exit 6). Files stored or refused before the end are returned in the
    /// summary instead of being dropped.
    pub fn receive_code(
        &self,
        code: String,
        dir: String,
        yes: bool,
        timeout: Option<u64>,
    ) -> Result<ReceiveSummary, CoreError> {
        self.inner
            .receive_code(code, PathBuf::from(dir), yes, timeout)
    }

    /// Allocate a real, claimable transfer code and start the sender engine.
    ///
    /// Synchronous; returns once the signaling server has registered the code.
    /// The engine stays alive in this Core, so the code remains claimable until
    /// a receiver uses it, it expires, or `stop` cancels it. Call `wait_send` to
    /// collect the transfer and release the root lease. Call it off the UI
    /// thread: the allocation itself is bounded but performs real network work.
    pub fn create_code(
        &self,
        paths: Vec<String>,
        timeout: Option<u64>,
    ) -> Result<CreatedCode, CoreError> {
        self.inner.create_code(paths, timeout)
    }

    /// Wait for the code send started by `create_code`. Synchronous and
    /// blocking: it returns after the receiver acknowledges, the send fails, or
    /// `stop` cancels it. Call it off the UI thread.
    pub fn wait_send(&self) -> Result<SendResult, CoreError> {
        self.inner.wait_send()
    }

    /// Send files by a freshly allocated code in one blocking call. The result
    /// carries the code, so a caller that can show it only after the transfer
    /// should use `create_code` and `wait_send` instead.
    pub fn send_by_code(
        &self,
        paths: Vec<String>,
        timeout: Option<u64>,
    ) -> Result<SendResult, CoreError> {
        self.inner.send_by_code(paths, timeout)
    }

    /// Send files to an already paired device by petname. Synchronous and
    /// blocking; call it off the UI thread.
    pub fn send_to_device(
        &self,
        paths: Vec<String>,
        device: String,
        timeout: Option<u64>,
    ) -> Result<SendResult, CoreError> {
        self.inner.send_to_device(paths, device, timeout)
    }

    /// Preview an invitation token. The bytes are the file's text contents;
    /// no seed or recovery words are ever returned.
    pub fn preview_invitation(
        &self,
        bytes: Vec<u8>,
    ) -> Result<crate::CoreInvitationPreview, CoreError> {
        self.inner.preview_invitation(bytes)
    }

    /// Preview exactly what a mint request would ask for, without minting.
    pub fn preview_invitation_request(
        &self,
        request: crate::CoreInvitationInput,
    ) -> Result<crate::CoreInvitationPreview, CoreError> {
        self.inner.preview_invitation_request(request)
    }

    /// Mint and arm an invitation. Returns opaque token bytes, never the
    /// possession seed separately.
    pub fn create_invitation(
        &self,
        request: crate::CoreInvitationInput,
    ) -> Result<Vec<u8>, CoreError> {
        self.inner.create_invitation(request)
    }

    /// Join with an invitation file's bytes. `name` is what the person typed
    /// (may be blank) and `hint` the platform's word for this device; the core
    /// proposes [`crate::Core::proposed_name`]. Blocking; call off the UI thread.
    pub fn join_invitation(
        &self,
        bytes: Vec<u8>,
        name: String,
        hint: String,
        timeout: Option<u64>,
    ) -> Result<crate::CoreJoinResult, CoreError> {
        let name = self.inner.proposed_name(Some(name), hint);
        self.inner.join_invitation(bytes, name, timeout)
    }

    /// Join a mesh with a join key (`tlk_...`), passed as bytes. The core
    /// zeroizes its own copy; the binding layer's copies (UniFFI, JNA) are
    /// not wiped, so the app should keep the key no longer than the call.
    /// Returns the same result as [`Self::join_invitation`], with `expires`
    /// the membership's end (0: none); a key join never carries an owner
    /// question. `name` and `hint` as [`Self::join_invitation`] takes them.
    /// Blocking; call off the UI thread.
    pub fn join_with_key(
        &self,
        key: Vec<u8>,
        name: String,
        hint: String,
        timeout: Option<u64>,
    ) -> Result<crate::CoreJoinResult, CoreError> {
        let name = self.inner.proposed_name(Some(name), hint);
        self.inner.join_with_key(key, name, timeout)
    }

    pub fn invitations(&self) -> Result<Vec<crate::CoreOutstandingInvitation>, CoreError> {
        self.inner.invitations()
    }

    pub fn withdraw_invitation(&self, selector: String) -> Result<Vec<String>, CoreError> {
        self.inner.withdraw_invitation(selector)
    }

    pub fn servable_capabilities(&self) -> Vec<String> {
        self.inner.servable_capabilities()
    }

    pub fn device_name(&self) -> Option<String> {
        self.inner.device_name()
    }

    /// The VPN interface plan: overlay addresses, routes (mesh only until an
    /// exit node is chosen), the tunlion resolver on the overlay and the
    /// bare-name search domains. Rendering only; the core decides.
    pub fn vpn_plan(&self) -> Result<crate::VpnPlan, CoreError> {
        self.inner.vpn_plan()
    }

    /// Choose an exit node by device name, or clear it with `None`. Returns
    /// the new plan; selecting one adds `0.0.0.0/0` and `::/0`, clearing
    /// removes them.
    pub fn vpn_set_exit_node(&self, choice: String) -> Result<crate::VpnPlan, CoreError> {
        self.inner.vpn_set_exit_node(choice)
    }

    /// Hand the core the descriptor a `VpnService` established plus the
    /// phone's current upstream DNS servers. Returns the interface plan.
    pub fn vpn_install_tun(&self, fd: i32, upstream_dns: Vec<String>) -> Result<crate::VpnPlan, CoreError> {
        self.inner.vpn_install_tun(fd, upstream_dns)
    }

    /// Swap the live endpoint to a newly established descriptor after the
    /// platform rebuilt the interface (exit node on or off).
    pub fn vpn_replace_tun(&self, fd: i32) -> Result<crate::VpnPlan, CoreError> {
        self.inner.vpn_replace_tun(fd)
    }

    /// Release the VPN descriptor and the live overlay reference.
    pub fn vpn_clear_tun(&self) {
        self.inner.vpn_clear_tun()
    }

    /// The name field's start: this device's chosen name, else a servable
    /// name from `hint`, the platform's word for it. Editable.
    pub fn default_device_name(&self, hint: String) -> String {
        self.inner.default_device_name(hint)
    }

    pub fn set_device_name(&self, name: String) -> Result<(), CoreError> {
        self.inner.set_device_name(name)
    }

    /// Make a code that brings in one of the owner's own devices, a person,
    /// or any device with a join key: the CLI's signed invitation for that
    /// kind, with the CLI's defaults. Starts this device's receiver when it
    /// is off. Blocking; call it off the UI thread. The code is a credential:
    /// never log it.
    pub fn make_join_code(
        &self,
        kind: crate::JoinCodeKind,
        request: crate::JoinCodeRequest,
    ) -> Result<crate::JoinCode, CoreError> {
        self.inner.make_join_code(kind, request)
    }

    /// Where a code stands and who joined with it. Reads only.
    pub fn join_code_status(&self, id: String) -> Result<crate::JoinCodeStatus, CoreError> {
        self.inner.join_code_status(&id)
    }

    /// Block until the code changes, or `timeout_secs` passes (at most an
    /// hour). Call again to keep following it. Call it off the UI thread.
    pub fn wait_join_code(
        &self,
        id: String,
        timeout_secs: u64,
    ) -> Result<crate::JoinCodeStatus, CoreError> {
        self.inner.wait_join_code(&id, timeout_secs)
    }

    /// Take a code back so it can never be claimed. Who already joined keeps
    /// their access.
    pub fn end_join_code(&self, id: String) -> Result<crate::JoinCodeStatus, CoreError> {
        self.inner.end_join_code(&id)
    }

    /// Begin hosting one of your own devices joining by code (the owner side
    /// of `tunlion add --for device`). Follow it with `wait_owner_join`: the
    /// code to show arrives first, then the question to answer with
    /// `owner_join_answer`. Needs the owner key on this phone; a chip key
    /// signs through the signer set with `set_owner_signer`.
    pub fn owner_join_begin(&self, request: crate::OwnerJoinRequest) -> Result<String, CoreError> {
        let signer = self.owner_signer.lock().unwrap_or_else(|p| p.into_inner()).clone();
        self.inner.owner_join_begin(request, signer)
    }

    /// Where a hosted join stands. Reads only.
    pub fn owner_join_status(&self, id: String) -> Result<crate::OwnerJoinStatus, CoreError> {
        self.inner.owner_join_status(&id)
    }

    /// Block until the join changes or  passes. Off the UI thread.
    pub fn wait_owner_join(&self, id: String, timeout_secs: u64) -> Result<crate::OwnerJoinStatus, CoreError> {
        self.inner.wait_owner_join(&id, timeout_secs)
    }

    /// The persons answer to the joins question: yes signs it in as one of
    /// your devices, no adds nothing.
    pub fn owner_join_answer(&self, id: String, yes: bool) -> Result<crate::OwnerJoinStatus, CoreError> {
        self.inner.owner_join_answer(&id, yes)
    }

    /// Stop a hosted join; its code can no longer be used.
    pub fn end_owner_join(&self, id: String) -> Result<crate::OwnerJoinStatus, CoreError> {
        self.inner.end_owner_join(&id)
    }

    /// Begin redeeming a spoken or linked join code. `name` is what the
    /// person typed for this device at join time (may be blank) and `hint`
    /// the platform's word for it; the inviter files this device under
    /// [`crate::Core::proposed_name`], never a key suffix. Returns the redeem id
    /// to poll with `redeem_status` / `wait_redeem` until it commits or
    /// fails typed. Blocking only to start; call it off the UI thread.
    pub fn redeem_join_code(
        &self,
        code: String,
        timeout: Option<u64>,
        name: Option<String>,
        hint: String,
    ) -> Result<String, CoreError> {
        let name = self.inner.proposed_name(name, hint);
        self.inner
            .redeem_join_code_over(&code, timeout, None, Some(name), None, None)
    }

    /// Where a redemption stands. Reads only.
    pub fn redeem_status(&self, id: String) -> Result<crate::RedeemStatus, CoreError> {
        self.inner.redeem_status(&id)
    }

    /// Block until the redemption's state changes or the timeout passes,
    /// then report it. On timeout the current status is returned.
    pub fn wait_redeem(
        &self,
        id: String,
        timeout_secs: u64,
    ) -> Result<crate::RedeemStatus, CoreError> {
        self.inner.wait_redeem(&id, timeout_secs)
    }

    /// Abort a redemption before it commits.
    pub fn end_redeem(&self, id: String) -> Result<crate::RedeemStatus, CoreError> {
        self.inner.end_redeem(&id)
    }

    /// Check typed or scanned recovery words in full (count, word list,
    /// checksum) without restoring. Writes nothing.
    pub fn check_recovery_phrase(&self, words: String) -> crate::RecoveryPhraseCheck {
        let words = zeroize::Zeroizing::new(words);
        self.inner.check_recovery_phrase(&words)
    }

    /// Restore the owner identity from the 12 recovery words (typed, or the
    /// printed sheet's QR text) and certify this device under it, as `tunlion
    /// id recover` does. A refusal before the identity is restored writes
    /// nothing; see `Core::restore_identity` for the one later failure.
    pub fn restore_identity(&self, words: String) -> Result<crate::RestoreReceipt, CoreError> {
        let words = zeroize::Zeroizing::new(words);
        self.inner.restore_identity(&words)
    }
}


#[uniffi::export]
impl PendingIdentity {
    /// The 12 words, shown once. The same words that must be confirmed.
    pub fn phrase(&self) -> Result<String, CoreError> {
        let guard = self.lock()?;
        guard
            .as_ref()
            .map(UncommittedIdentity::phrase)
            .ok_or_else(already_taken)
    }

    pub fn fingerprint(&self) -> Result<String, CoreError> {
        let guard = self.lock()?;
        guard
            .as_ref()
            .map(UncommittedIdentity::fingerprint)
            .ok_or_else(already_taken)
    }
}

impl PendingIdentity {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Option<UncommittedIdentity>>, CoreError> {
        self.inner
            .lock()
            .map_err(|_| CoreError::Identity("the pending identity lock was poisoned".into()))
    }

    /// Whether the typed words match, without consuming them.
    fn matches(&self, phrase: &str) -> Result<bool, CoreError> {
        Ok(self.lock()?.as_ref().is_some_and(|p| p.matches(phrase)))
    }

    /// Consume the phrase. The seed is handed to the writer, never copied.
    fn take(&self) -> Result<UncommittedIdentity, CoreError> {
        self.lock()?.take().ok_or_else(already_taken)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Arc<CoreSession> {
        CoreSession::open(tempfile::tempdir().unwrap().keep().display().to_string()).unwrap()
    }

    #[test]
    fn a_mistyped_confirmation_does_not_consume_the_phrase() {
        let core = session();
        let pending = core.begin_identity().unwrap();
        let phrase = pending.phrase().unwrap();

        assert_eq!(
            core.commit_identity(pending.clone(), "wrong".into()),
            Err(CoreError::PhraseMismatch)
        );
        // Still usable: the same phrase commits on the next attempt.
        let fingerprint = pending.fingerprint().unwrap();
        assert_eq!(
            core.commit_identity(pending.clone(), phrase).unwrap(),
            fingerprint
        );
        // And now it is gone.
        assert!(pending.phrase().is_err());
    }

    #[test]
    fn status_and_start_cross_the_boundary_without_a_child_process() {
        let core = session();
        let status = core.status().unwrap();
        assert_eq!(status.fingerprint, None);
        assert_eq!(status.engine, crate::EngineState::NotLinked);
        std::fs::write(core.inner.config_dir().join("config"),"server\n").unwrap();
        assert!(matches!(core.start(), Err(CoreError::Config(_))));
        assert_eq!(core.status().unwrap().fingerprint,None);
    }

    #[test]
    fn stop_without_a_started_engine_is_a_synchronous_no_op() {
        let core = session();
        core.stop().unwrap();
        assert_eq!(core.status().unwrap().engine, crate::EngineState::NotLinked);
    }

    #[test]
    fn receive_code_refuses_a_malformed_code_across_the_boundary() {
        let core = session();
        assert!(matches!(
            core.receive_code("not-a-code".to_string(), core.config_dir(), true, Some(1)),
            Err(CoreError::Usage(_))
        ));
        assert_eq!(core.status().unwrap().engine, crate::EngineState::NotLinked);
    }

    #[test]
    fn lifecycle_calls_cross_the_boundary_without_network_work() {
        let core = session();
        // This branch links the invitation module, and the status is still a
        // typed read of the core, not a constant the binding assumes.
        let status = core.enrollment_status();
        assert_eq!(status.state, crate::EnrollmentSupport::Supported);
        assert_eq!(status.reason, None);
        assert!(matches!(
            core.device_policy("ghost".to_string()),
            Err(CoreError::Usage(_))
        ));
        assert!(matches!(
            core.forget_device("ghost".to_string()),
            Err(CoreError::Usage(_))
        ));
        assert!(matches!(
            core.cut_off_device("ghost".to_string()),
            Err(CoreError::Usage(_))
        ));
        assert!(matches!(
            core.restore_device("ghost".to_string()),
            Err(CoreError::Usage(_))
        ));
        assert!(matches!(
            core.grant_capability("ghost".to_string(), crate::ActionKind::Send),
            Err(CoreError::Usage(_))
        ));
        assert!(matches!(
            core.revoke_capability("ghost".to_string(), crate::ActionKind::Send),
            Err(CoreError::Usage(_))
        ));
        assert_eq!(core.probe("ghost".to_string()).unwrap(), LinkProbe::NotRunning);
        assert_eq!(core.device_facts("ghost".to_string()).unwrap(), None);
        assert_eq!(core.status().unwrap().engine, crate::EngineState::NotLinked);
        assert!(!core.inner.config_dir().join(filament_peerloop::recv::store::DEVICES_FILE).exists());
    }
}

fn already_taken() -> CoreError {
    CoreError::Identity("this phrase was already committed or dropped".into())
}
