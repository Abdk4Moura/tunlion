//! Hosting one of the owner's own devices joining by code, from this Core:
//! the owner side of `tunlion add --for device` (a spoken code), so a phone
//! that holds the owner key adds a device the way a terminal does.
//!
//! The rules are not here. Whether to ask, what a yes signs, and that a
//! repeated offer gets the same answer is `filament_peerloop::pair_host`
//! (`OwnDeviceHost`, `seal_enrol_grant`); the key exchange and the frames are
//! `filament_peerloop::send::ceremony`; the identity exchange is
//! `filament_peerloop::expose`. This module runs the ceremony on a core-owned
//! thread and keeps what the app polls: the code to show, the question to ask,
//! and how it ended.
//!
//! Whose device it is, is the access store's answer: the owner-signed `Enrol`
//! this ceremony records. The device's row in `devices.json` is its pairing
//! (name, secret, key) and nothing more; no "invited as" mark is written.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use filament_peerloop::access_store::{
    is_owner_enrolled, now_utc_secs, owner_taken_names, unique_device_name, PersistentAccessStore,
};
use filament_peerloop::owner_authority::{owner_authority, OwnerAuthority};
use filament_peerloop::pair_host::{
    ask_channel, default_device_ceiling, own_device_question, seal_enrol_grant, AnswerStep, AskFacts, EnrolOfferInputs,
    EnrolSigner, GrantInputs, OfferStep, OwnDeviceHost, SignJob,
};
use filament_peerloop::recv::store::{record_key, record_label, DeviceStore, OverlayKey};
use serde_json::{json, Value};
use tunlion_objects::Object;

use crate::owner_key::SharedSigner;
use crate::{Core, CoreError, JoinedDevice, OwnerProofStep};

/// How long a device that took the code has to offer its key once the key
/// exchange is done (the CLI's `ENROL_OFFER_WAIT`).
const OFFER_WAIT: Duration = Duration::from_secs(20);
/// How long the device has to say it stored what was signed for it.
const ACK_WAIT: Duration = Duration::from_secs(15);
/// Once the code is taken, the key exchange must finish within this, unless a
/// person is deciding.
const CEREMONY_BUDGET: Duration = Duration::from_secs(60);

/// What to host.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct OwnerJoinRequest {
    /// The name the device is listed under. `None` takes the name it gives
    /// itself (made distinct from every other device's).
    pub name: Option<String>,
}

/// The question the person at this device answers: the joining device's name
/// and full key, to compare with its own screen.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerJoinQuestion {
    pub name: String,
    /// Its device public key, hex.
    pub device_pub: String,
    /// The screen's lines, worded by the core.
    pub lines: Vec<String>,
}

/// Where a hosted own-device join stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OwnerJoinState {
    /// Asking the server for a code.
    Starting,
    /// Show `code`: nobody has taken it yet.
    Waiting,
    /// The code was taken; the two devices are proving it.
    Connecting,
    /// Answer `question` with `owner_join_answer`.
    Asking,
    /// The person said yes: the owner key is signing, and the device is
    /// storing what was signed.
    Enrolling,
    /// It is one of the owner's devices: see `joined`.
    Enrolled,
    /// The person said no, or the device refused. Nothing was added.
    Declined,
    /// It did not finish: see `failure`. Nothing was added.
    Failed,
    /// Ended with `end_owner_join` before it finished.
    Ended,
}

/// One hosted join, polled like a join code.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerJoinStatus {
    pub id: String,
    pub state: OwnerJoinState,
    /// The code to show and say. A credential: never log it.
    pub code: Option<String>,
    /// The link that carries the code (`https://tunlion.net/j#<code>`), for a QR.
    pub link: Option<String>,
    pub question: Option<OwnerJoinQuestion>,
    pub joined: Option<JoinedDevice>,
    pub failure: Option<String>,
    /// Unix seconds when the code stops working, from the server's lifetime.
    pub expires_at: Option<u64>,
}

fn is_final(state: OwnerJoinState) -> bool {
    matches!(state, OwnerJoinState::Enrolled | OwnerJoinState::Declined | OwnerJoinState::Failed | OwnerJoinState::Ended)
}

/// One join in flight: its polled status, the person's answer, and the cancel
/// flag the ceremony checks between steps.
pub(crate) struct OwnerJoinRecord {
    status: Mutex<OwnerJoinStatus>,
    notify: Condvar,
    cancelled: AtomicBool,
    answer: Mutex<Option<bool>>,
    /// Bumped on every change, so a waiter returns on any of them.
    generation: AtomicU64,
}

impl OwnerJoinRecord {
    fn new(id: String) -> Self {
        Self {
            status: Mutex::new(OwnerJoinStatus {
                id,
                state: OwnerJoinState::Starting,
                code: None,
                link: None,
                question: None,
                joined: None,
                failure: None,
                expires_at: None,
            }),
            notify: Condvar::new(),
            cancelled: AtomicBool::new(false),
            answer: Mutex::new(None),
            generation: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> OwnerJoinStatus {
        self.status.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn update(&self, f: impl FnOnce(&mut OwnerJoinStatus)) {
        let mut status = self.status.lock().unwrap_or_else(|p| p.into_inner());
        if is_final(status.state) {
            return;
        }
        f(&mut status);
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.notify.notify_all();
    }

    fn set_state(&self, state: OwnerJoinState) {
        self.update(|s| s.state = state);
    }

    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn take_answer(&self) -> Option<bool> {
        self.answer.lock().unwrap_or_else(|p| p.into_inner()).take()
    }
}

/// The joins this Core is hosting, by id. In memory only: nothing durable is
/// written until a device is enrolled.
#[derive(Default)]
pub(crate) struct OwnerJoins(Mutex<HashMap<String, Arc<OwnerJoinRecord>>>);

impl OwnerJoins {
    fn get(&self, id: &str) -> Option<Arc<OwnerJoinRecord>> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).get(id).cloned()
    }

    fn insert(&self, record: Arc<OwnerJoinRecord>) {
        let id = record.snapshot().id;
        self.0.lock().unwrap_or_else(|p| p.into_inner()).insert(id, record);
    }
}

static JOIN_SEQ: AtomicU64 = AtomicU64::new(0);
const UNKNOWN_JOIN: &str = "No join with that id is running here: it ended, or it was never started on this device.";
const NO_OWNER_KEY: &str = "This device holds no owner key, so it cannot add one of your devices. Add it from a device that holds your owner key. Nothing was started.";

/// What the owner side of the ceremony needs from this Core: the config
/// directory's stores and keys, and the platform signer for a chip key. The
/// one place the core host signs an `Enrol` and records the device it enrols.
pub(crate) struct CoreHostEnv {
    dir: PathBuf,
    store: DeviceStore,
    overlay: OverlayKey,
    signer: Option<SharedSigner>,
}

impl CoreHostEnv {
    pub(crate) fn new(dir: PathBuf, signer: Option<SharedSigner>) -> Self {
        let store = DeviceStore::open(&dir);
        let overlay = OverlayKey::in_dir(&dir);
        Self { dir, store, overlay, signer }
    }

    /// The owner key is held here (an owner-device key, or a chip key with
    /// its signer set): only then can a yes be signed.
    pub(crate) fn owner_here(&self) -> bool {
        match owner_authority(&self.dir) {
            OwnerAuthority::OwnerDevice => true,
            OwnerAuthority::PasskeyHere => self.signer.is_some(),
            _ => false,
        }
    }

    fn me(&self) -> Option<[u8; 32]> {
        self.overlay.existing_public_key_bytes()
    }

    /// `device` is enrolled with owner proof in this device's store.
    pub(crate) fn enrolled(&self, device: &[u8; 32]) -> bool {
        let Ok(ps) = PersistentAccessStore::open_shared(&self.dir) else { return false };
        is_owner_enrolled(ps.store(), self.me().as_ref(), ps.local_state(), device, now_utc_secs())
    }

    /// The `Enrol` for `device`, named `want` (or the name it gives itself),
    /// made distinct from every name given here and every record's. Pure over
    /// the two reads.
    pub(crate) fn enrol_for(&self, device: [u8; 32], want: &str) -> Object {
        let mut taken: BTreeMap<[u8; 32], String> = match PersistentAccessStore::open_shared(&self.dir) {
            Ok(ps) => owner_taken_names(ps.store(), self.me().as_ref(), ps.local_state(), now_utc_secs()),
            Err(_) => BTreeMap::new(),
        };
        for r in self.store.devices_records() {
            if let (Some(label), Some(key)) = (record_label(&r), record_key(&r)) {
                taken.entry(key).or_insert_with(|| label.to_string());
            }
        }
        let wanted = filament_peerloop::device_name::label(want)
            .unwrap_or_else(|| filament_peerloop::device_name::own_name(None, "", Some(&device)));
        let name = unique_device_name(&taken, &device, &wanted);
        Object::Enrol { device, until: None, name: Some(name) }
    }

    /// Sign the `Enrol` for the job's device (or, for a device already
    /// enrolled, nothing) and seal the grant under the ceremony key `k`.
    /// Returns the grant and the name the device is listed under.
    pub(crate) fn seal_grant(&self, k: &[u8], job: &SignJob) -> anyhow::Result<(Value, String)> {
        let mut ps = crate::owner_key::open_rooted_store(&self.dir)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .ok_or_else(|| anyhow::anyhow!("this device is not rooted in your mesh"))?;
        let enrol = job.asked.then(|| self.enrol_for(job.device, job.name.as_deref().unwrap_or_default()));
        // The name the signed `Enrol` gives it; for a device enrolled
        // before, the name the store already gives it.
        let name = match &enrol {
            Some(Object::Enrol { name: Some(n), .. }) => Some(n.clone()),
            _ => filament_peerloop::access_store::owner_given_names(ps.store(), self.me().as_ref(), ps.local_state(), now_utc_secs())
                .get(&job.device)
                .cloned(),
        }
        .ok_or_else(|| anyhow::anyhow!("the store names no device with that key"))?;
        let own_cert = crate::join_codes::local_expose_cert(&self.dir, &self.store).filter(|c| !c.is_self_cert());
        let grant = seal_enrol_grant(
            &mut ps,
            &GrantInputs {
                config_dir: &self.dir,
                k,
                device: job.device,
                cert_ttl: None,
                enrol,
                owner_name: &Core::own_device_name(&self.dir),
                own_cert,
                self_device: self.me(),
                fleet_rv: self.store.fleet_rv_load_or_create().ok(),
                now: filament_id::now_secs(),
            },
            self,
        )?;
        Ok((grant, name))
    }

    /// The device's pairing row: its name, the agreed secret, and the key this
    /// ceremony enrolled. No certificate (the store's `Enrol` is the
    /// membership) and no mark of whose it is (the store says that).
    pub(crate) fn record_enrolled(&self, name: &str, secret: &str, device: &[u8; 32]) -> Result<(), CoreError> {
        let caps = filament_peerloop::send::ceremony::pair_v2_caps();
        let scope = filament_id::IntroScope::Device.to_byte();
        self.store
            .devices_upsert_atomic(name, Some(secret), None, Some(&caps), Some(scope), None, None, true)
            .map_err(|e| CoreError::Io(format!("record the device: {e}")))?;
        self.store
            .devices_bind_enrolled_key(name, secret, device)
            .map_err(|e| CoreError::Io(format!("record the device's key: {e}")))
    }
}

impl EnrolSigner for CoreHostEnv {
    /// The person said yes on this device's screen; this proves the owner:
    /// the owner-device key held here, or the chip key through its signer
    /// (whose own prompt names the device).
    fn sign_and_record(&self, ps: &mut PersistentAccessStore, enrol: Object) -> anyhow::Result<()> {
        let signed = match owner_authority(&self.dir) {
            OwnerAuthority::OwnerDevice => {
                use ring::signature::KeyPair as _;
                let kp = filament_peerloop::owner_authority::load_owner_device_signer_in(&self.dir, ps)
                    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                let public: [u8; 32] = kp
                    .public_key()
                    .as_ref()
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("bad owner-device public key"))?;
                tunlion_objects::Signed::sign(enrol, tunlion_objects::PublicKey::ed25519(public), |m| {
                    kp.sign(m).as_ref().to_vec()
                })
            }
            OwnerAuthority::PasskeyHere => {
                let signer = self.signer.as_ref().ok_or_else(|| anyhow::anyhow!("no security chip signer is set on this core"))?;
                let dir = self.dir.clone();
                let label = move |d: &[u8; 32]| Some(crate::owner_key::device_label(&dir, d));
                crate::owner_key::sign_owner_action(&self.dir, enrol, signer.as_ref(), &label)
                    .map_err(|e| anyhow::anyhow!("{e}"))?
            }
            _ => anyhow::bail!("this device holds no owner key"),
        };
        ps.reload_incremental().map_err(|e| anyhow::anyhow!("{e}"))?;
        ps.insert_signed(&signed)?;
        let _ = tunlion_client::tell_daemon_access_changed(&self.dir, tunlion_client::Confirm::DoNotWait);
        Ok(())
    }
}

impl Core {
    /// Begin hosting one of the owner's own devices joining by code. Returns
    /// the id to follow with `owner_join_status` / `wait_owner_join`: the code
    /// to show arrives there (`Waiting`), then the question to answer with
    /// `owner_join_answer` (`Asking`). Needs the owner key on this device;
    /// `signer` is the platform signer for a chip key. Blocking only to start.
    pub fn owner_join_begin(&self, request: OwnerJoinRequest, signer: Option<SharedSigner>) -> Result<String, CoreError> {
        let env = CoreHostEnv::new(self.dir.clone(), signer);
        if !env.owner_here() {
            return Err(CoreError::Identity(NO_OWNER_KEY.into()));
        }
        let settings = crate::host::CoreSettings::load(&self.dir).map_err(|e| CoreError::Config(e.to_string()))?;
        let server = crate::resolve_server(&settings)?;
        let seq = JOIN_SEQ.fetch_add(1, Ordering::SeqCst);
        let id = format!("ownjoin-{:x}-{seq:x}", filament_id::now_secs());
        let record = Arc::new(OwnerJoinRecord::new(id.clone()));
        self.owner_joins.insert(Arc::clone(&record));
        std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt.block_on(run_owner_join(env, settings, server, request, &record)),
                    Err(e) => Err(CoreError::Io(format!("join runtime unavailable: {e}"))),
                }
            }));
            if record.cancelled() {
                record.set_state(OwnerJoinState::Ended);
                return;
            }
            match outcome {
                Ok(Ok(())) => {}
                Ok(Err(CoreError::Cancelled)) => record.set_state(OwnerJoinState::Ended),
                Ok(Err(e)) => record.update(|s| {
                    s.state = OwnerJoinState::Failed;
                    s.failure = Some(e.to_string());
                }),
                Err(_) => record.update(|s| {
                    s.state = OwnerJoinState::Failed;
                    s.failure = Some("adding the device could not finish".into());
                }),
            }
        });
        Ok(id)
    }

    /// Where the join `id` stands. Reads only.
    pub fn owner_join_status(&self, id: &str) -> Result<OwnerJoinStatus, CoreError> {
        self.owner_joins.get(id).map(|r| r.snapshot()).ok_or_else(|| CoreError::Usage(UNKNOWN_JOIN.into()))
    }

    /// Block until the join `id` changes (a code, a question, an end) or
    /// `timeout_secs` (at most an hour) passes, then report it.
    pub fn wait_owner_join(&self, id: &str, timeout_secs: u64) -> Result<OwnerJoinStatus, CoreError> {
        let record = self.owner_joins.get(id).ok_or_else(|| CoreError::Usage(UNKNOWN_JOIN.into()))?;
        let deadline = Instant::now() + Duration::from_secs(timeout_secs.min(crate::MAX_WAIT_SECS));
        let seen = record.generation.load(Ordering::SeqCst);
        let mut status = record.status.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if is_final(status.state) || record.generation.load(Ordering::SeqCst) != seen {
                return Ok(status.clone());
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(status.clone());
            }
            status = record.notify.wait_timeout(status, deadline - now).unwrap_or_else(|p| p.into_inner()).0;
        }
    }

    /// The person's answer to the question on screen. A yes signs only on
    /// this device, with the owner key; a no signs nothing.
    pub fn owner_join_answer(&self, id: &str, yes: bool) -> Result<OwnerJoinStatus, CoreError> {
        let record = self.owner_joins.get(id).ok_or_else(|| CoreError::Usage(UNKNOWN_JOIN.into()))?;
        if record.snapshot().state != OwnerJoinState::Asking {
            return Err(CoreError::Usage("There is no question to answer for this join.".into()));
        }
        *record.answer.lock().unwrap_or_else(|p| p.into_inner()) = Some(yes);
        Ok(record.snapshot())
    }

    /// Stop the join `id`: the code can no longer be used. A device already
    /// enrolled stays enrolled.
    pub fn end_owner_join(&self, id: &str) -> Result<OwnerJoinStatus, CoreError> {
        let record = self.owner_joins.get(id).ok_or_else(|| CoreError::Usage(UNKNOWN_JOIN.into()))?;
        record.cancelled.store(true, Ordering::SeqCst);
        record.set_state(OwnerJoinState::Ended);
        Ok(record.snapshot())
    }
}

/// The share link for a code (what the CLI's code screen prints).
fn code_link(code: &str) -> String {
    format!("https://tunlion.net/j#{code}")
}

/// The code's lifetime and its end in Unix seconds, from the server's `ttl`.
fn code_expiry(pair_ok: &Value, now_secs: u64) -> (Duration, u64) {
    let ttl = pair_ok["ttl"].as_u64().unwrap_or(filament_peerloop::recv::store::PAIR_CEREMONY_SECS);
    (Duration::from_secs(ttl), now_secs.saturating_add(ttl))
}

/// The owner side of the code ceremony, as the CLI's `pair_with_purpose`
/// runs it for `add --for device`, kept to what an own-device join needs:
/// create the code, prove it (PAKE), take the device's key offer, ask the
/// person once, sign on a yes, hand over the grant, and record the device on
/// its acknowledgement. Anything else ends with nothing stored.
async fn run_owner_join(
    env: CoreHostEnv,
    settings: crate::host::CoreSettings,
    server: String,
    request: OwnerJoinRequest,
    record: &OwnerJoinRecord,
) -> Result<(), CoreError> {
    use filament_peerloop::conn::{AdoptSource, Conn, Presence};
    use filament_peerloop::expose::open_expose_ack;
    use filament_peerloop::send::ceremony::{
        build_identity_expose, open_enrol_offer, open_identity_expose, pair_v2_caps, partner_for,
        Ceremony, Inbound, Partner,
    };
    use filament_transport::net::Ev;

    let failed = |msg: &str| CoreError::Refused(msg.to_string());
    let dir = env.dir.clone();
    let display_name = Core::own_device_name(&dir);
    let settings_peer = settings.clone();
    let settings_membership = settings.clone();
    let transport_context = filament_transport::TransportContext::new(
        Some(filament_transport::net::signaling_dns_cache_path(&dir)),
        move |key, peer| settings_peer.setting(key, peer),
        move |peer| settings_membership.membership(peer),
    );
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    let sio = filament_transport::net::connect_signaling(&transport_context, &server, tx.clone())
        .await
        .map_err(|e| CoreError::Unreachable(format!("could not reach the signaling server: {e}")))?;
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let my_uid = format!("o{}-{stamp:x}", std::process::id());
    let mut sess = filament_peerloop::session::Session::new(&display_name, &my_uid);
    let solo = format!("pairc-{stamp:x}");
    sess.room = Some(solo.clone());
    sess.join(&sio, &solo).await;
    let mut my_words = filament_pair::words::mint_words();
    let mut my_nameplate = filament_pair::words::mint_pair_nameplate();
    sio.emit("pair-create", json!({ "nameplate": my_nameplate, "v": 2 })).await.ok();

    let caps = pair_v2_caps();
    let scope = filament_id::IntroScope::Device.to_byte();
    let mut cer = Ceremony::new(&my_words, &my_nameplate, caps.clone(), scope);
    let expose_cert = crate::join_codes::local_expose_cert(&dir, &env.store);
    cer.set_exposes(expose_cert.is_some());
    let mut expose_x = filament_peerloop::expose::ExposeExchange::new();
    if expose_cert.is_some() {
        expose_x.promise();
    }
    let host = Arc::new(crate::host::CoreHost::new(dir.clone(), env.store.clone(), settings.clone(), env.overlay.clone()));
    let mut conn = Conn::for_command(
        transport_context,
        &server,
        sio.clone(),
        tx.clone(),
        my_uid.clone(),
        settings.relay_only(),
        None,
        false,
        filament_transport::direct::direct_enabled(),
        crate::engine_log::engine_log(&dir),
        host,
    );

    let mut overall = Instant::now() + Duration::from_secs(filament_peerloop::recv::store::PAIR_CEREMONY_SECS);
    let mut ceremony_deadline: Option<Instant> = None;
    let mut pake_peer: Option<String> = None;
    let mut petname: Option<String> = request.name.clone().filter(|n| !n.trim().is_empty());
    let mut agreed_secret: Option<String> = None;
    let mut offer_wait_until: Option<Instant> = None;
    let mut ack_deadline: Option<Instant> = None;
    let mut own = OwnDeviceHost::default();
    let mut signing: Option<tokio::task::JoinHandle<(SignJob, anyhow::Result<(Value, String)>)>> = None;
    // The device this ceremony enrolled, and the name it is listed under.
    let mut enrolled: Option<([u8; 32], String)> = None;

    let result: Result<(), CoreError> = async {
        loop {
            if record.cancelled() {
                return Err(CoreError::Cancelled);
            }
            conn.pump_builds();
            let now = Instant::now();

            // The person answered the question on screen.
            if own.asking() {
                if let Some(yes) = record.take_answer() {
                    match own.on_answer(yes, env.owner_here()) {
                        AnswerStep::Sign(job) => {
                            record.update(|s| {
                                s.state = OwnerJoinState::Enrolling;
                                s.question = None;
                            });
                            signing = Some(spawn_signing(&env, cer.k(), job)?);
                        }
                        AnswerStep::Decline(frame) => {
                            if let Some(to) = pake_peer.clone() {
                                sio.emit("signal", json!({ "to": to, "data": frame })).await.ok();
                            }
                            record.update(|s| {
                                s.state = OwnerJoinState::Declined;
                                s.question = None;
                                s.failure = Some("You said no. Nothing was added.".into());
                            });
                            return Ok(());
                        }
                        AnswerStep::None => {}
                    }
                }
            }

            // The signing finished: hand the grant over, wait for its ack.
            if signing.as_ref().is_some_and(|h| h.is_finished()) {
                let (job, res) = signing.take().expect("checked").await.map_err(|e| CoreError::Engine(e.to_string()))?;
                match res {
                    Ok((grant, name)) => {
                        sio.emit("signal", json!({ "to": job.to, "data": grant.clone() })).await.ok();
                        own.on_signed(Some(grant));
                        enrolled = Some((job.device, name));
                        ack_deadline = Some(Instant::now() + ACK_WAIT);
                    }
                    Err(e) => {
                        own.on_signed(None);
                        sio.emit("signal", json!({ "to": job.to, "data": {"type": "enrol-decline", "v": 1} })).await.ok();
                        return Err(CoreError::Refused(format!("It was not added: signing with your owner key failed ({e:#}).")));
                    }
                }
            }

            // Recorded once the device says it stored the grant, or, unheard,
            // when the wait for that ends: the owner's signature stands either way.
            if let (Some((device, name)), Some(sec), Some(dl)) = (enrolled.clone(), agreed_secret.clone(), ack_deadline) {
                if now >= dl {
                    return finish(&env, record, &name, &sec, &device);
                }
            }

            if now >= overall {
                return Err(CoreError::Unreachable("Nobody used the code in time (codes last 10 minutes). Nothing was added.".into()));
            }
            let deciding = own.busy() || signing.is_some() || ack_deadline.is_some();
            if let Some(dl) = ceremony_deadline.filter(|_| !deciding) {
                if now >= dl {
                    return Err(CoreError::Unreachable(
                        "The other device disconnected before it finished joining. Nothing was added; make a new code.".into(),
                    ));
                }
            }
            if offer_wait_until.is_some_and(|dl| now >= dl) && !deciding && enrolled.is_none() {
                return Err(failed(
                    "The device that took the code did not ask to join as one of your devices. Nothing was added; on it, run tunlion join <code>.",
                ));
            }

            sess.tick(&sio).await;
            conn.reap_deferred();

            if let Some(pid) = pake_peer.clone() {
                if let Some(data) = cer.take_msg_payload() {
                    sio.emit("signal", json!({ "to": pid, "data": data })).await.ok();
                }
                let fps = link_fps(&conn, &pid).await;
                if let (true, Some((my_fp, their_fp))) = (cer.has_k(), fps.as_ref()) {
                    if let Some(data) = cer.take_confirm_payload(my_fp, their_fp) {
                        sio.emit("signal", json!({ "to": pid, "data": data })).await.ok();
                    }
                }
                if agreed_secret.is_some() && !expose_x.offered() {
                    if let (Some(cert), Some(k), Some((my_fp, their_fp))) = (expose_cert.clone(), cer.k(), fps.as_ref()) {
                        let sign = |m: &[u8]| env.overlay.sign(m).ok();
                        if let Some(payload) = build_identity_expose(k, my_fp, their_fp, cer.caps_canon(), cer.scope(), &cert, &sign) {
                            expose_x.offer(payload);
                        }
                    }
                }
                if let Some(payload) = expose_x.take_due(now, cer.peer_acks_expose()) {
                    sio.emit("signal", json!({ "to": pid, "data": payload })).await.ok();
                }
            }

            let fast = (pake_peer.is_some() && agreed_secret.is_none()) || own.busy() || signing.is_some() || ack_deadline.is_some();
            let poll = if fast { Duration::from_millis(100) } else { Duration::from_secs(1) };
            let ev = match tokio::time::timeout(poll, rx.recv()).await {
                Ok(Some(ev)) => ev,
                Ok(None) => return Err(CoreError::Unreachable("The connection to the signaling server closed. Nothing was added.".into())),
                Err(_) => continue,
            };
            let ev = match conn.stage_event(ev) {
                Some((ev, _)) => ev,
                None => continue,
            };
            match ev {
                Ev::Welcome(v) => {
                    conn.my_id = v["id"].as_str().unwrap_or_default().to_string();
                    sess.note_issued(&v);
                    if let Some(peers) = v["peers"].as_array() {
                        for p in peers {
                            conn.maybe_adopt(p, true).await.map_err(|e| CoreError::Io(e.to_string()))?;
                        }
                    }
                    sess.invalidate();
                }
                Ev::Synced(v) => {
                    if let Some(roster) = sess.on_synced(&v) {
                        for p in &roster.peers {
                            conn.maybe_adopt_from(p, true, AdoptSource::Digest).await.map_err(|e| CoreError::Io(e.to_string()))?;
                        }
                    }
                }
                Ev::PeerJoined(v) => {
                    conn.maybe_adopt(&v, true).await.map_err(|e| CoreError::Io(e.to_string()))?;
                }
                Ev::PairOk(v) => {
                    let (lifetime, expires_at) = code_expiry(&v, filament_id::now_secs());
                    overall = Instant::now() + lifetime;
                    let code = format!("{my_words}-{my_nameplate}");
                    record.update(|s| {
                        s.state = OwnerJoinState::Waiting;
                        s.link = Some(code_link(&code));
                        s.code = Some(code);
                        s.expires_at = Some(expires_at);
                    });
                }
                Ev::PairUsed(_) => {
                    ceremony_deadline.get_or_insert_with(|| Instant::now() + CEREMONY_BUDGET);
                    record.set_state(OwnerJoinState::Connecting);
                }
                Ev::PairError(v) => {
                    // A nameplate already in use: a fresh code, never a burned one.
                    if v["error"].as_str() == Some("taken") {
                        my_words = filament_pair::words::mint_words();
                        my_nameplate = filament_pair::words::mint_pair_nameplate();
                        cer.restart(&my_words, &my_nameplate);
                        sio.emit("pair-create", json!({ "nameplate": my_nameplate, "v": 2 })).await.ok();
                        continue;
                    }
                    let why = filament_pair::pair_words::pair_error_sentence(
                        v["error"].as_str().unwrap_or_default(),
                        v["why"].as_str().unwrap_or_default(),
                    );
                    return Err(CoreError::Refused(why));
                }
                Ev::PairCode(_) => {
                    return Err(failed("This server returned a legacy code; update the server to add devices securely."));
                }
                Ev::Signal(v) => {
                    let from = v["from"].as_str().unwrap_or_default().to_string();
                    let data = v["data"].clone();
                    let dtype = data["type"].as_str().unwrap_or_default().to_string();
                    if matches!(dtype.as_str(), "pake-msg" | "pake-confirm" | "pake-refused") {
                        match partner_for(
                            pake_peer.as_deref(),
                            &from,
                            dtype == "pake-msg",
                            filament_peerloop::send::ceremony::addressed_to(&data, &my_nameplate),
                            cer.has_k(),
                        ) {
                            Partner::Ours => {}
                            Partner::Switch => {
                                pake_peer = Some(from.clone());
                                cer.rearm_msg();
                            }
                            Partner::Ignore => continue,
                        }
                        pake_peer.get_or_insert_with(|| from.clone());
                        let fps = link_fps(&conn, &from).await;
                        match cer.on_signal(&data, fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()))) {
                            Inbound::Consumed => {
                                if agreed_secret.is_none() {
                                    if let Some(sec) = cer.secret() {
                                        agreed_secret = Some(sec.clone());
                                        offer_wait_until = Some(Instant::now() + OFFER_WAIT);
                                    }
                                }
                            }
                            Inbound::Abort(why) => {
                                if let Some(refusal) = cer.take_refusal() {
                                    sio.emit("signal", json!({ "to": from, "data": refusal })).await.ok();
                                }
                                return Err(CoreError::Refused(format!("The code did not match ({why}). Nothing was added; make a new code.")));
                            }
                            Inbound::Ignored => {}
                            Inbound::Reply(reply) => {
                                sio.emit("signal", json!({ "to": from, "data": reply })).await.ok();
                            }
                        }
                        continue;
                    }
                    if dtype == "enrol-offer" {
                        if pake_peer.as_deref() != Some(from.as_str()) {
                            continue;
                        }
                        let owner_here = env.owner_here();
                        let fps = link_fps(&conn, &from).await;
                        let opened = match (cer.k(), fps.as_ref(), owner_here) {
                            (Some(k), Some((my_fp, their_fp)), true) => {
                                open_enrol_offer(k, my_fp, their_fp, cer.caps_canon(), cer.scope(), &data, env.me())
                            }
                            _ => None,
                        };
                        let who = petname
                            .clone()
                            .or_else(|| conn.link(&from).map(|l| l.name.clone()))
                            .unwrap_or_else(|| "this device".to_string());
                        let inputs = EnrolOfferInputs {
                            owner_here,
                            operator_said_own: true,
                            operator_said_person: false,
                            offer_opened: opened.is_some(),
                            peer_can_hold: data["hold"].as_bool() == Some(true),
                            // The phone's own screen asks (`OwnerJoinQuestion`).
                            can_ask: ask_channel(AskFacts { app_screen: true, ..AskFacts::default() }).can_ask(),
                            already_asked: enrolled.is_some(),
                            key_expected: false,
                            already_enrolled: opened.is_some_and(|d| env.enrolled(&d)),
                        };
                        let hold = json!({"type": "enrol-hold", "v": 1});
                        match own.on_offer(&from, inputs, opened, &who) {
                            OfferStep::Hold => {
                                sio.emit("signal", json!({ "to": from, "data": hold })).await.ok();
                            }
                            OfferStep::Replay(answer) => {
                                sio.emit("signal", json!({ "to": from, "data": answer })).await.ok();
                            }
                            OfferStep::Sign(job) => {
                                sio.emit("signal", json!({ "to": from, "data": hold })).await.ok();
                                record.set_state(OwnerJoinState::Enrolling);
                                signing = Some(spawn_signing(&env, cer.k(), job)?);
                            }
                            OfferStep::Ask { device, name } => {
                                sio.emit("signal", json!({ "to": from, "data": hold })).await.ok();
                                let question = OwnerJoinQuestion {
                                    lines: own_device_question(&name, &device),
                                    device_pub: hex::encode(device),
                                    name,
                                };
                                record.update(|s| {
                                    s.state = OwnerJoinState::Asking;
                                    s.question = Some(question);
                                });
                            }
                            OfferStep::Queue { frame, .. } | OfferStep::Decline { frame, .. } => {
                                sio.emit("signal", json!({ "to": from, "data": frame })).await.ok();
                                return Err(failed(
                                    "The device's offer could not be checked, so it was not added. Nothing was signed; make a new code.",
                                ));
                            }
                        }
                        continue;
                    }
                    if dtype == "enrol-ack" {
                        if pake_peer.as_deref() == Some(from.as_str()) && ack_deadline.is_some() {
                            if let (Some((device, name)), Some(sec)) = (enrolled.clone(), agreed_secret.clone()) {
                                return finish(&env, record, &name, &sec, &device);
                            }
                        }
                        continue;
                    }
                    if let Some(why) = filament_peerloop::own_enrol::nack_reason(&data) {
                        if pake_peer.as_deref() == Some(from.as_str()) && ack_deadline.is_some() {
                            return Err(CoreError::Refused(format!(
                                "The device did not store what was signed for it: {why}. It is in your mesh but holds no certificate; add it again with a new code."
                            )));
                        }
                        continue;
                    }
                    if dtype == "identity-expose" {
                        let fps = link_fps(&conn, &from).await;
                        let opened = match cer.k() {
                            Some(k) => open_identity_expose(
                                &data,
                                k,
                                fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str())),
                                cer.caps_canon(),
                                cer.scope(),
                                env.me(),
                                filament_id::now_secs(),
                            ),
                            None => Err("no key exchange yet"),
                        };
                        let partner = pake_peer.as_deref() == Some(from.as_str());
                        let got = expose_x.on_copy(
                            Instant::now(),
                            opened,
                            cer.k().map(|k| k.as_slice()),
                            data["nonce"].as_str(),
                            partner,
                            cer.peer_acks_expose(),
                        );
                        if let Some(ack) = got.reply {
                            sio.emit("signal", json!({ "to": from, "data": ack })).await.ok();
                        }
                        continue;
                    }
                    if dtype == filament_peerloop::expose::ACK_TYPE {
                        if pake_peer.as_deref() == Some(from.as_str()) {
                            if let Some(of) = cer.k().and_then(|k| open_expose_ack(k, &data)) {
                                expose_x.on_ack(&of);
                            }
                        }
                        continue;
                    }
                    conn.ensure_responder(&from, &data).await;
                    if conn.build_pending(&from) {
                        conn.stage_signal(&v);
                        continue;
                    }
                    conn.apply_signal(&from, data).await;
                }
                Ev::ChannelReady(pid, t) => {
                    let display = {
                        let Some(link) = conn.link_mut(&pid) else { continue };
                        link.transport = Some(t);
                        link.presence = Presence::Ready;
                        link.name.clone()
                    };
                    pake_peer.get_or_insert_with(|| pid.clone());
                    if petname.is_none() && pake_peer.as_deref() == Some(pid.as_str()) && !display.is_empty() {
                        petname = Some(display);
                    }
                }
                Ev::PeerLeft(v) => {
                    conn.on_peer_left(&v);
                }
                Ev::Stuck(pid, g) => {
                    let _ = conn.on_stuck(&pid, g, "stuck").await.map_err(|e| CoreError::Io(e.to_string()))?;
                }
                Ev::GraceExpired(pid, g) => {
                    let _ = conn.on_stuck(&pid, g, "lost").await.map_err(|e| CoreError::Io(e.to_string()))?;
                }
                Ev::RetryLink(pid, g) => {
                    let _ = conn.on_retry_due(&pid, g).await.map_err(|e| CoreError::Io(e.to_string()))?;
                }
                Ev::PcState(pid, st) => conn.on_pc_state(&pid, &st).await,
                _ => {}
            }
        }
    }
    .await;
    let _ = sio.disconnect().await;
    result
}

/// Sign off the event loop (a chip prompt may take a while at the sensor).
fn spawn_signing(
    env: &CoreHostEnv,
    k: Option<&Vec<u8>>,
    job: SignJob,
) -> Result<tokio::task::JoinHandle<(SignJob, anyhow::Result<(Value, String)>)>, CoreError> {
    let k = k.cloned().ok_or_else(|| CoreError::Engine("a confirmed ceremony holds its key".into()))?;
    let env = CoreHostEnv::new(env.dir.clone(), env.signer.clone());
    Ok(tokio::task::spawn_blocking(move || {
        let res = env.seal_grant(&k, &job);
        (job, res)
    }))
}

/// The device is enrolled: record its pairing row and report it.
fn finish(env: &CoreHostEnv, record: &OwnerJoinRecord, name: &str, secret: &str, device: &[u8; 32]) -> Result<(), CoreError> {
    env.record_enrolled(name, secret, device)?;
    let joined = JoinedDevice {
        name: name.to_string(),
        device_pub: hex::encode(device),
        capabilities: default_device_ceiling(),
        access_ends: None,
        owner_proof: if env.enrolled(device) { OwnerProofStep::Enrolled } else { OwnerProofStep::NeedsOwnerProof },
    };
    record.update(|s| {
        s.state = OwnerJoinState::Enrolled;
        s.question = None;
        s.joined = Some(joined);
    });
    Ok(())
}

async fn link_fps(conn: &filament_peerloop::conn::Conn, pid: &str) -> Option<(String, String)> {
    match conn.link(pid) {
        Some(l) => match &l.peer {
            Some(p) => p.fingerprints().await,
            None => None,
        },
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceRelationship;

    fn owner_core() -> (tempfile::TempDir, Core) {
        let dir = tempfile::tempdir().unwrap();
        let core = Core::open(dir.path()).unwrap();
        crate::owner_key::bootstrap_registry(dir.path()).unwrap();
        (dir, core)
    }

    /// A device enrolled through the core path is the owner's by the store's
    /// `Enrol` alone: `devices()` lists it as one of yours, and its row holds
    /// no mark of whose it is.
    #[test]
    fn a_device_enrolled_through_the_core_path_appears_as_yours_with_no_mark() {
        let (dir, core) = owner_core();
        let env = CoreHostEnv::new(dir.path().to_path_buf(), None);
        assert!(env.owner_here());
        let device = [7u8; 32];
        let job = SignJob { to: "peer".into(), device, name: Some("laptop".into()), asked: true, wait_ack: true };
        let (grant, name) = env.seal_grant(&[1u8; 32], &job).expect("the owner-device key signs");
        assert_eq!(grant["type"], "enrol-grant");
        assert_eq!(name, "laptop");
        env.record_enrolled(&name, &"ab".repeat(32), &device).unwrap();

        // The pairing row goes once its key is enrolled (one key, one
        // relationship): whatever rows remain carry no mark of whose they are.
        for row in DeviceStore::open(dir.path()).devices_records() {
            assert!(row.get("invitedAs").is_none(), "no mark of whose it is: {row}");
        }
        let listed = core.devices().unwrap();
        let laptop = listed.iter().find(|d| d.name == "laptop").expect("listed");
        assert_eq!(laptop.relationship, DeviceRelationship::Fleet, "{laptop:?}");
    }

    /// A second device asking for a name already given is named apart.
    #[test]
    fn a_taken_name_is_given_with_the_keys_suffix() {
        let (dir, _core) = owner_core();
        let env = CoreHostEnv::new(dir.path().to_path_buf(), None);
        let first = SignJob { to: "a".into(), device: [7u8; 32], name: Some("laptop".into()), asked: true, wait_ack: true };
        let (_, a) = env.seal_grant(&[1u8; 32], &first).unwrap();
        let second = SignJob { to: "b".into(), device: [8u8; 32], name: Some("laptop".into()), asked: true, wait_ack: true };
        let (_, b) = env.seal_grant(&[1u8; 32], &second).unwrap();
        assert_eq!(a, "laptop");
        assert_ne!(b, "laptop");
        assert!(b.starts_with("laptop-"), "{b}");
    }

    #[test]
    fn the_code_ends_at_the_server_lifetime() {
        let (lifetime, expires_at) = code_expiry(&json!({ "ttl": 120 }), 1_000);
        assert_eq!(lifetime, Duration::from_secs(120));
        assert_eq!(expires_at, 1_120);
        let (lifetime, expires_at) = code_expiry(&json!({}), 1_000);
        assert_eq!(lifetime, Duration::from_secs(600));
        assert_eq!(expires_at, 1_600);
    }

    /// Without the owner key here nothing is started.
    #[test]
    fn a_device_without_the_owner_key_cannot_host() {
        let dir = tempfile::tempdir().unwrap();
        let core = Core::open(dir.path()).unwrap();
        assert!(matches!(core.owner_join_begin(OwnerJoinRequest::default(), None), Err(CoreError::Identity(_))));
    }
}
