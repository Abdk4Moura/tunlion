//! The pairing ceremony by spoken code, headless: `tunlion add` (the creator,
//! which mints the code) and `tunlion join <code>` (the claimer).
//!
//! Moved out of the CLI's `pair_cmd::pair_with_purpose`. Everything that is
//! protocol lives here: the signaling room and the nameplate claim, the SPAKE2
//! ceremony ([`crate::send::ceremony`]), transport confirmation and the
//! identity exchange, the enrolment offer and the owner's grant, and the one
//! store of the paired device. Everything a person sees or answers goes
//! through [`PairEvents`]: the CLI renders its screens from those calls, and a
//! library caller (Core) answers them without a terminal.
//!
//! The driver never prints, never prompts and never exits the process. A
//! question for a person ("is this one of your devices?") is a future the
//! caller supplies; a consent this device's person must give after it was
//! certified as someone's own device is returned in [`PairOutcome`], never
//! answered here.

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use filament_id::{DeviceCert, UserKey};
use filament_transport::clock::Instant;
use filament_transport::net::Ev;
use filament_transport::TransportContext;
use serde_json::{json, Value};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

use super::frames::*;
use crate::adoption::AdoptSource;
use crate::conn::{Conn, Presence};
use crate::host::{HostServices, LogSink};
use crate::recv::store::{DeviceStore, OverlayKey};
use crate::send::ceremony::{
    addressed_to, inspect_temporary_binding, pair_v2_caps, partner_for, Ceremony, Inbound,
    Partner, TemporaryBinding,
};
use crate::session::Session;

/// The code's lifetime on the server: a code nobody claims ends after this.
pub const CODE_TTL: Duration = Duration::from_secs(600);
/// The default fail-fast budget once a code is claimed.
pub const CEREMONY_BUDGET: Duration = Duration::from_secs(60);

/// What one pairing is asked to do. No field holds a secret except the code
/// (or the creator's chosen words), which never leave this process.
pub struct PairRequest {
    pub server: String,
    /// The code to claim (`join <code>`); `None` mints one (`add`).
    pub code: Option<String>,
    /// The name to file the other device under; `None` takes its own name.
    pub name: Option<String>,
    /// This device's display name (what the other side files it under).
    pub my_name: String,
    /// This command's signaling uid.
    pub my_uid: String,
    pub relay: bool,
    /// The operator said "one of my devices" before the code was shown.
    pub internal: bool,
    /// The operator said "someone else" (`--for person`).
    pub for_person: bool,
    /// What the pairing allows (`--allow`); empty means the default ceiling.
    pub posture: Vec<String>,
    /// `--expires`: bounds the introduction and an issued certificate.
    pub enrol_ttl: Option<u64>,
    /// The creator's chosen words (`--word`), normalized and checked.
    pub custom_words: Option<String>,
    /// The nameplate a guided entry already showed, so the code matches it.
    pub preview_nameplate: Option<String>,
    /// A person is here to ask (a terminal, not a script or `--json`).
    pub can_ask: bool,
    /// The fail-fast budget once the code is claimed.
    pub ceremony_budget: Duration,
    /// Test hook (gate 17b): connect, but never complete the ceremony.
    pub stall: bool,
}

impl PairRequest {
    /// A plain claim of `code`, as `join <code>` runs it.
    pub fn join(server: impl Into<String>, code: impl Into<String>, my_name: impl Into<String>, my_uid: impl Into<String>) -> Self {
        Self {
            server: server.into(),
            code: Some(code.into()),
            name: None,
            my_name: my_name.into(),
            my_uid: my_uid.into(),
            relay: false,
            internal: false,
            for_person: false,
            posture: Vec::new(),
            enrol_ttl: None,
            custom_words: None,
            preview_nameplate: None,
            can_ask: false,
            ceremony_budget: CEREMONY_BUDGET,
            stall: false,
        }
    }
}

/// The device this pairing runs on: its stores, keys and transport.
pub struct PairEnv {
    pub store: DeviceStore,
    pub overlay: OverlayKey,
    /// The directory holding the access store (`Pair` and grants).
    pub access_dir: PathBuf,
    pub transport_context: TransportContext,
    pub log: Arc<dyn LogSink>,
    pub host: Arc<dyn HostServices>,
}

/// An open signaling connection the pairing runs on.
pub struct PairSignaling {
    pub sio: filament_signal::Client,
    pub tx: mpsc::UnboundedSender<Ev>,
    pub rx: mpsc::UnboundedReceiver<Ev>,
}

/// Whether the signaling carrier may run the code's ceremony now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimStart {
    Started,
    /// Another carrier's attempt is in flight: retry on a later frame.
    Waiting,
    /// Another carrier already used the code.
    Blocked,
}

/// A second carrier for the creator's code (the CLI's LAN pairing), sharing
/// the code's one-winner state with signaling.
#[async_trait]
pub trait SideCarrier: Send {
    /// Polled once per loop pass: `Some` when that carrier finished the
    /// pairing (stored it itself) or failed it.
    async fn poll(&mut self) -> Option<Result<()>>;
    /// The server said the code was claimed: take the signaling claim.
    fn on_code_used(&mut self) -> ClaimStart;
    /// A PAKE frame arrived: take the signaling claim unless already held.
    fn claim_for_frame(&mut self) -> ClaimStart;
    /// Right before the one store: the signaling claim is still the winner.
    fn confirm_store(&mut self) -> Result<()>;
    /// Release a claim this command still holds (it leaves without a winner).
    fn release(&mut self);
    /// Stop the carrier. Idempotent.
    async fn shutdown(&mut self);
}

/// A temporary-access session over this ceremony (`add --allow X` alone, or
/// a claimer whose code turned out to grant temporary access).
#[async_trait]
pub trait TemporaryAccess: Send {
    fn ceremony(&self, password: &str, nameplate: &str) -> Ceremony;
    fn is_active(&self) -> bool;
    fn poll_interval(&self) -> Duration;
    /// The dim line under the creator's code.
    fn code_window_line(&self) -> String;
    /// Advance the session; `true` when it is over and the command ends.
    async fn progress(&mut self, ceremony: &Ceremony, conn: &Conn, pid: &str) -> Result<bool>;
    async fn control(&mut self, ceremony: &Ceremony, conn: &Conn, pid: &str, payload: Value) -> Result<()>;
    async fn chunk(&mut self, sid: u32, data: Bytes);
    async fn shutdown(&mut self);
}

/// The creator's code is on the server: what its screen shows.
pub struct CodeScreen<'a> {
    /// The whole code, words and nameplate (a secret: show it, never log it).
    pub full: &'a str,
    pub words: &'a str,
    pub nameplate: &'a str,
    /// The name the other device will be filed under, when one was given.
    pub petname: Option<&'a str>,
    /// A temporary-access session's own line, for the creator.
    pub temporary_line: Option<String>,
}

/// What a finished pairing became, for the lines that say so.
#[derive(Debug, Clone)]
pub struct PairSummary {
    pub name: String,
    /// The peer holds this device's owner identity.
    pub same_person: bool,
    /// The peer is a sibling under the same owner (neither holds the key).
    pub same_identity_member: bool,
    /// This side certified the peer.
    pub issued: bool,
    /// The peer's owner certified this device.
    pub joined_mesh: bool,
    /// The name is the peer's own, not one that was given.
    pub named_by_default: bool,
    /// This device offered its key and the other side, holding an identity,
    /// chose a pairing.
    pub declined_with_identity: bool,
    /// This side asked for one of its devices and holds the owner key.
    pub owner_asked_own: bool,
    /// The peer's grant names an owner certificate for a device other than
    /// the one this ceremony ran with: this device keeps the certificate but
    /// does not take that owner's mesh.
    pub inviter_refused: bool,
    pub outcome: EnrolOutcome,
}

/// How a pairing ended well.
#[derive(Debug, Clone)]
pub enum PairEnd {
    /// The signaling ceremony paired the devices.
    Paired(PairOutcome),
    /// The side carrier (LAN) won the code and stored the pairing.
    OtherCarrier,
    /// A temporary-access session ran and ended.
    Temporary,
}

/// The facts of a completed pairing.
#[derive(Debug, Clone)]
pub struct PairOutcome {
    /// The name the other device is filed under here.
    pub name: String,
    /// This device was certified by the other device's owner key.
    pub joined_mesh: bool,
    /// When this device was certified as the owner's own device: the device
    /// that certified it, under the fleet key both certificates chain to. It
    /// may hand this device its mesh ONLY after this device's person answers
    /// [`crate::own_enrol::consent_question`] (with
    /// [`crate::own_enrol::ClaimedBy::OtherDevice`]) with yes; record it with
    /// [`crate::own_enrol::record_inviter`], or hold it with
    /// [`crate::own_enrol::hold_pending_inviter`] for a later answer.
    pub own_inviter: Option<crate::own_enrol::Inviter>,
    /// This device's key as the certificate it was issued names, when it was
    /// certified (the `joined` key an own-device consent is asked about).
    pub joined_device: Option<[u8; 32]>,
    /// The owner's name as the other device claims it (raw: clean it with
    /// [`crate::own_enrol::claimed_name`] before showing it).
    pub owner_name: String,
    /// The device key this side certified, when it did.
    pub issued_device: Option<[u8; 32]>,
    /// What the pairing allows: the ceiling the peer's owner certified this
    /// device with, or what this side's introduction lets the peer do here.
    /// Empty when neither applies (this side certified the peer).
    pub ceiling: Vec<String>,
    /// When that ends (UTC seconds): the issued certificate's end, or the
    /// introduction's. 0 when neither applies.
    pub expires: u64,
    /// See [`PairSummary::inviter_refused`].
    pub inviter_refused: bool,
    pub outcome: EnrolOutcome,
}

/// A question for a person, answered off the event loop.
pub type Answer = Pin<Box<dyn Future<Output = bool> + Send>>;

/// Everything the pairing shows or asks, and the few host facts it reads.
/// Every method but [`PairEvents::owner_key`] has a silent default, so a
/// library caller implements only what it shows. The CLI implements every
/// one with the exact lines it printed before the move.
#[async_trait]
pub trait PairEvents: Send {
    /// The owner key, when this device holds it. Read where the decision is
    /// made, so a key that appears or goes during the ceremony is seen.
    fn owner_key(&self) -> Option<UserKey>;

    /// A store error, as the host reports it (the CLI's corrupt-store exit).
    fn map_store_error(&self, error: anyhow::Error) -> anyhow::Error {
        error
    }
    /// Lift the forget-time block on `key`, which the owner's completed
    /// pairing consents to. `Ok(Some(at))` when a block was lifted (`at` is
    /// when it was forgotten). The default lifts nothing.
    fn lift_key_revocation(&self, _key: &[u8; 32]) -> Result<Option<u64>> {
        Ok(None)
    }
    /// Test hook: drop this identity-expose send.
    fn drop_identity_expose(&self) -> bool {
        false
    }
    /// A reason to stop now (the program that showed the code went away).
    fn stop_reason(&self) -> Option<String> {
        None
    }
    /// The claimed code grants temporary access: the session that serves it.
    /// The default refuses, so a caller that cannot run one never falls into
    /// a permanent pairing instead.
    fn temporary_recipient(&mut self, _binding: TemporaryBinding) -> Result<Box<dyn TemporaryAccess>> {
        bail!("this code grants temporary access, which this client cannot accept")
    }

    /// `join <code>`: the code being claimed (normalized).
    fn joining(&mut self, _code: &str) {}
    /// `add --word`: the code the creator chose.
    fn using_words(&mut self, _code: &str) {}
    /// The creator's code is allocated: show it. The returned carrier (the
    /// CLI's LAN pairing) shares the code's one winner.
    async fn code_ready(&mut self, _screen: CodeScreen<'_>) -> Option<Box<dyn SideCarrier>> {
        None
    }
    fn code_claimed(&mut self) {}
    fn code_accepted(&mut self) {}
    fn connected(&mut self, _name: &str) {}
    fn verified(&mut self) {}
    /// This side certified the peer with the owner key, allowing `caps`.
    fn certified_peer(&mut self, _caps: &[String]) {}
    /// The owner answered no: the peer stays a pairing.
    fn kept_as_pairing(&mut self) {}
    /// The owner side said a person is deciding about this device.
    fn waiting_for_owner(&mut self, _owner: &str) {}
    /// The peer's owner certified this device (`owner` is its raw claim).
    fn certified_by(&mut self, _owner: &str) {}
    /// Ask this device's person whether `who` is one of their devices. Only
    /// asked when [`PairRequest::can_ask`]; the default answers no.
    fn ask_own_device(&mut self, _who: String) -> Answer {
        Box::pin(async { false })
    }
    fn same_person_banner(&mut self, _name: &str) {}
    /// An enrolled device holds no shell: how to give it one.
    fn shell_not_granted(&mut self, _name: &str, _caps: &[String], _ceiling: Option<&[String]>) {}
    /// The introduction was recorded: `name` may use `allowed` until `until`.
    fn introduced(&mut self, _name: &str, _allowed: &[String], _until: u64) {}
    /// An asked-for own device turned out to hold another identity.
    fn external_notice(&mut self, _name: &str, _internal: bool) {}
    /// A forgotten device was re-admitted by this pairing.
    async fn readmitted(&mut self, _name: &str, _forgotten_at: u64) {}
    /// The pairing is stored: say what it became. An error is the exit when
    /// what was asked for did not happen.
    fn finished(&mut self, _summary: &PairSummary) -> Option<anyhow::Error> {
        None
    }
}

/// Store an owner-signed enrolment received over the pairing ceremony.
///
/// VERIFIES BEFORE IT STORES. The grant arrives sealed under the PAKE key, so
/// only the party we completed the ceremony with could have sent it, but that
/// says who sent it and nothing about whether it is well-formed. A certificate
/// that does not name OUR device key, or does not verify, is refused rather than
/// written: the whole value of the certificate is that it names one key.
pub fn persist_mesh_grant(store: &DeviceStore, overlay: &OverlayKey, log: &dyn LogSink, grant: &Value) -> Result<()> {
    if store.local_device_cert_path().exists() {
        bail!("this device already holds a certificate; refusing to overwrite it");
    }
    let our_pub = overlay
        .public_key_bytes()
        .map_err(|e| anyhow!("cannot read this device's key: {e}"))?;
    let cert = DeviceCert::from_json(&grant["device_cert"])
        .ok_or_else(|| anyhow!("the enrolment carried no certificate"))?;
    if cert.device_pub != our_pub {
        bail!("the certificate names a different device; refusing it");
    }
    cert.verify(filament_id::now_secs())
        .map_err(|e| anyhow!("the certificate does not verify: {e}"))?;
    // The other device's claim, stored cleaned: every later line that prints
    // it (device lists, status, prompts) gets a name with no escapes.
    let owner_name = crate::own_enrol::claimed_name(grant["owner_name"].as_str().unwrap_or("owner"));
    secret_write::SecretFile::write_str(
        &store.local_device_cert_path(),
        &serde_json::to_string_pretty(&json!({ "name": owner_name, "cert": cert.to_json() }))?,
    )?;
    // The meeting point.
    if let Some(rv) = grant["fleet_rv"].as_str() {
        if let Err(e) = store.store_fleet_rv(rv) {
            log.debug(&format!("fleet rendezvous secret not stored: {e}"));
        }
    }
    Ok(())
}

/// The certificate this device shows in a pairing's identity exchange: its
/// owner's (or joined) certificate, else a self-certificate for its device
/// key. A device with no owner still names the key a pairing introduces (the
/// exchange is bound to the pairing code's key), as a browser does; a
/// self-certificate names that key and nothing more.
pub fn expose_cert(store: &DeviceStore, overlay: &OverlayKey, my_name: &str) -> Option<DeviceCert> {
    crate::recv::identity::local_device_cert(store, overlay, my_name).or_else(|| {
        let kp = overlay.keypair().ok()?;
        DeviceCert::self_certify(&kp, filament_id::now_secs(), crate::recv::identity::SELF_CERT_TTL_SECS).ok()
    })
}

/// Record a pairing by code in this device's access store: a `Pair` for
/// `subject` and a grant for each capability in `allowed` that names one,
/// made under it, for `ttl` seconds (`--expires`) or the default lifetime.
/// Returns when they end (UTC seconds). Creates the store when
/// this device has none: an introduction needs one, and holds no mesh.
pub fn introduce_paired(
    overlay: &OverlayKey,
    access_dir: &std::path::Path,
    log: &dyn LogSink,
    subject: &[u8; 32],
    allowed: &[String],
    browser: bool,
    ttl: Option<u64>,
) -> Result<u64> {
    let kp = overlay.keypair().context("this device's key")?;
    let self_key: [u8; 32] = {
        use ring::signature::KeyPair;
        kp.public_key().as_ref().try_into().context("this device's key")?
    };
    let now = crate::access_store::now_utc_secs();
    let until = now + ttl.unwrap_or(if browser { BROWSER_PAIR_LIFETIME } else { OUTSIDER_PAIR_LIFETIME });
    let verbs: Vec<_> = allowed.iter().filter_map(|c| crate::access_gate::verb_of_request(c)).collect();
    let mut ps = crate::access_store::PersistentAccessStore::open(access_dir)?;
    let sign = |m: &[u8]| -> std::result::Result<[u8; 64], String> {
        let mut out = [0u8; 64];
        out.copy_from_slice(kp.sign(m).as_ref());
        Ok(out)
    };
    let (pair, grants) = crate::access_gate::introduce_in(&mut ps, self_key, &sign, *subject, until, &verbs)
        .map_err(|e| anyhow!(e))?;
    log.debug(&format!(
        "pair: recorded pair {} and grants {}",
        crate::access_store::hash_id(&pair),
        grants
            .iter()
            .map(|(v, h)| format!("{}={}", format!("{v:?}").to_lowercase(), crate::access_store::hash_id(h)))
            .collect::<Vec<_>>()
            .join(" ")
    ));
    Ok(until)
}

/// Certify `dpub` with the owner key and seal the grant under this ceremony's
/// key, ready to send as the `data` of a signal.
fn seal_enrol_grant(
    env: &PairEnv,
    my_name: &str,
    k: &[u8],
    owner_key: &UserKey,
    dpub: [u8; 32],
    caps: &[String],
    enrol_ttl: Option<u64>,
) -> Option<(DeviceCert, Value)> {
    let expires = filament_id::now_secs().saturating_add(enrol_ttl.unwrap_or(filament_id::CERT_TTL_SECS));
    let built = crate::recv::enrollment::build_enrolment(&env.store, &env.overlay, my_name, owner_key, dpub, caps, expires, true);
    let (cert, mut grant) = match built {
        Ok(v) => v,
        Err(e) => {
            env.log.debug(&format!("enrol grant failed: {e}"));
            return None;
        }
    };
    grant["type"] = json!("enrol-grant");
    grant["owner_name"] = json!(my_name);
    let sk = filament_id::sealing_key_from_k(k);
    let (gn, gs) = filament_id::seal_plaintext(&sk, grant.to_string().as_bytes()).ok()?;
    Some((
        cert,
        json!({"type": "enrol-grant", "v": 1, "nonce": hex::encode(gn), "sealed": hex::encode(gs)}),
    ))
}

/// Open a sealed `enrol-grant` under this ceremony's key. `None` when it does
/// not open or is not JSON.
fn open_enrol_grant(k: &[u8], data: &Value) -> Option<Value> {
    let nb = hex::decode(data.get("nonce")?.as_str()?).ok()?;
    let sb = hex::decode(data.get("sealed")?.as_str()?).ok()?;
    let na: [u8; 12] = nb.as_slice().try_into().ok()?;
    let pt = filament_id::open_sealed(&filament_id::sealing_key_from_k(k), &na, &sb).ok()?;
    serde_json::from_slice::<Value>(&pt).ok()
}

/// After a pairing succeeded on this side, keep answering the peer's re-sent
/// `identity-expose` with the same acknowledgement: our first answer may have
/// been lost, and without it the peer fails at its deadline. Ends when the peer
/// leaves, or after a quiet spell with no copy (see `expose::LINGER_QUIET`).
async fn linger_answering_expose(
    sio: &filament_signal::Client,
    rx: &mut mpsc::UnboundedReceiver<Ev>,
    x: &mut crate::expose::ExposeExchange,
    peer: Option<&str>,
    ack: Option<&Value>,
) {
    let (Some(peer), Some(ack)) = (peer, ack) else { return };
    let since = Instant::now();
    while !x.linger_over(Instant::now(), since) {
        match tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
            Ok(Some(Ev::Signal(v))) => {
                if v["from"].as_str() == Some(peer) && v["data"]["type"].as_str() == Some("identity-expose") {
                    x.note_copy(Instant::now());
                    sio.emit("signal", json!({ "to": peer, "data": ack })).await.ok();
                }
            }
            Ok(Some(Ev::PeerLeft(v))) if v["id"].as_str() == Some(peer) => break,
            Ok(Some(_)) | Err(_) => {}
            Ok(None) => break,
        }
    }
}

/// Both link fingerprints (ours, theirs) of `pid`'s link, once known.
async fn link_fps(conn: &Conn, pid: &str) -> Option<(String, String)> {
    match conn.link(pid) {
        Some(l) => match &l.peer {
            Some(p) => p.fingerprints().await,
            None => None,
        },
        None => None,
    }
}

/// Run one pairing by code to its end.
///
/// `signaling` is an open connection (the caller chose the server, or reused
/// a warm one); it is disconnected before a successful return. `temporary` is
/// the creator's temporary-access session, when that is what the code grants.
/// Errors carry the exact sentence to show; none carries the code's words or a
/// key.
pub fn drive<'a>(
    request: PairRequest,
    env: &'a PairEnv,
    signaling: PairSignaling,
    temporary: Option<Box<dyn TemporaryAccess>>,
    events: &'a mut dyn PairEvents,
) -> Pin<Box<dyn Future<Output = Result<PairEnd>> + Send + 'a>> {
    Box::pin(run(request, env, signaling, temporary, events))
}

async fn run(
    request: PairRequest,
    env: &PairEnv,
    signaling: PairSignaling,
    mut temporary: Option<Box<dyn TemporaryAccess>>,
    events: &mut dyn PairEvents,
) -> Result<PairEnd> {
    let PairRequest {
        server,
        code,
        name,
        my_name,
        my_uid,
        relay,
        internal,
        for_person,
        posture,
        enrol_ttl,
        custom_words,
        preview_nameplate,
        can_ask,
        ceremony_budget,
        stall,
    } = request;
    let PairSignaling { sio, tx, mut rx } = signaling;
    let log = env.log.clone();
    // Meta must exist for pairing; an unguessable solo room keeps strangers
    // out (the daemon's trick), the pair-claim moves people, not the room.
    let solo = format!("pairc-{}", crate::secret::fresh_secret());
    // C30: the session repairs the solo-room membership/lease if the join dies.
    //
    // Only the CREATOR desires its solo room. A claimer leaves it the moment
    // `pair-matched` arrives, and its first tick runs right after `pair-claim`
    // goes out, so desiring the solo room here put a `sync` naming it on the
    // wire behind the claim. When the server handled that sync after the
    // claimer's `join` of the creator's room, it moved the claimer back out:
    // the creator saw the claimer leave and drop its link, and every SPAKE2
    // message in that window came back `signal-refused`. Windows CI hit that
    // ordering on most runs. The claimer's desire is set when `pair-matched`
    // names the room, as the code-claim receive path already does.
    let mut sess = Session::new(&my_name, &my_uid);
    if code.is_none() {
        sess.room = Some(solo.clone());
    }
    sess.emit(&sio, "join", json!({ "room": solo, "name": my_name, "uid": my_uid })).await;
    let creator = code.is_none();
    // L1-a: the spoken code is split CLIENT-SIDE into (nameplate, password). The
    // password (words) NEVER leaves this process; only the nameplate is sent.
    let mut my_words; // the password (creator mints; claimer types)
    let mut my_nameplate;
    match &code {
        Some(c) => {
            // An INVITATION is not a pairing code, and pasting one here is the
            // obvious mistake: `add --for` prints the token on screen beside a
            // QR, so the natural next move is to paste it into the verb that
            // just produced it. Without this the token is sent as a nameplate,
            // the server rejects it, and the user is told "codes burn after one
            // use" about a token that was never claimed, with a remedy
            // (`re-run tunlion add`) that mints a code and cannot help.
            // PROTOCOL LITERAL: frozen, do not rename (shared constant).
            if c.starts_with(filament_cap::ephemeral::INVITE_PREFIX) {
                bail!("{}", invitation_not_a_code_msg());
            }
            // Claimer: normalize the typed code, split, send ONLY the nameplate.
            let normalized = filament_pair::norm_code(c);
            let (np, pw) = filament_pair::split_code(&normalized);
            if pw.is_empty() || np.is_empty() {
                bail!("that code doesn't look right, expected something like brave-otter-ruby-3141");
            }
            my_words = pw;
            my_nameplate = np.clone();
            events.joining(&normalized);
            // Each step below is one line, ending in one line that says what
            // this device became.
            sio.emit("pair-claim", json!({ "nameplate": np, "v": 2 })).await.ok();
        }
        None => {
            // Creator: use the user's chosen words (--word) or mint them; the
            // nameplate is ALWAYS machine-minted. Ask the server to allocate ONLY
            // the nameplate. The full code is displayed from our own words when
            // pair-ok arrives (the server never echoes any words).
            my_words = custom_words.clone().unwrap_or_else(filament_pair::words::mint_words);
            // Reuse the nameplate the guided entry already previewed (if any), so
            // the created code matches what the user saw; otherwise mint fresh.
            my_nameplate = preview_nameplate.clone().unwrap_or_else(filament_pair::words::mint_pair_nameplate);
            // STEERING: echo the normalized code we're about to create so the
            // creator sees EXACTLY what their peer must type (== what SPAKE2 hashes).
            if custom_words.is_some() {
                events.using_words(&format!("{my_words}-{my_nameplate}"));
            }
            sio.emit("pair-create", json!({ "nameplate": my_nameplate, "v": 2 })).await.ok();
        }
    }

    let mut conn = Conn::for_command(
        env.transport_context.clone(),
        &server,
        sio.clone(),
        tx.clone(),
        my_uid.clone(),
        relay,                                       // relay_only
        None,                                        // to_filter
        false,                                       // warm_standby default (pair is one-shot)
        filament_transport::direct::direct_enabled(), // direct_ok: env gate only (no L2 acceptor here)
        env.log.clone(),
        env.host.clone(),
    );

    let mut petname = name; // resolved --name, prompt answer, or peer's display name
    let mut prompted = false;
    // True when the petname came from the peer's own name rather than --name, so
    // the success line can say how to change it.
    let mut named_by_default = false;
    let mut peer: Option<(String, String)> = None; // (pid, display name)

    // ---- L1-a PAKE state (shared ceremony) ----------------------------------
    // The agreed pinned secret (HKDF(K)); set ONLY after key confirmation passes.
    // `pair` PERSISTS it (a known device); the transfer path runs the SAME
    // ceremony but DISCARDS it.
    let mut agreed_secret: Option<String> = None;
    // Peer identity cert received via identity-expose inside the authed PAKE channel.
    // The flow exposes EXACTLY ONE device + its cert; privacy test asserts on actual wire payload.
    let mut peer_identity_cert: Option<DeviceCert> = None;
    // A certless device offers its device key once, so an owner running
    // `add --internal` has something to certify.
    let mut sent_enrol_offer = false;
    // The certificate this side ISSUED to a certless peer, held until the
    // ceremony completes so it can be stored together with the pair secret.
    let mut issued_cert: Option<(DeviceCert, Vec<String>)> = None;
    // The grant that certified THIS device, kept for the consent asked once
    // the pairing is done (returned in the outcome).
    let mut joined_grant: Option<Value> = None;
    // Set once the owner's answer has been handled. A device that OFFERED its key
    // must not finish the ceremony before the answer lands: the owner sends the
    // grant only after seeing the offer, so completing on the pairing result alone
    // exits first and the certificate is never stored. That is exactly what left
    // `add --internal` reporting success on the owner side while the device stayed
    // EXTERNAL.
    let mut enrol_settled = false;
    // Set when the owner's enrol-grant was persisted: this device JOINED the
    // owner's mesh, so the peer is not someone else's device after all.
    let mut joined_mesh = false;
    let mut enrol_deadline: Option<Instant> = None;
    // OWNER SIDE of "Is <device> one of your devices?": the question in flight
    // (off the event loop), and the offer it is about (peer sid, device key).
    let mut own_prompt: Option<tokio::task::JoinHandle<bool>> = None;
    let mut pending_offer: Option<(String, [u8; 32])> = None;
    // After a "yes": the device must say it stored the certificate before our
    // record says it is ours.
    let mut ack_deadline: Option<Instant> = None;
    // OFFER SIDE: the owner said a person is deciding.
    let mut got_hold = false;
    // Peers whose transport hint explicitly named `client: browser`, kept per
    // sid so a bystander in the room cannot label the PAKE partner. Advisory
    // only: the outcome below trusts it only for the exact ceremony partner,
    // and never against a certificate or a key offer.
    let mut browser_peers: std::collections::HashSet<String> = std::collections::HashSet::new();
    // A browser partner proves its device key on this link (`0x03`): the
    // challenge we sent it, and why its proof was refused, if it was.
    let mut browser_key = BrowserKeyChallenge::default();
    // OFFER SIDE: this device holds no certificate, so it offers its key (and
    // re-sends it until answered) and waits, bounded, for the answer.
    let certless_at_start = crate::recv::identity::local_device_cert(&env.store, &env.overlay, &my_name).is_none();
    let mut offer_resend_at: Option<Instant> = None;
    let mut enrol_declined = false;
    // OWNER SIDE: the operator asked for one of its devices, so a certless
    // peer's offer is waited for, and its absence is reported, never silent.
    let mut offer_seen = false;
    let mut offer_wait_until: Option<Instant> = None;
    // Our answer to the offer, re-sent verbatim when the offer is re-sent.
    let mut offer_answer: Option<Value> = None;
    // The offer arrived but did not open or prove its key: said plainly.
    let mut offer_failed_proof = false;
    let mut unconfirmed_grant = false;
    // OFFER SIDE: a certificate arrived but did not verify for this device.
    let mut grant_refused: Option<String> = None;
    // "Verified end to end" is said once, when key confirmation passes.
    let mut verified_shown = false;
    // Delivery of our identity-expose and receipt of the peer's (see
    // `crate::expose`), and our acknowledgement of the peer's, built once so
    // every copy is the same bytes.
    let mut expose_x = crate::expose::ExposeExchange::new();
    let mut expose_ack: Option<Value> = None;
    let mut identity_exchange_window: Option<Instant> = None;
    // Peer signaling sid we run the PAKE with (set when the link is adopted).
    let mut pake_peer: Option<String> = None;
    let caps = pair_v2_caps();
    // Start our SPAKE2 ceremony immediately: identity = nameplate, password =
    // words. Both sides MUST pass identical password AND nameplate (spec §3.1).
    // Fixed convention for plain pair: Device-scoped (device-to-device).
    let scope = filament_id::IntroScope::Device.to_byte();
    let mut cer = match temporary.as_ref() {
        Some(session) => session.ceremony(&my_words, &my_nameplate),
        None => Ceremony::new(&my_words, &my_nameplate, caps.clone(), scope),
    };
    // Say in our PAKE payloads whether we will send a certificate, so a peer
    // that acknowledges identity-expose knows to wait for it.
    let exposes_at_start = temporary.is_none() && expose_cert(&env.store, &env.overlay, &my_name).is_some();
    cer.set_exposes(exposes_at_start);
    if exposes_at_start {
        expose_x.promise();
    }
    // A joining client waits for the host's first element so the authenticated
    // purpose can choose temporary access without ever entering permanent pairing.
    let mut host_element_received = creator;
    let deadline = Instant::now() + CODE_TTL;
    // Once the code is CLAIMED, the ceremony must finish in seconds. Bound it:
    // if it hasn't completed within this budget, the peer disconnected or could
    // never connect, fail fast instead of orphaning in the room for the full
    // 600s TTL (the D3/D5 divergence the monitor kept catching).
    let mut ceremony_deadline: Option<Instant> = None;
    // The creator's second carrier (LAN), sharing the code's one winner.
    let mut carrier: Option<Box<dyn SideCarrier>> = None;
    // What this side's introduction let the peer do here, and until when.
    let mut introduced: Option<(Vec<String>, u64)> = None;
    let mut signaling_blocked = false;
    let default_caps = || if posture.is_empty() { default_device_ceiling() } else { posture.clone() };

    let result: Result<PairEnd> = async {
    loop {
        conn.pump_builds();
        // A LAN ceremony that confirmed hands its outcome here, where the one
        // store call and the one code decision live.
        if let Some(c) = carrier.as_mut() {
            if let Some(done) = c.poll().await {
                done?;
                return Ok(PairEnd::OtherCarrier);
            }
        }

        // OFFER SIDE: offer this device's key once the key exchange is done,
        // and keep offering until the other side answers. Nothing is conferred
        // by offering: the owner device decides (see `enrol_offer_decision`).
        if temporary.is_none()
            && certless_at_start
            && agreed_secret.is_some()
            && !enrol_settled
            && offer_resend_at.is_none_or(|t| Instant::now() >= t)
            && enrol_deadline.is_none_or(|dl| Instant::now() < dl)
        {
            if let (Some(pid2), Some(k)) = (pake_peer.clone(), cer.k()) {
                let fps = link_fps(&conn, &pid2).await;
                let dpub = env.overlay.public_key_bytes().ok();
                if let (Some((my_fp, their_fp)), Some(dpub)) = (fps, dpub) {
                    let sign = |m: &[u8]| env.overlay.sign(m).ok();
                    if let Some(payload) = build_enrol_offer(
                        k, &my_fp, &their_fp, cer.caps_canon(), cer.scope(), dpub, &my_name, &sign,
                    ) {
                        sio.emit("signal", json!({ "to": pid2, "data": payload })).await.ok();
                        if !sent_enrol_offer {
                            enrol_deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(15));
                        }
                        sent_enrol_offer = true;
                        offer_resend_at = Some(Instant::now() + ENROL_OFFER_RESEND);
                    }
                }
            }
        }
        // OWNER SIDE: asked for one of its devices, the key exchange is done,
        // and the peer presented no certificate: its offer is due.
        if internal && agreed_secret.is_some() && offer_wait_until.is_none() && temporary.is_none() {
            offer_wait_until = Some(Instant::now() + ENROL_OFFER_WAIT);
        }
        // The owner answered the question (owner side, see `enrol-offer`).
        if own_prompt.as_ref().is_some_and(|h| h.is_finished()) {
            let yes = own_prompt.take().expect("checked").await.unwrap_or(false);
            if let Some((to, dpub)) = pending_offer.take() {
                let owner_key = events.owner_key();
                let caps = default_device_ceiling();
                let sealed = match (yes, cer.k(), owner_key.as_ref()) {
                    (true, Some(k), Some(owner_key)) => seal_enrol_grant(env, &my_name, k, owner_key, dpub, &caps, None),
                    _ => None,
                };
                match sealed {
                    Some((cert, payload)) => {
                        sio.emit("signal", json!({ "to": to, "data": payload.clone() })).await.ok();
                        offer_answer = Some(payload);
                        issued_cert = Some((cert, caps.clone()));
                        ack_deadline = Some(Instant::now() + ENROL_ACK_WAIT);
                        events.certified_peer(&caps);
                    }
                    None => {
                        let decline = json!({"type": "enrol-decline", "v": 1});
                        sio.emit("signal", json!({ "to": to, "data": decline.clone() })).await.ok();
                        offer_answer = Some(decline);
                        events.kept_as_pairing();
                    }
                }
            }
        }
        // The owner's decision stands either way (the certificate names only
        // that device's key); what is unknown is whether it was stored there,
        // and that is said rather than guessed.
        if ack_deadline.is_some_and(|dl| Instant::now() >= dl) {
            ack_deadline = None;
            unconfirmed_grant = true;
        }
        // Done when the petname is settled AND the PAKE agreed a secret (key
        // confirmation passed). The secret is HKDF(K), never transmitted, the
        // same on both sides; it drops straight into devices.json.
        if temporary.is_none() {
        if let Some(n) = petname.clone() {
            if let Some(sec) = agreed_secret.clone() {
                // The peer's certificate, and the acknowledgement of ours, are
                // waited for here. A peer that acknowledges identity-expose
                // (`expose_ack`) said whether it will send one, so the wait is
                // exact: until its certificate verified and ours was
                // acknowledged, bounded by the ceremony deadline below. A peer
                // that does not (0.9.1, the browser) gets the old short window.
                //
                // A browser holds a device key and proves it on this link,
                // bound to both DTLS fingerprints the PAKE confirmation
                // covered. It is not paired until it has: access is decided by
                // that key, so a browser without one would be paired to
                // nothing.
                let browser_partner = pake_peer.as_deref().is_some_and(|p| browser_peers.contains(p));
                if browser_partner && peer_identity_cert.is_none() {
                    if let Some(why) = browser_key.refused.take() {
                        if why == BROWSER_NO_LINK {
                            bail!("the browser could not bind its device key to this connection (its connection named more than one certificate), so it was not paired. Pair again from a fresh page.");
                        }
                        if why == BROWSER_NO_KEY {
                            bail!("this browser cannot hold a device key (it needs Ed25519 in WebCrypto: Chrome or Edge 137+, Firefox 129+, Safari 17+, and site storage allowed), so it was not paired. Use a current browser and pair again.");
                        }
                        bail!("the browser's device key did not verify ({why}), so it was not paired. Reload the page and pair again.");
                    }
                    if browser_key.expired(Instant::now()) {
                        bail!("the browser did not prove a device key, so it was not paired. Reload the page and pair again.");
                    }
                    if let (Some(to), Ok(own)) = (pake_peer.as_deref(), env.overlay.public_key_bytes()) {
                        if let Some(challenge) = browser_key.due(Instant::now(), &own) {
                            sio.emit("signal", json!({ "to": to, "data": challenge })).await.ok();
                        }
                    }
                }
                let browser_waiting = browser_partner && peer_identity_cert.is_none();
                let legacy_window = !cer.peer_acks_expose()
                    && identity_exchange_window.is_some_and(|dl| Instant::now() < dl)
                    && peer_identity_cert.is_none();
                if browser_waiting || legacy_window || expose_x.waiting(cer.peer_acks_expose(), cer.peer_will_expose()) {
                    // Fall through to the event loop: the frames being waited
                    // for are read there.
                } else {
                    // We offered our device key and the owner has not answered yet.
                    // Wait, bounded: if no grant arrives we finish as an ordinary
                    // pair, which is the pre-existing behaviour, so waiting can only
                    // add an outcome and never remove one.
                    // NOT `continue`: that jumps to the top of the loop and skips the
                    // event processing further down, so the ceremony would spin here
                    // for the whole window without ever READING the grant it is
                    // waiting for. Fall through to the event loop instead and
                    // re-enter this block on the next pass.
                    // Owner side: a question on screen, or a "yes" not yet
                    // confirmed, holds completion like an unanswered offer does.
                    let owner_deciding = own_prompt.is_some() || pending_offer.is_some() || ack_deadline.is_some();
                    // Asked for one of my devices, and a certless peer has not
                    // offered its key yet: wait for it (bounded), never finish
                    // as a plain pairing while it may still arrive.
                    let owner_expects_offer = internal
                        && !offer_seen
                        && peer_identity_cert.is_none()
                        && events.owner_key().is_some()
                        && offer_wait_until.is_some_and(|dl| Instant::now() < dl);
                    let awaiting_enrolment = owner_deciding || owner_expects_offer || certless_at_start && !enrol_settled && {
                        let dl = *enrol_deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(15));
                        if Instant::now() >= dl {
                            log.debug("enrol: no grant arrived; completing as an ordinary pair");
                            false
                        } else {
                            true
                        }
                    };
                    if !awaiting_enrolment {
                        // The peer said it would send its certificate and the
                        // one that came did not verify: never a pairing with an
                        // uncertified device. Nothing has been stored yet.
                        if let Some(unmet) = expose_x.unmet(cer.peer_acks_expose(), cer.peer_will_expose()) {
                            bail!("{}", expose_unmet_msg(&unmet, &n));
                        }
                        let same_person = peer_identity_cert
                            .as_ref()
                            .and_then(|cert| events.owner_key().map(|owner| owner.public_key_bytes() == cert.user_pub))
                            .unwrap_or(false);
                        // External pairs currently receive only the baseline transfer
                        // capability. The pair code is not a transcript-derived SAS;
                        // showing it as trust would invert the MITM check.
                        // Fail-closed: check BEFORE any write if peer previously had identity and now does NOT expose
                        if same_person {
                            events.same_person_banner(&n);
                        }
                        // A device this side certified in this ceremony is
                        // recorded with the certificate it was issued (and an
                        // `--expires` bound), not the self-certificate it showed.
                        peer_identity_cert = cert_to_record(peer_identity_cert, issued_cert.is_some());
                        if peer_identity_cert.is_none() {
                            log.debug("pair: completing without the peer's certificate");
                            let p = env.store.devices_path();
                            if let Ok(raw) = std::fs::read_to_string(&p) {
                                if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&raw) {
                                    if let Err(e) = filament_id::check_fail_closed(&arr, &n, None) {
                                        bail!("fail-closed: {}", e);
                                    }
                                }
                            }
                            // No cert: store secret only (legacy or first-pair no identity)
                            if let Some(c) = carrier.as_mut() {
                                c.confirm_store()?;
                            }
                            env.store
                                .devices_upsert_atomic(&n, Some(&sec), None, Some(&caps), None, None, None, true)
                                .map_err(|e| events.map_store_error(e))?;
                            // ...unless WE certified them during this ceremony. Then the
                            // secret and the certificate belong in one record: the owner
                            // dials on the secret and judges on the certificate, and a
                            // row holding only one of them is either unreachable or
                            // "uncertified, trusted in full".
                            if let Some((cert, caps)) = issued_cert.as_ref() {
                                // allow_reanchor: the local user accepted this
                                // pairing ceremony, which is the owner decision
                                // that permits re-anchoring (e.g. reinstall).
                                // An explicit `--expires` is an END, not a cert
                                // lifetime to renew forever: record the device
                                // as a delegated principal with that end, the
                                // same record `join` produces for an invitation,
                                // so the gate, renewal and every live session
                                // enforce it. Without --expires the device is an
                                // ordinary fleet member and renews indefinitely.
                                let lifetime = cert.expires.saturating_sub(cert.issued);
                                let bounded = enrol_ttl
                                    .is_some()
                                    .then_some((caps.as_slice(), cert.expires, lifetime, lifetime));
                                if let Err(e) = env
                                    .store
                                    .devices_upsert_atomic(
                                        &n,
                                        Some(&sec),
                                        Some(cert),
                                        Some(caps),
                                        Some(filament_id::IntroScope::Device.to_byte()),
                                        None,
                                        bounded,
                                        true,
                                    )
                                    .map_err(|e| events.map_store_error(e))
                                {
                                    log.debug(&format!("enrol: could not record the certificate: {e}"));
                                } else if !for_person {
                                    // A positive record that this is the owner's own
                                    // device: the only thing its owner-proof offer
                                    // (own_device) trusts.
                                    if let Err(e) = env
                                        .store
                                        .devices_mark_invited_as(&n, "device")
                                        .map_err(|e| events.map_store_error(e))
                                    {
                                        log.debug(&format!("enrol: could not record the device as yours: {e}"));
                                    }
                                }
                                let ceiling = env.host.principal_ceiling_for(&n);
                                events.shell_not_granted(&n, caps, ceiling.as_deref());
                            }
                        } else {
                            // #23: atomic (secret,cert) together in ONE write, not separate writes.
                            let pcert = peer_identity_cert.as_ref().expect("checked above");
                            if let Some(c) = carrier.as_mut() {
                                c.confirm_store()?;
                            }
                            (|| -> Result<()> {
                                // allow_reanchor: same accepted ceremony as above.
                                env.store
                                    .devices_upsert_atomic(&n, Some(&sec), Some(pcert), Some(&caps), Some(scope), None, None, true)
                                    .map_err(|e| events.map_store_error(e))
                                    .context("atomic store secret+cert")?;
                                // Also store provisional for overlay check: on overlay failure, REMOVE the durable anchor
                                env.store.store_provisional_identity(&n, pcert).context("store provisional")
                            })()?;
                            // The introduction, in the access store: a `Pair`
                            // for the peer's key and, made under it, the grants
                            // this pairing gives it, all ending together. A
                            // device this pairing enrolled reaches us through
                            // its enrolment instead.
                            let peer_is_browser = pake_peer.as_deref().is_some_and(|p| browser_peers.contains(p));
                            if peer_is_browser {
                                // Its pair secret is readable by the page; its key
                                // is not. Every link proves the key.
                                env.store.devices_mark_proves_key(&n).context("record the browser's key")?;
                            }
                            if issued_cert.is_none() && !joined_mesh {
                                let allowed = default_caps();
                                let until = introduce_paired(&env.overlay, &env.access_dir, log.as_ref(), &pcert.device_pub, &allowed, peer_is_browser, enrol_ttl)
                                    .context("record the pairing in the access store")?;
                                events.introduced(&n, &allowed, until);
                                introduced = Some((allowed, until));
                            }
                        }
                        // A pairing between two DIFFERENT identities files the peer
                        // as EXTERNAL (someone else's, time-boxed, deny-by-default).
                        // It is a surprise only when this side asked for one of ITS
                        // OWN devices (`internal`) and got a different identity.
                        if external_notice_applies(
                            internal,
                            same_person,
                            joined_mesh,
                            issued_cert.is_some(),
                            peer_identity_cert.is_some(),
                        ) {
                            events.external_notice(&n, internal);
                        }
                        // On the OWNER side, a completed pairing the operator
                        // started is consent to lift a forget-time block; say so.
                        // A device REVOKED in place (record kept, `demote --to
                        // cut`) is not re-admitted by a pairing: say that openly
                        // and fail, never print "joined".
                        if events.owner_key().is_some() {
                            let peer_key = peer_identity_cert
                                .as_ref()
                                .map(|c| c.device_pub)
                                .or_else(|| issued_cert.as_ref().map(|(c, _)| c.device_pub));
                            if let Some(key) = peer_key {
                                match events.lift_key_revocation(&key) {
                                    Ok(Some(at)) => events.readmitted(&n, at).await,
                                    Ok(None) => {}
                                    Err(e) => bail!(
                                        "{n} paired, but it was forgotten earlier and its key is still refused here: {e}"
                                    ),
                                }
                            }
                            if env.store.device_record_revoked(&n) {
                                bail!(
                                    "{n} paired, but it is REVOKED on this device, so it stays refused. \
                                     To let it back in, forget it and pair again:  tunlion devices forget {}",
                                    crate::consent::word(&n)
                                );
                            }
                        }
                        // A member pairing with another device of the SAME
                        // identity (its owner, or a sibling) holds no owner key,
                        // so `same_person` is false here. Both sides report one
                        // relationship.
                        let same_identity_member = !same_person
                            && peer_identity_cert.as_ref().is_some_and(|c| {
                                crate::recv::identity::local_device_cert(&env.store, &env.overlay, &my_name)
                                    .is_some_and(|mine| mine.user_pub == c.user_pub)
                            });
                        // Never a silent downgrade: if "one of my devices" was the
                        // intent on either side and it did not happen, say so.
                        let peer_is_browser = pake_peer.as_deref().is_some_and(|p| browser_peers.contains(p));
                        let owner_asked_own = internal && events.owner_key().is_some();
                        let outcome = enrolment_outcome(EnrolOutcomeInputs {
                            owner_asked_own,
                            certified_here: issued_cert.is_some(),
                            already_same_owner: same_person || same_identity_member,
                            peer_presented_cert: peer_identity_cert.is_some(),
                            peer_is_browser,
                            offer_seen,
                            offer_failed_proof,
                            unconfirmed_grant,
                            offered_here: certless_at_start && sent_enrol_offer,
                            joined_here: joined_mesh,
                            declined: enrol_declined,
                            grant_refused: grant_refused.clone(),
                        });
                        // Believed only about itself: the inviter is the
                        // partner's own proven device key, never another
                        // device its grant names.
                        let partner_device = peer_identity_cert.as_ref().map(|c| c.device_pub);
                        let own_inviter = joined_grant
                            .as_ref()
                            .filter(|_| joined_mesh)
                            .and_then(|g| partner_grant_inviter(g, partner_device, filament_id::now_secs()));
                        if joined_mesh && own_inviter.is_none() {
                            log.debug("pair: the grant's owner certificate does not name the device this ceremony ran with; no inviter is held");
                        }
                        // A grant that names an inviter, but not this partner:
                        // refused, and said so (refusal is not silence).
                        let inviter_refused = own_inviter.is_none()
                            && joined_grant
                                .as_ref()
                                .filter(|_| joined_mesh)
                                .is_some_and(|g| grant_inviter(g, filament_id::now_secs()).is_some());
                        let failed = events.finished(&PairSummary {
                            name: n.clone(),
                            same_person,
                            same_identity_member,
                            issued: issued_cert.is_some(),
                            joined_mesh,
                            named_by_default,
                            declined_with_identity: certless_at_start && enrol_declined && peer_identity_cert.is_some(),
                            owner_asked_own,
                            inviter_refused,
                            outcome: outcome.clone(),
                        });
                        if expose_x.should_linger() {
                            // We acknowledged the peer's certificate, and that
                            // acknowledgement may be lost: answer re-sent copies
                            // until the peer leaves or stops sending.
                            linger_answering_expose(&sio, &mut rx, &mut expose_x, pake_peer.as_deref(), expose_ack.as_ref()).await;
                        } else {
                            tokio::time::sleep(Duration::from_millis(300)).await; // let acks flush
                        }
                        let _ = sio.disconnect().await;
                        if let Some(e) = failed {
                            return Err(e);
                        }
                        if let Some(c) = carrier.as_mut() {
                            c.shutdown().await;
                        }
                        let owner_name = joined_grant
                            .as_ref()
                            .and_then(|g| g["owner_name"].as_str())
                            .unwrap_or("the owner")
                            .to_string();
                        let joined_device = joined_grant
                            .as_ref()
                            .filter(|_| joined_mesh)
                            .and_then(|g| DeviceCert::from_json(&g["device_cert"]))
                            .map(|c| c.device_pub);
                        let (ceiling, expires) = match joined_grant.as_ref().filter(|_| joined_mesh) {
                            Some(g) => (
                                g["ceiling"]
                                    .as_array()
                                    .map(|a| a.iter().filter_map(|c| c.as_str().map(str::to_string)).collect())
                                    .unwrap_or_default(),
                                DeviceCert::from_json(&g["device_cert"]).map(|c| c.expires).unwrap_or(0),
                            ),
                            None => introduced.clone().unwrap_or_default(),
                        };
                        return Ok(PairEnd::Paired(PairOutcome {
                            name: n,
                            joined_mesh,
                            own_inviter,
                            joined_device,
                            owner_name,
                            issued_device: issued_cert.as_ref().map(|(c, _)| c.device_pub),
                            ceiling,
                            expires,
                            inviter_refused,
                            outcome,
                        }));
                    } // close: not awaiting an enrolment answer
                } // close identity_exchange_window else
            }
        }
        }
        if let Some(session) = temporary.as_mut() {
            if let Some(pid) = pake_peer.as_deref() {
                if session.progress(&cer, &conn, pid).await? {
                    let _ = sio.disconnect().await;
                    return Ok(PairEnd::Temporary);
                }
            }
        }
        let active_temporary = temporary.as_ref().is_some_and(|session| session.is_active());
        if !active_temporary && Instant::now() > deadline {
            bail!("timed out, the code was never used (codes expire after 10 minutes)");
        }
        // Fail fast: the code was claimed but the ceremony didn't finish in
        // time, the peer disconnected or never connected.
        // A person deciding "is this one of mine" is not a stalled ceremony:
        // the key exchange is done, so the fail-fast budget does not apply.
        let person_deciding = agreed_secret.is_some()
            && (own_prompt.is_some() || pending_offer.is_some() || ack_deadline.is_some() || (got_hold && !enrol_settled));
        if let Some(dl) = ceremony_deadline.filter(|_| !person_deciding && !active_temporary && !(temporary.is_some() && cer.secret().is_some())) {
            if Instant::now() > dl {
                if agreed_secret.is_some() {
                    if let Some(unmet) = expose_x.unmet(cer.peer_acks_expose(), cer.peer_will_expose()) {
                        let who = petname.clone().unwrap_or_else(|| "the other device".into());
                        bail!("{}", expose_unmet_msg(&unmet, &who));
                    }
                }
                bail!(
                    "the other device disconnected before setup finished; keep `tunlion add` running on one device while the other runs `tunlion join <code>`, then try again"
                );
            }
        }
        sess.tick(&sio).await; // C30: converge every iteration (incl. ticks)
        conn.reap_deferred(); // #28: discharge deferred peer-left when idle/dead

        // ---- L1-a PAKE progression (runs every iteration) ------------------
        // 1) Once we know the peer's signaling sid, send our SPAKE2 element over
        //    the opaque `signal` relay (the server cannot read it).
        if let Some(pid) = pake_peer.clone() {
            // gate 17b (TUNLION_TEST_PAIR_STALL): never send our SPAKE2 element,
            // so the exchange can't complete on either side and the ceremony's
            // fail-fast `ceremony_deadline` fires.
            if !stall && host_element_received {
                if let Some(data) = cer.take_msg_payload() {
                    sio.emit("signal", json!({ "to": pid, "data": data })).await.ok();
                }
            }
            // 2) Once K is derived AND both DTLS fingerprints are known, send the
            //    key-confirmation MAC over K + sorted fingerprints + caps. The MAC
            //    is gated on the fingerprints so a server that substitutes a DTLS
            //    cert produces a different fingerprint, and the peer's verify fails.
            if !stall && cer.has_k() {
                if let Some((my_fp, their_fp)) = link_fps(&conn, &pid).await {
                    if let Some(data) = cer.take_confirm_payload(&my_fp, &their_fp) {
                        sio.emit("signal", json!({ "to": pid, "data": data })).await.ok();
                    }
                }
            }
            // Identity expose: after PAKE confirmation and secret agreed, send
            // EXACTLY ONE device + its cert sealed under the K-derived key with a
            // possession signature, inside the authed channel. Built once; a
            // peer that acknowledges it gets the same frame again on the #597
            // backoff until it does (see `crate::expose`). Facing such a peer
            // only a certificate advertised at the start is sent: a device
            // certified during this ceremony was certified BY the peer.
            if temporary.is_none()
                && agreed_secret.is_some()
                && !expose_x.offered()
                && (exposes_at_start || !cer.peer_acks_expose())
            {
                if let (Some(local_cert), Some(k)) = (expose_cert(&env.store, &env.overlay, &my_name), cer.k()) {
                    if let Some((my_fp, their_fp)) = link_fps(&conn, &pid).await {
                        let sign = |m: &[u8]| env.overlay.sign(m).ok();
                        if let Some(payload) =
                            build_identity_expose(k, &my_fp, &their_fp, cer.caps_canon(), cer.scope(), &local_cert, &sign)
                        {
                            expose_x.offer(payload);
                        }
                    }
                }
            }
            let peer_acks = cer.peer_acks_expose();
            if let Some(payload) = expose_x.take_due(Instant::now(), peer_acks) {
                let ack_note = if peer_acks { "" } else { " (peer does not acknowledge)" };
                if events.drop_identity_expose() {
                    log.debug(&format!("pair: identity-expose to {pid} dropped by the test hook{ack_note}"));
                } else {
                    sio.emit("signal", json!({"to": pid, "data": payload})).await.ok();
                    log.debug(&format!("pair: identity-expose sent to {pid}{ack_note}"));
                }
            }
        }

        let poll_interval = temporary.as_ref().map_or(Duration::from_secs(2), |session| session.poll_interval());
        // A ceremony in flight re-sends its current message on a sub-second
        // backoff from the progression block above, so tick at that cadence.
        let expose_pending = expose_x.waiting(cer.peer_acks_expose(), cer.peer_will_expose());
        let poll_interval = if (pake_peer.is_some() && agreed_secret.is_none()) || own_prompt.is_some() || ack_deadline.is_some() || expose_pending {
            poll_interval.min(Duration::from_millis(100))
        } else {
            poll_interval
        };
        let ev = tokio::time::timeout(poll_interval, rx.recv()).await;
        if let Some(why) = events.stop_reason() {
            let _ = sio.disconnect().await;
            bail!("{why}");
        }
        let ev = match ev {
            Ok(Some(ev)) => ev,
            Ok(None) => bail!("signaling closed"),
            Err(_) => continue,
        };
        let ev = match conn.stage_event(ev) { Some((ev, _)) => ev, None => continue };
        match ev {
            Ev::Welcome(v) => {
                if let Some(id) = v["id"].as_str() {
                    conn.my_id = id.to_string();
                }
                if let Some(peers) = v["peers"].as_array() {
                    for p in peers {
                        conn.maybe_adopt(p, true).await?;
                    }
                }
                sess.invalidate(); // C30: fresh sid, re-assert next tick
            }
            // C30 phase 2: same reconciliation as the Welcome arm above. Pairing
            // waits on the peer arriving in the room, so a dropped `peer-joined`
            // would otherwise strand the ceremony until the deadline.
            Ev::Synced(v) => {
                if let Some(roster) = sess.on_synced(&v) {
                    for p in &roster.peers {
                        conn.maybe_adopt_from(p, true, AdoptSource::Digest).await?;
                    }
                }
            }
            Ev::PairOk(_v) => {
                // L1-a: the server allocated our nameplate. Display the FULL code
                // from OUR OWN local mint (the server never echoed any words).
                let full = format!("{my_words}-{my_nameplate}");
                let temporary_line = temporary.as_ref().filter(|_| creator).map(|s| s.code_window_line());
                carrier = events
                    .code_ready(CodeScreen {
                        full: &full,
                        words: &my_words,
                        nameplate: &my_nameplate,
                        petname: petname.as_deref(),
                        temporary_line,
                    })
                    .await;
            }
            Ev::PairCode(_v) => {
                // v1 server (shouldn't happen for a v2 create, but be safe): a
                // legacy server-minted code means the peer can't PAKE-pair.
                bail!("this server returned a legacy code. Update the server (or the peer) to pair securely.");
            }
            Ev::PairUsed(_) => {
                events.code_claimed();
                ceremony_deadline.get_or_insert_with(|| Instant::now() + ceremony_budget);
                if let Some(c) = carrier.as_mut() {
                    if c.on_code_used() == ClaimStart::Blocked {
                        signaling_blocked = true;
                    }
                }
            }
            Ev::PairMatched(v) => {
                let room = v["room"].as_str().unwrap_or_default().to_string();
                ceremony_deadline.get_or_insert_with(|| Instant::now() + ceremony_budget);
                events.code_accepted();
                sess.room = Some(room.clone()); // C30: desire moves with us
                sess.touch();
                sess.emit(&sio, "join", json!({ "room": room, "name": my_name, "uid": my_uid })).await;
            }
            Ev::PairError(v) => {
                // Creator nameplate collision: re-mint a FRESH nameplate (and
                // fresh words) and retry, never reuse a burned code.
                if creator && v["error"].as_str() == Some("taken") {
                    // Re-mint a FRESH nameplate; KEEP the creator's chosen words
                    // (--word), only mint fresh words when we minted them.
                    if custom_words.is_none() {
                        my_words = filament_pair::words::mint_words();
                    }
                    my_nameplate = filament_pair::words::mint_pair_nameplate();
                    cer.restart(&my_words, &my_nameplate);
                    sio.emit("pair-create", json!({ "nameplate": my_nameplate, "v": 2 })).await.ok();
                    continue;
                }
                let hint = match v["why"].as_str() {
                    Some("sender-gone") => "that code's creator already left, ask them for a fresh one".to_string(),
                    _ => format!(
                        "{}, codes burn after one use; a failed setup needs a FRESH code (re-run `tunlion add`)",
                        v["error"].as_str().unwrap_or("?")
                    ),
                };
                bail!("code rejected: {hint}");
            }
            Ev::PeerJoined(v) => {
                conn.maybe_adopt(&v, true).await?;
            }
            Ev::Signal(v) => {
                let from = v["from"].as_str().unwrap_or_default().to_string();
                let data = v["data"].clone();
                // The browser names its kind on the transport hint it sends
                // before any SDP. Record it per sid; the outcome only uses it
                // when this sid is the PAKE partner.
                if browser_hint(&data) {
                    browser_peers.insert(from.clone());
                }
                // L1-a: PAKE messages ride the opaque `signal` relay. Branch them
                // OUT of the WebRTC signal path (SDP/ICE) into the shared ceremony.
                // A failed `pake-confirm` verify means a wrong password, OR a
                // server that substituted a DTLS cert or rewrote caps: ABORT,
                // agree NOTHING.
                if matches!(
                    data["type"].as_str(),
                    Some("pake-msg") | Some("pake-confirm") | Some("pake-refused")
                ) {
                    if signaling_blocked {
                        continue;
                    }
                    if let Some(c) = carrier.as_mut() {
                        match c.claim_for_frame() {
                            ClaimStart::Started => {}
                            ClaimStart::Waiting => continue,
                            ClaimStart::Blocked => {
                                signaling_blocked = true;
                                continue;
                            }
                        }
                    }
                    match partner_for(
                        pake_peer.as_deref(),
                        &from,
                        data["type"].as_str() == Some("pake-msg"),
                        addressed_to(&data, &my_nameplate),
                        cer.has_k(),
                    ) {
                        Partner::Ours => {}
                        Partner::Switch => {
                            log.debug(&format!("pair: {from} runs this code's ceremony; the first link was a bystander"));
                            pake_peer = Some(from.clone());
                            cer.rearm_msg();
                            // The default name was taken from the bystander's
                            // link: take it from the partner's own instead (its
                            // link is known by now, or its ChannelReady settles it).
                            if named_by_default {
                                petname = conn.link(&from).map(|l| l.name.clone());
                                if petname.is_none() {
                                    named_by_default = false;
                                    prompted = false;
                                }
                            }
                        }
                        Partner::Ignore => continue,
                    }
                    pake_peer.get_or_insert(from.clone());
                    let fps = link_fps(&conn, &from).await;
                    let fp_ref = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                    if !creator && !host_element_received && data["type"].as_str() == Some("pake-msg") {
                        if let Some(binding) = inspect_temporary_binding(&data)? {
                            let session = events.temporary_recipient(binding)?;
                            cer = session.ceremony(&my_words, &my_nameplate);
                            temporary = Some(session);
                            // Temporary access sends and expects no identity frames.
                            expose_x = crate::expose::ExposeExchange::new();
                        }
                        host_element_received = true;
                    }
                    match cer.on_signal(&data, fp_ref) {
                        Inbound::Consumed => {
                            if let Some(sec) = cer.secret() {
                                agreed_secret = Some(sec.clone());
                                // Key confirmation passed: nobody in between
                                // (the server included) learned the code.
                                if !verified_shown && temporary.is_none() {
                                    verified_shown = true;
                                    events.verified();
                                }
                                identity_exchange_window = Some(Instant::now() + Duration::from_secs(5));
                            }
                        }
                        Inbound::Abort(why) => {
                            // Tell the other side the code did not match, so it ends with
                            // that instead of waiting out its deadline.
                            if let Some(refusal) = cer.take_refusal() {
                                sio.emit("signal", json!({ "to": from, "data": refusal })).await.ok();
                            }
                            bail!("pairing REFUSED: {why}. Nothing was stored; ask for a FRESH code.");
                        }
                        Inbound::Ignored => {}
                        // Our confirmation was lost: answer the peer's re-send.
                        Inbound::Reply(reply) => {
                            sio.emit("signal", json!({ "to": from, "data": reply })).await.ok();
                        }
                    }
                    continue;
                }
                if temporary.is_some() && matches!(data["type"].as_str(), Some("enrol-offer" | "enrol-grant" | "enrol-decline" | "identity-expose")) {
                    bail!("temporary access refused an enrollment frame; no device was remembered");
                }
                // A certless peer offered its device key. ALWAYS answer an
                // offer, even to refuse it: staying silent makes the other side
                // wait out its whole window before completing as an ordinary
                // pair, which put 15s on EVERY pairing where the peer is
                // certless and the operator did not ask to enrol.
                if data["type"].as_str() == Some("enrol-offer") {
                    // A pairing code proves a human meant to PAIR, never that
                    // the other machine is theirs. So the owner key signs only on
                    // an explicit owner decision made on THIS device: `add <name>`
                    // / `--for device` said so before the code was shown, or the
                    // person answers "yes" to the question, asked here and only
                    // here, on the device that holds the owner key.
                    // A re-sent offer gets the answer already given, verbatim:
                    // asking twice, or certifying twice, is never right.
                    if pake_peer.as_deref() != Some(from.as_str()) {
                        continue;
                    }
                    offer_seen = true;
                    if pending_offer.is_some() || own_prompt.is_some() {
                        sio.emit("signal", json!({ "to": from, "data": {"type": "enrol-hold", "v": 1} })).await.ok();
                        continue;
                    }
                    if let Some(answer) = offer_answer.clone() {
                        sio.emit("signal", json!({ "to": from, "data": answer })).await.ok();
                        continue;
                    }
                    let owner_key = events.owner_key();
                    let fps = link_fps(&conn, &from).await;
                    let opened = match (cer.k(), fps.as_ref(), owner_key.as_ref()) {
                        (Some(k), Some((my_fp, their_fp)), Some(_)) => open_enrol_offer(
                            k,
                            my_fp,
                            their_fp,
                            cer.caps_canon(),
                            cer.scope(),
                            &data,
                            env.overlay.public_key_bytes().ok(),
                        ),
                        _ => None,
                    };
                    let owner_here_now = owner_key.is_some();
                    let decide = enrol_offer_decision(EnrolOfferInputs {
                        owner_here: owner_key.is_some(),
                        operator_said_own: internal,
                        operator_said_person: for_person,
                        offer_opened: opened.is_some(),
                        peer_can_hold: data["hold"].as_bool() == Some(true),
                        can_ask,
                        already_asked: own_prompt.is_some() || pending_offer.is_some() || issued_cert.is_some(),
                    });
                    match (decide, opened, owner_key) {
                        (EnrolOfferDecision::Certify, Some(dpub), Some(owner_key)) => {
                            let caps: Vec<String> = default_caps();
                            if let Some((cert, payload)) = seal_enrol_grant(
                                env,
                                &my_name,
                                cer.k().map(|k| k.as_slice()).expect("a confirmed ceremony holds its session key"),
                                &owner_key,
                                dpub,
                                &caps,
                                enrol_ttl,
                            ) {
                                // Remember what we issued; the RECORD is written at
                                // ceremony completion, where the pair secret also
                                // exists (a row with a cert and no secret was never
                                // subscribed to, so `send --to` found nobody).
                                issued_cert = Some((cert, caps.clone()));
                                sio.emit("signal", json!({ "to": from, "data": payload.clone() })).await.ok();
                                offer_answer = Some(payload);
                                // A device that can say it stored the certificate
                                // is waited for, so a lost grant is re-sent.
                                if data["hold"].as_bool() == Some(true) {
                                    ack_deadline = Some(Instant::now() + ENROL_ACK_WAIT);
                                }
                                events.certified_peer(&caps);
                            }
                        }
                        (EnrolOfferDecision::Ask, Some(dpub), Some(_)) => {
                            // Tell the device to wait for a person, then ask. The
                            // question runs off the event loop so the link stays
                            // serviced while it is on screen.
                            sio.emit("signal", json!({ "to": from, "data": {"type": "enrol-hold", "v": 1} })).await.ok();
                            let who = petname
                                .clone()
                                .or_else(|| conn.link(&from).map(|l| l.name.clone()))
                                .unwrap_or_else(|| "this device".to_string());
                            pending_offer = Some((from.clone(), dpub));
                            own_prompt = Some(tokio::spawn(events.ask_own_device(who)));
                        }
                        // Refused, or not ours to decide. ALWAYS answer an offer,
                        // even to refuse it.
                        _ => {
                            if opened.is_none() {
                                log.debug("enrol: offer did not open or its possession proof failed; declined");
                                offer_failed_proof = owner_here_now;
                            }
                            let decline = json!({"type": "enrol-decline", "v": 1});
                            sio.emit("signal", json!({ "to": from, "data": decline.clone() })).await.ok();
                            offer_answer = Some(decline);
                        }
                    }
                    continue;
                }
                // The owner is deciding: keep waiting (bounded) instead of
                // completing as an ordinary pair after the short window.
                if data["type"].as_str() == Some("enrol-hold") {
                    if sent_enrol_offer && !enrol_settled {
                        got_hold = true;
                        enrol_deadline = Some((Instant::now() + ENROL_HOLD_WAIT).min(deadline));
                        let owner = conn.link(&from).map(|l| l.name.clone()).unwrap_or_else(|| "the other device".into());
                        events.waiting_for_owner(&owner);
                    }
                    continue;
                }
                // The device stored the certificate we issued after the
                // question: only now does our record say so.
                if data["type"].as_str() == Some("enrol-ack") {
                    if ack_deadline.is_some() && pake_peer.as_deref() == Some(from.as_str()) {
                        ack_deadline = None;
                    }
                    continue;
                }
                // Refused, or the peer is not enrolling. Settle at once rather
                // than sitting out the window: the answer has arrived, it is just
                // "no", and an ordinary pair is exactly what happens next.
                if data["type"].as_str() == Some("enrol-decline") {
                    if !enrol_settled && pake_peer.as_deref() == Some(from.as_str()) {
                        enrol_settled = true;
                        enrol_declined = true;
                    }
                    continue;
                }
                // A re-sent grant after ours is stored: say "stored" again.
                if data["type"].as_str() == Some("enrol-grant") && joined_mesh {
                    sio.emit("signal", json!({ "to": from, "data": {"type": "enrol-ack", "v": 1} })).await.ok();
                    continue;
                }
                // The owner certified us. Persist exactly what `join` persists, so a
                // device enrolled by code is indistinguishable from one enrolled by
                // invitation: same certificate, same meeting point, same policy.
                if data["type"].as_str() == Some("enrol-grant") {
                    if let Some(grant) = cer.k().and_then(|k| open_enrol_grant(k, &data)) {
                        enrol_settled = true;
                        match persist_mesh_grant(&env.store, &env.overlay, log.as_ref(), &grant) {
                            Ok(()) => {
                                joined_mesh = true;
                                joined_grant = Some(grant.clone());
                                // The owner asked a person first and records the
                                // certificate only once we say we stored it.
                                sio.emit("signal", json!({
                                    "to": from,
                                    "data": {"type": "enrol-ack", "v": 1}
                                }))
                                .await
                                .ok();
                                events.certified_by(grant["owner_name"].as_str().unwrap_or("the owner"));
                            }
                            Err(e) => {
                                grant_refused = Some(e.to_string());
                            }
                        }
                    }
                }
                // The browser partner says it cannot hold a device key (no
                // Ed25519 in its WebCrypto, or no IndexedDB): pairing it
                // would pair nothing, so the pairing fails and says why.
                if data["type"].as_str() == Some("identity-unavailable")
                    && pake_peer.as_deref() == Some(from.as_str())
                    && browser_peers.contains(&from)
                    && peer_identity_cert.is_none()
                    && browser_key.nonce_is(data["nonce"].as_str())
                {
                    browser_key.refused = Some(
                        if data["reason"].as_str() == Some("link") { BROWSER_NO_LINK } else { BROWSER_NO_KEY }.to_string(),
                    );
                    continue;
                }
                // A browser's device-key proof (`0x03`), answering the
                // challenge we sent it: only from the ceremony's partner,
                // which marked itself a browser, and only on the link whose
                // DTLS fingerprints the PAKE confirmation bound.
                if data["type"].as_str() == Some("identity-expose") && data["binding_type"].as_u64() == Some(0x03) {
                    let partner = pake_peer.as_deref() == Some(from.as_str()) && browser_peers.contains(&from);
                    if partner && peer_identity_cert.is_none() && cer.k().is_some() {
                        let fps = link_fps(&conn, &from).await;
                        match browser_key.check(&data, fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()))) {
                            Ok(cert) => {
                                log.debug(&format!("pair: the browser {from} proved its device key"));
                                peer_identity_cert = Some(cert);
                            }
                            Err(why) => {
                                log.debug(&format!("pair: the browser {from}'s device key proof refused: {why}"));
                                if why != BROWSER_PROOF_NOT_YET {
                                    browser_key.refused = Some(why.to_string());
                                }
                            }
                        }
                    }
                    continue;
                }
                if data["type"].as_str() == Some("identity-expose") {
                    // Every way this frame can fail to yield a certificate
                    // says which check refused it.
                    let fps = link_fps(&conn, &from).await;
                    let opened = match cer.k() {
                        Some(k) => open_identity_expose(
                            &data,
                            k,
                            fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str())),
                            cer.caps_canon(),
                            cer.scope(),
                            env.overlay.public_key_bytes().ok(),
                            filament_id::now_secs(),
                        ),
                        None => Err("no key exchange yet"),
                    };
                    let verdict = match opened {
                        Ok(cert) => {
                            log.debug(&format!("pair: identity-expose from {from} accepted"));
                            peer_identity_cert = Some(cert);
                            crate::expose::Verdict::Accepted
                        }
                        Err(why) => {
                            log.debug(&format!("pair: identity-expose from {from} refused: {why}"));
                            expose_verdict_for_refusal(why)
                        }
                    };
                    // Only the ceremony's partner is answered, and only a peer
                    // that acknowledges (a 0.9.1 CLI would misroute the type).
                    let partner = pake_peer.as_deref() == Some(from.as_str());
                    if partner && expose_x.on_peer_frame(Instant::now(), verdict, cer.peer_acks_expose()) {
                        if expose_ack.is_none() {
                            expose_ack = cer.k().and_then(|k| data["nonce"].as_str().and_then(|of| seal_expose_ack(k, of)));
                        }
                        if let Some(ack) = expose_ack.clone() {
                            sio.emit("signal", json!({ "to": from, "data": ack })).await.ok();
                        }
                    }
                    continue;
                }
                // The peer says our certificate arrived. Sealed under K, so the
                // server cannot claim it for the peer. Never answered.
                if data["type"].as_str() == Some(crate::expose::ACK_TYPE) {
                    if pake_peer.as_deref() == Some(from.as_str()) {
                        if let Some(of) = cer.k().and_then(|k| open_expose_ack(k, &data)) {
                            if expose_x.on_ack(&of) {
                                log.debug(&format!("pair: identity-expose acknowledged by {from}"));
                            }
                        }
                    }
                    continue;
                }
                conn.ensure_responder(&from, &data).await?;
                if conn.build_pending(&from) {
                    conn.stage_signal(&v);
                    continue;
                }
                conn.apply_signal(&from, data).await;
            }
            Ev::ChannelReady(pid, t) => {
                let display = match conn.link_mut(&pid) {
                    Some(l) => {
                        l.transport = Some(t.clone());
                        l.presence = Presence::Ready;
                        l.name.clone()
                    }
                    None => continue,
                };
                // The petname when one is settled (`add <name>`, `--name`): the
                // name the user chose, not the peer's broadcast `user@host`.
                // A default name is the PARTNER's name: every other link (a
                // bystander in the room) is shown as itself.
                events.connected(petname.as_deref().filter(|_| !named_by_default).unwrap_or(&display));
                peer = Some((pid.clone(), display.clone()));
                if stall {
                    continue; // gate 17b: connected, but deliberately never complete
                }
                // L1-a: the link is up and SDP fingerprints exist. Mark this peer
                // as our PAKE counterpart; the progression block sends our SPAKE2
                // element and, once K + fingerprints are known, the
                // key-confirmation MAC. NO secret is sent over the DataChannel.
                pake_peer.get_or_insert(pid.clone());
                // A claimer shares the creator's room with everyone else on that
                // network, so this link may be a bystander. Until the creator
                // has spoken (its element names our nameplate and rebinds us, see
                // `partner_for`), offer our element to each peer that comes up:
                // only the creator can use it, and a bystander ignores a
                // nameplate that is not its own.
                if !creator && host_element_received && temporary.is_none() && !cer.has_k() && pake_peer.as_deref() != Some(pid.as_str()) && !stall {
                    sio.emit("signal", json!({ "to": pid, "data": cer.msg_payload() })).await.ok();
                }
                // Settle the petname: --name wins; otherwise their own name, NOW.
                // Their own name is a sensible default, and renaming is one
                // command (`devices rename`), which the success line names.
                // Only from the ceremony's partner: in a shared room the first
                // link up can be a bystander (see `partner_for`).
                if petname.is_none() && !prompted && pake_peer.as_deref() == Some(pid.as_str()) {
                    prompted = true;
                    petname = Some(display.clone());
                    named_by_default = true;
                }
            }
            Ev::StdinLine(line) => {
                if petname.is_none() && prompted {
                    let n = if line.is_empty() {
                        peer.as_ref().map(|(_, d)| d.clone()).unwrap_or_else(|| "device".into())
                    } else {
                        line
                    };
                    petname = Some(n);
                }
            }
            Ev::Control(pid, v) if stall => {
                let _ = (pid, v); // gate 17b: connected, but ignore all ceremony control
            }
            Ev::Control(pid, v) if temporary.is_some() => {
                if pake_peer.as_deref() != Some(pid.as_str()) {
                    continue;
                }
                if let Some(session) = temporary.as_mut() {
                    session.control(&cer, &conn, &pid, v).await?;
                }
            }
            Ev::Chunk(pid, sid, _offset, data) if temporary.is_some() => {
                if pake_peer.as_deref() == Some(pid.as_str()) {
                    if let Some(session) = temporary.as_mut() {
                        session.chunk(sid, data).await;
                    }
                }
            }
            Ev::Control(_pid, v) => {
                // L1-a downgrade-refusal (spec §6.1): a v2 client NEVER stores a
                // secret handed over the DataChannel. Receiving a `pair-keep` means
                // the PEER is a legacy v1 client. We refuse: pairing securely
                // requires v2 on both ends.
                if v["type"].as_str() == Some("pair-keep") {
                    bail!(
                        "the other device uses an older version and can't pair securely. Update it (or this CLI) so first-pairing runs the encrypted handshake. Nothing was stored."
                    );
                }
            }
            Ev::Stuck(pid, g) => {
                conn.on_stuck(&pid, g, "stuck").await?;
            }
            Ev::GraceExpired(pid, g) => {
                conn.on_stuck(&pid, g, "lost").await?;
            }
            Ev::RetryLink(pid, g) => {
                conn.on_retry_due(&pid, g).await?;
            }
            Ev::PcState(pid, st) => conn.on_pc_state(&pid, &st).await,
            Ev::PeerLeft(v) => {
                // The pairing peer left the room. The ceremony budget is the
                // hard backstop; in a SUCCESSFUL pairing the other side leaves
                // on purpose, so this is a debug line only.
                let gone = v["id"].as_str().and_then(|p| conn.link(p)).map(|l| l.name.clone());
                conn.on_peer_left(&v);
                let n = gone.unwrap_or_else(|| "the other device".into());
                log.debug(&format!("  {n} disconnected, waiting briefly in case it reconnects..."));
            }
            Ev::Interrupted => {
                if let Some(session) = temporary.as_mut() {
                    session.shutdown().await;
                }
                bail!("interrupted");
            }
            _ => {}
        }
    }
    }
    .await;
    // A signaling claim is only a loan: if this command leaves before a
    // confirmed winner, release it so an abandoned peer claim cannot block the
    // other carrier until the code's deadline. Every normal, error and
    // cancellation path leaves through here: stop the carrier before
    // returning, not in a detached Drop.
    if let Some(mut c) = carrier.take() {
        c.release();
        c.shutdown().await;
    }
    if let Some(session) = temporary.as_mut() {
        session.shutdown().await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pair-driver-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn grant_for(owner: &UserKey, device_pub: [u8; 32], owner_device: [u8; 32]) -> Value {
        let now = filament_id::now_secs();
        let mine = DeviceCert::certify(owner, device_pub, now, 3600).unwrap();
        let theirs = DeviceCert::certify(owner, owner_device, now, 3600).unwrap();
        json!({ "device_cert": mine.to_json(), "owner_cert": theirs.to_json(), "owner_name": "boxa\u{1b}[2K" })
    }

    /// The grant names this device's key and verifies: it is stored, with the
    /// owner's claimed name cleaned, and the inviter a consent may record is
    /// the certifying device under the same fleet key.
    #[test]
    fn a_grant_for_this_device_is_stored_and_names_its_inviter() {
        let dir = scratch("ok");
        let store = DeviceStore::open(&dir);
        let overlay = OverlayKey::new(dir.join("overlay.ed25519"));
        let me = overlay.public_key_bytes().unwrap();
        let owner = UserKey::from_seed(&[3u8; 32]).unwrap();
        let grant = grant_for(&owner, me, [9u8; 32]);
        persist_mesh_grant(&store, &overlay, &crate::host::NoLog, &grant).unwrap();
        let stored: Value = serde_json::from_str(&std::fs::read_to_string(store.local_device_cert_path()).unwrap()).unwrap();
        assert_eq!(stored["name"], json!("boxa[2K"));
        let inviter = grant_inviter(&grant, filament_id::now_secs()).expect("an inviter");
        assert_eq!(inviter.device, [9u8; 32]);
        assert_eq!(inviter.fleet_user, owner.public_key_bytes());
        // A second grant never overwrites the first certificate.
        assert!(persist_mesh_grant(&store, &overlay, &crate::host::NoLog, &grant).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Refusal is not silence: the one sentence every surface shows.
    #[test]
    fn a_refused_inviter_is_said_in_one_plain_sentence() {
        assert_eq!(
            inviter_refused_line("boxa"),
            "boxa's owner certificate names a different device, so this device did not join boxa's devices. \
             You can still send each other files; to join, ask boxa to run tunlion add again."
        );
        assert!(!inviter_refused_line("boxa").contains('\u{2014}'));
    }

    /// The inviter is the ceremony partner itself. A valid owner certificate
    /// for a DIFFERENT device of the same owner names no inviter, and neither
    /// does a partner that proved no key on this link.
    #[test]
    fn the_inviter_is_only_the_partner_itself() {
        let owner = UserKey::from_seed(&[5u8; 32]).unwrap();
        let partner = [9u8; 32];
        let sibling = [8u8; 32];
        let now = filament_id::now_secs();
        let from_partner = grant_for(&owner, [1u8; 32], partner);
        let inv = partner_grant_inviter(&from_partner, Some(partner), now).expect("the partner's own certificate");
        assert_eq!(inv.device, partner);
        let names_sibling = grant_for(&owner, [1u8; 32], sibling);
        assert!(grant_inviter(&names_sibling, now).is_some(), "the sibling certificate is valid on its own");
        assert!(partner_grant_inviter(&names_sibling, Some(partner), now).is_none(), "but it is not the partner");
        assert!(partner_grant_inviter(&from_partner, None, now).is_none(), "no proven partner key, no inviter");
        // Nothing is held for a refused inviter: the hold is only ever made
        // from the inviter this returns.
        let dir = scratch("sibling");
        if let Some(inv) = partner_grant_inviter(&names_sibling, Some(partner), now) {
            crate::own_enrol::hold_pending_inviter(&dir, inv, &[1u8; 32], "boxa", crate::own_enrol::ClaimedBy::OtherDevice).unwrap();
        }
        assert!(crate::own_enrol::held_join(&dir).is_none());
        assert!(crate::own_enrol::recorded_inviter(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A certificate for another device's key is refused and nothing is
    /// written: the grant is believed only about this device.
    #[test]
    fn a_grant_for_another_key_is_refused_and_writes_nothing() {
        let dir = scratch("other");
        let store = DeviceStore::open(&dir);
        let overlay = OverlayKey::new(dir.join("overlay.ed25519"));
        let owner = UserKey::from_seed(&[4u8; 32]).unwrap();
        let grant = grant_for(&owner, [1u8; 32], [9u8; 32]);
        let err = persist_mesh_grant(&store, &overlay, &crate::host::NoLog, &grant).unwrap_err();
        assert!(err.to_string().contains("names a different device"), "{err}");
        assert!(!store.local_device_cert_path().exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A library caller implements only the host fact it must: every screen
    /// and question has a silent default, the question answers no, and a
    /// temporary-access code is refused rather than paired permanently.
    #[test]
    fn a_headless_caller_needs_only_the_owner_key() {
        struct Headless;
        impl PairEvents for Headless {
            fn owner_key(&self) -> Option<UserKey> {
                None
            }
        }
        let mut events = Headless;
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        assert!(!rt.block_on(events.ask_own_device("boxa".into())));
        assert!(events.finished(&PairSummary {
            name: "boxa".into(),
            same_person: false,
            same_identity_member: false,
            issued: false,
            joined_mesh: false,
            named_by_default: true,
            declined_with_identity: false,
            owner_asked_own: false,
            inviter_refused: false,
            outcome: EnrolOutcome::Fine,
        })
        .is_none());
        assert!(events.stop_reason().is_none());
    }
}
