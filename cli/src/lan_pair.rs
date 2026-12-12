//! Plain code pairing over the LAN: the server-independent carrier.
//!
//! This is deliberately narrower than the signaling `pair` command. It carries
//! only the plain pairing result: a mutual pair secret, `transfer` capability,
//! and (when the peer holds one) its existing device certificate as evidence.
//! It never loads the owner key, never issues a certificate and never answers
//! an enrolment offer. Owner enrolment is a separate, reviewed feature.
//!
//! The ceremony is the same `Ceremony` the signaling path uses. Its confirmation
//! MAC is bound to this QUIC session through the `filament-pair-v1` exporter and
//! to a role suffix, so a replay on another session or the other role fails.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};

use filament_transport::lan::{
    pair_read, pair_write, LanService, Options, PairLink, PAIR_MAX_FRAME,
};

use crate::identity::{self, DeviceCert};
use crate::pake_ceremony::{pair_v2_caps, Ceremony, Inbound as PakeInbound};
use crate::pair_code::{Begin, Carrier, PairCode, CODE_TTL};
use crate::ui;

const FRAME_TYPES: &[&str] = &[
    "pake-msg",
    "pake-confirm",
    "pake-refused",
    "identity-expose",
    "identity-expose-ack",
    "pair-name",
    "lan-hello",
];

/// What a confirmed LAN ceremony hands to the coordinator. The coordinator is
/// the only place that confirms the code and stores the record.
#[derive(Clone)]
pub struct Outcome {
    pub token: u64,
    pub peer_name: String,
    pub secret: String,
    pub cert: Option<DeviceCert>,
    /// The peer's `lan-hello`, learned after the pair so the daemons can find
    /// each other immediately (the pairing link is the authenticated hello link).
    pub hello: Value,
}

pub enum HostEvent {
    Outcome(Outcome),
    Stored(bool),
    Failed { token: u64, why: String },
}

/// Why a LAN pairing ceremony ended without a pair, stated by the mechanism
/// that ended it. Only `PeerRefused` (the peer's explicit `pake-refused`
/// frame, accepted by the ceremony) and `ConfirmFailed` (the peer's
/// confirmation MAC did not verify against the shared secret, so the codes
/// provably differ) may be told to a person as "rejected the code". A reset,
/// a deadline, or a malformed frame is never a refusal by elimination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CeremonyFailureKind {
    PeerRefused,
    ConfirmFailed,
    TimedOut,
    Transport,
    Protocol,
}

/// A ceremony failure with its mechanism attached. The message text is the
/// same diagnostic the anyhow version carried; the kind is what callers may
/// act on.
#[derive(Debug)]
pub(crate) struct CeremonyFailure {
    kind: CeremonyFailureKind,
    source: anyhow::Error,
}

impl CeremonyFailure {
    fn new(kind: CeremonyFailureKind, source: anyhow::Error) -> Self {
        Self { kind, source }
    }

    fn transport(source: anyhow::Error) -> Self {
        Self::new(CeremonyFailureKind::Transport, source)
    }

    fn protocol(message: impl Into<String>) -> Self {
        Self::new(CeremonyFailureKind::Protocol, anyhow!(message.into()))
    }

    pub(crate) fn kind(&self) -> CeremonyFailureKind {
        self.kind
    }
}

impl std::fmt::Display for CeremonyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.source)
    }
}

impl std::error::Error for CeremonyFailure {}

pub(crate) type CeremonyResult<T> = std::result::Result<T, CeremonyFailure>;

fn binding(km: &[u8; 32], role: &str) -> String {
    format!("{}|{role}", hex::encode(km))
}

fn opposite(role: &str) -> &'static str {
    if role == "host" { "joiner" } else { "host" }
}

fn frame_type(v: &Value) -> &str {
    v["type"].as_str().unwrap_or("")
}

/// The ceremony phase parser. Post-store acknowledgements are deliberately not
/// part of it: an untrusted first frame must produce a clean error, never a
/// panic or an ack accepted before the peer persisted.
fn ceremony_frame_kind(v: &Value, confirmed: bool) -> Result<&'static str> {
    let kind = frame_type(v);
    if kind == "pair-stored" {
        bail!("post-store acknowledgement outside the pairing ceremony");
    }
    if !FRAME_TYPES.contains(&kind) {
        bail!("unsupported pairing frame '{}'", if kind.is_empty() { "(missing)" } else { kind });
    }
    if !confirmed && matches!(kind, "pair-name" | "lan-hello" | "identity-expose" | "identity-expose-ack") {
        bail!("pairing frame '{kind}' arrived before key confirmation");
    }
    Ok(match kind {
        "pake-msg" => "pake-msg",
        "pake-confirm" => "pake-confirm",
        "pake-refused" => "pake-refused",
        "pair-name" => "pair-name",
        "lan-hello" => "lan-hello",
        "identity-expose" => "identity-expose",
        "identity-expose-ack" => "identity-expose-ack",
        _ => unreachable!("allowlist checked"),
    })
}

/// Run the plain-pair ceremony over one pairing link. Returns the peer's
/// display name (sent only after mutual confirmation) and its certificate when
/// it presented one that verified. No store happens here.
pub async fn run_ceremony(link: &mut PairLink, words: &str, nameplate: &str, role: &'static str, local_hello: &Value) -> CeremonyResult<(String, String, Option<DeviceCert>, Value)> {
    let deadline = Instant::now() + crate::pair_code::CEREMONY_BUDGET;
    run_ceremony_within(link, words, nameplate, role, local_hello, deadline).await
}

/// The same ceremony with an explicit deadline. The join path caps this at the
/// earlier of one ceremony budget and the join's original fixed deadline, so a
/// rejected candidate can never extend the total join budget.
pub(crate) async fn run_ceremony_within(link: &mut PairLink, words: &str, nameplate: &str, role: &'static str, local_hello: &Value, deadline: Instant) -> CeremonyResult<(String, String, Option<DeviceCert>, Value)> {
    let caps = pair_v2_caps();
    let scope = crate::identity::IntroScope::Device.to_byte();
    let mut cer = Ceremony::new(words, nameplate, caps.clone(), scope);
    let my_cert = local_cert_readonly();
    cer.set_exposes(my_cert.is_some());
    let my_fp = binding(&link.keying_material, role);
    let their_fp = binding(&link.keying_material, opposite(role));
    let fps = (my_fp.as_str(), their_fp.as_str());

    let msg = cer.take_msg_payload().ok_or_else(|| CeremonyFailure::protocol("pairing ceremony did not produce an element"))?;
    pair_write(&mut link.send, &msg).await.map_err(CeremonyFailure::transport)?;

    let mut sent_confirm = false;
    let mut sent_name = false;
    let mut sent_expose = false;
    let mut our_expose_nonce: Option<String> = None;
    let mut our_expose_acked = false;
    let mut peer_name: Option<String> = None;
    let mut peer_cert: Option<DeviceCert> = None;
    let mut peer_hello: Option<Value> = None;
    let mut sent_hello = false;

    loop {
        if Instant::now() >= deadline {
            return Err(CeremonyFailure::new(CeremonyFailureKind::TimedOut, anyhow!("pairing ceremony did not finish in {} s", crate::pair_code::CEREMONY_BUDGET.as_secs())));
        }
        if cer.has_k() && !sent_confirm {
            if let Some(payload) = cer.take_confirm_payload(&my_fp, &their_fp) {
                pair_write(&mut link.send, &payload).await.map_err(CeremonyFailure::transport)?;
                sent_confirm = true;
            }
        }
        if cer.secret().is_some() {
            if !sent_name {
                pair_write(&mut link.send, &json!({"type": "pair-name", "v": 1, "name": crate::display_name()})).await.map_err(CeremonyFailure::transport)?;
                sent_name = true;
            }
            if !sent_hello {
                pair_write(&mut link.send, local_hello).await.map_err(CeremonyFailure::transport)?;
                sent_hello = true;
            }
            if !sent_expose {
                if let Some(cert) = my_cert.as_ref() {
                    let sign = |m: &[u8]| crate::overlay::overlay_sign_possession(m).ok();
                    if let Some(payload) = crate::pair_cmd::build_identity_expose(
                        cer.k().map(|k| k.as_slice()).expect("a confirmed ceremony holds its session key"),
                        &my_fp,
                        &their_fp,
                        cer.caps_canon(),
                        scope,
                        cert,
                        &sign,
                    ) {
                        our_expose_nonce = payload["nonce"].as_str().map(str::to_string);
                        pair_write(&mut link.send, &payload).await.map_err(CeremonyFailure::transport)?;
                    }
                }
                sent_expose = true;
            }
            let peer_will = cer.peer_will_expose();
            let peer_acks = cer.peer_acks_expose();
            let ours_done = my_cert.is_none() || !peer_acks || our_expose_acked;
            let theirs_done = !peer_will || peer_cert.is_some();
            if peer_name.is_some() && peer_hello.is_some() && ours_done && theirs_done {
                break;
            }
        }

        let frame = match pair_read(&mut link.recv).await {
            Ok(frame) => frame,
            Err(e) => {
                // Drain once before calling it transport loss: a refusal
                // frame already in flight can be buffered ahead of the
                // peer's close, and reading it is what separates a refusal
                // from a mere reset.
                match tokio::time::timeout(Duration::from_millis(200), pair_read(&mut link.recv)).await {
                    Ok(Ok(frame)) => frame,
                    _ => return Err(CeremonyFailure::transport(e.context("pairing frame"))),
                }
            }
        };
        let kind = ceremony_frame_kind(&frame, cer.secret().is_some()).map_err(|e| CeremonyFailure::new(CeremonyFailureKind::Protocol, e))?;
        match kind {
            "pake-msg" | "pake-confirm" | "pake-refused" => match cer.on_signal(&frame, Some(fps)) {
                PakeInbound::Consumed => {}
                PakeInbound::Abort(why) => {
                    // The peer's explicit refusal frame is the only abort the
                    // peer chose. An abort where we send a refusal is our own
                    // confirmation check failing, which also proves the codes
                    // differ. Everything else is a protocol failure.
                    let refusal = cer.take_refusal();
                    let mut refusal_delivered = refusal.is_none();
                    if let Some(refusal) = &refusal {
                        if pair_write(&mut link.send, refusal).await.is_ok() {
                            // Deliver before anything closes: finish queues
                            // FIN after the frame (a plain drop would RESET
                            // and can discard it), and stopped() resolves
                            // only when the peer's transport has acked all
                            // stream data. No timer is involved: a live
                            // peer acks on receipt however slow its reader
                            // is, and a dead peer resolves stopped() with
                            // an error instead of hanging us.
                            let _ = link.send.finish();
                            refusal_delivered =
                                matches!(link.send.stopped().await, Ok(None));
                        }
                    }
                    let kind = if kind == "pake-refused" {
                        CeremonyFailureKind::PeerRefused
                    } else if refusal.is_some() {
                        CeremonyFailureKind::ConfirmFailed
                    } else {
                        CeremonyFailureKind::Protocol
                    };
                    let note = if refusal.is_some() && !refusal_delivered {
                        "; the other device may not have seen it"
                    } else {
                        ""
                    };
                    return Err(CeremonyFailure::new(
                        kind,
                        anyhow!("pairing REFUSED: {why}{note}"),
                    ));
                }
                PakeInbound::Ignored => return Err(CeremonyFailure::protocol("pairing REFUSED: unexpected non-PAKE frame")),
                PakeInbound::Reply(reply) => pair_write(&mut link.send, &reply).await.map_err(CeremonyFailure::transport)?,
            },
            "pair-name" => {
                if cer.secret().is_none() {
                    return Err(CeremonyFailure::protocol("pairing REFUSED: a name arrived before key confirmation"));
                }
                let n = frame["name"].as_str().unwrap_or("").trim();
                if n.is_empty() || n.len() > 128 {
                    return Err(CeremonyFailure::protocol("pairing REFUSED: invalid peer name"));
                }
                peer_name = Some(n.to_string());
            }
            "lan-hello" => {
                if cer.secret().is_none() {
                    return Err(CeremonyFailure::protocol("pairing REFUSED: a LAN hello arrived before key confirmation"));
                }
                if tunlion_lan::record::Hello::from_json(&frame).is_none() {
                    return Err(CeremonyFailure::protocol("pairing REFUSED: malformed LAN hello"));
                }
                peer_hello = Some(frame);
            }
            "identity-expose" => {
                let Some(k) = cer.k() else {
                    return Err(CeremonyFailure::protocol("pairing REFUSED: a certificate arrived before key confirmation"));
                };
                let own = crate::overlay::overlay_pubkey_bytes().ok();
                let cert = crate::pair_cmd::open_identity_expose(
                    &frame,
                    k,
                    Some(fps),
                    cer.caps_canon(),
                    scope,
                    own,
                    identity::now_secs(),
                )
                .map_err(|why| CeremonyFailure::protocol(format!("pairing REFUSED: {why}")))?;
                peer_cert = Some(cert);
                if cer.peer_acks_expose() {
                    if let Some(of) = frame["nonce"].as_str() {
                        if let Some(ack) = crate::pair_cmd::seal_expose_ack(k, of) {
                            pair_write(&mut link.send, &ack).await.map_err(CeremonyFailure::transport)?;
                        }
                    }
                }
            }
            "identity-expose-ack" => {
                let Some(k) = cer.k() else { continue };
                if let Some(of) = crate::pair_cmd::open_expose_ack(k, &frame) {
                    if our_expose_nonce.as_deref() == Some(of.as_str()) {
                        our_expose_acked = true;
                    }
                }
            }
            _ => unreachable!("allowlist checked"),
        }
    }

    let name = peer_name.ok_or_else(|| CeremonyFailure::protocol("pairing REFUSED: the peer sent no name"))?;
    let secret = cer.secret().cloned().ok_or_else(|| CeremonyFailure::protocol("pairing REFUSED: no secret"))?;
    let hello = peer_hello.ok_or_else(|| CeremonyFailure::protocol("pairing REFUSED: the peer sent no LAN hello"))?;
    Ok((crate::devices_store::sanitize_device_name(&name), secret, peer_cert, hello))
}

/// Exchange a post-store acknowledgement. A success line may say the other
/// side saved only when this returns true; otherwise the local result is real
/// and the remote result is unknown, never claimed.
fn ack_of_matches(v: &Value, mine: &str) -> bool {
    v["ack_of"].as_str() == Some(mine)
}

async fn stored_ack(link: &mut PairLink) -> bool {
    stored_ack_within(link, Duration::from_secs(10)).await
}

/// The production budget is ten seconds. Tests use a shorter one so a lost
/// acknowledgement is exercised without a ten-second sleep; the frame logic
/// and the nonce match are identical.
async fn stored_ack_within(link: &mut PairLink, budget: Duration) -> bool {
    let mut raw = [0u8; 16];
    if getrandom::getrandom(&mut raw).is_err() {
        return false;
    }
    let mine = hex::encode(raw);
    if pair_write(&mut link.send, &json!({"type": "pair-stored", "v": 1, "nonce": mine})).await.is_err() {
        return false;
    }
    let deadline = Instant::now() + budget;
    let mut acknowledged_peer = false;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        match tokio::time::timeout(left, pair_read(&mut link.recv)).await {
            Ok(Ok(v)) if frame_type(&v) == "pair-stored" => {
                if ack_of_matches(&v, &mine) {
                    return true;
                }
                if let Some(their) = v["nonce"].as_str() {
                    if !acknowledged_peer {
                        acknowledged_peer = true;
                        let ack = json!({"type": "pair-stored", "v": 1, "ack_of": their});
                        if pair_write(&mut link.send, &ack).await.is_err() {
                            return false;
                        }
                    }
                }
            }
            Ok(Ok(_)) => continue,
            _ => return false,
        }
    }
}

/// What this side may say about the OTHER side's store. The local result is
/// always real; the peer's is only claimed when its nonce-bound acknowledgement
/// arrived. Loss is reported as unknown, never as a mutual success.
pub(crate) fn saved_claim(peer_acked: bool) -> &'static str {
    if peer_acked {
        "  the other device says it saved this pairing"
    } else {
        "  saved here; the other device has not confirmed it saved"
    }
}

/// A name is a petname, never an identity: an existing record with a different
/// secret or certified key is never rewritten. A free name is chosen instead.
fn choose_pair_name(records: &[Value], requested: &str, secret: &str, cert_pub: Option<&str>) -> (String, bool) {
    let Some(existing) = records.iter().find(|d| d["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(requested))) else {
        return (requested.to_string(), false);
    };
    let same = existing["secret"].as_str() == Some(secret)
        && cert_pub.is_none_or(|p| existing["deviceCert"]["devicePub"].as_str() == Some(p));
    if same {
        (existing["name"].as_str().unwrap_or(requested).to_string(), false)
    } else {
        (crate::devices_store::free_device_name(records, requested), true)
    }
}

/// Test-only seams, compiled only for unit tests. The persist barriers let a
/// test hold the writer at the exact point after the durable upsert and before
/// the provisional sidecar, then interleave a real `devices_upsert_atomic` from
/// another thread. The join seam supplies a short total budget and pre-dialed
/// notices to the real `join_standalone` loop; production has neither.
#[cfg(test)]
pub(super) mod test_seams {
    use std::collections::VecDeque;
    use std::sync::{Arc, Barrier, Mutex, OnceLock};
    use std::time::Duration;

    use filament_transport::lan::PairingNotice;

    pub(super) struct PersistPause {
        pub reached: Arc<Barrier>,
        pub release: Arc<Barrier>,
    }

    static PAUSE: OnceLock<Mutex<Option<PersistPause>>> = OnceLock::new();

    fn slot() -> &'static Mutex<Option<PersistPause>> {
        PAUSE.get_or_init(|| Mutex::new(None))
    }

    pub(super) fn set_persist_pause(pause: PersistPause) {
        *slot().lock().unwrap() = Some(pause);
    }

    pub(super) fn pause_before_provisional() {
        let Some(pause) = slot().lock().unwrap().take() else { return };
        pause.reached.wait();
        pause.release.wait();
    }

    /// Test-only join budget and pre-dialed notices. Both are read by the real
    /// `join_standalone` loop; production builds have neither the statics nor
    /// the branches, and there is no environment or command-line knob.
    struct JoinSeam {
        budget: Duration,
        notices: VecDeque<PairingNotice>,
    }

    static JOIN_SEAM: OnceLock<Mutex<Option<JoinSeam>>> = OnceLock::new();

    fn join_slot() -> &'static Mutex<Option<JoinSeam>> {
        JOIN_SEAM.get_or_init(|| Mutex::new(None))
    }

    pub(super) struct JoinSeamGuard;

    pub(super) fn install_join_seam(budget: Duration, notices: Vec<PairingNotice>) -> JoinSeamGuard {
        *join_slot().lock().unwrap() = Some(JoinSeam {
            budget,
            notices: notices.into(),
        });
        JoinSeamGuard
    }

    impl Drop for JoinSeamGuard {
        fn drop(&mut self) {
            *join_slot().lock().unwrap() = None;
        }
    }

    pub(super) fn join_budget(default: Duration) -> Duration {
        join_slot()
            .lock()
            .unwrap()
            .as_ref()
            .map_or(default, |seam| seam.budget)
    }

    pub(super) fn take_join_notice() -> Option<PairingNotice> {
        join_slot()
            .lock()
            .unwrap()
            .as_mut()
            .and_then(|seam| seam.notices.pop_front())
    }
}

/// The single plain-pair store path. Used by both carriers after `confirm`.
/// It never issues a certificate, never loads the owner key and never lifts a
/// revocation. It refuses a blocked peer before writing anything.
pub fn persist_plain(outcome: &Outcome) -> Result<String> {
    let requested = crate::devices_store::sanitize_device_name(&outcome.peer_name);
    let caps = pair_v2_caps();
    let scope = crate::identity::IntroScope::Device.to_byte();
    let now = identity::now_secs();
    if let Some(cert) = outcome.cert.as_ref() {
        cert.verify(now).map_err(|e| anyhow!("the peer certificate does not verify: {e}"))?;
        if crate::fleet_support::device_key_revoked(&cert.device_pub, now) || crate::device_view::device_cert_revoked(&cert.device_pub) {
            bail!("{requested} paired, but its certified key is refused here (forgotten or revoked). To let it back in, on your primary device: tunlion devices forget {w} -y, then enrol it again with tunlion add --for {w}", w = crate::refusal::word(&requested));
        }
    }
    let records: Vec<Value> = match std::fs::read_to_string(crate::devices_path()) {
        Ok(raw) => serde_json::from_str(&raw).context("devices.json is not a JSON list")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(anyhow!("cannot read devices.json: {e}")),
    };
    if records.iter().any(|d| d["name"].as_str() == Some(&requested)) && crate::device_view::device_record_revoked(&requested) {
        bail!("{requested} paired, but it is REVOKED on this device, so it stays refused. To let it back in, on your primary device: tunlion devices forget {w} -y, then enrol it again with tunlion add --for {w}", w = crate::refusal::word(&requested));
    }
    if outcome.cert.is_none() {
        identity::check_fail_closed(&records, &requested, None)?;
    }
    // A name is a petname, never an identity. If it already belongs to another
    // pairing, never rewrite that record: choose a free name and say so.
    let cert_pub = outcome.cert.as_ref().map(|c| hex::encode(c.device_pub));
    let (name, renamed) = choose_pair_name(&records, &requested, &outcome.secret, cert_pub.as_deref());
    if renamed {
        ui::say(&ui::paint(ui::Tone::Dim, &format!("  '{requested}' already belongs to another device; saving this one as '{name}'")));
    }
    match outcome.cert.as_ref() {
        Some(cert) => {
            let final_name = crate::devices_upsert_atomic(
                &name,
                Some(&outcome.secret),
                Some(cert),
                Some(&caps),
                Some(scope),
                None,
                None,
                false,
            )
            .context("store pairing secret and certificate")?;
            #[cfg(test)]
            test_seams::pause_before_provisional();
            if let Err(e) = crate::store_provisional_identity(&final_name, cert) {
                // Keep the successfully committed durable record. Deleting by
                // name could erase a prior legitimate record or a concurrent
                // newer write. Withhold success and the post-store ack; report
                // the missing required metadata honestly.
                return Err(anyhow!("stored the pairing but could not stage its provisional identity: {e}; the durable record was kept, no success is claimed"));
            }
            // The introduction, in the access store, as a pairing over the
            // server records it: a `Pair` for the peer's key and the default
            // grant (files) made under it, ending together (24 h).
            let until = crate::pair_cmd::introduce_paired(&cert.device_pub, &crate::pair_cmd::default_device_ceiling(), false, None)
                .map_err(|e| anyhow!("stored the pairing but could not record its introduction in the access store: {e:#}; the device record was kept, and this device grants it nothing until it is paired again"))?;
            ui::say(&format!(
                "  {} {final_name} may {} on this device until {}",
                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                crate::pair_cmd::plain_caps(&crate::pair_cmd::default_device_ceiling()),
                filament_peerloop::consent::clock_text(until, filament_peerloop::access_store::now_utc_secs())
            ));
            ui::say(&format!(
                "  {} {} paired and saved on this device",
                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                ui::paint(ui::Tone::Bold, &final_name),
            ));
            ui::say(&ui::paint(ui::Tone::Dim, &format!("  next: tunlion send <file> --to {final_name}")));
            return Ok(final_name);
        }
        None => {
            let final_name = crate::devices_upsert_atomic(
                &name,
                Some(&outcome.secret),
                None,
                Some(&caps),
                Some(scope),
                None,
                None,
                false,
            )
            .context("store pairing secret")?;
            ui::say(&format!(
                "  {} {} paired and saved on this device",
                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                ui::paint(ui::Tone::Bold, &final_name),
            ));
            ui::say(&ui::paint(ui::Tone::Dim, &format!("  next: tunlion send <file> --to {final_name}")));
            return Ok(final_name);
        }
    }
    #[allow(unreachable_code)]
    Ok(name)
}

/// Persist first; acknowledge the peer only after the durable store succeeded.
/// A provisional failure returns before the first post-store frame, so the peer
/// cannot read a mutual success this side did not achieve.
async fn persist_then_ack(link: &mut PairLink, outcome: &Outcome) -> Result<(String, bool)> {
    let name = match persist_plain(outcome) {
        Ok(name) => name,
        Err(e) => {
            release_after_store_failure(link).await;
            return Err(e);
        }
    };
    let acked = stored_ack(link).await;
    Ok((name, acked))
}

/// How long a failed store waits for the peer to acknowledge the ceremony
/// frames this side already wrote. Loopback and LAN acks take milliseconds;
/// the bound only matters when the peer vanished, and it is well under the
/// join's own budget.
const STORE_FAILURE_FLUSH: Duration = Duration::from_secs(3);

/// A store failure is terminal, but the ceremony frames this side wrote last
/// (its name and LAN hello) can still be unacknowledged in the QUIC send
/// buffer. Dropping the link then closes the connection and discards them, so
/// the peer's ceremony fails with "connection lost" or succeeds depending on
/// scheduling. Finish the stream (no post-store frame is ever sent here), wait
/// a bounded time for the peer to acknowledge everything already written, and
/// only then close. The peer then always sees the completed ceremony followed
/// by a clean end of stream, which its ack read reports as unknown.
async fn release_after_store_failure(link: &mut PairLink) {
    if link.send.finish().is_ok() {
        let _ = tokio::time::timeout(STORE_FAILURE_FLUSH, link.send.stopped()).await;
    }
    link.conn.close(quinn::VarInt::from_u32(0), b"pairing store failed");
}

fn service_options(serve: bool, pairing: Option<[u8; 16]>, listen: bool) -> Options {
    let mut opts = Options { serve, listen_discovery: listen, pairing, ..Default::default() };
    if let Ok(ctx) = crate::transport_context::for_root(&crate::settings::config_dir()) {
        opts.skip = filament_transport::lan::skip(&ctx);
    }
    opts
}

fn lan_enabled() -> bool {
    crate::transport_context::for_root(&crate::settings::config_dir())
        .map(|ctx| filament_transport::lan::enabled(&ctx))
        .unwrap_or(false)
}

/// A hello for the pairing link. A joiner has no listener yet, so it advertises
/// the port its daemon will use; a host advertises the port it actually bound.
/// Read this device's existing certificate. NEVER mints one: PR A must not
/// create a self-certificate as a side effect of pairing.
fn reusable_cert(cert: &DeviceCert, own: [u8; 32], now: u64) -> bool {
    cert.device_pub == own && cert.verify(now).is_ok()
}

fn local_cert_readonly() -> Option<DeviceCert> {
    let raw = std::fs::read_to_string(crate::local_device_cert_path()).ok()?;
    let v: Value = serde_json::from_str(&raw).ok()?;
    let cert = DeviceCert::from_json(&v["cert"])?;
    let own = crate::overlay::overlay_pubkey_bytes().ok()?;
    reusable_cert(&cert, own, identity::now_secs()).then_some(cert)
}

fn fresh_listen_port(v: &Value, now: u64) -> Option<u64> {
    let at = v["at"].as_u64()?;
    if now.saturating_sub(at) > 30 || at > now.saturating_add(30) {
        return None;
    }
    v["listen_port"].as_u64().filter(|p| *p != 0)
}

fn daemon_listen_port() -> Option<u64> {
    let raw = std::fs::read_to_string(crate::settings::config_dir().join("lan-state.json")).ok()?;
    let v: Value = serde_json::from_str(&raw).ok()?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    fresh_listen_port(&v, now)
}

fn pair_hello(svc: &LanService) -> Value {
    let mut h = svc.hello_json();
    // If a daemon already owns the listener, the pair command's fallback port
    // dies with this one-shot. Advertise the daemon's port instead.
    let port = daemon_listen_port().or_else(|| h["port"].as_u64().filter(|p| *p != 0)).unwrap_or(tunlion_lan::wire::DEFAULT_LISTEN_PORT as u64);
    h["port"] = json!(port);
    h
}

fn random_id() -> Result<[u8; 16]> {
    let mut id = [0u8; 16];
    getrandom::getrandom(&mut id).map_err(|e| anyhow!("no secure random: {e}"))?;
    Ok(id)
}

fn spawn_ev_drain(mut rx: mpsc::UnboundedReceiver<crate::net::Ev>) {
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
}

/// A host session owned by the signaling pair command. It advertises the same
/// code over LAN and returns the first confirmed outcome to the coordinator.
pub struct HostHandle {
    pub events: mpsc::UnboundedReceiver<HostEvent>,
    ack: Option<oneshot::Sender<bool>>,
    // Owned so shutdown can release the listener endpoint, not just stop it.
    // `LanService::shutdown` closes connections and joins its tasks, but the
    // endpoint keeps its UDP socket bound until the endpoint itself drops.
    svc: Option<LanService>,
    // Taken only after its join completes, so a cancelled shutdown future can
    // be retried and a completed handle is never polled a second time.
    task: Option<tokio::task::JoinHandle<()>>,
}

impl HostHandle {
    pub fn mark_stored(&mut self) {
        if let Some(tx) = self.ack.take() {
            let _ = tx.send(true);
        }
    }

    pub fn learn(&self, name: &str, hello: &Value) -> bool {
        self.svc.as_ref().is_some_and(|svc| svc.learn(name, hello))
    }

    pub async fn shutdown(&mut self) {
        // `shutdown` consumes the service and drops its endpoints, so the
        // listener port is released when the await completes. Handing the
        // service back with the handle is not supported.
        if let Some(svc) = self.svc.take() {
            svc.shutdown().await;
        }
        if let Some(task) = self.task.as_mut() {
            task.abort();
            // Await through the retained handle. The handle is cleared only
            // after the join returns Ready, so a shutdown future cancelled
            // mid-await leaves it owned for the next call; a completed handle
            // is never polled again.
            let _ = (&mut *task).await;
        }
        self.task = None;
    }
}

impl Drop for HostHandle {
    fn drop(&mut self) {
        // Cancel the ceremony task. The command awaits `shutdown` on every
        // normal/error/cancel path; Drop is only a last-resort abort.
        if let Some(task) = self.task.as_mut() {
            task.abort();
        }
    }
}

/// Start advertising `code` over LAN for a signaling-created code. The label is
/// printed by the caller, which owns the code screen.
pub async fn spawn_host(code: PairCode, words: String, nameplate: String) -> Result<HostHandle> {
    if !lan_enabled() {
        bail!("local discovery is off (network.transports)");
    }
    let id = code.pairing_id();
    let (pair_tx, mut pair_rx) = mpsc::channel::<PairLink>(2);
    let (ev_tx, ev_rx) = mpsc::unbounded_channel::<crate::net::Ev>();
    spawn_ev_drain(ev_rx);
    let svc = LanService::start(
        &crate::settings::config_dir(),
        service_options(true, Some(id), false),
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        Some(pair_tx),
        None,
        ev_tx,
    )
    .await?;
    let local_hello = pair_hello(&svc);
    let (out_tx, out_rx) = mpsc::unbounded_channel::<HostEvent>();
    let (ack_tx, ack_rx) = oneshot::channel::<bool>();
    let task = tokio::spawn(async move {
        while !code.is_closed() {
            let Some(mut link) = pair_rx.recv().await else { return };
            let now = Instant::now();
            let token = match code.begin(Carrier::Lan, now) {
                Begin::Started(t) => t,
                Begin::Busy => {
                    ui::debug("lan pairing: another ceremony is active; refusing this connection");
                    continue;
                }
                Begin::Closed => return,
            };
            match run_ceremony(&mut link, &words, &nameplate, "host", &local_hello).await {
                Ok((peer_name, secret, cert, hello)) => {
                    let _ = out_tx.send(HostEvent::Outcome(Outcome { token, peer_name, secret, cert, hello }));
                    let stored = ack_rx.await.unwrap_or(false);
                    if stored {
                        let acked = stored_ack(&mut link).await;
                        let _ = out_tx.send(HostEvent::Stored(acked));
                    }
                    return;
                }
                Err(e) => {
                    code.fail(token, Instant::now());
                    let _ = out_tx.send(HostEvent::Failed { token, why: format!("{e:#}") });
                }
            }
        }
    });
    Ok(HostHandle { events: out_rx, ack: Some(ack_tx), svc: Some(svc), task: Some(task) })
}

/// Host a plain code with no server. Stores the outcome itself.
pub async fn host_standalone(words: String, nameplate: String) -> Result<()> {
    if !lan_enabled() {
        bail!("local discovery is off (network.transports); turn on lan or use the server");
    }
    let id = random_id()?;
    let code = PairCode::new(id, Instant::now());
    let full = format!("{words}-{nameplate}");
    ui::say("");
    ui::say(&format!("      {}", ui::paint(ui::Tone::Brand, &full.to_uppercase())));
    ui::say(&format!("  nearby: {}  (compare with the other screen)", code.label()));
    ui::say(&ui::paint(ui::Tone::Dim, "  waiting for the other device... Ctrl-C cancels"));

    let (pair_tx, mut pair_rx) = mpsc::channel::<PairLink>(2);
    let (ev_tx, ev_rx) = mpsc::unbounded_channel::<crate::net::Ev>();
    spawn_ev_drain(ev_rx);
    let svc = LanService::start(
        &crate::settings::config_dir(),
        service_options(true, Some(id), false),
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        Some(pair_tx),
        None,
        ev_tx,
    )
    .await?;

    let local_hello = pair_hello(&svc);
    let result = async {
        let deadline = code.deadline();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("the code expired before another device completed pairing");
            }
            ui::debug("lan pair host: waiting for a pair link");
            let mut link = match tokio::time::timeout(left, pair_rx.recv()).await {
                Ok(Some(link)) => link,
                Ok(None) => bail!("LAN service stopped"),
                Err(_) => bail!("the code expired before another device completed pairing"),
            };
            let token = match code.begin(Carrier::Lan, Instant::now()) {
                Begin::Started(t) => t,
                Begin::Busy => continue,
                Begin::Closed => bail!("the code was already used"),
            };
            match run_ceremony(&mut link, &words, &nameplate, "host", &local_hello).await {
                Ok((peer_name, secret, cert, hello)) => {
                    if !code.confirm(token, Instant::now()) {
                        bail!("this code was already used");
                    }
                    let outcome = Outcome { token, peer_name: peer_name.clone(), secret, cert, hello: hello.clone() };
                    let (name, peer_acked) = persist_then_ack(&mut link, &outcome).await?;
                    svc.learn(&name, &hello);
                    ui::say(&ui::paint(ui::Tone::Dim, saved_claim(peer_acked)));
                    return Ok::<(), anyhow::Error>(());
                }
                Err(e) => {
                    code.fail(token, Instant::now());
                    ui::say(&ui::paint(ui::Tone::Dim, &format!("  pairing attempt failed: {e:#}")));
                    continue;
                }
            }
        }
    }
    .await;
    svc.shutdown().await;
    result
}

/// One candidate's attempt after the caller has dialed it. Only the ceremony is
/// retryable here; dialing is handled by the caller and persistence by the one
/// caller that owns the outcome. A rejected link is closed before the loop
/// moves on, so one bad nearby device cannot hold a stream open.
enum JoinCandidate {
    Paired { peer_name: String, secret: String, cert: Option<DeviceCert>, hello: Value },
    Retry(CandidateFailure),
}

/// How one candidate ended, as the join loop may report it. `Refused` is
/// built only from `CeremonyFailureKind::PeerRefused` or `ConfirmFailed`;
/// no clock reading or error elimination can create it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateFailure {
    Refused,
    TimedOut,
    Transport,
    Protocol,
}

impl CandidateFailure {
    fn from_ceremony(kind: CeremonyFailureKind) -> Self {
        match kind {
            CeremonyFailureKind::PeerRefused | CeremonyFailureKind::ConfirmFailed => Self::Refused,
            CeremonyFailureKind::TimedOut => Self::TimedOut,
            CeremonyFailureKind::Transport => Self::Transport,
            CeremonyFailureKind::Protocol => Self::Protocol,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Refused => "the peer refused the code",
            Self::TimedOut => "ceremony timed out",
            Self::Transport => "connection failed",
            Self::Protocol => "protocol failure",
        }
    }
}

async fn join_candidate(
    link: &mut PairLink,
    words: &str,
    nameplate: &str,
    local_hello: &Value,
    deadline: Instant,
) -> JoinCandidate {
    let budget = deadline.saturating_duration_since(Instant::now());
    // `pair_read` has its own 10 s read budget, so cap the whole candidate as
    // well: the join's remaining budget is a hard ceiling and is never extended
    // by a slow or silent peer.
    match tokio::time::timeout(
        budget,
        run_ceremony_within(link, words, nameplate, "joiner", local_hello, deadline),
    )
    .await
    {
        Ok(Ok((peer_name, secret, cert, hello))) => JoinCandidate::Paired { peer_name, secret, cert, hello },
        Ok(Err(failure)) => {
            // The ceremony named its own failure mechanism. Never log the
            // protocol error or frame: it can carry peer-chosen material.
            // A candidate reached with the budget spent ends inside the
            // ceremony as TimedOut; no clock is read here to relabel it.
            let failure = CandidateFailure::from_ceremony(failure.kind());
            let close_reason: &[u8] = match failure {
                CandidateFailure::Refused => b"pairing candidate rejected",
                CandidateFailure::TimedOut => b"pairing candidate timed out",
                CandidateFailure::Transport | CandidateFailure::Protocol => {
                    b"pairing candidate failed"
                }
            };
            link.conn.close(quinn::VarInt::from_u32(0), close_reason);
            JoinCandidate::Retry(failure)
        }
        Err(_) => {
            link.conn.close(quinn::VarInt::from_u32(0), b"pairing candidate timed out");
            JoinCandidate::Retry(CandidateFailure::TimedOut)
        }
    }
}

/// What a person sees right after a nearby device refused their code. The
/// join keeps listening (a bad or hostile nearby device must not end the
/// search before the right host is heard), but without this line a wrong
/// code looked like silence until the 10-minute budget ran out. Only a
/// refusal says so: a candidate that merely timed out did not judge the code.
fn rejected_code_line(failure: CandidateFailure, label: &str) -> Option<String> {
    (failure == CandidateFailure::Refused).then(|| {
        format!("{label} rejected the code; check it and try again (still listening for other nearby devices, Ctrl-C to stop)")
    })
}

fn join_timeout_error(attempts: u32, last: Option<CandidateFailure>) -> anyhow::Error {
    match last {
        Some(failure) if attempts > 0 => anyhow!(
            "no nearby pairing device completed the code within 10 minutes ({attempts} candidate(s) tried; last: {})",
            failure.reason()
        ),
        _ => anyhow!("no nearby pairing device appeared within 10 minutes"),
    }
}

/// The join's total budget. Test builds may shorten it through the seam that
/// the real loop reads; production always uses the code's 600 s lifetime.
fn join_code_budget() -> Duration {
    #[cfg(test)]
    {
        test_seams::join_budget(CODE_TTL)
    }
    #[cfg(not(test))]
    {
        CODE_TTL
    }
}

/// Join a plain code over the LAN. Interactive use asks before dialing; a
/// non-interactive run must have said `--nearby` at the command line.
pub async fn join_standalone(code: &str, name: Option<String>, nearby: bool) -> Result<()> {
    if !lan_enabled() {
        bail!("local discovery is off (network.transports); turn on lan or use the server");
    }
    if !nearby && !crate::interactive_allowed() {
        bail!("nearby pairing needs --nearby when stdin is not a terminal");
    }
    let normalized = crate::pake::norm_code(code);
    let (nameplate, words) = crate::pake::split_code(&normalized);
    if nameplate.is_empty() || words.is_empty() {
        bail!("that code doesn't look right, expected something like brave-otter-ruby-3141");
    }
    let (ev_tx, ev_rx) = mpsc::unbounded_channel::<crate::net::Ev>();
    spawn_ev_drain(ev_rx);
    let (pairing_tx, mut pairing_rx) = mpsc::channel(16);
    let svc = LanService::start(
        &crate::settings::config_dir(),
        service_options(false, None, true),
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        None,
        Some(pairing_tx),
        ev_tx,
    )
    .await?;
    let local_hello = pair_hello(&svc);
    let result = async {
        let deadline = Instant::now() + join_code_budget();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut attempts: u32 = 0;
        let mut last_retry: Option<CandidateFailure> = None;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(join_timeout_error(attempts, last_retry));
            }
            #[cfg(test)]
            let injected = test_seams::take_join_notice();
            #[cfg(not(test))]
            let injected: Option<filament_transport::lan::PairingNotice> = None;
            let notice = if let Some(notice) = injected {
                notice
            } else {
                match tokio::time::timeout(left.min(Duration::from_secs(2)), pairing_rx.recv()).await {
                    Ok(Some(notice)) => notice,
                    Ok(None) => bail!("LAN service stopped"),
                    Err(_) => continue,
                }
            };
            let filament_transport::lan::PairingNotice { addr, label } = notice;
            let key = format!("{addr}|{label}");
            if !seen.insert(key.clone()) {
                continue;
            }
            if seen.len() >= 64 {
                // Drop excess new announcements; never abort the join because
                // an attacker filled the dedupe set.
                seen.remove(&key);
                continue;
            }
            ui::say(&format!("Found nearby pairing {label} at {addr}"));
            if !nearby {
                if !crate::interactive_allowed() {
                    bail!("nearby pairing needs --nearby when stdin is not a terminal");
                }
                ui::say(&ui::paint(ui::Tone::Dim, "  compare this label with the screen showing the code"));
                // Cancellation and prompt errors stay terminal: `?` returns the
                // user's decision, it never turns into another candidate dial.
                let picked = crate::codeentry::pick_opts(
                    "",
                    &["Yes, use this device".to_string(), "No".to_string()],
                    crate::codeentry::PickOpts { initial: 1, ..Default::default() },
                )?;
                if !matches!(picked, crate::codeentry::Picked::Item(0)) {
                    continue;
                }
            }
            // Dial and ceremony are the only retryable steps. A bad nearby
            // device must not consume the whole join budget or end the search
            // before a later legitimate host is heard.
            let dial_budget = Duration::from_secs(6).min(left);
            let mut link = match tokio::time::timeout(dial_budget, svc.pair_dial(vec![addr])).await {
                Ok(Ok(link)) => link,
                Ok(Err(_)) => {
                    attempts = attempts.saturating_add(1);
                    last_retry = Some(CandidateFailure::Transport);
                    ui::debug("lan pairing: candidate dial failed; trying the next nearby device");
                    continue;
                }
                Err(_) => {
                    attempts = attempts.saturating_add(1);
                    last_retry = Some(CandidateFailure::TimedOut);
                    ui::debug("lan pairing: candidate dial timed out; trying the next nearby device");
                    continue;
                }
            };
            let candidate_deadline = (Instant::now() + crate::pair_code::CEREMONY_BUDGET).min(deadline);
            match join_candidate(&mut link, &words, &nameplate, &local_hello, candidate_deadline).await {
                JoinCandidate::Paired { peer_name, secret, cert, hello } => {
                    let peer_name = name.clone().unwrap_or(peer_name);
                    let outcome = Outcome { token: 0, peer_name: peer_name.clone(), secret, cert, hello: hello.clone() };
                    // Store/metadata failure is terminal: never retry another
                    // candidate after the one store path has been entered.
                    let (saved, peer_acked) = persist_then_ack(&mut link, &outcome).await?;
                    svc.learn(&saved, &hello);
                    ui::say(&ui::paint(ui::Tone::Dim, saved_claim(peer_acked)));
                    return Ok::<(), anyhow::Error>(());
                }
                JoinCandidate::Retry(failure) => {
                    attempts = attempts.saturating_add(1);
                    last_retry = Some(failure);
                    if failure == CandidateFailure::Refused {
                        ui::debug("lan pairing: candidate rejected the code; trying the next nearby device");
                    } else {
                        ui::debug("lan pairing: candidate failed; trying the next nearby device");
                    }
                    if let Some(line) = rejected_code_line(failure, &label) {
                        ui::say(&line);
                    }
                }
            }
        }
    }
    .await;
    svc.shutdown().await;
    result
}

/// Frame size guard used by unit tests and by the carrier's read path.
pub const _FRAME_GUARD: usize = PAIR_MAX_FRAME;


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_code_is_said_at_once_and_the_join_keeps_listening() {
        let line = rejected_code_line(CandidateFailure::Refused, "lpa1").expect("a refusal is told to the person");
        assert_eq!(
            line,
            "lpa1 rejected the code; check it and try again (still listening for other nearby devices, Ctrl-C to stop)"
        );
        assert!(!line.contains('\u{2014}') && !line.contains('\u{2013}'), "no em or en dash: {line}");
        assert!(crate::tests::hint_problems(&line).is_empty(), "{:?}", crate::tests::hint_problems(&line));
        // A candidate that only timed out did not judge the code.
        assert_eq!(rejected_code_line(CandidateFailure::TimedOut, "lpa1"), None);
        assert_eq!(rejected_code_line(CandidateFailure::Transport, "lpa1"), None);
        assert_eq!(rejected_code_line(CandidateFailure::Protocol, "lpa1"), None);
    }

    #[test]
    fn a_different_identity_never_overwrites_a_pinned_name() {
        let records = vec![serde_json::json!({
            "name": "laptop",
            "secret": "old",
            "deviceCert": {"devicePub": "aa"}
        })];
        let (name, renamed) = choose_pair_name(&records, "laptop", "new", Some("bb"));
        assert!(renamed);
        assert_eq!(name, "laptop-2");
    }

    #[test]
    fn the_same_pairing_can_be_updated_in_place() {
        let records = vec![serde_json::json!({
            "name": "laptop",
            "secret": "same",
            "deviceCert": {"devicePub": "aa"}
        })];
        assert_eq!(choose_pair_name(&records, "laptop", "same", Some("aa")), ("laptop".into(), false));
        assert_eq!(choose_pair_name(&records, "laptop", "same", None), ("laptop".into(), false));
    }

    #[test]
    fn a_plain_name_that_is_free_is_kept() {
        assert_eq!(choose_pair_name(&[], "phone", "s", None), ("phone".into(), false));
    }

    #[test]
    fn a_case_different_pinned_name_is_not_overwritten() {
        let records = vec![serde_json::json!({
            "name": "Laptop",
            "secret": "old",
            "deviceCert": {"devicePub": "aa"}
        })];
        let (name, renamed) = choose_pair_name(&records, "laptop", "new", Some("bb"));
        assert!(renamed);
        assert_eq!(name, "laptop-2");
    }

    #[test]
    fn a_case_different_same_pairing_keeps_the_stored_name() {
        let records = vec![serde_json::json!({
            "name": "Laptop",
            "secret": "same",
            "deviceCert": {"devicePub": "aa"}
        })];
        assert_eq!(choose_pair_name(&records, "laptop", "same", Some("aa")), ("Laptop".into(), false));
    }

    #[test]
    fn the_ceremony_parser_does_not_accept_the_post_store_ack() {
        assert!(!FRAME_TYPES.contains(&"pair-stored"));
        assert!(!FRAME_TYPES.contains(&"enrol-offer"));
        assert!(ceremony_frame_kind(&serde_json::json!({"type":"pair-stored","v":1}), false).is_err());
        assert!(ceremony_frame_kind(&serde_json::json!({"type":"pair-stored","v":1}), true).is_err());
        assert!(ceremony_frame_kind(&serde_json::json!({"type":"pair-name","name":"x"}), false).is_err());
        assert!(ceremony_frame_kind(&serde_json::json!({"type":"pake-msg","v":2}), false).is_ok());
    }

    #[test]
    fn a_stale_or_foreign_certificate_is_not_reusable() {
        let cert = DeviceCert { device_pub: [1; 32], user_pub: [2; 32], expires: 10, issued: 1, sig: [0; 64] };
        assert!(!reusable_cert(&cert, [1; 32], 100), "expired and unsigned");
        assert!(!reusable_cert(&cert, [9; 32], 5), "does not match this overlay key");
    }

    #[test]
    fn a_stale_daemon_state_advertises_no_port() {
        let now = 1_800_000_000u64;
        assert_eq!(fresh_listen_port(&serde_json::json!({"at": now - 31, "listen_port": 47821}), now), None);
        assert_eq!(fresh_listen_port(&serde_json::json!({"at": now - 10, "listen_port": 47821}), now), Some(47821));
        assert_eq!(fresh_listen_port(&serde_json::json!({"at": now, "listen_port": 0}), now), None);
    }

    #[test]
    fn an_ack_never_matches_another_session_or_empty_frame() {
        assert!(!ack_of_matches(&serde_json::json!({"ack_of":"other"}), "mine"));
        assert!(!ack_of_matches(&serde_json::json!({"type":"pair-stored"}), "mine"));
        assert!(ack_of_matches(&serde_json::json!({"ack_of":"mine"}), "mine"));
    }

    #[test]
    fn the_actual_store_allocates_a_case_insensitive_free_name() {
        let mut arr = vec![serde_json::json!({"name":"Laptop","secret":"old"})];
        let final_name = filament_peerloop::recv::store::upsert_peer_record(
            &mut arr,
            "laptop",
            Some("new"),
            None,
            Some(&["transfer".to_string()]),
            None,
            None,
            None,
        );
        assert_eq!(final_name, "laptop-2");
        assert_eq!(arr[0]["name"], "Laptop", "the existing record is unchanged");
    }
}

#[cfg(test)]
#[path = "lan_pair_faults.rs"]
mod fault_tests;
